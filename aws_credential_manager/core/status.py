"""Read-only credential status snapshot, shared by the TUI and the menu-bar app.

The managers report progress with print(). A UI cannot have that text spill
onto its terminal or vanish into a GUI process, so every call made here runs
inside ``capture_output``, which routes the calling thread's prints to a sink
without touching other threads.
"""

from __future__ import annotations

import io
import json
import os
import sys
import threading
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, TextIO

from ..utils.config import DEFAULT_ACCESS_KEY_MAX_AGE, DEFAULT_PASSWORD_MAX_AGE

if TYPE_CHECKING:
    from .credential_manager import CredentialManager

CACHE_PATH = Path(os.path.expanduser("~/.cache/aws-credential-manager/status.json"))


class _ThreadRouter(io.TextIOBase):
    """A sys.stdout stand-in that sends each thread's writes to its own sink."""

    def __init__(self, fallback: TextIO):
        self.fallback = fallback
        self.sinks: dict[int, Callable[[str], object]] = {}

    def write(self, s: str) -> int:
        sink = self.sinks.get(threading.get_ident())
        if sink is None:
            return self.fallback.write(s)
        sink(s)
        return len(s)

    def flush(self) -> None:
        if threading.get_ident() not in self.sinks:
            self.fallback.flush()


_router_lock = threading.Lock()


@contextmanager
def capture_output(sink: Callable[[str], object]) -> Iterator[None]:
    """Send everything this thread prints to ``sink`` until the block exits."""
    with _router_lock:
        router = sys.stdout
        if not isinstance(router, _ThreadRouter):
            router = _ThreadRouter(sys.stdout)
            sys.stdout = router
    ident = threading.get_ident()
    router.sinks[ident] = sink
    try:
        yield
    finally:
        router.sinks.pop(ident, None)


@dataclass
class ProfileStatus:
    name: str
    source: str                      # 'file' or '1password'
    mapped: bool                     # has a vault item batch runs will touch
    password_age: int | None = None
    password_source: str | None = None
    key_age: int | None = None
    access_key_id: str | None = None
    errors: list[str] = field(default_factory=list)

    def password_due(self, max_age: int = DEFAULT_PASSWORD_MAX_AGE) -> bool:
        return self.password_age is not None and self.password_age >= max_age

    def key_due(self, max_age: int = DEFAULT_ACCESS_KEY_MAX_AGE) -> bool:
        return self.key_age is not None and self.key_age >= max_age

    @property
    def masked_key_id(self) -> str:
        key = self.access_key_id or ""
        return f"{key[:4]}…{key[-4:]}" if len(key) > 8 else key


@dataclass
class StatusSnapshot:
    taken_at: str
    profiles: list[ProfileStatus]
    vault_ok: bool

    def due(self, password_max_age: int = DEFAULT_PASSWORD_MAX_AGE,
            key_max_age: int = DEFAULT_ACCESS_KEY_MAX_AGE) -> list[ProfileStatus]:
        return [p for p in self.profiles
                if p.mapped and (p.password_due(password_max_age) or p.key_due(key_max_age))]

    def unknown(self) -> list[ProfileStatus]:
        return [p for p in self.profiles
                if p.mapped and (p.password_age is None or p.key_age is None)]


def list_profiles(mgr: CredentialManager) -> list[ProfileStatus]:
    """Profiles and their mapping state, without any AWS or vault calls."""
    with capture_output(lambda _s: None):
        try:
            profiles = mgr.config.get_aws_profiles()
        except FileNotFoundError:
            return []
        mappings = mgr.config.load_profile_mappings() or {}
    return [
        ProfileStatus(
            name=p["name"],
            source=p["source"],
            mapped=p["source"] == "1password" or p["name"] in mappings,
        )
        for p in profiles
    ]


def probe_profile(mgr: CredentialManager, status: ProfileStatus) -> ProfileStatus:
    """Fill in password and access-key age for one profile (slow: AWS calls)."""
    lines: list[str] = []
    with capture_output(lines.append):
        try:
            pw = mgr.passwords.get_password_age(status.name)
            if pw:
                status.password_age = pw["age_days"]
                status.password_source = pw["source"]
        except Exception as e:  # one bad profile must not sink the snapshot
            status.errors.append(f"password: {e}")
        try:
            key = mgr.access_keys.get_access_key_age(status.name)
            if key:
                status.key_age = key["age_days"]
                status.access_key_id = key["access_key_id"]
        except Exception as e:
            status.errors.append(f"access key: {e}")
    status.errors += [ln.strip() for ln in "".join(lines).splitlines()
                      if ln.strip().startswith(("✗", "⚠"))]
    return status


def collect_status(mgr: CredentialManager, workers: int = 4,
                   on_profile: Callable[[ProfileStatus], object] | None = None
                   ) -> StatusSnapshot:
    """Probe every profile in parallel and cache the result for the menu bar."""
    with capture_output(lambda _s: None):
        vault_ok = bool(mgr.check_op_session())
    profiles = list_profiles(mgr)

    def run(p: ProfileStatus) -> ProfileStatus:
        probe_profile(mgr, p)
        if on_profile:
            on_profile(p)
        return p

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        probed = list(pool.map(run, profiles))
    snap = StatusSnapshot(datetime.now().isoformat(timespec="seconds"), probed, vault_ok)
    save_snapshot(snap)
    return snap


def save_snapshot(snap: StatusSnapshot, path: Path = CACHE_PATH) -> None:
    """Cache ages and masked key IDs only; never secrets."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        data = asdict(snap)
        for p in data["profiles"]:
            key = p.get("access_key_id") or ""
            p["access_key_id"] = f"{key[:4]}…{key[-4:]}" if len(key) > 8 else key
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, path)
    except OSError:
        pass


def load_snapshot(path: Path = CACHE_PATH) -> StatusSnapshot | None:
    try:
        data = json.loads(path.read_text())
        profiles = [ProfileStatus(**p) for p in data["profiles"]]
        return StatusSnapshot(data["taken_at"], profiles, data["vault_ok"])
    except (OSError, ValueError, KeyError, TypeError):
        return None

"""macOS menu-bar status item: what's due, when the next scheduled run is.

It only reads. Rotation happens in the TUI, which this opens in Terminal.
Run with ``python3 aws_credential_updater.py menubar`` (needs the ``ui`` extra).
"""

from __future__ import annotations

import os
import plistlib
import queue
import shlex
import subprocess
import sys
import threading
from datetime import datetime, timedelta
from pathlib import Path

import rumps

from ..core.credential_manager import CredentialManager
from ..core.status import StatusSnapshot, collect_status, load_snapshot
from ..integrations import launchd
from ..utils.config import DEFAULT_ACCESS_KEY_MAX_AGE, DEFAULT_PASSWORD_MAX_AGE, PROJECT_ROOT

REFRESH_EVERY = timedelta(hours=6)
LOGIN_LABEL = "com.resola.aws-credential-manager.menubar"
LOGIN_PLIST = Path(os.path.expanduser(f"~/Library/LaunchAgents/{LOGIN_LABEL}.plist"))


def _launcher() -> list[str]:
    return [sys.executable, str(PROJECT_ROOT / "aws_credential_updater.py")]


class MenuBarApp(rumps.App):
    def __init__(self, mgr: CredentialManager,
                 password_max_age: int = DEFAULT_PASSWORD_MAX_AGE,
                 key_max_age: int = DEFAULT_ACCESS_KEY_MAX_AGE):
        super().__init__("AWS Credentials", title="🔑", quit_button=None)
        self.mgr = mgr
        self.password_max_age = password_max_age
        self.key_max_age = key_max_age
        self.snapshot: StatusSnapshot | None = load_snapshot()
        self.results: queue.Queue[StatusSnapshot | Exception] = queue.Queue()
        self.refreshing = False
        self.notified: set[str] = set()
        self.rebuild()
        if self._stale():
            self.refresh(None)

    # ---------- data ----------

    def _stale(self) -> bool:
        if not self.snapshot:
            return True
        taken = datetime.fromisoformat(self.snapshot.taken_at)
        return datetime.now() - taken > REFRESH_EVERY

    @rumps.timer(1)
    def _drain(self, _timer: object) -> None:
        """Apply finished refreshes on the main thread (AppKit is not thread-safe)."""
        try:
            result = self.results.get_nowait()
        except queue.Empty:
            return
        self.refreshing = False
        if isinstance(result, Exception):
            rumps.notification("AWS credentials", "Status check failed", str(result)[:200])
        else:
            self.snapshot = result
            self._notify_new_due()
        self.rebuild()

    @rumps.timer(15 * 60)
    def _periodic(self, _timer: object) -> None:
        if self._stale():
            self.refresh(None)

    def refresh(self, _sender: object) -> None:
        if self.refreshing:
            return
        self.refreshing = True
        self.rebuild()

        def work() -> None:
            try:
                self.results.put(collect_status(self.mgr))
            except Exception as e:
                self.results.put(e)

        threading.Thread(target=work, daemon=True).start()

    def _notify_new_due(self) -> None:
        if not self.snapshot:
            return
        due = {p.name for p in self.snapshot.due(self.password_max_age, self.key_max_age)}
        new = due - self.notified
        if new:
            rumps.notification("AWS credentials", f"{len(due)} profile(s) due for rotation",
                               ", ".join(sorted(new))[:200])
        self.notified = due

    # ---------- menu ----------

    def _describe(self, p) -> str:  # type: ignore[no-untyped-def]
        parts = []
        if p.password_age is not None:
            parts.append(f"pw {p.password_age}d")
        if p.key_age is not None:
            parts.append(f"key {p.key_age}d")
        flag = ("🔴" if p.password_due(self.password_max_age) or p.key_due(self.key_max_age)
                else "⚪️" if p.password_age is None or p.key_age is None else "🟢")
        return f"{flag} {p.name}  {' · '.join(parts) or 'unknown'}"

    def rebuild(self) -> None:
        snap = self.snapshot
        due = snap.due(self.password_max_age, self.key_max_age) if snap else []
        self.title = f"🔑 {len(due)}" if due else "🔑"

        items: list[object] = []
        if self.refreshing:
            items.append(rumps.MenuItem("Checking AWS…"))
        if snap:
            checked = datetime.fromisoformat(snap.taken_at)
            head = f"{len(due)} due" if due else "Nothing due"
            items.append(rumps.MenuItem(f"{head} · checked {checked:%b %d %H:%M}"))
            if not snap.vault_ok:
                items.append(rumps.MenuItem(f"⚠️ {self.mgr.op.display_name} not signed in"))
            for p in due:
                items.append(rumps.MenuItem(self._describe(p)))
            everyone = rumps.MenuItem("All profiles")
            for p in snap.profiles:
                label = self._describe(p) if p.mapped else f"   {p.name}  (unmapped)"
                everyone.add(rumps.MenuItem(label))
            items.append(everyone)
        else:
            items.append(rumps.MenuItem("No status yet"))

        info = launchd.schedule_info()
        items.append(rumps.separator)
        if not info.installed:
            items.append(rumps.MenuItem("Schedule: not installed"))
        elif not info.loaded:
            items.append(rumps.MenuItem("Schedule: agent not loaded"))
        elif info.next_run:
            items.append(rumps.MenuItem(f"Next run: {info.next_run:%a %b %d %H:%M}"))
        if info.last_run:
            items.append(rumps.MenuItem(
                f"Last run: {info.last_run.started:%b %d} · {info.last_run.outcome}"))

        items += [
            rumps.separator,
            rumps.MenuItem("Refresh now", callback=None if self.refreshing else self.refresh),
            rumps.MenuItem("Open manager (TUI)…", callback=self.open_tui),
            rumps.MenuItem("Open logs folder", callback=self.open_logs),
            rumps.separator,
            rumps.MenuItem("Quit", callback=rumps.quit_application),
        ]
        self.menu.clear()  # type: ignore[has-type]
        self.menu = items

    # ---------- actions ----------

    def open_tui(self, _sender: object) -> None:
        cmd = f"cd {shlex.quote(str(PROJECT_ROOT))} && " + shlex.join([*_launcher(), "tui"])
        script = f'tell application "Terminal" to do script {_applescript_str(cmd)}'
        subprocess.run(["osascript", "-e", script, "-e",
                        'tell application "Terminal" to activate'], check=False)

    def open_logs(self, _sender: object) -> None:
        launchd.LOG_DIR.mkdir(exist_ok=True)
        subprocess.run(["open", str(launchd.LOG_DIR)], check=False)


def _applescript_str(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def install_login_item(extra_args: list[str]) -> Path:
    """Start the menu bar at login via a LaunchAgent (keeps the user's PATH)."""
    plist = {
        "Label": LOGIN_LABEL,
        "ProgramArguments": [*_launcher(), *extra_args, "menubar"],
        "RunAtLoad": True,
        "KeepAlive": False,
        "ProcessType": "Interactive",
        "WorkingDirectory": str(PROJECT_ROOT),
        "EnvironmentVariables": {"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        "StandardErrorPath": str(launchd.LOG_DIR / "menubar_error.log"),
    }
    LOGIN_PLIST.parent.mkdir(parents=True, exist_ok=True)
    launchd.LOG_DIR.mkdir(exist_ok=True)
    subprocess.run(["launchctl", "unload", str(LOGIN_PLIST)], capture_output=True, check=False)
    with open(LOGIN_PLIST, "wb") as f:
        plistlib.dump(plist, f)
    subprocess.run(["launchctl", "load", str(LOGIN_PLIST)], check=True)
    return LOGIN_PLIST


def uninstall_login_item() -> bool:
    if not LOGIN_PLIST.exists():
        return False
    subprocess.run(["launchctl", "unload", str(LOGIN_PLIST)], capture_output=True, check=False)
    LOGIN_PLIST.unlink()
    return True


def run_menubar(mgr: CredentialManager, password_max_age: int = DEFAULT_PASSWORD_MAX_AGE,
                key_max_age: int = DEFAULT_ACCESS_KEY_MAX_AGE) -> int:
    MenuBarApp(mgr, password_max_age, key_max_age).run()
    return 0

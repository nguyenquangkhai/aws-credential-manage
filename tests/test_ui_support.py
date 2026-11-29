"""Tests for the status snapshot, launchd helpers and the TUI shell."""

import asyncio
import json
import sys
import threading
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from aws_credential_manager.core import status as status_mod
from aws_credential_manager.core.status import (
    ProfileStatus,
    StatusSnapshot,
    capture_output,
    collect_status,
    load_snapshot,
    save_snapshot,
)
from aws_credential_manager.integrations import launchd


class FakeConfig:
    def __init__(self, profiles, mappings):
        self.profiles, self.mappings = profiles, mappings

    def get_aws_profiles(self):
        return self.profiles

    def load_profile_mappings(self):
        return self.mappings


class FakeManager:
    """Stands in for CredentialManager: no AWS, no vault."""

    def __init__(self):
        self.config = FakeConfig(
            [{"name": "prod", "source": "file"},
             {"name": "dev", "source": "1password"},
             {"name": "default", "source": "file"}],
            {"prod": {"onepassword_title": "prod"}},
        )
        ages = {"prod": (120, 30), "dev": (10, 95), "default": (5, 5)}
        self.passwords = SimpleNamespace(
            get_password_age=lambda n: (print(f"checking {n}") or
                                        {"age_days": ages[n][0], "source": "AWS IAM"}))
        self.access_keys = SimpleNamespace(
            get_access_key_age=lambda n: {"age_days": ages[n][1],
                                          "access_key_id": f"AKIA{n.upper():0<12}"})
        self.op = SimpleNamespace(display_name="1Password")
        self.calls: list[tuple] = []

    def check_op_session(self):
        print("session ok")
        return True

    def batch_update(self, op, excluded, dry_run=False):
        self.calls.append(("batch", op, tuple(excluded), dry_run))
        print(f"batch {op}")
        return True


@pytest.fixture
def cache(tmp_path, monkeypatch):
    path = tmp_path / "status.json"
    monkeypatch.setattr(status_mod, "CACHE_PATH", path)
    return path


def test_capture_output_is_per_thread(capsys):
    mine, theirs = [], []

    def other():
        with capture_output(theirs.append):
            print("from other")

    with capture_output(mine.append):
        t = threading.Thread(target=other)
        t.start()
        t.join()
        print("from main")
    print("after")

    assert "".join(mine) == "from main\n"
    assert "".join(theirs) == "from other\n"
    assert "after" in capsys.readouterr().out


def test_collect_status_marks_mapping_and_due(cache, capsys):
    snap = collect_status(FakeManager(), workers=2)
    by = {p.name: p for p in snap.profiles}

    assert by["prod"].mapped and by["dev"].mapped and not by["default"].mapped
    assert {p.name for p in snap.due()} == {"prod", "dev"}  # unmapped default never due
    assert by["prod"].password_due() and not by["prod"].key_due()
    assert "checking" not in capsys.readouterr().out  # manager prints stay captured


def test_snapshot_cache_masks_key_ids(tmp_path):
    path = tmp_path / "s.json"
    snap = StatusSnapshot("2026-11-29T10:00:00", [
        ProfileStatus("prod", "file", True, 100, "AWS IAM", 20, "AKIAABCDEFGHIJKL")], True)
    save_snapshot(snap, path)

    raw = path.read_text()
    assert "AKIAABCDEFGHIJKL" not in raw
    assert json.loads(raw)["profiles"][0]["access_key_id"] == "AKIA…IJKL"
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    loaded = load_snapshot(path)
    assert loaded is not None and loaded.profiles[0].password_age == 100


def test_load_snapshot_tolerates_garbage(tmp_path):
    path = tmp_path / "s.json"
    path.write_text("{not json")
    assert load_snapshot(path) is None
    assert load_snapshot(tmp_path / "missing.json") is None


QUARTERLY = [{"Month": m, "Day": 1, "Hour": 9, "Minute": 0} for m in (1, 4, 7, 10)]


@pytest.mark.parametrize(("now", "expected"), [
    (datetime(2026, 11, 29, 12, 0), datetime(2027, 1, 1, 9, 0)),
    (datetime(2026, 4, 1, 8, 59), datetime(2026, 4, 1, 9, 0)),
    (datetime(2026, 4, 1, 9, 0), datetime(2026, 7, 1, 9, 0)),
])
def test_next_fire_quarterly(now, expected):
    assert launchd.next_fire(QUARTERLY, now) == expected


def test_next_fire_weekday_and_wildcards():
    monday_9 = [{"Weekday": 1, "Hour": 9, "Minute": 30}]
    # 2026-11-29 is a Sunday
    assert launchd.next_fire(monday_9, datetime(2026, 11, 29, 10, 0)) == \
        datetime(2026, 11, 30, 9, 30)
    assert launchd.next_fire([{"Minute": 15}], datetime(2026, 11, 29, 10, 20)) == \
        datetime(2026, 11, 29, 11, 15)
    assert launchd.next_fire([], datetime(2026, 1, 1)) is None


def test_last_run_picks_newest_and_reads_outcome(tmp_path: Path):
    (tmp_path / "quarterly_update_20260701_090000.log").write_text("x\nSUCCESS: done\n")
    (tmp_path / "quarterly_update_20261001_090000.log").write_text("x\nERROR: op signed out\n")
    (tmp_path / "launchd.log").write_text("ignored")

    run = launchd.last_run(tmp_path)
    assert run is not None
    assert run.started == datetime(2026, 10, 1, 9, 0)
    assert run.outcome == "failed"
    assert launchd.last_run(tmp_path / "nope") is None


textual = pytest.importorskip("textual")


@pytest.mark.skipif(sys.platform != "darwin", reason="launchctl is macOS only")
def test_tui_loads_profiles_and_runs_batch_dry_run(cache, monkeypatch):
    asyncio.run(_tui_scenario(monkeypatch))


async def _tui_scenario(monkeypatch):
    from aws_credential_manager.ui.tui import CredentialTUI

    monkeypatch.setattr(launchd, "schedule_info", lambda: launchd.ScheduleInfo(
        installed=False, loaded=False, next_run=None, last_run=None))
    mgr = FakeManager()
    app = CredentialTUI(mgr)  # type: ignore[arg-type]
    async with app.run_test() as pilot:
        await app.workers.wait_for_complete()
        await pilot.pause()
        table = app.query_one("#profiles-table")
        assert table.row_count == 3
        assert str(table.get_cell("prod", "pw")) == "120d"

        app.query_one("#tabs").active = "tab-batch"
        await pilot.pause()
        await pilot.click("#batch-dry")
        await app.workers.wait_for_complete()
        await pilot.pause()

        assert mgr.calls == [("batch", "both", (), True)]
        log = "\n".join(str(line.text) for line in app.query_one("#output").lines)
        assert "batch both" in log

"""Read and toggle the quarterly-update Launch Agent installed by
setup_quarterly_automation.sh."""

from __future__ import annotations

import os
import plistlib
import re
import subprocess
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from ..utils.config import PROJECT_ROOT

LABEL = "com.resola.aws-credential-updater"
PLIST_PATH = Path(os.path.expanduser(f"~/Library/LaunchAgents/{LABEL}.plist"))
LOG_DIR = PROJECT_ROOT / "logs"
_RUN_LOG = re.compile(r"quarterly_update_(\d{8}_\d{6})\.log$")


@dataclass
class LastRun:
    started: datetime
    outcome: str          # 'success', 'failed', 'dry-run', 'test', 'unknown'
    log_path: Path


@dataclass
class ScheduleInfo:
    installed: bool
    loaded: bool
    next_run: datetime | None
    last_run: LastRun | None
    plist_path: Path = PLIST_PATH


def is_loaded(label: str = LABEL) -> bool:
    result = subprocess.run(["launchctl", "list", label], capture_output=True, text=True)
    return result.returncode == 0


def calendar_intervals(plist_path: Path = PLIST_PATH) -> list[dict[str, int]]:
    try:
        with open(plist_path, "rb") as f:
            data = plistlib.load(f)
    except (OSError, plistlib.InvalidFileException):
        return []
    intervals = data.get("StartCalendarInterval", [])
    if isinstance(intervals, dict):
        intervals = [intervals]
    return [i for i in intervals if isinstance(i, dict)]


def next_fire(intervals: list[dict[str, int]], now: datetime | None = None) -> datetime | None:
    """Earliest time after ``now`` matching any StartCalendarInterval entry.

    Missing keys are wildcards, as in launchd. Weekday uses launchd's
    numbering (0 and 7 are Sunday).
    """
    now = (now or datetime.now()).replace(second=0, microsecond=0)
    best: datetime | None = None
    for entry in intervals:
        day = now.replace(hour=0, minute=0)
        for _ in range(800):  # covers any yearly pattern
            if (entry.get("Month", day.month) == day.month
                    and entry.get("Day", day.day) == day.day
                    and ("Weekday" not in entry
                         or entry["Weekday"] % 7 == (day.isoweekday() % 7))):
                hours = [entry["Hour"]] if "Hour" in entry else range(24)
                minutes = [entry["Minute"]] if "Minute" in entry else range(60)
                hit = next((day.replace(hour=h, minute=m)
                            for h in hours for m in minutes
                            if day.replace(hour=h, minute=m) > now), None)
                if hit:
                    if best is None or hit < best:
                        best = hit
                    break
            day += timedelta(days=1)
    return best


def last_run(log_dir: Path = LOG_DIR) -> LastRun | None:
    runs = sorted((p for p in log_dir.glob("quarterly_update_*.log") if _RUN_LOG.search(p.name)),
                  key=lambda p: p.name)
    if not runs:
        return None
    path = runs[-1]
    started = datetime.strptime(_RUN_LOG.search(path.name).group(1), "%Y%m%d_%H%M%S")  # type: ignore[union-attr]
    try:
        text = path.read_text(errors="replace")
    except OSError:
        text = ""
    if "=== Test Mode ===" in text:
        outcome = "test"
    elif "=== Dry Run Mode ===" in text:
        outcome = "dry-run"
    elif "ERROR:" in text:
        outcome = "failed"
    elif "SUCCESS:" in text:
        outcome = "success"
    else:
        outcome = "unknown"
    return LastRun(started, outcome, path)


def schedule_info() -> ScheduleInfo:
    installed = PLIST_PATH.exists()
    return ScheduleInfo(
        installed=installed,
        loaded=installed and is_loaded(),
        next_run=next_fire(calendar_intervals()) if installed else None,
        last_run=last_run(),
    )


def set_loaded(load: bool) -> tuple[bool, str]:
    """Load or unload the agent. Returns (ok, launchctl output)."""
    if not PLIST_PATH.exists():
        return False, f"{PLIST_PATH} not installed; run ./setup_quarterly_automation.sh"
    verb = "load" if load else "unload"
    result = subprocess.run(["launchctl", verb, str(PLIST_PATH)],
                            capture_output=True, text=True)
    return result.returncode == 0, (result.stdout + result.stderr).strip()

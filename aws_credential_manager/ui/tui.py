"""Terminal UI: profile ages, single-profile and batch rotation, schedule control.

Run with ``python3 aws_credential_updater.py tui`` (needs the ``ui`` extra).
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from datetime import datetime

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Label,
    RadioButton,
    RadioSet,
    RichLog,
    SelectionList,
    Static,
    TabbedContent,
    TabPane,
)

from ..core.credential_manager import CredentialManager
from ..core.status import (
    ProfileStatus,
    capture_output,
    collect_status,
    list_profiles,
    load_snapshot,
    probe_profile,
)
from ..integrations import launchd
from ..utils.config import DEFAULT_ACCESS_KEY_MAX_AGE, DEFAULT_PASSWORD_MAX_AGE, PROJECT_ROOT

WARN_WINDOW = 14  # days before the limit when an age turns yellow


def age_cell(age: int | None, max_age: int) -> Text:
    if age is None:
        return Text("?", style="dim")
    style = "bold red" if age >= max_age else "yellow" if age >= max_age - WARN_WINDOW else "green"
    return Text(f"{age}d", style=style)


def short_note(error: str, profile: str, width: int = 30) -> str:
    """One-glance version of a probe error; the table must not scroll sideways."""
    note = error.replace(f" for {profile}", "").lstrip("✗⚠️ ").strip()
    note = note.split(": Command [", 1)[0]          # drop the echoed aws argv
    note = note.replace("Failed to get access key info", "key lookup failed")
    return note if len(note) <= width else note[: width - 1] + "…"


class Confirm(ModalScreen[bool]):
    """Yes/no dialog for anything that changes credentials."""

    BINDINGS = [Binding("escape", "dismiss(False)", "Cancel")]

    def __init__(self, title: str, detail: str, confirm_label: str = "Run"):
        super().__init__()
        self.title_text, self.detail, self.confirm_label = title, detail, confirm_label

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Label(self.title_text, id="dialog-title")
            yield Static(self.detail, id="dialog-detail")
            with Horizontal(id="dialog-buttons"):
                yield Button("Cancel", id="no")
                yield Button(self.confirm_label, variant="error", id="yes")

    def on_mount(self) -> None:
        self.query_one("#no", Button).focus()

    @on(Button.Pressed)
    def answer(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "yes")


class LineSink:
    """Collects print() fragments and hands complete lines to the UI thread."""

    def __init__(self, emit: Callable[[str], object]):
        self.emit, self.buf = emit, ""

    def __call__(self, s: str) -> None:
        self.buf += s
        *lines, self.buf = self.buf.split("\n")
        for line in lines:
            self.emit(line)

    def flush(self) -> None:
        if self.buf:
            self.emit(self.buf)
            self.buf = ""


class CredentialTUI(App[None]):
    TITLE = "AWS Credential Manager"
    CSS = """
    #tabs { height: 1fr; }
    #tabs ContentSwitcher, #tabs TabPane { height: 1fr; }
    TabPane { padding: 0 1; }
    #output { height: 30%; min-height: 5; border: round $primary; }
    #batch-left { overflow-y: auto; }
    #profiles-table { height: 1fr; }
    #batch-body { height: 1fr; }
    #batch-left { width: 32; padding: 0 1; }
    #exclude { height: 1fr; border: round $secondary; }
    .buttons { height: auto; padding: 1 0 0 0; }
    .buttons Button { margin-right: 2; }
    #schedule-info { padding: 1 2; height: auto; }
    Confirm { align: center middle; }
    #dialog { width: 72; height: auto; padding: 1 2; border: thick $error; background: $surface; }
    #dialog-title { text-style: bold; padding-bottom: 1; }
    #dialog-buttons { height: auto; align: right middle; padding-top: 1; }
    #dialog-buttons Button { margin-left: 2; }
    """
    BINDINGS = [
        Binding("r", "refresh", "Refresh ages"),
        Binding("d", "dry_run", "Dry-run selected"),
        Binding("p", "rotate_password", "Rotate password"),
        Binding("k", "rotate_key", "Rotate access key"),
        Binding("c", "clear_log", "Clear log"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(self, mgr: CredentialManager,
                 password_max_age: int = DEFAULT_PASSWORD_MAX_AGE,
                 key_max_age: int = DEFAULT_ACCESS_KEY_MAX_AGE):
        super().__init__()
        self.mgr = mgr
        self.password_max_age = password_max_age
        self.key_max_age = key_max_age
        self.profiles: dict[str, ProfileStatus] = {}
        self.busy = False

    # ---------- layout ----------

    def compose(self) -> ComposeResult:
        yield Header()
        with TabbedContent(id="tabs"):
            with TabPane("Profiles", id="tab-profiles"):
                yield DataTable(id="profiles-table", cursor_type="row", zebra_stripes=True)
            with TabPane("Batch", id="tab-batch"), Horizontal(id="batch-body"):
                with Vertical(id="batch-left"):
                    yield Label("Operation")
                    with RadioSet(id="batch-op"):
                        yield RadioButton("Password", id="op-password")
                        yield RadioButton("Access key", id="op-access-key")
                        yield RadioButton("Both", id="op-both", value=True)
                    with Horizontal(classes="buttons"):
                        yield Button("Dry run", id="batch-dry")
                        yield Button("Run", variant="error", id="batch-run")
                yield SelectionList[str](id="exclude")
            with TabPane("Schedule", id="tab-schedule"):
                yield Static(id="schedule-info")
                with Horizontal(classes="buttons"):
                    yield Button("Load agent", id="sched-load")
                    yield Button("Unload agent", id="sched-unload")
                    yield Button("Show last log", id="sched-log")
                    yield Button("Quarterly dry run", id="sched-dry")
                    yield Button("Run quarterly now", variant="error", id="sched-run")
        yield RichLog(id="output", wrap=True, markup=False, highlight=False)
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#profiles-table", DataTable)
        table.add_column("Profile", key="name")
        table.add_column("Keys in", key="source")
        table.add_column("Mapped", key="mapped")
        table.add_column(f"Password (≤{self.password_max_age}d)", key="pw")
        table.add_column(f"Access key (≤{self.key_max_age}d)", key="key")
        table.add_column("Key ID", key="key_id")
        table.add_column("Notes", key="notes")
        self.query_one("#exclude", SelectionList).border_title = "Exclude profiles"
        self.query_one("#output", RichLog).border_title = "Output"

        cached = load_snapshot()
        cached_by_name = {p.name: p for p in cached.profiles} if cached else {}
        for p in list_profiles(self.mgr):
            old = cached_by_name.get(p.name)
            if old:  # show last known ages until the live refresh lands
                p.password_age, p.key_age, p.access_key_id = (
                    old.password_age, old.key_age, None)
            self.profiles[p.name] = p
            table.add_row(*self._cells(p), key=p.name)
        self.query_one("#exclude", SelectionList).add_options(
            [(f"{n}{'' if p.mapped else '  (unmapped, auto-skipped)'}", n)
             for n, p in self.profiles.items()])
        if cached:
            self.log_line(f"Showing cached ages from {cached.taken_at}; refreshing…")
        self.refresh_schedule()
        self.action_refresh()

    def _cells(self, p: ProfileStatus) -> list[object]:
        notes = Text(short_note(p.errors[0], p.name), style="red") if p.errors else Text("")
        return [
            Text(p.name, style="bold" if p.mapped else "dim"),
            "1Password" if p.source == "1password" else "file",
            Text("yes", style="green") if p.mapped else Text("no", style="dim"),
            age_cell(p.password_age, self.password_max_age),
            age_cell(p.key_age, self.key_max_age),
            p.masked_key_id,
            notes,
        ]

    def _update_row(self, p: ProfileStatus) -> None:
        table = self.query_one("#profiles-table", DataTable)
        for col, value in zip(("name", "source", "mapped", "pw", "key", "key_id", "notes"),
                              self._cells(p), strict=True):
            table.update_cell(p.name, col, value, update_width=True)

    # ---------- helpers ----------

    def log_line(self, line: str) -> None:
        self.query_one("#output", RichLog).write(line)

    def selected_profile(self) -> ProfileStatus | None:
        table = self.query_one("#profiles-table", DataTable)
        if table.row_count == 0:
            return None
        key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
        return self.profiles.get(str(key))

    def confirm(self, title: str, detail: str, then: Callable[[], object],
                label: str = "Run") -> None:
        def done(ok: bool | None) -> None:
            if ok:
                then()
        self.push_screen(Confirm(title, detail, label), done)

    @work(thread=True)
    def run_op(self, title: str, fn: Callable[[], object],
               needs_vault: bool = True, refresh_after: tuple[str, ...] = ()) -> None:
        """Run a manager call off the UI thread, streaming its prints to the log."""
        if self.busy:
            self.call_from_thread(self.notify, "Another operation is running", severity="warning")
            return
        self.busy = True
        sink = LineSink(lambda line: self.call_from_thread(self.log_line, line))
        self.call_from_thread(self.log_line, f"── {title} · {datetime.now():%H:%M:%S} ──")
        ok: object = False
        try:
            with capture_output(sink):
                if needs_vault and not self.mgr.check_op_session():
                    print(f"✗ {self.mgr.op.display_name} session is not active "
                          "— sign in and retry")
                else:
                    ok = fn()
        except Exception as e:
            sink(f"✗ {e}\n")
        finally:
            sink.flush()
            self.busy = False
        self.call_from_thread(self.notify, f"{title}: {'done' if ok else 'failed'}",
                              severity="information" if ok else "error")
        for name in refresh_after:
            self.refresh_one(name)
        self.refresh_schedule()

    # ---------- profile actions ----------

    @work(thread=True, exclusive=True, group="refresh")
    def action_refresh(self) -> None:
        self.call_from_thread(self.notify, "Checking ages in AWS…", timeout=3)

        def landed(p: ProfileStatus) -> None:
            self.profiles[p.name] = p
            self.call_from_thread(self._update_row, p)

        snap = collect_status(self.mgr, on_profile=landed)
        due = snap.due(self.password_max_age, self.key_max_age)
        msg = (f"{len(due)} profile(s) due for rotation" if due else "Nothing due")
        if not snap.vault_ok:
            msg += f" · {self.mgr.op.display_name} not signed in"
        self.call_from_thread(self.log_line, f"Ages refreshed {datetime.now():%H:%M:%S} · {msg}")
        self.call_from_thread(self.notify, msg)

    @work(thread=True, group="probe")
    def refresh_one(self, name: str) -> None:
        p = self.profiles.get(name)
        if p:
            p.errors.clear()
            self.call_from_thread(self._update_row, probe_profile(self.mgr, p))

    def action_dry_run(self) -> None:
        p = self.selected_profile()
        if not p:
            return
        self.run_op(f"Dry run · {p.name}",
                    lambda: self.mgr.batch_update("both", [n for n in self.profiles
                                                           if n != p.name], dry_run=True))

    def action_rotate_password(self) -> None:
        p = self.selected_profile()
        if not p:
            return
        self.confirm(
            f"Rotate console password for {p.name}?",
            "Generates a new password, changes it in IAM, then stores it in "
            f"{self.mgr.op.display_name}. Current age: "
            f"{p.password_age if p.password_age is not None else '?'} days.",
            lambda: self.run_op(f"Rotate password · {p.name}",
                                lambda: self.mgr.passwords.update_profile(p.name),
                                refresh_after=(p.name,)),
            "Rotate",
        )

    def action_rotate_key(self) -> None:
        p = self.selected_profile()
        if not p:
            return
        where = "1Password" if p.source == "1password" else "~/.aws/credentials (backed up first)"
        self.confirm(
            f"Rotate access key for {p.name}?",
            f"Creates a new key, verifies it, writes it to {where}, then deletes the "
            f"old key {p.masked_key_id or ''}. Current age: "
            f"{p.key_age if p.key_age is not None else '?'} days.",
            lambda: self.run_op(f"Rotate access key · {p.name}",
                                lambda: self.mgr.access_keys.refresh_key(p.name),
                                refresh_after=(p.name,)),
            "Rotate",
        )

    def action_clear_log(self) -> None:
        self.query_one("#output", RichLog).clear()

    # ---------- batch ----------

    def _batch_args(self) -> tuple[str, list[str]]:
        pressed = self.query_one("#batch-op", RadioSet).pressed_button
        op = (pressed.id or "op-both").removeprefix("op-") if pressed else "both"
        excluded = list(self.query_one("#exclude", SelectionList).selected)
        return op, excluded

    @on(Button.Pressed, "#batch-dry")
    def batch_dry(self) -> None:
        op, excluded = self._batch_args()
        self.run_op(f"Batch dry run · {op}",
                    lambda: self.mgr.batch_update(op, excluded, dry_run=True))

    @on(Button.Pressed, "#batch-run")
    def batch_run(self) -> None:
        op, excluded = self._batch_args()
        targets = [n for n, p in self.profiles.items() if p.mapped and n not in excluded]
        self.confirm(
            f"Run batch '{op}' on {len(targets)} profile(s)?",
            ", ".join(targets) or "(none)",
            lambda: self.run_op(f"Batch · {op}",
                                lambda: self.mgr.batch_update(op, excluded),
                                refresh_after=tuple(targets)),
        )

    # ---------- schedule ----------

    @work(thread=True, group="schedule")
    def refresh_schedule(self) -> None:
        info = launchd.schedule_info()
        t = Text()
        t.append("Launch agent   ")
        if not info.installed:
            t.append("not installed", style="yellow")
            t.append("  — run ./setup_quarterly_automation.sh\n")
        else:
            t.append("loaded\n" if info.loaded else "installed but not loaded\n",
                     style="green" if info.loaded else "yellow")
        t.append("Next run       ")
        if info.next_run and info.loaded:
            days = (info.next_run.date() - datetime.now().date()).days
            t.append(f"{info.next_run:%a %Y-%m-%d %H:%M}  (in {days} days)\n")
        else:
            t.append("—\n", style="dim")
        t.append("Last run       ")
        if info.last_run:
            style = {"success": "green", "failed": "bold red"}.get(info.last_run.outcome, "")
            t.append(f"{info.last_run.started:%Y-%m-%d %H:%M}  ")
            t.append(info.last_run.outcome, style=style)
            t.append(f"\n               {info.last_run.log_path}\n", style="dim")
        else:
            t.append("none found in logs/\n", style="dim")
        t.append(f"Policy         password ≤{self.password_max_age}d · "
                 f"access key ≤{self.key_max_age}d")
        self.call_from_thread(self.query_one("#schedule-info", Static).update, t)

    @on(Button.Pressed, "#sched-load")
    def sched_load(self) -> None:
        self._toggle_agent(True)

    @on(Button.Pressed, "#sched-unload")
    def sched_unload(self) -> None:
        self.confirm("Unload the quarterly agent?",
                     "Scheduled rotation stops until you load it again.",
                     lambda: self._toggle_agent(False), "Unload")

    @work(thread=True)
    def _toggle_agent(self, load: bool) -> None:
        ok, out = launchd.set_loaded(load)
        self.call_from_thread(self.log_line, out or ("loaded" if load else "unloaded"))
        self.call_from_thread(self.notify, "Done" if ok else "launchctl failed",
                              severity="information" if ok else "error")
        self.refresh_schedule()

    @on(Button.Pressed, "#sched-log")
    def sched_log(self) -> None:
        run = launchd.last_run()
        if not run:
            self.notify("No quarterly run logs yet", severity="warning")
            return
        self.log_line(f"── {run.log_path.name} (last 40 lines) ──")
        for line in run.log_path.read_text(errors="replace").splitlines()[-40:]:
            self.log_line(line)

    @on(Button.Pressed, "#sched-dry")
    def sched_dry(self) -> None:
        self.run_op("Quarterly dry run", lambda: self.mgr.quarterly_update(
            self.password_max_age, self.key_max_age, dry_run=True))

    @on(Button.Pressed, "#sched-run")
    def sched_run(self) -> None:
        self.confirm(
            "Run the quarterly update now?",
            "Same as the scheduled job: runs aws_quarterly_update.sh, rotating every "
            f"password ≥{self.password_max_age}d and access key ≥{self.key_max_age}d, "
            "and writes a log to logs/.",
            self._run_quarterly_script,
        )

    def _run_quarterly_script(self) -> None:
        script = PROJECT_ROOT / "aws_quarterly_update.sh"

        def run() -> bool:
            proc = subprocess.Popen([str(script)], cwd=PROJECT_ROOT, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            assert proc.stdout is not None
            for line in proc.stdout:
                print(line, end="")
            return proc.wait() == 0

        self.run_op("Quarterly update", run, needs_vault=False,
                    refresh_after=tuple(self.profiles))


def run_tui(mgr: CredentialManager, password_max_age: int = DEFAULT_PASSWORD_MAX_AGE,
            key_max_age: int = DEFAULT_ACCESS_KEY_MAX_AGE) -> int:
    CredentialTUI(mgr, password_max_age, key_max_age).run()
    return 0

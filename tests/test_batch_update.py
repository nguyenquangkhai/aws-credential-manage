"""Tests for batch credential maintenance."""

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from aws_credential_manager.core.credential_manager import CredentialManager

ALL_MAPPED = object()


class FakeConfig:
    def __init__(self, names, mapped=ALL_MAPPED):
        self._profiles = [{"name": name} for name in names]
        if mapped is ALL_MAPPED:
            mapped = names
        self._mappings = None if mapped is None else {name: {} for name in mapped}

    def get_aws_profiles(self):
        return self._profiles

    def load_profile_mappings(self):
        return self._mappings


class FakeOperationManager:
    def __init__(self, result=True):
        self.result = result
        self.calls = []

    def update_profile(self, profile_name, dry_run=False):
        self.calls.append((profile_name, dry_run))
        return self.result

    def refresh_key(self, profile_name, dry_run=False):
        self.calls.append((profile_name, dry_run))
        return self.result


def make_manager(names=("profile-one", "profile-two"), mapped=ALL_MAPPED):
    manager = CredentialManager.__new__(CredentialManager)
    manager.config = FakeConfig(names, mapped)
    manager.passwords = SimpleNamespace()
    manager.access_keys = SimpleNamespace()
    return manager


def test_password_filters_exclusions_in_config_order(capsys):
    manager = make_manager(("profile-one", "profile-two", "profile-three"))
    password = FakeOperationManager()
    manager.passwords.update_profile = password.update_profile

    assert manager.batch_update("password", ["profile-two"]) is True
    assert password.calls == [
        ("profile-one", False),
        ("profile-three", False),
    ]
    assert "2/2" in capsys.readouterr().out


def test_access_key_forwards_dry_run():
    manager = make_manager()
    access_keys = FakeOperationManager()
    manager.access_keys.refresh_key = access_keys.refresh_key

    assert manager.batch_update("access-key", [], dry_run=True) is True
    assert access_keys.calls == [
        ("profile-one", True),
        ("profile-two", True),
    ]


def test_both_runs_password_before_access_key_per_profile():
    manager = make_manager()
    events = []
    manager.passwords.update_profile = lambda name, dry_run=False: (
        events.append(("password", name)) or True
    )
    manager.access_keys.refresh_key = lambda name, dry_run=False: (
        events.append(("access-key", name)) or True
    )

    assert manager.batch_update("both") is True
    assert events == [
        ("password", "profile-one"),
        ("access-key", "profile-one"),
        ("password", "profile-two"),
        ("access-key", "profile-two"),
    ]


def test_both_skips_access_key_after_password_failure_and_continues():
    manager = make_manager()
    password_calls = []
    access_key_calls = []
    manager.passwords.update_profile = lambda name, dry_run=False: (
        password_calls.append(name) or name == "profile-two"
    )
    manager.access_keys.refresh_key = lambda name, dry_run=False: (
        access_key_calls.append(name) or True
    )

    assert manager.batch_update("both") is False
    assert password_calls == ["profile-one", "profile-two"]
    assert access_key_calls == ["profile-two"]


def test_rejects_unknown_exclusion():
    assert make_manager().batch_update("password", ["missing-profile"]) is False


def test_rejects_excluding_every_profile():
    manager = make_manager()
    assert manager.batch_update("password", ["profile-one", "profile-two"]) is False


def test_continues_after_failure_and_returns_false():
    manager = make_manager()
    calls = []
    manager.passwords.update_profile = lambda name, dry_run=False: (
        calls.append(name) or name == "profile-two"
    )

    assert manager.batch_update("password") is False
    assert calls == ["profile-one", "profile-two"]


def test_skips_profiles_with_no_onepassword_mapping(capsys):
    manager = make_manager(
        ("default", "profile-one", "profile-two"),
        mapped=("profile-one", "profile-two"),
    )
    password = FakeOperationManager()
    manager.passwords.update_profile = password.update_profile

    assert manager.batch_update("password") is True
    assert password.calls == [
        ("profile-one", False),
        ("profile-two", False),
    ]
    out = capsys.readouterr().out
    assert "default" in out
    assert "2 profile(s)" in out


def test_unmapped_profiles_are_skipped_for_access_keys():
    """An unmapped alias must never reach access-key refresh, which deletes keys."""
    manager = make_manager(("default", "profile-one"), mapped=("profile-one",))
    access_keys = FakeOperationManager()
    manager.access_keys.refresh_key = access_keys.refresh_key

    assert manager.batch_update("access-key") is True
    assert access_keys.calls == [("profile-one", False)]


def test_skipped_profiles_do_not_count_as_failures(capsys):
    manager = make_manager(("default", "profile-one"), mapped=("profile-one",))
    manager.passwords.update_profile = lambda name, dry_run=False: True

    assert manager.batch_update("password") is True
    assert "1/1" in capsys.readouterr().out


def test_aborts_when_mapping_file_is_unavailable():
    manager = make_manager(("profile-one",), mapped=None)
    calls = []
    manager.passwords.update_profile = lambda name, dry_run=False: (
        calls.append(name) or True
    )

    assert manager.batch_update("password") is False
    assert calls == []


def test_aborts_when_no_profile_is_mapped():
    manager = make_manager(("default",), mapped=())
    assert manager.batch_update("password") is False


def test_exclusion_still_validates_against_unmapped_profiles():
    """`--exclude default` must stay valid even though default is auto-skipped."""
    manager = make_manager(
        ("default", "profile-one"),
        mapped=("profile-one",),
    )
    manager.passwords.update_profile = lambda name, dry_run=False: True

    assert manager.batch_update("password", ["default"]) is True


def test_cli_batch_update_dispatches_operation(monkeypatch):
    import importlib

    calls = []

    class FakeManager:
        def __init__(self, credentials_path, vault, vault_type, op_account=None):
            pass

        def check_op_session(self):
            return True

        def batch_update(self, operation, excluded_profiles, dry_run, included_profiles=None):
            calls.append((operation, excluded_profiles, dry_run, included_profiles))
            return True

    cli_main = importlib.import_module("aws_credential_manager.cli.main")
    monkeypatch.setattr(cli_main, "CredentialManager", FakeManager)

    assert cli_main.main([
        "--dry-run", "batch-update", "access-key",
        "--exclude", "profile-one",
        "--exclude", "profile-two",
        "--profile", "profile-three",
        "--profile", "profile-four",
    ]) == 0
    assert calls == [
        ("access-key", ["profile-one", "profile-two"], True, ["profile-three", "profile-four"]),
    ]


def test_cli_batch_update_returns_nonzero_when_batch_fails(monkeypatch):
    import importlib

    class FakeManager:
        def __init__(self, credentials_path, vault, vault_type, op_account=None):
            pass

        def check_op_session(self):
            return True

        def batch_update(self, operation, excluded_profiles, dry_run, included_profiles=None):
            return False

    cli_main = importlib.import_module("aws_credential_manager.cli.main")
    monkeypatch.setattr(cli_main, "CredentialManager", FakeManager)

    assert cli_main.main(["batch-update", "password"]) == 1


@pytest.mark.parametrize("operation", ["password", "access-key", "both"])
@pytest.mark.parametrize("dry_run", [False, True])
def test_only_selected_profiles_run_once_in_config_order(operation, dry_run):
    manager = make_manager(("profile-one", "profile-two", "profile-three"))
    events = []
    manager.passwords.update_profile = lambda name, dry_run=False: (
        events.append(("password", name, dry_run)) or True
    )
    manager.access_keys.refresh_key = lambda name, dry_run=False: (
        events.append(("access-key", name, dry_run)) or True
    )

    assert manager.batch_update(
        operation, dry_run=dry_run,
        included_profiles=["profile-three", "profile-one", "profile-three"],
    ) is True
    operations = ["password", "access-key"] if operation == "both" else [operation]
    assert events == [
        (op, name, dry_run)
        for name in ("profile-one", "profile-three") for op in operations
    ]


def test_exclusion_wins_over_explicit_selection():
    manager = make_manager(("profile-one", "profile-two", "profile-three"))
    password = FakeOperationManager()
    manager.passwords.update_profile = password.update_profile

    assert manager.batch_update(
        "password", ["profile-two"], included_profiles=["profile-one", "profile-two"],
    ) is True
    assert password.calls == [("profile-one", False)]


@pytest.mark.parametrize("included, excluded", [
    (["profile-one", "missing"], []),
    (["profile-one", "missing"], ["missing"]),
    (["profile-one"], ["profile-one"]),
    ([], []),
])
def test_invalid_or_empty_selection_never_rotates(included, excluded):
    manager = make_manager()
    password = FakeOperationManager()
    access_keys = FakeOperationManager()
    manager.passwords.update_profile = password.update_profile
    manager.access_keys.refresh_key = access_keys.refresh_key

    assert manager.batch_update("both", excluded, included_profiles=included) is False
    assert password.calls == []
    assert access_keys.calls == []


def test_selected_unmapped_profile_keeps_mapping_safeguard(capsys):
    manager = make_manager(("default", "profile-one", "profile-two"), mapped=("profile-one",))
    password = FakeOperationManager()
    manager.passwords.update_profile = password.update_profile

    assert manager.batch_update("password", included_profiles=["default", "profile-one"]) is True
    assert password.calls == [("profile-one", False)]
    assert "Skipped (no vault mapping): default" in capsys.readouterr().out
    assert manager.batch_update("password", included_profiles=["default"]) is False


def test_selected_migrated_profile_needs_no_mapping_file():
    manager = make_manager(mapped=None)
    manager.config._profiles[1]["source"] = "1password"
    access_keys = FakeOperationManager()
    manager.access_keys.refresh_key = access_keys.refresh_key

    assert manager.batch_update("access-key", included_profiles=["profile-two"]) is True
    assert access_keys.calls == [("profile-two", False)]


@pytest.mark.parametrize("operation", ["password", "access-key", "both"])
def test_shell_forwards_selection_exclusions_dry_run_and_exit_code(tmp_path, operation):
    shim = tmp_path / "python3"
    shim.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\nprint(json.dumps(sys.argv[1:]))\nsys.exit(7)\n"
    )
    shim.chmod(0o755)
    script = Path(__file__).resolve().parents[1] / "batch_credentials.sh"
    result = subprocess.run(
        ["bash", str(script), operation, "--profile", "profile one", "--profile", "profile-two",
         "--exclude", "profile-two", "--dry-run"],
        env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"},
        capture_output=True, text=True,
    )
    assert result.returncode == 7
    assert json.loads(result.stdout) == [
        str(script.parent / "aws_credential_updater.py"), "--dry-run", "batch-update", operation,
        "--profile", "profile one", "--profile", "profile-two", "--exclude", "profile-two",
    ]


@pytest.mark.parametrize("args", [["--profile"], ["--profile", ""], ["--profile", "--dry-run"]])
def test_shell_rejects_missing_profile_name(args):
    script = Path(__file__).resolve().parents[1] / "batch_credentials.sh"
    result = subprocess.run(
        ["bash", str(script), "both", *args], capture_output=True, text=True,
    )
    assert result.returncode == 2
    assert "--profile requires a profile name" in result.stderr

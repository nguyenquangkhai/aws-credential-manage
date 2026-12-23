"""Tests for keeping access keys in 1Password instead of ~/.aws/credentials."""

import configparser
import os
import stat
import textwrap
from pathlib import Path

import pytest

from aws_credential_manager.core.credential_manager import CredentialManager
from aws_credential_manager.integrations.onepassword import OnePasswordClient
from aws_credential_manager.utils.config import (
    ConfigManager,
    build_creds_helper_command,
    parse_creds_helper_command,
)
from tests.conftest import FakeCompletedProcess


class FakeOnePassword(OnePasswordClient):
    """In-memory stand-in for the 1Password client."""

    def __init__(self, items: dict[str, dict] | None = None):
        self.vault_name = "AWS"
        self.items = items or {}

    def get_item(self, ref: str) -> dict | None:
        for item in self.items.values():
            if ref in (item['id'], item['title']):
                return item
        return None

    def create_item(self, title: str) -> dict:
        item = {'id': f"id-{title}", 'title': title, 'fields': []}
        self.items[item['id']] = item
        return item

    def set_access_key(self, item_id, access_key_id, secret, **extra):
        fields = {'aws_access_key_id': access_key_id, 'aws_secret_access_key': secret, **extra}
        self.items[item_id]['fields'] = [{'label': k, 'value': v} for k, v in fields.items()]

    def get_access_key(self, item_id):
        values = {f['label']: f['value'] for f in self.items[item_id]['fields']}
        return values.get('aws_access_key_id'), values.get('aws_secret_access_key')


@pytest.fixture
def aws_dir(tmp_path: Path) -> Path:
    (tmp_path / "credentials").write_text(textwrap.dedent("""
        [default]
        aws_access_key_id = AKIADEFAULT
        aws_secret_access_key = secretdefault

        [dev]
        aws_access_key_id = AKIADEV
        aws_secret_access_key = secretdev
    """).strip())
    (tmp_path / "config").write_text(textwrap.dedent("""
        [default]
        region = ap-northeast-1

        [profile dev]
        region = ap-northeast-1
    """).strip())
    return tmp_path


def make_manager(aws_dir: Path, op: FakeOnePassword, monkeypatch, sts_ok=lambda name: True):
    mgr = CredentialManager(
        str(aws_dir / "credentials"), "AWS",
        op_account="acct.1password.com", aws_config_path=str(aws_dir / "config"),
    )
    mgr.op = op  # type: ignore[assignment]
    mgr.passwords.op = op  # type: ignore[assignment]
    monkeypatch.setattr(mgr.passwords, 'get_item_title', lambda name: name)
    monkeypatch.setattr(CredentialManager, '_sts_check', staticmethod(sts_ok))
    return mgr


def read_ini(path: Path) -> configparser.ConfigParser:
    cfg = configparser.ConfigParser(interpolation=None)
    cfg.read(path)
    return cfg


class TestCredsHelperCommand:
    def test_round_trip(self):
        cmd = build_creds_helper_command("/home/me/bin/aws-op-creds", "My Vault", "abc", "acct")
        assert parse_creds_helper_command(cmd) == {
            'vault': 'My Vault', 'item_id': 'abc', 'account': 'acct'
        }

    def test_ignores_other_credential_processes(self):
        assert parse_creds_helper_command("aws-vault export --format=json dev") is None


class TestMigrateTo1Password:
    def test_moves_every_profile_out_of_the_credentials_file(self, aws_dir, monkeypatch):
        op = FakeOnePassword({'id-dev': {'id': 'id-dev', 'title': 'dev', 'fields': []}})
        mgr = make_manager(aws_dir, op, monkeypatch)

        assert mgr.migrate_to_1password(helper_path=str(aws_dir / "aws-op-creds"))

        assert not (aws_dir / "credentials").exists()
        assert op.get_access_key('id-dev') == ('AKIADEV', 'secretdev')
        assert op.get_access_key('id-default') == ('AKIADEFAULT', 'secretdefault')

        cfg = read_ini(aws_dir / "config")
        assert parse_creds_helper_command(cfg.get('profile dev', 'credential_process')) == {
            'vault': 'AWS', 'item_id': 'id-dev', 'account': 'acct.1password.com'
        }
        assert cfg.get('profile dev', 'region') == 'ap-northeast-1'
        assert cfg.has_option('default', 'credential_process')
        assert stat.S_IMODE(os.stat(aws_dir / "config").st_mode) == 0o600

    def test_profiles_then_list_from_1password(self, aws_dir, monkeypatch):
        mgr = make_manager(aws_dir, FakeOnePassword(), monkeypatch)
        mgr.migrate_to_1password(helper_path=str(aws_dir / "aws-op-creds"))

        profiles = ConfigManager(
            str(aws_dir / "credentials"), "AWS", str(aws_dir / "config")
        ).get_aws_profiles()
        assert {(p['name'], p['source']) for p in profiles} == {
            ('default', '1password'), ('dev', '1password')
        }

    def test_failed_sts_check_puts_the_profile_back(self, aws_dir, monkeypatch):
        mgr = make_manager(aws_dir, FakeOnePassword(), monkeypatch,
                           sts_ok=lambda name: name != 'dev')

        assert not mgr.migrate_to_1password(helper_path=str(aws_dir / "aws-op-creds"))

        creds = read_ini(aws_dir / "credentials")
        assert creds.sections() == ['dev']
        assert creds.get('dev', 'aws_secret_access_key') == 'secretdev'
        assert not read_ini(aws_dir / "config").has_option('profile dev', 'credential_process')

    def test_mismatched_read_back_leaves_profile_untouched(self, aws_dir, monkeypatch):
        op = FakeOnePassword()
        monkeypatch.setattr(op, 'get_access_key', lambda item_id: ('AKIADEV', 'wrong'))
        mgr = make_manager(aws_dir, op, monkeypatch)

        assert not mgr.migrate_to_1password('dev', helper_path=str(aws_dir / "aws-op-creds"))

        assert 'dev' in read_ini(aws_dir / "credentials").sections()
        assert not read_ini(aws_dir / "config").has_option('profile dev', 'credential_process')

    def test_installed_helper_has_op_path_baked_in(self, aws_dir, monkeypatch):
        monkeypatch.setattr('shutil.which', lambda name: '/opt/bin/op')
        mgr = make_manager(aws_dir, FakeOnePassword(), monkeypatch)
        helper = aws_dir / "aws-op-creds"

        mgr.migrate_to_1password('dev', helper_path=str(helper))

        assert 'OP="${OP_BIN:-/opt/bin/op}"' in helper.read_text()


class TestSetFields:
    def test_edits_with_assignments_never_a_template(self, monkeypatch):
        """A JSON template edit wipes passkeys, so only assignments are allowed."""
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append((cmd, kwargs))
            return FakeCompletedProcess()

        monkeypatch.setattr(
            "aws_credential_manager.integrations.onepassword.subprocess.run", fake_run
        )
        OnePasswordClient("AWS", "acct").set_access_key('x', 'AKIANEW', 'topsecret')

        op_calls = [c for c in calls if c[0][0] == 'op']
        assert len(op_calls) == 1
        cmd, kwargs = op_calls[0]
        assert cmd[:4] == ['op', 'item', 'edit', 'x']
        assert 'input' not in kwargs
        assert '--template' not in ' '.join(cmd)
        assert 'aws_access_key_id[text]=AKIANEW' in cmd
        assert 'aws_secret_access_key[password]=topsecret' in cmd


class TestItemLookup:
    def test_migrated_profile_uses_item_id_without_mapping(self, aws_dir, monkeypatch):
        (aws_dir / "config").write_text(
            "[profile dev]\ncredential_process = /x/aws-op-creds AWS item123 acct\n"
        )
        mgr = CredentialManager(
            str(aws_dir / "credentials"), "AWS",
            op_account=None, aws_config_path=str(aws_dir / "config"),
        )
        monkeypatch.setenv("PROFILE_MAPPING_FILE", str(aws_dir / "missing.json"))

        assert mgr.passwords.get_item_title('dev') == 'item123'
        assert mgr.passwords.get_item_title('not-migrated') == 'not-migrated'

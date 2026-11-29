"""Main orchestrator for AWS credential management."""

import configparser
import json
import os
import shutil
import subprocess
from datetime import datetime

from ..integrations.aws_client import AWSClient
from ..integrations.onepassword import OnePasswordClient
from ..utils.config import (
    DEFAULT_ACCESS_KEY_MAX_AGE,
    DEFAULT_CREDS_HELPER_PATH,
    DEFAULT_OP_ACCOUNT,
    DEFAULT_PASSWORD_MAX_AGE,
    DEFAULT_VAULT,
    PROJECT_ROOT,
    ConfigManager,
    build_creds_helper_command,
    profile_to_config_section,
)
from .access_key_manager import AccessKeyManager
from .password_manager import PasswordManager


class CredentialManager:
    """Top-level orchestrator for all credential operations."""

    def __init__(self, credentials_path: str | None = None, vault_name: str = DEFAULT_VAULT,
                 op_account: str | None = DEFAULT_OP_ACCOUNT,
                 aws_config_path: str | None = None):
        self.config = ConfigManager(credentials_path, vault_name, aws_config_path)
        self.aws = AWSClient()
        self.op_account = op_account
        self.op = OnePasswordClient(vault_name, op_account)
        self.passwords = PasswordManager(self.aws, self.op, self.config)
        self.access_keys = AccessKeyManager(self.aws, self.op, self.config)

    def check_op_session(self) -> bool:
        """Check if 1Password CLI session is active."""
        return self.op.check_session()

    def list_profiles(self) -> None:
        """List all AWS profiles."""
        profiles = self.config.get_aws_profiles()
        print(f"Found {len(profiles)} AWS profiles:")
        for i, profile in enumerate(profiles, 1):
            profile_name = profile['name']
            print(f"{i:2d}. {profile_name}")
            if profile['source'] == '1password':
                print(f"     Access Key: in 1Password ({profile['vault']}/{profile['item_id']})")
            else:
                print(f"     Access Key: {profile['access_key_id']} (credentials file)")
            print(f"     1Password: {self.passwords.get_item_title(profile_name)}")
            print()

    def import_credentials(self, profile_name: str | None = None, dry_run: bool = False) -> bool:        
        """Import AWS access keys from credentials file to 1Password items."""
        profiles = self.config.get_file_profiles()

        if profile_name:
            target_profiles = [p for p in profiles if p['name'] == profile_name]
            if not target_profiles:
                print(f"✗ Profile '{profile_name}' not found in AWS credentials")
                return False
        else:
            target_profiles = profiles

        if not target_profiles:
            print("✗ No profiles to import")
            return False

        print(f"Importing AWS credentials for {len(target_profiles)} profiles to 1Password...")        

        success_count = 0
        for profile in target_profiles:
            pname = profile['name']

            if dry_run:
                print(f"[DRY RUN] Would import credentials for '{pname}':")
                print(f"  1Password Item: {pname}")
                print(f"  AWS Access Key ID: {profile['access_key_id']}")
                print(f"  AWS Secret Key: {profile['secret_access_key'][:8]}...")
                print()
                success_count += 1
                continue

            item_title = self.passwords.get_item_title(pname)
            try:
                item_data = self.op.get_item(item_title)
                if not item_data:
                    print(f"✗ 1Password item not found: {item_title}")
                    continue

                has_access_key = (
                    self.op.get_field_value(item_data, 'aws_access_key_id') is not None
                )
                has_secret_key = (
                    self.op.get_field_value(item_data, 'aws_secret_access_key')
                    is not None
                )

                self.op.edit_item(item_title,
                                  **{
                                      'aws_access_key_id[text]':
                                          profile['access_key_id'],
                                      'aws_secret_access_key[password]':
                                          profile['secret_access_key'],
                                      'credential_import_date[text]':
                                          datetime.now().isoformat()
                                  })

                action = "Updated" if (has_access_key or has_secret_key) else "Added"
                print(f"✓ {action} AWS credentials in 1Password: {pname} - item title: {item_title}")
                success_count += 1

            except Exception as e:
                print(f"✗ Failed to import credentials for {pname} (item title: {item_title}): {e}")

        print(
            f"\n📊 Summary: {success_count}/{len(target_profiles)} profiles "
            "imported successfully"
        )
        return success_count == len(target_profiles)

    def migrate_to_1password(self, profile_name: str | None = None, dry_run: bool = False,
                             helper_path: str = DEFAULT_CREDS_HELPER_PATH) -> bool:
        """Move access keys out of ~/.aws/credentials into 1Password.

        Per profile: store the key pair on its 1Password item (creating one if
        needed), read it back, point ~/.aws/config at the aws-op-creds helper
        via credential_process, drop the profile from the credentials file,
        then call sts get-caller-identity. A profile that fails the check is
        put back in the credentials file, so nothing is left half-migrated.
        """
        profiles = self.config.get_file_profiles()
        if profile_name:
            profiles = [p for p in profiles if p['name'] == profile_name]
            if not profiles:
                print(f"✗ Profile '{profile_name}' not found in {self.config.credentials_path}")
                return False
        if not profiles:
            print("✓ No access keys left in the credentials file")
            return True

        if dry_run:
            print(f"[DRY RUN] Would migrate {len(profiles)} profiles to 1Password "
                  f"vault '{self.op.vault_name}':")
            for p in profiles:
                title = self.passwords.get_item_title(p['name'])
                found = self.op.get_item(title) is not None
                action = "update item" if found else "create item"
                print(f"  - {p['name']} -> {title} ({action})")
            print(f"  credential_process helper: {helper_path}")
            return True

        self._install_creds_helper(helper_path)
        self._backup_aws_config()

        ok = 0
        for p in profiles:
            if self._migrate_profile(p, helper_path):
                ok += 1
            print()

        self._remove_empty_credentials_file()
        print(f"📊 Summary: {ok}/{len(profiles)} profiles now read their keys from 1Password")
        return ok == len(profiles)

    def _migrate_profile(self, profile: dict, helper_path: str) -> bool:
        name = profile['name']
        # Keys sit on the profile's login item next to the console password.
        # OnePasswordClient.set_fields edits with assignments, which leave the
        # item's passkey alone (a JSON template edit would drop it).
        title = self.passwords.get_item_title(name)
        print(f"🔄 {name} -> 1Password item '{title}'")
        try:
            item = self.op.get_item(title)
            if item is None:
                item = self.op.create_item(title)
                print(f"  ✓ Created item '{title}'")
            item_id = item['id']
            self.op.set_access_key(
                item_id, profile['access_key_id'], profile['secret_access_key'],
                credential_import_date=datetime.now().isoformat(),
                current_access_key_id=profile['access_key_id'],
            )
            stored = self.op.get_access_key(item_id)
        except (subprocess.CalledProcessError, RuntimeError) as e:
            print(f"  ✗ Could not store keys in 1Password: {e}")
            return False
        if stored != (profile['access_key_id'], profile['secret_access_key']):
            print("  ✗ Keys read back from 1Password do not match; leaving profile as is")
            return False
        print("  ✓ Stored and verified key pair in 1Password")

        command = build_creds_helper_command(
            helper_path, self.op.vault_name, item_id, self.op_account
        )
        self._set_credential_process(name, command)
        self._remove_from_credentials_file(name)

        if self._sts_check(name):
            print("  ✓ sts get-caller-identity works through 1Password")
            return True

        print("  ✗ sts check failed; restoring the profile in the credentials file")
        self._set_credential_process(name, None)
        self._restore_to_credentials_file(profile)
        return False

    def _install_creds_helper(self, helper_path: str) -> None:
        source = PROJECT_ROOT / "bin" / "aws-op-creds"
        op_bin = shutil.which('op') or 'op'
        script = source.read_text().replace('@OP_BIN@', op_bin)
        os.makedirs(os.path.dirname(helper_path), exist_ok=True)
        with open(helper_path, 'w') as f:
            f.write(script)
        os.chmod(helper_path, 0o700)
        print(f"✓ Installed credential_process helper: {helper_path}")

    def _backup_aws_config(self) -> None:
        path = self.config.aws_config_path
        if os.path.exists(path):
            backup = f"{path}.bak.{datetime.now().strftime('%Y%m%d%H%M%S')}"
            shutil.copy2(path, backup)
            print(f"✓ Backed up {path} -> {backup} (it holds no secrets)")

    def _set_credential_process(self, profile_name: str, command: str | None) -> None:
        path = self.config.aws_config_path
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.read(path)
        section = profile_to_config_section(profile_name)
        if command is None:
            if cfg.has_section(section):
                cfg.remove_option(section, 'credential_process')
        else:
            if not cfg.has_section(section):
                cfg.add_section(section)
            cfg.set(section, 'credential_process', command)
        _write_private_ini(cfg, path)

    def _remove_from_credentials_file(self, profile_name: str) -> None:
        path = self.config.credentials_path
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.read(path)
        cfg.remove_section(profile_name)
        _write_private_ini(cfg, path)

    def _restore_to_credentials_file(self, profile: dict) -> None:
        path = self.config.credentials_path
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.read(path)
        if not cfg.has_section(profile['name']):
            cfg.add_section(profile['name'])
        cfg.set(profile['name'], 'aws_access_key_id', profile['access_key_id'])
        cfg.set(profile['name'], 'aws_secret_access_key', profile['secret_access_key'])
        _write_private_ini(cfg, path)

    def _remove_empty_credentials_file(self) -> None:
        path = self.config.credentials_path
        if not os.path.exists(path):
            return
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.read(path)
        if not cfg.sections():
            os.remove(path)
            print(f"✓ Removed empty {path}")

    @staticmethod
    def _sts_check(profile_name: str) -> bool:
        result = subprocess.run(
            ['aws', 'sts', 'get-caller-identity', '--profile', profile_name,
             '--output', 'json'],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            print(f"    {result.stderr.strip()}")
        return result.returncode == 0

    def quarterly_update(self, password_max_age: int | None = None,
                          access_key_max_age: int | None = None,
                          dry_run: bool = False) -> bool:
        """Update both passwords and access keys (quarterly maintenance)."""
        password_max_age = password_max_age or DEFAULT_PASSWORD_MAX_AGE
        access_key_max_age = access_key_max_age or DEFAULT_ACCESS_KEY_MAX_AGE

        if not self.check_op_session():
            return False

        print("🔄 Starting quarterly credential update (passwords + access keys)")
        print(f"Password policy: {password_max_age} days maximum age")
        print(f"Access key policy: {access_key_max_age} days maximum age")
        print("=" * 60)

        print("\n📍 Step 1: Updating expired passwords...")
        password_success = self.passwords.update_expired(password_max_age, dry_run)

        print("\n📍 Step 2: Updating outdated access keys...")
        access_key_success = self.access_keys.update_outdated(
            access_key_max_age, dry_run
        )

        print("\n" + "=" * 60)
        print("🎯 QUARTERLY CREDENTIAL UPDATE SUMMARY:")
        print(f"  Passwords: {'✅ Success' if password_success else '❌ Some failures'}")
        print(f"  Access Keys: {'✅ Success' if access_key_success else '❌ Some failures'}")

        overall_success = password_success and access_key_success
        overall_msg = (
            '✅ Complete success!' if overall_success else '⚠️ Check logs for issues'
        )
        print(f"  Overall: {overall_msg}")

        if not dry_run:
            self._log_quarterly_update({
                'timestamp': datetime.now().isoformat(),
                'type': 'quarterly_update',
                'password_max_age': password_max_age,
                'access_key_max_age': access_key_max_age,
                'password_success': password_success,
                'access_key_success': access_key_success,
                'overall_success': overall_success
            })

        return overall_success

    def _log_quarterly_update(self, log_entry: dict) -> None:
        """Log quarterly update results."""
        try:
            log_file = os.path.join(
                os.path.dirname(os.path.dirname(__file__)), "quarterly_updates.log"
            )
            with open(log_file, "a") as f:
                f.write(f"{json.dumps(log_entry)}\n")
            print(f"📝 Logged update to: {log_file}")
        except Exception as e:
            print(f"⚠️ Could not log quarterly update: {e}")


def _write_private_ini(cfg: configparser.ConfigParser, path: str) -> None:
    """Write an ini file atomically with owner-only permissions."""
    tmp = f"{path}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        cfg.write(f)
    os.replace(tmp, path)

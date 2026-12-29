"""1Password CLI wrapper."""

import json
import secrets
import shutil
import string
import subprocess
from typing import cast

from ..utils.config import (
    CREDS_CACHE_SERVICE,
    DEFAULT_PASSWORD_LENGTH,
    DEFAULT_VAULT,
    keychain_cache_key,
)


class OnePasswordError(RuntimeError):
    """A 1Password CLI call failed for a reason other than a missing item."""


# Phrases the CLI uses when the item itself does not exist. Anything else --
# an expired session, an unknown vault, an unreachable service -- is a real
# failure and must not be reported as "item not found".
_MISSING_ITEM_PHRASES = (
    "isn't an item",
    "isn t an item",
    "no item matches",
    "not found",
)


def _is_missing_item(stderr: str) -> bool:
    """Return True only when stderr says the item genuinely does not exist."""
    lowered = stderr.lower()
    return any(phrase in lowered for phrase in _MISSING_ITEM_PHRASES)


class OnePasswordClient:
    """Thin wrapper around 1Password CLI commands."""

    display_name = "1Password"

    def __init__(self, vault_name: str = DEFAULT_VAULT, account: str | None = None):
        self.vault_name = vault_name
        self.account = account

    def _account_args(self) -> list[str]:
        return ['--account', self.account] if self.account else []

    def check_session(self) -> bool:
        """Check if 1Password CLI session is active."""
        try:
            subprocess.run(['op', 'account', 'list'],
                          capture_output=True, text=True, check=True)
            return True
        except subprocess.CalledProcessError:
            print("Please sign in to 1Password CLI first:")
            print("Run: op signin")
            return False

    def get_item(self, title: str) -> dict | None:
        """Get a 1Password item by title.

        Returns None only when the item genuinely does not exist. Every other
        CLI failure raises OnePasswordError carrying the CLI's own message,
        so a dropped session is never mistaken for a missing item.
        """
        result = subprocess.run([
            'op', 'item', 'get', title,
            '--vault', self.vault_name,
            '--format', 'json',
            *self._account_args(),
        ], capture_output=True, text=True)

        if result.returncode == 0:
            return cast(dict, json.loads(result.stdout))

        stderr = (result.stderr or "").strip()
        if _is_missing_item(stderr):
            return None
        raise OnePasswordError(
            f"1Password lookup failed for '{title}': {stderr or 'no error output'}"
        )

    def get_one_time_password(self, title: str) -> str:
        """Return the item's current primary one-time password without revealing its seed."""
        result = subprocess.run([
            'op', 'item', 'get', title,
            '--vault', self.vault_name,
            '--otp',
            *self._account_args(),
        ], capture_output=True, text=True)
        if result.returncode == 0:
            return result.stdout.strip()

        stderr = (result.stderr or "").strip()
        raise OnePasswordError(
            f"1Password OTP lookup failed for '{title}': {stderr or 'no error output'}"
        )

    def edit_item(self, title: str, **fields: str) -> None:
        """Update fields on a 1Password item.

        Usage: edit_item("my-item", password="secret", notes="hello")
        For typed fields use the 1Password notation in the key:
            edit_item("my-item", **{"field[text]": "value"})
        """
        cmd = ['op', 'item', 'edit', title, '--vault', self.vault_name, *self._account_args()]
        for key, value in fields.items():
            cmd.append(f'{key}={value}')
        subprocess.run(cmd, check=True, capture_output=True)

    def edit_item_generate_password(self, title: str, recipe: str = "letters,digits,symbols,18",
                                     **extra_fields: str) -> None:
        """Update a 1Password item with a generated password."""
        cmd = [
            'op', 'item', 'edit', title,
            '--vault', self.vault_name,
            f'--generate-password={recipe}',
            *self._account_args(),
        ]
        for key, value in extra_fields.items():
            cmd.append(f'{key}={value}')
        subprocess.run(cmd, check=True, capture_output=True)

    def create_item(self, title: str) -> dict:
        """Create an empty Login item to hold a profile's access keys."""
        result = subprocess.run([
            'op', 'item', 'create',
            '--category', 'login',
            '--title', title,
            '--vault', self.vault_name,
            '--format', 'json',
            *self._account_args(),
        ], capture_output=True, text=True, check=True)
        return cast(dict, json.loads(result.stdout))

    def set_fields(self, item_id: str, fields: dict[str, tuple[str, str]]) -> None:
        """Set custom fields with assignment statements.

        ``fields`` maps label -> (type, value), type being STRING or CONCEALED.
        Never edit through a JSON template (stdin or --template): op drops any
        passkey on the item, and the CLI JSON does not show passkeys, so there
        is no way to detect one first. Assignment statements leave the rest of
        the item, passkeys included, untouched.
        """
        op_types = {'STRING': 'text', 'CONCEALED': 'password'}
        cmd = ['op', 'item', 'edit', item_id, '--vault', self.vault_name,
               *self._account_args()]
        for label, (field_type, value) in fields.items():
            cmd.append(f'{_escape_label(label)}[{op_types[field_type]}]={value}')
        subprocess.run(cmd, capture_output=True, text=True, check=True)

    def get_access_key(self, item_id: str) -> tuple[str | None, str | None]:
        """Return (access_key_id, secret_access_key) stored on an item."""
        item = self.get_item(item_id)
        if item is None:
            return None, None
        return (
            self.get_field_value(item, 'aws_access_key_id'),
            self.get_field_value(item, 'aws_secret_access_key'),
        )

    def set_access_key(self, item_id: str, access_key_id: str, secret_access_key: str,
                       **extra_text_fields: str) -> None:
        """Store an access key pair (plus optional text metadata) on an item."""
        fields = {
            'aws_access_key_id': ('STRING', access_key_id),
            'aws_secret_access_key': ('CONCEALED', secret_access_key),
        }
        for label, value in extra_text_fields.items():
            fields[label] = ('STRING', value)
        self.set_fields(item_id, fields)
        self.clear_cached_access_key(item_id)

    def clear_cached_access_key(self, item_id: str) -> None:
        """Drop the key pair aws-op-creds cached in the macOS Keychain.

        Otherwise the AWS CLI keeps serving the old key until the cache expires,
        which fails as soon as the rotation deletes it in IAM.
        """
        if not shutil.which('security'):
            return
        subprocess.run(
            ['security', 'delete-generic-password', '-s', CREDS_CACHE_SERVICE,
             '-a', keychain_cache_key(self.vault_name, item_id, self.account)],
            capture_output=True, check=False,
        )

    def get_field_value(self, item_data: dict, label: str) -> str | None:
        """Extract a field value from 1Password item data by label."""
        for field in item_data.get('fields', []):
            if field.get('label') == label:
                return cast("str | None", field.get('value'))
        return None

    def generate_password(self, length: int = DEFAULT_PASSWORD_LENGTH) -> str:
        """Generate a secure password meeting AWS policy requirements."""
        uppercase = string.ascii_uppercase
        lowercase = string.ascii_lowercase
        digits = string.digits
        symbols = "!@#$%^&*()-_=+[]{}|;:,.<>?"

        password_chars = [
            secrets.choice(uppercase),
            secrets.choice(lowercase),
            secrets.choice(digits),
            secrets.choice(symbols),
        ]

        all_chars = uppercase + lowercase + digits + symbols
        for _ in range(length - 4):
            password_chars.append(secrets.choice(all_chars))

        # Fisher-Yates shuffle using a CSPRNG (secrets has no shuffle helper).
        for i in range(len(password_chars) - 1, 0, -1):
            j = secrets.randbelow(i + 1)
            password_chars[i], password_chars[j] = password_chars[j], password_chars[i]
        return ''.join(password_chars)


def _escape_label(label: str) -> str:
    """Escape characters op treats as syntax in an assignment's field name."""
    for ch in ('\\', '.', '=', '['):
        label = label.replace(ch, '\\' + ch)
    return label

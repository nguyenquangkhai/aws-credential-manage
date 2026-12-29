"""Configuration management for AWS credential manager."""

import configparser
import json
import os
import shlex
from pathlib import Path

# Project root = repository root (two levels up from this file:
# aws_credential_manager/utils/config.py -> repo root).
PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _load_dotenv(path: str, environ: dict | None = None) -> None:
    """Load KEY=VALUE lines from a .env file into environ (default os.environ).

    Only sets a key when it is not already present, so real environment
    variables always take precedence. Best-effort: malformed lines and a
    missing file are ignored silently.
    """
    env = os.environ if environ is None else environ
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in env:
                env[key] = value


def _resolve_mapping_path(filename: str, project_root: Path) -> str:
    """Resolve a mapping filename: absolute as-is, relative under project_root."""
    p = Path(filename)
    if p.is_absolute():
        return str(p)
    return str(project_root / p)


# Load .env at import so env vars are available before constants resolve.
_load_dotenv(str(PROJECT_ROOT / ".env"))

# Default expiry thresholds (days)
DEFAULT_PASSWORD_MAX_AGE = 90
DEFAULT_ACCESS_KEY_MAX_AGE = 90

# Default vault name (env-overridable; built-in default matches docs).
DEFAULT_VAULT = os.environ.get("DEFAULT_VAULT", "AWS")

# Default vault type (1password or bitwarden; env-overridable).
DEFAULT_VAULT_TYPE = os.environ.get("DEFAULT_VAULT_TYPE", "1password")

# Profile mapping filename (env-overridable).
PROFILE_MAPPING_FILE = os.environ.get("PROFILE_MAPPING_FILE", "profile_mapping.json")

# 1Password account (sign-in address or ID) used when several are signed in.
DEFAULT_OP_ACCOUNT = os.environ.get("OP_ACCOUNT") or None

# Where migrate-to-1password installs the credential_process helper.
DEFAULT_CREDS_HELPER_PATH = os.path.expanduser("~/.local/bin/aws-op-creds")
CREDS_HELPER_NAME = "aws-op-creds"
# macOS Keychain service under which aws-op-creds caches key pairs.
CREDS_CACHE_SERVICE = "aws-op-creds"

# Password generation settings
DEFAULT_PASSWORD_LENGTH = 18


class ConfigManager:
    """Manages configuration for AWS credential manager."""

    def __init__(self, credentials_path: str | None = None, vault_name: str = DEFAULT_VAULT,
                 aws_config_path: str | None = None):
        self.credentials_path = credentials_path or os.path.expanduser("~/.aws/credentials")
        self.aws_config_path = aws_config_path or os.path.expanduser("~/.aws/config")
        self.vault_name = vault_name

    def get_mapping_path(self) -> str:
        """Resolve the profile mapping file path (env-overridable)."""
        filename = os.environ.get("PROFILE_MAPPING_FILE", PROFILE_MAPPING_FILE)
        return _resolve_mapping_path(filename, PROJECT_ROOT)

    def load_profile_mappings(self) -> dict[str, object] | None:
        """Return every vault mapping entry, or None if the file is unusable.

        None means the mapping file is missing or malformed, which is different
        from a readable file that simply has no entry for a given profile.
        """
        mapping_path = self.get_mapping_path()
        if not os.path.exists(mapping_path):
            return None  # optional: titles default to the profile name
        try:
            with open(mapping_path, encoding="utf-8") as f:
                mapping_data = json.load(f)
        except json.JSONDecodeError as e:
            print(f"⚠ Error parsing profile mapping file: {e}")
            return None
        profile_mappings: object = mapping_data.get("profile_mappings", {})
        if not isinstance(profile_mappings, dict):
            print("⚠ Profile mappings must be an object")
            return None
        return profile_mappings

    def get_profile_mapping(self, profile_name: str) -> dict[str, object] | None:
        """Return the vault mapping entry for a profile, or None."""
        profile_mappings = self.load_profile_mappings()
        if profile_mappings is None:
            return None
        profile_mapping: object = profile_mappings.get(profile_name)
        if isinstance(profile_mapping, dict):
            return profile_mapping
        return None


    def get_file_profiles(self) -> list[dict]:
        """Profiles whose access keys sit in the AWS credentials file."""
        if not os.path.exists(self.credentials_path):
            return []

        config = configparser.ConfigParser(interpolation=None)
        config.read(self.credentials_path)

        profiles = []
        for section in config.sections():
            if config.has_option(section, 'aws_access_key_id'):
                profiles.append({
                    'name': section,
                    'source': 'file',
                    'access_key_id': config.get(section, 'aws_access_key_id'),
                    'secret_access_key': config.get(section, 'aws_secret_access_key')
                })
        return profiles

    def get_op_profiles(self) -> list[dict]:
        """Profiles whose credential_process reads the keys from 1Password."""
        if not os.path.exists(self.aws_config_path):
            return []

        config = configparser.ConfigParser(interpolation=None)
        config.read(self.aws_config_path)

        profiles = []
        for section in config.sections():
            if not config.has_option(section, 'credential_process'):
                continue
            ref = parse_creds_helper_command(config.get(section, 'credential_process'))
            if ref is None:
                continue
            profiles.append({
                'name': config_section_to_profile(section),
                'source': '1password',
                **ref,
            })
        return profiles

    def get_aws_profiles(self) -> list[dict]:
        """All profiles with long-lived keys, from the file or from 1Password.

        A profile still in the credentials file wins, because the AWS CLI
        prefers static keys there over credential_process.
        """
        file_profiles = self.get_file_profiles()
        op_profiles = self.get_op_profiles()
        if not file_profiles and not op_profiles:
            raise FileNotFoundError(
                f"No access-key profiles in {self.credentials_path} "
                f"or 1Password-backed profiles in {self.aws_config_path}"
            )
        names = {p['name'] for p in file_profiles}
        return file_profiles + [p for p in op_profiles if p['name'] not in names]


def config_section_to_profile(section: str) -> str:
    """Map an ~/.aws/config section name to its profile name."""
    if section.startswith('profile '):
        return section[len('profile '):].strip()
    return section


def profile_to_config_section(profile: str) -> str:
    """Map a profile name to its ~/.aws/config section name."""
    return profile if profile == 'default' else f'profile {profile}'


def build_creds_helper_command(helper_path: str, vault: str, item_id: str,
                               account: str | None) -> str:
    """Build the credential_process value for a 1Password-backed profile."""
    parts = [helper_path, vault, item_id]
    if account:
        parts.append(account)
    return ' '.join(shlex.quote(p) for p in parts)


def keychain_cache_key(vault: str, item_id: str, account: str | None) -> str:
    """Keychain account name aws-op-creds caches a profile's key pair under.

    Must match `cache_key` in bin/aws-op-creds.
    """
    return f"{account or 'default'}/{vault}/{item_id}"


def parse_creds_helper_command(value: str) -> dict | None:
    """Return {'vault', 'item_id', 'account'} when value calls aws-op-creds."""
    try:
        parts = shlex.split(value)
    except ValueError:
        return None
    if len(parts) < 3 or os.path.basename(parts[0]) != CREDS_HELPER_NAME:
        return None
    return {
        'vault': parts[1],
        'item_id': parts[2],
        'account': parts[3] if len(parts) > 3 else None,
    }

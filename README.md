# AWS Credential Manager

[![CI](https://github.com/nguyenquangkhai/aws-credential-manage/actions/workflows/ci.yml/badge.svg)](https://github.com/nguyenquangkhai/aws-credential-manage/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue.svg)](pyproject.toml)
[![Code style: ruff](https://img.shields.io/badge/lint-ruff-261230.svg)](https://github.com/astral-sh/ruff)

A comprehensive tool for automating AWS IAM credential management, integrating with 1Password for secure password storage and featuring automatic quarterly maintenance.

## Features

### 🔐 Password Management
- Update AWS console passwords for IAM users
- Track password age and enforce 90-day rotation policy
- Secure password generation meeting AWS requirements
- 1Password integration for centralized storage

### 🔑 Access Key Management  
- Refresh (recreate) AWS access keys with automatic rotation
- Track access key age and detect outdated keys (100-day policy)
- Safe rotation with backup and rollback mechanisms
- AWS 2-key limit enforcement

### 🤖 Automated Maintenance
- Quarterly automation using macOS Launch Agents
- Combined password and access key updates
- Comprehensive logging and email notifications
- One-command setup with testing capabilities

## Quick Start

### Prerequisites
- Python 3.13+ (managed via mise)
- 1Password CLI (`op`)
- AWS CLI configured with profiles
- macOS (for automation features)

### Installation
1. Clone this repository
2. Optional: map profiles to differently named 1Password items in `profile_mapping.json`. Without an entry, the item title is the profile name, and migrated profiles use the item ID from `~/.aws/config`
3. (Optional) Copy `.env.example` to `.env` to configure per-machine settings
4. Set up automation: `./setup_quarterly_automation.sh`

### Environment Configuration (`.env`)
Copy `.env.example` to `.env` to configure per-machine settings. Precedence:
real environment variable > `.env` file > built-in default.
- `DEFAULT_VAULT` — 1Password vault name (built-in default: `AWS`)
- `PROFILE_MAPPING_FILE` — profile mapping file; relative paths resolve
  against the project root (built-in default: `profile_mapping.json`)

### Basic Usage
```bash
# List all profiles
python3 aws_credential_updater.py list

# Update specific profile password
python3 aws_credential_updater.py update <profile_name>

# Refresh access key for profile
python3 aws_credential_updater.py refresh-access-key <profile_name>

# Quarterly maintenance (both passwords and keys)
python3 aws_credential_updater.py quarterly-update
```

## Documentation

See [CLAUDE.md](CLAUDE.md) for comprehensive usage documentation, including:
- Complete command reference
- Configuration instructions  
- Automation setup guide
- Security considerations

## Architecture

- **Main Script**: `aws_credential_updater.py` - Core functionality
- **Configuration**: `profile_mapping.json` (optional) - AWS profile to 1Password item titles that differ from the profile name
- **Automation**: macOS Launch Agent with quarterly scheduling
- **Logging**: Comprehensive audit trail with email notifications

## Keeping access keys in 1Password

`migrate-to-1password` moves access keys out of `~/.aws/credentials`:

```bash
python3 aws_credential_updater.py --op-account my.1password.com --dry-run migrate-to-1password
python3 aws_credential_updater.py --op-account my.1password.com migrate-to-1password [profile]
```

For each profile it stores `aws_access_key_id` / `aws_secret_access_key` on the
profile's 1Password item, reads them back, installs `~/.local/bin/aws-op-creds`
and points the profile at it in `~/.aws/config`:

```ini
[profile my-profile]
credential_process = /Users/me/.local/bin/aws-op-creds AWS <item-id> my.1password.com
```

It then removes the profile from the credentials file and runs
`aws sts get-caller-identity`. A profile that fails the check goes back to the
credentials file. Key rotation writes new keys to 1Password for migrated profiles.

Each `aws` call runs `op inject`, adding about 1.5s, and the first call in a
session asks for Touch ID.

Items are edited only with assignment statements (`label[type]=value`). Never
edit them through a JSON template (`--template` or stdin): `op` drops the item's
passkey, and the CLI JSON does not show passkeys, so there is no way to notice.

## Security

- Access keys live in 1Password and reach the AWS CLI/SDKs through `credential_process`
- Profiles not yet migrated keep their keys in `~/.aws/credentials`, backed up before rotation
- Comprehensive error handling with rollback capabilities
- No secrets logged or exposed in error messages

## Development

```bash
# Install with dev tooling
pip install -e ".[dev]"

# Run the test suite (with coverage)
pytest

# Lint and type-check
ruff check .
mypy aws_credential_manager
```

CI runs lint, type-check, and tests on Python 3.11–3.13 for every push and
pull request. See [.github/workflows/ci.yml](.github/workflows/ci.yml).

## License

MIT License - See [LICENSE](LICENSE) file for details.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). All changes should include appropriate
tests and pass CI. Report security issues per [SECURITY.md](SECURITY.md).
# AWS Credential Manager

[![CI](https://github.com/nguyenquangkhai/aws-credential-manage/actions/workflows/ci.yml/badge.svg)](https://github.com/nguyenquangkhai/aws-credential-manage/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.15-blue.svg)](pyproject.toml)
[![Code style: ruff](https://img.shields.io/badge/lint-ruff-261230.svg)](https://github.com/astral-sh/ruff)

A comprehensive tool for automating AWS IAM credential management, integrating with 1Password or Bitwarden for secure password storage and featuring automatic quarterly maintenance.

## Features

### 🔐 Password Management
- Update AWS console passwords for IAM users
- Track password age and enforce 90-day rotation policy
- Secure password generation meeting AWS requirements
- 1Password or Bitwarden integration for centralized storage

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
- Python 3.15+ (managed via mise)
- 1Password CLI (`op`) **or** Bitwarden CLI (`bw`)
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
- `DEFAULT_VAULT` — vault name (built-in default: `AWS`)
- `DEFAULT_VAULT_TYPE` — vault backend: `1password` or `bitwarden` (built-in default: `1password`)
- `PROFILE_MAPPING_FILE` — profile mapping file; relative paths resolve
  against the project root (built-in default: `profile_mapping.json`)

### Basic Usage

**1Password (default):**
```bash
# List all profiles
aws-credential-manager list

# Update specific profile password
aws-credential-manager update <profile_name>

# Refresh access key for profile
aws-credential-manager refresh-access-key <profile_name>

# Quarterly maintenance (both passwords and keys)
aws-credential-manager quarterly-update
```

**Bitwarden:**
```bash
# Unlock vault and export session
export BW_SESSION=$(bw unlock --raw)

# List all profiles
aws-credential-manager --vault-type bitwarden list

# Update specific profile password
aws-credential-manager --vault-type bitwarden update <profile_name>

# Import existing AWS access keys from ~/.aws/credentials into Bitwarden
aws-credential-manager --vault-type bitwarden import-all-credentials
```

**Set Bitwarden as default (via `.env` or environment):**
```
DEFAULT_VAULT_TYPE=bitwarden
```
Then omit `--vault-type` from all commands.

### Batch Credential Maintenance

The shortcut processes every configured AWS profile that has a 1Password
mapping. Profiles without one — including the `default` section, which is
usually an alias of another profile — are skipped and reported, so the same IAM
user is never rotated twice in a single run. Use repeated `--exclude` options to
skip further profiles, and use `--dry-run` to preview changes.

```bash
# Rotate passwords for every configured profile
./batch_credentials.sh password

# Rotate passwords and access keys for only these profiles
./batch_credentials.sh both --profile dev --profile staging

# Preview that selection without changing credentials
./batch_credentials.sh both --profile dev --profile staging --dry-run

# Refresh access keys while skipping selected profiles
./batch_credentials.sh access-key --exclude profile-a --exclude profile-b

# Run both operations without making changes
./batch_credentials.sh both --dry-run
```

The equivalent direct Python commands are:

```bash
python3 aws_credential_updater.py batch-update password --profile dev --profile staging
python3 aws_credential_updater.py batch-update access-key --exclude profile-a
python3 aws_credential_updater.py --dry-run batch-update both
```

`password` rotates IAM console passwords and synchronizes them with 1Password.
`access-key` replaces AWS access keys and updates the local credentials file.
`both` runs the password rotation before the access-key refresh for each
profile. All eligible profiles are selected by default. Repeat `--profile PROFILE`
to limit the batch to specific profiles. Repeat `--exclude PROFILE` to skip profiles;
exclusions win when a profile is also selected. Profiles run once in configuration
order, even when named repeatedly. Unknown selections or exclusions abort the
whole batch before rotation; an empty final selection also fails. The vault
mapping safeguards still apply to explicitly selected profiles.

Processing continues after a profile failure, prints a final summary, and
exits non-zero if any selected operation fails. Use an active 1Password CLI
session and valid AWS CLI profiles before running a non-dry-run command.

### Terminal UI and Menu Bar

```bash
uv sync --extra ui                                    # textual + rumps

python3 aws_credential_updater.py tui                 # manage profiles, batches, schedule
python3 aws_credential_updater.py menubar             # status in the macOS menu bar
python3 aws_credential_updater.py menubar --install-login-item   # start it at login
```

The terminal UI shows each profile's password and access-key age against the
90-day policy, rotates a single profile (`p` password, `k` access key) or a
batch, and loads, unloads or runs the quarterly schedule. Every change asks for
confirmation first.

![Terminal UI: profile ages](docs/images/tui-profiles.png)

![Terminal UI: schedule](docs/images/tui-schedule.png)

The menu bar only reads: it counts profiles due for rotation, re-checks every
six hours, notifies when a profile becomes due, and opens the terminal UI.

![Menu bar status](docs/images/menubar.png)

_Screenshots use made-up profiles._

## Documentation

See [CLAUDE.md](CLAUDE.md) for comprehensive usage documentation, including:
- Complete command reference
- Configuration instructions  
- Automation setup guide
- Security considerations

## Architecture

- **Main Script**: `aws_credential_updater.py` - Core functionality
- **Configuration**: `profile_mapping.json` (optional) - AWS profile to vault item titles that differ from the profile name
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

- Access keys live in 1Password (`migrate-to-1password`) and reach the AWS CLI/SDKs through `credential_process`; other profiles keep them in `~/.aws/credentials` (never in a Bitwarden vault)
- Automatic credential backup before changes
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

CI runs lint, type-check, and tests on Python 3.15 for every push and
pull request. See [.github/workflows/ci.yml](.github/workflows/ci.yml).

## License

MIT License - See [LICENSE](LICENSE) file for details.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). All changes should include appropriate
tests and pass CI. Report security issues per [SECURITY.md](SECURITY.md).

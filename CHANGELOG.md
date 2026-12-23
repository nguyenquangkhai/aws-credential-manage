# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `aws-op-creds` caches key pairs in the macOS login Keychain (8 hours by
  default), and rotating a key drops its cached entry.
- `aws-op-creds` logs which processes ask 1Password for credentials to
  `~/Library/Logs/aws-op-creds.log`.

### Fixed
- Parallel `aws` calls for the same item share one 1Password prompt instead of
  each asking separately.

## [2.0.0] - 2026-11-29

### Breaking
- Requires Python 3.15 or newer (was 3.11+). `mise.toml`, `.python-version`,
  `requires-python`, ruff/mypy targets and CI all target 3.15.

### Added
- Terminal UI (`tui`, Textual): profile password and access-key ages against
  the 90-day policy, single-profile and batch rotation with confirmation,
  and quarterly Launch Agent control (load/unload, next/last run, run now).
- macOS menu-bar status (`menubar`, rumps): count of profiles due, per-profile
  ages, schedule summary, notifications, and `--install-login-item`.
  Both live in an optional `ui` extra; the core stays stdlib-only.
- `migrate-to-1password`: move access keys out of `~/.aws/credentials` into
  1Password, read back through a `credential_process` helper (`aws-op-creds`).
- Bitwarden as an alternative vault backend (`--vault-type bitwarden`).
- `batch-update` command and `batch_credentials.sh` for password and/or
  access-key rotation across all mapped profiles, with `--exclude`.
- `.env` configuration (`DEFAULT_VAULT`, `PROFILE_MAPPING_FILE`, `OP_ACCOUNT`).
- Test suite and GitHub Actions CI (ruff, mypy, pytest); community health
  files, issue and pull request templates, README badges.

### Changed
- Console passwords are changed with `iam:ChangePassword` (no longer
  `UpdateLoginProfile`); access-key refresh supports MFA sessions.
- Profile mapping file is optional: 1Password-backed profiles are found by
  item ID, other titles fall back to the profile name.
- Batch runs skip profiles with no vault mapping (e.g. `default` aliases).
- `generate_password` uses the `secrets` module.
- Default password and access-key max age is 90 days (was 70).
- Code split from a single script into the `aws_credential_manager` package.

### Fixed
- The vault item is verified before an AWS password is rotated, so a new
  password is never left unstored.
- Passwords starting with `-` are passed safely to the 1Password CLI.
- 1Password CLI failures are no longer reported as missing items.
- Profile mapping path resolves via configuration instead of a fixed path.

## [1.0.0] - 2025-03-02

### Added
- Initial release: AWS IAM password and access key management with
  1Password integration and quarterly automation for macOS.

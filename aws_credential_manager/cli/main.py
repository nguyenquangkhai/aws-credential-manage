"""Command line interface for AWS credential manager."""

import argparse
import os
import sys
from pathlib import Path

from ..core.credential_manager import VAULT_CLIENTS, CredentialManager
from ..utils.config import (
    DEFAULT_ACCESS_KEY_MAX_AGE,
    DEFAULT_CREDS_HELPER_PATH,
    DEFAULT_OP_ACCOUNT,
    DEFAULT_PASSWORD_MAX_AGE,
    DEFAULT_VAULT,
    DEFAULT_VAULT_TYPE,
    PROJECT_ROOT,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='AWS Credential Password Updater with password vault'
    )
    parser.add_argument('--credentials-path', help='Path to AWS credentials file')
    parser.add_argument(
        '--vault',
        default=DEFAULT_VAULT,
        help=f'Vault name (default: {DEFAULT_VAULT})',
    )
    parser.add_argument(
        '--vault-type',
        default=DEFAULT_VAULT_TYPE,
        choices=sorted(VAULT_CLIENTS),
        help=f'Vault backend (default: {DEFAULT_VAULT_TYPE})',
    )
    parser.add_argument(
        '--op-account',
        default=DEFAULT_OP_ACCOUNT,
        help='1Password account (sign-in address or ID) when several are signed in '
             '(default: $OP_ACCOUNT)',
    )
    parser.add_argument(
        '--dry-run', action='store_true',
        help='Show what would be updated without making changes',
    )

    subparsers = parser.add_subparsers(dest='command', help='Available commands')

    # List command
    subparsers.add_parser('list', help='List all AWS profiles')

    # Update single profile
    update_parser = subparsers.add_parser('update', help='Update a specific profile')
    update_parser.add_argument('profile_name', help='Name of the profile to update')

    # Update all profiles
    subparsers.add_parser('update-all', help='Update all profiles')

    # List expired passwords
    expired_parser = subparsers.add_parser(
        'list-expired', help='List profiles with expired passwords'
    )
    expired_parser.add_argument(
        '--max-age', type=int, default=DEFAULT_PASSWORD_MAX_AGE,
        help=f'Maximum password age in days (default: {DEFAULT_PASSWORD_MAX_AGE})',
    )

    # Update expired passwords
    update_expired_parser = subparsers.add_parser(
        'update-expired', help='Update all expired passwords'
    )
    update_expired_parser.add_argument(
        '--max-age', type=int, default=DEFAULT_PASSWORD_MAX_AGE,
        help=f'Maximum password age in days (default: {DEFAULT_PASSWORD_MAX_AGE})',
    )

    # Import credentials
    import_parser = subparsers.add_parser(
        'import-credentials', help='Import AWS credentials to the vault'
    )
    import_parser.add_argument(
        'profile_name', nargs='?',
        help='Profile name to import (optional, imports all if not specified)',
    )

    # Import all credentials
    subparsers.add_parser(
        'import-all-credentials', help='Import all AWS credentials to the vault'
    )

    # Move access keys from ~/.aws/credentials into 1Password
    migrate_parser = subparsers.add_parser(
        'migrate-to-1password',
        help='Move access keys from ~/.aws/credentials into 1Password '
             '(profiles then read them via credential_process)',
    )
    migrate_parser.add_argument(
        'profile_name', nargs='?',
        help='Profile to migrate (default: every profile in the credentials file)',
    )
    migrate_parser.add_argument(
        '--helper-path', default=DEFAULT_CREDS_HELPER_PATH,
        help=f'Where to install the aws-op-creds helper (default: {DEFAULT_CREDS_HELPER_PATH})',
    )

    # Refresh access key for single profile
    refresh_parser = subparsers.add_parser(
        'refresh-access-key',
        help='Refresh (recreate) AWS access key for a specific profile',
    )
    refresh_parser.add_argument(
        'profile_name', help='Name of the profile to refresh access key for'
    )

    # Refresh access keys for all profiles
    subparsers.add_parser(
        'refresh-all-access-keys', help='Refresh access keys for all profiles'
    )

    # List outdated access keys
    outdated_keys_parser = subparsers.add_parser(
        'list-outdated-access-keys', help='List profiles with outdated access keys'
    )
    outdated_keys_parser.add_argument(
        '--max-age', type=int, default=DEFAULT_ACCESS_KEY_MAX_AGE,
        help=f'Maximum access key age in days (default: {DEFAULT_ACCESS_KEY_MAX_AGE})',
    )

    # Update outdated access keys
    update_outdated_keys_parser = subparsers.add_parser(
        'update-outdated-access-keys', help='Update all outdated access keys'
    )
    update_outdated_keys_parser.add_argument(
        '--max-age', type=int, default=DEFAULT_ACCESS_KEY_MAX_AGE,
        help=f'Maximum access key age in days (default: {DEFAULT_ACCESS_KEY_MAX_AGE})',
    )

    # Quarterly update
    quarterly_parser = subparsers.add_parser(
        'quarterly-update',
        help='Update both passwords and access keys (for scheduled maintenance)',
    )
    quarterly_parser.add_argument(
        '--password-max-age', type=int, default=DEFAULT_PASSWORD_MAX_AGE,
        help=f'Maximum password age in days (default: {DEFAULT_PASSWORD_MAX_AGE})',
    )
    quarterly_parser.add_argument(
        '--access-key-max-age', type=int, default=DEFAULT_ACCESS_KEY_MAX_AGE,
        help=f'Maximum access key age in days (default: {DEFAULT_ACCESS_KEY_MAX_AGE})',
    )

    # Batch update
    batch_parser = subparsers.add_parser(
        'batch-update',
        help='Update passwords and/or refresh access keys for selected profiles',
    )
    batch_parser.add_argument(
        'operation',
        choices=('password', 'access-key', 'both'),
        help='Credential operation to run',
    )
    batch_parser.add_argument(
        '--profile',
        dest='included_profiles',
        action='append',
        metavar='PROFILE',
        help='Only process this profile; may be repeated (default: all eligible profiles)',
    )
    batch_parser.add_argument(
        '--exclude',
        dest='excluded_profiles',
        action='append',
        default=[],
        metavar='PROFILE',
        help='Profile to skip; may be repeated',
    )

    # Interactive front ends (need: uv sync --extra ui)
    for name, help_text in (
        ('tui', 'Terminal UI: ages, rotation, batch runs, schedule'),
        ('menubar', 'macOS menu-bar status item (read-only; opens the TUI)'),
    ):
        ui_parser = subparsers.add_parser(name, help=help_text)
        ui_parser.add_argument('--password-max-age', type=int, default=DEFAULT_PASSWORD_MAX_AGE)
        ui_parser.add_argument('--access-key-max-age', type=int,
                               default=DEFAULT_ACCESS_KEY_MAX_AGE)
        if name == 'menubar':
            login = ui_parser.add_mutually_exclusive_group()
            login.add_argument('--install-login-item', action='store_true',
                               help='Start the menu bar automatically at login')
            login.add_argument('--uninstall-login-item', action='store_true',
                               help='Stop starting the menu bar at login')

    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 1

    mgr = CredentialManager(args.credentials_path, args.vault, args.vault_type,
                            op_account=args.op_account)

    if args.command in ('tui', 'menubar'):
        return _run_ui(args, mgr, sys.argv[1:] if argv is None else argv)

    try:
        if args.command == 'list':
            mgr.list_profiles()
        elif args.command == 'update':
            if not mgr.check_op_session():
                return 1
            mgr.passwords.update_profile(args.profile_name, args.dry_run)
        elif args.command == 'update-all':
            if not mgr.check_op_session():
                return 1
            mgr.passwords.update_all(args.dry_run)
        elif args.command == 'list-expired':
            if not mgr.check_op_session():
                return 1
            mgr.passwords.list_expired(args.max_age)
        elif args.command == 'update-expired':
            if not mgr.check_op_session():
                return 1
            mgr.passwords.update_expired(args.max_age, args.dry_run)
        elif args.command == 'import-credentials':
            if not mgr.check_op_session():
                return 1
            profile_name = getattr(args, 'profile_name', None)
            mgr.import_credentials(profile_name, args.dry_run)
        elif args.command == 'import-all-credentials':
            if not mgr.check_op_session():
                return 1
            mgr.import_credentials(None, args.dry_run)
        elif args.command == 'migrate-to-1password':
            if not mgr.check_op_session():
                return 1
            ok = mgr.migrate_to_1password(args.profile_name, args.dry_run, args.helper_path)
            return 0 if ok else 1
        elif args.command == 'refresh-access-key':
            if not mgr.check_op_session():
                return 1
            mgr.access_keys.refresh_key(
                args.profile_name,
                args.dry_run,
            )
        elif args.command == 'refresh-all-access-keys':
            if not mgr.check_op_session():
                return 1
            mgr.access_keys.refresh_all(args.dry_run)
        elif args.command == 'list-outdated-access-keys':
            if not mgr.check_op_session():
                return 1
            mgr.access_keys.list_outdated(args.max_age)
        elif args.command == 'update-outdated-access-keys':
            if not mgr.check_op_session():
                return 1
            mgr.access_keys.update_outdated(args.max_age, args.dry_run)
        elif args.command == 'quarterly-update':
            if not mgr.check_op_session():
                return 1
            mgr.quarterly_update(
                args.password_max_age, args.access_key_max_age, args.dry_run
            )
        elif args.command == 'batch-update':
            if not mgr.check_op_session():
                return 1
            return 0 if mgr.batch_update(
                args.operation,
                args.excluded_profiles,
                args.dry_run,
                included_profiles=args.included_profiles,
            ) else 1
    except Exception as e:
        print(f"Error: {e}")
        return 1

    return 0


def _reexec_in_project_venv(argv: list[str]) -> None:
    """Re-run under the project's .venv when the UI extra lives there.

    `uv sync --extra ui` installs textual/rumps into .venv, but people
    naturally type `python3 aws_credential_updater.py tui` with the system
    interpreter. Returns only if there is no usable .venv to switch to.
    """
    venv = PROJECT_ROOT / '.venv'
    venv_python = venv / 'bin' / 'python'
    if (not venv_python.exists() or os.environ.get('ACM_UI_REEXEC')
            or Path(sys.prefix).resolve() == venv.resolve()):
        return
    os.environ['ACM_UI_REEXEC'] = '1'  # never loop if the venv lacks the extra too
    entry = PROJECT_ROOT / 'aws_credential_updater.py'
    os.execv(venv_python, [str(venv_python), str(entry), *argv])  # noqa: S606 - fixed path, no shell


def _run_ui(args: argparse.Namespace, mgr: CredentialManager, argv: list[str]) -> int:
    try:
        if args.command == 'tui':
            from ..ui.tui import run_tui
            return run_tui(mgr, args.password_max_age, args.access_key_max_age)
        from ..ui import menubar
    except ImportError as e:
        _reexec_in_project_venv(argv)
        print(f"✗ {e.name} is not installed. Install the UI extra: uv sync --extra ui")
        return 1

    if args.uninstall_login_item:
        removed = menubar.uninstall_login_item()
        print("✓ Removed login item" if removed else "Login item was not installed")
        return 0
    if args.install_login_item:
        passthrough = ['--vault', args.vault, '--vault-type', args.vault_type]
        if args.credentials_path:
            passthrough += ['--credentials-path', args.credentials_path]
        if args.op_account:
            passthrough += ['--op-account', args.op_account]
        path = menubar.install_login_item(passthrough)
        print(f"✓ Menu bar starts at login ({path}) and is running now")
        return 0
    return menubar.run_menubar(mgr, args.password_max_age, args.access_key_max_age)


if __name__ == '__main__':
    sys.exit(main())

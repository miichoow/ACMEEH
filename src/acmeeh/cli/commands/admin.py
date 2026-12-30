"""Admin user management subcommands."""

from __future__ import annotations

import logging
import sys
from typing import NoReturn

log = logging.getLogger(__name__)

_DELIVERY_SECONDS = 60


def run_admin(config, args) -> None:
    """Handle admin subcommands."""
    if args.admin_command == "create-user":
        _create_user(config, args)
    elif args.admin_command == "reset-password":
        _reset_password(config, args)
    else:
        sys.exit(1)


def _create_user(config, args) -> None:
    """Create a new admin user."""
    if not config.settings.admin_api.enabled:
        sys.exit(1)

    username = args.username
    email = args.email
    role = args.role or "auditor"

    if not username or not email:
        sys.exit(1)

    from acmeeh.app import create_app
    from acmeeh.core.types import AdminRole
    from acmeeh.db import init_database

    try:
        admin_role = AdminRole(role)
    except ValueError:
        sys.exit(1)

    db = init_database(config.settings.database)
    app = create_app(config=config, database=db)

    with app.app_context():
        from acmeeh.app.context import get_container

        container = get_container()
        if container.admin_service is None:
            sys.exit(1)

        user, password = container.admin_service.create_user(
            username,
            email,
            admin_role,
        )

    _show_password(user, password)
    _finish_notifications(container)


def _reset_password(config, args) -> None:
    """Give an admin user a new password, when nobody can do it through the API."""
    if not config.settings.admin_api.enabled:
        _fail("the admin API is disabled (admin_api.enabled)")

    from acmeeh.app import create_app
    from acmeeh.db import init_database

    db = init_database(config.settings.database)
    app = create_app(config=config, database=db)

    with app.app_context():
        from acmeeh.app.context import get_container

        container = get_container()
        if container.admin_service is None or container.admin_user_repo is None:
            _fail("the admin service is not available")
        user = container.admin_user_repo.find_by_username(args.username)
        if user is None:
            _fail(f"no admin user named '{args.username}'")
        user, password = container.admin_service.reset_password(user.id)

    if not user.enabled:
        print("Warning: this user is disabled and cannot log in.", file=sys.stderr)
    _show_password(user, password)
    _finish_notifications(container)


def _show_password(user, password: str) -> None:
    # The only time the password is available. Logs go to stderr, so stdout holds nothing else.
    print(f"Username: {user.username}")
    print(f"Password: {password}", flush=True)


def _finish_notifications(container) -> None:
    """Let the e-mail to the user leave before the process ends."""
    if not container.notification_service.wait_until_delivered(_DELIVERY_SECONDS):
        print("Warning: the e-mail to the user was not sent in time.", file=sys.stderr)


def _fail(message: str) -> NoReturn:
    """Explain the failure on stderr and exit with status 1."""
    print(f"Error: {message}", file=sys.stderr)
    sys.exit(1)

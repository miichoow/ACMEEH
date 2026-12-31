"""Admin API harness: the real blueprint and service on top of mocked repositories."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from flask import Flask

from acmeeh.admin.auth import create_token
from acmeeh.admin.models import AdminUser
from acmeeh.admin.routes import admin_bp
from acmeeh.admin.service import AdminUserService
from acmeeh.app.errors import register_error_handlers
from acmeeh.config.settings import AdminApiSettings
from acmeeh.core.types import AdminRole
from acmeeh.services.authorization import AuthorizationService

_SECRET = "test-harness-secret"


class AdminApi:
    """A test client plus the mocks behind it."""

    def __init__(self) -> None:
        settings = AdminApiSettings(
            enabled=True,
            base_path="/api",
            token_secret=_SECRET,
            token_expiry_seconds=3600,
            initial_admin_email="admin@example.com",
            password_length=20,
            default_page_size=50,
            max_page_size=1000,
        )
        self.users = MagicMock()
        self.audit = MagicMock()
        self.orders = MagicMock()
        self.authorizations = MagicMock()
        self.challenges = MagicMock()
        self.certificates = MagicMock()
        self.accounts = MagicMock()
        self.eab = MagicMock()
        self.notifications = MagicMock()
        self.nonces = MagicMock()
        self.notification_service = MagicMock()
        self.admin = self._user("admin", AdminRole.ADMIN)
        self.auditor = self._user("auditor", AdminRole.AUDITOR)
        self.known_users = {u.id: u for u in (self.admin, self.auditor)}
        self.users.find_by_id.side_effect = self.known_users.get
        self.service = AdminUserService(
            self.users,
            self.audit,
            settings,
            self.notification_service,
            eab_repo=self.eab,
            notification_repo=self.notifications,
            cert_repo=self.certificates,
            account_repo=self.accounts,
            order_repo=self.orders,
            authorization_repo=self.authorizations,
            challenge_repo=self.challenges,
            nonce_repo=self.nonces,
            authorization_service=AuthorizationService(
                self.authorizations,
                self.challenges,
                order_repo=self.orders,
                notifier=self.notification_service,
            ),
        )
        self.container = SimpleNamespace(
            admin_service=self.service,
            admin_user_repo=self.users,
            settings=SimpleNamespace(
                admin_api=settings,
                server=SimpleNamespace(external_url="https://acme.test", timeout=30),
            ),
        )
        self.app = Flask("test")
        self.app.config["TESTING"] = True
        self.app.extensions["container"] = self.container
        register_error_handlers(self.app)
        self.app.register_blueprint(admin_bp, url_prefix="/api")

    @staticmethod
    def _user(name: str, role: AdminRole) -> AdminUser:
        return AdminUser(
            id=uuid4(),
            username=name,
            email=f"{name}@example.com",
            password_hash="x",
            role=role,
            enabled=True,
        )

    def call(self, method: str, path: str, *, role: str | None = "admin", **kwargs):
        """Send a request as *role* (``None``: without a token)."""
        headers = {}
        if role is not None:
            token = create_token(getattr(self, role), _SECRET, 3600)
            headers["Authorization"] = f"Bearer {token}"
        return self.app.test_client().open(f"/api{path}", method=method, headers=headers, **kwargs)

    def get(self, path: str, **kwargs):
        return self.call("GET", path, **kwargs)

    def post(self, path: str, **kwargs):
        return self.call("POST", path, **kwargs)

    def audit_entries(self) -> list:
        """Return the audit entries written so far."""
        return [c.args[0] for c in self.audit.create.call_args_list]


@pytest.fixture()
def api() -> AdminApi:
    return AdminApi()

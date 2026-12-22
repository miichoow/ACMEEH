"""Admin API: revocation of a single ACME account."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from flask import Flask

from acmeeh.admin.auth import create_token
from acmeeh.admin.models import AdminUser
from acmeeh.admin.routes import admin_bp
from acmeeh.admin.service import AdminUserService
from acmeeh.app.errors import AcmeProblem, register_error_handlers
from acmeeh.config.settings import AdminApiSettings
from acmeeh.core.types import AccountStatus, AdminRole
from acmeeh.models.account import Account
from acmeeh.services.account import AccountService


def _setup(status=AccountStatus.VALID, kid="web-01"):
    account = Account(id=uuid4(), jwk_thumbprint="tp", jwk={}, status=status)
    accounts = MagicMock()
    accounts.find_by_id.side_effect = lambda i: account if i == account.id else None
    accounts.find_eab_kids_for_accounts.return_value = {account.id: kid} if kid else {}
    acme = MagicMock()
    acme.revoke.return_value = (
        replace(account, status=AccountStatus.REVOKED) if status == AccountStatus.VALID else None
    )
    audit = MagicMock()
    service = AdminUserService(
        MagicMock(), audit, MagicMock(), account_repo=accounts, account_service=acme
    )
    return service, account, acme, audit


@pytest.mark.parametrize("kid", ["web-01", None])
def test_revokes_and_audits(kid):
    service, account, acme, audit = _setup(kid=kid)
    revoked, found_kid = service.revoke_account(account.id, reason="retired host")
    assert revoked.status == AccountStatus.REVOKED
    assert found_kid == kid
    acme.revoke.assert_called_once_with(
        account.id, reason="admin:retired host", public_reason="revoked by an administrator"
    )
    entry = audit.create.call_args.args[0]
    assert entry.action == "revoke_account"
    expected = {"account_id": str(account.id), "reason": "retired host"}
    assert entry.details == (expected | {"eab_kid": kid} if kid else expected)


def test_reason_is_not_sent_to_the_account_owner():
    """The owner may be the intruder: the e-mail must not tell what the admin wrote."""
    _, account, _, audit = _setup()
    revoked = replace(account, status=AccountStatus.REVOKED)
    accounts, notifier = MagicMock(), MagicMock()
    accounts.find_by_id.return_value = account
    accounts.revoke.return_value = revoked
    accounts.find_eab_kids_for_accounts.return_value = {}
    acme = AccountService(
        accounts, MagicMock(), MagicMock(), MagicMock(), notification_service=notifier
    )
    service = AdminUserService(
        MagicMock(), audit, MagicMock(), account_repo=accounts, account_service=acme
    )
    service.revoke_account(account.id, reason="suspected compromise")
    context = notifier.notify.call_args.args[2]
    assert context["reason"] == "revoked by an administrator"
    assert "suspected" not in str(notifier.mock_calls)
    assert audit.create.call_args.args[0].details["reason"] == "suspected compromise"


@pytest.mark.parametrize(
    ("status", "message"),
    [
        (AccountStatus.REVOKED, "Account is already revoked"),
        (AccountStatus.DEACTIVATED, "Account is deactivated"),
    ],
)
def test_not_valid_is_a_conflict(status, message):
    service, account, _, audit = _setup(status)
    with pytest.raises(AcmeProblem) as exc_info:
        service.revoke_account(account.id)
    assert (exc_info.value.status, exc_info.value.detail) == (409, message)
    audit.create.assert_not_called()


def test_unknown_account():
    service, _, acme, _ = _setup()
    with pytest.raises(AcmeProblem) as exc_info:
        service.revoke_account(uuid4())
    assert exc_info.value.status == 404
    acme.revoke.assert_not_called()


@pytest.mark.parametrize(
    ("role", "kwargs", "status"),
    [
        (AdminRole.ADMIN, {}, 200),
        (AdminRole.ADMIN, {"json": {"reason": "retired"}}, 200),
        (AdminRole.ADMIN, {"json": {"reason": 5}}, 400),
        (AdminRole.ADMIN, {"json": {"reason": "x" * 256}}, 400),
        (AdminRole.ADMIN, {"json": {"reason": "retir\u00e9 du parc"}}, 200),
        (AdminRole.ADMIN, {"json": {"reason": "x\nforged log line"}}, 400),
        (AdminRole.ADMIN, {"json": {"reason": "x\rforged log line"}}, 400),
        (AdminRole.ADMIN, {"json": {"reason": "x\x1b[31m"}}, 400),
        (AdminRole.ADMIN, {"json": {"reason": "x\u2028forged log line"}}, 400),
        (AdminRole.AUDITOR, {}, 403),
    ],
)
def test_route(role, kwargs, status):
    _, account, _, _ = _setup()
    service = MagicMock()
    service.revoke_account.return_value = (replace(account, status=AccountStatus.REVOKED), "web-01")
    user = AdminUser(
        id=uuid4(), username="u", email="u@e.lu", password_hash="x", role=role, enabled=True
    )
    settings = AdminApiSettings(
        enabled=True,
        base_path="/api",
        token_secret="s",
        token_expiry_seconds=3600,
        initial_admin_email="",
        password_length=20,
        default_page_size=50,
        max_page_size=1000,
    )
    app = Flask("revoke-account")
    app.extensions["container"] = SimpleNamespace(
        admin_service=service,
        admin_user_repo=SimpleNamespace(find_by_id=lambda _: user),
        settings=SimpleNamespace(admin_api=settings),
    )
    register_error_handlers(app)
    app.register_blueprint(admin_bp, url_prefix="/api")
    resp = app.test_client().post(
        f"/api/accounts/{account.id}/revoke",
        headers={"Authorization": f"Bearer {create_token(user, 's', 3600)}"},
        **kwargs,
    )
    assert resp.status_code == status
    if status == 200:
        assert (resp.get_json()["status"], resp.get_json()["eab_kid"]) == ("revoked", "web-01")
    else:
        service.revoke_account.assert_not_called()

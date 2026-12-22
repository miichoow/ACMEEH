"""Free-text description recorded with the admin operations on EABs, domains and accounts."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from flask import Flask

from acmeeh.admin.auth import create_token
from acmeeh.admin.description import current_description
from acmeeh.admin.models import AdminUser, AllowedIdentifier, EabCredential
from acmeeh.admin.routes import admin_bp
from acmeeh.admin.service import AdminUserService
from acmeeh.app.errors import register_error_handlers
from acmeeh.config.settings import AdminApiSettings
from acmeeh.core.types import AccountStatus, AdminRole
from acmeeh.models.account import Account

A, B = uuid4(), uuid4()
USER = AdminUser(
    id=uuid4(), username="u", email="u@e.lu", password_hash="x", role=AdminRole.ADMIN, enabled=True
)
SETTINGS = AdminApiSettings(
    enabled=True,
    base_path="/api",
    token_secret="s",
    token_expiry_seconds=3600,
    initial_admin_email="",
    password_length=20,
    default_page_size=50,
    max_page_size=1000,
)
ROUTES = [
    ("POST", "/eab", "create_eab", {"kid": "k"}),
    ("POST", f"/eab/{A}/revoke", "revoke_eab", {}),
    ("POST", f"/eab/{A}/rotate-hmac", "rotate_eab_hmac", {}),
    ("PATCH", f"/eab/{A}", "set_eab_max_accounts", {"max_accounts": 2}),
    ("PUT", f"/eab/{A}/allowed-identifiers/{B}", "add_eab_identifier", {}),
    ("DELETE", f"/eab/{A}/allowed-identifiers/{B}", "remove_eab_identifier", {}),
    ("POST", "/allowed-identifiers", "create_allowed_identifier", {"type": "dns", "value": "a.lu"}),
    ("DELETE", f"/allowed-identifiers/{A}", "delete_allowed_identifier", {}),
    ("PUT", f"/allowed-identifiers/{A}/accounts/{B}", "add_identifier_account", {}),
    ("DELETE", f"/allowed-identifiers/{A}/accounts/{B}", "remove_identifier_account", {}),
    ("POST", f"/accounts/{A}/revoke", "revoke_account", {}),
]
RESULTS = {
    "create_eab": EabCredential(id=A, kid="k", hmac_key="h"),
    "revoke_eab": EabCredential(id=A, kid="k", hmac_key="h"),
    "rotate_eab_hmac": EabCredential(id=A, kid="k", hmac_key="h"),
    "set_eab_max_accounts": EabCredential(id=A, kid="k", hmac_key="h"),
    "create_allowed_identifier": AllowedIdentifier(
        id=A, identifier_type="dns", identifier_value="a.lu"
    ),
    "revoke_account": (
        Account(id=A, jwk_thumbprint="t", jwk={}, status=AccountStatus.REVOKED),
        None,
    ),
}


@pytest.fixture()
def service():
    return MagicMock(eab_usage=MagicMock(return_value={}))


@pytest.fixture()
def call(service):
    def _call(method, path, *, settings=SETTINGS, **kwargs):
        app = Flask("description")
        app.extensions["container"] = SimpleNamespace(
            admin_service=service,
            admin_user_repo=SimpleNamespace(find_by_id=lambda _: USER),
            settings=SimpleNamespace(admin_api=settings),
        )
        register_error_handlers(app)
        app.register_blueprint(admin_bp, url_prefix="/api")
        headers = {"Authorization": f"Bearer {create_token(USER, 's', 3600)}"}
        return app.test_client().open(f"/api{path}", method=method, headers=headers, **kwargs)

    return _call


@pytest.mark.parametrize(("method", "path", "operation", "body"), ROUTES)
def test_every_operation_receives_the_description(call, service, method, path, operation, body):
    seen = []

    def record(*args, **kwargs):
        seen.append(current_description())
        return RESULTS.get(operation)

    getattr(service, operation).side_effect = record
    resp = call(method, path, json={**body, "description": "  INC-1234\r\nadd host "})
    assert resp.status_code < 300
    resp = call(method, path, **({"json": body} if body else {}))
    assert resp.status_code < 300
    assert seen == ["INC-1234\nadd host", None]
    assert current_description() is None


@pytest.mark.parametrize(("method", "path", "operation", "body"), ROUTES)
def test_required_description(call, service, method, path, operation, body):
    strict = replace(SETTINGS, require_description=True)
    for sent in ({}, {"description": "   "}, {"description": None}):
        resp = call(method, path, settings=strict, json={**body, **sent})
        assert resp.status_code == 400
        assert "'description' is required" in resp.get_data(as_text=True)
    getattr(service, operation).assert_not_called()


@pytest.mark.parametrize("bad", [5, ["x"], "x" * 1025, "a\tb", "a\x1bb", "a\x00b"])
@pytest.mark.parametrize("method", ["PUT", "DELETE"])
def test_invalid_description(call, service, method, bad):
    path = f"/eab/{A}/allowed-identifiers/{B}"
    assert call(method, path, json={"description": bad}).status_code == 400
    service.add_eab_identifier.assert_not_called()
    service.remove_eab_identifier.assert_not_called()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"data": "{not json", "content_type": "application/json"},
        {"data": '{"description": "x"}', "content_type": "text/plain"},
        {"data": "[1]", "content_type": "application/json"},
        {"query_string": {"description": "x"}},
    ],
    ids=["invalid-json", "content-type", "not-an-object", "in-the-url"],
)
def test_a_description_is_never_lost_silently(call, service, kwargs):
    resp = call("DELETE", f"/eab/{A}/allowed-identifiers/{B}", **kwargs)
    assert resp.status_code == 400
    service.remove_eab_identifier.assert_not_called()


def test_longest_description_is_accepted(call, service):
    path = f"/eab/{A}/allowed-identifiers/{B}"
    assert call("DELETE", path, json={"description": "é" * 1024}).status_code == 204


def test_description_reaches_the_audit_log_and_the_hook(call):
    audit, hooks, allowlist = MagicMock(), MagicMock(), MagicMock()
    allowlist.create.side_effect = lambda ident: ident
    allowlist.find_by_type_value.return_value = None
    real = AdminUserService(
        MagicMock(), audit, SETTINGS, allowlist_repo=allowlist, hook_registry=hooks
    )
    ident = AllowedIdentifier(id=A, identifier_type="dns", identifier_value="a.lu")
    allowlist.find_by_id.return_value = ident

    app = Flask("audit")
    app.extensions["container"] = SimpleNamespace(
        admin_service=real,
        admin_user_repo=SimpleNamespace(find_by_id=lambda _: USER),
        settings=SimpleNamespace(admin_api=SETTINGS),
    )
    register_error_handlers(app)
    app.register_blueprint(admin_bp, url_prefix="/api")
    resp = app.test_client().delete(
        f"/api/allowed-identifiers/{A}",
        headers={"Authorization": f"Bearer {create_token(USER, 's', 3600)}"},
        json={"description": "INC-7"},
    )
    assert resp.status_code == 204
    assert audit.create.call_args.args[0].details["description"] == "INC-7"
    assert hooks.dispatch.call_args.args[1]["details"]["description"] == "INC-7"

"""Admin API routes: EAB linkage endpoints, empty request bodies and a few
query/filter edge cases."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from flask import Flask

from acmeeh.admin.auth import create_token
from acmeeh.admin.models import AdminUser, CsrProfile
from acmeeh.admin.routes import admin_bp
from acmeeh.app.errors import register_error_handlers
from acmeeh.config.settings import AdminApiSettings
from acmeeh.core.types import AdminRole

_SECRET = "test-secret"


class _UserRepo:
    def __init__(self, user):
        self._user = user

    def find_by_id(self, user_id):
        return self._user if user_id == self._user.id else None


class _Container:
    def __init__(self, admin_service, user):
        self.admin_service = admin_service
        self.admin_user_repo = _UserRepo(user)
        self.settings = SimpleNamespace(
            admin_api=AdminApiSettings(
                enabled=True,
                base_path="/api",
                token_secret=_SECRET,
                token_expiry_seconds=3600,
                initial_admin_email="admin@example.com",
                password_length=20,
                default_page_size=50,
                max_page_size=100,
            )
        )
        self.certificates = MagicMock()
        self.crl_manager = None


@pytest.fixture()
def user():
    return AdminUser(
        id=uuid4(),
        username="admin",
        email="admin@example.com",
        password_hash="x",
        role=AdminRole.ADMIN,
        enabled=True,
    )


@pytest.fixture()
def service():
    return MagicMock()


@pytest.fixture()
def client(service, user):
    app = Flask("admin-test")
    app.config["TESTING"] = True
    app.extensions["container"] = _Container(service, user)
    register_error_handlers(app)
    app.register_blueprint(admin_bp, url_prefix="/api")
    return app.test_client()


@pytest.fixture()
def auth(user):
    return {"Authorization": f"Bearer {create_token(user, _SECRET, 3600)}"}


@pytest.fixture(autouse=True)
def _no_security_events():
    with patch("acmeeh.admin.routes.security_events"):
        yield


EAB = uuid4()
OTHER = uuid4()


class TestEabLinkageRoutes:
    def test_list_identifiers(self, client, auth, service):
        service.list_eab_identifiers.return_value = []
        resp = client.get(f"/api/eab/{EAB}/allowed-identifiers", headers=auth)
        assert resp.status_code == 200
        assert resp.get_json() == []
        service.list_eab_identifiers.assert_called_once_with(EAB)

    @pytest.mark.parametrize(
        ("http", "path", "method"),
        [
            ("put", "allowed-identifiers", "add_eab_identifier"),
            ("delete", "allowed-identifiers", "remove_eab_identifier"),
            ("put", "csr-profile", "assign_eab_csr_profile"),
            ("delete", "csr-profile", "unassign_eab_csr_profile"),
        ],
    )
    def test_link_and_unlink(self, client, auth, service, user, http, path, method):
        resp = getattr(client, http)(f"/api/eab/{EAB}/{path}/{OTHER}", headers=auth)
        assert resp.status_code == 204
        args, kwargs = getattr(service, method).call_args
        assert args == (EAB, OTHER)
        assert kwargs["actor_id"] == user.id

    def test_get_csr_profile_none(self, client, auth, service):
        service.get_eab_csr_profile.return_value = None
        resp = client.get(f"/api/eab/{EAB}/csr-profile", headers=auth)
        assert resp.status_code == 200
        assert resp.get_json() is None

    def test_get_csr_profile(self, client, auth, service):
        profile = CsrProfile(id=uuid4(), name="web", profile_data={"a": 1})
        service.get_eab_csr_profile.return_value = profile
        resp = client.get(f"/api/eab/{EAB}/csr-profile", headers=auth)
        assert resp.status_code == 200
        assert resp.get_json()["name"] == "web"


@pytest.mark.parametrize(
    ("http", "path", "needs_auth"),
    [
        ("post", "/api/auth/login", False),
        ("post", "/api/users", True),
        ("patch", f"/api/users/{uuid4()}", True),
        ("post", "/api/eab", True),
        ("post", "/api/allowed-identifiers", True),
        ("post", "/api/csr-profile", True),
        ("post", f"/api/csr-profiles/{uuid4()}/validate", True),
        ("put", f"/api/csr-profile/{uuid4()}", True),
    ],
)
@pytest.mark.parametrize(
    "body",
    [
        {"json": {}},  # passes the blueprint's JSON-object guard, rejected by the route
        {"data": "x=1", "content_type": "application/x-www-form-urlencoded"},  # not JSON at all
    ],
    ids=["empty-object", "non-json"],
)
def test_empty_body_is_rejected(client, auth, service, http, path, needs_auth, body):
    headers = auth if needs_auth else {}
    resp = getattr(client, http)(path, headers=headers, **body)
    assert resp.status_code == 400
    assert service.method_calls == []


def test_audit_log_limit_above_max(client, auth):
    resp = client.get("/api/audit-log?limit=101", headers=auth)
    assert resp.status_code == 400


class TestBulkRevokeFilters:
    def test_body_without_filter(self, client, auth):
        resp = client.post("/api/certificates/bulk-revoke", headers=auth, json={"dry_run": True})
        assert resp.status_code == 400
        assert "'filter'" in resp.get_json()["detail"]

    def test_single_serial_number_is_normalised(self, client, auth, service):
        service.search_certificates.return_value = []
        resp = client.post(
            "/api/certificates/bulk-revoke",
            headers=auth,
            json={"filter": {"serial_number": "abc123"}, "dry_run": True},
        )
        assert resp.status_code == 200
        filters = service.search_certificates.call_args.args[0]
        assert filters["serial_numbers"] == ["abc123"]

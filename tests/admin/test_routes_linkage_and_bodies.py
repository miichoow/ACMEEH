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
            server=SimpleNamespace(timeout=30),
            admin_api=AdminApiSettings(
                enabled=True,
                base_path="/api",
                token_secret=_SECRET,
                token_expiry_seconds=3600,
                initial_admin_email="admin@example.com",
                password_length=20,
                default_page_size=50,
                max_page_size=100,
            ),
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


class TestBulkRevokeValidation:
    """Strict filter validation and confirmation of large revocations (BUG-053)."""

    @staticmethod
    def _post(client, auth, body):
        return client.post("/api/certificates/bulk-revoke", headers=auth, json=body)

    @pytest.mark.parametrize(
        "filt",
        [{}, {"domain": ""}, {"serial_numbers": []}, {"account_id": None}],
    )
    def test_empty_filter_rejected(self, client, auth, service, filt):
        resp = self._post(client, auth, {"filter": filt, "dry_run": True})
        assert resp.status_code == 400
        assert "at least one" in resp.get_json()["detail"]
        service.search_certificates.assert_not_called()

    @pytest.mark.parametrize(
        "filt",
        [
            {"domain": False},
            {"domain": 0},
            {"account_id": 0},
            {"serial_number": False},
            {"serial_numbers": {}},
            {"serial_numbers": [1]},
            {"issued_before": False},
            {"expiring_before": 0},
        ],
    )
    def test_criterion_of_wrong_type_rejected(self, client, auth, service, filt):
        """A falsy criterion of another type must not leave only 'status = active' (BUG-085)."""
        resp = self._post(client, auth, {"filter": filt, "dry_run": True})
        assert resp.status_code == 400
        service.search_certificates.assert_not_called()

    @pytest.mark.parametrize("reason", [6, 8])
    def test_reason_not_offered_to_admins_rejected(self, client, auth, service, reason):
        """certificateHold (6) and removeFromCRL (8) are not admin revocation reasons."""
        resp = self._post(client, auth, {"filter": {"domain": "a.test"}, "reason": reason})
        assert resp.status_code == 400
        assert "allowed codes" in resp.get_json()["detail"]
        service.search_certificates.assert_not_called()

    @pytest.mark.parametrize("reason", [True, 1.0, "1"])
    def test_reason_must_be_an_integer(self, client, auth, service, reason):
        """BUG-084: ``true`` / ``1.0`` must not become keyCompromise (1)."""
        resp = self._post(client, auth, {"filter": {"domain": "a.test"}, "reason": reason})
        assert resp.status_code == 400
        assert "revocation reason" in resp.get_json()["detail"]
        service.search_certificates.assert_not_called()

    def test_domain_reduced_to_nothing_rejected(self, client, auth, service):
        resp = self._post(client, auth, {"filter": {"domain": " . "}, "dry_run": True})
        assert resp.status_code == 400
        service.search_certificates.assert_not_called()

    def test_unknown_key_rejected(self, client, auth, service):
        resp = self._post(client, auth, {"filter": {"domian": "a.test"}, "dry_run": True})
        assert resp.status_code == 400
        assert "domian" in resp.get_json()["detail"]
        service.search_certificates.assert_not_called()

    def test_invalid_account_id_rejected(self, client, auth):
        resp = self._post(client, auth, {"filter": {"account_id": "nope"}, "dry_run": True})
        assert resp.status_code == 400

    def test_invalid_date_rejected(self, client, auth):
        resp = self._post(client, auth, {"filter": {"issued_after": "yesterday"}, "dry_run": True})
        assert resp.status_code == 400
        assert "issued_after" in resp.get_json()["detail"]

    def test_serial_numbers_must_be_list(self, client, auth):
        resp = self._post(client, auth, {"filter": {"serial_numbers": "abc"}, "dry_run": True})
        assert resp.status_code == 400

    def test_date_filters_are_mapped_and_normalised(self, client, auth, service):
        service.search_certificates.return_value = []
        acct = uuid4()
        resp = self._post(
            client,
            auth,
            {
                "filter": {
                    "account_id": str(acct),
                    "domain": "Example.COM.",
                    "issued_after": "2026-01-01T00:00:00Z",
                    "issued_before": "2026-06-01T00:00:00",
                    "expiring_before": "2027-01-01T00:00:00+00:00",
                },
                "dry_run": True,
            },
        )
        assert resp.status_code == 200
        filters = service.search_certificates.call_args.args[0]
        assert filters["account_id"] == str(acct)
        assert filters["domain"] == "example.com"
        assert filters["issued_after"].tzinfo is not None
        assert filters["issued_before"].tzinfo is not None
        assert filters["expiring_before"].year == 2027
        assert filters["status"] == "active"

    def test_large_revocation_requires_confirmation(self, client, auth, service):
        certs = [
            SimpleNamespace(id=uuid4(), serial_number=f"{i:04x}", revoked_at=None)
            for i in range(101)
        ]
        service.search_certificates.return_value = certs
        resp = self._post(client, auth, {"filter": {"domain": "a.test"}})
        assert resp.status_code == 409
        assert "confirm_count" in resp.get_json()["detail"]

    def test_large_revocation_with_confirmation(self, client, auth, service):
        certs = [
            SimpleNamespace(id=uuid4(), serial_number=f"{i:04x}", revoked_at=None)
            for i in range(101)
        ]
        service.search_certificates.return_value = certs
        cert_service = MagicMock()
        client.application.extensions["container"].certificate_service = cert_service
        resp = self._post(client, auth, {"filter": {"domain": "a.test"}, "confirm_count": 101})
        assert resp.status_code == 200
        assert resp.get_json()["revoked"] == 101
        assert cert_service.revoke_by_admin.call_count == 101

    def test_acme_problem_is_reported_per_certificate(self, client, auth, service):
        from acmeeh.app.errors import AcmeProblem

        certs = [SimpleNamespace(id=uuid4(), serial_number="aa", revoked_at=None)]
        service.search_certificates.return_value = certs
        cert_service = MagicMock()
        cert_service.revoke_by_admin.side_effect = AcmeProblem(
            "urn:ietf:params:acme:error:serverInternal", "upstream down", status=503
        )
        client.application.extensions["container"].certificate_service = cert_service
        resp = self._post(client, auth, {"filter": {"serial_number": "aa"}, "reason": 1})
        data = resp.get_json()
        assert data["revoked"] == 0
        assert data["errors"] == [{"serial_number": "aa", "error": "upstream down"}]
        cert_service.revoke_by_admin.assert_called_once_with(certs[0], 1)

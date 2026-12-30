"""POST /certificates/{serial}/revoke."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from acmeeh.ca.base import CAError
from acmeeh.core.types import RevocationReason
from acmeeh.models.certificate import Certificate
from acmeeh.services.certificate import CertificateService


@pytest.fixture()
def cert(api):
    """A certificate behind the real certificate service; only the CA and the database are fake."""
    now = datetime.now(UTC)
    certificate = Certificate(
        id=uuid4(),
        account_id=uuid4(),
        order_id=uuid4(),
        serial_number="0a1b",
        fingerprint="ff",
        pem_chain="-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n",
        not_before_cert=now,
        not_after_cert=now + timedelta(days=30),
    )
    store = {certificate.id: certificate}

    def revoke(cert_id, reason):
        if store[cert_id].revoked_at is not None:
            return None
        store[cert_id] = replace(store[cert_id], revoked_at=now, revocation_reason=reason)
        return store[cert_id]

    repo = api.certificates
    repo.find_by_id.side_effect = store.get
    repo.find_by_serial.side_effect = lambda s: next(
        (c for c in store.values() if c.serial_number == s), None
    )
    repo.revoke.side_effect = revoke
    api.backend = MagicMock(revoke_upstream_first=False)
    api.container.certificate_service = CertificateService(
        repo, api.orders, MagicMock(), api.backend
    )
    return certificate


def test_the_reason_unspecified_is_shown(api, cert):
    """Its code is 0, which is not the absence of a reason."""
    body = api.post("/certificates/0a1b/revoke", json={"reason": 0}).get_json()
    assert body["revocation_reason"] == "UNSPECIFIED"


def test_revoke(api, cert):
    resp = api.post("/certificates/0a1b/revoke", json={"reason": 4, "description": "INC-1"})
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["id"] == str(cert.id)
    assert body["revoked_at"]
    assert body["revocation_reason"] == RevocationReason.SUPERSEDED.name
    assert api.backend.revoke.call_args.kwargs["serial_number"] == "0a1b"
    (entry,) = api.audit_entries()
    assert entry.action == "revoke_certificate"
    assert entry.user_id == api.admin.id
    assert entry.details == {
        "certificate_id": str(cert.id),
        "serial_number": "0a1b",
        "account_id": str(cert.account_id),
        "reason": RevocationReason.SUPERSEDED.name,
        "description": "INC-1",
    }


def test_the_body_is_optional(api, cert):
    assert api.post("/certificates/0a1b/revoke").status_code == 200
    (entry,) = api.audit_entries()
    assert entry.details["reason"] == RevocationReason.UNSPECIFIED.name


def test_a_second_revocation_is_a_conflict(api, cert):
    api.post("/certificates/0a1b/revoke")
    resp = api.post("/certificates/0a1b/revoke")
    assert resp.status_code == 409
    assert resp.get_json()["type"] == "urn:acmeeh:admin:error:conflict"
    api.backend.revoke.assert_called_once()
    assert len(api.audit_entries()) == 1


@pytest.mark.parametrize("reason", [6, 7, 8, 99, -1, "4", True, 4.0, [4]])
def test_refused_reason(api, cert, reason):
    assert api.post("/certificates/0a1b/revoke", json={"reason": reason}).status_code == 400
    api.certificates.revoke.assert_not_called()


def test_unknown_serial(api, cert):
    assert api.post("/certificates/ffff/revoke").status_code == 404
    api.certificates.revoke.assert_not_called()


def test_an_external_ca_that_fails_leaves_the_certificate_valid(api, cert):
    api.backend.revoke_upstream_first = True
    api.backend.revoke.side_effect = CAError("down")
    assert api.post("/certificates/0a1b/revoke").status_code == 503
    api.certificates.revoke.assert_not_called()
    assert api.audit_entries() == []


@pytest.mark.parametrize(("role", "status"), [("auditor", 403), (None, 401)])
def test_admins_only(api, cert, role, status):
    assert api.post("/certificates/0a1b/revoke", role=role).status_code == status
    api.certificates.revoke.assert_not_called()

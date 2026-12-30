"""GET /certificates/by-id/{id}."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest

from acmeeh.models.certificate import Certificate


def _certificate() -> Certificate:
    return Certificate(
        id=uuid4(),
        account_id=uuid4(),
        order_id=uuid4(),
        serial_number="0a1b",
        fingerprint="ab" * 32,
        pem_chain="pem",
        not_before_cert=datetime(2026, 12, 1, tzinfo=UTC),
        not_after_cert=datetime(2027, 3, 1, tzinfo=UTC),
        public_key_fingerprint="cd" * 32,
    )


@pytest.mark.parametrize("role", ["admin", "auditor"])
def test_the_certificate_of_an_order(api, role):
    cert = _certificate()
    api.certificates.find_by_id.return_value = cert
    resp = api.get(f"/certificates/by-id/{cert.id}", role=role)
    assert resp.status_code == 200
    body = resp.get_json()
    assert (body["id"], body["serial_number"]) == (str(cert.id), "0a1b")
    assert body["order_id"] == str(cert.order_id)
    api.certificates.find_by_id.assert_called_once_with(cert.id)


def test_unknown_certificate(api):
    api.certificates.find_by_id.return_value = None
    assert api.get(f"/certificates/by-id/{uuid4()}").status_code == 404


def test_an_id_that_is_not_a_uuid(api):
    assert api.get("/certificates/by-id/0a1b").status_code == 404
    api.certificates.find_by_id.assert_not_called()


def test_requires_a_token(api):
    assert api.get(f"/certificates/by-id/{uuid4()}", role=None).status_code == 401

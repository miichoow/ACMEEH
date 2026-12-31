"""Filters of GET /certificates and of the bulk revocation: public key, EAB, issue date."""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from acmeeh.models.certificate import Certificate

KEY = "0123456789abcdef" * 4
AS_OPENSSL_X509 = ":".join(KEY[i : i + 2] for i in range(0, 64, 2)).upper()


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
        public_key_fingerprint=KEY,
    )


@pytest.mark.parametrize("typed", [KEY, KEY.upper(), AS_OPENSSL_X509])
def test_search_by_public_key(api, typed):
    api.certificates.search.return_value = [_certificate()]
    resp = api.get("/certificates", query_string={"public_key_fingerprint": typed})
    assert resp.status_code == 200
    assert resp.get_json()[0]["public_key_fingerprint"] == KEY
    assert api.certificates.search.call_args.args[0] == {"public_key_fingerprint": KEY}


def test_search_by_eab_and_issue_date(api):
    api.certificates.search.return_value = []
    query = {
        "eab_kid": "team-a",
        "issued_after": "2026-12-01",
        "issued_before": "2026-12-02T00:00:00Z",
    }
    assert api.get("/certificates", query_string=query).status_code == 200
    assert api.certificates.search.call_args.args[0] == {
        "eab_kid": "team-a",
        "issued_after": datetime(2026, 12, 1, tzinfo=UTC),
        "issued_before": datetime(2026, 12, 2, tzinfo=UTC),
    }


@pytest.mark.parametrize(
    "query",
    ["public_key_fingerprint=abcd", "public_key_fingerprint=" + "g" * 64, "issued_after=nope"],
)
def test_invalid_filters_are_refused(api, query):
    assert api.get(f"/certificates?{query}").status_code == 400
    api.certificates.search.assert_not_called()


def _bulk_revoke(api, key, **body):
    api.container.certificate_service = MagicMock()
    body["filter"] = {"public_key_fingerprint": key}
    return api.post("/certificates/bulk-revoke", json=body)


def test_bulk_revoke_by_public_key(api):
    cert = _certificate()
    api.certificates.search.return_value = [cert]
    resp = _bulk_revoke(api, AS_OPENSSL_X509, reason=1)
    assert resp.get_json()["revoked"] == 1
    assert api.certificates.search.call_args.args[0] == {
        "public_key_fingerprint": KEY,
        "status": "active",
    }
    api.container.certificate_service.revoke_by_admin.assert_called_once_with(cert, 1)


@pytest.mark.parametrize("key", ["", "abcd", 5, None, [KEY]])
def test_bulk_revoke_refuses_a_malformed_key(api, key):
    """It must never fall back to every active certificate."""
    assert _bulk_revoke(api, key).status_code == 400
    api.certificates.search.assert_not_called()
    api.container.certificate_service.revoke_by_admin.assert_not_called()


@pytest.mark.parametrize("path", ["bulk-revoke", "request-renewal"])
def test_bulk_requests_by_eab(api, path):
    api.container.renewal_info_service = object()
    api.certificates.search.return_value = [_certificate()]
    api.certificates.count_matching.return_value = 1
    body = {"filter": {"eab_kid": "team-a"}, "dry_run": True}
    resp = api.post(f"/certificates/{path}", json=body)
    assert resp.status_code == 200
    assert resp.get_json()["matching_certificates"] == 1
    assert api.certificates.search.call_args.args[0] == {"eab_kid": "team-a", "status": "active"}


@pytest.mark.parametrize("path", ["bulk-revoke", "request-renewal"])
@pytest.mark.parametrize("kid", ["", 5, False, ["team-a"]])
def test_bulk_requests_refuse_a_malformed_eab(api, path, kid):
    """It must never fall back to every active certificate."""
    api.container.renewal_info_service = object()
    resp = api.post(f"/certificates/{path}", json={"filter": {"eab_kid": kid}, "dry_run": True})
    assert resp.status_code == 400
    api.certificates.search.assert_not_called()

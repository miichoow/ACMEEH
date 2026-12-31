"""POST /certificates/bulk-revoke when more certificates match than one request revokes."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from acmeeh.admin import routes

URL = "/certificates/bulk-revoke"
BODY = {"filter": {"domain": "a.example"}}


@pytest.fixture(autouse=True)
def _five_certificates(api, monkeypatch):
    monkeypatch.setattr(routes, "_BULK_REVOKE_LIMIT", 3)
    monkeypatch.setattr(routes, "_BULK_CONFIRM_THRESHOLD", 1)
    api.container.certificate_service = MagicMock()
    certs = [SimpleNamespace(serial_number=str(i), revoked_at=None) for i in range(5)]
    api.certificates.search.side_effect = lambda filters, limit, offset: certs[:limit]
    api.certificates.count_matching.return_value = 5


def test_dry_run_counts_every_certificate(api):
    data = api.post(URL, json={**BODY, "dry_run": True}).get_json()
    assert data["matching_certificates"] == 5


def test_the_total_has_to_be_confirmed(api):
    resp = api.post(URL, json={**BODY, "confirm_count": 3})
    assert resp.status_code == 409
    assert "'confirm_count': 5" in resp.get_json()["detail"]
    api.container.certificate_service.revoke_by_admin.assert_not_called()


def test_the_rest_is_reported(api):
    resp = api.post(URL, json={**BODY, "confirm_count": 5})
    assert resp.get_json() == {"revoked": 3, "errors": [], "total_matched": 5, "remaining": 2}
    assert api.container.certificate_service.revoke_by_admin.call_count == 3
    (entry,) = api.audit_entries()
    assert entry.details["revoked"] == 3
    assert entry.details["remaining"] == 2


def test_nothing_remains_below_the_limit(api, monkeypatch):
    monkeypatch.setattr(routes, "_BULK_REVOKE_LIMIT", 10)
    resp = api.post(URL, json={**BODY, "confirm_count": 5})
    assert resp.get_json() == {"revoked": 5, "errors": [], "total_matched": 5, "remaining": 0}
    assert "remaining" not in api.audit_entries()[0].details


@pytest.mark.parametrize(
    ("timeout", "seconds_each", "revoked"),
    [
        (30, 6, 3),  # 15 seconds, although the worker has 30
        (300, 6, 3),  # never more than 15: clients and proxies do not wait longer
        (4, 1, 2),
        (1, 60, 1),  # always one, otherwise repeating the request would lead nowhere
        (30, 1, 5),
    ],
)
def test_it_stops_before_the_worker_is_killed(api, monkeypatch, timeout, seconds_each, revoked):
    monkeypatch.setattr(routes, "_BULK_REVOKE_LIMIT", 10)
    api.container.settings.server.timeout = timeout
    clock = [1000.0]
    monkeypatch.setattr(routes, "_time", SimpleNamespace(monotonic=lambda: clock[0]))

    def revoke(cert, reason):
        clock[0] += seconds_each

    api.container.certificate_service.revoke_by_admin.side_effect = revoke
    data = api.post(URL, json={**BODY, "confirm_count": 5}).get_json()
    assert data == {
        "revoked": revoked,
        "errors": [],
        "total_matched": 5,
        "remaining": 5 - revoked,
    }
    (entry,) = api.audit_entries()
    assert entry.details["revoked"] == revoked
    assert entry.details.get("remaining", 0) == 5 - revoked

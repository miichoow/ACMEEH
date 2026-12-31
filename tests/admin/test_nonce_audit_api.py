"""GET /nonce-audit."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

URL = "/nonce-audit"
DAY = datetime(2026, 12, 1, tzinfo=UTC)


def _entry(nonce: str) -> dict:
    return {"nonce": nonce, "client_ip": "192.0.2.1", "consumed_at": DAY}


@pytest.mark.parametrize("role", ["admin", "auditor"])
def test_list(api, role):
    api.nonces.list_consumed.return_value = [_entry("n1")]
    resp = api.get(URL, role=role)
    assert resp.status_code == 200
    assert resp.get_json() == [
        {"nonce": "n1", "client_ip": "192.0.2.1", "consumed_at": "2026-12-01T00:00:00+00:00"}
    ]
    assert "Link" not in resp.headers
    api.nonces.list_consumed.assert_called_once_with({}, 51, 0)


def test_filters_and_pages(api):
    api.nonces.list_consumed.return_value = [_entry("n1"), _entry("n2")]
    query = {
        "nonce": "n",
        "client_ip": "192.0.2.1",
        "since": "2026-12-01",
        "until": "2026-12-02T00:00:00Z",
        "limit": 1,
        "offset": 4,
    }
    resp = api.get(URL, query_string=query)
    assert [e["nonce"] for e in resp.get_json()] == ["n1"]
    assert "offset=5" in resp.headers["Link"]
    assert "client_ip=192.0.2.1" in resp.headers["Link"]
    filters = {
        "nonce": "n",
        "client_ip": "192.0.2.1",
        "since": DAY,
        "until": datetime(2026, 12, 2, tzinfo=UTC),
    }
    api.nonces.list_consumed.assert_called_once_with(filters, 2, 4)


@pytest.mark.parametrize("query", ["since=nope", "until=nope", "limit=0", "offset=-1"])
def test_bad_request(api, query):
    assert api.get(f"{URL}?{query}").status_code == 400
    api.nonces.list_consumed.assert_not_called()


def test_needs_a_token(api):
    assert api.get(URL, role=None).status_code == 401

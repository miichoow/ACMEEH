"""POST /certificates/request-renewal."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from psycopg.errors import UndefinedColumn

URL = "/certificates/request-renewal"
BODY = {"filter": {"domain": "WWW.example.com"}}
SEARCHED = {"domain": "www.example.com", "status": "active"}


@pytest.fixture(autouse=True)
def _certificates(api):
    api.container.renewal_info_service = object()
    api.certificates.count_matching.return_value = 2
    api.certificates.request_renewal.return_value = 2
    api.certificates.search.return_value = [
        SimpleNamespace(serial_number="0a"),
        SimpleNamespace(serial_number="0b"),
    ]


def test_request(api):
    resp = api.post(URL, json={**BODY, "description": "New chain"})
    assert resp.status_code == 200
    assert resp.get_json() == {"requested": 2}
    api.certificates.request_renewal.assert_called_once_with(SEARCHED)
    (entry,) = api.audit_entries()
    assert entry.action == "request_renewal"
    assert entry.details == {
        "filter": BODY["filter"],
        "requested": 2,
        "description": "New chain",
    }


def test_dry_run_changes_nothing(api):
    resp = api.post(URL, json={**BODY, "dry_run": True})
    assert resp.get_json() == {
        "dry_run": True,
        "matching_certificates": 2,
        "serial_numbers": ["0a", "0b"],
    }
    api.certificates.request_renewal.assert_not_called()
    assert api.audit_entries() == []


@pytest.mark.parametrize(("confirm", "status"), [({}, 409), ({"confirm_count": 101}, 200)])
def test_many_certificates_need_a_confirmation(api, confirm, status):
    api.certificates.count_matching.return_value = 101
    assert api.post(URL, json={**BODY, **confirm}).status_code == status
    assert api.certificates.request_renewal.call_count == (status == 200)


@pytest.mark.parametrize(
    "body",
    [
        None,
        {},
        {"filter": {}},
        {"filter": []},
        {"filter": {"domain": False}},
        {"filter": {"unknown": "x"}},
        {**BODY, "dry_run": "yes"},
    ],
)
def test_bad_request(api, body):
    assert api.post(URL, json=body).status_code == 400
    api.certificates.request_renewal.assert_not_called()


def test_without_ari(api):
    api.container.renewal_info_service = None
    resp = api.post(URL, json=BODY)
    assert resp.status_code == 503
    assert "ARI is not enabled" in resp.get_json()["detail"]
    api.certificates.request_renewal.assert_not_called()


def test_schema_out_of_date(api):
    api.certificates.request_renewal.side_effect = UndefinedColumn("no such column")
    resp = api.post(URL, json=BODY)
    assert resp.status_code == 503
    assert "acmeeh db migrate" in resp.get_json()["detail"]


@pytest.mark.parametrize(("role", "status"), [("auditor", 403), (None, 401)])
def test_admins_only(api, role, status):
    assert api.post(URL, json=BODY, role=role).status_code == status
    api.certificates.request_renewal.assert_not_called()

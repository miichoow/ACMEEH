"""GET /certificates/export."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from psycopg.errors import UndefinedColumn

from acmeeh.core.types import RevocationReason
from acmeeh.models.certificate import Certificate

URL = "/certificates/export"
DAY = datetime(2026, 1, 2, tzinfo=UTC)


def _cert(serial: str, **kwargs) -> Certificate:
    return Certificate(
        id=uuid4(),
        account_id=uuid4(),
        order_id=uuid4(),
        serial_number=serial,
        fingerprint="ff",
        pem_chain="",
        not_before_cert=DAY,
        not_after_cert=DAY,
        created_at=DAY,
        **kwargs,
    )


@pytest.fixture(autouse=True)
def _pages(api):
    pages = [
        [_cert("01", san_values=["a.example", "*.b.example"])],
        [_cert("02", revoked_at=DAY, revocation_reason=RevocationReason.SUPERSEDED)],
    ]
    api.certificates.iter_pages.side_effect = lambda filters, as_of: iter(pages)
    api.certificates.count_as_of_now.return_value = (2, DAY)


@pytest.mark.parametrize("role", ["admin", "auditor"])
def test_ndjson(api, role):
    resp = api.get(f"{URL}?status=active&domain=a.example&issued_after=2026-01-01", role=role)
    assert resp.status_code == 200
    assert resp.mimetype == "application/x-ndjson"
    assert "certificates.ndjson" in resp.headers["Content-Disposition"]
    rows = [json.loads(line) for line in resp.text.splitlines()]
    assert [r["serial_number"] for r in rows] == ["01", "02"]
    api.certificates.iter_pages.assert_called_once_with(
        {
            "status": "active",
            "domain": "a.example",
            "issued_after": datetime(2026, 1, 1, tzinfo=UTC),
        },
        as_of=DAY,
    )
    (entry,) = api.audit_entries()
    assert entry.action == "export_certificates"
    assert entry.details["format"] == "ndjson"
    assert entry.details["filters"]["issued_after"] == "2026-01-01T00:00:00+00:00"


def test_csv_has_the_fields_of_the_json(api):
    fields = set(json.loads(api.get(URL).text.splitlines()[0]))
    resp = api.get(f"{URL}?format=csv")
    assert resp.mimetype == "text/csv"
    reader = csv.DictReader(io.StringIO(resp.text))
    first, second = list(reader)
    assert set(reader.fieldnames) == fields
    assert (first["serial_number"], first["san_values"]) == ("01", "a.example *.b.example")
    assert first["revoked_at"] == ""
    assert second["revocation_reason"] == "SUPERSEDED"
    assert second["san_values"] == ""


def test_csv_without_certificates_is_a_header(api):
    api.certificates.iter_pages.side_effect = lambda filters, as_of: iter([[]])
    assert api.get(f"{URL}?format=csv").text.startswith("serial_number,")
    assert api.get(URL).text == ""


@pytest.mark.parametrize("export_format", ["ndjson", "csv"])
def test_the_number_of_certificates_is_announced(api, export_format):
    """A proxy that speaks HTTP/1.0 to the server hides that a transfer was cut."""
    resp = api.get(f"{URL}?format={export_format}&domain=a.example")
    assert resp.headers["X-Total-Count"] == "2"
    api.certificates.count_as_of_now.assert_called_once_with({"domain": "a.example"})


@pytest.mark.parametrize("query", ["format=xml", "status=unknown", "account_id=x"])
def test_bad_request(api, query):
    assert api.get(f"{URL}?{query}").status_code == 400
    api.certificates.iter_pages.assert_not_called()


def _failing():
    raise UndefinedColumn("no such column")
    yield


def test_a_failure_of_the_first_page_is_an_error_response(api):
    api.certificates.iter_pages.side_effect = lambda filters, as_of: _failing()
    resp = api.get(URL)
    assert resp.status_code == 503
    assert "acmeeh db migrate" in resp.get_json()["detail"]
    assert api.audit_entries() == []


def test_a_token_is_required(api):
    assert api.get(URL, role=None).status_code == 401

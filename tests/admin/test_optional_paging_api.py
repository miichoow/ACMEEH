"""Listings that are complete by default and paged when ``limit`` or ``offset`` is given."""

from __future__ import annotations

import pytest

from acmeeh.admin.models import EabCredential


def _credentials(count: int) -> list[EabCredential]:
    from uuid import uuid4

    return [EabCredential(id=uuid4(), kid=f"kid-{n}", hmac_key="secret") for n in range(count)]


@pytest.fixture()
def eab(api):
    api.eab.count_active_accounts.return_value = {}
    return api


def test_eab_is_complete_without_parameters(eab):
    """Older clients look a kid up in the whole list and ignore the ``Link`` header."""
    eab.eab.find_all_ordered.return_value = _credentials(120)
    resp = eab.get("/eab")
    assert len(resp.get_json()) == 120
    assert "Link" not in resp.headers
    eab.eab.find_all_ordered.assert_called_once_with(None, None, 0)


def test_eab_page(eab):
    creds = _credentials(3)
    eab.eab.find_all_ordered.return_value = creds
    resp = eab.get("/eab?revoked=false&limit=2&offset=4")
    assert [c["kid"] for c in resp.get_json()] == ["kid-0", "kid-1"]
    eab.eab.find_all_ordered.assert_called_once_with({"revoked": False}, 3, 4)
    # The accounts are only counted for the credentials of the page.
    eab.eab.count_active_accounts.assert_called_once_with([c.id for c in creds[:2]])
    link = resp.headers["Link"]
    assert link.startswith("<https://acme.test/api/eab?")
    assert "revoked=false" in link
    assert "limit=2" in link
    assert "offset=6" in link


def test_eab_last_page_and_default_limit(eab):
    eab.eab.find_all_ordered.return_value = _credentials(2)
    resp = eab.get("/eab?offset=0")
    assert len(resp.get_json()) == 2
    assert "Link" not in resp.headers
    eab.eab.find_all_ordered.assert_called_once_with(None, 51, 0)


def test_eab_filters_without_a_page(eab):
    eab.eab.find_all_ordered.return_value = _credentials(1)
    resp = eab.get("/eab", query_string={"kid": "kid-0", "label": "Team", "revoked": "1"})
    assert resp.status_code == 200
    eab.eab.find_all_ordered.assert_called_once_with(
        {"kid": "kid-0", "label": "Team", "revoked": True}, None, 0
    )


@pytest.mark.parametrize("query", ["limit=0", "limit=1001", "limit=x", "offset=-1", "revoked=no"])
def test_eab_invalid_parameters(eab, query):
    assert eab.get(f"/eab?{query}").status_code == 400
    eab.eab.find_all_ordered.assert_not_called()

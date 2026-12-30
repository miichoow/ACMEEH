"""Listings that are complete by default and paged when ``limit`` or ``offset`` is given."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from acmeeh.admin.models import AllowedIdentifier, CsrProfile, EabCredential


def _credentials(count: int) -> list[EabCredential]:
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


def _identifiers(count: int) -> list[AllowedIdentifier]:
    return [AllowedIdentifier(uuid4(), "dns", f"{n}.example.com") for n in range(count)]


@pytest.fixture()
def allowlist(api):
    api.service._allowlist = MagicMock()
    api.container.accounts = api.accounts
    return SimpleNamespace(api=api, repo=api.service._allowlist)


def test_identifiers_are_complete_without_parameters(allowlist):
    allowlist.repo.find_all_with_accounts.return_value = [(i, []) for i in _identifiers(120)]
    resp = allowlist.api.get("/allowed-identifiers")
    assert len(resp.get_json()) == 120
    assert "Link" not in resp.headers
    allowlist.repo.find_all_with_accounts.assert_called_once_with(None, None, 0)


def test_identifiers_page(allowlist):
    account = uuid4()
    allowlist.repo.find_all_with_accounts.return_value = [(i, [account]) for i in _identifiers(3)]
    resp = allowlist.api.get("/allowed-identifiers?type=dns&limit=2")
    assert [i["account_ids"] for i in resp.get_json()] == [[str(account)]] * 2
    allowlist.repo.find_all_with_accounts.assert_called_once_with({"type": "dns"}, 3, 0)
    assert "type=dns" in resp.headers["Link"]
    assert "offset=2" in resp.headers["Link"]


@pytest.mark.parametrize(
    ("typed", "values"),
    [
        ("WWW.Example.com", ["www.example.com"]),
        ("*.example.com.", ["*.example.com", "*.example.com."]),
        ("BÜCHER.example", ["bücher.example", "xn--bcher-kva.example"]),
        ("2001:0DB8::1", ["2001:0db8::1", "2001:db8::1"]),
    ],
)
def test_identifiers_by_value(allowlist, typed, values):
    allowlist.repo.find_all_with_accounts.return_value = []
    resp = allowlist.api.get("/allowed-identifiers", query_string={"value": typed})
    assert resp.status_code == 200
    (filters, *_page) = allowlist.repo.find_all_with_accounts.call_args.args
    assert sorted(filters["values"]) == sorted(values)


@pytest.mark.parametrize("query", ["type=email", "value=.", "limit=0", "offset=-1"])
def test_identifiers_invalid_parameters(allowlist, query):
    assert allowlist.api.get(f"/allowed-identifiers?{query}").status_code == 400
    allowlist.repo.find_all_with_accounts.assert_not_called()


@pytest.mark.parametrize("owner", ["accounts", "eab"])
def test_identifiers_of_an_account_or_an_eab(allowlist, owner):
    api, owner_id = allowlist.api, uuid4()
    find = {
        "accounts": allowlist.repo.find_by_account,
        "eab": api.eab.find_identifiers_for_eab,
    }[owner]
    path = f"/{owner}/{owner_id}/allowed-identifiers"

    find.return_value = _identifiers(120)
    resp = api.get(path)
    assert len(resp.get_json()) == 120
    assert "Link" not in resp.headers
    find.assert_called_once_with(owner_id, None, 0)

    find.return_value = _identifiers(3)
    resp = api.get(f"{path}?limit=2&offset=2")
    assert len(resp.get_json()) == 2
    assert f"{path}?limit=2&offset=4" in resp.headers["Link"]
    assert find.call_args.args == (owner_id, 3, 2)
    assert api.get(f"{path}?limit=0").status_code == 400


@pytest.mark.parametrize("what", ["users", "csr-profiles"])
def test_users_and_profiles(api, what):
    if what == "users":
        find, rows = api.users.find_all_ordered, [api.admin, api.auditor, api.admin]
    else:
        api.service._csr_profiles = MagicMock()
        find = api.service._csr_profiles.find_all_ordered
        rows = [CsrProfile(uuid4(), f"p{n}", {}) for n in range(3)]
    find.return_value = rows

    resp = api.get(f"/{what}", role="auditor")
    assert len(resp.get_json()) == 3
    assert "Link" not in resp.headers
    find.assert_called_once_with(None, 0)

    resp = api.get(f"/{what}?limit=2&offset=2", role="auditor")
    assert [r["id"] for r in resp.get_json()] == [str(r.id) for r in rows[:2]]
    assert f"/{what}?limit=2&offset=4" in resp.headers["Link"]
    assert find.call_args.args == (3, 2)
    assert api.get(f"/{what}?offset=x").status_code == 400


def test_lockouts(api, monkeypatch):
    limiter = MagicMock()
    limiter.list_lockouts.return_value = [(f"192.0.2.{n}:root", 60) for n in range(5)]
    monkeypatch.setattr("acmeeh.admin.routes.get_login_limiter", lambda: limiter)

    def keys(resp):
        return [row["key"] for row in resp.get_json()]

    assert len(keys(api.get("/login-lockouts"))) == 5
    first = api.get("/login-lockouts?limit=3")
    assert keys(first) == ["192.0.2.0:root", "192.0.2.1:root", "192.0.2.2:root"]
    assert "offset=3" in first.headers["Link"]
    last = api.get("/login-lockouts?limit=3&offset=3")
    assert keys(last) == ["192.0.2.3:root", "192.0.2.4:root"]
    assert "Link" not in last.headers
    assert keys(api.get("/login-lockouts?offset=9")) == []
    assert api.get("/login-lockouts?limit=0").status_code == 400

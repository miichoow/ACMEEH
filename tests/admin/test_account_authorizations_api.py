"""GET /accounts/{id}/authorizations."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest

from acmeeh.core.types import AuthorizationStatus, IdentifierType
from acmeeh.models.authorization import Authorization

NOW = datetime(2026, 12, 29, tzinfo=UTC)
ACCOUNT = uuid4()
PATH = f"/accounts/{ACCOUNT}/authorizations"


def _authorization() -> Authorization:
    return Authorization(
        uuid4(),
        ACCOUNT,
        IdentifierType.DNS,
        "example.com",
        AuthorizationStatus.VALID,
        expires=NOW,
        wildcard=True,
        created_at=NOW,
    )


@pytest.mark.parametrize("role", ["admin", "auditor"])
def test_list(api, role):
    authz = _authorization()
    api.authorizations.find_by_account_paginated.return_value = [authz]
    resp = api.get(PATH, role=role)
    assert resp.status_code == 200
    assert resp.get_json() == [
        {
            "id": str(authz.id),
            "identifier": {"type": "dns", "value": "example.com"},
            "status": "valid",
            "wildcard": True,
            "expires": NOW.isoformat(),
            "created_at": NOW.isoformat(),
        }
    ]
    assert "Link" not in resp.headers
    api.authorizations.find_by_account_paginated.assert_called_once_with(ACCOUNT, None, 51, 0)


def test_the_next_page_keeps_the_filter(api):
    api.authorizations.find_by_account_paginated.return_value = [_authorization()] * 3
    resp = api.get(f"{PATH}?status=valid&limit=2&offset=4")
    assert len(resp.get_json()) == 2
    api.authorizations.find_by_account_paginated.assert_called_once_with(
        ACCOUNT, AuthorizationStatus.VALID, 3, 4
    )
    link = resp.headers["Link"]
    assert link.startswith(f"<https://acme.test/api{PATH}?")
    assert "status=valid" in link
    assert "offset=6" in link


@pytest.mark.parametrize("query", ["status=nope", "status=", "limit=0", "limit=1001", "offset=-1"])
def test_invalid_parameters(api, query):
    assert api.get(f"{PATH}?{query}").status_code == 400
    api.authorizations.find_by_account_paginated.assert_not_called()


def test_unknown_account(api):
    api.accounts.find_by_id.return_value = None
    assert api.get(PATH).status_code == 404


def test_requires_a_token(api):
    assert api.get(PATH, role=None).status_code == 401

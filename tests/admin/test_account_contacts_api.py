"""PUT /accounts/{id}/contacts."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from acmeeh.core.types import AccountStatus
from acmeeh.models.account import Account, AccountContact
from acmeeh.services.account import AccountService

OLD, NEW = "mailto:gone@example.com", "mailto:team@example.com"


@pytest.fixture()
def env(api):
    """One account with a contact, and the real account service on top of a contact store."""
    account = Account(uuid4(), "thumbprint", {"kty": "EC"}, AccountStatus.VALID)
    stored = [AccountContact(uuid4(), account.id, OLD)]

    def replace_all(_account_id, entities):
        stored[:] = entities
        return list(stored)

    contacts = MagicMock()
    contacts.find_by_account.side_effect = lambda _id: list(stored)
    contacts.replace_for_account.side_effect = replace_all
    accounts = {account.id: account}
    api.accounts.find_by_id.side_effect = accounts.get
    api.accounts.find_eab_kids_for_accounts.return_value = {}
    email = SimpleNamespace(allowed_domains=(), require_contact=False)
    api.service._account_contacts = contacts
    api.service._account_service = AccountService(
        api.accounts,
        contacts,
        email,
        MagicMock(),
        # Clients may not change their contacts here: administrators still can.
        account_settings=SimpleNamespace(allow_contact_update=False),
    )
    return SimpleNamespace(
        api=api,
        account=account,
        accounts=accounts,
        email=email,
        path=f"/accounts/{account.id}/contacts",
        uris=lambda: [c.contact_uri for c in stored],
    )


def test_contacts_are_replaced(env):
    resp = env.api.call("PUT", env.path, json={"contacts": [NEW], "description": "INC-1"})
    assert resp.status_code == 200
    assert resp.get_json()["id"] == str(env.account.id)
    assert resp.get_json()["contacts"] == [NEW]
    assert env.uris() == [NEW]

    (entry,) = env.api.audit_entries()
    assert entry.action == "replace_account_contacts"
    assert entry.user_id == env.api.admin.id
    assert entry.details == {
        "account_id": str(env.account.id),
        "previous_contacts": [OLD],
        "contacts": [NEW],
        "description": "INC-1",
    }


def test_an_empty_list_removes_them(env):
    resp = env.api.call("PUT", env.path, json={"contacts": []})
    assert resp.status_code == 200
    assert resp.get_json()["contacts"] == []
    assert env.uris() == []


def test_a_required_contact_cannot_be_removed(env):
    env.email.require_contact = True
    assert env.api.call("PUT", env.path, json={"contacts": []}).status_code == 400
    assert env.uris() == [OLD]


@pytest.mark.parametrize(
    "body",
    [
        None,
        {},
        {"contacts": None},
        {"contacts": ""},
        {"contacts": NEW},
        {"contacts": [5]},
        {"contacts": ["team@example.com"]},
        {"contacts": ["tel:+352123"]},
        {"contacts": [NEW, NEW]},
        {"contacts": ["mailto:a@example.org"]},
    ],
)
def test_invalid_contacts_change_nothing(env, body):
    env.email.allowed_domains = ("example.com",)
    assert env.api.call("PUT", env.path, json=body).status_code == 400
    assert env.uris() == [OLD]
    assert env.api.audit_entries() == []


@pytest.mark.parametrize("status", [AccountStatus.REVOKED, AccountStatus.DEACTIVATED])
def test_a_closed_account(env, status):
    env.accounts[env.account.id] = Account(env.account.id, "thumbprint", {}, status)
    assert env.api.call("PUT", env.path, json={"contacts": [NEW]}).status_code == 409
    assert env.uris() == [OLD]


def test_unknown_account(env):
    path = f"/accounts/{uuid4()}/contacts"
    assert env.api.call("PUT", path, json={"contacts": [NEW]}).status_code == 404


@pytest.mark.parametrize(("role", "status"), [("auditor", 403), (None, 401)])
def test_admins_only(env, role, status):
    resp = env.api.call("PUT", env.path, role=role, json={"contacts": [NEW]})
    assert resp.status_code == status
    assert env.uris() == [OLD]

"""PATCH /eab/{id}: the label."""

from __future__ import annotations

from dataclasses import replace
from uuid import uuid4

import pytest

from acmeeh.admin.models import EabCredential


@pytest.fixture()
def cred(api):
    """One credential, held by a repository that behaves like the real one."""
    cred = EabCredential(id=uuid4(), kid="kid-1", hmac_key="secret", label="old")
    store = {cred.id: cred}

    def update(field):
        def apply(cred_id, value, build_audit):
            old = store[cred_id]
            if old.revoked:
                return None
            new = store[cred_id] = replace(old, **{field: value})
            entry = build_audit(old, new, 0) if field == "max_accounts" else build_audit(old, new)
            api.audit.create(entry)
            return new, entry

        return apply

    api.eab.find_by_id.side_effect = store.get
    api.eab.update_label.side_effect = update("label")
    api.eab.update_max_accounts.side_effect = update("max_accounts")
    api.eab.count_active_accounts.return_value = {}
    api.store = store
    return cred


@pytest.mark.parametrize("label", ["Web cluster", ""])
def test_change_the_label_only(api, cred, label):
    resp = api.call("PATCH", f"/eab/{cred.id}", json={"label": label, "description": "INC-1"})
    assert resp.status_code == 200
    assert resp.get_json()["label"] == label
    assert "hmac_key" not in resp.get_json()
    api.eab.update_max_accounts.assert_not_called()
    (entry,) = api.audit_entries()
    assert entry.action == "update_eab_label"
    assert entry.details == {
        "kid": "kid-1",
        "old_label": "old",
        "new_label": label,
        "description": "INC-1",
    }


def test_change_the_limit_only_keeps_the_label(api, cred):
    resp = api.call("PATCH", f"/eab/{cred.id}", json={"max_accounts": 3})
    assert resp.get_json()["label"] == "old"
    api.eab.update_label.assert_not_called()


def test_change_both(api, cred):
    body = api.call("PATCH", f"/eab/{cred.id}", json={"label": "new", "max_accounts": 3}).get_json()
    assert (body["label"], body["max_accounts"]) == ("new", 3)
    assert [e.action for e in api.audit_entries()] == ["update_eab_label", "update_eab_policy"]


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"label": None},
        {"label": 5},
        {"label": "x" * 256},
        {"label": "new", "max_accounts": -1},
    ],
)
def test_invalid_bodies_change_nothing(api, cred, body):
    assert api.call("PATCH", f"/eab/{cred.id}", json=body).status_code == 400
    assert api.store[cred.id] == cred


def test_unknown_and_revoked_credentials(api, cred):
    assert api.call("PATCH", f"/eab/{uuid4()}", json={"label": "x"}).status_code == 404
    api.store[cred.id] = replace(cred, revoked=True)
    assert api.call("PATCH", f"/eab/{cred.id}", json={"label": "x"}).status_code == 409


def test_admins_only(api, cred):
    resp = api.call("PATCH", f"/eab/{cred.id}", json={"label": "x"}, role="auditor")
    assert resp.status_code == 403

"""Admin API: account limit of an EAB credential."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from flask import Flask

from acmeeh.admin.auth import create_token
from acmeeh.admin.models import AdminUser, EabCredential
from acmeeh.admin.routes import admin_bp
from acmeeh.admin.service import AdminUserService
from acmeeh.app.errors import register_error_handlers
from acmeeh.config.settings import AdminApiSettings
from acmeeh.core.types import AdminRole

SECRET = "test-secret"


class EabRepo:
    """In-memory repository with the transactional contract of the real one."""

    def __init__(self):
        self.creds = {}
        self.active = {}
        self.audit = []

    def create(self, cred):
        self.creds[cred.id] = cred
        return cred

    def find_by_id(self, cred_id):
        return self.creds.get(cred_id)

    def find_by_kid(self, kid):
        return next((c for c in self.creds.values() if c.kid == kid), None)

    def find_all_ordered(self, *_page):
        return list(self.creds.values())

    def count_active_accounts(self, cred_ids):
        return {i: self.active[i] for i in cred_ids if i in self.active}

    def update_max_accounts(self, cred_id, max_accounts, build_audit):
        old = self.creds[cred_id]
        if old.revoked:
            return None
        new = replace(old, max_accounts=max_accounts)
        entry = build_audit(old, new, self.active.get(cred_id, 0))
        self.creds[cred_id] = new
        self.audit.append(entry)
        return new, entry

    def rotate_hmac(self, cred_id, hmac_key, audit):
        old = self.creds[cred_id]
        if old.revoked:
            return None
        self.creds[cred_id] = replace(old, hmac_key=hmac_key, hmac_rotated_at=datetime.now(UTC))
        self.audit.append(audit)
        return self.creds[cred_id]


@pytest.fixture()
def eab():
    return EabRepo()


@pytest.fixture()
def hooks():
    return MagicMock()


@pytest.fixture()
def api(eab, hooks):
    settings = AdminApiSettings(
        enabled=True,
        base_path="/api",
        token_secret=SECRET,
        token_expiry_seconds=3600,
        initial_admin_email="",
        password_length=20,
        default_page_size=50,
        max_page_size=1000,
    )
    users = {}
    service = AdminUserService(
        MagicMock(), MagicMock(), settings, eab_repo=eab, hook_registry=hooks
    )
    app = Flask("eab-policy")
    app.extensions["container"] = SimpleNamespace(
        admin_service=service,
        admin_user_repo=SimpleNamespace(find_by_id=users.get),
        settings=SimpleNamespace(admin_api=settings),
    )
    register_error_handlers(app)
    app.register_blueprint(admin_bp, url_prefix="/api")

    def call(method, path, role=AdminRole.ADMIN, **kwargs):
        user = AdminUser(
            id=uuid4(), username="u", email="u@e.lu", password_hash="x", role=role, enabled=True
        )
        users[user.id] = user
        headers = {"Authorization": f"Bearer {create_token(user, SECRET, 3600)}"}
        return app.test_client().open(f"/api{path}", method=method, headers=headers, **kwargs)

    return call


def _add(eab, **kwargs):
    return eab.create(
        EabCredential(id=uuid4(), kid=f"k-{uuid4()}", hmac_key="secret-key", **kwargs)
    )


@pytest.mark.parametrize(
    ("sent", "stored", "shown", "effective", "remaining"),
    [(3, 3, 3, 3, 2), ("unlimited", 0, "unlimited", None, None), (None, None, None, 1, 0)],
)
def test_set_limit(api, eab, hooks, sent, stored, shown, effective, remaining):
    cred = _add(eab, used=True, accounts_registered=1, max_accounts=9)
    eab.active[cred.id] = 1
    resp = api("PATCH", f"/eab/{cred.id}", json={"max_accounts": sent})
    assert resp.status_code == 200
    assert eab.creds[cred.id].max_accounts == stored
    body = resp.get_json()
    assert body["max_accounts"] == shown
    assert body["effective_max_accounts"] == effective
    assert body["remaining_accounts"] == remaining
    assert (body["accounts_registered"], body["active_accounts"]) == (1, 1)
    assert "hmac_key" not in body
    entry = eab.audit[0]
    assert entry.action == "update_eab_policy"
    assert entry.details == {
        "kid": cred.kid,
        "old_max_accounts": 9,
        "new_max_accounts": shown,
        "accounts_registered": 1,
        "active_accounts": 1,
    }
    assert hooks.dispatch.call_args.args[0] == "audit.entry"


def test_lowering_the_limit_freezes_and_reports_active_accounts(api, eab):
    cred = _add(eab, used=True, accounts_registered=5, max_accounts=0)
    eab.active[cred.id] = 5
    body = api("PATCH", f"/eab/{cred.id}", json={"max_accounts": 1}).get_json()
    assert (body["remaining_accounts"], body["active_accounts"]) == (0, 5)


@pytest.mark.parametrize("bad", [0, -1, 2**31, True, 1.5, "3", "none", [], {}])
def test_invalid_limit_is_refused(api, eab, bad):
    cred = _add(eab)
    assert api("PATCH", f"/eab/{cred.id}", json={"max_accounts": bad}).status_code == 400
    assert api("POST", "/eab", json={"kid": "n", "max_accounts": bad}).status_code == 400
    assert eab.audit == []


def test_missing_field_is_refused(api, eab):
    cred = _add(eab)
    assert api("PATCH", f"/eab/{cred.id}", json={"name": "x"}).status_code == 400


def test_revoked_unknown_and_forbidden(api, eab):
    revoked = _add(eab, revoked=True)
    body = {"max_accounts": 2}
    assert api("PATCH", f"/eab/{revoked.id}", json=body).status_code == 409
    assert api("PATCH", f"/eab/{uuid4()}", json=body).status_code == 404
    denied = api("PATCH", f"/eab/{revoked.id}", role=AdminRole.AUDITOR, json=body)
    assert denied.status_code == 403


def test_create_with_a_limit(api, eab):
    resp = api("POST", "/eab", json={"kid": "cluster", "max_accounts": 3})
    assert resp.status_code == 201
    body = resp.get_json()
    assert body["hmac_key"]
    assert (body["max_accounts"], body["remaining_accounts"]) == (3, 3)
    assert eab.find_by_kid("cluster").max_accounts == 3


def test_list_shows_usage(api, eab):
    cred = _add(eab, used=True, accounts_registered=2, max_accounts=3)
    eab.active[cred.id] = 1
    (row,) = api("GET", "/eab").get_json()
    assert (row["remaining_accounts"], row["active_accounts"]) == (1, 1)


@pytest.mark.parametrize("used", [False, True])
def test_rotation_changes_only_the_key(api, eab, hooks, used):
    cred = _add(eab, used=used, accounts_registered=int(used), max_accounts=2, label="web")
    resp = api("POST", f"/eab/{cred.id}/rotate-hmac")
    assert resp.status_code == 200
    body, after = resp.get_json(), eab.creds[cred.id]
    assert body["hmac_key"] == after.hmac_key != cred.hmac_key
    assert len(after.hmac_key) == 43
    assert body["hmac_rotated_at"]
    assert replace(after, hmac_key=cred.hmac_key, hmac_rotated_at=None) == cred
    (entry,) = eab.audit
    assert (entry.action, entry.details) == ("rotate_eab_hmac", {"kid": cred.kid})
    for secret in (cred.hmac_key, after.hmac_key):
        assert secret not in repr(entry)
        assert secret not in repr(hooks.dispatch.call_args)


def test_rotation_refusals(api, eab):
    revoked = _add(eab, revoked=True)
    assert api("POST", f"/eab/{revoked.id}/rotate-hmac").status_code == 409
    assert api("POST", f"/eab/{uuid4()}/rotate-hmac").status_code == 404
    denied = api("POST", f"/eab/{revoked.id}/rotate-hmac", role=AdminRole.AUDITOR)
    assert denied.status_code == 403
    assert eab.audit == []

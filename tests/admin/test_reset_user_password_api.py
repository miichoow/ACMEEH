"""POST /users/{id}/reset-password."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from acmeeh.admin.password import verify_password
from acmeeh.core.types import NotificationType


@pytest.fixture()
def passwords(api):
    """Mimic the database: store the hash and move the cut-off date of the tokens."""

    def update(user_id, password_hash):
        cutoff = datetime.now(UTC) + timedelta(seconds=1)
        api.known_users[user_id] = replace(
            api.known_users[user_id], password_hash=password_hash, password_changed_at=cutoff
        )
        return api.known_users[user_id]

    api.users.update_password.side_effect = update
    return api


def test_the_new_password_is_returned_and_stored(passwords):
    api = passwords
    resp = api.post(f"/users/{api.auditor.id}/reset-password")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["username"] == "auditor"
    assert verify_password(body["password"], api.known_users[api.auditor.id].password_hash)
    assert "password_hash" not in body

    assert api.get("/me", role="auditor").status_code == 401  # the old token
    assert api.get("/me").status_code == 200  # the admin is unaffected


def test_the_password_is_neither_audited_nor_mailed(passwords):
    api = passwords
    password = api.post(f"/users/{api.auditor.id}/reset-password").get_json()["password"]
    (entry,) = api.audit_entries()
    assert (entry.action, entry.user_id, entry.target_user_id) == (
        "reset_password",
        api.admin.id,
        api.auditor.id,
    )
    assert password not in repr(entry)
    call = api.notification_service.notify.call_args
    assert call.args[0] == NotificationType.ADMIN_PASSWORD_RESET
    assert call.kwargs["explicit_recipients"] == ["auditor@example.com"]
    assert password not in repr(call)


def test_unknown_user(passwords):
    assert passwords.post(f"/users/{uuid4()}/reset-password").status_code == 404
    passwords.users.update_password.assert_not_called()


@pytest.mark.parametrize(("role", "status"), [("auditor", 403), (None, 401)])
def test_admins_only(passwords, role, status):
    path = f"/users/{passwords.admin.id}/reset-password"
    assert passwords.post(path, role=role).status_code == status
    passwords.users.update_password.assert_not_called()


def test_a_user_deleted_meanwhile_is_not_found(api):
    api.users.update_password.return_value = None
    assert api.post(f"/users/{api.auditor.id}/reset-password").status_code == 404
    assert api.audit_entries() == []

"""POST /users/{id}/revoke-sessions."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest


@pytest.fixture()
def sessions(api):
    """Mimic the database: the cut-off date moves to now."""

    def invalidate(user_id):
        user = api.known_users.get(user_id)
        if user is None:
            return None
        # A second ahead: the clock may not tick between two calls of a test.
        cutoff = datetime.now(UTC) + timedelta(seconds=1)
        api.known_users[user_id] = replace(user, password_changed_at=cutoff)
        return api.known_users[user_id]

    api.users.invalidate_tokens.side_effect = invalidate
    return api


def test_the_tokens_of_the_user_stop_working(sessions):
    api = sessions
    assert api.get("/me", role="auditor").status_code == 200
    resp = api.post(f"/users/{api.auditor.id}/revoke-sessions")
    assert resp.status_code == 200
    assert resp.get_json()["username"] == "auditor"
    assert resp.get_json()["enabled"] is True

    refused = api.get("/me", role="auditor")
    assert refused.status_code == 401
    assert "session revocation" in refused.get_json()["detail"]
    assert api.get("/me").status_code == 200  # the admin is unaffected

    (entry,) = api.audit_entries()
    assert entry.action == "revoke_sessions"
    assert entry.user_id == api.admin.id
    assert entry.target_user_id == api.auditor.id


def test_own_sessions_can_be_revoked(sessions):
    assert sessions.post(f"/users/{sessions.admin.id}/revoke-sessions").status_code == 200
    assert sessions.get("/me").status_code == 401


def test_unknown_user(sessions):
    assert sessions.post(f"/users/{uuid4()}/revoke-sessions").status_code == 404
    assert sessions.audit_entries() == []


@pytest.mark.parametrize(("role", "status"), [("auditor", 403), (None, 401)])
def test_admins_only(sessions, role, status):
    path = f"/users/{sessions.admin.id}/revoke-sessions"
    assert sessions.post(path, role=role).status_code == status
    sessions.users.invalidate_tokens.assert_not_called()

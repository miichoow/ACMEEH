"""PATCH /users/{id} with an ``email``."""

from __future__ import annotations

from dataclasses import replace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from acmeeh.core.types import NotificationType
from acmeeh.notifications.renderer import TemplateRenderer
from acmeeh.services.notification import NotificationService

NEW = "new.address@example.com"


@pytest.fixture()
def users(api):
    def update_email(user_id, email):
        api.known_users[user_id] = replace(api.known_users[user_id], email=email)
        return api.known_users[user_id]

    api.users.update_email.side_effect = update_email
    return api.known_users


def _patch(api, user_id, body, **kwargs):
    return api.call("PATCH", f"/users/{user_id}", json=body, **kwargs)


def test_the_address_is_changed_and_audited(api, users):
    former = api.auditor.email
    resp = _patch(api, api.auditor.id, {"email": NEW})
    assert resp.status_code == 200
    assert resp.get_json()["email"] == NEW
    (entry,) = api.audit_entries()
    assert (entry.action, entry.target_user_id) == ("update_user", api.auditor.id)
    assert entry.details == {"email": NEW, "previous_email": former}


def test_both_addresses_get_a_readable_message(api, users):
    """With the real templates."""
    former = api.auditor.email
    repo = MagicMock()
    api.service._notifications = NotificationService(
        repo,
        MagicMock(),
        MagicMock(enabled=False),
        MagicMock(enabled=True, disabled_types=()),
        TemplateRenderer(),
        "https://acme.test",
    )
    _patch(api, api.auditor.id, {"email": NEW})
    sent = [c.args[0] for c in repo.create.call_args_list]
    assert [n.recipient for n in sent] == [former, NEW]
    for n in sent:
        assert n.notification_type is NotificationType.ADMIN_EMAIL_CHANGED
        assert former in n.body
        assert NEW in n.body


def test_the_same_address_changes_nothing(api, users):
    assert _patch(api, api.auditor.id, {"email": api.auditor.email}).status_code == 200
    api.users.update_email.assert_not_called()
    api.notification_service.notify.assert_not_called()
    assert api.audit_entries() == []


@pytest.mark.parametrize(
    "email", ["", "nobody", "a b@example.com", 3, None, "a@b.c" * 200, "a\0@b.c", f"{NEW}\n"]
)
def test_invalid_address(api, users, email):
    assert _patch(api, api.auditor.id, {"email": email}).status_code == 400
    api.users.update_email.assert_not_called()


def test_unknown_user(api, users):
    assert _patch(api, uuid4(), {"email": NEW}).status_code == 404


@pytest.mark.parametrize(("role", "status"), [("auditor", 403), (None, 401)])
def test_admins_only(api, users, role, status):
    assert _patch(api, api.auditor.id, {"email": NEW}, role=role).status_code == status
    api.users.update_email.assert_not_called()


@pytest.mark.parametrize(
    ("method", "body"),
    [
        ("update_email", {"email": NEW}),
        ("update_role", {"role": "admin"}),
        ("update_enabled", {"enabled": False}),
        ("update_role", {"role": "admin", "email": NEW}),
    ],
)
def test_a_user_deleted_meanwhile_is_not_found(api, users, method, body):
    """The user was read, then another administrator deleted them."""
    getattr(api.users, method).side_effect = None
    getattr(api.users, method).return_value = None
    assert _patch(api, api.auditor.id, body).status_code == 404
    assert api.audit_entries() == []
    api.notification_service.notify.assert_not_called()

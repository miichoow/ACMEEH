"""POST /notifications/{id}/retry."""

from __future__ import annotations

from dataclasses import replace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from acmeeh.core.types import NotificationStatus, NotificationType
from acmeeh.models.notification import Notification
from acmeeh.services.notification import NotificationService


@pytest.fixture()
def failed(api):
    """A failed notification behind the real notification service (only SMTP is faked)."""
    notification = Notification(
        id=uuid4(),
        notification_type=NotificationType.DELIVERY_SUCCEEDED,
        recipient="ops@example.com",
        subject="Subject",
        body="Body",
        status=NotificationStatus.FAILED,
        retry_count=9,
    )
    store = {notification.id: notification}

    def move(nid, status, **changes):
        store[nid] = replace(store[nid], status=status, **changes)
        return store[nid]

    def reset(nid):
        if store[nid].status is not NotificationStatus.FAILED:
            return None
        return move(nid, NotificationStatus.PENDING)

    repo = api.notifications
    repo.find_by_id.side_effect = store.get
    repo.reset_for_retry.side_effect = reset
    repo.mark_sent.side_effect = lambda nid: move(nid, NotificationStatus.SENT)
    repo.mark_failed.side_effect = lambda nid, detail: move(
        nid, NotificationStatus.FAILED, error_detail=detail, retry_count=10
    )
    api.smtp = MagicMock(enabled=True)
    service = NotificationService(
        repo, MagicMock(), api.smtp, MagicMock(enabled=True), MagicMock(), "https://acme.test"
    )
    service._send_email = MagicMock(return_value=True)
    api.send = service._send_email
    api.service._notifications = service
    return notification


def test_retry_sends_that_notification(api, failed):
    resp = api.post(f"/notifications/{failed.id}/retry")
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "sent"
    api.send.assert_called_once_with("ops@example.com", "Subject", "Body")
    (entry,) = api.audit_entries()
    assert entry.action == "retry_notification"
    assert entry.details == {"notification_id": str(failed.id), "status": "sent"}


def test_a_new_failure_is_reported_and_can_be_retried(api, failed):
    api.send.return_value = False
    body = api.post(f"/notifications/{failed.id}/retry").get_json()
    assert body["status"] == "failed"
    assert body["retry_count"] == 10
    api.send.return_value = True
    assert api.post(f"/notifications/{failed.id}/retry").get_json()["status"] == "sent"


def test_a_sent_notification_is_not_sent_twice(api, failed):
    api.post(f"/notifications/{failed.id}/retry")
    assert api.post(f"/notifications/{failed.id}/retry").status_code == 409
    api.send.assert_called_once()


def test_unknown_notification(api, failed):
    assert api.post(f"/notifications/{uuid4()}/retry").status_code == 404


def test_smtp_disabled(api, failed):
    api.smtp.enabled = False
    assert api.post(f"/notifications/{failed.id}/retry").status_code == 503
    api.send.assert_not_called()


@pytest.mark.parametrize(("role", "status"), [("auditor", 403), (None, 401)])
def test_admins_only(api, failed, role, status):
    assert api.post(f"/notifications/{failed.id}/retry", role=role).status_code == status
    api.send.assert_not_called()

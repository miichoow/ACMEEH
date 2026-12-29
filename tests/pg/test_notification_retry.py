"""Retries of failed notifications, with several senders at once or one that dies."""

from __future__ import annotations

import threading
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from acmeeh.repositories.notification import NotificationRepository
from acmeeh.services.notification import NotificationService

pytestmark = pytest.mark.postgres


@pytest.fixture()
def service(pg):
    """The real service and repository; only SMTP is faked, and always succeeds."""
    settings = MagicMock(
        enabled=True,
        max_retries=5,
        batch_size=50,
        retry_delay_seconds=1,
        retry_backoff_multiplier=1.0,
        retry_max_delay_seconds=1,
    )
    service = NotificationService(
        NotificationRepository(pg),
        MagicMock(),
        MagicMock(enabled=True),
        settings,
        MagicMock(),
        "https://acme.test",
    )
    service._send_email = MagicMock(return_value=True)
    return service


def _failed(pg):
    notification_id = uuid4()
    pg.execute(
        "INSERT INTO notifications (id, notification_type, recipient, subject, body, status, "
        "created_at, updated_at) VALUES (%s, 'delivery_succeeded', %s, 's', 'b', 'failed', "
        "clock_timestamp(), now() - interval '1 day')",
        (notification_id, f"{notification_id}@example.com"),
    )
    return notification_id


def _row(pg, notification_id):
    return pg.fetch_one(
        "SELECT * FROM notifications WHERE id = %s", (notification_id,), as_dict=True
    )


def test_retry_one_records_the_outcome(pg, service):
    notification_id = _failed(pg)
    service._send_email.return_value = False
    assert service.retry_one(notification_id).status.value == "failed"
    row = _row(pg, notification_id)
    assert (row["status"], row["retry_count"]) == ("failed", 1)
    assert row["error_detail"] == "SMTP retry failed"

    service._send_email.return_value = True
    assert service.retry_one(notification_id).status.value == "sent"
    row = _row(pg, notification_id)
    assert (row["status"], row["retry_count"]) == ("sent", 1)
    assert row["sent_at"] > row["updated_at"]

    assert service.retry_one(notification_id) is None


def test_an_interrupted_retry_can_be_retried(pg, service):
    notification_id = _failed(pg)
    service._send_email.side_effect = KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        service.retry_one(notification_id)
    assert _row(pg, notification_id)["status"] == "failed"
    service._send_email.side_effect = None
    assert service.retry_one(notification_id).status.value == "sent"


def _while_sending(service, first, during):
    """Run *first* in a thread, and *during* while its first e-mail is being sent."""
    sending, finish = threading.Event(), threading.Event()
    sent = []

    def send(recipient, _subject, _body):
        sent.append(recipient)
        if len(sent) == 1:
            sending.set()
            finish.wait(10)
        return True

    service._send_email.side_effect = send
    thread = threading.Thread(target=first)
    thread.start()
    try:
        assert sending.wait(10)
        result = during()
    finally:
        finish.set()
        thread.join(10)
    return result, sent


def test_two_requests_do_not_send_a_notification_twice(pg, service):
    notification_id = _failed(pg)
    result, sent = _while_sending(
        service,
        lambda: service.retry_one(notification_id),
        lambda: service.retry_one(notification_id),
    )
    assert result is None
    assert len(sent) == 1


@pytest.mark.parametrize("batch", ["retry_failed", "retry_all_failed"])
def test_a_batch_skips_what_was_sent_since_it_started(pg, service, batch):
    first, second = _failed(pg), _failed(pg)
    result, sent = _while_sending(
        service, getattr(service, batch), lambda: service.retry_one(second)
    )
    assert result.status.value == "sent"
    assert sorted(sent) == sorted(f"{n}@example.com" for n in (first, second))

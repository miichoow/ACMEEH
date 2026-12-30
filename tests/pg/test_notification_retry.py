"""Retries of failed notifications, with several senders at once or one that dies."""

from __future__ import annotations

import threading
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from acmeeh.app.factory import stop_workers
from acmeeh.core.types import NotificationType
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
        MagicMock(enabled=True, timeout_seconds=30),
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


def _pending(pg, idle="1 hour", age="1 hour", error=None):
    notification_id = _failed(pg)
    pg.execute(
        "UPDATE notifications SET status = 'pending', error_detail = %s, "
        "updated_at = now() - %s::interval, created_at = now() - %s::interval WHERE id = %s",
        (error, idle, age, notification_id),
    )
    return notification_id


def test_a_message_left_by_a_dead_process_is_sent(pg, service):
    notification_id = _pending(pg)
    assert service.retry_failed() == 1
    assert _row(pg, notification_id)["status"] == "sent"
    assert service.retry_failed() == 0
    assert service._send_email.call_count == 1


@pytest.mark.parametrize(
    "state",
    [
        {"idle": "5 minutes"},  # still in the queue of a live process
        {"age": "2 days", "idle": "2 days"},
        {"error": "SMTP is disabled"},
    ],
)
def test_other_pending_messages_are_left_alone(pg, service, state):
    notification_id = _pending(pg, **state)
    assert service.retry_failed() == 0
    assert _row(pg, notification_id)["status"] == "pending"
    service._send_email.assert_not_called()


def test_a_long_smtp_timeout_delays_the_takeover(pg, service):
    _pending(pg, idle="20 minutes")
    service._smtp.timeout_seconds = 120
    assert service.retry_failed() == 0


def test_a_slow_queue_does_not_send_what_the_retry_worker_took_over(pg, service):
    notification_id = _pending(pg)
    queued = service._notifications.find_by_id(notification_id)
    assert service.retry_failed() == 1
    service._deliver([queued], "s", "b")
    assert service._send_email.call_count == 1
    assert _row(pg, notification_id)["status"] == "sent"


def test_messages_recorded_without_smtp_are_not_sent_later(pg, service):
    service._smtp.enabled = False
    service._renderer.render.return_value = ("s", "b")
    [notification] = service.notify(
        NotificationType.DELIVERY_SUCCEEDED, None, {}, explicit_recipients=["a@example.com"]
    )
    pg.execute("UPDATE notifications SET updated_at = now() - interval '1 hour'")
    service._smtp.enabled = True
    assert service.retry_failed() == 0
    assert _row(pg, notification.id)["status"] == "pending"


def test_a_server_that_stops_leaves_its_queue_to_the_retry_worker(pg, service):
    service._renderer.render.return_value = ("s", "b")
    sending, finish = threading.Event(), threading.Event()
    sent = []

    def send(recipient, _subject, _body):
        sent.append(recipient)
        sending.set()
        finish.wait(10)
        return True

    service._send_email.side_effect = send
    recipients = [f"{i}@example.com" for i in range(4)]
    app = MagicMock(extensions={"container": MagicMock(notification_service=service)})
    for two in (recipients[:2], recipients[2:]):
        service.notify(NotificationType.DELIVERY_SUCCEEDED, None, {}, explicit_recipients=two)
    assert sending.wait(10)
    release, handed_over = service._notifications.release, []

    def release_then_finish(ids):
        handed_over.extend(ids)
        count = release(ids)
        finish.set()
        return count

    service._notifications.release = release_then_finish
    stop_workers(app)

    assert len(handed_over) == 3
    rows = pg.fetch_all("SELECT status, count(*) AS n FROM notifications GROUP BY 1", as_dict=True)
    assert {r["status"]: r["n"] for r in rows} == {"sent": 1, "failed": 3}
    pg.execute("UPDATE notifications SET updated_at = now() - interval '1 minute'")
    assert service.retry_failed() == 3
    assert sorted(sent) == recipients

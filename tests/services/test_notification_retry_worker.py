"""Tests for the background retry of failed notifications (BUG-063)."""

from __future__ import annotations

from contextlib import contextmanager
from unittest.mock import MagicMock, patch

from acmeeh.services.notification_retry_worker import NotificationRetryWorker


def _worker(*, enabled=True, notifier="default", interval=30, metrics=None):
    settings = MagicMock()
    settings.enabled = enabled
    settings.retry_interval_seconds = interval
    notifier = MagicMock() if notifier == "default" else notifier
    return NotificationRetryWorker(notifier, settings, db=None, metrics=metrics)


def _run_once(worker):
    waits = []

    def _wait(timeout=None):
        waits.append(timeout)
        worker._stop_event.set()

    worker._stop_event.wait = _wait
    worker._run()
    return waits


@contextmanager
def _lock(acquired):
    yield acquired, None


class TestRun:
    def test_retries_failed_notifications_each_cycle(self):
        worker = _worker()
        with patch("acmeeh.db.init.advisory_lock", return_value=_lock(True)):
            waits = _run_once(worker)
        worker._notifier.retry_failed.assert_called_once_with()
        assert waits == [30]

    def test_skips_when_another_instance_holds_the_lock(self):
        worker = _worker()
        with patch("acmeeh.db.init.advisory_lock", return_value=_lock(False)):
            _run_once(worker)
        worker._notifier.retry_failed.assert_not_called()

    def test_failure_backs_off_and_counts(self):
        metrics = MagicMock()
        worker = _worker(metrics=metrics)
        worker._notifier.retry_failed.side_effect = RuntimeError("boom")
        with patch("acmeeh.db.init.advisory_lock", return_value=_lock(True)):
            waits = _run_once(worker)
        assert waits == [60]
        assert worker._consecutive_failures == 1
        metrics.increment.assert_called_once_with("acmeeh_notification_retry_errors_total")

    def test_success_resets_the_failure_counter(self):
        worker = _worker()
        worker._consecutive_failures = 3
        with patch("acmeeh.db.init.advisory_lock", return_value=_lock(True)):
            _run_once(worker)
        assert worker._consecutive_failures == 0

    def test_pool_under_pressure_skips_the_cycle(self):
        worker = _worker()
        worker._db = object()
        with patch("acmeeh.db.init.is_pool_healthy", return_value=False):
            waits = _run_once(worker)
        worker._notifier.retry_failed.assert_not_called()
        assert waits == [60]


class TestLifecycle:
    def test_not_started_when_notifications_are_disabled(self):
        worker = _worker(enabled=False)
        worker.start()
        assert worker._thread is None

    def test_not_started_without_a_notification_service(self):
        worker = _worker(notifier=None)
        worker.start()
        assert worker._thread is None

    def test_start_then_stop(self):
        worker = _worker(interval=3600)
        with patch("acmeeh.db.init.advisory_lock", return_value=_lock(True)):
            worker.start()
            first = worker._thread
            worker.start()  # idempotent
            assert worker._thread is first
            worker.stop()
        assert not first.is_alive()

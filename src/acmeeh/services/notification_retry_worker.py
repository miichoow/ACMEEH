"""Background worker that re-sends failed notifications.

Notifications whose SMTP delivery failed are stored as ``failed`` and retried
here with the exponential backoff configured under ``notifications``.  A
PostgreSQL advisory lock keeps a single instance of the cluster retrying at a
time, so a notification is never sent twice.
"""

from __future__ import annotations

import logging
import threading
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from acmeeh.config.settings import NotificationSettings
    from acmeeh.services.notification import NotificationService

log = logging.getLogger(__name__)


class NotificationRetryWorker:
    """Daemon thread that calls :meth:`NotificationService.retry_failed` periodically."""

    # Advisory lock ID for leader election (arbitrary but stable)
    _ADVISORY_LOCK_ID = 712_004

    def __init__(
        self,
        notification_service: NotificationService | None,
        settings: NotificationSettings,
        db: Any = None,  # noqa: ANN401
        metrics: Any = None,  # noqa: ANN401
    ) -> None:
        self._notifier = notification_service
        self._settings = settings
        self._db = db
        self._metrics = metrics
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._wanted = False  # started, even if the settings leave it nothing to do
        self._consecutive_failures = 0

    def start(self) -> None:
        """Start the background worker thread."""
        self._wanted = True
        if not self._settings.enabled or self._notifier is None:
            log.debug("Notification retry worker not started: notifications disabled")
            return
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run,
            args=(self._stop_event,),
            name="notification-retry-worker",
            daemon=True,
        )
        self._thread.start()
        log.info(
            "Notification retry worker started (interval=%ds)",
            self._settings.retry_interval_seconds,
        )

    def stop(self) -> None:
        """Signal the worker to stop and wait for it."""
        self._wanted = False
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            log.info("Notification retry worker stopped")

    def apply_settings(self, settings: NotificationSettings) -> None:
        """Follow *settings* from now on, instead of after the wait in progress.

        The current thread ends after the work it is doing.  Nothing starts in a process
        that does not run the worker, such as the gunicorn master.
        """
        self._settings = settings
        if not self._wanted:
            return
        self._stop_event.set()
        self._stop_event = threading.Event()
        self._thread = None
        self.start()

    def _run(self, stop: threading.Event | None = None) -> None:
        """Main worker loop, until *stop*: apply_settings() gives the next thread another one."""
        stop = stop or self._stop_event
        from acmeeh.db.init import advisory_lock, is_pool_healthy  # noqa: PLC0415

        interval = self._settings.retry_interval_seconds
        while not stop.is_set():
            if self._db is not None and not is_pool_healthy(self._db):
                log.debug("Notification retry worker: pool under pressure — skipping cycle")
                stop.wait(timeout=interval * 2)
                continue
            try:
                with advisory_lock(self._db, self._ADVISORY_LOCK_ID) as (acquired, _conn):
                    if acquired and self._notifier is not None:
                        self._notifier.retry_failed()
                self._consecutive_failures = 0
            except Exception:  # noqa: BLE001
                self._consecutive_failures += 1
                log.exception(
                    "Notification retry failed (consecutive: %d)",
                    self._consecutive_failures,
                )
                if self._metrics:
                    self._metrics.increment("acmeeh_notification_retry_errors_total")
                backoff = min(interval * (2**self._consecutive_failures), interval * 8)
                stop.wait(timeout=backoff)
                continue
            stop.wait(timeout=interval)

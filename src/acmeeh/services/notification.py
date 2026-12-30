"""Notification service — email dispatch, retries, and audit trail.

Graceful degradation:
- ``notifications.enabled=False`` → complete no-op
- ``smtp.enabled=False`` → records persisted but not sent (audit trail)
- SMTP failure → recorded as FAILED, eligible for background retry
"""

from __future__ import annotations

import html
import logging
import queue
import smtplib
import ssl
import threading
from datetime import UTC, datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import TYPE_CHECKING, Any
from uuid import UUID, uuid4

from acmeeh.core.types import NotificationStatus, NotificationType
from acmeeh.models.notification import Notification

if TYPE_CHECKING:
    from acmeeh.config.settings import NotificationSettings, SmtpSettings
    from acmeeh.notifications.renderer import TemplateRenderer
    from acmeeh.repositories.account import AccountContactRepository
    from acmeeh.repositories.notification import NotificationRepository

log = logging.getLogger(__name__)

_MAX_QUEUED_BATCHES = 1000
_SENDER_IDLE_SECONDS = 30.0
# A pending message not touched for this long is abandoned.  Sending one takes a handful of
# SMTP exchanges, each of which can last as long as the SMTP timeout.
_ABANDONED_SECONDS = 600
_ABANDONED_SMTP_TIMEOUTS = 20


class NotificationService:
    """Manages email notification lifecycle."""

    def __init__(
        self,
        notification_repo: NotificationRepository,
        contact_repo: AccountContactRepository,
        smtp_settings: SmtpSettings,
        notification_settings: NotificationSettings,
        renderer: TemplateRenderer,
        server_url: str,
        *,
        async_delivery: bool = True,
    ) -> None:
        self._notifications = notification_repo
        self._contacts = contact_repo
        self._smtp = smtp_settings
        self._settings = notification_settings
        self._renderer = renderer
        self._server_url = server_url
        # With ``async_delivery`` the SMTP exchange runs in a background
        # thread so a slow or unreachable relay never delays an ACME
        # request; the notification row stays PENDING until it is sent.
        self._async = async_delivery
        self._queue: queue.Queue[tuple[list[Notification], str, str]] = queue.Queue(
            maxsize=_MAX_QUEUED_BATCHES,
        )
        self._sender: threading.Thread | None = None
        self._sender_lock = threading.Lock()
        # Queued messages the sender has not started on; stop() hands them over.
        self._waiting: set[UUID] = set()
        self._waiting_lock = threading.Lock()
        self._stopping = False

    def notify(
        self,
        notification_type: NotificationType,
        account_id: UUID | None,
        context: dict[str, Any],
        *,
        explicit_recipients: list[str] | None = None,
    ) -> list[Notification]:
        """Create and attempt to send notifications.

        Parameters
        ----------
        notification_type:
            The type of notification event.
        account_id:
            The account to notify (contacts looked up from DB).
        context:
            Template variables for rendering.
        explicit_recipients:
            Override recipients instead of looking up account contacts.

        Returns
        -------
        list[Notification]
            All notification records created (regardless of send status).

        """
        if not self._settings.enabled:
            return []

        if notification_type.value in self._settings.disabled_types:
            log.debug(
                "Notification type %s is disabled — skipping",
                notification_type.value,
            )
            return []

        # Resolve recipients
        recipients = self._resolve_recipients(account_id, explicit_recipients)
        if not recipients:
            log.debug(
                "No recipients for %s notification (account=%s)",
                notification_type.value,
                account_id,
            )
            return []

        # Inject common context
        context = {
            **context,
            "server_url": self._server_url,
            "timestamp": datetime.now(UTC).isoformat(),
        }

        # Render template
        subject, body = self._renderer.render(notification_type, context)

        # Phase 1: Create all notification records (DB operations)
        notifications: list[Notification] = []
        for recipient in recipients:
            notification = Notification(
                id=uuid4(),
                notification_type=notification_type,
                recipient=recipient,
                subject=subject,
                body=body,
                status=NotificationStatus.PENDING,
                account_id=account_id,
                error_detail=None if self._smtp.enabled else "SMTP is disabled",
            )
            self._notifications.create(notification)
            notifications.append(notification)

        if not self._smtp.enabled:
            for n in notifications:
                log.debug(
                    "SMTP disabled — notification %s recorded but not sent",
                    n.id,
                )
            return notifications

        if self._async:
            self._enqueue(notifications, subject, body)
            return notifications

        return self._deliver(notifications, subject, body)

    def _enqueue(self, notifications: list[Notification], subject: str, body: str) -> None:
        """Hand a batch to the background sender (started lazily)."""
        with self._waiting_lock:
            self._waiting.update(n.id for n in notifications)
        try:
            self._queue.put_nowait((notifications, subject, body))
        except queue.Full:
            with self._waiting_lock:
                self._waiting.difference_update(n.id for n in notifications)
            log.warning("Notification queue full; marking %d as failed", len(notifications))
            for n in notifications:
                self._notifications.mark_failed(n.id, "notification queue full")
            return
        with self._sender_lock:
            if self._sender is None or not self._sender.is_alive():
                self._sender = threading.Thread(
                    target=self._sender_loop,
                    name="acmeeh-notification-sender",
                    daemon=True,
                )
                self._sender.start()

    def _sender_loop(self) -> None:
        """Drain the queue; exit after a period of inactivity."""
        while True:
            try:
                notifications, subject, body = self._queue.get(timeout=_SENDER_IDLE_SECONDS)
            except queue.Empty:
                return
            try:
                self._deliver(notifications, subject, body)
            except Exception:
                log.exception("Notification delivery failed")
            finally:
                self._queue.task_done()

    def wait_until_delivered(self, timeout: float) -> bool:
        """Wait for the background sender; ``False`` if it is not done after *timeout* seconds.

        For a process about to exit: the ``pending`` messages it leaves behind wait until the
        retry worker of a server considers them abandoned.
        """
        with self._queue.all_tasks_done:
            return self._queue.all_tasks_done.wait_for(
                lambda: not self._queue.unfinished_tasks, timeout
            )

    def stop(self, timeout: float = 3.0) -> None:
        """Send what can be sent in *timeout* seconds and leave the rest to the retry worker.

        For a server process about to exit.  The message being sent gets *timeout* more seconds.
        """
        if self.wait_until_delivered(timeout):
            return
        with self._waiting_lock:
            self._stopping = True
            waiting = list(self._waiting)
        released = self._notifications.release(waiting)
        log.info("Stopping: %d notifications left to the retry worker", released)
        self.wait_until_delivered(timeout)

    def _deliver(
        self,
        notifications: list[Notification],
        subject: str,
        body: str,
    ) -> list[Notification]:
        """Send a batch and record the outcome."""
        results: list[Notification] = []
        for notification in notifications:
            with self._waiting_lock:
                if self._stopping:
                    return results
                self._waiting.discard(notification.id)
            if not self._notifications.claim(notification.id):
                results.append(notification)
                continue
            if self._send_email(notification.recipient, subject, body):
                updated = self._notifications.mark_sent(notification.id)
            else:
                updated = self._notifications.mark_failed(notification.id, "SMTP send failed")
            results.append(updated or notification)
        return results

    def retry_failed(self) -> int:
        """Retry failed notifications (called by background scheduler).

        Returns the number of notifications successfully retried.
        """
        if not self._settings.enabled or not self._smtp.enabled:
            return 0

        abandoned = self._notifications.fail_abandoned(
            max(_ABANDONED_SECONDS, _ABANDONED_SMTP_TIMEOUTS * self._smtp.timeout_seconds)
        )
        if abandoned:
            log.warning("%d notifications were interrupted; they will be retried", abandoned)

        pending = self._notifications.find_pending_retry(
            max_retries=self._settings.max_retries,
            batch_size=self._settings.batch_size,
            base_delay=self._settings.retry_delay_seconds,
            backoff_multiplier=self._settings.retry_backoff_multiplier,
            max_delay=self._settings.retry_max_delay_seconds,
        )

        retried = 0
        for notification in pending:
            # Someone else may have sent it since the list was read.
            result = self.retry_one(notification.id)
            if result is not None and result.status is NotificationStatus.SENT:
                retried += 1

        if retried:
            log.info("Retried %d/%d failed notifications", retried, len(pending))

        return retried

    def retry_all_failed(self) -> int:
        """Immediately resend every failed notification (admin-triggered).

        Unlike :meth:`retry_failed`, this bypasses the backoff delay and
        ``max_retries`` limit — an operator has explicitly asked for an
        immediate resend. Returns the number actually sent.
        """
        if not self._settings.enabled or not self._smtp.enabled:
            return 0

        failed = self._notifications.find_all_failed()

        retried = 0
        for notification in failed:
            # Someone else may have sent it since the list was read.
            result = self.retry_one(notification.id)
            if result is not None and result.status is NotificationStatus.SENT:
                retried += 1

        if failed:
            log.info("Admin retry sent %d/%d failed notifications", retried, len(failed))

        return retried

    @property
    def delivery_enabled(self) -> bool:
        """Whether e-mails are sent at all with this configuration."""
        return self._settings.enabled and self._smtp.enabled

    def retry_one(self, notification_id: UUID) -> Notification | None:
        """Resend one failed notification now, whatever its retry count.

        Returns it with its new status, or ``None`` when it is not in the
        failed state or when someone else is sending it.
        """
        return self._notifications.resend(
            notification_id,
            lambda n: self._send_email(n.recipient, n.subject, n.body),
        )

    def _tls_context(self) -> ssl.SSLContext:
        """Build the TLS context used for STARTTLS / implicit TLS.

        Certificates and host names are verified unless ``smtp.verify_tls``
        is explicitly disabled; ``smtp.ca_cert_path`` adds a private CA.
        """
        if not self._smtp.verify_tls:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            return context
        return ssl.create_default_context(cafile=self._smtp.ca_cert_path or None)

    def _send_email(self, recipient: str, subject: str, body: str) -> bool:
        """Send a single email via SMTP.

        Uses per-message connections (not pooled) for simplicity and
        reliability at the expected low volume.

        Never raises — catches all exceptions and returns a bool.
        """
        try:
            self._transmit(recipient, subject, body, cc=self._smtp.cc, bcc=self._smtp.bcc)
            return True
        except Exception:
            log.exception("Failed to send email to %s", recipient)
            return False

    def send_test(self, recipient: str, requested_by: str) -> None:
        """Send a test message now, to *recipient* only; raise what went wrong, if anything.

        It is not stored: it would be retried, and say nothing that the caller does not know.
        """
        self._transmit(
            recipient,
            "ACMEEH test message",
            "<p>This is a test of the e-mail settings of ACMEEH, requested by "
            f"{html.escape(requested_by)}. Nothing needs to be done.</p>"
            f"<p><small>Issued by {html.escape(self._server_url)} at "
            f"{datetime.now(UTC).isoformat()}</small></p>",
        )

    def _transmit(
        self,
        recipient: str,
        subject: str,
        body: str,
        *,
        cc: tuple[str, ...] = (),
        bcc: tuple[str, ...] = (),
    ) -> None:
        """Hand a message to the SMTP relay; raises on failure."""
        msg = MIMEMultipart("alternative")
        msg["From"] = self._smtp.from_address
        msg["To"] = recipient
        msg["Subject"] = subject
        if cc:
            msg["Cc"] = ", ".join(cc)
        msg.attach(MIMEText(body, "html", "utf-8"))

        context = self._tls_context()
        server_cm: smtplib.SMTP
        if self._smtp.use_ssl:
            server_cm = smtplib.SMTP_SSL(
                self._smtp.host,
                self._smtp.port,
                timeout=self._smtp.timeout_seconds,
                context=context,
            )
        else:
            server_cm = smtplib.SMTP(
                self._smtp.host, self._smtp.port, timeout=self._smtp.timeout_seconds
            )
        with server_cm as server:
            server.ehlo()
            if self._smtp.use_tls and not self._smtp.use_ssl:
                server.starttls(context=context)
                server.ehlo()
            if self._smtp.username:
                if not (self._smtp.use_tls or self._smtp.use_ssl):
                    log.warning("Authenticating to the SMTP relay without TLS")
                server.login(self._smtp.username, self._smtp.password)
            server.sendmail(
                self._smtp.from_address,
                [recipient, *cc, *bcc],
                msg.as_string(),
            )

    def _resolve_recipients(
        self,
        account_id: UUID | None,
        explicit_recipients: list[str] | None,
    ) -> list[str]:
        """Resolve the list of email addresses to notify."""
        if explicit_recipients:
            return list(explicit_recipients)

        if account_id is None:
            return []

        contacts = self._contacts.find_by_account(account_id)
        recipients = []
        for contact in contacts:
            uri = contact.contact_uri
            if uri.lower().startswith("mailto:"):
                recipients.append(uri[7:])
        return recipients

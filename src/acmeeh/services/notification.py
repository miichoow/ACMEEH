"""Notification service — email dispatch, retries, and audit trail.

Graceful degradation:
- ``notifications.enabled=False`` → complete no-op
- ``smtp.enabled=False`` → records persisted but not sent (audit trail)
- SMTP failure → recorded as FAILED, eligible for background retry
"""

from __future__ import annotations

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
        try:
            self._queue.put_nowait((notifications, subject, body))
        except queue.Full:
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

    def _deliver(
        self,
        notifications: list[Notification],
        subject: str,
        body: str,
    ) -> list[Notification]:
        """Send a batch and record the outcome."""
        # Phase 2: Send all emails (network I/O, no DB connections held)
        send_results: list[tuple[Notification, bool]] = []
        for notification in notifications:
            success = self._send_email(notification.recipient, subject, body)
            send_results.append((notification, success))

        # Phase 3: Update all statuses (DB operations)
        results: list[Notification] = []
        for notification, success in send_results:
            if success:
                updated = self._notifications.mark_sent(notification.id)
                results.append(updated if updated else notification)
            else:
                updated = self._notifications.mark_failed(
                    notification.id,
                    "SMTP send failed",
                )
                results.append(updated if updated else notification)

        return results

    def retry_failed(self) -> int:
        """Retry failed notifications (called by background scheduler).

        Returns the number of notifications successfully retried.
        """
        if not self._settings.enabled or not self._smtp.enabled:
            return 0

        pending = self._notifications.find_pending_retry(
            max_retries=self._settings.max_retries,
            batch_size=self._settings.batch_size,
            base_delay=self._settings.retry_delay_seconds,
            backoff_multiplier=self._settings.retry_backoff_multiplier,
            max_delay=self._settings.retry_max_delay_seconds,
        )

        retried = 0
        for notification in pending:
            success = self._send_email(
                notification.recipient,
                notification.subject,
                notification.body,
            )
            if success:
                self._notifications.mark_sent(notification.id)
                retried += 1
            else:
                self._notifications.mark_failed(
                    notification.id,
                    "SMTP retry failed",
                )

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
            success = self._send_email(
                notification.recipient,
                notification.subject,
                notification.body,
            )
            if success:
                self._notifications.mark_sent(notification.id)
                retried += 1
            else:
                self._notifications.mark_failed(
                    notification.id,
                    "SMTP retry failed",
                )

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
        failed state.  It leaves that state first, so that two requests (or
        the retry worker) do not send it twice.
        """
        notification = self._notifications.reset_for_retry(notification_id)
        if notification is None:
            return None
        if self._send_email(notification.recipient, notification.subject, notification.body):
            return self._notifications.mark_sent(notification.id)
        return self._notifications.mark_failed(notification.id, "SMTP retry failed")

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
            msg = MIMEMultipart("alternative")
            msg["From"] = self._smtp.from_address
            msg["To"] = recipient
            msg["Subject"] = subject
            if self._smtp.cc:
                msg["Cc"] = ", ".join(self._smtp.cc)
            msg.attach(MIMEText(body, "html", "utf-8"))

            envelope_recipients = [recipient] + list(self._smtp.cc) + list(self._smtp.bcc)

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
                    envelope_recipients,
                    msg.as_string(),
                )

            return True
        except Exception:
            log.exception("Failed to send email to %s", recipient)
            return False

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

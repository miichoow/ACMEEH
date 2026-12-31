"""Admin user management business logic."""

from __future__ import annotations

import base64
import contextlib
import itertools
import logging
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any
from uuid import UUID, uuid4

from acmeeh.admin.auth import create_token
from acmeeh.admin.description import current_description
from acmeeh.admin.models import (
    AdminUser,
    AllowedIdentifier,
    AuditLogEntry,
    CsrProfile,
    EabCredential,
)
from acmeeh.admin.password import generate_password, hash_password, verify_password_or_dummy
from acmeeh.core.types import AdminRole, NotificationType

if TYPE_CHECKING:
    from collections.abc import Iterator
    from datetime import date

    from acmeeh.admin.repository import (
        AdminUserRepository,
        AllowedIdentifierRepository,
        AuditLogRepository,
        CsrProfileRepository,
        EabCredentialRepository,
    )
    from acmeeh.config.settings import AdminApiSettings
    from acmeeh.core.types import AuthorizationStatus
    from acmeeh.models.account import Account, AccountContact
    from acmeeh.models.authorization import Authorization
    from acmeeh.models.certificate import Certificate
    from acmeeh.models.challenge import Challenge
    from acmeeh.models.notification import Notification
    from acmeeh.models.order import Order
    from acmeeh.repositories.account import AccountContactRepository, AccountRepository
    from acmeeh.repositories.authorization import AuthorizationRepository
    from acmeeh.repositories.certificate import CertificateRepository
    from acmeeh.repositories.challenge import ChallengeRepository
    from acmeeh.repositories.nonce import NonceRepository
    from acmeeh.repositories.notification import NotificationRepository
    from acmeeh.repositories.order import OrderRepository
    from acmeeh.services.account import AccountService
    from acmeeh.services.authorization import AuthorizationService
    from acmeeh.services.notification import NotificationService

log = logging.getLogger(__name__)

_MAX_DNS_NAME_LENGTH = 253
_MAX_DNS_LABEL_LENGTH = 63
_DNS_LABEL_RE = re.compile(r"[a-z0-9-]+")
_OID_RE = re.compile(r"\d+(\.\d+)+")

# Fields a CSR profile may contain (docs/admin.rst "Field Reference").
_PROFILE_KEYS = frozenset(
    {
        "authorized_keys",
        "authorized_signature_algorithms",
        "authorized_key_usages",
        "authorized_extended_key_usages",
        "common_name_minimum",
        "common_name_maximum",
        "common_name_regex",
        "san_minimum",
        "san_maximum",
        "san_regex",
        "san_types",
        "subject_regex",
        "wildcard_in_common_name",
        "wildcard_in_san",
        "max_subdomain_depth",
        "depth_base_domains",
        "reuse_key",
        "renewal_window_days",
    }
)
_KEY_TYPE_LABELS = (
    "RSA",
    "EC.secp256r1",
    "EC.secp384r1",
    "EC.secp521r1",
    "Ed25519",
    "Ed448",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
)


def _generate_hmac_key() -> str:
    """Return a 256-bit HMAC key, base64url-encoded without padding."""
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")


def storable_text(text: str) -> str:
    """Replace the NUL characters and unpaired surrogates, which PostgreSQL refuses."""
    return "".join("\ufffd" if ch == "\x00" or "\ud800" <= ch <= "\udfff" else ch for ch in text)


@contextlib.contextmanager
def _renewal_column_required() -> Iterator[None]:
    """Explain a query that fails because ``certificates.renewal_requested_at`` is missing.

    That is the case after an upgrade with ``database.auto_setup`` off.
    """
    from psycopg.errors import UndefinedColumn  # noqa: PLC0415

    from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

    try:
        yield
    except UndefinedColumn:
        raise AcmeProblem(
            "about:blank",
            "The database schema is out of date: run 'acmeeh db migrate' "
            "with database.auto_setup enabled",
            status=503,
        ) from None


@contextlib.contextmanager
def _conflict_if_taken(detail: str) -> Iterator[None]:
    """Answer 409 when the name was taken after the check that it was free."""
    from psycopg.errors import UniqueViolation  # noqa: PLC0415
    from pypgkit import RepositoryError  # noqa: PLC0415

    from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

    try:
        yield
    except RepositoryError as exc:
        # PyPGKit wraps the database error.
        if not isinstance(exc.__cause__, UniqueViolation):
            raise
        raise AcmeProblem("urn:acmeeh:admin:error:conflict", detail, status=409) from None


def _limit_for_display(max_accounts: int | None) -> int | str | None:
    """Return a stored account limit as the API shows it."""
    return "unlimited" if max_accounts == 0 else max_accounts


class AdminUserService:
    """Manage admin user CRUD, authentication, and auditing."""

    def __init__(  # noqa: PLR0913
        self,
        user_repo: AdminUserRepository,
        audit_repo: AuditLogRepository,
        settings: AdminApiSettings,
        notification_service: NotificationService | None = None,
        eab_repo: EabCredentialRepository | None = None,
        allowlist_repo: AllowedIdentifierRepository | None = None,
        csr_profile_repo: CsrProfileRepository | None = None,
        notification_repo: NotificationRepository | None = None,
        cert_repo: CertificateRepository | None = None,
        account_repo: AccountRepository | None = None,
        account_contact_repo: AccountContactRepository | None = None,
        account_service: AccountService | None = None,
        security_settings: Any = None,  # noqa: ANN401
        hook_registry: Any = None,  # noqa: ANN401
        eab_reusable: bool = False,  # noqa: FBT001, FBT002
        order_repo: OrderRepository | None = None,
        authorization_repo: AuthorizationRepository | None = None,
        challenge_repo: ChallengeRepository | None = None,
        nonce_repo: NonceRepository | None = None,
        authorization_service: AuthorizationService | None = None,
    ) -> None:
        """Initialize the admin user service with repositories and settings."""
        self._hooks = hook_registry
        self._eab_reusable = eab_reusable
        self._security = security_settings
        self._users = user_repo
        self._audit = audit_repo
        self._settings = settings
        self._notifications = notification_service
        self._eab = eab_repo
        self._allowlist = allowlist_repo
        self._csr_profiles = csr_profile_repo
        self._notification_repo = notification_repo
        self._cert_repo = cert_repo
        self._accounts = account_repo
        self._account_contacts = account_contact_repo
        self._account_service = account_service
        self._orders = order_repo
        self._authorizations = authorization_repo
        self._challenges = challenge_repo
        self._nonces = nonce_repo
        self._authorization_service = authorization_service

    def authenticate(
        self,
        username: str,
        password: str,
        ip_address: str | None = None,
    ) -> tuple[AdminUser, str]:
        """Verify credentials and return (user, token).

        Raises ``AcmeProblem`` on failure.
        """
        from acmeeh.admin.auth import ADMIN_UNAUTHORIZED  # noqa: PLC0415
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        user = self._users.find_by_username(username)
        password_ok = verify_password_or_dummy(
            password,
            user.password_hash if user is not None else None,
        )
        if user is None or not password_ok:
            raise AcmeProblem(
                ADMIN_UNAUTHORIZED,
                "Invalid username or password",
                status=401,
            )

        if not user.enabled:
            raise AcmeProblem(
                ADMIN_UNAUTHORIZED,
                "Account is disabled",
                status=401,
            )

        self._users.update_last_login(user.id)
        token = create_token(
            user,
            self._settings.token_secret,
            self._settings.token_expiry_seconds,
        )

        self._log_action(user.id, "login", ip_address=ip_address)

        return user, token

    def create_user(
        self,
        username: str,
        email: str,
        role: AdminRole = AdminRole.AUDITOR,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> tuple[AdminUser, str]:
        """Create a new admin user with a server-generated password.

        Returns (user, plain_password).
        """
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        existing = self._users.find_by_username(username)
        if existing is not None:
            msg = "urn:acmeeh:admin:error:conflict"
            raise AcmeProblem(
                msg,
                f"Username '{username}' already exists",
                status=409,
            )

        plain_password = generate_password(self._settings.password_length)
        pw_hash = hash_password(plain_password)

        user = AdminUser(
            id=uuid4(),
            username=username,
            email=email,
            password_hash=pw_hash,
            role=role,
            enabled=True,
        )
        with _conflict_if_taken(f"Username '{username}' already exists"):
            user = self._users.create(user)

        self._log_action(
            actor_id,
            "create_user",
            target_user_id=user.id,
            details={"username": username, "role": role.value},
            ip_address=ip_address,
        )

        self._send_user_email(NotificationType.ADMIN_USER_CREATED, user)

        return user, plain_password

    def _ensure_not_last_admin(self, user: AdminUser) -> None:
        """Refuse an operation that would leave no enabled administrator."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._users.count_enabled_admins() <= 1:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                f"'{user.username}' is the last enabled administrator",
                status=409,
            )

    def update_user(
        self,
        user_id: UUID,
        *,
        enabled: bool | None = None,
        role: AdminRole | None = None,
        email: str | None = None,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> AdminUser:
        """Update user attributes (enable/disable, role or e-mail change)."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        user = self._users.find_by_id(user_id)
        if user is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "User not found",
                status=404,
            )

        demotes = role is not None and role != AdminRole.ADMIN
        disables = enabled is False
        if (disables or demotes) and user.role == AdminRole.ADMIN and user.enabled:
            if actor_id is not None and actor_id == user_id:
                msg = "about:blank"
                raise AcmeProblem(
                    msg,
                    "Administrators cannot disable or demote their own account",
                    status=409,
                )
            self._ensure_not_last_admin(user)

        def still_there(updated: AdminUser | None) -> AdminUser:
            """Refuse a user whom another administrator deleted since they were read."""
            if updated is None:
                raise AcmeProblem("about:blank", "User not found", status=404)
            return updated

        details: dict[str, Any] = {}
        if enabled is not None and enabled != user.enabled:
            user = still_there(self._users.update_enabled(user_id, enabled))
            details["enabled"] = enabled
        if role is not None and role != user.role:
            user = still_there(self._users.update_role(user_id, role))
            details["role"] = role.value
        previous_email = user.email
        if email is not None and email != previous_email:
            user = still_there(self._users.update_email(user_id, email))
            details["email"] = email
            details["previous_email"] = previous_email

        if details:
            self._log_action(
                actor_id,
                "update_user",
                target_user_id=user_id,
                details=details,
                ip_address=ip_address,
            )
        if "email" in details:
            # The former address too: its owner must learn of a change they did not ask for.
            self._send_user_email(
                NotificationType.ADMIN_EMAIL_CHANGED,
                user,
                recipients=[previous_email, user.email],
                previous_email=previous_email,
            )

        return user

    def revoke_sessions(
        self,
        user_id: UUID,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> AdminUser:
        """Invalidate every token of a user, who stays enabled and can log in again."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        user = self._users.invalidate_tokens(user_id)
        if user is None:
            raise AcmeProblem("about:blank", "User not found", status=404)
        self._log_action(
            actor_id,
            "revoke_sessions",
            target_user_id=user_id,
            details={"username": user.username},
            ip_address=ip_address,
        )
        return user

    def delete_user(
        self,
        user_id: UUID,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> None:
        """Delete an admin user."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        user = self._users.find_by_id(user_id)
        if user is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "User not found",
                status=404,
            )

        if actor_id is not None and actor_id == user_id:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "Administrators cannot delete their own account",
                status=409,
            )
        if user.role == AdminRole.ADMIN and user.enabled:
            self._ensure_not_last_admin(user)

        self._log_action(
            actor_id,
            "delete_user",
            target_user_id=user_id,
            details={"username": user.username},
            ip_address=ip_address,
        )
        self._users.delete(user_id)

    def reset_password(
        self,
        user_id: UUID,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> tuple[AdminUser, str]:
        """Reset a user's password to a new server-generated password.

        Returns (user, plain_password).
        """
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        user = self._users.find_by_id(user_id)
        if user is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "User not found",
                status=404,
            )

        plain_password = generate_password(self._settings.password_length)
        pw_hash = hash_password(plain_password)
        updated_user = self._users.update_password(user_id, pw_hash)
        if updated_user is None:  # Deleted by another administrator since they were read
            raise AcmeProblem("about:blank", "User not found", status=404)

        self._log_action(
            actor_id,
            "reset_password",
            target_user_id=user_id,
            ip_address=ip_address,
        )

        self._send_user_email(NotificationType.ADMIN_PASSWORD_RESET, updated_user)

        return updated_user, plain_password

    def get_user(self, user_id: UUID) -> AdminUser:
        """Get a user by ID."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        user = self._users.find_by_id(user_id)
        if user is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "User not found",
                status=404,
            )
        return user

    def list_users(self, limit: int | None = None, offset: int = 0) -> list[AdminUser]:
        """List all admin users."""
        return self._users.find_all_ordered(limit, offset)

    def bootstrap_admin(self, email: str) -> str | None:
        """Create the initial admin user if no users exist.

        Returns the plain password if a user was created, None otherwise.

        Safe when several instances start at once (first deployment of an HA
        cluster): "count then insert" is not atomic, so two instances can both
        see an empty table.  The unique constraint on ``username`` lets exactly
        one insert win; the others find the table non-empty afterwards and
        return ``None`` instead of crashing at startup.
        """
        if self._users.count_all() > 0:
            return None

        plain_password = generate_password(self._settings.password_length)
        pw_hash = hash_password(plain_password)

        user = AdminUser(
            id=uuid4(),
            username="admin",
            email=email,
            password_hash=pw_hash,
            role=AdminRole.ADMIN,
            enabled=True,
        )
        try:
            user = self._users.create(user)
        except Exception:
            if self._users.count_all() > 0:
                log.info("Initial admin created concurrently by another instance")
                return None
            raise  # a real failure (database down, ...), not a lost race

        self._log_action(
            None,
            "bootstrap_admin",
            target_user_id=user.id,
            details={"email": email},
        )

        self._send_user_email(NotificationType.ADMIN_USER_CREATED, user)

        return plain_password

    def get_audit_log(
        self,
        limit: int = 100,
        before_id: UUID | None = None,
    ) -> list[AuditLogEntry]:
        """Get recent audit log entries (optionally only those older than *before_id*)."""
        return self._audit.find_recent(limit, before_id)

    def cleanup_audit_log(self, max_age_days: int) -> int:
        """Delete audit log entries older than *max_age_days*.

        Returns the number of deleted entries.
        """
        count = self._audit.delete_older_than(max_age_days)
        if count > 0:
            log.info(
                "Cleaned up %d audit log entries older than %d days",
                count,
                max_age_days,
            )
        return count

    # -- Notification management --

    def list_notifications(
        self,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[Any]:
        """List notifications with optional filter and pagination."""
        if self._notification_repo is None:
            return []
        return self._notification_repo.find_all_paginated(
            status,
            limit,
            offset,
        )

    def retry_failed_notifications(self) -> int:
        """Immediately resend failed notifications. Return count sent."""
        if self._notifications is None:
            return 0
        return self._notifications.retry_all_failed()

    def retry_notification(
        self,
        notification_id: UUID,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> Notification:
        """Resend one failed notification and return it with its new status."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if (
            self._notifications is None
            or self._notification_repo is None
            or not self._notifications.delivery_enabled
        ):
            raise AcmeProblem("about:blank", "Notifications are not enabled", status=503)
        if self._notification_repo.find_by_id(notification_id) is None:
            raise AcmeProblem("about:blank", "Notification not found", status=404)
        result = self._notifications.retry_one(notification_id)
        if result is None:
            raise AcmeProblem(
                "urn:acmeeh:admin:error:conflict",
                "Only a failed notification that is not being sent can be sent again",
                status=409,
            )
        self._log_action(
            actor_id,
            "retry_notification",
            details={"notification_id": str(notification_id), "status": result.status.value},
            ip_address=ip_address,
        )
        return result

    def send_test_notification(self, user: AdminUser, *, ip_address: str | None = None) -> None:
        """Send a test message to *user*, who asked for it; raise 502 when that fails."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._notifications is None or not self._notifications.delivery_enabled:
            raise AcmeProblem("about:blank", "Notifications are not enabled", status=503)
        error: str | None = None
        try:
            self._notifications.send_test(user.email, user.username)
        except Exception as exc:  # noqa: BLE001
            log.warning("Test notification to %s failed", user.email, exc_info=True)
            # It may quote the mail server: any text at all.
            error = storable_text(str(exc) or type(exc).__name__)
        self._log_action(
            user.id,
            "test_notification",
            details={
                "recipient": user.email,
                "success": error is None,
                **({"error": error} if error is not None else {}),
            },
            ip_address=ip_address,
        )
        if error is not None:
            raise AcmeProblem(
                "about:blank", f"The test message could not be sent: {error}", status=502
            )

    def purge_notifications(self, days: int) -> int:
        """Purge sent notifications older than days. Return count."""
        if self._notification_repo is None:
            return 0
        return self._notification_repo.purge_old(days)

    # -- Certificate search --

    def search_certificates(
        self,
        filters: dict[str, Any],
        limit: int = 50,
        offset: int = 0,
    ) -> list[Any]:
        """Search certificates with filters."""
        if self._cert_repo is None:
            return []
        return self._cert_repo.search(filters, limit, offset)

    def count_certificates(self, filters: dict[str, Any]) -> int:
        """Count the certificates that :meth:`search_certificates` finds without a limit."""
        return self._cert_repo.count_matching(filters) if self._cert_repo is not None else 0

    def get_certificate_by_serial(self, serial: str) -> Any:
        """Get a certificate by serial number."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._cert_repo is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "Certificate search not available",
                status=503,
            )

        cert = self._cert_repo.find_by_serial(serial)
        if cert is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "Certificate not found",
                status=404,
            )
        return cert

    def get_certificate(self, cert_id: UUID) -> Certificate:
        """Get a certificate by the ID that orders refer to."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._cert_repo is None:
            raise AcmeProblem("about:blank", "Certificate search not available", status=503)
        cert = self._cert_repo.find_by_id(cert_id)
        if cert is None:
            raise AcmeProblem("about:blank", "Certificate not found", status=404)
        return cert

    def preview_renewal(self, filters: dict[str, Any]) -> tuple[int, list[str]]:
        """Count the matching certificates and return the first serial numbers."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._cert_repo is None:
            raise AcmeProblem("about:blank", "Certificate search not available", status=503)
        count = self._cert_repo.count_matching(filters)
        return count, [c.serial_number for c in self._cert_repo.search(filters, 100)]

    def request_renewal(self, filters: dict[str, Any]) -> int:
        """Ask for the renewal of the matching certificates; return their number."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._cert_repo is None:
            raise AcmeProblem("about:blank", "Certificate search not available", status=503)
        with _renewal_column_required():
            return self._cert_repo.request_renewal(filters)

    def export_certificates(
        self, filters: dict[str, Any]
    ) -> tuple[int, Iterator[list[Certificate]]]:
        """Return the number of matching certificates, then these, without their PEM, by page.

        The first page is read before this method returns.
        """
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._cert_repo is None:
            raise AcmeProblem("about:blank", "Certificate search not available", status=503)
        count, as_of = self._cert_repo.count_as_of_now(filters)
        pages = self._cert_repo.iter_pages(filters, as_of=as_of)
        with _renewal_column_required():
            first = next(pages)
        return count, itertools.chain([first], pages)

    # -- Statistics --

    def get_stats(self) -> dict[str, dict[str, int]]:
        """Count the accounts, orders and certificates by state."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._accounts is None or self._orders is None or self._cert_repo is None:
            raise AcmeProblem("about:blank", "Statistics are not available", status=503)
        return {
            "accounts": self._accounts.count_by_status(),
            "orders": self._orders.count_by_status(),
            "certificates": self._cert_repo.count_summary(),
        }

    def get_timeseries(self, since: date, until: date) -> list[dict[str, Any]]:
        """Count the orders and certificates of each day (UTC), both dates included."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._orders is None or self._cert_repo is None:
            raise AcmeProblem("about:blank", "Statistics are not available", status=503)
        start = datetime(since.year, since.month, since.day, tzinfo=UTC)
        end = datetime(until.year, until.month, until.day, tzinfo=UTC) + timedelta(days=1)
        series = {
            "orders_created": self._orders.count_per_day("created", start, end),
            "orders_failed": self._orders.count_per_day("failed", start, end),
            "certificates_issued": self._cert_repo.count_per_day("issued", start, end),
            "certificates_revoked": self._cert_repo.count_per_day("revoked", start, end),
            "certificates_expiring": self._cert_repo.count_per_day("expiring", start, end),
        }
        days = (since + timedelta(days=n) for n in range((end - start).days))
        return [
            {"date": day.isoformat(), **{name: s.get(day, 0) for name, s in series.items()}}
            for day in days
        ]

    # -- ACME order inspection --

    def search_orders(
        self,
        filters: dict[str, Any],
        limit: int = 50,
        offset: int = 0,
    ) -> list[Order]:
        """Search ACME orders with filters, newest first."""
        if self._orders is None:
            return []
        return self._orders.search(filters, limit, offset)

    def get_order(
        self,
        order_id: UUID,
    ) -> tuple[Order, list[tuple[Authorization, list[Challenge]]]]:
        """Return an order with its authorizations and their challenges."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._orders is None or self._authorizations is None or self._challenges is None:
            raise AcmeProblem("about:blank", "Order lookup is not available", status=503)
        order = self._orders.find_by_id(order_id)
        if order is None:
            raise AcmeProblem("about:blank", "ACME order not found", status=404)
        challenges = self._challenges
        authorizations = [
            (authz, challenges.find_by_authorization(authz.id))
            for authz in self._authorizations.find_by_order(order_id)
        ]
        return order, authorizations

    def cancel_order(
        self,
        order_id: UUID,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> Order:
        """Move a pending or ready order to ``invalid`` and return it.

        An order in ``processing`` is left alone: the CA may be issuing its certificate.
        """
        from acmeeh.app.errors import UNAUTHORIZED, AcmeProblem  # noqa: PLC0415
        from acmeeh.core.state import log_transition  # noqa: PLC0415
        from acmeeh.core.types import OrderStatus  # noqa: PLC0415

        if self._orders is None:
            raise AcmeProblem("about:blank", "Order management is not available", status=503)
        if self._orders.find_by_id(order_id) is None:
            raise AcmeProblem("about:blank", "ACME order not found", status=404)

        error = {"type": UNAUTHORIZED, "detail": "The order was cancelled by an administrator"}
        # In this order: a pending order may become ready between the two attempts.
        for status in (OrderStatus.PENDING, OrderStatus.READY):
            cancelled = self._orders.transition_status(
                order_id, status, OrderStatus.INVALID, error=error
            )
            if cancelled is not None:
                break
        else:
            current = self._orders.find_by_id(order_id)
            state = f"'{current.status.value}'" if current is not None else "deleted"
            raise AcmeProblem(
                "urn:acmeeh:admin:error:conflict",
                f"Only a pending or ready order can be cancelled; this one is {state}",
                status=409,
            )

        log_transition(
            "order", order_id, status, OrderStatus.INVALID, reason="cancelled by an administrator"
        )
        self._log_action(
            actor_id,
            "cancel_order",
            details={
                "order_id": str(order_id),
                "account_id": str(cancelled.account_id),
                "previous_status": status.value,
            },
            ip_address=ip_address,
        )
        return cancelled

    # -- ACME authorizations --

    def list_account_authorizations(
        self,
        account_id: UUID,
        status: AuthorizationStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[Authorization]:
        """List the authorizations of an ACME account, newest first."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._accounts is None or self._authorizations is None:
            raise AcmeProblem("about:blank", "Authorization lookup is not available", status=503)
        if self._accounts.find_by_id(account_id) is None:
            raise AcmeProblem("about:blank", "ACME account not found", status=404)
        return self._authorizations.find_by_account_paginated(account_id, status, limit, offset)

    def deactivate_authorization(
        self,
        authz_id: UUID,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> tuple[Authorization, list[Challenge]]:
        """Deactivate an authorization, so that its account has to prove control again."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._authorization_service is None or self._challenges is None:
            raise AcmeProblem(
                "about:blank", "Authorization management is not available", status=503
            )
        authz, invalidated = self._authorization_service.deactivate_by_admin(authz_id)
        self._log_action(
            actor_id,
            "deactivate_authorization",
            details={
                "authorization_id": str(authz_id),
                "account_id": str(authz.account_id),
                "identifier": f"{authz.identifier_type.value}:{authz.identifier_value}",
                "invalidated_orders": invalidated,
            },
            ip_address=ip_address,
        )
        return authz, self._challenges.find_by_authorization(authz_id)

    # -- ACME account inspection --

    def list_accounts(
        self,
        filters: dict[str, Any],
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[Account], dict[UUID, str]]:
        """List ACME accounts with filters.

        Returns the page of accounts plus a mapping of
        ``account_id -> EAB kid`` for accounts on the page that were
        created via External Account Binding.
        """
        if self._accounts is None:
            return [], {}
        accounts = self._accounts.search(filters, limit, offset)
        eab_kids = self._accounts.find_eab_kids_for_accounts([a.id for a in accounts])
        return accounts, eab_kids

    def get_account(
        self,
        account_id: UUID,
    ) -> tuple[Account, list[AccountContact], str | None, UUID | None]:
        """Return an account with its contacts, EAB kid, and CSR profile ID."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._accounts is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "Account lookup is not available", status=503)

        account = self._accounts.find_by_id(account_id)
        if account is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "ACME account not found", status=404)

        contacts: list[AccountContact] = []
        if self._account_contacts is not None:
            contacts = self._account_contacts.find_by_account(account_id)

        kid_map = self._accounts.find_eab_kids_for_accounts([account_id])
        eab_kid = kid_map.get(account_id)

        profile_id: UUID | None = None
        if self._csr_profiles is not None:
            profile = self._csr_profiles.find_profile_for_account(account_id)
            if profile is not None:
                profile_id = profile.id

        return account, contacts, eab_kid, profile_id

    def revoke_account(
        self,
        account_id: UUID,
        *,
        reason: str = "",
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> tuple[Account, str | None]:
        """Revoke one ACME account (RFC 8555 §7.1.2) and return it with its EAB kid.

        Its certificates stay valid and its place on the EAB stays taken.
        """
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415
        from acmeeh.core.types import AccountStatus  # noqa: PLC0415

        if self._accounts is None or self._account_service is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "Account revocation is not available", status=503)
        if self._accounts.find_by_id(account_id) is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "ACME account not found", status=404)

        revoked = self._account_service.revoke(
            account_id,
            reason=f"admin:{reason}",
            public_reason="revoked by an administrator",
        )
        if revoked is None:
            current = self._accounts.find_by_id(account_id)
            deactivated = current is not None and current.status == AccountStatus.DEACTIVATED
            msg = "urn:acmeeh:admin:error:conflict"
            raise AcmeProblem(
                msg,
                "Account is deactivated" if deactivated else "Account is already revoked",
                status=409,
            )

        eab_kid = self._accounts.find_eab_kids_for_accounts([account_id]).get(account_id)
        details: dict[str, Any] = {"account_id": str(account_id), "reason": reason}
        if eab_kid is not None:
            details["eab_kid"] = eab_kid
        self._log_action(actor_id, "revoke_account", details=details, ip_address=ip_address)
        return revoked, eab_kid

    def replace_account_contacts(
        self,
        account_id: UUID,
        contacts: list[str],
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> None:
        """Replace the contacts of an ACME account; the former ones go to the audit log."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._account_service is None or self._account_contacts is None:
            raise AcmeProblem("about:blank", "Account management is not available", status=503)
        if self._accounts is None or self._accounts.find_by_id(account_id) is None:
            raise AcmeProblem("about:blank", "ACME account not found", status=404)

        previous = [c.contact_uri for c in self._account_contacts.find_by_account(account_id)]
        stored = self._account_service.replace_contacts_by_admin(account_id, contacts)
        self._log_action(
            actor_id,
            "replace_account_contacts",
            details={
                "account_id": str(account_id),
                "previous_contacts": previous,
                "contacts": [c.contact_uri for c in stored],
            },
            ip_address=ip_address,
        )

    # -- Audit log search --

    def search_audit_log(
        self,
        filters: dict[str, Any],
        limit: int = 1000,
        before_id: UUID | None = None,
    ) -> list[Any]:
        """Search audit log with filters."""
        return self._audit.search(filters, limit, before_id)

    def list_consumed_nonces(
        self, filters: dict[str, Any], limit: int, offset: int
    ) -> list[dict[str, Any]]:
        """List the nonces recorded by ``nonce.audit_consumed``, newest first."""
        if self._nonces is None:
            return []
        return self._nonces.list_consumed(filters, limit, offset)

    # -- EAB credential management --

    def create_eab(
        self,
        kid: str,
        *,
        label: str = "",
        max_accounts: int | None = None,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> EabCredential:
        """Create an EAB credential with admin-supplied kid.

        Generate a server-side HMAC key.
        Return the credential with the plaintext HMAC key
        (base64url-encoded).
        """
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._eab is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "EAB management is not available",
                status=503,
            )

        if not kid or not kid.strip():
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "EAB 'kid' is required and must not be empty",
                status=400,
            )

        existing = self._eab.find_by_kid(kid)
        if existing is not None:
            msg = "urn:acmeeh:admin:error:conflict"
            raise AcmeProblem(
                msg,
                f"EAB kid '{kid}' already exists",
                status=409,
            )

        cred = EabCredential(
            id=uuid4(),
            kid=kid.strip(),
            hmac_key=_generate_hmac_key(),
            label=label,
            created_by=actor_id,
            max_accounts=max_accounts,
        )
        with _conflict_if_taken(f"EAB kid '{kid}' already exists"):
            cred = self._eab.create(cred)

        details: dict[str, Any] = {"kid": kid, "label": label}
        if max_accounts is not None:
            details["max_accounts"] = _limit_for_display(max_accounts)
        self._log_action(
            actor_id,
            "create_eab",
            details=details,
            ip_address=ip_address,
        )

        return cred

    def list_eab(
        self,
        filters: dict[str, Any] | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[EabCredential]:
        """List the EAB credentials, newest first; all of them without a *limit*."""
        if self._eab is None:
            return []
        return self._eab.find_all_ordered(filters, limit, offset)

    def get_eab(self, cred_id: UUID) -> EabCredential:
        """Get a specific EAB credential by ID."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._eab is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "EAB management is not available",
                status=503,
            )
        cred = self._eab.find_by_id(cred_id)
        if cred is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "EAB credential not found",
                status=404,
            )
        return cred

    def set_eab_max_accounts(
        self,
        cred_id: UUID,
        max_accounts: int | None,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> EabCredential:
        """Change the account limit (``None`` inherits, ``0`` is unlimited).

        Existing accounts are never revoked.
        """
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        self.get_eab(cred_id)
        assert self._eab is not None  # noqa: S101 - checked by get_eab

        def build(old: EabCredential, new: EabCredential, active: int) -> AuditLogEntry:
            return self._new_audit_entry(
                actor_id,
                "update_eab_policy",
                details={
                    "kid": new.kid,
                    "old_max_accounts": _limit_for_display(old.max_accounts),
                    "new_max_accounts": _limit_for_display(new.max_accounts),
                    "accounts_registered": new.registered_count,
                    "active_accounts": active,
                },
                ip_address=ip_address,
            )

        result = self._eab.update_max_accounts(cred_id, max_accounts, build)
        if result is None:
            msg = "urn:acmeeh:admin:error:conflict"
            raise AcmeProblem(msg, "EAB credential is revoked", status=409)
        updated, entry = result
        self._dispatch_audit(entry)
        return updated

    def set_eab_label(
        self,
        cred_id: UUID,
        label: str,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> EabCredential:
        """Change the label, which has no effect on what the credential allows."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        self.get_eab(cred_id)
        assert self._eab is not None  # noqa: S101 - checked by get_eab

        def build(old: EabCredential, new: EabCredential) -> AuditLogEntry:
            return self._new_audit_entry(
                actor_id,
                "update_eab_label",
                details={"kid": new.kid, "old_label": old.label, "new_label": new.label},
                ip_address=ip_address,
            )

        result = self._eab.update_label(cred_id, label, build)
        if result is None:
            msg = "urn:acmeeh:admin:error:conflict"
            raise AcmeProblem(msg, "EAB credential is revoked", status=409)
        updated, entry = result
        self._dispatch_audit(entry)
        return updated

    def eab_usage(self, creds: list[EabCredential]) -> dict[UUID, dict[str, Any]]:
        """Return the account limit and usage of each credential, as shown by the API."""
        if self._eab is None or not creds:
            return {}
        active = self._eab.count_active_accounts([c.id for c in creds])
        default = self._eab_reusable
        return {
            c.id: {
                "max_accounts": _limit_for_display(c.max_accounts),
                "effective_max_accounts": c.effective_max_accounts(reusable_default=default),
                "accounts_registered": c.registered_count,
                "remaining_accounts": c.remaining_accounts(reusable_default=default),
                "active_accounts": active.get(c.id, 0),
            }
            for c in creds
        }

    def rotate_eab_hmac(
        self,
        cred_id: UUID,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> EabCredential:
        """Give the credential a new HMAC key; its accounts keep working."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        cred = self.get_eab(cred_id)
        assert self._eab is not None  # noqa: S101 - checked by get_eab
        entry = self._new_audit_entry(
            actor_id, "rotate_eab_hmac", details={"kid": cred.kid}, ip_address=ip_address
        )
        updated = self._eab.rotate_hmac(cred_id, _generate_hmac_key(), entry)
        if updated is None:
            msg = "urn:acmeeh:admin:error:conflict"
            raise AcmeProblem(msg, "EAB credential is revoked", status=409)
        self._dispatch_audit(entry)
        return updated

    def revoke_eab(
        self,
        cred_id: UUID,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> EabCredential:
        """Revoke an EAB credential so it can no longer be used."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._eab is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "EAB management is not available",
                status=503,
            )

        cred = self._eab.find_by_id(cred_id)
        if cred is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "EAB credential not found",
                status=404,
            )

        updated = self._eab.revoke(cred_id)
        if updated is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "Failed to revoke EAB credential",
                status=500,
            )

        # Cascade to *every* ACME account ever registered with this
        # credential (RFC 8555 §7.1.2 server-initiated ``revoked``
        # status). ``admin.eab_credentials.account_id`` is overwritten
        # on each reuse under ``acme.eab_reusable`` and therefore only
        # points at the latest registration, so we query accounts by
        # the immutable ``accounts.eab_credential_id`` column instead.
        cascade_details: dict[str, Any] = {"kid": cred.kid}
        linked_accounts: list[UUID] = []
        if self._accounts is not None:
            linked_accounts = [
                acc.id for acc in self._accounts.find_valid_by_eab_credential(cred_id)
            ]

        revoked_ids: list[str] = []
        if linked_accounts:
            if self._account_service is not None:
                reason = f"eab_revoked:{cred.kid}"
                for acc_id in linked_accounts:
                    if self._account_service.revoke(acc_id, reason=reason) is not None:
                        revoked_ids.append(str(acc_id))
            else:
                log.warning(
                    "EAB %s revoked with %d linked account(s) but "
                    "AccountService is unavailable; account status left unchanged",
                    cred.kid,
                    len(linked_accounts),
                )

        cascade_details["linked_accounts"] = [str(a) for a in linked_accounts]
        cascade_details["revoked_accounts"] = revoked_ids

        self._log_action(
            actor_id,
            "revoke_eab",
            details=cascade_details,
            ip_address=ip_address,
        )

        return updated

    # -- EAB ↔ Allowed Identifier linkage --

    def add_eab_identifier(
        self,
        eab_id: UUID,
        identifier_id: UUID,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> None:
        """Associate an allowed identifier with an EAB credential."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._eab is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "EAB management is not available", status=503)

        cred = self._eab.find_by_id(eab_id)
        if cred is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "EAB credential not found", status=404)

        if self._allowlist is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "Allowlist management is not available", status=503)

        ident = self._allowlist.find_by_id(identifier_id)
        if ident is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "Allowed identifier not found", status=404)

        self._eab.add_identifier_association(eab_id, identifier_id)
        # Propagate to the accounts holding this EAB so the
        # linkage takes effect without requiring the ACME client to
        # re-register.
        try:
            self._eab.propagate_identifier_add(eab_id, identifier_id)
        except Exception:  # noqa: BLE001
            log.warning(
                "Failed to propagate EAB %s identifier %s to holding accounts",
                eab_id,
                identifier_id,
                exc_info=True,
            )

        self._log_action(
            actor_id,
            "add_eab_identifier",
            details={
                "eab_id": str(eab_id),
                "identifier_id": str(identifier_id),
            },
            ip_address=ip_address,
        )

    def remove_eab_identifier(
        self,
        eab_id: UUID,
        identifier_id: UUID,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> None:
        """Remove an identifier association from an EAB credential."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._eab is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "EAB management is not available", status=503)

        cred = self._eab.find_by_id(eab_id)
        if cred is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "EAB credential not found", status=404)

        self._eab.remove_identifier_association(eab_id, identifier_id)
        # Unlike additions, a failed removal must not be swallowed: the admin
        # would see success while the accounts keep the right to order the
        # identifier.  The operation is idempotent, so a retry is safe.
        self._eab.propagate_identifier_remove(eab_id, identifier_id)

        self._log_action(
            actor_id,
            "remove_eab_identifier",
            details={
                "eab_id": str(eab_id),
                "identifier_id": str(identifier_id),
            },
            ip_address=ip_address,
        )

    def list_eab_identifiers(
        self, eab_id: UUID, limit: int | None = None, offset: int = 0
    ) -> list[AllowedIdentifier]:
        """List the allowed identifiers linked to an EAB credential."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._eab is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "EAB management is not available", status=503)

        cred = self._eab.find_by_id(eab_id)
        if cred is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "EAB credential not found", status=404)

        return self._eab.find_identifiers_for_eab(eab_id, limit, offset)

    # -- EAB ↔ CSR Profile linkage --

    def assign_eab_csr_profile(
        self,
        eab_id: UUID,
        profile_id: UUID,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> None:
        """Assign a CSR profile to an EAB credential."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._eab is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "EAB management is not available", status=503)

        cred = self._eab.find_by_id(eab_id)
        if cred is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "EAB credential not found", status=404)

        if self._csr_profiles is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "CSR profile management is not available", status=503)

        profile = self._csr_profiles.find_by_id(profile_id)
        if profile is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "CSR profile not found", status=404)

        self._eab.assign_csr_profile(eab_id, profile_id, actor_id)
        try:
            self._eab.propagate_csr_profile_assign(eab_id, profile_id, actor_id)
        except Exception:  # noqa: BLE001
            log.warning(
                "Failed to propagate EAB %s CSR profile %s to holding accounts",
                eab_id,
                profile_id,
                exc_info=True,
            )

        self._log_action(
            actor_id,
            "assign_eab_csr_profile",
            details={
                "eab_id": str(eab_id),
                "profile_id": str(profile_id),
            },
            ip_address=ip_address,
        )

    def unassign_eab_csr_profile(
        self,
        eab_id: UUID,
        profile_id: UUID,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> None:
        """Remove the CSR profile assignment from an EAB credential."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._eab is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "EAB management is not available", status=503)

        cred = self._eab.find_by_id(eab_id)
        if cred is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "EAB credential not found", status=404)

        if self._csr_profiles is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "CSR profile management is not available", status=503)

        profile = self._csr_profiles.find_by_id(profile_id)
        if profile is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "CSR profile not found", status=404)

        self._eab.unassign_csr_profile(eab_id, profile_id)
        # Not swallowed, for the same reason as ``remove_eab_identifier``.
        self._eab.propagate_csr_profile_unassign(eab_id, profile_id)

        self._log_action(
            actor_id,
            "unassign_eab_csr_profile",
            details={
                "eab_id": str(eab_id),
                "profile_id": str(profile_id),
            },
            ip_address=ip_address,
        )

    def get_eab_csr_profile(self, eab_id: UUID) -> CsrProfile | None:
        """Return the CSR profile assigned to an EAB credential, or None."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._eab is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "EAB management is not available", status=503)

        cred = self._eab.find_by_id(eab_id)
        if cred is None:
            msg = "about:blank"
            raise AcmeProblem(msg, "EAB credential not found", status=404)

        return self._eab.find_csr_profile_for_eab(eab_id)

    # -- Allowed identifier management --

    def list_allowed_identifiers(
        self,
        filters: dict[str, Any] | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[tuple[AllowedIdentifier, list[UUID]]]:
        """List the allowed identifiers with associated account IDs."""
        if self._allowlist is None:
            return []
        return self._allowlist.find_all_with_accounts(filters, limit, offset)

    def create_allowed_identifier(
        self,
        identifier_type: str,
        identifier_value: str,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> AllowedIdentifier:
        """Create a new allowed identifier."""
        import ipaddress as _ipaddr  # noqa: PLC0415

        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._allowlist is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "Allowlist management is not available",
                status=503,
            )

        if identifier_type not in ("dns", "ip"):
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                (f"Invalid identifier type '{identifier_type}'. Must be 'dns' or 'ip'"),
                status=400,
            )

        if not identifier_value or not identifier_value.strip():
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "Identifier value is required",
                status=400,
            )

        identifier_value = identifier_value.strip()

        if identifier_type == "ip":
            try:
                addr = _ipaddr.ip_address(identifier_value)
            except ValueError:
                msg = "about:blank"
                raise AcmeProblem(  # noqa: B904
                    msg,
                    f"Invalid IP address '{identifier_value}'",
                    status=400,
                )
            if getattr(addr, "scope_id", None):
                msg = "about:blank"
                raise AcmeProblem(
                    msg,
                    f"IP address '{identifier_value}' must not carry a zone",
                    status=400,
                )
            if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
                msg = "about:blank"
                raise AcmeProblem(
                    msg,
                    f"IP address '{identifier_value}' is not allowed (loopback, unspecified, or multicast)",
                    status=400,
                )
            # Store the canonical form (RFC 5952), as DNS values are stored lower-cased
            identifier_value = str(addr)
        else:
            identifier_value = self._normalize_dns_value(identifier_value)

        existing = self._allowlist.find_by_type_value(
            identifier_type,
            identifier_value,
        )
        if existing is not None:
            msg = "urn:acmeeh:admin:error:conflict"
            raise AcmeProblem(
                msg,
                (f"Identifier ({identifier_type}, {identifier_value}) already exists"),
                status=409,
            )

        ident = AllowedIdentifier(
            id=uuid4(),
            identifier_type=identifier_type,
            identifier_value=identifier_value,
            created_by=actor_id,
        )
        with _conflict_if_taken(
            f"Identifier ({identifier_type}, {identifier_value}) already exists"
        ):
            ident = self._allowlist.create(ident)

        self._log_action(
            actor_id,
            "create_allowed_identifier",
            details={
                "identifier_type": identifier_type,
                "identifier_value": identifier_value,
            },
            ip_address=ip_address,
        )

        return ident

    def get_allowed_identifier(
        self,
        identifier_id: UUID,
    ) -> tuple[AllowedIdentifier, list[UUID]]:
        """Get an allowed identifier with its associated accounts."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._allowlist is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "Allowlist management is not available",
                status=503,
            )

        result = self._allowlist.find_one_with_accounts(identifier_id)
        if result is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "Allowed identifier not found",
                status=404,
            )
        return result

    def delete_allowed_identifier(
        self,
        identifier_id: UUID,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> None:
        """Delete an allowed identifier (cascade associations)."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._allowlist is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "Allowlist management is not available",
                status=503,
            )

        ident = self._allowlist.find_by_id(identifier_id)
        if ident is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "Allowed identifier not found",
                status=404,
            )

        self._log_action(
            actor_id,
            "delete_allowed_identifier",
            details={
                "identifier_type": ident.identifier_type,
                "identifier_value": ident.identifier_value,
            },
            ip_address=ip_address,
        )
        self._allowlist.delete(identifier_id)

    def add_identifier_account(
        self,
        identifier_id: UUID,
        account_id: UUID,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> None:
        """Associate an allowed identifier with an ACME account."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._allowlist is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "Allowlist management is not available",
                status=503,
            )

        ident = self._allowlist.find_by_id(identifier_id)
        if ident is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "Allowed identifier not found",
                status=404,
            )

        if self._accounts is not None and self._accounts.find_by_id(account_id) is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "ACME account not found",
                status=404,
            )

        self._allowlist.add_account_association(
            identifier_id,
            account_id,
        )

        self._log_action(
            actor_id,
            "add_identifier_account",
            details={
                "identifier_id": str(identifier_id),
                "account_id": str(account_id),
            },
            ip_address=ip_address,
        )

    def remove_identifier_account(
        self,
        identifier_id: UUID,
        account_id: UUID,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> None:
        """Remove an identifier-account association."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._allowlist is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "Allowlist management is not available",
                status=503,
            )

        ident = self._allowlist.find_by_id(identifier_id)
        if ident is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "Allowed identifier not found",
                status=404,
            )

        if self._accounts is not None and self._accounts.find_by_id(account_id) is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "ACME account not found",
                status=404,
            )

        self._allowlist.remove_account_association(
            identifier_id,
            account_id,
        )

        self._log_action(
            actor_id,
            "remove_identifier_account",
            details={
                "identifier_id": str(identifier_id),
                "account_id": str(account_id),
            },
            ip_address=ip_address,
        )

    def list_account_identifiers(
        self,
        account_id: UUID,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[AllowedIdentifier]:
        """List the allowed identifiers of a specific account."""
        if self._allowlist is None:
            return []
        return self._allowlist.find_by_account(account_id, limit, offset)

    # -- CSR profile dry-run validation --

    def validate_csr(
        self,
        profile_id: UUID,
        csr_b64: str,
    ) -> dict[str, Any]:
        """Validate a CSR against a profile without issuing.

        Return ``{"valid": True/False, "violations": [...]}``.
        """
        import base64  # noqa: PLC0415

        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._csr_profiles is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "CSR profile management is not available",
                status=503,
            )

        profile = self._csr_profiles.find_by_id(profile_id)
        if profile is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "CSR profile not found",
                status=404,
            )

        # Decode CSR
        try:
            csr_der = base64.b64decode(csr_b64)
        except Exception:  # noqa: BLE001
            msg = "about:blank"
            raise AcmeProblem(  # noqa: B904
                msg,
                "'csr' must be valid base64-encoded DER",
                status=400,
            )

        from cryptography import x509 as _x509  # noqa: PLC0415

        try:
            csr = _x509.load_der_x509_csr(csr_der)
            # Loaded lazily: an unsupported or invalid public key only fails here
            csr.public_key()
        except Exception as exc:  # noqa: BLE001
            msg = "about:blank"
            raise AcmeProblem(  # noqa: B904
                msg,
                f"Cannot parse CSR: {exc}",
                status=400,
            )

        from acmeeh.services.csr_validator import (  # noqa: PLC0415
            global_csr_policy_violations,
            validate_csr_against_profile,
        )

        violations: list[str] = []
        # Server-wide policy first: it is what ``finalize`` applies before the profile
        if self._security is not None:
            violations.extend(
                global_csr_policy_violations(
                    csr,
                    min_rsa_key_size=self._security.min_csr_rsa_key_size,
                    min_ec_key_size=self._security.min_csr_ec_key_size,
                    min_mldsa_parameter_set=self._security.min_csr_mldsa_parameter_set,
                    allowed_signature_algorithms=self._security.allowed_csr_signature_algorithms,
                )
            )

        try:
            validate_csr_against_profile(
                csr,
                profile.profile_data,
                certificate_repo=self._cert_repo,
            )
        except AcmeProblem as exc:
            if exc.subproblems:
                violations.extend(sp["detail"] for sp in exc.subproblems)
            else:
                violations.append(exc.detail)
        return {"valid": not violations, "violations": violations}

    # -- CSR profile management --

    def create_csr_profile(  # noqa: PLR0913
        self,
        name: str,
        profile_data: dict[str, Any],
        *,
        description: str = "",
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> CsrProfile:
        """Create a new CSR profile."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._csr_profiles is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "CSR profile management is not available",
                status=503,
            )

        if not name or not name.strip():
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "Profile 'name' is required and must not be empty",
                status=400,
            )

        existing = self._csr_profiles.find_by_name(name.strip())
        if existing is not None:
            msg = "urn:acmeeh:admin:error:conflict"
            raise AcmeProblem(
                msg,
                f"CSR profile '{name}' already exists",
                status=409,
            )

        self._validate_profile_data(profile_data)

        profile = CsrProfile(
            id=uuid4(),
            name=name.strip(),
            description=description,
            profile_data=profile_data,
            created_by=actor_id,
        )
        with _conflict_if_taken(f"CSR profile '{name}' already exists"):
            profile = self._csr_profiles.create(profile)

        self._log_action(
            actor_id,
            "create_csr_profile",
            details={
                "name": name,
                "profile_id": str(profile.id),
            },
            ip_address=ip_address,
        )

        return profile

    def list_csr_profiles(self, limit: int | None = None, offset: int = 0) -> list[CsrProfile]:
        """List all CSR profiles."""
        if self._csr_profiles is None:
            return []
        return self._csr_profiles.find_all_ordered(limit, offset)

    def get_csr_profile(
        self,
        profile_id: UUID,
    ) -> tuple[CsrProfile, list[UUID]]:
        """Get a CSR profile with its associated account IDs."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._csr_profiles is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "CSR profile management is not available",
                status=503,
            )

        profile = self._csr_profiles.find_by_id(profile_id)
        if profile is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "CSR profile not found",
                status=404,
            )

        account_ids = self._csr_profiles.find_accounts_for_profile(
            profile_id,
        )
        return profile, account_ids

    def update_csr_profile(  # noqa: PLR0913
        self,
        profile_id: UUID,
        name: str,
        profile_data: dict[str, Any],
        *,
        description: str = "",
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> CsrProfile:
        """Update a CSR profile (full replacement)."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._csr_profiles is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "CSR profile management is not available",
                status=503,
            )

        profile = self._csr_profiles.find_by_id(profile_id)
        if profile is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "CSR profile not found",
                status=404,
            )

        if not name or not name.strip():
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "Profile 'name' is required and must not be empty",
                status=400,
            )

        # Check name uniqueness if changed
        if name.strip() != profile.name:
            existing = self._csr_profiles.find_by_name(name.strip())
            if existing is not None:
                msg = "urn:acmeeh:admin:error:conflict"
                raise AcmeProblem(
                    msg,
                    f"CSR profile '{name}' already exists",
                    status=409,
                )

        self._validate_profile_data(profile_data)

        updated = self._csr_profiles.update_profile(
            profile_id,
            name.strip(),
            description,
            profile_data,
        )
        if updated is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "Failed to update CSR profile",
                status=500,
            )

        self._log_action(
            actor_id,
            "update_csr_profile",
            details={
                "profile_id": str(profile_id),
                "name": name,
            },
            ip_address=ip_address,
        )

        return updated

    def delete_csr_profile(
        self,
        profile_id: UUID,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> None:
        """Delete a CSR profile (cascade clean associations)."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._csr_profiles is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "CSR profile management is not available",
                status=503,
            )

        profile = self._csr_profiles.find_by_id(profile_id)
        if profile is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "CSR profile not found",
                status=404,
            )

        self._log_action(
            actor_id,
            "delete_csr_profile",
            details={
                "name": profile.name,
                "profile_id": str(profile_id),
            },
            ip_address=ip_address,
        )
        self._csr_profiles.delete(profile_id)

    def assign_profile_to_account(  # noqa: PLR0913
        self,
        profile_id: UUID,
        account_id: UUID,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> None:
        """Assign a CSR profile to an ACME account."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._csr_profiles is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "CSR profile management is not available",
                status=503,
            )

        profile = self._csr_profiles.find_by_id(profile_id)
        if profile is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "CSR profile not found",
                status=404,
            )

        self._csr_profiles.assign_to_account(
            profile_id,
            account_id,
            actor_id,
        )

        self._log_action(
            actor_id,
            "assign_csr_profile",
            details={
                "profile_id": str(profile_id),
                "account_id": str(account_id),
            },
            ip_address=ip_address,
        )

    def unassign_profile_from_account(  # noqa: PLR0913
        self,
        profile_id: UUID,
        account_id: UUID,
        *,
        actor_id: UUID | None = None,
        ip_address: str | None = None,
    ) -> None:
        """Remove a CSR profile assignment from an account."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        if self._csr_profiles is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "CSR profile management is not available",
                status=503,
            )

        profile = self._csr_profiles.find_by_id(profile_id)
        if profile is None:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "CSR profile not found",
                status=404,
            )

        self._csr_profiles.unassign_from_account(
            profile_id,
            account_id,
        )

        self._log_action(
            actor_id,
            "unassign_csr_profile",
            details={
                "profile_id": str(profile_id),
                "account_id": str(account_id),
            },
            ip_address=ip_address,
        )

    def get_account_csr_profile(
        self,
        account_id: UUID,
    ) -> CsrProfile | None:
        """Return the CSR profile assigned to an account, or None."""
        if self._csr_profiles is None:
            return None
        return self._csr_profiles.find_profile_for_account(account_id)

    @staticmethod
    def _validate_profile_data(  # noqa: C901, PLR0912
        profile_data: dict[str, Any],
    ) -> None:
        """Validate profile_data structure and types."""
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415
        from acmeeh.core import safe_regex  # noqa: PLC0415

        if not isinstance(profile_data, dict):
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "'profile_data' must be a JSON object",
                status=400,
            )

        # Validate regex fields are compilable
        for field in (
            "common_name_regex",
            "san_regex",
            "subject_regex",
        ):
            val = profile_data.get(field)
            if val is not None:
                if not isinstance(val, str):
                    msg = "about:blank"
                    raise AcmeProblem(
                        msg,
                        f"'{field}' must be a string",
                        status=400,
                    )
                try:
                    safe_regex.validate_pattern(val)
                except safe_regex.error as exc:
                    msg = "about:blank"
                    raise AcmeProblem(  # noqa: B904
                        msg,
                        f"'{field}' is not a valid regex: {exc}",
                        status=400,
                    )
                except safe_regex.PatternTimeoutError as exc:
                    msg = "about:blank"
                    raise AcmeProblem(  # noqa: B904
                        msg,
                        f"'{field}' is rejected: {exc}",
                        status=400,
                    )

        # Validate authorized_keys is a dict of str -> int
        ak = profile_data.get("authorized_keys")
        if ak is not None:
            if not isinstance(ak, dict):
                msg = "about:blank"
                raise AcmeProblem(
                    msg,
                    "'authorized_keys' must be a JSON object",
                    status=400,
                )
            for k, v in ak.items():
                if isinstance(v, bool) or not isinstance(v, (int, float)):
                    msg = "about:blank"
                    raise AcmeProblem(
                        msg,
                        f"'authorized_keys[\"{k}\"]' must be a number",
                        status=400,
                    )

        # Validate list fields (depth_base_domains items are checked below)
        for field in (
            "authorized_signature_algorithms",
            "authorized_key_usages",
            "authorized_extended_key_usages",
            "san_types",
            "depth_base_domains",
        ):
            val = profile_data.get(field)
            if val is not None and (
                not isinstance(val, list)
                or (field != "depth_base_domains" and not all(isinstance(i, str) for i in val))
            ):
                msg = "about:blank"
                raise AcmeProblem(
                    msg,
                    f"'{field}' must be a JSON array of strings",
                    status=400,
                )

        # Validate integer fields
        for field in (
            "common_name_minimum",
            "common_name_maximum",
            "san_minimum",
            "san_maximum",
            "renewal_window_days",
            "max_subdomain_depth",
        ):
            val = profile_data.get(field)
            if val is not None and (isinstance(val, bool) or not isinstance(val, int)):
                msg = "about:blank"
                raise AcmeProblem(
                    msg,
                    f"'{field}' must be an integer",
                    status=400,
                )

        # Validate boolean fields
        for field in (
            "wildcard_in_common_name",
            "wildcard_in_san",
            "reuse_key",
        ):
            val = profile_data.get(field)
            if val is not None and not isinstance(val, bool):
                msg = "about:blank"
                raise AcmeProblem(
                    msg,
                    f"'{field}' must be a boolean",
                    status=400,
                )

        # Validate max_subdomain_depth >= 0
        msd = profile_data.get("max_subdomain_depth")
        if msd is not None and msd < 0:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "'max_subdomain_depth' must be >= 0",
                status=400,
            )

        # Validate depth_base_domains entries are non-empty strings
        dbd = profile_data.get("depth_base_domains")
        if dbd is not None:
            for i, entry in enumerate(dbd):
                if not isinstance(entry, str) or not entry.strip():
                    msg = "about:blank"
                    raise AcmeProblem(
                        msg,
                        f"'depth_base_domains[{i}]' must be a non-empty string",
                        status=400,
                    )

        problems = AdminUserService._profile_data_problems(profile_data)
        if problems:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "Invalid profile_data: " + "; ".join(problems),
                status=400,
            )

    @staticmethod
    def _profile_data_problems(profile_data: dict[str, Any]) -> list[str]:  # noqa: C901, PLR0912
        """Strict checks: unknown keys/labels and inconsistent bounds (all reported at once)."""
        from acmeeh.services import csr_validator as cv  # noqa: PLC0415

        problems: list[str] = []

        unknown = sorted(set(profile_data) - _PROFILE_KEYS)
        if unknown:
            problems.append(
                f"unknown field(s) {', '.join(unknown)} (allowed: {', '.join(sorted(_PROFILE_KEYS))})"
            )

        key_labels = _KEY_TYPE_LABELS
        for label in profile_data.get("authorized_keys") or {}:
            if label not in key_labels:
                problems.append(
                    f"authorized_keys: unknown key type '{label}' (allowed: {', '.join(key_labels)})"
                )
        for value in (profile_data.get("authorized_keys") or {}).values():
            if isinstance(value, (int, float)) and not isinstance(value, bool) and value < 0:
                problems.append("authorized_keys: minimum sizes must be >= 0")
                break

        for field, allowed in (
            ("authorized_signature_algorithms", set(cv._SIG_ALG_NAMES.values())),  # noqa: SLF001
            ("authorized_key_usages", set(cv._KEY_USAGE_ATTRS)),  # noqa: SLF001
            ("san_types", {"DNS_NAME", "IP_ADDRESS", "RFC822_NAME", "URI"}),
        ):
            for item in profile_data.get(field) or []:
                if item not in allowed:
                    problems.append(
                        f"{field}: unknown value {item!r} (allowed: {', '.join(sorted(allowed))})"
                    )
        eku_names = set(cv._EKU_NAMES.values())  # noqa: SLF001
        for item in profile_data.get("authorized_extended_key_usages") or []:
            if item not in eku_names and not (isinstance(item, str) and _OID_RE.fullmatch(item)):
                problems.append(
                    f"authorized_extended_key_usages: unknown value {item!r} "
                    f"(allowed: {', '.join(sorted(eku_names))} or a dotted OID)"
                )

        for field in ("common_name_minimum", "common_name_maximum", "san_minimum", "san_maximum"):
            val = profile_data.get(field)
            if isinstance(val, int) and not isinstance(val, bool) and val < -1:
                problems.append(f"{field} must be >= -1 (-1 means unlimited)")
        val = profile_data.get("renewal_window_days")
        if isinstance(val, int) and not isinstance(val, bool) and val < 0:
            problems.append("renewal_window_days must be >= 0")

        for low, high in (
            ("common_name_minimum", "common_name_maximum"),
            ("san_minimum", "san_maximum"),
        ):
            lo, hi = profile_data.get(low), profile_data.get(high)
            if (
                isinstance(lo, int)
                and isinstance(hi, int)
                and not isinstance(lo, bool)
                and not isinstance(hi, bool)
                and lo >= 0
                and hi >= 0
                and lo > hi
            ):
                problems.append(f"{low} ({lo}) must not exceed {high} ({hi})")

        return problems

    # -- internal helpers --

    @classmethod
    def _normalize_dns_value(cls, value: str) -> str:
        """Normalise a DNS allowlist value and validate it (RFC 1035 / RFC 1123 / IDNA).

        Lower-cases, drops one trailing dot and converts internationalised
        labels to their A-label form; returns the stored value.
        """
        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415
        from acmeeh.services.order import _normalize_idn  # noqa: PLC0415

        value = value.strip().lower()
        if value.endswith("."):
            value = value[:-1]
        try:
            value = _normalize_idn(value)
        except AcmeProblem as exc:
            msg = "about:blank"
            raise AcmeProblem(msg, exc.detail, status=400) from None
        cls._validate_dns_label(value)
        return value

    @staticmethod
    def _validate_dns_label(value: str) -> None:
        """Validate a DNS identifier: charset, label/total length, wildcard position."""
        import ipaddress as _ipaddr  # noqa: PLC0415

        from acmeeh.app.errors import AcmeProblem  # noqa: PLC0415

        msg = "about:blank"

        if len(value) > _MAX_DNS_NAME_LENGTH:
            raise AcmeProblem(
                msg,
                f"DNS name is {len(value)} characters long; maximum is {_MAX_DNS_NAME_LENGTH}",
                status=400,
            )

        # Handle wildcard prefix
        is_wildcard = value.startswith("*.")
        base = value[2:] if is_wildcard else value

        # Reject wildcards not at leftmost position (e.g. foo.*.com)
        if not is_wildcard and "*" in value:
            raise AcmeProblem(msg, f"Invalid wildcard in '{value}'", status=400)

        # Reject multi-level wildcards (e.g. *.*.example.com)
        if is_wildcard and "*" in base:
            raise AcmeProblem(msg, f"Multi-level wildcard in '{value}' is not allowed", status=400)

        if not base:
            raise AcmeProblem(msg, "DNS name is empty", status=400)

        # An IP literal is not a DNS name: it belongs in an 'ip' entry
        try:
            _ipaddr.ip_address(base)
        except ValueError:
            pass
        else:
            raise AcmeProblem(
                msg,
                f"'{value}' is an IP address; add it with type 'ip'",
                status=400,
            )

        for label in base.split("."):
            if not label:
                raise AcmeProblem(msg, f"'{value}' contains an empty DNS label", status=400)
            if len(label) > _MAX_DNS_LABEL_LENGTH:
                raise AcmeProblem(
                    msg,
                    f"DNS label '{label[:20]}...' exceeds {_MAX_DNS_LABEL_LENGTH} characters",
                    status=400,
                )
            if label.startswith("-") or label.endswith("-"):
                raise AcmeProblem(
                    msg,
                    f"DNS label '{label}' must not start or end with a hyphen",
                    status=400,
                )
            if not _DNS_LABEL_RE.fullmatch(label):
                raise AcmeProblem(
                    msg,
                    f"DNS label '{label}' may only contain letters, digits and hyphens",
                    status=400,
                )

    def _new_audit_entry(
        self,
        user_id: UUID | None,
        action: str,
        *,
        target_user_id: UUID | None = None,
        details: dict[str, Any] | None = None,
        ip_address: str | None = None,
    ) -> AuditLogEntry:
        """Build an audit entry (not stored yet), with the description of the request."""
        description = current_description()
        if description is not None:
            details = {**(details or {}), "description": description}
        return AuditLogEntry(
            id=uuid4(),
            user_id=user_id,
            action=action,
            target_user_id=target_user_id,
            details=details,
            ip_address=ip_address,
        )

    def _dispatch_audit(self, entry: AuditLogEntry) -> None:
        """Tell the hooks about a stored audit entry."""
        if self._hooks is None:
            return
        self._hooks.dispatch(
            "audit.entry",
            {
                "audit_id": str(entry.id),
                "action": entry.action,
                "user_id": str(entry.user_id) if entry.user_id else None,
                "target_user_id": str(entry.target_user_id) if entry.target_user_id else None,
                "details": entry.details,
                "ip_address": entry.ip_address,
            },
        )

    def _log_action(
        self,
        user_id: UUID | None,
        action: str,
        *,
        target_user_id: UUID | None = None,
        details: dict[str, Any] | None = None,
        ip_address: str | None = None,
    ) -> None:
        """Record an action in the audit log."""
        entry = self._new_audit_entry(
            user_id,
            action,
            target_user_id=target_user_id,
            details=details,
            ip_address=ip_address,
        )
        self._audit.create(entry)
        self._dispatch_audit(entry)

    def _send_user_email(
        self,
        notification_type: NotificationType,
        user: AdminUser,
        *,
        recipients: list[str] | None = None,
        **context: str,
    ) -> None:
        """Tell the user that their admin account was created or changed.

        A new password itself is never e-mailed (and therefore never stored in
        ``notifications.body``): the administrator who triggered the operation
        receives it in the API response and hands it over out of band.
        """
        if self._notifications is None:
            return
        try:
            self._notifications.notify(
                notification_type,
                account_id=None,
                context={
                    "username": user.username,
                    "email": user.email,
                    "role": user.role.value,
                    **context,
                },
                explicit_recipients=recipients or [user.email],
            )
        except Exception:  # noqa: BLE001
            log.exception(
                "Failed to send %s notification to %s",
                notification_type.value,
                user.email,
            )

"""Order service — ACME order lifecycle (RFC 8555 §7.4).

Handles order creation with identifier validation, authorization
wiring, deduplication, and status queries.
"""

from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import logging
import re
import secrets
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any
from uuid import UUID, uuid4

import idna

from acmeeh.app.errors import (
    ALREADY_REPLACED,
    INVALID_PROFILE,
    MALFORMED,
    RATE_LIMITED,
    REJECTED_IDENTIFIER,
    SERVER_INTERNAL,
    UNAUTHORIZED,
    UNSUPPORTED_IDENTIFIER,
    AcmeProblem,
)
from acmeeh.core.types import (
    AuthorizationStatus,
    ChallengeStatus,
    ChallengeType,
    IdentifierType,
    NotificationType,
    OrderStatus,
)
from acmeeh.db.init import LOCK_SCOPE_ORDER_QUOTA
from acmeeh.logging import security_events
from acmeeh.models.authorization import Authorization
from acmeeh.models.challenge import Challenge
from acmeeh.models.order import Identifier, Order
from acmeeh.services.authorization import invalidate_order_if_authorization_lapsed
from acmeeh.services.quota_lock import account_quota_guard
from acmeeh.services.renewal_info import find_cert_by_cert_id

if TYPE_CHECKING:
    from pypgkit import Database

    from acmeeh.config.settings import (
        ChallengeSettings,
        IdentifierPolicySettings,
        OrderSettings,
        QuotaSettings,
    )
    from acmeeh.hooks.registry import HookRegistry
    from acmeeh.repositories.authorization import AuthorizationRepository
    from acmeeh.repositories.challenge import ChallengeRepository
    from acmeeh.repositories.order import OrderRepository
    from acmeeh.services.notification import NotificationService

log = logging.getLogger(__name__)

_MAX_LABEL_LENGTH = 63
_MAX_NAME_LENGTH = 253
_WILDCARD_PREFIX = "*."
# RFC 1123 s2.1 / RFC 5890: letters, digits and interior hyphens only.
_LDH_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?")


def _validate_dns_syntax(value: str) -> None:
    """Reject DNS identifiers that are not a valid host name (RFC 8555 s7.1.4).

    *value* is already lowercased and in A-label form.  A single leading
    * label is the only wildcard form (RFC 8555 s7.1.3); partial
    wildcards, empty labels, a trailing dot, underscores, spaces and other
    punctuation would otherwise end up in the issued certificate.
    """
    name = value.removeprefix(_WILDCARD_PREFIX)
    if len(name) > _MAX_NAME_LENGTH or not name:
        raise AcmeProblem(REJECTED_IDENTIFIER, f"Invalid DNS name '{value}': bad length")
    labels = name.split(".")
    for label in labels:
        if not _LDH_LABEL.fullmatch(label) or len(label) > _MAX_LABEL_LENGTH:
            raise AcmeProblem(
                REJECTED_IDENTIFIER,
                f"Invalid DNS name '{value}': label '{label}' is not a valid host name label",
            )
    if labels[-1].isdigit():
        # An all-numeric last label would read as an (abbreviated) IP address.
        raise AcmeProblem(
            REJECTED_IDENTIFIER,
            f"Invalid DNS name '{value}': the last label must not be all digits",
        )


_ACE_PREFIX = "xn--"


def _idna_problem(label: str, value: str, exc: Exception) -> AcmeProblem:
    return AcmeProblem(
        MALFORMED,
        f"Invalid internationalized domain label '{label}' in '{value}' (IDNA2008): {exc}",
    )


def _normalize_idn(value: str) -> str:
    """Normalize a DNS identifier to lowercase A-label form (IDNA2008, RFC 5890/5891).

    Plain ASCII labels are only lowercased (their LDH syntax is checked later).
    Unicode labels are mapped with UTS #46 (non-transitional, so ``ß`` stays
    ``ß`` and becomes ``xn--zca``) and encoded; ``xn--`` labels must be valid
    A-labels, i.e. decode to a valid U-label that encodes back to the same text.
    """
    encoded_parts: list[str] = []
    for part in value.split("."):
        if part == "*":
            encoded_parts.append(part)
            continue
        if part.isascii():
            label = part.lower()
            if label.startswith(_ACE_PREFIX):
                try:
                    roundtrip = idna.encode(idna.decode(label)).decode("ascii")
                except (idna.IDNAError, UnicodeError) as exc:
                    raise _idna_problem(part, value, exc) from exc
                if roundtrip != label:
                    raise _idna_problem(part, value, ValueError("not in canonical A-label form"))
        else:
            try:
                label = idna.encode(part, uts46=True, transitional=False).decode("ascii")
            except (idna.IDNAError, UnicodeError) as exc:
                raise _idna_problem(part, value, exc) from exc
        # RFC 1035 §2.3.4: each label must be 63 octets or less
        if len(label) > _MAX_LABEL_LENGTH:
            raise AcmeProblem(
                REJECTED_IDENTIFIER,
                f"Domain label '{part}' exceeds {_MAX_LABEL_LENGTH}-byte limit "
                f"({len(label)} bytes in A-label form)",
            )
        encoded_parts.append(label)
    return ".".join(encoded_parts)


class OrderService:
    """Manage ACME order lifecycle."""

    def __init__(  # noqa: PLR0913
        self,
        order_repo: OrderRepository,
        authz_repo: AuthorizationRepository,
        challenge_repo: ChallengeRepository,
        order_settings: OrderSettings,
        challenge_settings: ChallengeSettings,
        identifier_policy: IdentifierPolicySettings,
        db: Database,
        hook_registry: HookRegistry | None = None,
        allowlist_repo: Any = None,  # noqa: ANN401
        metrics: Any = None,  # noqa: ANN401
        quota_settings: QuotaSettings | None = None,
        rate_limiter: Any = None,  # noqa: ANN401
        notifier: NotificationService | None = None,
        profile_names: tuple[str, ...] | None = None,
        validity_window_supported: bool = True,
        max_validity_days: int | None = None,
    ) -> None:
        """Initialize the order service with its dependencies.

        ``profile_names`` are the certificate profiles a client may request
        (draft-ietf-acme-profiles); ``None`` accepts no explicit profile.
        ``validity_window_supported`` tells whether the CA backend can issue
        exactly the ``notBefore`` / ``notAfter`` an order requests; when it
        cannot, such orders are refused (RFC 8555 §7.4).  ``max_validity_days``
        bounds the requested period.
        """
        self._orders = order_repo
        self._authz = authz_repo
        self._challenges = challenge_repo
        self._order_settings = order_settings
        self._challenge_settings = challenge_settings
        self._policy = identifier_policy
        self._db = db
        self._hooks = hook_registry
        self._allowlist_repo = allowlist_repo
        self._metrics = metrics
        self._quota_settings = quota_settings
        self._rate_limiter = rate_limiter
        self._notifier = notifier
        self._profile_names = tuple(profile_names or ())
        self._validity_window_supported = validity_window_supported
        self._max_validity_days = max_validity_days

    def _quota_lock(self, account_id: UUID) -> contextlib.AbstractContextManager[None]:
        """Serialise order creation per account when a daily order quota is active."""
        quotas = self._quota_settings
        if quotas is None or not quotas.enabled or quotas.max_orders_per_account_per_day <= 0:
            return contextlib.nullcontext()
        return account_quota_guard(self._db, LOCK_SCOPE_ORDER_QUOTA, account_id)

    def create_order(
        self,
        account_id: UUID,
        identifiers: list[dict[str, str]],
        not_before: str | None = None,
        not_after: str | None = None,
        profile: str | None = None,
    ) -> tuple[Order, list[UUID]]:
        """Create a new order with identifier validation and authz wiring.

        With a daily order quota the quota check and the insertion run under a
        per-account lock, so concurrent requests cannot all pass the check.

        Parameters
        ----------
        account_id:
            The owning account's ID.
        identifiers:
            List of ``{"type": "dns"/"ip", "value": "..."}`` dicts.
        not_before, not_after:
            Optional validity window (ISO 8601 strings).
        profile:
            Optional CA profile name.

        Returns
        -------
        tuple
            ``(order, authz_ids)``

        """
        with self._quota_lock(account_id):
            return self._create_order_locked(
                account_id, identifiers, not_before, not_after, profile
            )

    def _create_order_locked(  # noqa: C901, PLR0912, PLR0915
        self,
        account_id: UUID,
        identifiers: list[dict[str, str]],
        not_before: str | None,
        not_after: str | None,
        profile: str | None,
    ) -> tuple[Order, list[UUID]]:
        if not identifiers:
            raise AcmeProblem(
                MALFORMED,
                "Order must contain at least one identifier",
            )
        if not isinstance(identifiers, list) or not all(isinstance(i, dict) for i in identifiers):
            raise AcmeProblem(MALFORMED, "'identifiers' must be an array of objects")

        max_ids = self._policy.max_identifiers_per_order
        if len(identifiers) > max_ids:
            raise AcmeProblem(
                MALFORMED,
                f"Too many identifiers ({len(identifiers)}); maximum is {max_ids}",
            )

        # Quota check
        try:
            self._check_account_quota(account_id)
        except AcmeProblem:
            if self._notifier:
                try:
                    quota_limit = (
                        self._quota_settings.max_orders_per_account_per_day
                        if self._quota_settings
                        else 0
                    )
                    self._notifier.notify(
                        NotificationType.ORDER_QUOTA_EXCEEDED,
                        account_id,
                        {
                            "quota_limit": quota_limit,
                            "attempted_identifiers": [i.get("value", "") for i in identifiers],
                        },
                    )
                except Exception:  # noqa: BLE001
                    log.exception("Failed to send ORDER_QUOTA_EXCEEDED notification")
            raise

        # Parse and validate identifiers
        try:
            parsed = self._parse_identifiers(identifiers)
        except AcmeProblem as exc:
            id_values = [i.get("value", "") for i in identifiers]
            security_events.order_rejected(
                account_id,
                id_values,
                exc.detail,
            )
            raise

        # Per-identifier rate limiting
        if self._rate_limiter is not None:
            for ident in parsed:
                self._rate_limiter.check(
                    ident.value,
                    "new_order_per_identifier",
                )

        # Per-account allowlist enforcement
        if self._policy.enforce_account_allowlist:
            self._enforce_account_allowlist(account_id, parsed)

        # draft-ietf-acme-profiles §4: an unknown profile is an invalidProfile error
        self._validate_profile(profile)

        # Compute dedup hash
        id_hash = self._compute_hash(parsed)

        # Parse and validate the optional requested validity window
        nb = _parse_optional_datetime(not_before) if not_before is not None else None
        na = _parse_optional_datetime(not_after) if not_after is not None else None
        _validate_requested_validity(nb, na, self._max_validity_days)
        if (nb is not None or na is not None) and not self._validity_window_supported:
            # RFC 8555 §7.4: the server MUST return an error if it cannot fulfill the
            # request as specified (the configured CA backend picks its own validity).
            raise AcmeProblem(
                MALFORMED,
                "'notBefore' and 'notAfter' are not supported by this server's CA backend",
            )

        expires = datetime.now(UTC) + timedelta(
            seconds=self._order_settings.expiry_seconds,
        )
        authz_expires = datetime.now(UTC) + timedelta(
            seconds=self._order_settings.authorization_expiry_seconds,
        )

        enabled_types = self._enabled_challenge_types()
        auto_accept = self._challenge_settings.auto_accept
        if not auto_accept:
            self._require_applicable_challenges(parsed, enabled_types)

        # NOTE: Repository methods each acquire their own pool connection
        # (PyPGKit BaseRepository has no conn= parameter), so wrapping
        # this in a UnitOfWork would only waste a pool connection without
        # providing atomicity.  True atomicity would require raw SQL on a
        # single db.transaction() connection — deferred for a future
        # refactor.
        order, authz_ids = self._create_order_atomic(
            account_id=account_id,
            parsed=parsed,
            id_hash=id_hash,
            expires=expires,
            authz_expires=authz_expires,
            nb=nb,
            na=na,
            enabled_types=enabled_types,
            auto_accept=auto_accept,
            profile=profile,
        )

        log.info(
            "Created order %s with %d identifiers, %d authzs",
            order.id,
            len(parsed),
            len(authz_ids),
        )

        if self._metrics:
            self._metrics.increment("acmeeh_orders_created_total")

        if self._hooks:
            self._hooks.dispatch(
                "order.creation",
                {
                    "order_id": str(order.id),
                    "account_id": str(account_id),
                    "identifiers": [{"type": i.type.value, "value": i.value} for i in parsed],
                    "authz_ids": [str(a) for a in authz_ids],
                },
            )

        return order, authz_ids

    def _validate_profile(self, profile: Any) -> None:  # noqa: ANN401
        """Refuse a requested profile this server does not offer."""
        if profile is None:
            return
        if not isinstance(profile, str) or not profile:
            raise AcmeProblem(MALFORMED, "'profile' must be a non-empty string")
        if profile not in self._profile_names:
            raise AcmeProblem(
                INVALID_PROFILE,
                f"Unknown certificate profile '{profile}'; offered: {sorted(self._profile_names)}",
            )

    def _enabled_challenge_types(self) -> list[ChallengeType]:
        """Return the enabled built-in challenge types."""
        return [
            ChallengeType(t) for t in self._challenge_settings.enabled if not t.startswith("ext:")
        ]

    def _require_applicable_challenges(
        self,
        parsed: list[Identifier],
        enabled_types: list[ChallengeType],
    ) -> None:
        """Refuse an identifier no enabled challenge type can validate.

        Otherwise the order would get an authorization without any challenge
        (e.g. ``*.example.com`` when only http-01 is enabled) and stay
        ``pending`` until it expires.
        """
        for ident in parsed:
            is_wildcard = ident.type == IdentifierType.DNS and ident.value.startswith(
                _WILDCARD_PREFIX
            )
            if not any(self._challenge_applicable(t, ident, is_wildcard) for t in enabled_types):
                raise AcmeProblem(
                    UNSUPPORTED_IDENTIFIER,
                    f"No enabled challenge type can validate the identifier '{ident.value}'",
                )

    def _check_account_quota(self, account_id: UUID) -> None:
        """Enforce per-account order-creation quota if configured."""
        if self._quota_settings is None or not self._quota_settings.enabled:
            return
        max_per_day = self._quota_settings.max_orders_per_account_per_day
        if max_per_day <= 0:
            return
        since = datetime.now(UTC) - timedelta(days=1)
        recent_count = self._orders.count_orders_since(
            account_id,
            since,
        )
        if recent_count >= max_per_day:
            log.warning(
                "Account %s quota exceeded: %d orders in last 24h (max %d)",
                account_id,
                recent_count,
                max_per_day,
            )
            # RFC 8555 §6.6: tell the client when to retry (the quota is a rolling 24 h window)
            raise AcmeProblem(
                RATE_LIMITED,
                f"Account quota exceeded: max {max_per_day} orders per day",
                status=429,
                headers={"Retry-After": "3600"},
            )

    def _create_order_atomic(  # noqa: PLR0913
        self,
        *,
        account_id: UUID,
        parsed: list[Identifier],
        id_hash: str,
        expires: datetime,
        authz_expires: datetime,
        nb: datetime | None,
        na: datetime | None,
        enabled_types: list[ChallengeType],
        auto_accept: bool = False,
        profile: str | None = None,
    ) -> tuple[Order, list[UUID]]:
        """Create order, authorizations, and challenges atomically.

        Repository calls each use their own pool connection.
        """
        # Check for existing dedup order
        existing = self._orders.find_pending_for_dedup(
            account_id,
            id_hash,
        )
        if existing is not None and (
            existing.profile != profile or existing.not_before != nb or existing.not_after != na
        ):
            # Same identifiers but another profile or validity window: a distinct
            # request.  RFC 8555 §7.4: the order must carry exactly what was asked.
            existing = None
        if existing is not None and invalidate_order_if_authorization_lapsed(
            existing, self._authz, self._orders
        ):
            # RFC 8555 s7.1.6: an authorization of that order expired, so it is invalid now.
            existing = None
        if existing is not None:
            log.debug("Dedup hit: reusing order %s for account %s", existing.id, account_id)
            authz_ids = self._orders.find_authorization_ids(
                existing.id,
            )
            # If auto_accept and the dedup order is still PENDING,
            # upgrade its authzs/challenges and transition to READY.
            if auto_accept and existing.status == OrderStatus.PENDING:
                self._upgrade_to_auto_accepted(existing.id, authz_ids)
                existing = replace(existing, status=OrderStatus.READY)
            return existing, authz_ids

        order_id = uuid4()
        order = Order(
            id=order_id,
            account_id=account_id,
            status=OrderStatus.PENDING,
            identifiers=tuple(parsed),
            identifiers_hash=id_hash,
            expires=expires,
            not_before=nb,
            not_after=na,
            profile=profile,
        )
        self._orders.create(order)

        authz_ids = []
        pending_challenges: list[Challenge] = []
        # An order is READY only once every authorization is valid.  Track
        # that here: a reused authorization is already valid, a freshly
        # created one is only valid under auto_accept.
        all_authzs_valid = True
        for ident in parsed:
            is_wildcard = ident.type == IdentifierType.DNS and ident.value.startswith(
                _WILDCARD_PREFIX
            )
            # Base domain for authorization (strip wildcard prefix)
            authz_value = ident.value.removeprefix(_WILDCARD_PREFIX) if is_wildcard else ident.value

            # Try reusing existing valid authorization
            reusable = self._authz.find_reusable(
                account_id,
                ident.type,
                authz_value,
                wildcard=is_wildcard,
            )
            if reusable is not None:
                self._orders.link_authorization(
                    order_id,
                    reusable.id,
                )
                authz_ids.append(reusable.id)
                if reusable.status != AuthorizationStatus.VALID:
                    all_authzs_valid = False
                continue

            if not auto_accept:
                all_authzs_valid = False

            # Create new authorization
            authz_id = uuid4()
            authz = Authorization(
                id=authz_id,
                account_id=account_id,
                identifier_type=ident.type,
                identifier_value=authz_value,
                status=AuthorizationStatus.VALID if auto_accept else AuthorizationStatus.PENDING,
                expires=authz_expires,
                wildcard=is_wildcard,
            )
            self._authz.create(authz)
            self._orders.link_authorization(order_id, authz_id)
            authz_ids.append(authz_id)

            # Collect challenges for batch insert
            for ctype in enabled_types:
                if not self._challenge_applicable(
                    ctype,
                    ident,
                    is_wildcard,
                ):
                    continue
                token = secrets.token_urlsafe(32)  # noqa: PLR2004
                challenge = Challenge(
                    id=uuid4(),
                    authorization_id=authz_id,
                    type=ctype,
                    token=token,
                    status=ChallengeStatus.VALID if auto_accept else ChallengeStatus.PENDING,
                    validated_at=datetime.now(UTC) if auto_accept else None,
                )
                pending_challenges.append(challenge)

        # Batch insert all challenges in one query
        if pending_challenges:
            if hasattr(self._challenges, "create_many"):
                self._challenges.create_many(pending_challenges)
            else:
                for challenge in pending_challenges:
                    self._challenges.create(challenge)

        # RFC 8555 §7.1.6: an order is READY once every authorization is
        # valid.  That happens either under auto_accept, or when all of the
        # identifiers reused an authorization that is still valid — the
        # renewal case.  Without this the renewal order has no challenge
        # left to run, so nothing would ever move it out of PENDING and
        # finalize would fail with orderNotReady forever.
        if parsed and all_authzs_valid:
            self._orders.transition_status(
                order_id,
                OrderStatus.PENDING,
                OrderStatus.READY,
            )
            order = replace(order, status=OrderStatus.READY)
            log.info(
                "Order %s immediately READY (all authorizations already valid)",
                order_id,
            )

        return order, authz_ids

    def _upgrade_to_auto_accepted(
        self,
        order_id: UUID,
        authz_ids: list[UUID],
    ) -> None:
        """Upgrade a dedup-matched PENDING order to READY via auto-accept.

        Transitions all PENDING authzs to VALID, bulk-validates their
        challenges, and moves the order to READY.
        """
        for authz_id in authz_ids:
            self._authz.transition_status(
                authz_id,
                AuthorizationStatus.PENDING,
                AuthorizationStatus.VALID,
            )
            self._challenges.auto_accept_by_authorization(authz_id)

        self._orders.transition_status(
            order_id,
            OrderStatus.PENDING,
            OrderStatus.READY,
        )
        log.info(
            "Auto-accept: upgraded dedup order %s to READY",
            order_id,
        )

    def create_renewal_order(
        self,
        account_id: UUID,
        replacing_cert_id: str,
        cert_repo: Any = None,  # noqa: ANN401
        identifiers: list[dict[str, str]] | None = None,
        not_before: str | None = None,
        not_after: str | None = None,
        profile: str | None = None,
    ) -> tuple[Order, list[UUID]]:
        """Create a renewal order replacing an existing certificate.

        Parameters
        ----------
        account_id:
            The owning account's ID.
        replacing_cert_id:
            The ARI certID of the certificate being replaced.
        cert_repo:
            Certificate repository to look up the original certificate.
        identifiers:
            The identifiers requested by the client.  They may differ from
            the replaced certificate's names (a renewal can add or drop
            names).  Defaults to the replaced certificate's SAN values.
        not_before, not_after, profile:
            Same meaning as for :meth:`create_order`.

        Returns
        -------
        tuple
            ``(order, authz_ids)``

        """
        if cert_repo is None:
            raise AcmeProblem(
                SERVER_INTERNAL,
                "Certificate repository not available for renewal",
                status=500,
            )

        cert = find_cert_by_cert_id(cert_repo, replacing_cert_id)
        if cert is None:
            raise AcmeProblem(
                MALFORMED,
                f"Certificate not found for certID '{replacing_cert_id}'",
                status=404,
            )

        # Verify the certificate belongs to this account
        if cert.account_id != account_id:
            raise AcmeProblem(
                UNAUTHORIZED,
                "Certificate does not belong to this account",
                status=403,
            )

        if not identifiers:
            # Fall back to the original certificate's SAN values
            identifiers = _build_identifiers_from_sans(cert.san_values)

        if not identifiers:
            raise AcmeProblem(
                MALFORMED,
                "Original certificate has no SAN values to renew",
            )

        # RFC 9773 §5: the replaced certificate and the new order must share
        # at least one identifier.
        if cert.san_values:
            cert_names = {str(v).lower() for v in cert.san_values}
            wanted_names = {i.value.lower() for i in self._parse_identifiers(identifiers)}
            if not cert_names & wanted_names:
                raise AcmeProblem(
                    MALFORMED,
                    "The order shares no identifier with the certificate it replaces",
                )

        # RFC 9773 §5: a certificate already replaced by an order that is not
        # invalid cannot be replaced again.  The only exception is an idempotent
        # retry of the very same request while that order is still pending or
        # ready, which deduplication answers with the order itself.
        active = self._orders.find_active_replacing(replacing_cert_id)
        if active is not None:
            wanted = {(i.type.value, i.value.lower()) for i in self._parse_identifiers(identifiers)}
            current = {(i.type.value, i.value.lower()) for i in active.identifiers}
            nb = _parse_optional_datetime(not_before) if not_before is not None else None
            na = _parse_optional_datetime(not_after) if not_after is not None else None
            same_request = (
                active.account_id == account_id
                and wanted == current
                and active.profile == profile
                and active.not_before == nb
                and active.not_after == na
            )
            if not same_request or active.status not in (OrderStatus.PENDING, OrderStatus.READY):
                raise AcmeProblem(
                    ALREADY_REPLACED,
                    "The certificate has already been replaced by another order",
                    status=409,
                )

        order, authz_ids = self.create_order(
            account_id=account_id,
            identifiers=identifiers,
            not_before=not_before,
            not_after=not_after,
            profile=profile,
        )

        # Persist the replaces field so finalization can hand the replaced
        # certificate to the CA backend.  A deduplicated order that already
        # replaces something keeps its original value.
        if order.replaces is None:
            updated = self._orders.set_replaces(order.id, replacing_cert_id)
            order = updated or replace(order, replaces=replacing_cert_id)

        return order, authz_ids

    def get_order(
        self,
        order_id: UUID,
        account_id: UUID,
    ) -> tuple[Order, list[UUID]]:
        """Get an order with ownership check.

        Returns
        -------
        tuple
            ``(order, authz_ids)``

        Raises
        ------
        AcmeProblem
            ``MALFORMED`` if not found, ``UNAUTHORIZED`` if wrong account.

        """
        order = self._orders.find_by_id(order_id)
        if order is None:
            raise AcmeProblem(
                MALFORMED,
                "Order not found",
                status=404,
            )
        if order.account_id != account_id:
            raise AcmeProblem(
                UNAUTHORIZED,
                "Order does not belong to this account",
                status=403,
            )
        if invalidate_order_if_authorization_lapsed(order, self._authz, self._orders):
            order = self._orders.find_by_id(order_id) or order
        authz_ids = self._orders.find_authorization_ids(order_id)
        return order, authz_ids

    def list_orders(self, account_id: UUID) -> list[Order]:
        """List all orders for an account."""
        return self._orders.find_by_account(account_id)

    def list_orders_paginated(
        self,
        account_id: UUID,
        cursor: UUID | None = None,
        limit: int = 50,  # noqa: PLR2004
    ) -> tuple[list[Order], UUID | None]:
        """List orders for an account with cursor-based pagination.

        Return ``(orders, next_cursor)``.
        """
        return self._orders.find_by_account_paginated(
            account_id,
            cursor,
            limit,
        )

    def validate_preauthorization_identifier(
        self,
        account_id: UUID,
        identifier_type: str,
        identifier_value: str,
    ) -> Identifier:
        """Apply the order identifier policy to a ``newAuthz`` identifier.

        Same syntax, IP, blocklist and per-account allowlist rules as
        ``newOrder``; wildcard names cannot be pre-authorized
        (RFC 8555 §7.4.1).  Returns the normalised identifier.
        """
        if identifier_type == "dns" and identifier_value.startswith(_WILDCARD_PREFIX):
            raise AcmeProblem(
                REJECTED_IDENTIFIER,
                "Wildcard identifiers cannot be pre-authorized",
            )
        parsed = self._parse_identifiers([{"type": identifier_type, "value": identifier_value}])
        if self._policy.enforce_account_allowlist:
            self._enforce_account_allowlist(account_id, parsed)
        return parsed[0]

    def check_identifier(
        self, account_id: UUID, identifier_type: str, value: str
    ) -> tuple[Identifier | None, list[dict[str, str]]]:
        """Apply the ``newOrder`` rules to one identifier, without any side effect.

        Returns it as an order would store it (``None`` if the policy refuses it) and
        what stands in the way: the ``rule``, the ACME error ``type`` and its ``detail``.
        """
        problems: list[dict[str, str]] = []

        def refused(rule: str, exc: AcmeProblem) -> None:
            problems.append({"rule": rule, "type": exc.error_type, "detail": exc.detail or ""})

        try:
            parsed = self._parse_identifiers([{"type": identifier_type, "value": value}])
        except AcmeProblem as exc:
            refused("policy", exc)
            return None, problems
        if self._policy.enforce_account_allowlist and self._outside_allowlist(
            self._allowlist_of(account_id), parsed
        ):
            refused(
                "allowlist",
                AcmeProblem(
                    REJECTED_IDENTIFIER,
                    f"Account is not authorized to request identifier '{parsed[0].value}'",
                ),
            )
        if not self._challenge_settings.auto_accept:
            try:
                self._require_applicable_challenges(parsed, self._enabled_challenge_types())
            except AcmeProblem as exc:
                refused("challenge", exc)
        return parsed[0], problems

    def get_authorization_ids(self, order_id: UUID) -> list[UUID]:
        """Return authorization IDs linked to an order."""
        return self._orders.find_authorization_ids(order_id)

    def _parse_identifiers(  # noqa: C901
        self,
        raw: list[dict[str, str]],
    ) -> list[Identifier]:
        """Parse and validate identifier dicts.

        Collect all per-identifier errors and report them as
        RFC 8555 6.7.1 subproblems when multiple identifiers fail.
        """
        if not isinstance(raw, list):
            raise AcmeProblem(MALFORMED, "'identifiers' must be an array of objects")
        result: list[Identifier] = []
        subproblems: list[dict[str, Any]] = []
        for item in raw:
            if not isinstance(item, dict):
                raise AcmeProblem(MALFORMED, "Each identifier must be an object")
            id_type = item.get("type", "")
            id_value = item.get("value", "")
            if not isinstance(id_type, str) or not isinstance(id_value, str):
                raise AcmeProblem(MALFORMED, "Identifier 'type' and 'value' must be strings")

            if not id_type or not id_value:
                raise AcmeProblem(
                    MALFORMED,
                    "Each identifier must have 'type' and 'value'",
                )

            # Enforce max identifier value length
            max_len = self._policy.max_identifier_value_length
            if len(id_value) > max_len:
                raise AcmeProblem(
                    REJECTED_IDENTIFIER,
                    f"Identifier value too long ({len(id_value)} chars); maximum is {max_len}",
                )

            try:
                if id_type == "dns":
                    # Normalize IDN to A-label (punycode) + lowercase
                    id_value = _normalize_idn(id_value)
                    self._validate_dns_identifier(id_value)
                    result.append(
                        Identifier(
                            type=IdentifierType.DNS,
                            value=id_value,
                        )
                    )
                elif id_type == "ip":
                    if not self._policy.allow_ip:
                        raise AcmeProblem(
                            UNSUPPORTED_IDENTIFIER,
                            "IP identifiers are not allowed by server policy",
                        )
                    # RFC 8738 §3: textual form of RFC 1123 (IPv4) / RFC 5952 (IPv6);
                    # stored canonical so that it matches the CSR and the certificate.
                    id_value = self._validate_ip_identifier(id_value)
                    result.append(
                        Identifier(
                            type=IdentifierType.IP,
                            value=id_value,
                        )
                    )
                else:
                    raise AcmeProblem(
                        UNSUPPORTED_IDENTIFIER,
                        f"Unsupported identifier type '{id_type}'",
                    )
            except AcmeProblem as exc:
                subproblems.append(
                    {
                        "type": exc.error_type,
                        "detail": exc.detail,
                        "identifier": {
                            "type": id_type,
                            "value": id_value,
                        },
                    }
                )

        if subproblems:
            if len(subproblems) == 1:
                # Single failure: raise the original error directly
                sp = subproblems[0]
                raise AcmeProblem(sp["type"], sp["detail"])
            raise AcmeProblem(
                REJECTED_IDENTIFIER,
                f"{len(subproblems)} identifier(s) rejected",
                subproblems=subproblems,
            )

        return result

    def _validate_dns_identifier(self, value: str) -> None:
        """Validate a DNS identifier against policy."""
        is_wildcard = value.startswith(_WILDCARD_PREFIX)
        base_domain = value.removeprefix(_WILDCARD_PREFIX) if is_wildcard else value

        # Reject multi-level wildcards (e.g. *.*.example.com)
        if is_wildcard and "*" in base_domain:
            raise AcmeProblem(
                REJECTED_IDENTIFIER,
                f"Multi-level wildcard '{value}' is not "
                f"permitted; only single-level wildcards "
                f"(*.example.com) are allowed",
            )

        # Partial wildcards (a*.x) and a '*' that is not the leftmost label (x.*.y)
        # are not wildcards in the RFC 8555 sense; the syntax check refuses them
        _validate_dns_syntax(value)

        if is_wildcard and not self._policy.allow_wildcards:
            raise AcmeProblem(
                REJECTED_IDENTIFIER,
                "Wildcard identifiers are not allowed by server policy",
            )

        # Check forbidden domains
        for forbidden in self._policy.forbidden_domains:
            if self._domain_matches(base_domain, forbidden):
                raise AcmeProblem(
                    REJECTED_IDENTIFIER,
                    f"Domain '{value}' is forbidden by server policy",
                )

        # Check allowed domains (if configured)
        if self._policy.allowed_domains and not any(
            self._domain_matches(base_domain, allowed) for allowed in self._policy.allowed_domains
        ):
            raise AcmeProblem(
                REJECTED_IDENTIFIER,
                f"Domain '{value}' is not in the allowed domains list",
            )

    def _validate_ip_identifier(self, value: str) -> str:
        """Validate an IP identifier and return its canonical text (RFC 5952 for IPv6)."""
        try:
            addr = ipaddress.ip_address(value)
        except ValueError as err:
            raise AcmeProblem(
                MALFORMED,
                f"Invalid IP address '{value}'",
            ) from err
        if getattr(addr, "scope_id", None):
            # A zone (fe80::1%eth0) is local to one host and cannot go in a certificate
            raise AcmeProblem(MALFORMED, f"IP address '{value}' must not carry a zone")
        return str(addr)

    @staticmethod
    def _domain_matches(domain: str, pattern: str) -> bool:
        """Check if *domain* matches *pattern*.

        ``*.corp.internal`` matches ``foo.corp.internal`` and
        ``corp.internal`` itself.
        """
        domain = domain.lower().rstrip(".")
        pattern = pattern.lower().rstrip(".")

        if pattern.startswith(_WILDCARD_PREFIX):
            base = pattern.removeprefix(_WILDCARD_PREFIX)
            return domain == base or domain.endswith(
                "." + base,
            )

        return domain == pattern

    @staticmethod
    def _challenge_applicable(
        ctype: ChallengeType,
        identifier: Identifier,
        is_wildcard: bool,  # noqa: FBT001
    ) -> bool:
        """Determine if a challenge type applies to an identifier."""
        if ctype == ChallengeType.HTTP_01 and is_wildcard:
            # HTTP-01 cannot validate wildcards (RFC 8555 §7.1.3); it does
            # validate IP identifiers (RFC 8738 §7).
            return False
        # HTTP-01 and TLS-ALPN-01 support both DNS and IP
        # DNS-01 and DNS-PERSIST-01 support DNS only (including wildcards)
        return not (
            ctype in (ChallengeType.DNS_01, ChallengeType.DNS_PERSIST_01)
            and identifier.type == IdentifierType.IP
        )

    @staticmethod
    def _compute_hash(identifiers: list[Identifier]) -> str:
        """Compute a deterministic SHA-256 hash of sorted identifiers."""
        pairs = sorted((i.type.value, i.value.lower()) for i in identifiers)
        canonical = json.dumps(pairs, separators=(",", ":"))
        return hashlib.sha256(
            canonical.encode("utf-8"),
        ).hexdigest()

    def _allowlist_of(self, account_id: UUID) -> list[tuple[str, str]]:
        """Return the (type, value) pairs the account may order."""
        if self._allowlist_repo is None:
            raise AcmeProblem(
                SERVER_INTERNAL,
                "Account allowlist enforcement is enabled "
                "but the allowlist repository is not available "
                "(admin API may be disabled)",
                status=500,
            )

        return self._allowlist_repo.find_allowed_values_for_account(account_id)

    def _outside_allowlist(
        self, allowed: list[tuple[str, str]], identifiers: list[Identifier]
    ) -> list[Identifier]:
        """Return the identifiers that no entry of *allowed* covers."""
        allowed_dns = [v for t, v in allowed if t == "dns"]
        # IPs compare in canonical form (RFC 5952): "2001:DB8::1" and "2001:0db8::1" are one address
        allowed_ips = {canonical_ip(v) for t, v in allowed if t == "ip"} - {None}

        rejected = []
        for ident in identifiers:
            if ident.type == IdentifierType.IP:
                if canonical_ip(ident.value) not in allowed_ips:
                    rejected.append(ident)
            else:
                # DNS: a wildcard identifier is only covered by a wildcard
                # entry; a plain entry such as "example.com" must not
                # authorise "*.example.com".
                is_wildcard = ident.value.startswith(_WILDCARD_PREFIX)
                base_domain = ident.value.removeprefix(
                    _WILDCARD_PREFIX,
                )
                if not any(
                    (not is_wildcard or pattern.startswith(_WILDCARD_PREFIX))
                    and self._domain_matches(base_domain, pattern)
                    for pattern in allowed_dns
                ):
                    rejected.append(ident)
        return rejected

    def _enforce_account_allowlist(
        self,
        account_id: UUID,
        identifiers: list[Identifier],
    ) -> None:
        """Check each identifier against the account's allowlist."""
        allowed = self._allowlist_of(account_id)
        if not allowed:
            # No allowlist entries -> nothing is allowed
            if identifiers:
                subproblems = [
                    {
                        "type": REJECTED_IDENTIFIER,
                        "detail": (
                            f"Account is not authorized to request identifier '{ident.value}'"
                        ),
                        "identifier": {
                            "type": ident.type.value,
                            "value": ident.value,
                        },
                    }
                    for ident in identifiers
                ]
                self._notify_order_rejected(account_id, identifiers)
                raise AcmeProblem(
                    REJECTED_IDENTIFIER,
                    "Account is not authorized to request the given identifiers",
                    subproblems=subproblems,
                )
            return

        rejected = self._outside_allowlist(allowed, identifiers)
        if rejected:
            log.warning(
                "Allowlist denied %d identifier(s) for account %s: %s",
                len(rejected),
                account_id,
                [i.value for i in rejected],
            )
            subproblems = [
                {
                    "type": REJECTED_IDENTIFIER,
                    "detail": (f"Account is not authorized to request identifier '{ident.value}'"),
                    "identifier": {
                        "type": ident.type.value,
                        "value": ident.value,
                    },
                }
                for ident in rejected
            ]
            self._notify_order_rejected(account_id, rejected)
            raise AcmeProblem(
                REJECTED_IDENTIFIER,
                f"Account is not authorized to request identifier '{rejected[0].value}'",
                subproblems=subproblems,
            )

    def _notify_order_rejected(
        self,
        account_id: UUID,
        rejected: list[Identifier],
    ) -> None:
        """Send an ORDER_REJECTED notification for denied identifiers."""
        if self._notifier:
            try:
                self._notifier.notify(
                    NotificationType.ORDER_REJECTED,
                    account_id,
                    {
                        "rejected_identifiers": [ident.value for ident in rejected],
                        "error_detail": "Account is not authorized to request the given identifiers",
                    },
                )
            except Exception:  # noqa: BLE001
                log.exception("Failed to send ORDER_REJECTED notification")


def _build_identifiers_from_sans(
    san_values: list[str] | None,
) -> list[dict[str, str]]:
    """Build identifier dicts from a certificate's SAN values."""
    if not san_values:
        return []
    identifiers: list[dict[str, str]] = []
    for san in san_values:
        try:
            ipaddress.ip_address(san)
        except ValueError:
            identifiers.append({"type": "dns", "value": san})
        else:
            identifiers.append({"type": "ip", "value": san})
    return identifiers


def canonical_ip(value: str) -> str | None:
    """Return the canonical text of an IP address (RFC 5952 for IPv6), or None if invalid."""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


# RFC 3339 §5.6 date-time: full date, "T", full time with seconds and a mandatory offset.
_RFC3339_DATETIME = re.compile(
    r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})",
)


def _parse_optional_datetime(value: Any) -> datetime:  # noqa: ANN401
    """Parse an RFC 3339 date-time (RFC 8555 §7.4 ``notBefore`` / ``notAfter``).

    A date alone, a missing offset or a space instead of ``T`` is refused.  The
    value is truncated to whole seconds, the precision of X.509 validity dates.
    """
    if not isinstance(value, str) or not _RFC3339_DATETIME.fullmatch(value):
        raise AcmeProblem(
            MALFORMED,
            f"Invalid date-time {value!r}: expected RFC 3339, e.g. '2027-01-31T12:00:00Z'",
        )
    try:
        parsed = datetime.fromisoformat(value.upper())
    except ValueError as err:
        raise AcmeProblem(MALFORMED, f"Invalid date-time {value!r}") from err
    return parsed.astimezone(UTC).replace(microsecond=0)


_NOT_BEFORE_SKEW = timedelta(minutes=5)
_MIN_REQUESTED_VALIDITY = timedelta(days=1)


def _validate_requested_validity(
    nb: datetime | None,
    na: datetime | None,
    max_validity_days: int | None = None,
) -> None:
    """Reject a requested validity window the CA cannot honour (RFC 8555 §7.4)."""
    now = datetime.now(UTC)
    if max_validity_days is not None and na is not None:
        start = nb if nb is not None else now
        if na - start > timedelta(days=max_validity_days):
            raise AcmeProblem(
                MALFORMED,
                f"The requested validity period exceeds the maximum of {max_validity_days} days",
            )
    if nb is not None and nb > now + _NOT_BEFORE_SKEW:
        raise AcmeProblem(MALFORMED, "'notBefore' in the future is not supported")
    if na is not None and na <= now:
        raise AcmeProblem(MALFORMED, "'notAfter' must be in the future")
    if nb is not None and na is not None and nb >= na:
        raise AcmeProblem(MALFORMED, "'notBefore' must be earlier than 'notAfter'")
    if na is not None and na - now < _MIN_REQUESTED_VALIDITY:
        raise AcmeProblem(MALFORMED, "'notAfter' must be at least one day away")

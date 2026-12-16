"""Certificate service -- finalize, download, revoke (RFC 8555 S7.4 / S7.6).

Handles CSR validation, CA backend delegation, certificate download,
and revocation with dual-auth support.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac as _hmac
import ipaddress
import logging
import secrets
import threading
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any
from uuid import UUID, uuid4

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from acmeeh.app.errors import (
    ALREADY_REVOKED,
    BAD_CSR,
    BAD_REVOCATION_REASON,
    INVALID_PROFILE,
    MALFORMED,
    ORDER_NOT_READY,
    RATE_LIMITED,
    SERVER_INTERNAL,
    UNAUTHORIZED,
    AcmeProblem,
)
from acmeeh.ca.base import CAError, call_sign
from acmeeh.core.state import log_transition
from acmeeh.core.types import (
    IdentifierType,
    NotificationType,
    OrderStatus,
    RevocationReason,
)
from acmeeh.db.init import LOCK_SCOPE_CERTIFICATE_QUOTA
from acmeeh.db.unit_of_work import UnitOfWork
from acmeeh.logging import security_events
from acmeeh.services.authorization import invalidate_order_if_authorization_lapsed
from acmeeh.services.quota_lock import account_quota_guard
from acmeeh.services.renewal_info import find_cert_by_cert_id

if TYPE_CHECKING:
    from collections.abc import Callable

    from pypgkit import Database

    from acmeeh.admin.repository import CsrProfileRepository
    from acmeeh.ca.base import CABackend
    from acmeeh.ca.caa import CAAValidator
    from acmeeh.ca.ct import CTPreCertSubmitter
    from acmeeh.config.settings import CASettings, QuotaSettings
    from acmeeh.hooks.registry import HookRegistry
    from acmeeh.metrics.collector import MetricsCollector
    from acmeeh.models.order import Order
    from acmeeh.repositories.certificate import CertificateRepository
    from acmeeh.repositories.order import OrderRepository
    from acmeeh.services.notification import NotificationService

log = logging.getLogger(__name__)

_ISSUED_CERT_CLOCK_SKEW_SECONDS = 300
_MIN_CSR_RSA_EXPONENT = 65537

# What the client sees when the CA fails: upstream internals (URLs, upstream
# error types, HSM details) stay in the server log.
_CLIENT_SIGNING_ERROR = (
    "Certificate signing failed; the certificate authority could not issue the certificate"
)


#: Reasons a certificate holder may give in an ACME ``revokeCert`` request (RFC 8555
#: §7.6 lets the server refuse the others with ``badRevocationReason``).  CA and
#: attribute-authority compromise are the CA's own findings, a hold is never released by
#: this server and removeFromCRL only exists in delta CRLs (RFC 5280 §5.3.1).
SUBSCRIBER_REVOCATION_REASONS: frozenset[RevocationReason] = frozenset(
    {
        RevocationReason.UNSPECIFIED,
        RevocationReason.KEY_COMPROMISE,
        RevocationReason.AFFILIATION_CHANGED,
        RevocationReason.SUPERSEDED,
        RevocationReason.CESSATION_OF_OPERATION,
        RevocationReason.PRIVILEGE_WITHDRAWN,
    }
)

#: Reasons an administrator may use: every RFC 5280 reason except certificateHold (a
#: revocation here is permanent, nothing releases a hold) and removeFromCRL (delta CRLs only).
ADMIN_REVOCATION_REASONS: frozenset[RevocationReason] = frozenset(RevocationReason) - {
    RevocationReason.CERTIFICATE_HOLD,
    RevocationReason.REMOVE_FROM_CRL,
}


def parse_revocation_reason(
    reason: Any,  # noqa: ANN401
    allowed: frozenset[RevocationReason] = SUBSCRIBER_REVOCATION_REASONS,
) -> RevocationReason | None:
    """Map a request's ``reason`` to a :class:`RevocationReason` (``None`` when absent).

    Only a JSON integer is accepted: ``true`` and ``1.0`` would otherwise compare equal to 1
    and silently become keyCompromise.  A code outside *allowed* is a
    ``badRevocationReason`` (RFC 8555 §7.6).
    """
    if reason is None:
        return None
    if isinstance(reason, bool) or not isinstance(reason, int):
        raise AcmeProblem(BAD_REVOCATION_REASON, "The revocation reason must be an integer code")
    try:
        parsed = RevocationReason(reason)
    except ValueError:
        parsed = None
    if parsed is None or parsed not in allowed:
        codes = ", ".join(str(int(r)) for r in sorted(allowed))
        raise AcmeProblem(
            BAD_REVOCATION_REASON,
            f"Revocation reason code {reason} is not accepted; allowed codes: {codes}",
        )
    return parsed


class CertificateService:
    """Manage certificate issuance, download, and revocation."""

    def __init__(  # noqa: PLR0913
        self,
        certificate_repo: CertificateRepository,
        order_repo: OrderRepository,
        ca_settings: CASettings,
        ca_backend: CABackend,
        notification_service: NotificationService | None = None,
        hook_registry: HookRegistry | None = None,
        caa_validator: CAAValidator | None = None,
        csr_profile_repo: CsrProfileRepository | None = None,
        ct_submitter: CTPreCertSubmitter | None = None,
        allowed_csr_signature_algorithms: tuple[str, ...] | None = None,
        metrics: MetricsCollector | None = None,
        db: Database | None = None,
        min_csr_rsa_key_size: int = 2048,
        min_csr_ec_key_size: int = 256,
        require_csr_profile: bool = False,
        db_pool_max_connections: int | None = None,
        min_csr_mldsa_parameter_set: str = "ML-DSA-44",
        quota_settings: QuotaSettings | None = None,
        url_builder: Any = None,  # noqa: ANN401
        account_repo: Any = None,  # noqa: ANN401
        validation_method_lookup: Callable[[Order], dict[str, str]] | None = None,
        authorization_repo: Any = None,  # noqa: ANN401
    ) -> None:
        """Initialize the certificate service.

        Parameters
        ----------
        certificate_repo:
            Repository for certificate persistence.
        order_repo:
            Repository for order persistence.
        ca_settings:
            CA configuration settings.
        ca_backend:
            The CA backend used for signing and revocation.
        notification_service:
            Optional notification service for delivery events.
        hook_registry:
            Optional hook registry for lifecycle events.
        caa_validator:
            Optional CAA record validator.
        csr_profile_repo:
            Optional CSR profile repository for policy checks.
        ct_submitter:
            Optional Certificate Transparency log submitter.
        allowed_csr_signature_algorithms:
            Tuple of allowed CSR signature algorithm names.
        metrics:
            Optional metrics collector for counters.
        db:
            Optional database instance for unit-of-work transactions.
        min_csr_rsa_key_size:
            Minimum acceptable RSA key size in bits.
        min_csr_ec_key_size:
            Minimum acceptable EC key size in bits.
        require_csr_profile:
            If True, reject CSR finalization when no CSR profile exists
            for the account.
        db_pool_max_connections:
            Maximum number of database pool connections for concurrent
            signing operations.
        min_csr_mldsa_parameter_set:
            Weakest ML-DSA parameter set accepted for CSR keys
            (``ML-DSA-44``, ``ML-DSA-65`` or ``ML-DSA-87``).
        quota_settings:
            Optional per-account quotas (certificates issued per day).
        url_builder:
            Optional URL builder; its ``account_url`` feeds the RFC 8657
            ``accounturi`` CAA parameter.
        validation_method_lookup:
            Optional callable returning ``{identifier: challenge type}`` for
            an order; feeds the RFC 8657 ``validationmethods`` CAA parameter.

        """
        self._url_builder = url_builder
        self._accounts = account_repo
        self._validation_method_lookup = validation_method_lookup
        self._authorizations = authorization_repo
        self._quotas = quota_settings
        self._certs = certificate_repo
        self._orders = order_repo
        self._ca = ca_settings
        self._backend = ca_backend
        self._notifier = notification_service
        self._hooks = hook_registry
        self._caa = caa_validator
        self._csr_profile_repo = csr_profile_repo
        self._ct_submitter = ct_submitter
        self._allowed_csr_sig_algs = allowed_csr_signature_algorithms
        self._metrics = metrics
        self._db = db
        self._min_csr_rsa_key_size = min_csr_rsa_key_size
        self._min_csr_ec_key_size = min_csr_ec_key_size
        self._require_csr_profile = require_csr_profile
        self._db_pool_max_connections = db_pool_max_connections
        self._min_csr_mldsa_parameter_set = min_csr_mldsa_parameter_set

    def finalize_order(  # noqa: C901, PLR0912, PLR0915
        self,
        order_id: UUID,
        csr_der: bytes,
        account_id: UUID,
    ) -> Order | None:
        """Finalize an order by submitting a CSR.

        Parameters
        ----------
        order_id:
            The order to finalize.
        csr_der:
            DER-encoded PKCS#10 CSR.
        account_id:
            The requesting account's ID.

        Returns
        -------
        Order
            The updated order (status will be ``valid``).

        """
        # Verify order ownership and status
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
        # RFC 8555 §7.4: finalizing an order that is not "ready" (including
        # one already processing or valid) is an orderNotReady error (403).
        if order.status != OrderStatus.READY:
            raise AcmeProblem(
                ORDER_NOT_READY,
                f"Order is not ready for finalization (status: {order.status.value})",
                status=403,
            )
        # The quota check and the READY -> PROCESSING claim are one critical section:
        # concurrent finalizations of one account would otherwise all pass the check.
        with self._quota_lock(order.account_id):
            self._check_certificate_quota(order)
            if order.expires is not None and order.expires <= datetime.now(UTC):
                self._orders.transition_status(
                    order_id,
                    OrderStatus.READY,
                    OrderStatus.INVALID,
                    error={
                        "type": ORDER_NOT_READY,
                        "detail": "The order has expired",
                    },
                )
                raise AcmeProblem(
                    ORDER_NOT_READY,
                    "Order has expired",
                    status=403,
                )
            self._require_valid_authorizations(order)

            # Transition to processing
            order = self._orders.transition_status(
                order_id,
                OrderStatus.READY,
                OrderStatus.PROCESSING,
            )
            if order is not None:
                log_transition(
                    "order",
                    order_id,
                    OrderStatus.READY,
                    OrderStatus.PROCESSING,
                    reason="finalization started",
                )
        if order is None:
            # CAS miss: a concurrent finalize won the race, so this order is no
            # longer "ready" (RFC 8555 §7.4).
            raise AcmeProblem(
                ORDER_NOT_READY,
                "Order is no longer ready for finalization",
                status=403,
            )

        # Parse and validate CSR
        try:
            csr = self._parse_and_validate_csr(csr_der, order, order_id, account_id)
        except AcmeProblem as exc:
            if exc.error_type == BAD_CSR and self._notifier:
                try:
                    domains = [ident.value for ident in order.identifiers]
                    self._notifier.notify(
                        NotificationType.CSR_VALIDATION_FAILED,
                        account_id,
                        {
                            "domains": domains,
                            "order_id": str(order_id),
                            "error_detail": exc.detail,
                        },
                    )
                except Exception:  # noqa: BLE001
                    log.exception("Failed to send CSR_VALIDATION_FAILED notification")
            raise

        # CAA validation
        if self._caa is not None:
            try:
                self._check_caa(order)
            except AcmeProblem as exc:
                self._orders.transition_status(
                    order_id,
                    OrderStatus.PROCESSING,
                    OrderStatus.INVALID,
                    error={"type": exc.error_type, "detail": exc.detail},
                )
                raise

        # Determine certificate profile: the one the client requested at
        # new-order (draft-ietf-acme-profiles §4), else the default one.
        requested_profile = getattr(order, "profile", None)
        if isinstance(requested_profile, str):
            profile = self._ca.profiles.get(requested_profile)
            if profile is None:
                # The profile was removed from the configuration after the order
                # was created: never issue something other than what was asked.
                detail = f"Certificate profile '{requested_profile}' is no longer offered"
                self._orders.transition_status(
                    order_id,
                    OrderStatus.PROCESSING,
                    OrderStatus.INVALID,
                    error={"type": INVALID_PROFILE, "detail": detail},
                )
                raise AcmeProblem(INVALID_PROFILE, detail)
        else:
            profile = self._ca.profiles.get(
                "default",
                next(iter(self._ca.profiles.values())),
            )

        # Determine validity days -- respect profile and global limits
        validity_days = self._ca.default_validity_days
        if profile.validity_days is not None:
            validity_days = profile.validity_days
        max_days = self._ca.max_validity_days
        if profile.max_validity_days is not None:
            max_days = min(max_days, profile.max_validity_days)
        validity_days = min(validity_days, max_days)
        validity_window = self._requested_validity_window(order, validity_days, max_days)

        # Generate serial number for backends that need it
        serial_number = self._generate_serial()

        # Pre-compute values needed by _complete_signing
        pub_key_der = csr.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        pk_fingerprint = hashlib.sha256(pub_key_der).hexdigest()
        san_vals = _extract_san_values(csr)
        replaces_pem = self._replaced_certificate_pem(order)

        if self._backend.deferred:
            # Deferred signing: run in a background thread so the HTTP
            # request returns immediately with order status PROCESSING.
            # The client will poll (RFC 8555 §7.4 Retry-After).
            t = threading.Thread(
                target=self._complete_signing,
                args=(
                    order,
                    csr,
                    profile,
                    validity_days,
                    serial_number,
                    pk_fingerprint,
                    san_vals,
                ),
                kwargs={"replaces_pem": replaces_pem, "validity_window": validity_window},
                daemon=True,
            )
            t.start()
            return order

        # Synchronous signing (normal path)
        return self._complete_signing(
            order,
            csr,
            profile,
            validity_days,
            serial_number,
            pk_fingerprint,
            san_vals,
            replaces_pem=replaces_pem,
            validity_window=validity_window,
        )

    def _requested_validity_window(
        self,
        order: Order,
        validity_days: int,
        max_days: int,
    ) -> tuple[datetime, datetime] | None:
        """The exact validity the order asked for, or ``None`` when it asked for none.

        RFC 8555 §7.4: the certificate carries exactly the requested ``notBefore``
        / ``notAfter`` (a missing bound defaults to now, resp. ``notBefore`` plus the
        profile validity).  A period the profile cannot honour makes the order
        ``invalid`` instead of issuing something else.
        """
        if order.not_before is None and order.not_after is None:
            return None
        now = datetime.now(UTC).replace(microsecond=0)
        not_before = order.not_before or now
        not_after = order.not_after or not_before + timedelta(days=validity_days)
        problem = None
        if not_after <= now:
            problem = "The requested 'notAfter' has already passed"
        elif not_after - not_before > timedelta(days=max_days):
            problem = (
                f"The requested validity period exceeds the maximum of {max_days} days "
                "allowed by the certificate profile"
            )
        if problem is not None:
            self._orders.transition_status(
                order.id,
                OrderStatus.PROCESSING,
                OrderStatus.INVALID,
                error={"type": MALFORMED, "detail": problem},
            )
            raise AcmeProblem(MALFORMED, problem)
        return not_before, not_after

    def _check_caa(self, order: Order) -> None:
        """CAA authorization for every DNS identifier (RFC 8659 / RFC 8657)."""
        account_uri = None
        if self._url_builder is not None:
            try:
                account_uri = self._url_builder.account_url(order.account_id)
            except Exception:  # noqa: BLE001
                log.warning("Cannot build the account URI for the CAA check", exc_info=True)
        methods: dict[str, str] = {}
        if self._validation_method_lookup is not None:
            try:
                methods = self._validation_method_lookup(order)
            except Exception:  # noqa: BLE001
                log.warning("Cannot determine the validation methods", exc_info=True)
        for ident in order.identifiers:
            if ident.type.value != "dns":
                continue
            is_wild = ident.value.startswith("*.")
            base = ident.value.removeprefix("*.")
            self._caa.check(  # type: ignore[union-attr]
                ident.value,
                is_wildcard=is_wild,
                account_uri=account_uri,
                validation_method=methods.get(base),
            )

    def _quota_lock(self, account_id: UUID) -> contextlib.AbstractContextManager[None]:
        """Per-account lock for the certificate quota (a no-op when no quota applies)."""
        quotas = self._quotas
        if quotas is None or not quotas.enabled or quotas.max_certificates_per_account_per_day <= 0:
            return contextlib.nullcontext()
        return account_quota_guard(self._db, LOCK_SCOPE_CERTIFICATE_QUOTA, account_id)

    def _check_certificate_quota(self, order: Order) -> None:
        """Enforce ``quotas.max_certificates_per_account_per_day`` (rolling 24 h)."""
        quotas = self._quotas
        if quotas is None or not quotas.enabled:
            return
        limit = quotas.max_certificates_per_account_per_day
        if limit <= 0:
            return
        # Counts the orders being signed right now too (they already hold a slot)
        issued = self._certs.count_issued_or_in_progress(
            order.account_id,
            datetime.now(UTC) - timedelta(days=1),
        )
        if issued < limit:
            return
        log.warning(
            "Account %s certificate quota exceeded: %d issued in 24h (max %d)",
            order.account_id,
            issued,
            limit,
        )
        if self._notifier:
            try:
                self._notifier.notify(
                    NotificationType.ORDER_QUOTA_EXCEEDED,
                    order.account_id,
                    {
                        "quota_limit": limit,
                        "attempted_identifiers": [i.value for i in order.identifiers],
                    },
                )
            except Exception:  # noqa: BLE001
                log.exception("Failed to send ORDER_QUOTA_EXCEEDED notification")
        raise AcmeProblem(
            RATE_LIMITED,
            f"Account quota exceeded: max {limit} certificates per day",
            status=429,
            headers={"Retry-After": "3600"},
        )

    def _verify_issued_certificate(
        self,
        csr: x509.CertificateSigningRequest,
        order: Order,
        result: Any,  # noqa: ANN401
        validity_window: tuple[datetime, datetime] | None = None,
    ) -> None:
        """Check that the CA returned what was asked for.

        The leaf must carry the CSR's public key, exactly the order's
        identifiers, the requested validity period if any (RFC 8555 §7.4)
        and be currently valid.  Raises a non-retryable
        :class:`CAError` otherwise (the order then becomes ``invalid``).
        """
        try:
            leaf = x509.load_pem_x509_certificate(result.pem_chain.encode("ascii"))
        except Exception as exc:  # noqa: BLE001
            msg = "CA returned an unparseable certificate"
            raise CAError(msg) from exc

        spki = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        if leaf.public_key().public_bytes(*spki) != csr.public_key().public_bytes(*spki):
            msg = "CA returned a certificate for a different public key"
            raise CAError(msg)

        try:
            san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            names = {("dns", n.lower()) for n in san.get_values_for_type(x509.DNSName)}
            names |= {("ip", str(ip)) for ip in san.get_values_for_type(x509.IPAddress)}
            extra_types = any(not isinstance(n, (x509.DNSName, x509.IPAddress)) for n in san)
        except x509.ExtensionNotFound:
            names, extra_types = set(), False
        expected = {(i.type.value, i.value.lower()) for i in order.identifiers}
        if extra_types or names != expected:
            msg = "CA returned a certificate whose SANs differ from the order"
            raise CAError(msg)

        if validity_window is not None and (
            leaf.not_valid_before_utc != validity_window[0].replace(microsecond=0)
            or leaf.not_valid_after_utc != validity_window[1].replace(microsecond=0)
        ):
            msg = "CA returned a certificate whose validity differs from the requested period"
            raise CAError(msg)

        now = datetime.now(UTC)
        skew = timedelta(seconds=_ISSUED_CERT_CLOCK_SKEW_SECONDS)
        if leaf.not_valid_after_utc <= now:
            msg = "CA returned an already expired certificate"
            raise CAError(msg)
        if leaf.not_valid_before_utc > now + skew:
            msg = "CA returned a certificate that is not yet valid"
            raise CAError(msg)

    def _replaced_certificate_pem(self, order: Order) -> str | None:
        """Return the PEM of the certificate an ARI renewal order replaces.

        ``None`` when the order is not a renewal, or when the replaced
        certificate cannot be found or belongs to another account (the
        order was checked at creation; this guards against later changes).
        A lookup failure never blocks issuance: ``replaces`` is advisory.
        """
        if not order.replaces:
            return None
        try:
            cert = find_cert_by_cert_id(self._certs, order.replaces)
        except Exception:  # noqa: BLE001
            log.warning(
                "Could not look up certificate replaced by order %s",
                order.id,
                exc_info=True,
            )
            return None
        if cert is None or cert.account_id != order.account_id:
            log.debug(
                "Order %s replaces '%s', but no matching certificate for its account",
                order.id,
                order.replaces,
            )
            return None
        return cert.pem_chain

    def _complete_signing(  # noqa: PLR0913
        self,
        order: Order,
        csr: x509.CertificateSigningRequest,
        profile: Any,
        validity_days: int,
        serial_number: int,
        pk_fingerprint: str,
        san_vals: list[str] | None,
        *,
        replaces_pem: str | None = None,
        validity_window: tuple[datetime, datetime] | None = None,
    ) -> Order:
        """Sign the CSR and store the certificate.

        Called synchronously for normal backends or in a daemon thread
        for deferred backends.  Handles its own errors — on ``CAError``
        the order is transitioned to INVALID.
        """
        order_id = order.id
        account_id = order.account_id

        # Call CA backend to sign
        try:
            result = call_sign(
                self._backend,
                csr,
                profile=profile,
                validity_days=validity_days,
                serial_number=serial_number,
                ct_submitter=self._ct_submitter,
                replaces=replaces_pem,
                validity_window=validity_window,
            )
            self._verify_issued_certificate(csr, order, result, validity_window)
        except CAError as exc:
            log.error(
                "CA backend signing failed: %s",
                exc.detail,
            )
            if self._metrics:
                self._metrics.increment(
                    "acmeeh_ca_signing_errors_total",
                )
            self._orders.transition_status(
                order_id,
                OrderStatus.PROCESSING,
                OrderStatus.INVALID,
                error={
                    "type": exc.acme_error_type,
                    "detail": _CLIENT_SIGNING_ERROR,
                },
            )
            if self._notifier:
                domains = [ident.value for ident in order.identifiers]
                self._notifier.notify(
                    NotificationType.DELIVERY_FAILED,
                    account_id,
                    {
                        "domains": domains,
                        "order_id": str(order_id),
                        "error_detail": _CLIENT_SIGNING_ERROR,
                    },
                )
            if self._backend.deferred:
                # Running in background thread — cannot raise HTTP error
                return order  # type: ignore[return-value]
            if exc.retryable:
                raise AcmeProblem(
                    SERVER_INTERNAL,
                    "The certificate authority is temporarily unavailable; "
                    "create a new order and retry later",
                    status=503,
                    headers={"Retry-After": "30"},
                ) from exc
            # The order is now ``invalid`` and carries the error: report it
            # to the client as a regular order object (RFC 8555 §7.4).
            return self._orders.find_by_id(order_id)  # type: ignore[return-value]

        # Store certificate and transition order atomically
        from acmeeh.models.certificate import Certificate  # noqa: PLC0415

        cert_id = uuid4()
        cert_entity = Certificate(
            id=cert_id,
            account_id=account_id,
            order_id=order_id,
            serial_number=result.serial_number,
            fingerprint=result.fingerprint,
            pem_chain=result.pem_chain,
            not_before_cert=result.not_before,
            not_after_cert=result.not_after,
            public_key_fingerprint=pk_fingerprint,
            san_values=san_vals,
        )

        # Atomic: cert INSERT + order PROCESSING->VALID
        cert_row = self._certs._entity_to_row(cert_entity)  # noqa: SLF001
        try:
            with UnitOfWork(self._db) as uow:
                uow.insert("certificates", cert_row)
                order_row = uow.update_where(
                    "orders",
                    set_values={
                        "status": OrderStatus.VALID.value,
                        "certificate_id": cert_id,
                    },
                    where={
                        "id": order_id,
                        "status": OrderStatus.PROCESSING.value,
                    },
                )
        except Exception as exc:
            if type(exc).__name__ != "UniqueViolation":
                raise
            log.error(
                "CA returned a certificate that is already stored (serial=%s)",
                result.serial_number,
            )
            self._orders.transition_status(
                order_id,
                OrderStatus.PROCESSING,
                OrderStatus.INVALID,
                error={
                    "type": SERVER_INTERNAL,
                    "detail": "Certificate signing failed: duplicate certificate",
                },
            )
            if self._backend.deferred:
                return order  # type: ignore[return-value]
            return self._orders.find_by_id(order_id)  # type: ignore[return-value]
        if order_row is None:
            # Another instance already transitioned this order
            log.warning(
                "Order %s was no longer PROCESSING after "
                "cert INSERT -- possible concurrent finalization",
                order_id,
            )
        else:
            log_transition(
                "order",
                order_id,
                OrderStatus.PROCESSING,
                OrderStatus.VALID,
                reason="certificate issued",
            )
        order = self._orders.find_by_id(order_id)

        log.info(
            "Order %s finalized: certificate %s (serial=%s)",
            order_id,
            cert_id,
            result.serial_number,
        )
        security_events.certificate_issued(
            account_id,
            result.serial_number,
            [i.value for i in order.identifiers],
        )

        if self._metrics:
            self._metrics.increment(
                "acmeeh_certificates_issued_total",
            )

        if self._notifier:
            domains = [ident.value for ident in order.identifiers]
            self._notifier.notify(
                NotificationType.DELIVERY_SUCCEEDED,
                account_id,
                {
                    "domains": domains,
                    "serial_number": result.serial_number,
                    "not_after": str(result.not_after),
                    "order_id": str(order_id),
                    "certificate_id": str(cert_id),
                },
            )

        if self._hooks:
            self._hooks.dispatch(
                "certificate.issuance",
                {
                    "certificate_id": str(cert_id),
                    "order_id": str(order_id),
                    "account_id": str(account_id),
                    "serial_number": result.serial_number,
                    "domains": [i.value for i in order.identifiers],
                    "not_after": str(result.not_after),
                    "pem_chain": result.pem_chain,
                },
            )

        return order

    def download(self, cert_id: UUID, account_id: UUID) -> str:
        """Download a certificate's PEM chain.

        Parameters
        ----------
        cert_id:
            The certificate ID.
        account_id:
            The requesting account's ID.

        Returns
        -------
        str
            The PEM certificate chain.

        """
        cert = self._certs.find_by_id(cert_id)
        if cert is None:
            raise AcmeProblem(
                MALFORMED,
                "Certificate not found",
                status=404,
            )
        if cert.account_id != account_id:
            raise AcmeProblem(
                UNAUTHORIZED,
                "Certificate does not belong to this account",
                status=403,
            )

        security_events.certificate_downloaded(
            account_id,
            cert.serial_number,
        )

        if self._hooks:
            self._hooks.dispatch(
                "certificate.delivery",
                {
                    "certificate_id": str(cert_id),
                    "account_id": str(account_id),
                    "serial_number": cert.serial_number,
                },
            )

        return cert.pem_chain

    def revoke(  # noqa: C901
        self,
        cert_der: bytes,
        reason: int | None = None,
        account_id: UUID | None = None,
        jwk: dict[str, Any] | None = None,
    ) -> None:
        """Revoke a certificate.

        Supports dual authentication:
        - Account key (kid): account_id must match cert owner
        - Certificate key (jwk): jwk must match cert's public key

        Parameters
        ----------
        cert_der:
            DER-encoded certificate to revoke.
        reason:
            RFC 5280 revocation reason code (0-10).
        account_id:
            Account ID if authenticating via account key.
        jwk:
            JWK if authenticating via certificate key.

        """
        # Validate reason code
        rev_reason = parse_revocation_reason(reason)

        # Parse the certificate
        try:
            cert_obj = x509.load_der_x509_certificate(cert_der)
        except Exception as exc:  # noqa: BLE001
            raise AcmeProblem(
                MALFORMED,
                f"Cannot parse certificate: {exc}",
            ) from exc

        # Compute fingerprint to find in database
        fingerprint = hashlib.sha256(cert_der).hexdigest()
        cert_record = self._certs.find_by_fingerprint(fingerprint)
        if cert_record is None:
            raise AcmeProblem(
                MALFORMED,
                "Certificate not found in the server's database",
                status=404,
            )

        # Check if already revoked
        if cert_record.revoked_at is not None:
            raise AcmeProblem(
                ALREADY_REVOKED,
                "Certificate has already been revoked",
            )

        # Authorization check
        if account_id is not None:
            # Account key auth (RFC 8555 §7.6): the account either issued
            # the certificate or holds valid authorizations for every
            # identifier in it.
            if cert_record.account_id != account_id and not self._account_authorized_for_cert(
                account_id,
                cert_obj,
            ):
                raise AcmeProblem(
                    UNAUTHORIZED,
                    "Account neither issued this certificate nor holds valid "
                    "authorizations for all of its identifiers",
                    status=403,
                )
        elif jwk is not None:
            # Certificate key auth: JWK must match cert's
            # public key
            from acmeeh.core.jws import jwk_to_public_key  # noqa: PLC0415

            try:
                request_key = jwk_to_public_key(jwk)
                cert_key = cert_obj.public_key()
                # Compare serialized public key bytes
                req_bytes = request_key.public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                cert_bytes = cert_key.public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                if not _hmac.compare_digest(
                    req_bytes,
                    cert_bytes,
                ):
                    raise AcmeProblem(  # noqa: TRY301
                        UNAUTHORIZED,
                        "JWK does not match the certificate's public key",
                        status=403,
                    )
            except AcmeProblem:
                raise
            except Exception as exc:  # noqa: BLE001
                raise AcmeProblem(
                    UNAUTHORIZED,
                    f"Cannot verify certificate key: {exc}",
                    status=403,
                ) from exc
        else:
            raise AcmeProblem(
                UNAUTHORIZED,
                "Revocation requires either account key or certificate key",
                status=403,
            )

        self._execute_revocation(cert_record, rev_reason)

    def _require_valid_authorizations(self, order: Order) -> None:
        """Refuse to finalize an order holding an authorization that is no longer valid.

        See :func:`invalidate_order_if_authorization_lapsed` (RFC 8555 s7.1.6).
        """
        if self._authorizations is None:
            return
        if invalidate_order_if_authorization_lapsed(order, self._authorizations, self._orders):
            raise AcmeProblem(
                ORDER_NOT_READY,
                "Order has an authorization that is no longer valid",
                status=403,
            )

    def _account_authorized_for_cert(
        self,
        account_id: UUID,
        cert_obj: x509.Certificate,
    ) -> bool:
        """Whether *account_id* holds a valid authorization for every SAN of the certificate.

        RFC 8555 §7.6: a revocation request signed by an account key is
        accepted when that account holds authorizations for all of the
        identifiers in the certificate, even if another account issued it.
        """
        if self._authorizations is None:
            return False
        try:
            san = cert_obj.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        except x509.ExtensionNotFound:
            return False
        if any(
            not isinstance(name, (x509.DNSName, x509.IPAddress)) for name in san
        ):  # an identifier type ACME cannot authorize
            return False
        identifiers: list[tuple[IdentifierType, str, bool]] = []
        for dns_name in san.get_values_for_type(x509.DNSName):
            value = dns_name.lower()
            if value.startswith("*."):
                identifiers.append((IdentifierType.DNS, value[2:], True))
            else:
                identifiers.append((IdentifierType.DNS, value, False))
        identifiers.extend(
            (IdentifierType.IP, str(ip), False) for ip in san.get_values_for_type(x509.IPAddress)
        )
        if not identifiers:
            return False
        return all(
            self._authorizations.find_reusable(
                account_id,
                id_type,
                value,
                wildcard=wildcard,
            )
            is not None
            for id_type, value, wildcard in identifiers
        )

    def revoke_by_admin(
        self,
        cert_record: Any,  # noqa: ANN401
        reason: int | None = None,
    ) -> None:
        """Revoke a certificate on behalf of an administrator.

        Goes through the same path as a client revocation (upstream CA,
        notification, hooks, metrics) without the client authorisation
        check.

        Raises
        ------
        AcmeProblem
            If the reason is invalid, the certificate is already revoked
            or the upstream CA refuses the revocation.

        """
        rev_reason = parse_revocation_reason(reason, ADMIN_REVOCATION_REASONS)
        if cert_record.revoked_at is not None:
            raise AcmeProblem(
                ALREADY_REVOKED,
                "Certificate has already been revoked",
            )
        self._execute_revocation(cert_record, rev_reason)

    def _backend_revoke(
        self,
        cert_record: Any,  # noqa: ANN401
        rev_reason: RevocationReason | None,
    ) -> None:
        """Forward the revocation to the CA backend (raises ``CAError``)."""
        leaf_pem = cert_record.pem_chain.split(
            "-----END CERTIFICATE-----",
        )[0]
        leaf_pem += "-----END CERTIFICATE-----\n"
        self._backend.revoke(
            serial_number=cert_record.serial_number,
            certificate_pem=leaf_pem,
            reason=rev_reason,
        )

    def _notify_revocation_failure(
        self,
        cert_record: Any,  # noqa: ANN401
        reason_str: str,
        detail: str,
    ) -> None:
        if self._notifier:
            self._notifier.notify(
                NotificationType.REVOCATION_FAILED,
                cert_record.account_id,
                {
                    "serial_number": cert_record.serial_number,
                    "domains": [],
                    "reason": reason_str,
                    "error_detail": detail,
                },
            )

    def _execute_revocation(
        self,
        cert_record: Any,  # noqa: ANN401
        rev_reason: RevocationReason | None,
    ) -> None:
        """Record a revocation and propagate it to the CA backend.

        For backends where the upstream CA is the source of truth
        (``revoke_upstream_first``) the upstream call happens first and a
        failure aborts the revocation (HTTP 503) so the database never
        claims a revocation the CA does not know about.
        """
        reason_str = rev_reason.name if rev_reason else "unspecified"
        upstream_first = bool(getattr(self._backend, "revoke_upstream_first", False))

        if upstream_first:
            try:
                self._backend_revoke(cert_record, rev_reason)
            except CAError as exc:
                log.warning(
                    "CA backend revocation failed for serial=%s: %s",
                    cert_record.serial_number,
                    exc.detail,
                )
                self._notify_revocation_failure(cert_record, reason_str, exc.detail)
                raise AcmeProblem(
                    SERVER_INTERNAL,
                    "The certificate authority could not revoke the certificate; retry later",
                    status=503,
                    headers={"Retry-After": "60"},
                ) from exc

        # Perform database revocation
        result = self._certs.revoke(cert_record.id, rev_reason)
        if result is None:
            raise AcmeProblem(
                ALREADY_REVOKED,
                "Certificate has already been revoked",
            )

        log.info(
            "Revoked certificate %s (serial=%s, reason=%s)",
            cert_record.id,
            cert_record.serial_number,
            reason_str,
        )
        security_events.certificate_revoked(
            cert_record.account_id,
            cert_record.serial_number,
            reason_str,
        )

        if self._metrics:
            self._metrics.increment(
                "acmeeh_certificates_revoked_total",
            )

        if self._notifier:
            self._notifier.notify(
                NotificationType.REVOCATION_SUCCEEDED,
                cert_record.account_id,
                {
                    "serial_number": cert_record.serial_number,
                    "domains": [],
                    "reason": reason_str,
                },
            )

        if self._hooks:
            self._hooks.dispatch(
                "certificate.revocation",
                {
                    "certificate_id": str(cert_record.id),
                    "account_id": str(
                        cert_record.account_id,
                    ),
                    "serial_number": cert_record.serial_number,
                    "reason": reason_str,
                },
            )

        if upstream_first:
            return
        # Local CA: best-effort notification of the backend
        try:
            self._backend_revoke(cert_record, rev_reason)
        except CAError as exc:
            # Log but don't fail -- DB revocation already succeeded
            log.warning(
                "CA backend revocation notification failed for serial=%s: %s",
                cert_record.serial_number,
                exc.detail,
            )
            self._notify_revocation_failure(cert_record, reason_str, exc.detail)

    def _parse_and_validate_csr(  # noqa: C901
        self,
        csr_der: bytes,
        order: Order,
        order_id: UUID,
        account_id: UUID,
    ) -> x509.CertificateSigningRequest:
        """Parse the CSR and run all validation checks.

        Returns the parsed CSR on success.  Raises ``AcmeProblem``
        (``BAD_CSR``) on any validation failure.
        """
        try:
            csr = x509.load_der_x509_csr(csr_der)
            # The public key is loaded lazily: an unknown key type, an unsupported curve or a
            # point off the curve only fails here, and must make the order invalid like any
            # other unparsable CSR instead of leaving it in PROCESSING.
            signature_valid = csr.is_signature_valid
        except Exception as exc:  # noqa: BLE001
            self._orders.transition_status(
                order_id,
                OrderStatus.PROCESSING,
                OrderStatus.INVALID,
                error={
                    "type": "urn:ietf:params:acme:error:badCSR",
                    "detail": str(exc),
                },
            )
            security_events.csr_rejected(
                account_id,
                f"Cannot parse CSR: {exc}",
            )
            raise AcmeProblem(
                BAD_CSR,
                f"Cannot parse CSR: {exc}",
            ) from exc

        # Validate CSR signature
        if not signature_valid:
            self._orders.transition_status(
                order_id,
                OrderStatus.PROCESSING,
                OrderStatus.INVALID,
                error={
                    "type": "urn:ietf:params:acme:error:badCSR",
                    "detail": "Invalid CSR signature",
                },
            )
            security_events.csr_rejected(
                account_id,
                "CSR signature verification failed",
            )
            raise AcmeProblem(
                BAD_CSR,
                "CSR signature verification failed",
            )

        # Validate CSR signature algorithm against policy
        if self._allowed_csr_sig_algs:
            from acmeeh.services.csr_validator import _SIG_ALG_NAMES  # noqa: PLC0415

            sig_oid = csr.signature_algorithm_oid.dotted_string
            sig_name = _SIG_ALG_NAMES.get(sig_oid, sig_oid)
            if sig_name not in self._allowed_csr_sig_algs:
                detail = f"CSR signature algorithm '{sig_name}' is not allowed"
                self._orders.transition_status(
                    order_id,
                    OrderStatus.PROCESSING,
                    OrderStatus.INVALID,
                    error={
                        "type": ("urn:ietf:params:acme:error:badCSR"),
                        "detail": detail,
                    },
                )
                security_events.csr_rejected(
                    account_id,
                    detail,
                )
                raise AcmeProblem(BAD_CSR, detail)

        # Validate CSR key strength against global minimums
        self._validate_csr_key_strength(csr, order_id, account_id)

        # Validate CSR SANs match order identifiers.  Like every other CSR check,
        # a failure ends the order: it must not stay ``processing`` forever.
        try:
            self._validate_csr_identifiers(csr, order)
        except AcmeProblem as exc:
            self._orders.transition_status(
                order_id,
                OrderStatus.PROCESSING,
                OrderStatus.INVALID,
                error={"type": exc.error_type, "detail": exc.detail},
            )
            security_events.csr_rejected(account_id, exc.detail)
            raise

        # CSR profile validation
        self._validate_csr_profile(csr, account_id, order_id)

        return csr

    def _generate_serial(self) -> int:
        """Generate a certificate serial number per configuration.

        Use database sequence when ``serial_source`` is
        ``"database"``, or a 160-bit random value otherwise.
        """
        if self._ca.internal.serial_source == "database":
            return self._certs.next_serial()
        # RFC 5280 S4.1.2.2: serial must be positive, max 20 octets
        # (159 bits -- high bit must be 0)
        return int.from_bytes(secrets.token_bytes(20), "big") >> 1

    def _validate_csr_profile(
        self,
        csr: x509.CertificateSigningRequest,
        account_id: UUID,
        order_id: UUID,
    ) -> None:
        """Validate the CSR against the account's CSR profile."""
        if self._csr_profile_repo is None:
            return

        profile = self._csr_profile_repo.find_profile_for_account(
            account_id,
        )
        if profile is None:
            if self._require_csr_profile:
                self._orders.transition_status(
                    order_id,
                    OrderStatus.PROCESSING,
                    OrderStatus.INVALID,
                    error={
                        "type": "urn:ietf:params:acme:error:badCSR",
                        "detail": "No CSR profile assigned to this account",
                    },
                )
                raise AcmeProblem(
                    BAD_CSR,
                    "No CSR profile assigned to this account",
                    403,
                )
            return

        from acmeeh.services.csr_validator import validate_csr_against_profile  # noqa: PLC0415

        try:  # noqa: SIM105
            validate_csr_against_profile(
                csr,
                profile.profile_data,
                certificate_repo=self._certs,
                account_id=account_id,
            )
        except AcmeProblem:
            self._orders.transition_status(
                order_id,
                OrderStatus.PROCESSING,
                OrderStatus.INVALID,
                error={
                    "type": ("urn:ietf:params:acme:error:badCSR"),
                    "detail": ("CSR does not conform to the assigned profile"),
                },
            )
            raise

    def _reject_csr(self, order_id: UUID, account_id: UUID, reason_msg: str) -> None:
        """Invalidate the order and raise ``badCSR`` with *reason_msg*."""
        self._orders.transition_status(
            order_id,
            OrderStatus.PROCESSING,
            OrderStatus.INVALID,
            error={"type": BAD_CSR, "detail": reason_msg},
        )
        security_events.csr_rejected(account_id, reason_msg)
        raise AcmeProblem(BAD_CSR, reason_msg)

    def _reject_account_key_reuse(
        self,
        pub_key: Any,  # noqa: ANN401
        order_id: UUID,
        account_id: UUID,
    ) -> None:
        """Refuse a certificate key that is the ACME account key (they must differ)."""
        if self._accounts is None:
            return
        try:
            account = self._accounts.find_by_id(account_id)
            if account is None:
                return
            from acmeeh.core.jws import jwk_to_public_key  # noqa: PLC0415

            spki = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            account_spki = jwk_to_public_key(account.jwk).public_bytes(*spki)
            csr_spki = pub_key.public_bytes(*spki)
        except Exception:  # noqa: BLE001
            log.debug("Cannot compare the CSR key with the account key", exc_info=True)
            return
        if account_spki == csr_spki:
            self._reject_csr(
                order_id,
                account_id,
                "The certificate key must not be the ACME account key",
            )

    def _validate_csr_key_strength(
        self,
        csr: x509.CertificateSigningRequest,
        order_id: UUID,
        account_id: UUID,
    ) -> None:
        """Validate CSR public key meets minimum strength requirements."""
        from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: PLC0415

        pub_key = csr.public_key()
        self._reject_account_key_reuse(pub_key, order_id, account_id)
        if isinstance(pub_key, rsa.RSAPublicKey):
            exponent = pub_key.public_numbers().e
            if exponent < _MIN_CSR_RSA_EXPONENT or exponent % 2 == 0:
                self._reject_csr(
                    order_id,
                    account_id,
                    f"RSA public exponent {exponent} is not acceptable; "
                    f"must be odd and >= {_MIN_CSR_RSA_EXPONENT}",
                )
            key_bits = pub_key.key_size
            if key_bits < self._min_csr_rsa_key_size:
                reason_msg = (
                    f"RSA key size {key_bits} bits is below minimum {self._min_csr_rsa_key_size}"
                )
                self._orders.transition_status(
                    order_id,
                    OrderStatus.PROCESSING,
                    OrderStatus.INVALID,
                    error={
                        "type": ("urn:ietf:params:acme:error:badCSR"),
                        "detail": reason_msg,
                    },
                )
                security_events.csr_rejected(
                    account_id,
                    reason_msg,
                )
                raise AcmeProblem(BAD_CSR, reason_msg)
        elif isinstance(pub_key, ec.EllipticCurvePublicKey):
            from acmeeh.services.csr_validator import ALLOWED_CSR_CURVES  # noqa: PLC0415

            key_bits = pub_key.curve.key_size
            reason_msg = ""
            if pub_key.curve.name not in ALLOWED_CSR_CURVES:
                reason_msg = (
                    f"EC curve {pub_key.curve.name} is not allowed; "
                    f"allowed: {', '.join(sorted(ALLOWED_CSR_CURVES))}"
                )
            elif key_bits < self._min_csr_ec_key_size:
                reason_msg = (
                    f"EC key size {key_bits} bits is below minimum {self._min_csr_ec_key_size}"
                )
            if reason_msg:
                self._orders.transition_status(
                    order_id,
                    OrderStatus.PROCESSING,
                    OrderStatus.INVALID,
                    error={
                        "type": ("urn:ietf:params:acme:error:badCSR"),
                        "detail": reason_msg,
                    },
                )
                security_events.csr_rejected(
                    account_id,
                    reason_msg,
                )
                raise AcmeProblem(BAD_CSR, reason_msg)
        else:
            from acmeeh.services.csr_validator import (  # noqa: PLC0415
                MLDSA_SECURITY_CATEGORY,
                mldsa_parameter_set,
            )

            param_set = mldsa_parameter_set(pub_key)
            if param_set is None:
                return
            minimum = self._min_csr_mldsa_parameter_set
            if MLDSA_SECURITY_CATEGORY[param_set] < MLDSA_SECURITY_CATEGORY[minimum]:
                reason_msg = f"{param_set} key is below minimum parameter set {minimum}"
                self._orders.transition_status(
                    order_id,
                    OrderStatus.PROCESSING,
                    OrderStatus.INVALID,
                    error={
                        "type": ("urn:ietf:params:acme:error:badCSR"),
                        "detail": reason_msg,
                    },
                )
                security_events.csr_rejected(
                    account_id,
                    reason_msg,
                )
                raise AcmeProblem(BAD_CSR, reason_msg)

    def _validate_csr_identifiers(  # noqa: C901
        self,
        csr: x509.CertificateSigningRequest,
        order: Order,
    ) -> None:
        """Validate that CSR SANs exactly match order identifiers."""
        try:
            san_ext = csr.extensions.get_extension_for_class(
                x509.SubjectAlternativeName,
            )
        except x509.ExtensionNotFound:
            raise AcmeProblem(
                BAD_CSR,
                "CSR must contain a SubjectAlternativeName extension",
            ) from None

        # Only dNSName and iPAddress SANs can be validated against the
        # order; anything else (rfc822Name, URI, otherName, ...) would be
        # copied into the certificate unverified.
        unsupported = sorted(
            {
                type(name).__name__
                for name in san_ext.value
                if not isinstance(name, (x509.DNSName, x509.IPAddress))
            }
        )
        if unsupported:
            raise AcmeProblem(
                BAD_CSR,
                f"CSR contains unsupported SAN types: {', '.join(unsupported)}",
            )

        # Extract SANs from CSR and check for duplicates
        csr_identifiers: set[tuple[str, str]] = set()
        duplicates: list[str] = []
        for name in san_ext.value.get_values_for_type(
            x509.DNSName,
        ):
            key = ("dns", name.lower())
            if key in csr_identifiers:
                duplicates.append(f"dns:{name}")
            csr_identifiers.add(key)
        for ip in san_ext.value.get_values_for_type(
            x509.IPAddress,
        ):
            key = ("ip", str(ip))
            if key in csr_identifiers:
                duplicates.append(f"ip:{ip}")
            csr_identifiers.add(key)

        if duplicates:
            raise AcmeProblem(
                BAD_CSR,
                f"CSR contains duplicate SANs: {', '.join(duplicates)}",
            )

        # Extract identifiers from order
        order_identifiers = {(ident.type.value, ident.value.lower()) for ident in order.identifiers}

        if csr_identifiers != order_identifiers:
            missing = order_identifiers - csr_identifiers
            extra = csr_identifiers - order_identifiers
            details: list[str] = []
            subproblems: list[dict[str, Any]] = []
            if missing:
                details.append(
                    f"missing from CSR: {sorted(missing)}",
                )
                subproblems.extend(
                    {
                        "type": BAD_CSR,
                        "detail": "Identifier missing from CSR",
                        "identifier": {
                            "type": id_type,
                            "value": id_value,
                        },
                    }
                    for id_type, id_value in sorted(missing)
                )
            if extra:
                details.append(
                    f"extra in CSR: {sorted(extra)}",
                )
                subproblems.extend(
                    {
                        "type": BAD_CSR,
                        "detail": ("Identifier in CSR not present in order"),
                        "identifier": {
                            "type": id_type,
                            "value": id_value,
                        },
                    }
                    for id_type, id_value in sorted(extra)
                )
            raise AcmeProblem(
                BAD_CSR,
                f"CSR identifiers do not match order: {'; '.join(details)}",
                subproblems=subproblems or None,
            )

        # RFC 8555 §7.4: the CSR names exactly the order's identifiers, in the subject
        # commonName as well as in the SAN.  A backend that forwards the CSR (external,
        # acme_proxy) could otherwise copy a name nobody validated into the certificate.
        order_values = {value for _, value in order_identifiers}
        for attr in csr.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME):
            cn = attr.value if isinstance(attr.value, str) else ""
            normalized = _canonical_cn(cn)
            if normalized not in order_values:
                raise AcmeProblem(
                    BAD_CSR,
                    f"CSR commonName '{cn}' is not one of the order's identifiers",
                )


def _canonical_cn(cn: str) -> str:
    """Lowercase a DNS name, or give the canonical text of an IP address (RFC 5952)."""
    try:
        return str(ipaddress.ip_address(cn))
    except ValueError:
        return cn.lower()


def _extract_san_values(
    csr: x509.CertificateSigningRequest,
) -> list[str] | None:
    """Extract SAN values from a CSR for storage.

    Parameters
    ----------
    csr:
        The parsed certificate signing request.

    Returns
    -------
    list[str] | None
        Lowercase DNS names and IP addresses, or ``None``.

    """
    try:
        san_ext = csr.extensions.get_extension_for_class(
            x509.SubjectAlternativeName,
        )
        san_list = [
            name.lower()
            for name in san_ext.value.get_values_for_type(
                x509.DNSName,
            )
        ]
        san_list.extend(
            str(ip)
            for ip in san_ext.value.get_values_for_type(
                x509.IPAddress,
            )
        )
        return san_list if san_list else None
    except x509.ExtensionNotFound:
        return None

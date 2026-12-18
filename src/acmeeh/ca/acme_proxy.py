"""ACME Proxy CA backend.

Forward CSRs to an upstream ACME server via ACMEOW.  Downstream
clients talk to ACMEEH normally -- challenges are auto-accepted and
the CSR is validated then forwarded upstream.

Requires ACMEOW >= 1.1.0 for external CSR support via
``finalize_order(csr=<bytes>)``, and ACMEOW >= 1.3.0 when
``upstream_profile`` is set.
"""

from __future__ import annotations

import hashlib
import logging
import os
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any

from acmeeh.ca.base import CABackend, CAError, IssuedCertificate
from acmeeh.ca.upstream_handlers import load_upstream_handler

if TYPE_CHECKING:
    from collections.abc import Callable
    from datetime import datetime

    from cryptography import x509

    from acmeeh.config.settings import CAProfileSettings, CASettings
    from acmeeh.core.types import RevocationReason

log = logging.getLogger(__name__)


class AcmeProxyBackend(CABackend):
    """CA backend that proxies certificate requests to an upstream ACME CA.

    Uses ACMEOW to manage the upstream ACME protocol flow.  The ACMEOW
    client is stateful, so all operations are serialised with a lock.

    Parameters
    ----------
    ca_settings:
        The full ``ca`` configuration section.

    """

    revoke_upstream_first = True

    def __init__(self, ca_settings: CASettings) -> None:
        """Initialise the proxy backend with its configuration."""
        super().__init__(ca_settings)
        self._proxy = ca_settings.acme_proxy
        self._client: Any = None
        self._handler: Any = None
        self._identifier_cls: Any = None
        self._acmeow_revocation_reason: Any = None
        self._lock = threading.Lock()
        self._client_pid: int | None = None
        self._client_args: tuple[type, Path] | None = None

    @property
    def deferred(self) -> bool:
        """The upstream ACME flow may block indefinitely."""
        return True

    def startup_check(self) -> None:  # noqa: PLR0912
        """Validate configuration and initialise the ACMEOW client.

        Create the storage directory, load the upstream challenge
        handler, and register an account with the upstream CA.
        Subsequent calls are no-ops once the client is initialised.

        Raises
        ------
        CAError
            If required fields are missing, ACMEOW is not installed,
            or account registration fails.

        """
        if self._client is not None:
            return

        if not self._proxy.directory_url:
            msg = "ca.acme_proxy.directory_url is required"
            raise CAError(msg)
        if not self._proxy.email:
            msg = "ca.acme_proxy.email is required"
            raise CAError(msg)
        if not self._proxy.challenge_handler:
            msg = "ca.acme_proxy.challenge_handler is required"
            raise CAError(msg)

        # Create storage directory
        storage = Path(self._proxy.storage_path)
        try:
            storage.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            msg = f"Failed to create storage directory '{storage}': {exc}"
            raise CAError(msg) from exc

        # Load the upstream challenge handler
        try:
            self._handler = load_upstream_handler(
                self._proxy.challenge_handler,
                self._proxy.challenge_handler_config,
            )
        except CAError:
            raise
        except Exception as exc:  # noqa: BLE001
            msg = (
                f"Failed to load upstream challenge handler "
                f"'{self._proxy.challenge_handler}': {exc}"
            )
            raise CAError(msg) from exc

        # Initialise ACMEOW client
        try:
            from acmeow import AcmeClient, ChallengeType, Identifier  # noqa: PLC0415
            from acmeow.enums import RevocationReason as AcmeowRevocationReason  # noqa: PLC0415
        except ImportError as exc:
            msg = "ACMEOW is not installed. Install with: pip install acmeow"
            raise CAError(msg) from exc

        self._identifier_cls = Identifier
        self._acmeow_revocation_reason = AcmeowRevocationReason
        self._challenge_type = ChallengeType(self._proxy.challenge_type)

        self._init_client_bounded(AcmeClient, storage)
        self._client_pid = os.getpid()
        self._client_args = (AcmeClient, storage)

        try:
            self._check_upstream_profile()
        except CAError:
            # Leave the backend uninitialised so sign() refuses to run
            # and a later startup_check() re-validates.
            self._client = None
            raise

    def _init_client_bounded(self, acme_client_cls: type, storage: Path) -> None:
        """Run the client initialisation with ``startup_timeout_seconds`` as a deadline.

        An unreachable upstream directory would otherwise block startup for as
        long as the (long) request timeout; fail fast with a clear message.
        """
        outcome: dict[str, BaseException] = {}

        def _target() -> None:
            try:
                self._init_acme_client(acme_client_cls, storage)
            except BaseException as exc:  # noqa: BLE001
                outcome["error"] = exc

        worker = threading.Thread(target=_target, name="acme-proxy-startup", daemon=True)
        worker.start()
        worker.join(self._proxy.startup_timeout_seconds)
        if worker.is_alive():
            self._client = None
            msg = (
                f"Upstream ACME directory {self._proxy.directory_url} did not answer within "
                f"{self._proxy.startup_timeout_seconds}s"
            )
            raise CAError(msg, retryable=True)
        if "error" in outcome:
            self._client = None
            msg = f"Failed to initialise ACMEOW client: {outcome['error']}"
            raise CAError(msg, retryable=True) from outcome["error"]

    def _check_upstream_profile(self) -> None:
        """Ensure the configured upstream profile is offered by the CA.

        Profiles (draft-ietf-acme-profiles) are read from the upstream
        directory's ``meta.profiles``, which ACMEOW >= 1.3.0 exposes as
        ``AcmeClient.profiles``.

        Raises
        ------
        CAError
            If ACMEOW is too old, the upstream CA advertises no profiles,
            or the configured profile is not among them.

        """
        wanted = self._proxy.upstream_profile
        if not wanted:
            return

        available = getattr(self._client, "profiles", None)
        if not isinstance(available, dict):
            msg = "ca.acme_proxy.upstream_profile requires ACMEOW >= 1.3.0 (pip install -U acmeow)"
            raise CAError(msg)
        if not available:
            msg = (
                f"ca.acme_proxy.upstream_profile is '{wanted}' but the upstream CA "
                f"at {self._proxy.directory_url} advertises no certificate profiles"
            )
            raise CAError(msg)
        if wanted not in available:
            msg = (
                f"ca.acme_proxy.upstream_profile '{wanted}' is not offered by the "
                f"upstream CA; available: {', '.join(sorted(available))}"
            )
            raise CAError(msg)

        log.info(
            "ACME proxy: using upstream certificate profile '%s' (%s)",
            wanted,
            available[wanted],
        )

    def _init_acme_client(
        self,
        acme_client_cls: type,
        storage: Path,
    ) -> None:
        """Create the ACMEOW client and register an account.

        Parameters
        ----------
        acme_client_cls:
            The ``AcmeClient`` class from ACMEOW.
        storage:
            Path to the local storage directory.

        """
        from acmeow import RetryConfig  # noqa: PLC0415

        client_kwargs: dict[str, Any] = {
            "server_url": self._proxy.directory_url,
            "email": self._proxy.email,
            "storage_path": str(storage),
            "timeout": self._proxy.timeout_seconds,
            "retry_config": RetryConfig(max_retries=self._proxy.max_retries),
            "order_ready_timeout": self._proxy.order_ready_timeout,
        }
        if self._proxy.proxy_url:
            client_kwargs["proxy_url"] = self._proxy.proxy_url
        if not self._proxy.verify_ssl:
            log.warning(
                "ACME proxy: TLS verification of the upstream CA is DISABLED (verify_ssl: false)",
            )
            client_kwargs["verify_ssl"] = False  # noqa: FBT003
            try:
                import urllib3  # noqa: PLC0415

                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            except ImportError:
                pass

        self._client = acme_client_cls(**client_kwargs)

        # Configure EAB if provided
        if self._proxy.eab_kid and self._proxy.eab_hmac_key:
            self._client.set_external_account_binding(
                kid=self._proxy.eab_kid,
                hmac_key=self._proxy.eab_hmac_key,
            )

        # Register account
        self._register_account()
        log.info(
            "ACME proxy: registered account with %s",
            self._proxy.directory_url,
        )

    def sign(  # noqa: PLR0913
        self,
        csr: x509.CertificateSigningRequest,
        *,
        profile: CAProfileSettings,  # noqa: ARG002
        validity_days: int,  # noqa: ARG002
        serial_number: int | None = None,  # noqa: ARG002
        ct_submitter: Any = None,  # noqa: ARG002
        replaces: str | None = None,
        validity_window: tuple[datetime, datetime] | None = None,  # noqa: ARG002
    ) -> IssuedCertificate:
        """Forward a CSR to the upstream ACME CA.

        Extract identifiers from the CSR SAN extension, create an
        upstream order, complete challenges via the configured handler,
        and finalise with the original CSR.

        Parameters
        ----------
        csr:
            Parsed PKCS#10 certificate signing request.
        profile:
            Certificate profile (not used -- upstream CA decides).
        validity_days:
            Requested lifetime (not used -- upstream CA decides).
        serial_number:
            Ignored -- the upstream CA assigns its own serial.
        ct_submitter:
            Accepted for interface compatibility but ignored -- CT
            submission is managed by the upstream ACME CA.
        replaces:
            PEM of the certificate being renewed.  Sent upstream as the
            RFC 9773 ``replaces`` field when the upstream CA supports
            ARI; see :meth:`_create_upstream_order`.

        Returns
        -------
        IssuedCertificate
            The certificate issued by the upstream CA.

        Raises
        ------
        CAError
            On any upstream ACME failure.

        """
        if self._client is None:
            msg = "ACME proxy client not initialised; call startup_check() first"
            raise CAError(msg)

        # Extract identifiers from CSR SAN
        identifiers = self._extract_identifiers(csr)
        if not identifiers:
            msg = "CSR contains no Subject Alternative Names"
            raise CAError(msg)

        # Get CSR in DER format for ACMEOW
        from cryptography.hazmat.primitives.serialization import (  # noqa: PLC0415
            Encoding,
        )

        csr_der = csr.public_bytes(Encoding.DER)

        with self._lock:
            try:
                self._ensure_process_local_client()
                cert_pem = self._with_account_recovery(
                    lambda: self._execute_upstream_flow(
                        identifiers,
                        csr_der,
                        replaces=replaces,
                    ),
                )
            except CAError:
                raise
            except Exception as exc:  # noqa: BLE001
                is_auth_error = False
                try:
                    from acmeow.exceptions import AcmeAuthorizationError  # noqa: PLC0415

                    is_auth_error = isinstance(exc, AcmeAuthorizationError)
                except ImportError:
                    pass

                exc_type = type(exc).__name__
                retryable = _is_retryable(exc)
                msg = f"Upstream ACME error ({exc_type}): {exc}"
                acme_error_type = (
                    "urn:ietf:params:acme:error:unauthorized"
                    if is_auth_error
                    else "urn:ietf:params:acme:error:serverInternal"
                )
                raise CAError(
                    msg,
                    retryable=retryable,
                    acme_error_type=acme_error_type,
                ) from exc

        # Parse the leaf certificate to extract metadata
        return self._parse_issued_cert(cert_pem)

    def _ensure_process_local_client(self) -> None:
        """Rebuild the upstream client when this process is a fork of the one that created it.

        The client is created at startup, before gunicorn forks its workers, so
        every worker would otherwise share one pooled TLS connection to the
        upstream CA and corrupt each other's records.
        """
        if self._client_args is None or self._client_pid == os.getpid():
            return
        log.info("ACME proxy: forked worker, opening its own upstream connection")
        self._init_acme_client(*self._client_args)
        self._client_pid = os.getpid()

    def _with_account_recovery(self, operation: Callable[[], Any]) -> Any:  # noqa: ANN401
        """Run *operation*; if the upstream forgot our account, register again and retry once.

        An upstream that lost its state (or a storage directory copied between
        environments) answers ``accountDoesNotExist`` for every request; the
        stored account key is simply registered again.
        """
        try:
            return operation()
        except Exception as exc:
            if not _is_account_missing(exc):
                raise
            log.warning(
                "ACME proxy: upstream no longer knows our account; registering it again",
            )
            self._forget_stored_account()
            self._register_account()
            return operation()

    def _register_account(self) -> None:
        """Register (or load) the upstream account.

        ``terms_agreed`` is only passed when enabled. ACMEOW >= 2.0 needs it for CAs
        that publish terms of service; ACMEOW 1.x already agrees by default, so
        leaving the argument out keeps its behaviour unchanged.
        """
        if self._proxy.terms_agreed:
            self._client.create_account(terms_agreed=True)
        else:
            self._client.create_account()

    def _forget_stored_account(self) -> None:
        """Drop the locally stored account record so the next registration really happens.

        ACMEOW's ``create_account()`` reuses a stored account without asking the
        upstream, so after an upstream state loss the stale record must go first.
        """
        account = getattr(self._client, "account", None)
        record = getattr(account, "_account_path", None)
        if isinstance(record, Path):
            record.unlink(missing_ok=True)

    def _execute_upstream_flow(
        self,
        identifiers: list[tuple[str, str]],
        csr_der: bytes,
        *,
        replaces: str | None = None,
    ) -> str:
        """Run the full upstream ACME order-challenge-finalize flow.

        Parameters
        ----------
        identifiers:
            List of ``(type, value)`` tuples (``"dns"`` or ``"ip"``).
        csr_der:
            DER-encoded certificate signing request.
        replaces:
            PEM of the certificate being renewed, if any.

        Returns
        -------
        str
            PEM-encoded certificate chain from the upstream CA.

        """
        acme_ids = [
            self._identifier_cls.dns(value) if id_type == "dns" else self._identifier_cls.ip(value)
            for id_type, value in identifiers
        ]

        # 1. Create order with the upstream CA
        self._create_upstream_order(acme_ids, replaces)

        # 2. Complete challenges via the configured handler
        log.info(
            "ACME proxy: completing %s challenges",
            self._proxy.challenge_type,
        )
        self._client.complete_challenges(
            self._handler,
            challenge_type=self._challenge_type,
        )

        # 3. Finalise with the external CSR (ACMEOW v1.1.0)
        log.info("ACME proxy: finalising order with external CSR")
        self._client.finalize_order(csr=csr_der)

        # 4. Retrieve the certificate
        cert_pem, _ = self._client.get_certificate()
        log.info("ACME proxy: certificate issued successfully")
        return cert_pem  # type: ignore[return-value]

    def _upstream_supports_ari(self) -> bool:
        """Whether the upstream CA advertises ARI and ACMEOW can send it.

        ``AcmeClient.supports_ari`` (and ``create_order(replaces=...)``)
        exist from ACMEOW 1.3.0; older clients report no support.
        """
        return getattr(self._client, "supports_ari", False) is True

    def _create_upstream_order(
        self,
        acme_ids: list[Any],
        replaces: str | None,
    ) -> None:
        """Create the upstream order, linking it to a replaced certificate.

        ``replaces`` is best-effort: it only buys rate-limit exemptions
        upstream, so it must never cost the client its renewal.  When the
        upstream CA rejects it with a client error (e.g. ``alreadyReplaced``,
        or a certificate it did not issue because ACMEEH switched CA
        backends) or ACMEOW cannot derive an ARI certID from the old
        certificate, the order is created again without it.
        """
        order_kwargs: dict[str, Any] = {}
        if self._proxy.upstream_profile:
            order_kwargs["profile"] = self._proxy.upstream_profile
        if replaces is not None:
            if self._upstream_supports_ari():
                order_kwargs["replaces"] = replaces
            else:
                log.debug(
                    "ACME proxy: upstream CA does not support ARI; not sending 'replaces'",
                )

        log.info(
            "ACME proxy: creating order for %d identifier(s)%s%s",
            len(acme_ids),
            f" with profile '{self._proxy.upstream_profile}'"
            if self._proxy.upstream_profile
            else "",
            " (renewal, sending 'replaces')" if "replaces" in order_kwargs else "",
        )
        try:
            self._client.create_order(acme_ids, **order_kwargs)
        except Exception as exc:
            if "replaces" not in order_kwargs or not _is_replaces_rejection(exc):
                raise
            log.warning(
                "ACME proxy: upstream CA rejected 'replaces' (%s: %s); "
                "retrying the order without it",
                type(exc).__name__,
                exc,
            )
            del order_kwargs["replaces"]
            self._client.create_order(acme_ids, **order_kwargs)

    def revoke(
        self,
        *,
        serial_number: str,
        certificate_pem: str,
        reason: RevocationReason | None = None,
    ) -> None:
        """Revoke the certificate at the upstream ACME CA.

        The upstream CA is the source of truth: a failure is raised as a
        :class:`CAError` so the caller does not record the revocation
        locally.  An upstream answer saying the certificate is already
        revoked counts as success.

        Parameters
        ----------
        serial_number:
            Hex-encoded serial number.
        certificate_pem:
            PEM-encoded leaf certificate.
        reason:
            RFC 5280 revocation reason code.

        """
        if self._client is None:
            msg = "ACME proxy client not initialised; cannot revoke upstream"
            raise CAError(msg, retryable=True)

        try:
            self._with_account_recovery(
                lambda: self._revoke_upstream(
                    serial_number,
                    certificate_pem,
                    reason,
                ),
            )
        except Exception as exc:
            if "alreadyrevoked" in str(exc).lower().replace(" ", ""):
                log.info(
                    "ACME proxy: serial %s already revoked upstream",
                    serial_number,
                )
                return
            log.warning(
                "ACME proxy: upstream revocation failed for serial %s",
                serial_number,
                exc_info=True,
            )
            msg = "Upstream CA revocation failed"
            raise CAError(msg, retryable=True) from exc

    def _revoke_upstream(
        self,
        serial_number: str,
        certificate_pem: str,
        reason: RevocationReason | None,
    ) -> None:
        """Send the revocation request to the upstream CA.

        Parameters
        ----------
        serial_number:
            Hex-encoded serial number.
        certificate_pem:
            PEM-encoded leaf certificate.
        reason:
            RFC 5280 revocation reason code.

        """
        from cryptography.hazmat.primitives.serialization import (  # noqa: PLC0415
            Encoding,
        )
        from cryptography.x509 import (  # noqa: PLC0415
            load_pem_x509_certificate,
        )

        cert = load_pem_x509_certificate(certificate_pem.encode())
        cert_der = cert.public_bytes(Encoding.DER)

        acmeow_reason = self._acmeow_revocation_reason(reason.value) if reason is not None else None
        self._client.revoke_certificate(cert_der, reason=acmeow_reason)
        log.info(
            "ACME proxy: revoked certificate %s upstream",
            serial_number,
        )

    @staticmethod
    def _extract_identifiers(
        csr: x509.CertificateSigningRequest,
    ) -> list[tuple[str, str]]:
        """Extract domain names and IPs from the CSR SAN extension.

        Returns a list of ``(type, value)`` tuples where *type* is
        ``"dns"`` or ``"ip"``.
        """
        from cryptography.x509 import (  # noqa: PLC0415
            DNSName,
            ExtensionNotFound,
            IPAddress,
        )
        from cryptography.x509.oid import ExtensionOID  # noqa: PLC0415

        identifiers: list[tuple[str, str]] = []
        try:
            san = csr.extensions.get_extension_for_oid(
                ExtensionOID.SUBJECT_ALTERNATIVE_NAME,
            )
        except ExtensionNotFound:
            return identifiers

        for name in san.value:  # type: ignore[attr-defined]
            if isinstance(name, DNSName):
                identifiers.append(("dns", name.value))
            elif isinstance(name, IPAddress):
                identifiers.append(("ip", str(name.value)))

        return identifiers

    @staticmethod
    def _parse_issued_cert(cert_pem: str) -> IssuedCertificate:
        """Parse a PEM certificate chain and extract metadata."""
        from cryptography.hazmat.primitives.serialization import (  # noqa: PLC0415
            Encoding,
        )
        from cryptography.x509 import (  # noqa: PLC0415
            load_pem_x509_certificate,
        )

        leaf_cert = load_pem_x509_certificate(cert_pem.encode())
        serial_hex = format(leaf_cert.serial_number, "x")

        fingerprint = hashlib.sha256(
            leaf_cert.public_bytes(Encoding.DER),
        ).hexdigest()

        not_before = leaf_cert.not_valid_before_utc
        not_after = leaf_cert.not_valid_after_utc

        return IssuedCertificate(
            pem_chain=cert_pem,
            not_before=not_before,
            not_after=not_after,
            serial_number=serial_hex,
            fingerprint=fingerprint,
        )


_HTTP_BAD_REQUEST = 400
_HTTP_TOO_MANY_REQUESTS = 429
_HTTP_SERVER_ERROR = 500


def _is_replaces_rejection(exc: Exception) -> bool:
    """Whether *exc* means the upstream refused the order's ``replaces``.

    Covers an ACMEOW ``AcmeConfigurationError`` (no ARI certID could be
    computed, e.g. the old certificate has no AKI) and an
    ``AcmeServerError`` with a 4xx status other than 429.  Network
    errors, rate limits and 5xx responses are not about ``replaces`` and
    are left to propagate.
    """
    try:
        from acmeow.exceptions import (  # noqa: PLC0415
            AcmeConfigurationError,
            AcmeServerError,
        )
    except ImportError:
        return False
    if isinstance(exc, AcmeConfigurationError):
        return True
    if isinstance(exc, AcmeServerError):
        status = getattr(exc, "status_code", None)
        return (
            isinstance(status, int)
            and _HTTP_BAD_REQUEST <= status < _HTTP_SERVER_ERROR
            and status != _HTTP_TOO_MANY_REQUESTS
        )
    return False


def _is_account_missing(exc: Exception) -> bool:
    """Whether *exc* is the upstream's ``accountDoesNotExist`` problem."""
    return "accountdoesnotexist" in str(exc).lower().replace(" ", "")


def _is_retryable(exc: Exception) -> bool:
    """Determine whether an upstream error is retryable via heuristics."""
    exc_name = type(exc).__name__.lower()
    # AcmeNetworkError means acmeow already exhausted its own internal retries.
    # Treat it as non-retryable at this level to avoid double-counting failures
    # in the circuit breaker.
    if "acmenetworkerror" in exc_name:
        return False
    retryable_patterns = (
        "timeout",
        "connection",
        "network",
        "server",
        "503",
        "429",
    )
    msg = str(exc).lower()
    return any(p in exc_name or p in msg for p in retryable_patterns)

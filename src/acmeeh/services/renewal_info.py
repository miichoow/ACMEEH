"""ACME Renewal Information service (draft-ietf-acme-ari).

Computes suggested renewal windows based on certificate validity
and revocation status.
"""

from __future__ import annotations

import base64
import logging
import re
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from cryptography import x509

if TYPE_CHECKING:
    from acmeeh.config.settings import AriSettings
    from acmeeh.models.certificate import Certificate
    from acmeeh.repositories.certificate import CertificateRepository

log = logging.getLogger(__name__)

# Even with a renewal percentage of 100 % the window opens this fraction of the
# validity before expiry.
_MIN_REMAINING_FRACTION = 0.1

_BASE64URL = re.compile(r"[A-Za-z0-9_-]+")


def _serial_from_rfc9773_cert_id(cert_id: str) -> str | None:
    """Extract the serial number (lowercase hex, no leading zeros) from an ARI certID.

    RFC 9773 s4.1: ``base64url(AKI keyIdentifier) "." base64url(serial)`` where the serial
    is the DER INTEGER *value* octets (big endian; a leading 0x00 octet when the high bit
    is set).  The two parts are encoded separately, so the string as a whole is not valid
    base64url.  Serials are stored as ``format(serial, "x")``, hence the normalisation.

    Returns ``None`` when *cert_id* is not of that form.  The AKI part is checked
    separately, against the certificate found (:func:`_aki_matches`).
    """
    if cert_id.count(".") != 1:
        return None
    _aki, _, serial_part = cert_id.partition(".")
    if not _BASE64URL.fullmatch(serial_part):
        return None
    try:
        octets = base64.urlsafe_b64decode(serial_part + "=" * (-len(serial_part) % 4))
    except ValueError:
        return None
    return format(int.from_bytes(octets, "big"), "x") if octets else None


def _aki_matches(cert: Certificate, cert_id: str) -> bool:
    """Whether the AKI part of an RFC 9773 certID names *cert*'s issuer key.

    RFC 9773 §4.1: a certID is the pair (AKI keyIdentifier, serial); a serial
    alone does not identify a certificate.  Other certID forms carry no AKI to
    check, and a stored certificate without an AKI extension cannot be checked.
    """
    if cert_id.count(".") != 1:
        return True
    aki_part = cert_id.partition(".")[0]
    if not _BASE64URL.fullmatch(aki_part):
        return False
    try:
        requested = base64.urlsafe_b64decode(aki_part + "=" * (-len(aki_part) % 4))
        leaf = x509.load_pem_x509_certificate(cert.pem_chain.encode())
    except (ValueError, TypeError, AttributeError):
        return False
    try:
        aki = leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    except x509.ExtensionNotFound:
        return True
    return aki.key_identifier is None or aki.key_identifier == requested


def serial_from_cert_id(cert_id: str) -> str | None:
    """Map an ARI certID to the stored serial number (lowercase hex).

    Accepts the RFC 9773 form (``base64url(AKI) "." base64url(serial)``),
    the pre-RFC draft form (the whole ``"AKI.serial"`` string base64url
    encoded) and, for existing callers, a bare serial.  Returns ``None``
    when *cert_id* cannot name a certificate.
    """
    serial_hex = _serial_from_rfc9773_cert_id(cert_id)
    if serial_hex is not None:
        return serial_hex
    if "." in cert_id:
        return None  # looks like an RFC 9773 certID but is malformed
    try:
        decoded = base64.urlsafe_b64decode(cert_id + "==").decode("ascii")
    except Exception:  # noqa: BLE001
        return cert_id
    parts = decoded.split(".")
    if len(parts) != 2:  # noqa: PLR2004
        return None
    return parts[1]


def find_cert_by_cert_id(
    cert_repo: CertificateRepository,
    cert_id: str,
) -> Certificate | None:
    """Find the certificate an ARI certID (or a bare serial) refers to.

    Falls back to looking *cert_id* up verbatim as a serial, which is how
    renewal orders were matched before RFC 9773 certIDs were parsed.
    """
    serial_hex = serial_from_cert_id(cert_id)
    cert = cert_repo.find_by_serial(serial_hex) if serial_hex else None
    if cert is not None and not _aki_matches(cert, cert_id):
        return None
    if cert is None and serial_hex != cert_id:
        cert = cert_repo.find_by_serial(cert_id)
    return cert


class RenewalInfoService:
    """Computes ARI renewal windows for certificates."""

    def __init__(
        self,
        cert_repo: CertificateRepository,
        settings: AriSettings,
    ) -> None:
        self._certs = cert_repo
        self._settings = settings

    def get_renewal_info(self, cert_id: str) -> dict | None:
        """Compute renewal info for a certID.

        Parameters
        ----------
        cert_id:
            Base64url-encoded ``AKI.keyIdentifier || '.' || serialNumber``
            as defined in draft-ietf-acme-ari.

        Returns
        -------
        dict or None
            Renewal info with suggestedWindow, or None if cert not found.

        """
        serial_hex = serial_from_cert_id(cert_id)
        if serial_hex is None:
            return None

        cert = self._certs.find_by_serial(serial_hex)
        if cert is None or not _aki_matches(cert, cert_id):
            return None

        now = datetime.now(UTC)

        # ``renewal_percentage`` is the elapsed fraction of the validity after
        # which renewal is suggested.  The window runs from that point to the
        # middle of the remaining lifetime so it always ends before expiry.
        validity = cert.not_after_cert - cert.not_before_cert
        start = cert.not_before_cert + validity * self._settings.renewal_percentage
        window_start_dt = min(start, cert.not_after_cert - validity * _MIN_REMAINING_FRACTION)
        window_end_dt = window_start_dt + (cert.not_after_cert - window_start_dt) / 2

        # An administrator asked for the renewal
        if cert.renewal_requested_at is not None:
            window_start_dt = cert.renewal_requested_at
            remaining = cert.not_after_cert - window_start_dt
            window_end_dt = window_start_dt + min(timedelta(hours=1), remaining / 2)

        # A revoked certificate must be replaced right away
        if cert.revoked_at is not None:
            window_start_dt = now
            window_end_dt = now + timedelta(hours=1)

        # Poll interval (RFC 9773 §4.3.3): fixed and bounded
        retry_after = self._settings.retry_after_seconds

        return {
            "suggestedWindow": {
                "start": window_start_dt.isoformat(),
                "end": window_end_dt.isoformat(),
            },
            "retryAfter": retry_after,
        }

    def should_renew(self, cert_id: str) -> bool:
        """Check if a certificate should be renewed now.

        Parameters
        ----------
        cert_id:
            The certID string (serial number or ARI-encoded ID).

        Returns
        -------
        bool
            True if the certificate is within its suggested renewal window.

        """
        info = self.get_renewal_info(cert_id)
        if info is None:
            return False

        now = datetime.now(UTC)
        window_start = datetime.fromisoformat(info["suggestedWindow"]["start"])
        return now >= window_start

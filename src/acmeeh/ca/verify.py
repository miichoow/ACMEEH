"""Check of the certificate that a CA backend returns."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from acmeeh.ca.base import CAError

if TYPE_CHECKING:
    from collections.abc import Set as AbstractSet

# Tolerated advance of the CA's clock.
CLOCK_SKEW_SECONDS = 300


def verify_issued_certificate(
    csr: x509.CertificateSigningRequest,
    names: AbstractSet[tuple[str, str]],
    result: Any,  # noqa: ANN401
    validity_window: tuple[datetime, datetime] | None = None,
) -> None:
    """Raise a non-retryable :class:`CAError` unless *result* is what was asked for.

    The leaf must carry the public key of *csr*, exactly *names* (pairs such as
    ``("dns", "example.com")``) and the requested validity period if any, and be
    currently valid.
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
        found = {("dns", n.lower()) for n in san.get_values_for_type(x509.DNSName)}
        found |= {("ip", str(ip)) for ip in san.get_values_for_type(x509.IPAddress)}
        extra_types = any(not isinstance(n, (x509.DNSName, x509.IPAddress)) for n in san)
    except x509.ExtensionNotFound:
        found, extra_types = set(), False
    if extra_types or found != names:
        msg = "CA returned a certificate whose SANs differ from the order"
        raise CAError(msg)

    if validity_window is not None and (
        leaf.not_valid_before_utc != validity_window[0].replace(microsecond=0)
        or leaf.not_valid_after_utc != validity_window[1].replace(microsecond=0)
    ):
        msg = "CA returned a certificate whose validity differs from the requested period"
        raise CAError(msg)

    now = datetime.now(UTC)
    if leaf.not_valid_after_utc <= now:
        msg = "CA returned an already expired certificate"
        raise CAError(msg)
    if leaf.not_valid_before_utc > now + timedelta(seconds=CLOCK_SKEW_SECONDS):
        msg = "CA returned a certificate that is not yet valid"
        raise CAError(msg)

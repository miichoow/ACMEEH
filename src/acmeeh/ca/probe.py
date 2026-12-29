"""Check that a CA backend can sign, with a throwaway key and CSR."""

from __future__ import annotations

from typing import TYPE_CHECKING

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from acmeeh.ca.base import CAError
from acmeeh.ca.verify import verify_issued_certificate

if TYPE_CHECKING:
    from acmeeh.ca.base import CABackend, IssuedCertificate
    from acmeeh.config.settings import CAProfileSettings

PROBE_HOSTNAME = "test.acmeeh.internal"
PROBE_VALIDITY_DAYS = 1


def sign_probe_certificate(backend: CABackend, profile: CAProfileSettings) -> IssuedCertificate:
    """Have *backend* sign a one-day certificate for a name nobody uses.

    *profile* is the one that orders get by default, so that the CA is asked for
    the same kind of certificate.

    The private key is discarded, so the certificate cannot be used.  It is a
    real certificate for the CA though, and ACMEEH keeps no record of it.

    Raises whatever the backend raises, or :class:`CAError` when the certificate
    is not one that an order would accept.
    """
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, PROBE_HOSTNAME)]))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(PROBE_HOSTNAME)]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    issued = backend.sign(csr, profile=profile, validity_days=PROBE_VALIDITY_DAYS)
    # As for an order: a CA that answers with another certificate does not work.
    try:
        verify_issued_certificate(csr, {("dns", PROBE_HOSTNAME)}, issued)
    except CAError as exc:
        # The CA did issue it: without its serial number nobody could revoke it.
        msg = f"{exc.detail} (serial number {issued.serial_number})"
        raise CAError(msg) from exc
    return issued

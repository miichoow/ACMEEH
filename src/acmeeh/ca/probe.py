"""Check that a CA backend can sign, with a throwaway key and CSR."""

from __future__ import annotations

from typing import TYPE_CHECKING

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from acmeeh.config.settings import _DEFAULT_PROFILE

if TYPE_CHECKING:
    from acmeeh.ca.base import CABackend, IssuedCertificate

PROBE_HOSTNAME = "test.acmeeh.internal"
PROBE_VALIDITY_DAYS = 1


def sign_probe_certificate(backend: CABackend) -> IssuedCertificate:
    """Have *backend* sign a one-day certificate for a name nobody uses.

    The private key is discarded, so the certificate cannot be used.  It is a
    real certificate for the CA though, and ACMEEH keeps no record of it.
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
    return backend.sign(csr, profile=_DEFAULT_PROFILE, validity_days=PROBE_VALIDITY_DAYS)

"""Certificates that a mocked CA backend can return."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from acmeeh.ca.base import IssuedCertificate


def issue_for(csr, *, name=None, key=None, not_before=None, days=1) -> IssuedCertificate:
    """Sign *csr* with a throwaway CA key, or something else than what it asks for."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    not_before = not_before or datetime.now(UTC) - timedelta(minutes=1)
    names = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    cert = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")]))
        .public_key(key or csr.public_key())
        .serial_number(0xABC)
        .not_valid_before(not_before)
        .not_valid_after(not_before + timedelta(days=days))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name)]) if name else names, critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    return IssuedCertificate(
        cert.public_bytes(serialization.Encoding.PEM).decode(),
        cert.not_valid_before_utc,
        cert.not_valid_after_utc,
        "abc",
        "ff",
    )

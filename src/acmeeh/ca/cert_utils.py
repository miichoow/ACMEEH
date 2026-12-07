"""Shared certificate-building helpers for CA backends.

Provides key-usage and extended-key-usage mappings used by both the
internal and HSM backends, and the per-key-type signing rules shared by
certificate and CRL signing.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed448, ed25519, mldsa
from cryptography.x509.oid import ExtendedKeyUsageOID

from acmeeh.ca.base import CAError

if TYPE_CHECKING:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.types import (
        PrivateKeyTypes,
        PublicKeyTypes,
    )

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Signing rules per key type
# ---------------------------------------------------------------------------

# Algorithms that hash the message themselves. cryptography requires
# ``algorithm=None`` when signing with these keys, and the configured
# ``hash_algorithm`` does not apply.
_SELF_HASHING_PRIVATE_KEYS = (
    ed25519.Ed25519PrivateKey,
    ed448.Ed448PrivateKey,
    mldsa.MLDSA44PrivateKey,
    mldsa.MLDSA65PrivateKey,
    mldsa.MLDSA87PrivateKey,
)

# Keys that can only sign. RFC 8410 (EdDSA) and RFC 9881 (ML-DSA) forbid
# the encryption and key-agreement key usages in their certificates.
_SIGNATURE_ONLY_PUBLIC_KEYS = (
    ed25519.Ed25519PublicKey,
    ed448.Ed448PublicKey,
    mldsa.MLDSA44PublicKey,
    mldsa.MLDSA65PublicKey,
    mldsa.MLDSA87PublicKey,
)

_ENCRYPTION_KEY_USAGES = frozenset(
    {
        "key_encipherment",
        "data_encipherment",
        "key_agreement",
        "encipher_only",
        "decipher_only",
    },
)


def signing_hash(
    private_key: PrivateKeyTypes,
    configured: hashes.HashAlgorithm,
) -> hashes.HashAlgorithm | None:
    """Return the hash to pass to ``sign()`` for *private_key*.

    RSA and ECDSA keys use *configured*. Ed25519, Ed448 and ML-DSA keys
    return ``None``: they hash internally and reject a separate hash.
    """
    if isinstance(private_key, _SELF_HASHING_PRIVATE_KEYS):
        return None
    return configured


def key_usages_for(
    public_key: PublicKeyTypes,
    usages: tuple[str, ...],
) -> tuple[str, ...]:
    """Drop key usages that *public_key*'s algorithm cannot have.

    A profile is shared by every key type, and the default one sets
    ``key_encipherment`` for RSA. For signature-only keys (Ed25519, Ed448,
    ML-DSA) the encryption and key-agreement usages are removed so the
    certificate stays valid.
    """
    if not isinstance(public_key, _SIGNATURE_ONLY_PUBLIC_KEYS):
        return usages
    kept = tuple(u for u in usages if u not in _ENCRYPTION_KEY_USAGES)
    if kept != usages:
        log.debug(
            "Dropped key usages %s for a signature-only %s key",
            sorted(set(usages) - set(kept)),
            type(public_key).__name__,
        )
    return kept


# ---------------------------------------------------------------------------
# Key usage / EKU mappings
# ---------------------------------------------------------------------------

_KEY_USAGE_FIELDS = (
    "digital_signature",
    "content_commitment",
    "key_encipherment",
    "data_encipherment",
    "key_agreement",
    "key_cert_sign",
    "crl_sign",
    "encipher_only",
    "decipher_only",
)

_EKU_OIDS = {
    "server_auth": ExtendedKeyUsageOID.SERVER_AUTH,
    "client_auth": ExtendedKeyUsageOID.CLIENT_AUTH,
    "code_signing": ExtendedKeyUsageOID.CODE_SIGNING,
    "email_protection": ExtendedKeyUsageOID.EMAIL_PROTECTION,
    "time_stamping": ExtendedKeyUsageOID.TIME_STAMPING,
    "ocsp_signing": ExtendedKeyUsageOID.OCSP_SIGNING,
}


def build_key_usage(usages: tuple[str, ...]) -> x509.KeyUsage:
    """Build an :class:`x509.KeyUsage` extension from config strings."""
    usage_set = set(usages)
    ka = "key_agreement" in usage_set
    return x509.KeyUsage(
        digital_signature="digital_signature" in usage_set,
        content_commitment="content_commitment" in usage_set,
        key_encipherment="key_encipherment" in usage_set,
        data_encipherment="data_encipherment" in usage_set,
        key_agreement=ka,
        key_cert_sign="key_cert_sign" in usage_set,
        crl_sign="crl_sign" in usage_set,
        encipher_only="encipher_only" in usage_set if ka else False,
        decipher_only="decipher_only" in usage_set if ka else False,
    )


def build_eku(ekus: tuple[str, ...]) -> x509.ExtendedKeyUsage:
    """Build an :class:`x509.ExtendedKeyUsage` extension from config strings."""
    oids = []
    for name in ekus:
        oid = _EKU_OIDS.get(name)
        if oid is None:
            msg = f"Unknown extended key usage '{name}'; supported: {sorted(_EKU_OIDS)}"
            raise CAError(
                msg,
            )
        oids.append(oid)
    return x509.ExtendedKeyUsage(oids)

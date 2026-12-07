"""Post-quantum (ML-DSA) signing in the internal CA backend and CRL manager.

The internal CA can load an ML-DSA root or intermediate key and sign leaf
certificates and CRLs with it. ML-DSA (like Ed25519/Ed448) hashes the
message itself, so ``ca.internal.hash_algorithm`` and ``crl.hash_algorithm``
do not apply. Certificates for signature-only subject keys never carry the
encryption key usages that the default profile sets for RSA.
"""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, rsa
from cryptography.x509.oid import NameOID, SignatureAlgorithmOID
from tests.ca.test_internal import (
    _default_profile,
    _make_ca_settings,
    _make_internal_settings,
)

from acmeeh.ca.base import CAError
from acmeeh.ca.cert_utils import key_usages_for, signing_hash
from acmeeh.ca.crl import CRLManager
from acmeeh.ca.internal import InternalCABackend

ROOT_KEYS = {
    "ML-DSA-44": (mldsa.MLDSA44PrivateKey.generate, SignatureAlgorithmOID.ML_DSA_44),
    "ML-DSA-65": (mldsa.MLDSA65PrivateKey.generate, SignatureAlgorithmOID.ML_DSA_65),
    "ML-DSA-87": (mldsa.MLDSA87PrivateKey.generate, SignatureAlgorithmOID.ML_DSA_87),
    "Ed25519": (ed25519.Ed25519PrivateKey.generate, SignatureAlgorithmOID.ED25519),
}


def _self_signed_root(key) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test PQ Root")])
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, signing_hash(key, hashes.SHA256()))
    )


def _backend(tmp_path: Path, key, *, hash_algorithm: str = "sha256") -> InternalCABackend:
    root = _self_signed_root(key)
    cert_path = tmp_path / "root.pem"
    key_path = tmp_path / "root.key"
    cert_path.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    backend = InternalCABackend(
        _make_ca_settings(
            internal=_make_internal_settings(
                root_cert_path=str(cert_path),
                root_key_path=str(key_path),
                hash_algorithm=hash_algorithm,
            )
        )
    )
    backend.startup_check()
    return backend


def _csr(key, domain: str = "pq.example.com") -> x509.CertificateSigningRequest:
    algorithm = signing_hash(key, hashes.SHA256())
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), critical=False)
        .sign(key, algorithm)
    )


def _leaf(issued) -> x509.Certificate:
    return x509.load_pem_x509_certificates(issued.pem_chain.encode())[0]


# ---------------------------------------------------------------------------
# Helpers in cert_utils
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", list(ROOT_KEYS))
def test_signing_hash_is_none_for_self_hashing_keys(name):
    generate, _oid = ROOT_KEYS[name]
    assert signing_hash(generate(), hashes.SHA384()) is None


def test_signing_hash_keeps_configured_hash_for_rsa_and_ec():
    sha384 = hashes.SHA384()
    assert signing_hash(ec.generate_private_key(ec.SECP256R1()), sha384) is sha384
    assert signing_hash(rsa.generate_private_key(65537, 2048), sha384) is sha384


DEFAULT_USAGES = ("digital_signature", "key_encipherment")


def test_key_usages_unchanged_for_rsa_and_ec():
    rsa_pub = rsa.generate_private_key(65537, 2048).public_key()
    ec_pub = ec.generate_private_key(ec.SECP256R1()).public_key()
    assert key_usages_for(rsa_pub, DEFAULT_USAGES) == DEFAULT_USAGES
    assert key_usages_for(ec_pub, DEFAULT_USAGES) == DEFAULT_USAGES


@pytest.mark.parametrize("name", list(ROOT_KEYS))
def test_key_usages_drop_encryption_for_signature_only_keys(name):
    generate, _oid = ROOT_KEYS[name]
    usages = (
        "digital_signature",
        "content_commitment",
        "key_encipherment",
        "data_encipherment",
        "key_agreement",
        "encipher_only",
        "decipher_only",
    )
    assert key_usages_for(generate().public_key(), usages) == (
        "digital_signature",
        "content_commitment",
    )


# ---------------------------------------------------------------------------
# Internal CA with a post-quantum key
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", list(ROOT_KEYS))
def test_internal_ca_signs_with_self_hashing_root_key(tmp_path, name):
    generate, sig_oid = ROOT_KEYS[name]
    backend = _backend(tmp_path, generate())

    issued = backend.sign(
        _csr(ec.generate_private_key(ec.SECP256R1())),
        profile=_default_profile(),
        validity_days=30,
        serial_number=1001,
    )

    leaf = _leaf(issued)
    assert leaf.signature_algorithm_oid == sig_oid
    assert leaf.signature_hash_algorithm is None
    leaf.verify_directly_issued_by(backend.root_cert)
    # AKI of the leaf matches the root's SKI
    aki = leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    ski = backend.root_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    assert aki.key_identifier == ski.digest


def test_configured_hash_algorithm_is_ignored_for_mldsa_root(tmp_path):
    backend = _backend(tmp_path, mldsa.MLDSA65PrivateKey.generate(), hash_algorithm="sha512")
    issued = backend.sign(
        _csr(ec.generate_private_key(ec.SECP384R1())),
        profile=_default_profile(),
        validity_days=30,
    )
    assert _leaf(issued).signature_algorithm_oid == SignatureAlgorithmOID.ML_DSA_65


def test_fully_post_quantum_chain(tmp_path):
    """ML-DSA root signing an ML-DSA leaf: no classical algorithm anywhere."""
    backend = _backend(tmp_path, mldsa.MLDSA87PrivateKey.generate())
    leaf_key = mldsa.MLDSA65PrivateKey.generate()

    issued = backend.sign(_csr(leaf_key), profile=_default_profile(), validity_days=30)

    leaf = _leaf(issued)
    assert leaf.signature_algorithm_oid == SignatureAlgorithmOID.ML_DSA_87
    assert isinstance(leaf.public_key(), mldsa.MLDSA65PublicKey)
    leaf.verify_directly_issued_by(backend.root_cert)
    ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
    assert ku.digital_signature is True
    assert ku.key_encipherment is False  # dropped from the default profile


def test_rsa_root_still_uses_configured_hash(tmp_path):
    backend = _backend(tmp_path, rsa.generate_private_key(65537, 2048), hash_algorithm="sha384")
    issued = backend.sign(
        _csr(rsa.generate_private_key(65537, 2048)),
        profile=_default_profile(),
        validity_days=30,
    )
    leaf = _leaf(issued)
    assert leaf.signature_algorithm_oid == SignatureAlgorithmOID.RSA_WITH_SHA384
    # RSA leaf keeps key_encipherment
    assert leaf.extensions.get_extension_for_class(x509.KeyUsage).value.key_encipherment


def test_profile_with_only_encryption_usages_omits_key_usage(tmp_path):
    from acmeeh.config.settings import CAProfileSettings

    backend = _backend(tmp_path, mldsa.MLDSA65PrivateKey.generate())
    profile = CAProfileSettings(
        key_usages=("key_encipherment",),
        extended_key_usages=("server_auth",),
        validity_days=None,
        max_validity_days=None,
    )
    issued = backend.sign(
        _csr(mldsa.MLDSA44PrivateKey.generate()), profile=profile, validity_days=30
    )
    with pytest.raises(x509.ExtensionNotFound):
        _leaf(issued).extensions.get_extension_for_class(x509.KeyUsage)


def test_ct_precertificate_flow_with_mldsa_root(tmp_path):
    backend = _backend(tmp_path, mldsa.MLDSA65PrivateKey.generate())
    ct_submitter = MagicMock()
    ct_submitter.submit_precert.return_value = [{"fake": "sct"}]

    with patch("acmeeh.ca.internal.encode_sct_list", return_value=b"\x00\x00"):
        issued = backend.sign(
            _csr(ec.generate_private_key(ec.SECP256R1())),
            profile=_default_profile(),
            validity_days=30,
            ct_submitter=ct_submitter,
        )

    precert = x509.load_der_x509_certificate(ct_submitter.submit_precert.call_args.args[0])
    assert precert.signature_algorithm_oid == SignatureAlgorithmOID.ML_DSA_65
    precert.verify_directly_issued_by(backend.root_cert)
    leaf = _leaf(issued)
    leaf.verify_directly_issued_by(backend.root_cert)


def test_ct_without_scts_falls_back_with_mldsa_root(tmp_path):
    backend = _backend(tmp_path, mldsa.MLDSA65PrivateKey.generate())
    ct_submitter = MagicMock()
    ct_submitter.submit_precert.return_value = []

    issued = backend.sign(
        _csr(ec.generate_private_key(ec.SECP256R1())),
        profile=_default_profile(),
        validity_days=30,
        ct_submitter=ct_submitter,
    )
    _leaf(issued).verify_directly_issued_by(backend.root_cert)


def _der_tlv(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 0x80:
        length = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + value


def _openssl_default_mldsa65_pem() -> bytes:
    """PKCS#8 in the 'seed + expanded key' form OpenSSL 3.5 writes by default."""
    seed = mldsa.MLDSA65PrivateKey.generate().private_bytes_raw()
    both = _der_tlv(0x30, _der_tlv(0x04, seed) + _der_tlv(0x04, b"\x00" * 4032))
    algorithm = _der_tlv(0x30, bytes.fromhex("0609608648016503040312"))  # ML-DSA-65
    pkcs8 = _der_tlv(0x30, b"\x02\x01\x00" + algorithm + _der_tlv(0x04, both))
    b64 = base64.encodebytes(pkcs8).decode().replace("\n", "")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return (
        "-----BEGIN PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END PRIVATE KEY-----\n"
    ).encode()


def test_unreadable_mldsa_key_format_gets_a_conversion_hint(tmp_path):
    key = mldsa.MLDSA65PrivateKey.generate()
    (tmp_path / "root.pem").write_bytes(
        _self_signed_root(key).public_bytes(serialization.Encoding.PEM)
    )
    (tmp_path / "root.key").write_bytes(_openssl_default_mldsa65_pem())
    backend = InternalCABackend(
        _make_ca_settings(
            internal=_make_internal_settings(
                root_cert_path=str(tmp_path / "root.pem"),
                root_key_path=str(tmp_path / "root.key"),
            )
        )
    )
    with pytest.raises(CAError, match="ml-dsa.output_formats=seed-only"):
        backend.startup_check()


def test_unreadable_non_mldsa_key_gets_no_mldsa_hint(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    (tmp_path / "root.pem").write_bytes(
        _self_signed_root(key).public_bytes(serialization.Encoding.PEM)
    )
    (tmp_path / "root.key").write_bytes(
        b"-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----\n"
    )
    backend = InternalCABackend(
        _make_ca_settings(
            internal=_make_internal_settings(
                root_cert_path=str(tmp_path / "root.pem"),
                root_key_path=str(tmp_path / "root.key"),
            )
        )
    )
    with pytest.raises(CAError) as exc_info:
        backend.startup_check()
    assert "ML-DSA" not in str(exc_info.value)


# ---------------------------------------------------------------------------
# CRL signed with a post-quantum key
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", list(ROOT_KEYS))
def test_crl_signed_with_self_hashing_root_key(name):
    generate, sig_oid = ROOT_KEYS[name]
    key = generate()
    root = _self_signed_root(key)
    revoked = MagicMock()
    revoked.serial_number = "abcdef"
    revoked.revoked_at = datetime.now(UTC)
    repo = MagicMock()
    repo.find_revoked.return_value = [revoked]
    settings = MagicMock()
    settings.rebuild_interval_seconds = 3600
    settings.next_update_seconds = 86400
    settings.hash_algorithm = "sha512"  # ignored for these keys

    der = CRLManager(root, key, repo, settings).get_crl()

    crl = x509.load_der_x509_crl(der)
    assert crl.signature_algorithm_oid == sig_oid
    assert crl.is_signature_valid(root.public_key())
    assert crl.get_revoked_certificate_by_serial_number(0xABCDEF) is not None

"""ML-DSA (FIPS 204) keys in certificate signing requests.

Covers the opt-in path for post-quantum CSR keys: the signature algorithm
names used by ``security.allowed_csr_signature_algorithms`` and CSR profiles,
the key-type labels used by ``authorized_keys``, the
``security.min_csr_mldsa_parameter_set`` floor, and issuance of a certificate
for an ML-DSA key by the internal CA.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.x509.oid import NameOID

from acmeeh.app.errors import BAD_CSR, AcmeProblem
from acmeeh.config.acmeeh_config import AcmeehConfig
from acmeeh.config.settings import build_settings
from acmeeh.services.certificate import CertificateService
from acmeeh.services.csr_validator import (
    _SIG_ALG_NAMES,
    MLDSA_SECURITY_CATEGORY,
    _get_key_size,
    _get_key_type_label,
    mldsa_parameter_set,
    validate_csr_against_profile,
)

SCHEMA_PATH = (
    Path(__file__).resolve().parent.parent.parent / "src" / "acmeeh" / "config" / "schema.json"
)

MLDSA_KEY_CLASSES = {
    "ML-DSA-44": mldsa.MLDSA44PrivateKey,
    "ML-DSA-65": mldsa.MLDSA65PrivateKey,
    "ML-DSA-87": mldsa.MLDSA87PrivateKey,
}

DEFAULT_ALLOWED_SIG_ALGS = (
    "SHA256withRSA",
    "SHA384withRSA",
    "SHA512withRSA",
    "SHA256withECDSA",
    "SHA384withECDSA",
    "SHA512withECDSA",
)


def _mldsa_csr(param_set: str, domain: str = "pq.example.com") -> x509.CertificateSigningRequest:
    key = MLDSA_KEY_CLASSES[param_set].generate()
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), critical=False)
        .sign(key, None)  # ML-DSA signs the message directly: no separate hash
    )


def _der(csr: x509.CertificateSigningRequest) -> bytes:
    return csr.public_bytes(serialization.Encoding.DER)


def _service(**kwargs) -> CertificateService:
    return CertificateService(
        certificate_repo=MagicMock(),
        order_repo=MagicMock(),
        ca_settings=MagicMock(),
        ca_backend=MagicMock(),
        db=MagicMock(),
        **kwargs,
    )


def _validate(svc: CertificateService, csr: x509.CertificateSigningRequest) -> None:
    """Run the finalize-time CSR checks, minus identifier and profile matching."""
    with (
        patch.object(svc, "_validate_csr_identifiers"),
        patch.object(svc, "_validate_csr_profile"),
    ):
        svc._parse_and_validate_csr(_der(csr), MagicMock(), uuid4(), uuid4())


# ---------------------------------------------------------------------------
# Names and labels
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("param_set", list(MLDSA_KEY_CLASSES))
def test_signature_algorithm_name(param_set):
    csr = _mldsa_csr(param_set)
    assert _SIG_ALG_NAMES[csr.signature_algorithm_oid.dotted_string] == param_set


@pytest.mark.parametrize("param_set", list(MLDSA_KEY_CLASSES))
def test_key_type_label_and_fixed_size(param_set):
    pub = _mldsa_csr(param_set).public_key()
    assert _get_key_type_label(pub) == param_set
    assert mldsa_parameter_set(pub) == param_set
    assert _get_key_size(pub) is None


def test_non_mldsa_key_has_no_parameter_set():
    assert mldsa_parameter_set(ec.generate_private_key(ec.SECP256R1()).public_key()) is None


def test_security_categories_are_ordered():
    assert (
        MLDSA_SECURITY_CATEGORY["ML-DSA-44"]
        < MLDSA_SECURITY_CATEGORY["ML-DSA-65"]
        < MLDSA_SECURITY_CATEGORY["ML-DSA-87"]
    )


# ---------------------------------------------------------------------------
# Finalize-time checks (CertificateService)
# ---------------------------------------------------------------------------


def test_mldsa_rejected_by_default_signature_policy():
    """ML-DSA stays opt-in: the default allowlist does not name it."""
    svc = _service(allowed_csr_signature_algorithms=DEFAULT_ALLOWED_SIG_ALGS)
    with pytest.raises(AcmeProblem) as exc_info:
        _validate(svc, _mldsa_csr("ML-DSA-65"))
    assert exc_info.value.error_type == BAD_CSR
    assert "'ML-DSA-65' is not allowed" in exc_info.value.detail


@pytest.mark.parametrize("param_set", list(MLDSA_KEY_CLASSES))
def test_mldsa_accepted_when_allowed(param_set):
    svc = _service(allowed_csr_signature_algorithms=(*DEFAULT_ALLOWED_SIG_ALGS, param_set))
    _validate(svc, _mldsa_csr(param_set))


def test_tampered_mldsa_csr_signature_is_rejected():
    der = bytearray(_der(_mldsa_csr("ML-DSA-65")))
    der[-10] ^= 0xFF  # inside the signature value
    svc = _service(allowed_csr_signature_algorithms=("ML-DSA-65",))
    with (
        patch.object(svc, "_validate_csr_identifiers"),
        patch.object(svc, "_validate_csr_profile"),
        pytest.raises(AcmeProblem, match="signature"),
    ):
        svc._parse_and_validate_csr(bytes(der), MagicMock(), uuid4(), uuid4())


@pytest.mark.parametrize(
    ("minimum", "param_set", "accepted"),
    [
        ("ML-DSA-44", "ML-DSA-44", True),
        ("ML-DSA-65", "ML-DSA-44", False),
        ("ML-DSA-65", "ML-DSA-65", True),
        ("ML-DSA-65", "ML-DSA-87", True),
        ("ML-DSA-87", "ML-DSA-65", False),
        ("ML-DSA-87", "ML-DSA-87", True),
    ],
)
def test_minimum_parameter_set(minimum, param_set, accepted):
    svc = _service(
        allowed_csr_signature_algorithms=tuple(MLDSA_KEY_CLASSES),
        min_csr_mldsa_parameter_set=minimum,
    )
    csr = _mldsa_csr(param_set)
    if accepted:
        _validate(svc, csr)
        svc._orders.transition_status.assert_not_called()
        return
    with pytest.raises(AcmeProblem) as exc_info:
        _validate(svc, csr)
    assert exc_info.value.error_type == BAD_CSR
    assert f"{param_set} key is below minimum parameter set {minimum}" in exc_info.value.detail
    # The order is failed, like for a weak RSA/EC key
    svc._orders.transition_status.assert_called_once()


def test_mldsa_floor_does_not_affect_ec_keys():
    svc = _service(min_csr_mldsa_parameter_set="ML-DSA-87")
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "a.example.com")]))
        .sign(key, hashes.SHA256())
    )
    svc._validate_csr_key_strength(csr, uuid4(), uuid4())


# ---------------------------------------------------------------------------
# CSR profiles
# ---------------------------------------------------------------------------


def test_profile_authorizes_mldsa_key_and_signature():
    validate_csr_against_profile(
        _mldsa_csr("ML-DSA-65"),
        {
            "authorized_keys": {"ML-DSA-65": 0, "EC.secp256r1": 256},
            "authorized_signature_algorithms": ["ML-DSA-65", "SHA256withECDSA"],
        },
    )


def test_profile_without_mldsa_rejects_it():
    with pytest.raises(AcmeProblem) as exc_info:
        validate_csr_against_profile(
            _mldsa_csr("ML-DSA-44"),
            {
                "authorized_keys": {"ML-DSA-65": 0, "ML-DSA-87": 0},
                "authorized_signature_algorithms": ["ML-DSA-65", "ML-DSA-87"],
            },
        )
    assert "Key type 'ML-DSA-44' is not authorized" in exc_info.value.detail
    assert "Signature algorithm 'ML-DSA-44' is not authorized" in exc_info.value.detail


def test_profile_key_reuse_check_handles_mldsa():
    csr = _mldsa_csr("ML-DSA-87")
    repo = MagicMock()
    repo.find_by_public_key_fingerprint.return_value = [MagicMock()]
    with pytest.raises(AcmeProblem, match="Key reuse is not permitted"):
        validate_csr_against_profile(csr, {"reuse_key": False}, certificate_repo=repo)
    (fingerprint,) = repo.find_by_public_key_fingerprint.call_args.args
    assert len(fingerprint) == 64  # SHA-256 hex of the ML-DSA SubjectPublicKeyInfo


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


def _security(extra: dict | None = None):
    data = {
        "server": {"external_url": "https://acme.example.com"},
        "database": {"database": "acmeeh", "user": "acmeeh"},
    }
    if extra is not None:
        data["security"] = extra
    return build_settings(data).security


def test_default_minimum_parameter_set():
    assert _security().min_csr_mldsa_parameter_set == "ML-DSA-44"


def test_schema_default_matches_settings_default():
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    prop = schema["properties"]["security"]["properties"]["min_csr_mldsa_parameter_set"]
    assert prop["default"] == _security().min_csr_mldsa_parameter_set
    assert prop["enum"] == list(MLDSA_SECURITY_CATEGORY)


def test_config_value_is_read():
    assert (
        _security({"min_csr_mldsa_parameter_set": "ML-DSA-87"}).min_csr_mldsa_parameter_set
        == "ML-DSA-87"
    )


def _write_config(tmp_path: Path, security: dict) -> str:
    cfg = tmp_path / "config.yaml"
    data = {
        "server": {"external_url": "https://acme.example.com"},
        "database": {"database": "acmeeh_test", "user": "testuser"},
        "ca": {"internal": {"root_cert_path": "/tmp/root.pem", "root_key_path": "/tmp/root.key"}},
        "security": security,
    }
    cfg.write_text(yaml.safe_dump(data), encoding="utf-8")
    return str(cfg)


def test_schema_accepts_valid_parameter_set(tmp_path):
    cfg = AcmeehConfig(
        config_file=_write_config(tmp_path, {"min_csr_mldsa_parameter_set": "ML-DSA-65"}),
        schema_file="bundled",
    )
    assert cfg.settings.security.min_csr_mldsa_parameter_set == "ML-DSA-65"


def test_schema_rejects_unknown_parameter_set(tmp_path):
    with pytest.raises(Exception, match="ML-DSA-99"):
        AcmeehConfig(
            config_file=_write_config(tmp_path, {"min_csr_mldsa_parameter_set": "ML-DSA-99"}),
            schema_file="bundled",
        )


# ---------------------------------------------------------------------------
# Issuance by the internal CA (classical issuer, post-quantum subject key)
# ---------------------------------------------------------------------------


def test_internal_ca_issues_certificate_for_mldsa_key(tmp_path):
    from tests.ca.test_internal import (  # noqa: PLC0415
        _default_profile,
        _make_ca_settings,
        _make_internal_settings,
    )

    from acmeeh.ca.internal import InternalCABackend  # noqa: PLC0415

    root_key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test EC Root")])
    now = datetime.now(UTC)
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), critical=False
        )
        .sign(root_key, hashes.SHA384())
    )
    cert_path = tmp_path / "root.pem"
    key_path = tmp_path / "root.key"
    cert_path.write_bytes(root_cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        root_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    backend = InternalCABackend(
        _make_ca_settings(
            internal=_make_internal_settings(
                root_cert_path=str(cert_path), root_key_path=str(key_path)
            )
        )
    )

    csr = _mldsa_csr("ML-DSA-65")
    issued = backend.sign(csr, profile=_default_profile(), validity_days=30, serial_number=4242)

    leaf = x509.load_pem_x509_certificates(issued.pem_chain.encode())[0]
    assert mldsa_parameter_set(leaf.public_key()) == "ML-DSA-65"
    assert leaf.public_key() == csr.public_key()
    leaf.verify_directly_issued_by(root_cert)

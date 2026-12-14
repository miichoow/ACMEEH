"""A CSR whose public key cannot be loaded is a bad CSR (BUG-091).

``cryptography`` parses the CSR structure eagerly but loads the public key lazily: a point
off the curve, an unsupported curve or an unknown key algorithm only fails when the key or
the signature is used.  Finalize must then make the order invalid with ``badCSR`` instead of
failing with HTTP 500 and leaving the order in PROCESSING.
"""

from __future__ import annotations

import base64
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID

from acmeeh.admin.service import AdminUserService
from acmeeh.app.errors import BAD_CSR, AcmeProblem
from acmeeh.core.types import OrderStatus
from acmeeh.services.certificate import CertificateService

# DER of the OID 1.2.840.10045.3.1.7 (P-256) and of an unknown curve with the same length
_P256_OID = bytes.fromhex("06082a8648ce3d030107")
_UNKNOWN_CURVE_OID = bytes.fromhex("06082a8648ce3d030163")
# DER of the OID 1.2.840.10045.2.1 (id-ecPublicKey) and of an unknown key algorithm
_EC_PUBLIC_KEY_OID = bytes.fromhex("06072a8648ce3d0201")
_UNKNOWN_KEY_OID = bytes.fromhex("06072a8648ce3d0263")


def _csr_der() -> tuple[bytes, ec.EllipticCurvePrivateKey]:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "a.example.com")]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("a.example.com")]), False)
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(Encoding.DER), key


def _off_curve() -> bytes:
    der, key = _csr_der()
    point = key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    at = der.index(point) + 40  # a byte of Y: the point is no longer on the curve
    return der[:at] + bytes([der[at] ^ 0xFF]) + der[at + 1 :]


def _replaced(old: bytes, new: bytes) -> bytes:
    der, _ = _csr_der()
    assert der.count(old) == 1
    return der.replace(old, new)


BROKEN_KEYS = {
    "off-curve point": _off_curve,
    "unknown curve": lambda: _replaced(_P256_OID, _UNKNOWN_CURVE_OID),
    "unknown key algorithm": lambda: _replaced(_EC_PUBLIC_KEY_OID, _UNKNOWN_KEY_OID),
}


def _service() -> CertificateService:
    return CertificateService(
        certificate_repo=MagicMock(),
        order_repo=MagicMock(),
        ca_settings=MagicMock(),
        ca_backend=MagicMock(),
        db=MagicMock(),
    )


@pytest.mark.parametrize("make_der", BROKEN_KEYS.values(), ids=BROKEN_KEYS.keys())
def test_the_structure_parses_but_the_key_does_not(make_der):
    """Precondition: the CSR itself loads, only its key fails (lazily)."""
    csr = x509.load_der_x509_csr(make_der())
    with pytest.raises(Exception):  # noqa: B017, PT011
        _ = csr.is_signature_valid


@pytest.mark.parametrize("make_der", BROKEN_KEYS.values(), ids=BROKEN_KEYS.keys())
def test_finalize_rejects_it_as_bad_csr_and_invalidates_the_order(make_der):
    svc = _service()
    order_id = uuid4()
    with pytest.raises(AcmeProblem) as exc_info:
        svc._parse_and_validate_csr(make_der(), MagicMock(), order_id, uuid4())
    assert exc_info.value.error_type == BAD_CSR
    args, kwargs = svc._orders.transition_status.call_args
    assert args[:3] == (order_id, OrderStatus.PROCESSING, OrderStatus.INVALID)
    assert kwargs["error"]["type"] == BAD_CSR


@pytest.mark.parametrize("make_der", BROKEN_KEYS.values(), ids=BROKEN_KEYS.keys())
def test_admin_dry_run_reports_400(make_der):
    profiles = MagicMock()
    profiles.find_by_id.return_value = MagicMock()
    svc = AdminUserService(MagicMock(), MagicMock(), MagicMock(), csr_profile_repo=profiles)
    with (
        patch("acmeeh.services.csr_validator.validate_csr_against_profile"),
        pytest.raises(AcmeProblem) as exc_info,
    ):
        svc.validate_csr(uuid4(), base64.b64encode(make_der()).decode())
    assert exc_info.value.status == 400
    assert "Cannot parse CSR" in exc_info.value.detail

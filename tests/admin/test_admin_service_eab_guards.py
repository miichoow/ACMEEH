"""Guard and failure paths of the EAB <-> identifier / CSR profile linkage in
``AdminUserService``, plus the CSR dry-run violation parsing."""

from __future__ import annotations

import base64
import logging
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from acmeeh.admin.service import AdminUserService
from acmeeh.app.errors import AcmeProblem
from acmeeh.config.settings import AdminApiSettings

EAB_ID = uuid4()
TARGET_ID = uuid4()


def _settings() -> AdminApiSettings:
    return AdminApiSettings(
        enabled=True,
        base_path="/api",
        token_secret="test-secret-for-tokens",
        token_expiry_seconds=3600,
        initial_admin_email="admin@example.com",
        password_length=20,
        default_page_size=50,
        max_page_size=1000,
    )


def _service(*, eab=True, allowlist=True, profiles=True, eab_found=True, target_found=True):
    eab_repo = allowlist_repo = profile_repo = None
    if eab:
        eab_repo = MagicMock()
        eab_repo.find_by_id.return_value = MagicMock() if eab_found else None
    if allowlist:
        allowlist_repo = MagicMock()
        allowlist_repo.find_by_id.return_value = MagicMock() if target_found else None
    if profiles:
        profile_repo = MagicMock()
        profile_repo.find_by_id.return_value = MagicMock() if target_found else None
    svc = AdminUserService(
        MagicMock(),
        MagicMock(),
        _settings(),
        eab_repo=eab_repo,
        allowlist_repo=allowlist_repo,
        csr_profile_repo=profile_repo,
    )
    return svc, eab_repo


# (method, takes target id, which "target" repo it needs)
_LINK_METHODS = [
    ("add_eab_identifier", True, "allowlist"),
    ("remove_eab_identifier", True, None),
    ("list_eab_identifiers", False, None),
    ("assign_eab_csr_profile", True, "profiles"),
    ("unassign_eab_csr_profile", True, "profiles"),
    ("get_eab_csr_profile", False, None),
]


def _call(svc, method, takes_target):
    args = (EAB_ID, TARGET_ID) if takes_target else (EAB_ID,)
    return getattr(svc, method)(*args)


def _problem(svc, method, takes_target) -> AcmeProblem:
    with pytest.raises(AcmeProblem) as exc_info:
        _call(svc, method, takes_target)
    return exc_info.value


@pytest.mark.parametrize(("method", "takes_target", "_repo"), _LINK_METHODS)
def test_eab_management_unavailable(method, takes_target, _repo):
    svc, _ = _service(eab=False)
    problem = _problem(svc, method, takes_target)
    assert problem.status == 503
    assert problem.detail == "EAB management is not available"


@pytest.mark.parametrize(("method", "takes_target", "_repo"), _LINK_METHODS)
def test_eab_credential_not_found(method, takes_target, _repo):
    svc, _ = _service(eab_found=False)
    problem = _problem(svc, method, takes_target)
    assert problem.status == 404
    assert problem.detail == "EAB credential not found"


@pytest.mark.parametrize(
    ("method", "repo", "detail"),
    [
        ("add_eab_identifier", "allowlist", "Allowlist management is not available"),
        ("assign_eab_csr_profile", "profiles", "CSR profile management is not available"),
        ("unassign_eab_csr_profile", "profiles", "CSR profile management is not available"),
    ],
)
def test_target_management_unavailable(method, repo, detail):
    svc, eab_repo = _service(**{repo: False})
    problem = _problem(svc, method, True)
    assert problem.status == 503
    assert problem.detail == detail
    eab_repo.add_identifier_association.assert_not_called()
    eab_repo.assign_csr_profile.assert_not_called()
    eab_repo.unassign_csr_profile.assert_not_called()


@pytest.mark.parametrize(
    ("method", "detail"),
    [
        ("add_eab_identifier", "Allowed identifier not found"),
        ("assign_eab_csr_profile", "CSR profile not found"),
        ("unassign_eab_csr_profile", "CSR profile not found"),
    ],
)
def test_target_not_found(method, detail):
    svc, _ = _service(target_found=False)
    problem = _problem(svc, method, True)
    assert problem.status == 404
    assert problem.detail == detail


@pytest.mark.parametrize(
    ("method", "propagate"),
    [
        ("add_eab_identifier", "propagate_identifier_add"),
        ("assign_eab_csr_profile", "propagate_csr_profile_assign"),
    ],
)
def test_failed_grant_propagation_is_logged_not_raised(method, propagate, caplog):
    svc, eab_repo = _service()
    getattr(eab_repo, propagate).side_effect = RuntimeError("db hiccup")
    with caplog.at_level(logging.WARNING, logger="acmeeh.admin.service"):
        _call(svc, method, True)
    assert "Failed to propagate EAB" in caplog.text


@pytest.mark.parametrize(
    ("method", "propagate"),
    [
        ("remove_eab_identifier", "propagate_identifier_remove"),
        ("unassign_eab_csr_profile", "propagate_csr_profile_unassign"),
    ],
)
def test_failed_revoke_propagation_is_raised(method, propagate):
    svc, eab_repo = _service()
    getattr(eab_repo, propagate).side_effect = RuntimeError("db hiccup")
    with pytest.raises(RuntimeError, match="db hiccup"):
        _call(svc, method, True)


def test_list_and_get_delegate_to_repository():
    svc, eab_repo = _service()
    eab_repo.find_identifiers_for_eab.return_value = ["ident"]
    eab_repo.find_csr_profile_for_eab.return_value = "profile"
    assert svc.list_eab_identifiers(EAB_ID) == ["ident"]
    assert svc.get_eab_csr_profile(EAB_ID) == "profile"


# ---------------------------------------------------------------------------
# CSR dry-run validation and DNS label validation
# ---------------------------------------------------------------------------


def _csr_b64() -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.org")]))
        .sign(key, hashes.SHA256())
    )
    return base64.b64encode(csr.public_bytes(Encoding.DER)).decode()


def test_validate_csr_lists_profile_violations_individually():
    """A violation containing ';' must not be split (OBS-007)."""
    svc, _ = _service()
    problem = AcmeProblem(
        "about:blank",
        "CSR profile violations: key too small; SAN not allowed",
        status=400,
        subproblems=[
            {"type": "about:blank", "detail": "key too small; use 2048"},
            {"type": "about:blank", "detail": "SAN not allowed"},
        ],
    )
    with patch("acmeeh.services.csr_validator.validate_csr_against_profile", side_effect=problem):
        result = svc.validate_csr(uuid4(), _csr_b64())
    assert result == {
        "valid": False,
        "violations": ["key too small; use 2048", "SAN not allowed"],
    }


def test_validate_csr_reports_other_problems_verbatim():
    svc, _ = _service()
    problem = AcmeProblem("about:blank", "something else", status=400)
    with patch("acmeeh.services.csr_validator.validate_csr_against_profile", side_effect=problem):
        result = svc.validate_csr(uuid4(), _csr_b64())
    assert result == {"valid": False, "violations": ["something else"]}


@pytest.mark.parametrize("value", ["example.org.", "*.example.org."])
def test_trailing_dot_is_normalised_away(value):
    assert AdminUserService._normalize_dns_value(value) == value[:-1]


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("a..example.org", "empty DNS label"),
        ("", "empty"),
        ("*.", "Invalid wildcard"),
        ("ok..-bad.example.org", "empty DNS label"),
        ("-bad.example.org", "must not start or end with a hyphen"),
        ("bad-.example.org", "must not start or end with a hyphen"),
        ("exa mple.org", "letters, digits and hyphens"),
        ("https://example.org/", "letters, digits and hyphens"),
        ("exa_mple.org", "letters, digits and hyphens"),
        ("a" * 64 + ".example.org", "exceeds 63"),
        (".".join(["a" * 60] * 5), "maximum is 253"),
        ("192.0.2.10", "IP address"),
        ("2001:db8::1", "IP address"),
        ("foo.*.example.org", "Invalid wildcard"),
        ("*.*.example.org", "Multi-level wildcard"),
    ],
)
def test_dns_value_validation_rejects(value, message):
    with pytest.raises(AcmeProblem, match=message) as exc_info:
        AdminUserService._normalize_dns_value(value)
    assert exc_info.value.status == 400


def test_dns_value_normalisation():
    assert AdminUserService._normalize_dns_value("  WWW.Example.ORG  ") == "www.example.org"
    assert AdminUserService._normalize_dns_value("*.Example.org") == "*.example.org"
    # internationalised names are stored in their A-label form
    assert AdminUserService._normalize_dns_value("bücher.example") == "xn--bcher-kva.example"


def test_create_allowed_identifier_stores_the_normalised_value():
    svc, _ = _service(eab=False, profiles=False)
    repo = svc._allowlist
    repo.find_by_type_value.return_value = None
    repo.create.side_effect = lambda ident: ident
    created = svc.create_allowed_identifier("dns", "  *.Example.ORG. ")
    assert created.identifier_value == "*.example.org"
    repo.find_by_type_value.assert_called_once_with("dns", "*.example.org")


def test_create_allowed_identifier_too_long_is_a_400_not_a_500():
    svc, _ = _service(eab=False, profiles=False)
    with pytest.raises(AcmeProblem) as exc_info:
        svc.create_allowed_identifier("dns", ".".join(["a" * 50] * 6))
    assert exc_info.value.status == 400
    svc._allowlist.create.assert_not_called()


def test_create_allowed_identifier_rejects_a_duplicate_after_normalisation():
    svc, _ = _service(eab=False, profiles=False)
    svc._allowlist.find_by_type_value.return_value = object()
    with pytest.raises(AcmeProblem) as exc_info:
        svc.create_allowed_identifier("dns", "Example.org.")
    assert exc_info.value.status == 409


def _csr_b64_for(key, sign_hash=None):
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.org")]))
        .sign(key, sign_hash or hashes.SHA256())
    )
    return base64.b64encode(csr.public_bytes(Encoding.DER)).decode()


def _security(**overrides):
    from types import SimpleNamespace

    values = dict(
        min_csr_rsa_key_size=2048,
        min_csr_ec_key_size=256,
        min_csr_mldsa_parameter_set="ML-DSA-44",
        allowed_csr_signature_algorithms=("SHA256withECDSA", "SHA256withRSA"),
    )
    values.update(overrides)
    return SimpleNamespace(**values)


def test_validate_csr_applies_the_global_policy_too():
    """The dry run reports what finalize would refuse before the profile (OBS-007)."""
    from cryptography.hazmat.primitives.asymmetric import rsa

    svc, _ = _service()
    svc._security = _security()
    key = rsa.generate_private_key(public_exponent=3, key_size=1024)
    with patch("acmeeh.services.csr_validator.validate_csr_against_profile"):
        result = svc.validate_csr(uuid4(), _csr_b64_for(key))
    assert result["valid"] is False
    assert any("exponent 3" in v for v in result["violations"])
    assert any("1024 bits is below minimum 2048" in v for v in result["violations"])


def test_validate_csr_global_and_profile_violations_are_combined():
    svc, _ = _service()
    svc._security = _security(allowed_csr_signature_algorithms=("SHA384withECDSA",))
    problem = AcmeProblem(
        "about:blank",
        "CSR profile violations: no",
        subproblems=[{"type": "about:blank", "detail": "no"}],
    )
    with patch("acmeeh.services.csr_validator.validate_csr_against_profile", side_effect=problem):
        result = svc.validate_csr(uuid4(), _csr_b64())
    assert result["violations"] == [
        "CSR signature algorithm 'SHA256withECDSA' is not allowed",
        "no",
    ]


def test_validate_csr_valid_with_global_policy():
    svc, _ = _service()
    svc._security = _security()
    with patch("acmeeh.services.csr_validator.validate_csr_against_profile"):
        assert svc.validate_csr(uuid4(), _csr_b64()) == {"valid": True, "violations": []}


def test_global_policy_ec_and_mldsa_checks():
    from cryptography.hazmat.primitives.asymmetric import mldsa

    from acmeeh.services.csr_validator import global_csr_policy_violations

    policy = dict(
        min_rsa_key_size=2048,
        min_ec_key_size=384,
        min_mldsa_parameter_set="ML-DSA-65",
        allowed_signature_algorithms=None,
    )
    ec_csr = x509.load_der_x509_csr(base64.b64decode(_csr_b64()))
    assert any(
        "EC key size 256 bits is below minimum 384" in v
        for v in global_csr_policy_violations(ec_csr, **policy)
    )

    key = mldsa.MLDSA44PrivateKey.generate()
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.org")]))
        .sign(key, None)
    )
    assert any(
        "ML-DSA-44 key is below minimum parameter set ML-DSA-65" in v
        for v in global_csr_policy_violations(csr, **policy)
    )

"""CertificateService must verify what the CA backend returns (and the CSR SAN types)."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from acmeeh.app.errors import BAD_CSR, AcmeProblem
from acmeeh.ca.base import CAError, IssuedCertificate
from acmeeh.core.types import IdentifierType, OrderStatus
from acmeeh.models.order import Identifier, Order
from acmeeh.services.certificate import CertificateService


def _key():
    return ec.generate_private_key(ec.SECP256R1())


def _csr(key, sans):
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    )
    builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    return builder.sign(key, hashes.SHA256())


def _csr_der(csr):
    return csr.public_bytes(serialization.Encoding.DER)


def _leaf(public_key, sans, *, not_before=None, not_after=None, signer=None):
    now = datetime.now(UTC)
    signer = signer or _key()
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ca")]))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or now - timedelta(minutes=1))
        .not_valid_after(not_after or now + timedelta(days=30))
    )
    if sans is not None:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    return builder.sign(signer, hashes.SHA256())


def _issued(cert):
    return IssuedCertificate(
        pem_chain=cert.public_bytes(serialization.Encoding.PEM).decode(),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        serial_number="aa",
        fingerprint="bb",
    )


def _order(identifiers=None, status=OrderStatus.PROCESSING):
    return Order(
        id=uuid4(),
        account_id=uuid4(),
        status=status,
        identifiers=identifiers or (Identifier(type=IdentifierType.DNS, value="example.com"),),
        identifiers_hash="h",
        expires=datetime.now(UTC) + timedelta(hours=1),
    )


def _service(backend=None):
    backend = backend or MagicMock()
    backend.deferred = False
    order_repo = MagicMock()
    cert_repo = MagicMock()
    cert_repo.next_serial.return_value = 1
    cert_repo._entity_to_row.return_value = {}
    ca_settings = MagicMock()
    ca_settings.profiles = {"default": MagicMock(validity_days=90, max_validity_days=None)}
    ca_settings.default_validity_days = 90
    ca_settings.max_validity_days = 825
    ca_settings.internal.serial_source = "random"
    svc = CertificateService(
        certificate_repo=cert_repo,
        order_repo=order_repo,
        ca_settings=ca_settings,
        ca_backend=backend,
        db=MagicMock(),
    )
    return svc, order_repo, backend


class TestVerifyIssuedCertificate:
    def _verify(self, csr, order, cert):
        svc, *_ = _service()
        svc._verify_issued_certificate(csr, order, _issued(cert))

    def test_valid_certificate_passes(self):
        key = _key()
        csr = _csr(
            key, [x509.DNSName("example.com"), x509.IPAddress(ipaddress.ip_address("10.0.0.1"))]
        )
        order = _order(
            (
                Identifier(type=IdentifierType.DNS, value="Example.com"),
                Identifier(type=IdentifierType.IP, value="10.0.0.1"),
            )
        )
        cert = _leaf(
            key.public_key(),
            [x509.DNSName("example.COM"), x509.IPAddress(ipaddress.ip_address("10.0.0.1"))],
        )
        self._verify(csr, order, cert)

    def test_unparseable_chain(self):
        svc, *_ = _service()
        bad = IssuedCertificate(
            pem_chain="not a pem",
            not_before=datetime.now(UTC),
            not_after=datetime.now(UTC),
            serial_number="a",
            fingerprint="b",
        )
        with pytest.raises(CAError, match="unparseable"):
            svc._verify_issued_certificate(
                _csr(_key(), [x509.DNSName("example.com")]), _order(), bad
            )

    def test_other_public_key_rejected(self):
        key = _key()
        csr = _csr(key, [x509.DNSName("example.com")])
        cert = _leaf(_key().public_key(), [x509.DNSName("example.com")])
        with pytest.raises(CAError, match="different public key"):
            self._verify(csr, _order(), cert)

    @pytest.mark.parametrize(
        "sans",
        [
            [x509.DNSName("example.com"), x509.DNSName("evil.example")],
            [x509.DNSName("other.example")],
            [x509.DNSName("example.com"), x509.RFC822Name("a@example.com")],
            None,
        ],
    )
    def test_san_mismatch_rejected(self, sans):
        key = _key()
        csr = _csr(key, [x509.DNSName("example.com")])
        cert = _leaf(key.public_key(), sans)
        with pytest.raises(CAError, match="SANs differ"):
            self._verify(csr, _order(), cert)

    def test_expired_rejected(self):
        key = _key()
        now = datetime.now(UTC)
        cert = _leaf(
            key.public_key(),
            [x509.DNSName("example.com")],
            not_before=now - timedelta(days=10),
            not_after=now - timedelta(days=1),
        )
        with pytest.raises(CAError, match="expired"):
            self._verify(_csr(key, [x509.DNSName("example.com")]), _order(), cert)

    def test_not_yet_valid_rejected_beyond_skew(self):
        key = _key()
        now = datetime.now(UTC)
        cert = _leaf(
            key.public_key(),
            [x509.DNSName("example.com")],
            not_before=now + timedelta(hours=1),
            not_after=now + timedelta(days=30),
        )
        with pytest.raises(CAError, match="not yet valid"):
            self._verify(_csr(key, [x509.DNSName("example.com")]), _order(), cert)

    def test_small_forward_skew_tolerated(self):
        key = _key()
        now = datetime.now(UTC)
        cert = _leaf(
            key.public_key(),
            [x509.DNSName("example.com")],
            not_before=now + timedelta(seconds=60),
            not_after=now + timedelta(days=30),
        )
        self._verify(_csr(key, [x509.DNSName("example.com")]), _order(), cert)


class TestFinalizeRejectsBadBackendOutput:
    def _finalize(self, make_cert):
        key = _key()
        csr = _csr(key, [x509.DNSName("example.com")])
        backend = MagicMock()
        backend.sign.return_value = _issued(make_cert(key))
        svc, order_repo, backend = _service(backend)
        order = _order(status=OrderStatus.READY)
        order_repo.find_by_id.return_value = order
        order_repo.transition_status.return_value = _order(status=OrderStatus.PROCESSING)
        result = svc.finalize_order(order.id, _csr_der(csr), order.account_id)
        return result, order_repo

    def test_foreign_key_invalidates_order(self):
        result, order_repo = self._finalize(
            lambda key: _leaf(_key().public_key(), [x509.DNSName("example.com")])
        )
        assert result is order_repo.find_by_id.return_value
        statuses = [c.args[2] for c in order_repo.transition_status.call_args_list]
        assert OrderStatus.INVALID in statuses

    def test_foreign_san_invalidates_order(self):
        _, order_repo = self._finalize(
            lambda key: _leaf(key.public_key(), [x509.DNSName("other.example")])
        )
        statuses = [c.args[2] for c in order_repo.transition_status.call_args_list]
        assert OrderStatus.INVALID in statuses


class TestUniqueViolation:
    def test_duplicate_serial_invalidates_order(self):
        key = _key()
        csr = _csr(key, [x509.DNSName("example.com")])
        backend = MagicMock()
        backend.sign.return_value = _issued(_leaf(key.public_key(), [x509.DNSName("example.com")]))
        svc, order_repo, backend = _service(backend)
        order = _order(status=OrderStatus.READY)
        order_repo.find_by_id.return_value = order
        order_repo.transition_status.return_value = _order(status=OrderStatus.PROCESSING)

        class UniqueViolation(Exception):
            pass

        uow = MagicMock()
        uow.__enter__.side_effect = UniqueViolation("duplicate key")
        with patch("acmeeh.services.certificate.UnitOfWork", return_value=uow):
            result = svc.finalize_order(order.id, _csr_der(csr), order.account_id)

        assert result is order
        last = order_repo.transition_status.call_args
        assert last.args[2] == OrderStatus.INVALID
        assert "duplicate" in last.kwargs["error"]["detail"]

    def test_other_database_errors_propagate(self):
        key = _key()
        csr = _csr(key, [x509.DNSName("example.com")])
        backend = MagicMock()
        backend.sign.return_value = _issued(_leaf(key.public_key(), [x509.DNSName("example.com")]))
        svc, order_repo, backend = _service(backend)
        order = _order(status=OrderStatus.READY)
        order_repo.find_by_id.return_value = order
        order_repo.transition_status.return_value = _order(status=OrderStatus.PROCESSING)
        uow = MagicMock()
        uow.__enter__.side_effect = RuntimeError("db down")
        with (
            patch("acmeeh.services.certificate.UnitOfWork", return_value=uow),
            pytest.raises(RuntimeError),
        ):
            svc.finalize_order(order.id, _csr_der(csr), order.account_id)

    def test_deferred_backend_returns_original_order(self):
        key = _key()
        csr = _csr(key, [x509.DNSName("example.com")])
        backend = MagicMock()
        backend.sign.return_value = _issued(_leaf(key.public_key(), [x509.DNSName("example.com")]))
        svc, order_repo, backend = _service(backend)
        backend.deferred = True
        order = _order(status=OrderStatus.PROCESSING)

        class UniqueViolation(Exception):
            pass

        uow = MagicMock()
        uow.__enter__.side_effect = UniqueViolation("dup")
        with patch("acmeeh.services.certificate.UnitOfWork", return_value=uow):
            result = svc._complete_signing(order, csr, MagicMock(), 90, 1, "pk", ["example.com"])
        assert result is order


class TestCsrSanTypes:
    @pytest.mark.parametrize(
        "extra",
        [
            x509.RFC822Name("a@example.com"),
            x509.UniformResourceIdentifier("https://evil.example/"),
            x509.RegisteredID(x509.ObjectIdentifier("1.2.3.4")),
        ],
    )
    def test_non_dns_san_rejected(self, extra):
        key = _key()
        csr = _csr(key, [x509.DNSName("example.com"), extra])
        svc, *_ = _service()
        with pytest.raises(AcmeProblem) as exc_info:
            svc._validate_csr_identifiers(csr, _order())
        assert exc_info.value.error_type == BAD_CSR
        assert "unsupported SAN types" in exc_info.value.detail


def _csr_with_cn(key, cn, sans):
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .sign(key, hashes.SHA256())
    )


class TestCsrCommonName:
    """RFC 8555 §7.4: the CSR commonName must be one of the order's identifiers."""

    def test_common_name_outside_order_rejected(self):
        csr = _csr_with_cn(_key(), "evil.example.org", [x509.DNSName("example.com")])
        svc, *_ = _service()
        with pytest.raises(AcmeProblem) as exc_info:
            svc._validate_csr_identifiers(csr, _order())
        assert exc_info.value.error_type == BAD_CSR
        assert "commonName 'evil.example.org'" in exc_info.value.detail

    def test_common_name_matching_identifier_in_other_case_accepted(self):
        csr = _csr_with_cn(_key(), "EXAMPLE.com", [x509.DNSName("example.com")])
        svc, *_ = _service()
        svc._validate_csr_identifiers(csr, _order())

    def test_common_name_ip_in_non_canonical_form_accepted(self):
        ident = Identifier(type=IdentifierType.IP, value="2001:db8::1")
        csr = _csr_with_cn(
            _key(),
            "2001:DB8:0:0:0:0:0:1",
            [x509.IPAddress(ipaddress.ip_address("2001:db8::1"))],
        )
        svc, *_ = _service()
        svc._validate_csr_identifiers(csr, _order(identifiers=(ident,)))

    def test_csr_without_common_name_accepted(self):
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([]))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.com")]), False)
            .sign(_key(), hashes.SHA256())
        )
        svc, *_ = _service()
        svc._validate_csr_identifiers(csr, _order())


class TestCsrKeyChecks:
    """RSA exponent and account-key reuse (BUG-007, OBS-002)."""

    @staticmethod
    def _svc(account=None):
        svc, order_repo, _ = _service()
        svc._accounts = MagicMock()
        svc._accounts.find_by_id.return_value = account
        return svc, order_repo

    @staticmethod
    def _jwk(key):
        nums = key.public_key().public_numbers()
        b64 = lambda n: (  # noqa: E731
            __import__("base64").urlsafe_b64encode(n.to_bytes(32, "big")).rstrip(b"=").decode()
        )
        return {"kty": "EC", "crv": "P-256", "x": b64(nums.x), "y": b64(nums.y)}

    def test_small_rsa_exponent_is_rejected(self):
        from cryptography.hazmat.primitives.asymmetric import rsa

        key = rsa.generate_private_key(public_exponent=3, key_size=2048)
        csr = _csr(key, [x509.DNSName("example.com")])
        svc, order_repo = self._svc()
        with pytest.raises(AcmeProblem) as exc_info:
            svc._validate_csr_key_strength(csr, uuid4(), uuid4())
        assert exc_info.value.error_type == BAD_CSR
        assert "exponent 3" in exc_info.value.detail
        assert order_repo.transition_status.call_args.args[2] == OrderStatus.INVALID

    def test_standard_rsa_exponent_is_accepted(self):
        from cryptography.hazmat.primitives.asymmetric import rsa

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        svc, _ = self._svc()
        svc._validate_csr_key_strength(_csr(key, [x509.DNSName("example.com")]), uuid4(), uuid4())

    def test_account_key_cannot_be_the_certificate_key(self):
        key = _key()
        account = MagicMock(jwk=self._jwk(key))
        svc, order_repo = self._svc(account)
        with pytest.raises(AcmeProblem) as exc_info:
            svc._validate_csr_key_strength(
                _csr(key, [x509.DNSName("example.com")]), uuid4(), uuid4()
            )
        assert "account key" in exc_info.value.detail
        assert order_repo.transition_status.called

    def test_a_different_key_is_fine(self):
        account = MagicMock(jwk=self._jwk(_key()))
        svc, _ = self._svc(account)
        svc._validate_csr_key_strength(
            _csr(_key(), [x509.DNSName("example.com")]), uuid4(), uuid4()
        )

    @pytest.mark.parametrize("account", [None, "broken"])
    def test_lookup_problems_never_block_issuance(self, account):
        svc, _ = self._svc(None if account is None else MagicMock(jwk={"kty": "nope"}))
        svc._validate_csr_key_strength(
            _csr(_key(), [x509.DNSName("example.com")]), uuid4(), uuid4()
        )

    def test_without_an_account_repository_the_check_is_skipped(self):
        svc, _ = self._svc()
        svc._accounts = None
        svc._validate_csr_key_strength(
            _csr(_key(), [x509.DNSName("example.com")]), uuid4(), uuid4()
        )


class TestCsrIdentifierMismatchEndsTheOrder:
    """A SAN mismatch must not leave the order ``processing`` forever (BUG-073)."""

    @pytest.mark.parametrize(
        "sans",
        [
            [x509.DNSName("example.com"), x509.DNSName("extra.example.com")],  # extra
            [x509.DNSName("other.example.com")],  # missing + extra
            [x509.DNSName("example.com"), x509.DNSName("example.com")],  # duplicate
            [x509.DNSName("example.com"), x509.RFC822Name("a@example.com")],  # unsupported type
        ],
    )
    def test_order_becomes_invalid(self, sans):
        svc, order_repo, _ = _service()
        order = _order()
        csr = _csr(_key(), sans)
        with pytest.raises(AcmeProblem) as exc_info:
            svc._parse_and_validate_csr(_csr_der(csr), order, order.id, order.account_id)
        assert exc_info.value.error_type == BAD_CSR
        order_repo.transition_status.assert_called_once()
        args, kwargs = order_repo.transition_status.call_args
        assert args == (order.id, OrderStatus.PROCESSING, OrderStatus.INVALID)
        assert kwargs["error"]["type"] == BAD_CSR
        assert kwargs["error"]["detail"] == exc_info.value.detail

    def test_matching_csr_leaves_the_order_alone(self):
        svc, order_repo, _ = _service()
        order = _order()
        csr = _csr(_key(), [x509.DNSName("example.com")])
        svc._parse_and_validate_csr(_csr_der(csr), order, order.id, order.account_id)
        order_repo.transition_status.assert_not_called()

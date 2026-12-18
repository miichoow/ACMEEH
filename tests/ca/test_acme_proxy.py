"""Tests for the ACME Proxy CA backend."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from acmeeh.ca.acme_proxy import AcmeProxyBackend, _is_retryable
from acmeeh.ca.base import CAError, IssuedCertificate
from acmeeh.config.settings import (
    AcmeProxySettings,
    CAInternalSettings,
    CAProfileSettings,
    CASettings,
    ExternalCASettings,
    HsmSettings,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _make_proxy_settings(**overrides) -> AcmeProxySettings:
    defaults = {
        "directory_url": "https://acme.upstream.example/directory",
        "email": "admin@example.com",
        "storage_path": "./test_storage",
        "challenge_type": "dns-01",
        "challenge_handler": "callback_dns",
        "challenge_handler_config": {
            "create_script": "/bin/true",
            "delete_script": "/bin/true",
        },
        "eab_kid": None,
        "eab_hmac_key": None,
        "proxy_url": None,
        "verify_ssl": True,
        "timeout_seconds": 300,
        "max_retries": 5,
        "order_ready_timeout": 30,
    }
    defaults.update(overrides)
    return AcmeProxySettings(**defaults)


def _make_ca_settings(proxy: AcmeProxySettings | None = None) -> CASettings:
    return CASettings(
        backend="acme_proxy",
        default_validity_days=90,
        max_validity_days=397,
        profiles={
            "default": CAProfileSettings(
                key_usages=("digital_signature",),
                extended_key_usages=("server_auth",),
                validity_days=None,
                max_validity_days=None,
            )
        },
        internal=CAInternalSettings(
            root_cert_path="",
            root_key_path="",
            chain_path=None,
            serial_source="database",
            hash_algorithm="sha256",
        ),
        external=ExternalCASettings(
            sign_url="",
            revoke_url="",
            auth_header="Authorization",
            auth_value="",
            ca_cert_path=None,
            client_cert_path=None,
            client_key_path=None,
            timeout_seconds=30,
            max_retries=0,
            retry_delay_seconds=1.0,
        ),
        acme_proxy=proxy or _make_proxy_settings(),
        hsm=HsmSettings(
            pkcs11_library="",
            token_label=None,
            slot_id=None,
            pin="",
            key_label=None,
            key_id=None,
            key_type="ec",
            hash_algorithm="sha256",
            issuer_cert_path="",
            chain_path=None,
            serial_source="database",
            login_required=True,
            session_pool_size=4,
            session_pool_timeout_seconds=30,
        ),
        circuit_breaker_failure_threshold=5,
        circuit_breaker_recovery_timeout=30.0,
        deferred_signing_timeout=600,
    )


def _make_test_csr(domains=None):
    """Create a real CSR with SAN for testing."""
    if domains is None:
        domains = ["example.com", "www.example.com"]
    key = ec.generate_private_key(ec.SECP256R1())
    builder = x509.CertificateSigningRequestBuilder()
    builder = builder.subject_name(
        x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, domains[0]),
            ]
        )
    )
    builder = builder.add_extension(
        x509.SubjectAlternativeName([x509.DNSName(d) for d in domains]),
        critical=False,
    )
    return builder.sign(key, hashes.SHA256())


def _make_self_signed_cert_pem(domains=None) -> str:
    """Create a self-signed cert PEM for testing parse logic."""
    if domains is None:
        domains = ["example.com"]
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, domains[0]),
        ]
    )
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now.replace(year=now.year + 1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(d) for d in domains]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


@pytest.fixture()
def ca_settings():
    return _make_ca_settings()


@pytest.fixture()
def profile():
    return CAProfileSettings(
        key_usages=("digital_signature",),
        extended_key_usages=("server_auth",),
        validity_days=None,
        max_validity_days=None,
    )


# ---------------------------------------------------------------------------
# Startup check tests
# ---------------------------------------------------------------------------


class TestStartupCheck:
    def test_missing_directory_url_raises(self):
        settings = _make_ca_settings(_make_proxy_settings(directory_url=""))
        backend = AcmeProxyBackend(settings)
        with pytest.raises(CAError, match="directory_url"):
            backend.startup_check()

    def test_missing_email_raises(self):
        settings = _make_ca_settings(_make_proxy_settings(email=""))
        backend = AcmeProxyBackend(settings)
        with pytest.raises(CAError, match="email"):
            backend.startup_check()

    def test_missing_challenge_handler_raises(self):
        settings = _make_ca_settings(_make_proxy_settings(challenge_handler=""))
        backend = AcmeProxyBackend(settings)
        with pytest.raises(CAError, match="challenge_handler"):
            backend.startup_check()

    @patch("acmeeh.ca.acme_proxy.load_upstream_handler")
    @patch("acmeeh.ca.acme_proxy.Path.mkdir")
    def test_acmeow_not_installed_raises(self, mock_mkdir, mock_handler):
        mock_handler.return_value = MagicMock()
        settings = _make_ca_settings()
        backend = AcmeProxyBackend(settings)

        with patch.dict("sys.modules", {"acmeow": None}):
            with patch("builtins.__import__", side_effect=ImportError("No module named 'acmeow'")):
                with pytest.raises(CAError, match="ACMEOW"):
                    backend.startup_check()

    @patch("acmeeh.ca.acme_proxy.load_upstream_handler")
    @patch("acmeeh.ca.acme_proxy.Path.mkdir")
    def test_successful_startup(self, mock_mkdir, mock_handler):
        mock_handler.return_value = MagicMock()
        mock_client = MagicMock()
        mock_acmeow = MagicMock()
        mock_acmeow.AcmeClient.return_value = mock_client

        settings = _make_ca_settings()
        backend = AcmeProxyBackend(settings)

        mock_acmeow_enums = MagicMock()
        with patch.dict("sys.modules", {"acmeow": mock_acmeow, "acmeow.enums": mock_acmeow_enums}):
            backend.startup_check()

        call_kwargs = mock_acmeow.AcmeClient.call_args[1]
        assert call_kwargs["server_url"] == "https://acme.upstream.example/directory"
        assert call_kwargs["email"] == "admin@example.com"
        assert call_kwargs["timeout"] == 300
        assert call_kwargs["retry_config"] is not None
        assert call_kwargs["order_ready_timeout"] == 30
        mock_client.create_account.assert_called_once_with()
        assert backend._client is mock_client

    @patch("acmeeh.ca.acme_proxy.load_upstream_handler")
    @patch("acmeeh.ca.acme_proxy.Path.mkdir")
    def test_startup_passes_order_ready_timeout_to_client(self, mock_mkdir, mock_handler):
        mock_handler.return_value = MagicMock()
        mock_client = MagicMock()
        mock_acmeow = MagicMock()
        mock_acmeow.AcmeClient.return_value = mock_client

        proxy = _make_proxy_settings(order_ready_timeout=60)
        settings = _make_ca_settings(proxy)
        backend = AcmeProxyBackend(settings)

        mock_acmeow_enums = MagicMock()
        with patch.dict("sys.modules", {"acmeow": mock_acmeow, "acmeow.enums": mock_acmeow_enums}):
            backend.startup_check()

        call_kwargs = mock_acmeow.AcmeClient.call_args[1]
        assert call_kwargs["order_ready_timeout"] == 60

    @patch("acmeeh.ca.acme_proxy.load_upstream_handler")
    @patch("acmeeh.ca.acme_proxy.Path.mkdir")
    def test_startup_with_eab(self, mock_mkdir, mock_handler):
        mock_handler.return_value = MagicMock()
        mock_client = MagicMock()
        mock_acmeow = MagicMock()
        mock_acmeow.AcmeClient.return_value = mock_client

        proxy = _make_proxy_settings(eab_kid="kid123", eab_hmac_key="hmackey")
        settings = _make_ca_settings(proxy)
        backend = AcmeProxyBackend(settings)

        mock_acmeow_enums = MagicMock()
        with patch.dict("sys.modules", {"acmeow": mock_acmeow, "acmeow.enums": mock_acmeow_enums}):
            backend.startup_check()

        mock_client.set_external_account_binding.assert_called_once_with(
            kid="kid123",
            hmac_key="hmackey",
        )
        mock_client.create_account.assert_called_once_with()


def _startup_with_profiles(upstream_profile, advertised):
    """Run startup_check with a mocked client advertising *advertised*."""
    mock_client = MagicMock()
    mock_client.profiles = advertised
    mock_acmeow = MagicMock()
    mock_acmeow.AcmeClient.return_value = mock_client

    backend = AcmeProxyBackend(
        _make_ca_settings(_make_proxy_settings(upstream_profile=upstream_profile)),
    )
    with (
        patch("acmeeh.ca.acme_proxy.load_upstream_handler", return_value=MagicMock()),
        patch("acmeeh.ca.acme_proxy.Path.mkdir"),
        patch.dict("sys.modules", {"acmeow": mock_acmeow, "acmeow.enums": MagicMock()}),
    ):
        backend.startup_check()
    return backend, mock_client


class TestUpstreamProfile:
    def test_profile_offered_by_upstream(self):
        backend, client = _startup_with_profiles(
            "tlsserver",
            {"classic": "Classic", "tlsserver": "TLS server only"},
        )
        assert backend._client is client

    def test_no_profile_configured_skips_check(self):
        # A client without a usable ``profiles`` attribute (ACMEOW < 1.3)
        # is fine as long as no profile is configured.
        backend, client = _startup_with_profiles(None, None)
        assert backend._client is client

    def test_unknown_profile_raises(self):
        with pytest.raises(CAError, match="not offered.*available: classic, tlsserver"):
            _startup_with_profiles("shortlived", {"classic": "", "tlsserver": ""})

    def test_upstream_without_profiles_raises(self):
        with pytest.raises(CAError, match="advertises no certificate profiles"):
            _startup_with_profiles("tlsserver", {})

    def test_old_acmeow_raises(self):
        with pytest.raises(CAError, match=r"ACMEOW >= 1\.3\.0"):
            _startup_with_profiles("tlsserver", None)

    def test_failed_check_leaves_backend_uninitialised(self):
        mock_client = MagicMock()
        mock_client.profiles = {}
        mock_acmeow = MagicMock()
        mock_acmeow.AcmeClient.return_value = mock_client
        backend = AcmeProxyBackend(
            _make_ca_settings(_make_proxy_settings(upstream_profile="tlsserver")),
        )
        with (
            patch("acmeeh.ca.acme_proxy.load_upstream_handler", return_value=MagicMock()),
            patch("acmeeh.ca.acme_proxy.Path.mkdir"),
            patch.dict("sys.modules", {"acmeow": mock_acmeow, "acmeow.enums": MagicMock()}),
        ):
            with pytest.raises(CAError):
                backend.startup_check()
        assert backend._client is None

    def _signed_backend(self, upstream_profile):
        cert_pem = _make_self_signed_cert_pem(["example.com"])
        mock_client = MagicMock()
        mock_client.get_certificate.return_value = (cert_pem, None)
        backend = AcmeProxyBackend(
            _make_ca_settings(_make_proxy_settings(upstream_profile=upstream_profile)),
        )
        backend._client = mock_client
        backend._handler = MagicMock()
        backend._identifier_cls = MagicMock()
        backend._challenge_type = "dns-01"
        return backend, mock_client

    def test_sign_passes_profile_to_create_order(self, profile):
        backend, client = self._signed_backend("tlsserver")
        backend.sign(_make_test_csr(["example.com"]), profile=profile, validity_days=90)
        assert client.create_order.call_args.kwargs == {"profile": "tlsserver"}

    def test_sign_without_profile_omits_kwarg(self, profile):
        backend, client = self._signed_backend(None)
        backend.sign(_make_test_csr(["example.com"]), profile=profile, validity_days=90)
        assert client.create_order.call_args.kwargs == {}


class _FakeServerError(Exception):
    def __init__(self, status_code):
        super().__init__(f"HTTP {status_code}")
        self.status_code = status_code


class _FakeConfigError(Exception):
    pass


class _FakeNetworkError(Exception):
    pass


@pytest.fixture()
def fake_acmeow_exceptions():
    """Stand-in ``acmeow.exceptions`` so tests do not depend on ACMEOW."""
    module = MagicMock()
    module.AcmeServerError = _FakeServerError
    module.AcmeConfigurationError = _FakeConfigError
    module.AcmeAuthorizationError = type("AcmeAuthorizationError", (Exception,), {})
    with patch.dict("sys.modules", {"acmeow.exceptions": module}):
        yield module


class TestReplaces:
    OLD_PEM = "-----BEGIN CERTIFICATE-----\nOLD\n-----END CERTIFICATE-----\n"

    def _backend(self, *, supports_ari=True, create_order_side_effect=None):
        cert_pem = _make_self_signed_cert_pem(["example.com"])
        client = MagicMock()
        client.supports_ari = supports_ari
        client.get_certificate.return_value = (cert_pem, None)
        client.create_order.side_effect = create_order_side_effect
        backend = AcmeProxyBackend(_make_ca_settings())
        backend._client = client
        backend._handler = MagicMock()
        backend._identifier_cls = MagicMock()
        backend._challenge_type = "dns-01"
        return backend, client

    def _sign(self, backend, profile, replaces):
        return backend.sign(
            _make_test_csr(["example.com"]),
            profile=profile,
            validity_days=90,
            replaces=replaces,
        )

    def test_replaces_sent_when_upstream_supports_ari(self, profile):
        backend, client = self._backend()
        self._sign(backend, profile, self.OLD_PEM)
        assert client.create_order.call_args.kwargs == {"replaces": self.OLD_PEM}

    def test_replaces_not_sent_without_ari(self, profile):
        backend, client = self._backend(supports_ari=False)
        self._sign(backend, profile, self.OLD_PEM)
        assert client.create_order.call_args.kwargs == {}

    def test_replaces_not_sent_with_old_acmeow(self, profile):
        # ACMEOW < 1.3 has no supports_ari attribute at all.
        backend, client = self._backend()
        del client.supports_ari
        self._sign(backend, profile, self.OLD_PEM)
        assert client.create_order.call_args.kwargs == {}

    def test_no_replaces_for_new_issuance(self, profile):
        backend, client = self._backend()
        self._sign(backend, profile, None)
        assert client.create_order.call_args.kwargs == {}

    def test_replaces_combined_with_profile(self, profile):
        backend, client = self._backend()
        backend._proxy = _make_proxy_settings(upstream_profile="tlsserver")
        self._sign(backend, profile, self.OLD_PEM)
        assert client.create_order.call_args.kwargs == {
            "profile": "tlsserver",
            "replaces": self.OLD_PEM,
        }

    @pytest.mark.parametrize(
        "error",
        [_FakeServerError(409), _FakeServerError(400), _FakeConfigError("no AKI")],
    )
    def test_rejected_replaces_retries_without_it(self, profile, fake_acmeow_exceptions, error):
        backend, client = self._backend(create_order_side_effect=[error, None])
        result = self._sign(backend, profile, self.OLD_PEM)

        assert isinstance(result, IssuedCertificate)
        assert client.create_order.call_count == 2
        assert client.create_order.call_args_list[0].kwargs == {"replaces": self.OLD_PEM}
        assert client.create_order.call_args_list[1].kwargs == {}

    @pytest.mark.parametrize(
        "error",
        [_FakeServerError(429), _FakeServerError(503), _FakeNetworkError("down")],
    )
    def test_unrelated_errors_are_not_retried(self, profile, fake_acmeow_exceptions, error):
        backend, client = self._backend(create_order_side_effect=error)
        with pytest.raises(CAError, match="Upstream ACME error"):
            self._sign(backend, profile, self.OLD_PEM)
        assert client.create_order.call_count == 1

    def test_error_without_replaces_is_not_retried(self, profile, fake_acmeow_exceptions):
        backend, client = self._backend(create_order_side_effect=_FakeServerError(400))
        with pytest.raises(CAError):
            self._sign(backend, profile, None)
        assert client.create_order.call_count == 1


# ---------------------------------------------------------------------------
# Sign tests
# ---------------------------------------------------------------------------


class TestSign:
    def test_sign_without_init_raises(self, ca_settings, profile):
        backend = AcmeProxyBackend(ca_settings)
        csr = _make_test_csr()
        with pytest.raises(CAError, match="not initialised"):
            backend.sign(csr, profile=profile, validity_days=90)

    def test_sign_csr_without_san_raises(self, ca_settings, profile):
        backend = AcmeProxyBackend(ca_settings)
        backend._client = MagicMock()

        # Create CSR without SAN
        key = ec.generate_private_key(ec.SECP256R1())
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(
                x509.Name(
                    [
                        x509.NameAttribute(NameOID.COMMON_NAME, "example.com"),
                    ]
                )
            )
            .sign(key, hashes.SHA256())
        )

        with pytest.raises(CAError, match="no Subject Alternative Names"):
            backend.sign(csr, profile=profile, validity_days=90)

    def test_sign_success_flow(self, ca_settings, profile):
        cert_pem = _make_self_signed_cert_pem(["example.com", "www.example.com"])

        mock_client = MagicMock()
        mock_client.get_certificate.return_value = (cert_pem, None)

        backend = AcmeProxyBackend(ca_settings)
        backend._client = mock_client
        backend._handler = MagicMock()
        backend._identifier_cls = MagicMock()
        backend._challenge_type = "dns-01"

        csr = _make_test_csr(["example.com", "www.example.com"])
        result = backend.sign(csr, profile=profile, validity_days=90)

        assert isinstance(result, IssuedCertificate)
        assert result.pem_chain == cert_pem
        assert result.serial_number  # non-empty hex string
        assert result.fingerprint  # non-empty hex string
        assert result.not_before is not None
        assert result.not_after is not None

        mock_client.create_order.assert_called_once()
        mock_client.complete_challenges.assert_called_once()
        mock_client.finalize_order.assert_called_once()
        mock_client.get_certificate.assert_called_once()

    def test_sign_upstream_error_wrapped(self, ca_settings, profile):
        mock_client = MagicMock()
        mock_client.create_order.side_effect = RuntimeError("upstream broke")

        backend = AcmeProxyBackend(ca_settings)
        backend._client = mock_client
        backend._handler = MagicMock()
        backend._identifier_cls = MagicMock()
        backend._challenge_type = "dns-01"

        csr = _make_test_csr()
        with pytest.raises(CAError, match="Upstream ACME error"):
            backend.sign(csr, profile=profile, validity_days=90)

    def test_sign_passes_csr_der(self, ca_settings, profile):
        cert_pem = _make_self_signed_cert_pem()

        mock_client = MagicMock()
        mock_client.get_certificate.return_value = (cert_pem, None)

        backend = AcmeProxyBackend(ca_settings)
        backend._client = mock_client
        backend._handler = MagicMock()
        backend._identifier_cls = MagicMock()
        backend._challenge_type = "dns-01"

        csr = _make_test_csr(["example.com"])
        backend.sign(csr, profile=profile, validity_days=90)

        # Verify finalize_order was called with csr= keyword arg (DER bytes)
        call_kwargs = mock_client.finalize_order.call_args[1]
        assert "csr" in call_kwargs
        assert isinstance(call_kwargs["csr"], bytes)


# ---------------------------------------------------------------------------
# Revoke tests
# ---------------------------------------------------------------------------


class TestRevoke:
    def test_revoke_without_client_raises(self, ca_settings):
        backend = AcmeProxyBackend(ca_settings)
        with pytest.raises(CAError) as exc_info:
            backend.revoke(
                serial_number="abc123",
                certificate_pem=_make_self_signed_cert_pem(),
            )
        assert exc_info.value.retryable is True

    def test_upstream_first_flag(self, ca_settings):
        assert AcmeProxyBackend(ca_settings).revoke_upstream_first is True

    def test_revoke_already_revoked_upstream_is_success(self, ca_settings):
        mock_client = MagicMock()
        mock_client.revoke_certificate.side_effect = RuntimeError(
            "urn:ietf:params:acme:error:alreadyRevoked: Certificate already revoked"
        )
        backend = AcmeProxyBackend(ca_settings)
        backend._client = mock_client
        backend.revoke(
            serial_number="abc123",
            certificate_pem=_make_self_signed_cert_pem(),
        )

    def test_revoke_success(self, ca_settings):
        mock_client = MagicMock()
        backend = AcmeProxyBackend(ca_settings)
        backend._client = mock_client

        cert_pem = _make_self_signed_cert_pem()
        backend.revoke(
            serial_number="abc123",
            certificate_pem=cert_pem,
        )

        mock_client.revoke_certificate.assert_called_once()

    def test_revoke_upstream_error_raises_ca_error(self, ca_settings):
        mock_client = MagicMock()
        mock_client.revoke_certificate.side_effect = RuntimeError("upstream error")

        backend = AcmeProxyBackend(ca_settings)
        backend._client = mock_client

        cert_pem = _make_self_signed_cert_pem()
        with pytest.raises(CAError):
            backend.revoke(
                serial_number="abc123",
                certificate_pem=cert_pem,
            )


# ---------------------------------------------------------------------------
# Utility tests
# ---------------------------------------------------------------------------


class TestExtractIdentifiers:
    def test_extracts_dns_names(self):
        csr = _make_test_csr(["foo.com", "bar.com"])
        ids = AcmeProxyBackend._extract_identifiers(csr)
        assert ids == [("dns", "foo.com"), ("dns", "bar.com")]

    def test_empty_for_no_san(self):
        key = ec.generate_private_key(ec.SECP256R1())
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(
                x509.Name(
                    [
                        x509.NameAttribute(NameOID.COMMON_NAME, "example.com"),
                    ]
                )
            )
            .sign(key, hashes.SHA256())
        )
        ids = AcmeProxyBackend._extract_identifiers(csr)
        assert ids == []


class TestParseIssuedCert:
    def test_parses_cert_pem(self):
        cert_pem = _make_self_signed_cert_pem(["example.com"])
        result = AcmeProxyBackend._parse_issued_cert(cert_pem)

        assert isinstance(result, IssuedCertificate)
        assert result.pem_chain == cert_pem
        assert len(result.serial_number) > 0
        assert len(result.fingerprint) == 64  # SHA-256 hex
        assert result.not_before < result.not_after


class TestIsRetryable:
    def test_timeout_is_retryable(self):
        assert _is_retryable(TimeoutError("timed out")) is True

    def test_connection_error_is_retryable(self):
        assert _is_retryable(ConnectionError("refused")) is True

    def test_value_error_not_retryable(self):
        assert _is_retryable(ValueError("bad value")) is False

    def test_message_based_detection(self):
        assert _is_retryable(RuntimeError("server returned 503")) is True
        assert _is_retryable(RuntimeError("rate limited 429")) is True

    def test_acme_network_error_not_retryable(self):
        class AcmeNetworkError(Exception):
            pass

        assert _is_retryable(AcmeNetworkError("POST request failed after 6 attempts")) is False


class TestAccountRecovery:
    """The upstream forgot our account: register again and retry once (BUG-030)."""

    @staticmethod
    def _backend(ca_settings, client):
        backend = AcmeProxyBackend(ca_settings)
        backend._client = client
        backend._handler = MagicMock()
        backend._identifier_cls = MagicMock()
        backend._challenge_type = "dns-01"
        return backend

    def test_sign_recreates_the_account_and_retries(self, ca_settings, profile):
        cert_pem = _make_self_signed_cert_pem()
        client = MagicMock()
        client.get_certificate.return_value = (cert_pem, None)
        client.create_order.side_effect = [
            RuntimeError("urn:ietf:params:acme:error:accountDoesNotExist: no such account"),
            None,
        ]
        backend = self._backend(ca_settings, client)

        result = backend.sign(_make_test_csr(), profile=profile, validity_days=90)

        assert result.pem_chain == cert_pem
        client.create_account.assert_called_once()
        assert client.create_order.call_count == 2

    def test_stale_account_record_is_removed_before_registering(
        self, ca_settings, profile, tmp_path
    ):
        record = tmp_path / "account.json"
        record.write_text("{}")
        client = MagicMock()
        client.account._account_path = record
        client.get_certificate.return_value = (_make_self_signed_cert_pem(), None)
        seen = []
        client.create_account.side_effect = lambda: seen.append(record.exists())
        client.create_order.side_effect = [RuntimeError("accountDoesNotExist"), None]
        backend = self._backend(ca_settings, client)

        backend.sign(_make_test_csr(), profile=profile, validity_days=90)

        assert seen == [False]

    def test_forked_worker_opens_its_own_upstream_connection(self, ca_settings, profile):
        client = MagicMock()
        client.get_certificate.return_value = (_make_self_signed_cert_pem(), None)
        backend = self._backend(ca_settings, client)
        backend._client_pid = -1  # created by another process (the gunicorn master)
        backend._client_args = (MagicMock(), Path("/tmp/acme-proxy"))

        with patch.object(backend, "_init_acme_client") as init:
            backend.sign(_make_test_csr(), profile=profile, validity_days=90)
            backend.sign(_make_test_csr(), profile=profile, validity_days=90)

        init.assert_called_once_with(*backend._client_args)

    def test_same_process_keeps_its_client(self, ca_settings, profile):
        client = MagicMock()
        client.get_certificate.return_value = (_make_self_signed_cert_pem(), None)
        backend = self._backend(ca_settings, client)
        backend._client_pid = os.getpid()
        backend._client_args = (MagicMock(), Path("/tmp/acme-proxy"))

        with patch.object(backend, "_init_acme_client") as init:
            backend.sign(_make_test_csr(), profile=profile, validity_days=90)

        init.assert_not_called()

    def test_only_one_retry(self, ca_settings, profile):
        client = MagicMock()
        client.create_order.side_effect = RuntimeError("accountDoesNotExist")
        backend = self._backend(ca_settings, client)

        with pytest.raises(CAError):
            backend.sign(_make_test_csr(), profile=profile, validity_days=90)
        client.create_account.assert_called_once()
        assert client.create_order.call_count == 2

    def test_other_errors_do_not_trigger_registration(self, ca_settings, profile):
        client = MagicMock()
        client.create_order.side_effect = RuntimeError("rate limited")
        backend = self._backend(ca_settings, client)

        with pytest.raises(CAError):
            backend.sign(_make_test_csr(), profile=profile, validity_days=90)
        client.create_account.assert_not_called()

    def test_revoke_recreates_the_account_too(self, ca_settings):
        client = MagicMock()
        client.revoke_certificate.side_effect = [RuntimeError("accountDoesNotExist"), None]
        backend = self._backend(ca_settings, client)

        backend.revoke(serial_number="abc", certificate_pem=_make_self_signed_cert_pem())

        client.create_account.assert_called_once()
        assert client.revoke_certificate.call_count == 2


class TestTermsAgreed:
    """``terms_agreed`` is forwarded to ACMEOW >= 2.0 only when enabled."""

    @staticmethod
    def _startup(**overrides):
        mock_client = MagicMock()
        mock_acmeow = MagicMock()
        mock_acmeow.AcmeClient.return_value = mock_client
        backend = AcmeProxyBackend(_make_ca_settings(_make_proxy_settings(**overrides)))
        with (
            patch("acmeeh.ca.acme_proxy.load_upstream_handler", return_value=MagicMock()),
            patch("acmeeh.ca.acme_proxy.Path.mkdir"),
            patch.dict("sys.modules", {"acmeow": mock_acmeow, "acmeow.enums": MagicMock()}),
        ):
            backend.startup_check()
        return backend, mock_client

    def test_default_is_false(self):
        assert _make_proxy_settings().terms_agreed is False

    def test_enabled_registers_with_terms_agreed(self):
        _, client = self._startup(terms_agreed=True)
        client.create_account.assert_called_once_with(terms_agreed=True)

    def test_disabled_registers_without_argument(self):
        _, client = self._startup(terms_agreed=False)
        client.create_account.assert_called_once_with()

    def test_account_recovery_keeps_terms_agreed(self):
        backend, client = self._startup(terms_agreed=True)
        client.reset_mock()
        client.create_order.side_effect = [RuntimeError("accountDoesNotExist"), None]
        client.get_certificate.return_value = (_make_self_signed_cert_pem(), None)
        backend._handler = MagicMock()
        backend._identifier_cls = MagicMock()

        backend.sign(
            _make_test_csr(),
            profile=_make_ca_settings().profiles["default"],
            validity_days=90,
        )

        client.create_account.assert_called_once_with(terms_agreed=True)


class TestBoundedStartup:
    """An unreachable upstream directory fails startup quickly (BUG-049)."""

    def _start(self, proxy, acme_client):
        mock_acmeow = MagicMock()
        mock_acmeow.AcmeClient = acme_client
        backend = AcmeProxyBackend(_make_ca_settings(proxy))
        with (
            patch("acmeeh.ca.acme_proxy.load_upstream_handler", return_value=MagicMock()),
            patch("acmeeh.ca.acme_proxy.Path.mkdir"),
            patch.dict("sys.modules", {"acmeow": mock_acmeow, "acmeow.enums": MagicMock()}),
        ):
            backend.startup_check()
        return backend

    def test_hanging_directory_is_reported_after_the_deadline(self):
        import threading
        import time

        release = threading.Event()

        def hang(**kwargs):
            release.wait(10)
            return MagicMock()

        proxy = _make_proxy_settings(startup_timeout_seconds=1)
        start = time.monotonic()
        try:
            with pytest.raises(CAError, match="did not answer within 1s") as exc_info:
                self._start(proxy, hang)
        finally:
            release.set()
        assert time.monotonic() - start < 5
        assert exc_info.value.retryable is True

    def test_initialisation_error_is_wrapped(self):
        def boom(**kwargs):
            raise OSError("connection refused")

        with pytest.raises(CAError, match="Failed to initialise ACMEOW client.*refused"):
            self._start(_make_proxy_settings(), boom)

    def test_fast_startup_is_unchanged(self):
        client = MagicMock()
        client.profiles = {}
        backend = self._start(_make_proxy_settings(), lambda **kwargs: client)
        assert backend._client is client

    def test_disabled_tls_verification_is_logged(self, caplog):
        client = MagicMock()
        client.profiles = {}
        with caplog.at_level("WARNING"):
            self._start(_make_proxy_settings(verify_ssl=False), lambda **kwargs: client)
        assert "TLS verification of the upstream CA is DISABLED" in caplog.text

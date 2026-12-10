"""``--validate-only`` also checks the internal CA material offline (BUG-040)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from acmeeh.ca.base import CAError
from acmeeh.ca.internal import InternalCABackend
from acmeeh.cli.main import _validate_ca_offline
from acmeeh.config.settings import CAInternalSettings


def _write_ca(tmp_path, *, key_for_cert=None):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key((key_for_cert or key).public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "ca.pem"
    key_path = tmp_path / "ca.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _config(cert_path, key_path, backend="internal"):
    internal = CAInternalSettings(
        root_cert_path=str(cert_path),
        root_key_path=str(key_path),
        chain_path=None,
        serial_source="random",
        hash_algorithm="sha256",
    )
    ca = SimpleNamespace(backend=backend, internal=internal)
    return SimpleNamespace(settings=SimpleNamespace(ca=ca))


def test_matching_key_passes(tmp_path):
    cert, key = _write_ca(tmp_path)
    _validate_ca_offline(_config(cert, key))  # no exit


def test_mismatching_key_is_refused(tmp_path, capsys):
    cert, key = _write_ca(tmp_path, key_for_cert=ec.generate_private_key(ec.SECP256R1()))
    with pytest.raises(SystemExit) as exc_info:
        _validate_ca_offline(_config(cert, key))
    assert exc_info.value.code == 1
    assert "does not match" in capsys.readouterr().err


def test_missing_files_are_reported(tmp_path, capsys):
    with pytest.raises(SystemExit) as exc_info:
        _validate_ca_offline(_config(tmp_path / "nope.pem", tmp_path / "nope.key"))
    assert exc_info.value.code == 1
    assert "not found" in capsys.readouterr().err


def test_other_backends_are_not_checked_offline(tmp_path):
    _validate_ca_offline(_config(tmp_path / "x", tmp_path / "y", backend="external"))


def test_backend_refuses_to_start_with_a_mismatching_key(tmp_path):
    cert, key = _write_ca(tmp_path, key_for_cert=ec.generate_private_key(ec.SECP256R1()))
    backend = InternalCABackend(_config(cert, key).settings.ca)
    with pytest.raises(CAError, match="does not match"):
        backend.startup_check()
    # a later call must not treat the half-loaded material as valid
    with pytest.raises(CAError, match="does not match"):
        backend.startup_check()


def test_comparison_failure_is_not_fatal(tmp_path):
    cert, key = _write_ca(tmp_path)
    backend = InternalCABackend(_config(cert, key).settings.ca)
    backend._root_key = object()  # cannot yield a public key
    backend._root_cert = object()
    backend._check_key_matches_certificate()  # logged and ignored

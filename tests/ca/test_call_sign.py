"""Tests for call_sign(): passing ``replaces`` only to backends that accept it."""

from __future__ import annotations

from unittest.mock import MagicMock

from acmeeh.ca.base import CABackend, call_sign
from acmeeh.ca.circuit_breaker import CircuitBreakerCABackend

_RESULT = object()


class _LegacyBackend(CABackend):
    """A custom backend written before ``replaces`` existed."""

    def __init__(self):
        self.calls = []

    def sign(self, csr, *, profile, validity_days, serial_number=None, ct_submitter=None):
        self.calls.append(
            {"profile": profile, "validity_days": validity_days, "serial_number": serial_number}
        )
        return _RESULT

    def revoke(self, *, serial_number, certificate_pem, reason=None):
        pass


class _ModernBackend(_LegacyBackend):
    def sign(
        self, csr, *, profile, validity_days, serial_number=None, ct_submitter=None, replaces=None
    ):
        self.calls.append({"replaces": replaces})
        return _RESULT


class _KwargsBackend(_LegacyBackend):
    def sign(self, csr, **kwargs):
        self.calls.append(kwargs)
        return _RESULT


def test_legacy_backend_does_not_receive_replaces():
    backend = _LegacyBackend()
    result = call_sign(backend, "csr", profile="p", validity_days=90, replaces="PEM")
    assert result is _RESULT
    assert backend.calls == [{"profile": "p", "validity_days": 90, "serial_number": None}]


def test_backend_with_replaces_receives_it():
    backend = _ModernBackend()
    call_sign(backend, "csr", profile="p", validity_days=90, replaces="PEM")
    assert backend.calls == [{"replaces": "PEM"}]


def test_backend_with_var_kwargs_receives_it():
    backend = _KwargsBackend()
    call_sign(backend, "csr", profile="p", validity_days=90, replaces="PEM")
    assert backend.calls[0]["replaces"] == "PEM"


def test_none_replaces_is_never_passed():
    backend = _KwargsBackend()
    call_sign(backend, "csr", profile="p", validity_days=90, replaces=None)
    assert "replaces" not in backend.calls[0]


def test_circuit_breaker_forwards_replaces():
    inner = _ModernBackend()
    cb = CircuitBreakerCABackend(inner, MagicMock(), failure_threshold=5, recovery_timeout=30.0)
    cb.sign("csr", profile="p", validity_days=90, replaces="PEM")
    assert inner.calls == [{"replaces": "PEM"}]


def test_circuit_breaker_shields_legacy_backend():
    inner = _LegacyBackend()
    cb = CircuitBreakerCABackend(inner, MagicMock(), failure_threshold=5, recovery_timeout=30.0)
    assert cb.sign("csr", profile="p", validity_days=90, replaces="PEM") is _RESULT


def test_mock_backend_receives_replaces():
    backend = MagicMock()
    call_sign(backend, "csr", profile="p", validity_days=90, replaces="PEM")
    assert backend.sign.call_args.kwargs["replaces"] == "PEM"

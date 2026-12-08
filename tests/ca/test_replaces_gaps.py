"""Edge cases of the ARI ``replaces`` plumbing and signing-hash selection in the CA layer."""

from __future__ import annotations

import builtins
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes

from acmeeh.ca.acme_proxy import _is_replaces_rejection
from acmeeh.ca.base import _accepts_kwarg, call_sign
from acmeeh.ca.internal import InternalCABackend


class _UnintrospectableSign:
    """A callable whose signature cannot be read (like some C builtins)."""

    __signature__ = "not a signature"  # makes inspect.signature() raise TypeError

    def __init__(self):
        self.calls = []

    def __call__(self, csr, **kwargs):
        self.calls.append(kwargs)
        return "issued"


class _BackendWithOpaqueSign:
    def __init__(self):
        self.sign = _UnintrospectableSign()


class TestAcceptsKwarg:
    def test_unintrospectable_callable_is_assumed_not_to_accept(self):
        assert _accepts_kwarg(_UnintrospectableSign(), "replaces") is False

    def test_builtin_without_signature(self):
        with patch("acmeeh.ca.base.inspect.signature", side_effect=ValueError("no sig")):
            assert _accepts_kwarg(print, "replaces") is False

    def test_call_sign_drops_replaces_when_signature_is_unknown(self):
        backend = _BackendWithOpaqueSign()
        assert call_sign(backend, "csr", profile="p", validity_days=1, replaces="PEM") == "issued"
        assert "replaces" not in backend.sign.calls[0]


class TestIsReplacesRejectionWithoutAcmeow:
    def test_returns_false_when_acmeow_is_not_installed(self):
        real_import = builtins.__import__

        def fake_import(name, *args, **kwargs):
            if name == "acmeow.exceptions":
                raise ImportError(name)
            return real_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=fake_import):
            assert _is_replaces_rejection(ValueError("boom")) is False

    def test_unrelated_exception_is_not_a_rejection(self):
        assert _is_replaces_rejection(RuntimeError("boom")) is False


class TestInternalSigningHash:
    def test_configured_hash_used_before_root_key_is_loaded(self):
        backend = object.__new__(InternalCABackend)
        sha512 = hashes.SHA512()
        backend._root_key = None
        backend._hash_algorithm = sha512
        assert backend._signing_hash() is sha512

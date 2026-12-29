"""POST /ca/test-sign."""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import MagicMock, sentinel

import pytest

from acmeeh.ca.base import CAError, IssuedCertificate
from acmeeh.ca.circuit_breaker import CircuitBreakerCABackend

NOW = datetime(2026, 12, 1, tzinfo=UTC)
CONFIRM = {"confirm": True}


@pytest.fixture()
def ca(api):
    backend = MagicMock(deferred=False)
    backend.sign.return_value = IssuedCertificate("pem", NOW, NOW, "0abc", "ff")
    api.container.settings.ca = SimpleNamespace(
        backend="internal", profiles={"default": sentinel.default_profile}
    )
    api.container.ca_backend = CircuitBreakerCABackend(backend, MagicMock(), failure_threshold=1)
    return backend


def test_success(api, ca):
    resp = api.post("/ca/test-sign", json=CONFIRM)
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["backend"] == "internal"
    assert body["serial_number"] == "0abc"
    assert body["not_after"] == NOW.isoformat()
    assert body["duration_ms"] >= 0
    csr = ca.sign.call_args.args[0]
    assert "test.acmeeh.internal" in csr.subject.rfc4514_string()
    assert ca.sign.call_args.kwargs["validity_days"] == 1
    # The profile that orders get by default, not a built-in one.
    assert ca.sign.call_args.kwargs["profile"] is sentinel.default_profile
    (entry,) = api.audit_entries()
    assert entry.action == "ca_test_sign"
    assert entry.user_id == api.admin.id
    assert entry.details == {"backend": "internal", "success": True, "serial_number": "0abc"}


@pytest.mark.parametrize("step", ["startup_check", "sign"])
def test_failure_is_reported_audited_and_leaves_the_breaker_closed(api, ca, step):
    getattr(ca, step).side_effect = CAError("token not found", retryable=True)
    resp = api.post("/ca/test-sign", json=CONFIRM)
    assert resp.status_code == 502
    assert "token not found" in resp.get_json()["detail"]
    assert api.container.ca_backend.state == "closed"
    (entry,) = api.audit_entries()
    assert entry.details == {"backend": "internal", "success": False, "error": "token not found"}


def test_an_open_breaker_does_not_block_the_test_nor_close(api, ca):
    breaker = api.container.ca_backend
    breaker._on_failure(CAError("down", retryable=True))
    assert breaker.state == "open"
    assert api.post("/ca/test-sign", json=CONFIRM).status_code == 200
    assert breaker.state == "open"


@pytest.mark.parametrize("body", [None, {}, {"confirm": False}, {"confirm": 1}])
def test_confirmation_is_required(api, ca, body):
    assert api.post("/ca/test-sign", json=body or {}).status_code == 400
    ca.sign.assert_not_called()


def test_deferred_backend_is_refused(api, ca):
    ca.deferred = True
    assert api.post("/ca/test-sign", json=CONFIRM).status_code == 409
    ca.sign.assert_not_called()


def test_admins_only(api, ca):
    assert api.post("/ca/test-sign", json=CONFIRM, role="auditor").status_code == 403
    assert api.post("/ca/test-sign", json=CONFIRM, role=None).status_code == 401
    ca.sign.assert_not_called()


def test_a_failure_with_text_postgresql_refuses_is_still_audited(api, ca):
    # The external backend quotes the body of the CA's answer in its error.
    ca.sign.side_effect = CAError("HTTP 500: boom \x00 \udc80 end")
    resp = api.post("/ca/test-sign", json=CONFIRM)
    assert resp.status_code == 502
    (entry,) = api.audit_entries()
    assert entry.details["error"] == "HTTP 500: boom \ufffd \ufffd end"

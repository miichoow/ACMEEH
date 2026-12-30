"""POST /ca/circuit-breaker/reset."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from acmeeh.app.control import ControlWorker
from acmeeh.ca.base import CAError
from acmeeh.ca.circuit_breaker import CircuitBreakerCABackend

URL = "/ca/circuit-breaker/reset"


@pytest.fixture()
def breaker(api):
    raw = MagicMock()
    raw.revoke.side_effect = CAError("down", retryable=True)
    breaker = CircuitBreakerCABackend(raw, MagicMock(), failure_threshold=2)
    for _ in range(2):
        with pytest.raises(CAError):
            breaker.revoke(serial_number="1", certificate_pem="")
    assert breaker.state == "open"
    api.store = MagicMock()
    api.container.ca_backend = breaker
    api.container.control_worker = ControlWorker(api.store)
    api.container.control_worker.register("circuit_breaker_reset", breaker.reset)
    return breaker


def test_reset(api, breaker):
    resp = api.post(URL, json={"description": "CA is back"})
    assert resp.status_code == 200
    assert resp.get_json() == {"previous_state": "open", "state": "closed"}
    api.store.set.assert_called_once()
    (entry,) = api.audit_entries()
    assert entry.action == "reset_circuit_breaker"
    assert entry.details == {"previous_state": "open", "description": "CA is back"}


def test_the_failures_are_counted_from_zero(api, breaker):
    api.post(URL)
    with pytest.raises(CAError, match="down"):
        breaker.revoke(serial_number="1", certificate_pem="")
    assert breaker.state == "closed"


def test_without_a_circuit_breaker(api, breaker):
    api.container.ca_backend = MagicMock()
    assert api.post(URL).status_code == 503
    api.store.set.assert_not_called()


@pytest.mark.parametrize(("role", "status"), [("auditor", 403), (None, 401)])
def test_admins_only(api, breaker, role, status):
    assert api.post(URL, role=role).status_code == status
    assert breaker.state == "open"

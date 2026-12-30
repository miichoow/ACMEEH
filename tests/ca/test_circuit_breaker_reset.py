"""Reset of the circuit breaker while calls to the CA are in progress."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from acmeeh.ca.base import CAError
from acmeeh.ca.circuit_breaker import CircuitBreakerCABackend


def _revoke(breaker) -> None:
    with pytest.raises(CAError):
        breaker.revoke(serial_number="01", certificate_pem="")


@pytest.mark.parametrize("error", [CAError("down", retryable=True), OSError("down")])
def test_a_call_made_before_the_reset_does_not_open_the_circuit_again(error):
    """It may only time out long after the CA works again."""
    backend = MagicMock()
    breaker = CircuitBreakerCABackend(backend, MagicMock(), failure_threshold=1)

    def reset_then_fail(**kwargs):
        breaker.reset()
        raise error

    backend.revoke.side_effect = reset_then_fail
    _revoke(breaker)
    assert breaker.state == "closed"

    backend.revoke.side_effect = error
    _revoke(breaker)
    assert breaker.state == "open"

"""BUG-072: admin login lockouts are shared by every worker through the database."""

from __future__ import annotations

import time

import pytest

from acmeeh.admin.auth import LoginRateLimiter
from acmeeh.app.errors import AcmeProblem

pytestmark = pytest.mark.postgres


def _worker(pg, **kwargs) -> LoginRateLimiter:
    limiter = LoginRateLimiter(**kwargs)
    limiter.set_db(pg)
    return limiter


def test_lockout_set_by_one_worker_applies_to_the_others(pg):
    first = _worker(pg, max_attempts=3, window_seconds=60, lockout_seconds=60)
    second = _worker(pg, max_attempts=3, window_seconds=60, lockout_seconds=60)
    for _ in range(3):
        first.record_failure("admin|1.2.3.4")
    with pytest.raises(AcmeProblem) as exc:
        second.check("admin|1.2.3.4")
    assert exc.value.status == 429
    second.check("someone-else|1.2.3.4")  # another key is unaffected


def test_failures_spread_over_workers_add_up(pg):
    workers = [_worker(pg, max_attempts=4, window_seconds=60, lockout_seconds=60) for _ in range(4)]
    for worker in workers:
        worker.record_failure("admin|9.9.9.9")
    with pytest.raises(AcmeProblem):
        workers[0].check("admin|9.9.9.9")


def test_a_successful_login_clears_the_lockout_everywhere(pg):
    first = _worker(pg, max_attempts=2, window_seconds=60, lockout_seconds=60)
    second = _worker(pg, max_attempts=2, window_seconds=60, lockout_seconds=60)
    for _ in range(2):
        first.record_failure("admin|5.5.5.5")
    with pytest.raises(AcmeProblem):
        second.check("admin|5.5.5.5")
    second.record_success("admin|5.5.5.5")
    first.check("admin|5.5.5.5")


def test_the_lockout_expires(pg):
    limiter = _worker(pg, max_attempts=2, window_seconds=60, lockout_seconds=1)
    for _ in range(2):
        limiter.record_failure("admin|7.7.7.7")
    with pytest.raises(AcmeProblem):
        limiter.check("admin|7.7.7.7")
    time.sleep(1.3)
    limiter.check("admin|7.7.7.7")


def test_an_admin_lifts_the_lockout_for_every_worker(pg):
    first = _worker(pg, max_attempts=2, window_seconds=60, lockout_seconds=60)
    second = _worker(pg, max_attempts=2, window_seconds=60, lockout_seconds=60)
    for _ in range(2):
        first.record_failure("1.2.3.4:jdoe")
    ((key, remaining),) = second.list_lockouts()
    assert key == "1.2.3.4:jdoe"
    assert 0 < remaining <= 60
    assert second.clear_lockout(key) is True
    assert second.clear_lockout(key) is False
    assert first.list_lockouts() == []
    first.check(key)

"""Lifting a login lockout must not claim a success that did not happen."""

from __future__ import annotations

from uuid import uuid4

import psycopg
import pytest

from acmeeh.admin.auth import LoginRateLimiter

pytestmark = pytest.mark.postgres


class _ShortLockTimeout:
    """Run the statements of the limiter with a lock timeout, as a server may set."""

    def __init__(self, pg):
        self._pg = pg

    def fetch_all(self, *args, **kwargs):
        return self._pg.fetch_all(*args, **kwargs)

    def execute(self, sql, params=None):
        with self._pg.transaction() as conn:
            conn.execute("SET LOCAL lock_timeout = '200ms'")
            conn.execute(sql, params)


def _locked_out(pg):
    key = f"192.0.2.1:{uuid4().hex}"
    limiter = LoginRateLimiter(max_attempts=1)
    limiter.set_db(pg)
    limiter.record_failure(key)
    assert key in dict(limiter.list_lockouts())
    return limiter, key


def test_a_database_error_is_reported(pg):
    limiter, key = _locked_out(pg)
    limiter.set_db(_ShortLockTimeout(pg))
    with pg.transaction() as conn:
        conn.execute("SELECT 1 FROM admin.login_lockouts WHERE rate_key = %s FOR UPDATE", (key,))
        with pytest.raises(psycopg.errors.LockNotAvailable):
            limiter.clear_lockout(key)
    assert key in dict(limiter.list_lockouts())


def test_the_lockout_and_its_failures_are_removed(pg):
    limiter, key = _locked_out(pg)
    assert limiter.clear_lockout(key) is True
    assert key not in dict(limiter.list_lockouts())
    count = "SELECT count(*) FROM admin.login_failures WHERE rate_key = %s"
    assert pg.fetch_value(count, (key,)) == 0
    assert limiter.clear_lockout(key) is False


def test_a_successful_login_clears_the_memory_even_without_the_database(pg):
    key = f"192.0.2.1:{uuid4().hex}"
    limiter = LoginRateLimiter(max_attempts=2)
    limiter.record_failure(key)
    limiter.set_db(_ShortLockTimeout(None))  # every statement fails
    limiter.record_success(key)
    limiter.set_db(None)
    limiter.record_failure(key)
    limiter.check(key)

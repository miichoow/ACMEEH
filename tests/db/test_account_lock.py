"""Tests for the per-account advisory lock that serialises quota checks."""

from __future__ import annotations

from contextlib import contextmanager
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest

from acmeeh.app.errors import AcmeProblem
from acmeeh.db.init import LOCK_SCOPE_ORDER_QUOTA, AccountLockTimeout, account_lock
from acmeeh.services.quota_lock import account_quota_guard


def _db(try_results):
    """A db whose ``pg_try_advisory_lock`` answers *try_results* in order."""
    conn = MagicMock()
    answers = iter(try_results)

    def execute(sql, params=()):
        cur = MagicMock()
        cur.fetchone.return_value = (next(answers),) if "pg_try_advisory_lock" in sql else None
        return cur

    conn.execute.side_effect = execute
    db = MagicMock()

    @contextmanager
    def connection():
        yield conn

    db.connection = connection
    return db, conn


def _sql(conn):
    return [c.args[0] for c in conn.execute.call_args_list]


def test_lock_is_taken_and_released_on_the_same_connection():
    db, conn = _db([True])
    account = uuid4()
    with account_lock(db, LOCK_SCOPE_ORDER_QUOTA, account):
        assert _sql(conn) == ["SELECT pg_try_advisory_lock(%s, %s)"]
    assert _sql(conn)[-1] == "SELECT pg_advisory_unlock(%s, %s)"
    first, last = conn.execute.call_args_list[0], conn.execute.call_args_list[-1]
    assert first.args[1] == last.args[1]
    assert first.args[1][0] == LOCK_SCOPE_ORDER_QUOTA


def test_lock_is_released_when_the_body_raises():
    db, conn = _db([True])
    with pytest.raises(ValueError), account_lock(db, 1, uuid4()):
        raise ValueError
    assert _sql(conn)[-1] == "SELECT pg_advisory_unlock(%s, %s)"


def test_key_depends_on_the_account_only():
    a, b = uuid4(), uuid4()
    keys = []
    for account in (a, a, b):
        db, conn = _db([True])
        with account_lock(db, 1, account):
            pass
        keys.append(conn.execute.call_args_list[0].args[1])
    assert keys[0] == keys[1]
    assert keys[0] != keys[2]
    assert all(-(2**31) <= k[1] < 2**31 for k in keys)  # fits PostgreSQL int4


def test_busy_lock_is_polled_until_free():
    db, conn = _db([False, False, True])
    with patch("acmeeh.db.init.time.sleep") as sleep, account_lock(db, 1, uuid4()):
        pass
    assert sleep.call_count == 2
    assert _sql(conn).count("SELECT pg_try_advisory_lock(%s, %s)") == 3


def test_busy_lock_times_out_without_unlocking_what_it_never_took():
    db, conn = _db([False] * 1000)
    with patch("acmeeh.db.init.time.sleep"), pytest.raises(AccountLockTimeout):
        with account_lock(db, 1, uuid4(), timeout=0):
            pytest.fail("the body must not run")
    assert "SELECT pg_advisory_unlock(%s, %s)" not in _sql(conn)


@pytest.mark.parametrize("db", [None, object()])
def test_no_database_is_a_no_op(db):
    ran = []
    with account_lock(db, 1, uuid4()):
        ran.append(True)
    assert ran == [True]


def test_guard_turns_a_timeout_into_a_retryable_503():
    db, _ = _db([False] * 1000)
    with (
        patch("acmeeh.db.init.time.sleep"),
        patch("acmeeh.db.init.time.monotonic", side_effect=[0, 99]),
    ):
        with pytest.raises(AcmeProblem) as exc_info:
            with account_quota_guard(db, 1, uuid4()):
                pytest.fail("the body must not run")
    assert exc_info.value.status == 503
    assert exc_info.value.extra_headers["Retry-After"] == "5"


def test_guard_lets_other_errors_through():
    db, _ = _db([True])
    with pytest.raises(KeyError), account_quota_guard(db, 1, uuid4()):
        raise KeyError("x")

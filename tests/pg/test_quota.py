"""BUG-071: the quota count and the per-account lock, on a real server."""

from __future__ import annotations

import threading
import time
from datetime import timedelta

import pytest
from tests.pg.helpers import insert_account, insert_certificate, insert_order, now

from acmeeh.db.init import account_lock
from acmeeh.repositories.certificate import CertificateRepository

pytestmark = pytest.mark.postgres


def test_count_adds_stored_certificates_and_orders_being_signed(pg):
    account = insert_account(pg)
    since = now() - timedelta(days=1)
    insert_certificate(pg, account, not_after=now() + timedelta(days=30))
    insert_certificate(pg, account, not_after=now() + timedelta(days=30))
    insert_order(pg, account, "processing")
    assert CertificateRepository(pg).count_issued_or_in_progress(account, since) == 3


def test_count_ignores_old_certificates_other_accounts_and_other_order_states(pg):
    account, other = insert_account(pg), insert_account(pg)
    since = now() - timedelta(days=1)
    insert_certificate(
        pg,
        account,
        not_after=now() + timedelta(days=30),
        created_at=now() - timedelta(days=5),
    )
    insert_certificate(pg, other, not_after=now() + timedelta(days=30))
    insert_order(pg, other, "processing")
    for status in ("pending", "ready", "valid", "invalid"):
        insert_order(pg, account, status)
    assert CertificateRepository(pg).count_issued_or_in_progress(account, since) == 0


def test_account_lock_makes_check_then_insert_atomic(pg):
    """Without the lock, 8 threads that all see 'fewer than 3' would all insert."""
    pg.execute("DROP TABLE IF EXISTS pgtest_quota")
    pg.execute("CREATE TABLE pgtest_quota (n serial)")
    account = insert_account(pg)
    limit, threads = 3, 8
    barrier = threading.Barrier(threads)
    failures: list[BaseException] = []

    def worker() -> None:
        try:
            barrier.wait()
            with account_lock(pg, 4242, account):
                if pg.fetch_value("SELECT count(*) FROM pgtest_quota") < limit:
                    time.sleep(0.05)  # the window in which an unlocked caller would overshoot
                    pg.execute("INSERT INTO pgtest_quota DEFAULT VALUES")
        except BaseException as exc:  # noqa: BLE001
            failures.append(exc)

    try:
        pool = [threading.Thread(target=worker) for _ in range(threads)]
        for thread in pool:
            thread.start()
        for thread in pool:
            thread.join(30)
        assert failures == []
        assert pg.fetch_value("SELECT count(*) FROM pgtest_quota") == limit
    finally:
        pg.execute("DROP TABLE IF EXISTS pgtest_quota")


def test_account_lock_of_another_account_does_not_block(pg):
    first, second = insert_account(pg), insert_account(pg)
    with account_lock(pg, 4243, first), account_lock(pg, 4243, second, timeout=1):
        pass

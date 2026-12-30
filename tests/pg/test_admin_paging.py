"""Paging of the admin listings: every row appears once, also when creation dates are equal."""

from __future__ import annotations

from datetime import timedelta
from uuid import uuid4

import pytest
from tests.pg.helpers import insert_account, insert_certificate, now

from acmeeh.repositories.certificate import CertificateRepository
from acmeeh.repositories.notification import NotificationRepository

pytestmark = pytest.mark.postgres


def _pages(fetch, total: int) -> list:
    """Return the IDs of all the pages of two rows."""
    return [row.id for offset in range(0, total, 2) for row in fetch(2, offset)]


def test_certificates_created_at_the_same_time(pg):
    account, at = insert_account(pg), now()
    ids = [
        insert_certificate(pg, account, not_after=at + timedelta(days=9), created_at=at)
        for _ in range(7)
    ]
    repo = CertificateRepository(pg)
    assert _pages(lambda n, o: repo.search({}, n, o), 7) == sorted(ids, reverse=True)


@pytest.mark.parametrize("status", [None, "failed"])
def test_notifications_created_at_the_same_time(pg, status):
    at = now()
    ids = [uuid4() for _ in range(7)]
    for notification_id in ids:
        pg.execute(
            "INSERT INTO notifications "
            "(id, notification_type, recipient, subject, body, status, created_at) "
            "VALUES (%s, 'expiration_warning', 'a@example.com', 's', 'b', 'failed', %s)",
            (notification_id, at),
        )
    repo = NotificationRepository(pg)
    found = _pages(lambda n, o: repo.find_all_paginated(status, n, o), 7)
    assert found == sorted(ids, reverse=True)

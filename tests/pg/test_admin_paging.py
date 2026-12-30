"""Paging of the admin listings: every row appears once, also when creation dates are equal."""

from __future__ import annotations

from datetime import timedelta
from uuid import uuid4

import pytest
from tests.pg.helpers import insert_account, insert_authorization, insert_certificate, now

from acmeeh.admin.models import EabCredential
from acmeeh.admin.repository import EabCredentialRepository
from acmeeh.core.types import AuthorizationStatus
from acmeeh.repositories.authorization import AuthorizationRepository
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


def test_authorizations_of_an_account(pg):
    account = insert_account(pg)
    insert_authorization(pg, insert_account(pg), "other.example")
    ids = [insert_authorization(pg, account, f"{n}.example") for n in range(4)]
    ids.append(insert_authorization(pg, account, "p.example", status="pending"))
    pg.execute("UPDATE authorizations SET created_at = %s", (now(),))
    repo = AuthorizationRepository(pg)

    def pages(status, total):
        return _pages(
            lambda n, o: repo.find_by_account_paginated(account, status, n, o),
            total,
        )

    assert pages(None, 5) == sorted(ids, reverse=True)
    assert pages(AuthorizationStatus.VALID, 5) == sorted(ids[:4], reverse=True)
    assert pages(AuthorizationStatus.PENDING, 5) == ids[4:]


def test_eab_credentials(pg):
    pg.execute("DELETE FROM admin.eab_credentials")
    repo = EabCredentialRepository(pg)
    labels = ["Team 100%", "team a", "other", "", "TEAM b"]
    ids = [
        repo.create(EabCredential(id=uuid4(), kid=f"kid-{n}", hmac_key="x", label=label)).id
        for n, label in enumerate(labels)
    ]
    pg.execute("UPDATE admin.eab_credentials SET created_at = %s", (now(),))
    pg.execute("UPDATE admin.eab_credentials SET revoked = true WHERE id = %s", (ids[2],))

    def found(**filters):
        return {c.id for c in repo.find_all_ordered(filters)}

    assert _pages(lambda n, o: repo.find_all_ordered({}, n, o), 5) == sorted(ids, reverse=True)
    assert [c.id for c in repo.find_all_ordered()] == sorted(ids, reverse=True)
    assert found(kid="kid-3") == {ids[3]}
    assert found(kid="KID-3") == set()
    assert found(label="Team") == {ids[0], ids[1], ids[4]}
    assert found(label="0%") == {ids[0]}
    assert found(revoked=True) == {ids[2]}
    assert found(revoked=False, label="other") == set()

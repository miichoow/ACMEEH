"""SQL fixed by earlier bugs: authorization reuse, expiry warnings, admin search, purge."""

from __future__ import annotations

from datetime import timedelta
from uuid import UUID

import pytest
from tests.pg.helpers import (
    insert_account,
    insert_authorization,
    insert_certificate,
    now,
)

from acmeeh.core.types import IdentifierType
from acmeeh.repositories.authorization import AuthorizationRepository
from acmeeh.repositories.certificate import CertificateRepository
from acmeeh.repositories.notification import NotificationRepository

pytestmark = pytest.mark.postgres

DNS = IdentifierType.DNS


# -- BUG-067 -------------------------------------------------------------------------------------


def test_plain_authorization_is_not_reused_for_the_wildcard(pg):
    account = insert_account(pg)
    insert_authorization(pg, account, "example.com", wildcard=False)
    repo = AuthorizationRepository(pg)
    assert repo.find_reusable(account, DNS, "example.com", wildcard=True) is None
    assert repo.find_reusable(account, DNS, "example.com", wildcard=False) is not None


def test_wildcard_authorization_also_proves_the_base_name(pg):
    account = insert_account(pg)
    insert_authorization(pg, account, "example.com", wildcard=True)
    repo = AuthorizationRepository(pg)
    assert repo.find_reusable(account, DNS, "example.com", wildcard=True) is not None
    assert repo.find_reusable(account, DNS, "example.com", wildcard=False) is not None


@pytest.mark.parametrize("status", ["pending", "invalid", "deactivated", "expired", "revoked"])
def test_only_valid_authorizations_are_reused(pg, status):
    account = insert_account(pg)
    insert_authorization(pg, account, "example.com", status=status)
    assert AuthorizationRepository(pg).find_reusable(account, DNS, "example.com") is None


def test_expired_and_foreign_authorizations_are_not_reused(pg):
    account, other = insert_account(pg), insert_account(pg)
    insert_authorization(pg, account, "old.example", expires=now() - timedelta(hours=1))
    insert_authorization(pg, other, "theirs.example")
    repo = AuthorizationRepository(pg)
    assert repo.find_reusable(account, DNS, "old.example") is None
    assert repo.find_reusable(account, DNS, "theirs.example") is None


# -- BUG-076 -------------------------------------------------------------------------------------


def test_expiry_warnings_skip_expired_and_revoked_certificates(pg):
    account = insert_account(pg)
    soon = insert_certificate(pg, account, not_after=now() + timedelta(days=3))
    insert_certificate(pg, account, not_after=now() - timedelta(days=300))  # long expired
    insert_certificate(
        pg, account, not_after=now() + timedelta(days=3), revoked_at=now()
    )  # revoked
    insert_certificate(pg, account, not_after=now() + timedelta(days=90))  # not soon
    found = CertificateRepository(pg).find_expiring(now() + timedelta(days=30))
    assert [c.id for c in found] == [soon]


# -- BUG-088 -------------------------------------------------------------------------------------


def test_certificate_search_takes_the_converted_filters(pg):
    """The admin route now hands over a UUID string and a datetime (not the raw query text)."""
    account, other = insert_account(pg), insert_account(pg)
    soon = insert_certificate(pg, account, not_after=now() + timedelta(days=3))
    insert_certificate(pg, account, not_after=now() + timedelta(days=90))
    insert_certificate(pg, other, not_after=now() + timedelta(days=3))
    found = CertificateRepository(pg).search(
        {"account_id": str(account), "expiring_before": now() + timedelta(days=30)}
    )
    assert [c.id for c in found] == [soon]


def test_certificate_search_with_a_filter_free_query_and_offset(pg):
    account = insert_account(pg)
    for days in (1, 2, 3):
        insert_certificate(pg, account, not_after=now() + timedelta(days=days))
    repo = CertificateRepository(pg)
    assert len(repo.search({}, limit=10, offset=0)) == 3
    assert len(repo.search({}, limit=10, offset=2)) == 1


def test_purge_keeps_recent_notifications_and_accepts_the_maximum_age(pg):
    old = pg.fetch_value(
        "INSERT INTO notifications (notification_type, recipient, subject, body, status, "
        "created_at) VALUES ('t', 'r', 's', 'b', 'sent', now() - interval '10 days') "
        "RETURNING id"
    )
    pg.execute(
        "INSERT INTO notifications (notification_type, recipient, subject, body, status) "
        "VALUES ('t', 'r', 's', 'b', 'sent')"
    )
    repo = NotificationRepository(pg)
    assert repo.purge_old(36_500) == 0  # the largest age the admin route accepts
    assert repo.purge_old(7) == 1
    assert pg.fetch_value("SELECT count(*) FROM notifications WHERE id = %s", (old,)) == 0
    assert isinstance(old, UUID)

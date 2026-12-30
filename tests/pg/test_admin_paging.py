"""Paging of the admin listings: every row appears once, also when creation dates are equal."""

from __future__ import annotations

from datetime import timedelta
from uuid import uuid4

import pytest
from tests.pg.helpers import insert_account, insert_authorization, insert_certificate, now

from acmeeh.admin.models import AdminUser, AllowedIdentifier, CsrProfile, EabCredential
from acmeeh.admin.repository import (
    AdminUserRepository,
    AllowedIdentifierRepository,
    CsrProfileRepository,
    EabCredentialRepository,
)
from acmeeh.core.types import AdminRole, AuthorizationStatus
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


def test_allowed_identifiers(pg):
    pg.execute("DELETE FROM admin.allowed_identifiers")
    pg.execute("DELETE FROM admin.eab_credentials")
    repo, eab_repo = AllowedIdentifierRepository(pg), EabCredentialRepository(pg)
    accounts = [insert_account(pg), insert_account(pg)]
    eab = eab_repo.create(EabCredential(id=uuid4(), kid="kid", hmac_key="x")).id
    entries = [("dns", "a.example"), ("dns", "Old.Example"), ("ip", "192.0.2.1"), ("dns", "b.test")]
    ids = [repo.create(AllowedIdentifier(uuid4(), kind, value)).id for kind, value in entries]
    pg.execute("UPDATE admin.allowed_identifiers SET created_at = %s", (now(),))
    for identifier_id in ids[:3]:
        for account in accounts:
            repo.add_account_association(identifier_id, account)
        pg.execute(
            "INSERT INTO admin.eab_allowed_identifiers "
            "(eab_credential_id, allowed_identifier_id) VALUES (%s, %s)",
            (eab, identifier_id),
        )

    def listing(limit, offset):
        # The accounts of an identifier must not count as rows of the page.
        rows = repo.find_all_with_accounts({}, limit, offset)
        assert all(sorted(a) == sorted(accounts) for i, a in rows if i.id != ids[3])
        return [identifier for identifier, _accounts in rows]

    def found(**filters):
        return {identifier.id for identifier, _accounts in repo.find_all_with_accounts(filters)}

    assert _pages(listing, 4) == sorted(ids, reverse=True)
    linked = sorted(ids[:3], reverse=True)
    assert _pages(lambda n, o: repo.find_by_account(accounts[0], n, o), 4) == linked
    assert _pages(lambda n, o: eab_repo.find_identifiers_for_eab(eab, n, o), 4) == linked
    assert len(repo.find_by_account(accounts[0])) == 3
    assert len(eab_repo.find_identifiers_for_eab(eab)) == 3
    assert found() == set(ids)
    assert found(type="ip") == {ids[2]}
    assert found(values=["old.example"]) == {ids[1]}
    assert found(type="ip", values=["a.example"]) == set()


def test_users_and_csr_profiles(pg):
    pg.execute("DELETE FROM admin.users")
    pg.execute("DELETE FROM admin.csr_profiles")
    users, profiles = AdminUserRepository(pg), CsrProfileRepository(pg)
    user_ids = [
        users.create(
            AdminUser(uuid4(), f"user{n}", "u@example.com", "x", AdminRole.AUDITOR, enabled=True)
        ).id
        for n in range(5)
    ]
    profile_ids = [profiles.create(CsrProfile(uuid4(), f"p{n}", {})).id for n in range(5)]
    pg.execute("UPDATE admin.users SET created_at = %s", (now(),))
    pg.execute("UPDATE admin.csr_profiles SET created_at = %s", (now(),))
    assert _pages(users.find_all_ordered, 5) == sorted(user_ids)
    assert _pages(profiles.find_all_ordered, 5) == sorted(profile_ids, reverse=True)
    assert len(users.find_all_ordered()) == len(profiles.find_all_ordered()) == 5

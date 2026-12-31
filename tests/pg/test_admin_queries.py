"""SQL behind the admin API inspection endpoints."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from uuid import uuid4

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from psycopg.types.json import Jsonb
from tests.pg.helpers import insert_account, insert_certificate, insert_order, now

from acmeeh.admin.models import AdminUser, AuditLogEntry, EabCredential
from acmeeh.admin.repository import AdminUserRepository, EabCredentialRepository
from acmeeh.admin.routes import _normalize_identifier
from acmeeh.admin.service import AdminUserService
from acmeeh.core.types import AdminRole
from acmeeh.repositories.account import AccountRepository
from acmeeh.repositories.certificate import CertificateRepository
from acmeeh.repositories.order import OrderRepository
from acmeeh.services.certificate import _extract_san_values

pytestmark = pytest.mark.postgres


def _order(pg, account, *names, status="pending", age=timedelta(0)):
    order_id = insert_order(pg, account, status)
    pg.execute(
        "UPDATE orders SET identifiers = %s, created_at = %s WHERE id = %s",
        (Jsonb([{"type": "dns", "value": n} for n in names]), now() - age, order_id),
    )
    return order_id


def test_order_search_filters(pg):
    first, second = insert_account(pg), insert_account(pg)
    old = _order(pg, first, "a.example", "b.example", status="invalid", age=timedelta(days=2))
    recent = _order(pg, first, "*.a.example", status="invalid")
    other = _order(pg, second, "a.example", status="valid", age=timedelta(hours=1))

    def ids(limit=50, offset=0, **filters):
        return [o.id for o in OrderRepository(pg).search(filters, limit, offset)]

    assert ids() == [recent, other, old]
    assert ids(status="invalid") == [recent, old]
    assert ids(account_id=second) == [other]
    assert ids(domain="a.example") == [other, old]
    assert ids(domain="b.example") == [old]
    assert ids(created_after=now() - timedelta(days=1)) == [recent, other]
    assert ids(created_before=now() - timedelta(days=1)) == [old]
    assert ids(status="invalid", domain="a.example") == [old]
    assert ids(limit=1, offset=1) == [other]


def test_counts_by_status_include_the_empty_ones(pg):
    account = insert_account(pg)
    insert_account(pg, "revoked")
    insert_order(pg, account, "invalid")
    insert_order(pg, account, "invalid")
    assert AccountRepository(pg).count_by_status() == {"valid": 1, "deactivated": 0, "revoked": 1}
    assert OrderRepository(pg).count_by_status() == {
        "pending": 0,
        "ready": 0,
        "processing": 0,
        "valid": 0,
        "invalid": 2,
    }


def test_certificate_summary(pg):
    repo = CertificateRepository(pg)
    assert set(repo.count_summary().values()) == {0}
    account = insert_account(pg)
    for days in (3, 20, 90, -5):
        insert_certificate(pg, account, not_after=now() + timedelta(days=days))
    for days in (3, -5):
        insert_certificate(pg, account, not_after=now() + timedelta(days=days), revoked_at=now())
    assert repo.count_summary() == {
        "total": 6,
        "active": 3,
        "revoked": 2,
        "expired": 1,
        "expiring_7_days": 1,
        "expiring_30_days": 2,
    }


def test_invalidate_tokens_moves_the_cutoff_and_nothing_else(pg):
    repo = AdminUserRepository(pg)
    name = f"user-{uuid4().hex}"
    user = repo.create(
        AdminUser(uuid4(), name, "u@example.com", "hash", AdminRole.AUDITOR, enabled=True)
    )
    try:
        before = repo.find_by_id(user.id)
        after = repo.invalidate_tokens(user.id)
        assert after.password_changed_at > before.password_changed_at
        assert (after.password_hash, after.enabled) == ("hash", True)
        assert repo.invalidate_tokens(uuid4()) is None
    finally:
        repo.delete(user.id)


def test_update_eab_label_is_stored_with_its_audit_entry(pg):
    repo = EabCredentialRepository(pg)
    cred = repo.create(EabCredential(id=uuid4(), kid=uuid4().hex, hmac_key="k", label="old"))
    entry = AuditLogEntry(id=uuid4(), action="update_eab_label")
    seen = []

    def build(old, new):
        seen.append((old.label, new.label))
        return entry

    updated, returned = repo.update_label(cred.id, "new", build)
    assert (updated.label, returned) == ("new", entry)
    assert seen == [("old", "new")]
    assert repo.find_by_id(cred.id) == updated
    assert pg.fetch_value("SELECT count(*) FROM admin.audit_log WHERE id = %s", (entry.id,)) == 1

    repo.revoke(cred.id)
    assert repo.update_label(cred.id, "later", build) is None
    assert repo.find_by_id(cred.id).label == "new"


def test_certificate_search_by_key_eab_and_issue_date(pg):
    kid = f"kid-{uuid4()}"
    credential = EabCredentialRepository(pg).create(
        EabCredential(id=uuid4(), kid=kid, hmac_key="x")
    )
    bound, other = insert_account(pg), insert_account(pg)
    pg.execute("UPDATE accounts SET eab_credential_id = %s WHERE id = %s", (credential.id, bound))
    expiry = now() + timedelta(days=30)
    old = insert_certificate(pg, bound, not_after=expiry, not_before=now() - timedelta(days=5))
    recent = insert_certificate(pg, other, not_after=expiry, not_before=now())
    pg.execute("UPDATE certificates SET public_key_fingerprint = %s WHERE id = %s", ("k", recent))

    def ids(**filters):
        return [c.id for c in CertificateRepository(pg).search(filters)]

    yesterday = now() - timedelta(days=1)
    assert ids(eab_kid=kid) == [old]
    assert ids(eab_kid="unknown") == []
    assert ids(public_key_fingerprint="k") == [recent]
    assert ids(public_key_fingerprint="other") == []
    assert ids(issued_before=yesterday) == [old]
    assert ids(issued_after=yesterday) == [recent]
    assert ids(eab_kid=kid, public_key_fingerprint="k") == []


@pytest.mark.parametrize("typed", ["MÜNCHEN.example.", "2001:DB8:0:0:0:0:0:1"])
def test_certificate_search_by_a_name_that_is_not_in_its_stored_form(pg, typed):
    names = [
        x509.DNSName("xn--mnchen-3ya.example"),
        x509.IPAddress(ip_address("2001:db8::1")),
    ]
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([]))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
    )
    cert = insert_certificate(pg, insert_account(pg), not_after=now() + timedelta(days=30))
    pg.execute(
        "UPDATE certificates SET san_values = %s WHERE id = %s",
        (Jsonb(_extract_san_values(csr)), cert),
    )
    found = CertificateRepository(pg).search({"domain": _normalize_identifier(typed, "domain")})
    assert [c.id for c in found] == [cert]


def test_update_email(pg):
    users = AdminUserRepository(pg)
    user = users.create(
        AdminUser(uuid4(), uuid4().hex, "old@example.com", "x", AdminRole.AUDITOR, enabled=True)
    )
    longest = "a" * 500 + "@example.com"
    for email in ("new@example.com", longest):
        assert users.update_email(user.id, email).email == email
        assert users.find_by_id(user.id).email == email
    assert users.update_email(uuid4(), "new@example.com") is None


def test_request_renewal(pg):
    repo = CertificateRepository(pg)
    first, second = insert_account(pg), insert_account(pg)
    later = now() + timedelta(days=30)
    wanted = {insert_certificate(pg, first, not_after=later) for _ in range(2)}
    others = [
        insert_certificate(pg, first, not_after=later, revoked_at=now()),
        insert_certificate(pg, first, not_after=now() - timedelta(days=1)),
        insert_certificate(pg, second, not_after=later),
    ]
    filters = {"account_id": first, "status": "active"}
    assert repo.count_matching(filters) == 2
    assert repo.request_renewal(filters) == 2
    assert repo.request_renewal({**filters, "serial_numbers": ["unknown"]}) == 0
    assert all(repo.find_by_id(c).renewal_requested_at is not None for c in wanted)
    assert all(repo.find_by_id(c).renewal_requested_at is None for c in others)


def test_certificate_pages_cover_everything_once(pg):
    account = insert_account(pg)
    same_date = now()
    dates = [same_date] * 3 + [same_date - timedelta(hours=h) for h in range(1, 3)]
    expected = {
        insert_certificate(pg, account, not_after=now() + timedelta(days=9), created_at=d)
        for d in dates
    }
    insert_certificate(pg, insert_account(pg), not_after=now())
    repo = CertificateRepository(pg)
    pages = list(repo.iter_pages({"account_id": account}, page_size=2))
    assert [len(p) for p in pages] == [2, 2, 1]
    certs = [c for p in pages for c in p]
    assert {c.id for c in certs} == expected
    assert [c.created_at for c in certs] == dates
    assert {c.pem_chain for c in certs} == {""}
    assert [len(p) for p in repo.iter_pages({"account_id": account}, page_size=5)] == [5, 0]


def test_an_export_keeps_the_certificates_that_stop_matching_after_the_count(pg, monkeypatch):
    """Otherwise the client takes the export for one that was cut."""
    account = insert_account(pg)
    soon = now() + timedelta(seconds=1)
    revoked = insert_certificate(pg, account, not_after=now() + timedelta(days=9))
    expiring = insert_certificate(pg, account, not_after=soon)
    already = insert_certificate(pg, account, not_after=now() + timedelta(days=9), revoked_at=now())
    insert_certificate(pg, account, not_after=now() - timedelta(days=1))
    insert_certificate(pg, account, not_after=now() + timedelta(days=9))  # the first page
    in_pages = CertificateRepository.iter_pages
    monkeypatch.setattr(
        CertificateRepository,
        "iter_pages",
        lambda self, filters, **kwargs: in_pages(self, filters, page_size=1, **kwargs),
    )
    service = AdminUserService(None, None, None, cert_repo=CertificateRepository(pg))
    filters = {"account_id": account, "status": "active"}

    count, pages = service.export_certificates(filters)
    pg.execute("UPDATE certificates SET revoked_at = now() WHERE id = %s", (revoked,))
    while now() <= soon:
        time.sleep(0.05)
    exported = {c.id for page in pages for c in page}

    assert count == len(exported) == 3
    assert {revoked, expiring} <= exported
    assert already not in exported
    assert CertificateRepository(pg).count_matching(filters) == 1


def test_counts_per_day_use_utc(pg):
    account = insert_account(pg)
    start = datetime(2020, 3, 1, tzinfo=UTC)
    last_second = datetime(2020, 3, 1, 23, 59, 59, tzinfo=UTC)
    next_day, end = start + timedelta(days=1), start + timedelta(days=2)
    for created in (start, last_second, next_day, end):
        insert_certificate(pg, account, created_at=created, not_after=created)
        _order(pg, account, "a.example", status="invalid", age=now() - created)
    _order(pg, account, "a.example", status="valid", age=now() - next_day)
    insert_certificate(pg, account, created_at=end, not_after=next_day, revoked_at=start)
    certs, orders = CertificateRepository(pg), OrderRepository(pg)
    first, second = start.date(), next_day.date()
    pg.execute("SET TIME ZONE 'Pacific/Auckland'")
    try:
        assert certs.count_per_day("issued", start, end) == {first: 2, second: 1}
        assert certs.count_per_day("revoked", start, end) == {first: 1}
        assert certs.count_per_day("expiring", start, end) == {first: 2, second: 1}
        assert orders.count_per_day("failed", start, end) == {first: 2, second: 1}
        assert orders.count_per_day("created", start, end) == {first: 2, second: 2}
    finally:
        pg.execute("RESET TIME ZONE")

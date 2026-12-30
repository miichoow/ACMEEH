"""BUG-083: an account and its contacts are never left half written."""

from __future__ import annotations

import base64
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from tests.pg.helpers import insert_account

from acmeeh.app.errors import AcmeProblem
from acmeeh.models.account import AccountContact
from acmeeh.repositories.account import AccountContactRepository, AccountRepository
from acmeeh.services.account import AccountService

pytestmark = pytest.mark.postgres


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _jwk() -> dict:
    numbers = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": _b64(numbers.x.to_bytes(32, "big")),
        "y": _b64(numbers.y.to_bytes(32, "big")),
    }


def _service(pg, contacts_repo=None):
    return AccountService(
        account_repo=AccountRepository(pg),
        contact_repo=contacts_repo or AccountContactRepository(pg),
        email_settings=SimpleNamespace(require_contact=False, allowed_domains=[]),
        tos_settings=SimpleNamespace(require_agreement=False, url=""),
        account_settings=SimpleNamespace(allow_contact_update=True, allow_deactivation=True),
    )


def _count(pg, table: str) -> int:
    return pg.fetch_value(f"SELECT count(*) FROM {table}")  # noqa: S608


def test_account_and_contacts_are_stored(pg):
    account, contacts, created = _service(pg).create_or_find(
        _jwk(), contact=["mailto:a@example.com", "mailto:b@example.com"], tos_agreed=True
    )
    assert created
    stored = pg.fetch_all(
        "SELECT contact_uri FROM account_contacts WHERE account_id = %s ORDER BY contact_uri",
        (account.id,),
    )
    assert [row[0] for row in stored] == ["mailto:a@example.com", "mailto:b@example.com"]
    assert [c.contact_uri for c in contacts] == ["mailto:a@example.com", "mailto:b@example.com"]


@pytest.mark.parametrize(
    "contact",
    [
        ["mailto:a@example.com", "mailto:a@example.com"],
        ["mailto:" + "a" * 520 + "@example.com"],
        ["mailto:a\x00b@example.com"],
    ],
    ids=["duplicate", "too-long", "nul"],
)
def test_refused_contact_creates_no_account(pg, contact):
    with pytest.raises(AcmeProblem):
        _service(pg).create_or_find(_jwk(), contact=contact, tos_agreed=True)
    assert _count(pg, "accounts") == 0
    assert _count(pg, "account_contacts") == 0


def test_failing_contact_write_removes_the_account(pg):
    class Failing(AccountContactRepository):
        def replace_for_account(self, account_id, contacts):
            raise RuntimeError("contact write failed")

    with pytest.raises(RuntimeError):
        _service(pg, Failing(pg)).create_or_find(
            _jwk(), contact=["mailto:a@example.com"], tos_agreed=True
        )
    assert _count(pg, "accounts") == 0


def test_replace_for_account_is_all_or_nothing(pg):
    service = _service(pg)
    account, _, _ = service.create_or_find(_jwk(), contact=["mailto:keep@example.com"])
    repo = AccountContactRepository(pg)
    twice = [
        AccountContact(id=_uuid(), account_id=account.id, contact_uri="mailto:x@example.com"),
        AccountContact(id=_uuid(), account_id=account.id, contact_uri="mailto:x@example.com"),
    ]
    with pytest.raises(Exception, match="unique|duplicate"):
        repo.replace_for_account(account.id, twice)
    assert [c.contact_uri for c in repo.find_by_account(account.id)] == ["mailto:keep@example.com"]


def test_contact_update_with_a_duplicate_keeps_the_contacts(pg):
    service = _service(pg)
    account, _, _ = service.create_or_find(_jwk(), contact=["mailto:keep@example.com"])
    with pytest.raises(AcmeProblem):
        service.update_contacts(account.id, ["mailto:x@example.com", "mailto:x@example.com"])
    stored = AccountContactRepository(pg).find_by_account(account.id)
    assert [c.contact_uri for c in stored] == ["mailto:keep@example.com"]


def _uuid():
    from uuid import uuid4

    return uuid4()


def test_simultaneous_replacements_leave_the_contacts_of_one_of_them(pg):
    """Neither an error nor a mix of both lists."""
    account_id = insert_account(pg)
    repo = AccountContactRepository(pg)
    lists = [
        {"mailto:shared@example.com", *(f"mailto:{who}{n}@example.com" for n in range(3))}
        for who in "abcd"
    ]
    start = threading.Barrier(len(lists))

    def replace(uris):
        start.wait(10)
        contacts = [AccountContact(id=uuid4(), account_id=account_id, contact_uri=u) for u in uris]
        repo.replace_for_account(account_id, contacts)

    with ThreadPoolExecutor(len(lists)) as pool:
        for _ in range(10):
            for done in [pool.submit(replace, uris) for uris in lists]:
                done.result(10)
            assert {c.contact_uri for c in repo.find_by_account(account_id)} in lists

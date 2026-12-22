"""Concurrent registrations of the same account key against a real PostgreSQL."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from acmeeh.repositories.account import AccountContactRepository, AccountRepository
from acmeeh.services.account import AccountService

pytestmark = pytest.mark.postgres

CLIENTS = 4


class _RacingAccounts(AccountRepository):
    """Let every client look for the account before any of them creates it."""

    def __init__(self, database) -> None:
        super().__init__(database)
        self._barrier = threading.Barrier(CLIENTS)
        self._seen = threading.local()

    def find_by_thumbprint(self, thumbprint):
        found = super().find_by_thumbprint(thumbprint)
        if not getattr(self._seen, "waited", False):
            self._seen.waited = True
            self._barrier.wait(10)
        return found


def _register_together(pg, jwk, *, eab_repo=None, eab_payload=None):
    service = AccountService(
        _RacingAccounts(pg),
        AccountContactRepository(pg),
        SimpleNamespace(require_contact=False, allowed_domains=()),
        SimpleNamespace(require_agreement=False, url=None),
        eab_repo=eab_repo,
        eab_required=eab_repo is not None,
    )

    def register(_):
        return service.create_or_find(jwk, ["mailto:a@example.com"], eab_payload=eab_payload)

    with ThreadPoolExecutor(CLIENTS) as pool:
        return list(pool.map(register, range(CLIENTS)))


def _assert_one_account(pg, results) -> None:
    assert [created for _, _, created in results].count(True) == 1
    assert len({account.id for account, _, _ in results}) == 1
    assert pg.fetch_value("SELECT count(*) FROM accounts") == 1


def test_same_key_without_eab(pg):
    jwk = {"kty": "EC", "crv": "P-256", "x": "AQ", "y": "Ag"}
    _assert_one_account(pg, _register_together(pg, jwk))

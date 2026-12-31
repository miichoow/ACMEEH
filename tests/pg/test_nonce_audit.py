"""The nonce audit table: recording, listing and purge."""

from __future__ import annotations

from datetime import timedelta

import pytest
from tests.pg.helpers import now

from acmeeh.config.settings import _build_nonce
from acmeeh.models.nonce import Nonce
from acmeeh.repositories.nonce import NonceRepository
from acmeeh.services.cleanup_worker import CleanupWorker
from acmeeh.services.nonce import NonceService


@pytest.fixture(autouse=True)
def _empty_audit(pg):
    pg.execute("TRUNCATE nonces, nonce_audit")


def _record(pg, nonce: str, age: timedelta, client_ip: str | None = None) -> None:
    pg.execute(
        "INSERT INTO nonce_audit (nonce, consumed_at, client_ip) VALUES (%s, %s, %s)",
        (nonce, now() - age, client_ip),
    )


def _nonces(pg, **filters) -> list[str]:
    return [e["nonce"] for e in NonceRepository(pg).list_consumed(filters, 100)]


def test_a_consumed_nonce_is_recorded_with_the_client_address(pg):
    repo = NonceRepository(pg, audit_consumed=True)
    repo.bulk_create([Nonce(nonce="n1", expires_at=now() + timedelta(minutes=5))])
    service = NonceService(repo, _build_nonce(None))
    assert service.consume("n1", "2001:db8::1")
    assert not service.consume("n1", "2001:db8::1")
    (entry,) = repo.list_consumed({}, 10)
    assert (entry["nonce"], entry["client_ip"]) == ("n1", "2001:db8::1")


def test_list_filters_and_pages(pg):
    _record(pg, "old", timedelta(days=2), "192.0.2.1")
    _record(pg, "middle", timedelta(days=1), "192.0.2.2")
    _record(pg, "new", timedelta(0), "192.0.2.1")
    assert _nonces(pg) == ["new", "middle", "old"]
    assert _nonces(pg, client_ip="192.0.2.1") == ["new", "old"]
    assert _nonces(pg, nonce="middle") == ["middle"]
    limit = now() - timedelta(hours=36)
    assert _nonces(pg, since=limit) == ["new", "middle"]
    assert _nonces(pg, until=limit) == ["old"]
    page = NonceRepository(pg).list_consumed({}, 1, 1)
    assert [e["nonce"] for e in page] == ["middle"]


def test_old_entries_are_purged(pg, monkeypatch):
    monkeypatch.setattr(CleanupWorker, "_DELETE_BATCH_SIZE", 2)
    for i in range(5):
        _record(pg, f"old{i}", timedelta(days=31))
    _record(pg, "recent", timedelta(days=29))
    CleanupWorker._nonce_audit_retention(pg, 30)
    assert _nonces(pg) == ["recent"]

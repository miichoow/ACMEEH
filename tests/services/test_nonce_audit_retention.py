"""The purge of the nonce audit table, and the address of the client in it."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from acmeeh.config.settings import _build_nonce
from acmeeh.services.cleanup_worker import CleanupWorker
from acmeeh.services.nonce import NonceService


@pytest.mark.parametrize("audit_consumed", [True, False])
def test_the_purge_runs_even_when_recording_was_turned_off(audit_consumed):
    settings = MagicMock()
    settings.nonce = _build_nonce(
        {"audit_consumed": audit_consumed, "audit_max_age_days": 7, "gc_interval_seconds": 60}
    )
    db = MagicMock()
    db.execute.return_value = 0
    worker = CleanupWorker(settings=settings, db=db)
    (task,) = [t for t in worker._tasks if t.name == "nonce_audit_retention"]
    assert task.interval_seconds == 60
    task.run(0.0)
    assert "nonce_audit" in db.execute.call_args.args[0]


def test_default_age():
    assert _build_nonce(None).audit_max_age_days == 90


def test_the_client_address_reaches_the_repository():
    repo = MagicMock()
    NonceService(repo, _build_nonce(None)).consume("n1", "192.0.2.1")
    repo.consume.assert_called_once_with("n1", "192.0.2.1")

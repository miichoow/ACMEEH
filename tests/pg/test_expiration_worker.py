"""Expiration warnings recorded in a real PostgreSQL."""

from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
from tests.pg.helpers import insert_account, insert_certificate, now

from acmeeh.services.expiration_worker import ExpirationWorker

pytestmark = pytest.mark.postgres


def test_more_warnings_than_a_query_has_parameters(pg):
    """PostgreSQL accepts 65535 parameters: no warning at all was sent beyond."""
    cert = SimpleNamespace(
        id=insert_certificate(pg, insert_account(pg), not_after=now() + timedelta(days=9))
    )
    worker = ExpirationWorker(None, None, SimpleNamespace(), db=pg)
    items = [(days, cert) for days in range(1, 40_001)]
    assert len(worker._batch_claim_notices(items)) == 40_000
    assert worker._batch_claim_notices([*items, (0, cert)]) == {(cert.id, 0)}


def test_an_error_sends_nothing(pg):
    worker = ExpirationWorker(None, None, SimpleNamespace(), db=pg)
    assert worker._batch_claim_notices([(1, SimpleNamespace(id=uuid4()))]) == set()

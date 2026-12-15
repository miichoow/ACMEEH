"""A challenge the server is retrying stays "processing" (RFC 8555 §8.2).

"If the server fails to validate a challenge, it MAY retry ... While the server is
still trying, the status of the challenge remains 'processing'; it is only marked
'invalid' once the server has given up.  The server MUST provide information about
its retry state to the client via the 'error' field in the challenge ..."

Retries used to put the challenge back to "pending" without any error, so a client
saw a challenge it had already answered as unanswered, with no reason.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from unittest.mock import MagicMock, patch

import pytest

from acmeeh.core.types import ChallengeStatus
from acmeeh.repositories.challenge import ChallengeRepository

from .test_repository_coverage import _challenge_row

PROCESSING = ChallengeStatus.PROCESSING.value
PENDING = ChallengeStatus.PENDING.value


def _squash(sql: str) -> str:
    return re.sub(r"\s+", " ", sql).strip()


@pytest.fixture()
def db():
    with patch("acmeeh.repositories.challenge.Database") as database:
        instance = MagicMock()
        database.get_instance.return_value = instance
        yield instance


@pytest.fixture()
def repo(db) -> ChallengeRepository:
    return ChallengeRepository(MagicMock())


@pytest.mark.parametrize("backoff", [0, 30])
def test_retry_keeps_processing_and_records_the_error(repo, db, backoff):
    db.fetch_one.return_value = _challenge_row(status=PROCESSING, retry_count=1)
    error = {"type": "urn:ietf:params:acme:error:dns", "detail": "NXDOMAIN"}

    repo.retry_challenge(uuid.uuid4(), "w-1", backoff_seconds=backoff, error=error)

    sql, params = db.fetch_one.call_args.args
    sql = _squash(sql)
    assert "SET status" not in sql  # the status is left as it is: processing
    assert "error = %s" in sql
    assert "locked_by = NULL" in sql
    assert "WHERE id = %s AND status = %s AND locked_by = %s" in sql
    assert params[0].obj == error  # Jsonb wrapper
    assert params[1] == params[2] == backoff
    assert params[-2:] == (PROCESSING, "w-1")


def test_claim_accepts_a_challenge_waiting_for_retry(repo, db):
    db.fetch_one.return_value = _challenge_row(status=PROCESSING, locked_by="w-2")

    repo.claim_for_processing(uuid.uuid4(), "w-2")

    sql, params = db.fetch_one.call_args.args
    assert "status IN (%s, %s)" in _squash(sql)
    assert "locked_by IS NULL" in _squash(sql)
    assert {params[3], params[4]} == {PENDING, PROCESSING}


def test_find_retryable_selects_unlocked_processing_and_legacy_pending(repo, db):
    db.fetch_all.return_value = []

    repo.find_retryable(datetime.now(UTC))

    sql, params = db.fetch_all.call_args.args
    sql = _squash(sql)
    assert "(status = %s AND locked_by IS NULL)" in sql
    assert "(status = %s AND retry_count >= 1)" in sql
    assert params[:2] == (PROCESSING, PENDING)


def test_stale_lock_release_keeps_processing(repo, db):
    db.execute.return_value = 1

    repo.release_stale_locks(datetime.now(UTC))

    sql, params = db.execute.call_args.args
    assert "SET status" not in _squash(sql)
    assert params[0] == PROCESSING


def test_success_clears_the_error_of_earlier_attempts(repo, db):
    db.fetch_one.return_value = _challenge_row(status=ChallengeStatus.VALID.value)

    repo.complete_validation(uuid.uuid4(), "w-1", success=True)

    assert "error = NULL" in _squash(db.fetch_one.call_args.args[0])

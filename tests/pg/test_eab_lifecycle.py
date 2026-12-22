"""EAB account limit, rotation and migration against a real PostgreSQL."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest
from pypgkit.setup import init_schema
from tests.pg.conftest import SCHEMA_PATH

from acmeeh.admin.models import AuditLogEntry, EabCredential
from acmeeh.admin.repository import EabCredentialRepository
from acmeeh.core.types import AccountStatus
from acmeeh.db.init import find_missing_columns
from acmeeh.models.account import Account
from acmeeh.repositories.account import AccountRepository

pytestmark = pytest.mark.postgres


def _new_eab(pg, **kwargs) -> EabCredential:
    cred = EabCredential(id=uuid4(), kid=f"kid-{uuid4()}", hmac_key="key-1", **kwargs)
    return EabCredentialRepository(pg).create(cred)


def _account(eab_id=None) -> Account:
    return Account(
        id=uuid4(),
        jwk_thumbprint=uuid4().hex,
        jwk={"kty": "EC"},
        status=AccountStatus.VALID,
        eab_credential_id=eab_id,
    )


def test_migration_backfills_the_counter_once(pg, pg_config):
    fresh, single, reused, legacy = (_new_eab(pg) for _ in range(4))
    accounts = AccountRepository(pg)
    pg.execute("UPDATE admin.eab_credentials SET used = true WHERE id = %s", (single.id,))
    accounts.create(_account(single.id))
    for _ in range(3):
        accounts.create(_account(reused.id))
    unlinked = accounts.create(_account())
    pg.execute(
        "UPDATE admin.eab_credentials SET account_id = %s WHERE id = %s", (unlinked.id, legacy.id)
    )
    pg.execute(
        "ALTER TABLE admin.eab_credentials DROP COLUMN max_accounts, "
        "DROP COLUMN accounts_registered, DROP COLUMN hmac_rotated_at"
    )
    try:
        assert len(find_missing_columns(pg)) == 3
    finally:
        init_schema(pg_config, schema_path=SCHEMA_PATH)
    assert find_missing_columns(pg) == []

    repo = EabCredentialRepository(pg)
    state = {
        name: (c.accounts_registered, c.used, c.max_accounts)
        for name, c in (
            ("fresh", repo.find_by_id(fresh.id)),
            ("single", repo.find_by_id(single.id)),
            ("reused", repo.find_by_id(reused.id)),
            ("legacy", repo.find_by_id(legacy.id)),
        )
    }
    assert state == {
        "fresh": (0, False, None),
        "single": (1, True, None),
        "reused": (3, True, None),
        "legacy": (1, True, None),
    }

    pg.execute(
        "UPDATE admin.eab_credentials SET accounts_registered = 7 WHERE id = %s", (reused.id,)
    )
    init_schema(pg_config, schema_path=SCHEMA_PATH)
    assert repo.find_by_id(reused.id).accounts_registered == 7


def _register(pg, cred, contacts=(), *, reusable_default=False) -> bool:
    return EabCredentialRepository(pg).register_account(
        cred, _account(cred.id), contacts, reusable_default=reusable_default
    )


def _count_accounts(pg, cred) -> int:
    return pg.fetch_value("SELECT count(*) FROM accounts WHERE eab_credential_id = %s", (cred.id,))


@pytest.mark.parametrize(
    ("max_accounts", "reusable_default", "accepted"),
    [(None, False, 1), (2, False, 2), (2, True, 2), (0, False, 12), (None, True, 12)],
)
def test_concurrent_registrations_respect_the_limit(pg, max_accounts, reusable_default, accepted):
    """Each thread has its own connection, like the workers of several nodes."""
    cred = _new_eab(pg, max_accounts=max_accounts)
    barrier = threading.Barrier(12)

    def attempt(_):
        barrier.wait(10)
        return _register(pg, cred, reusable_default=reusable_default)

    with ThreadPoolExecutor(12) as pool:
        results = list(pool.map(attempt, range(12)))
    assert results.count(True) == accepted
    assert _count_accounts(pg, cred) == accepted
    assert EabCredentialRepository(pg).find_by_id(cred.id).accounts_registered == accepted


def test_failure_gives_the_place_back(pg):
    cred = _new_eab(pg)

    def failing():
        raise RuntimeError("contact write failed")
        yield

    with pytest.raises(RuntimeError):
        _register(pg, cred, failing())
    after = EabCredentialRepository(pg).find_by_id(cred.id)
    assert (after.used, after.accounts_registered, _count_accounts(pg, cred)) == (False, 0, 0)
    assert _register(pg, cred) is True


def test_frozen_credential_after_the_global_setting_is_turned_off(pg):
    """An EAB used while reusable takes no further account once it is not."""
    cred = _new_eab(pg)
    assert _register(pg, cred, reusable_default=True)
    assert _register(pg, cred, reusable_default=True)
    assert _register(pg, cred, reusable_default=False) is False


def test_credential_consumed_by_an_older_node_is_full(pg):
    cred = _new_eab(pg)
    pg.execute("UPDATE admin.eab_credentials SET used = true WHERE id = %s", (cred.id,))
    assert _register(pg, cred) is False


def test_revocation_waits_for_a_registration_and_sees_its_account(pg):
    cred = _new_eab(pg)
    repo = EabCredentialRepository(pg)
    inside, finish = threading.Event(), threading.Event()

    def blocking_contacts():
        inside.set()
        assert finish.wait(10)
        yield from ()

    with ThreadPoolExecutor(2) as pool:
        registration = pool.submit(_register, pg, cred, blocking_contacts())
        assert inside.wait(10)
        revocation = pool.submit(repo.revoke, cred.id)
        try:
            with pytest.raises(TimeoutError):
                revocation.result(timeout=0.5)
        finally:
            finish.set()
        assert registration.result(10) is True
        assert revocation.result(10).revoked is True
    assert len(AccountRepository(pg).find_valid_by_eab_credential(cred.id)) == 1
    assert _register(pg, cred, reusable_default=True) is False


def _audit(kid):
    return AuditLogEntry(id=uuid4(), action="test", details={"kid": kid})


def test_limit_change_and_audit_are_one_transaction(pg):
    repo = EabCredentialRepository(pg)
    cred = _new_eab(pg)
    assert _register(pg, cred)
    seen = []

    def build(old, new, active):
        seen.append((old.max_accounts, new.max_accounts, active))
        return _audit(cred.kid)

    updated, entry = repo.update_max_accounts(cred.id, 2, build)
    assert (updated.max_accounts, seen) == (2, [(None, 2, 1)])
    stored = "SELECT count(*) FROM admin.audit_log WHERE id = %s"
    assert pg.fetch_value(stored, (entry.id,)) == 1

    def failing(old, new, active):
        raise RuntimeError("audit failed")

    with pytest.raises(RuntimeError):
        repo.update_max_accounts(cred.id, 9, failing)
    assert repo.find_by_id(cred.id).max_accounts == 2
    assert repo.count_active_accounts([cred.id, uuid4()]) == {cred.id: 1}

    repo.revoke(cred.id)
    assert repo.update_max_accounts(cred.id, 9, build) is None


def test_frozen_credential_opens_above_the_registered_count(pg):
    repo = EabCredentialRepository(pg)
    cred = _new_eab(pg, max_accounts=0)
    for _ in range(5):
        assert _register(pg, cred)
    for limit, accepted in ((2, False), (5, False), (6, True)):
        repo.update_max_accounts(cred.id, limit, lambda *_: _audit(cred.kid))
        assert _register(pg, cred) is accepted


def test_rotation_refuses_a_registration_verified_with_the_former_key(pg):
    repo = EabCredentialRepository(pg)
    verified = _new_eab(pg, max_accounts=0)
    rotated = repo.rotate_hmac(verified.id, "key-2", _audit(verified.kid))
    assert (rotated.hmac_key, rotated.hmac_rotated_at is not None) == ("key-2", True)
    assert _register(pg, verified) is False
    assert _count_accounts(pg, verified) == 0
    assert _register(pg, rotated) is True


def test_failed_audit_undoes_the_rotation(pg):
    repo = EabCredentialRepository(pg)
    cred = _new_eab(pg)
    entry = _audit(cred.kid)
    repo.rotate_hmac(cred.id, "key-2", entry)
    with pytest.raises(Exception, match="duplicate key"):
        repo.rotate_hmac(cred.id, "key-3", entry)  # same audit id: the insert fails
    assert repo.find_by_id(cred.id).hmac_key == "key-2"

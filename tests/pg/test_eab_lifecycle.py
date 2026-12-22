"""EAB account limit, rotation and migration against a real PostgreSQL."""

from __future__ import annotations

from uuid import uuid4

import pytest
from pypgkit.setup import init_schema
from tests.pg.conftest import SCHEMA_PATH

from acmeeh.admin.models import EabCredential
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

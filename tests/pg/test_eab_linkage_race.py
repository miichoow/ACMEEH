"""Changes to an EAB's links while they are being copied to an account (real PostgreSQL)."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, wait
from uuid import uuid4

import psycopg
import pytest
from psycopg.types.json import Jsonb

from acmeeh.admin.models import EabCredential
from acmeeh.admin.repository import EabCredentialRepository
from acmeeh.core.types import AccountStatus
from acmeeh.models.account import Account
from acmeeh.repositories.account import AccountRepository

pytestmark = pytest.mark.postgres

COPIES = {
    "registration": lambda repo, cred, account: repo.copy_to_account_by_kid(cred.kid, account.id),
    "returning": lambda repo, _, account: repo.sync_linkage_to_account(account.id),
}


@pytest.fixture()
def linked(pg):
    """An EAB with a domain and a CSR profile, and an account that does not hold them yet."""
    repo = EabCredentialRepository(pg)
    cred = repo.create(EabCredential(id=uuid4(), kid=f"kid-{uuid4()}", hmac_key="k"))
    account = AccountRepository(pg).create(
        Account(
            id=uuid4(),
            jwk_thumbprint=uuid4().hex,
            jwk={"kty": "EC"},
            status=AccountStatus.VALID,
            eab_credential_id=cred.id,
        )
    )
    domain, old, new = uuid4(), uuid4(), uuid4()
    pg.execute(
        "INSERT INTO admin.allowed_identifiers (id, identifier_type, identifier_value) "
        "VALUES (%s, 'dns', %s)",
        (domain, f"{domain}.example.com"),
    )
    for profile in (old, new):
        pg.execute(
            "INSERT INTO admin.csr_profiles (id, name, profile_data) VALUES (%s, %s, %s)",
            (profile, str(profile), Jsonb({})),
        )
    repo.add_identifier_association(cred.id, domain)
    repo.assign_csr_profile(cred.id, old)
    return repo, cred, account, domain, old, new


def _wait_for_lock(pg) -> None:
    for _ in range(100):
        if pg.fetch_value("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'"):
            return
        time.sleep(0.05)
    pytest.fail("the copy never waited")


def _change_during_copy(pg, pg_config, copy, change, *, table, row) -> None:
    """Run *change* while *copy* has read the links but not written them yet.

    The copy is held by an uncommitted row with the same key, which is then rolled back.
    """
    kwargs = pg_config.get_connection_kwargs()
    kwargs.pop("conninfo", None)
    with psycopg.connect(**kwargs) as blocker, ThreadPoolExecutor(2) as pool:
        blocker.execute(
            f"INSERT INTO admin.{table} ({', '.join(row)}) VALUES (%s, %s)", list(row.values())
        )
        copying = pool.submit(copy)
        try:
            _wait_for_lock(pg)
            changing = pool.submit(change)
            wait([changing], timeout=0.5)
        finally:
            blocker.rollback()
        copying.result(10)
        changing.result(10)


@pytest.mark.parametrize("copy", COPIES)
def test_removed_domain_is_not_kept(pg, pg_config, linked, copy):
    repo, cred, account, domain, _, _ = linked

    def remove():
        repo.remove_identifier_association(cred.id, domain)
        repo.propagate_identifier_remove(cred.id, domain)

    _change_during_copy(
        pg,
        pg_config,
        lambda: COPIES[copy](repo, cred, account),
        remove,
        table="account_allowed_identifiers",
        row={"account_id": account.id, "allowed_identifier_id": domain},
    )
    held = "SELECT count(*) FROM admin.account_allowed_identifiers WHERE account_id = %s"
    assert pg.fetch_value(held, (account.id,)) == 0


@pytest.mark.parametrize("copy", COPIES)
@pytest.mark.parametrize("change", ["unassign", "replace"])
def test_former_csr_profile_is_not_kept(pg, pg_config, linked, copy, change):
    repo, cred, account, _, old, new = linked

    def unassign():
        repo.unassign_csr_profile(cred.id, old)
        repo.propagate_csr_profile_unassign(cred.id, old)

    def replace():
        repo.assign_csr_profile(cred.id, new)
        repo.propagate_csr_profile_assign(cred.id, new)

    _change_during_copy(
        pg,
        pg_config,
        lambda: COPIES[copy](repo, cred, account),
        unassign if change == "unassign" else replace,
        table="account_csr_profiles",
        row={"account_id": account.id, "csr_profile_id": old},
    )
    held = "SELECT csr_profile_id FROM admin.account_csr_profiles WHERE account_id = %s"
    assert pg.fetch_value(held, (account.id,)) == (None if change == "unassign" else new)

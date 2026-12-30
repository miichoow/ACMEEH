"""Two administrators create the same thing at the same time (real PostgreSQL)."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from uuid import uuid4

import pytest

from acmeeh.admin.repository import (
    AdminUserRepository,
    AllowedIdentifierRepository,
    AuditLogRepository,
    CsrProfileRepository,
    EabCredentialRepository,
)
from acmeeh.admin.service import AdminUserService
from acmeeh.app.errors import AcmeProblem

pytestmark = pytest.mark.postgres


def _create_both(pg, monkeypatch, repo_class, lookup, create, table):
    """Run *create* twice, both having seen that the name is free; check that one wins."""
    name = f"race-{uuid4()}"  # the admin tables are not emptied between the tests
    service = AdminUserService(
        AdminUserRepository(pg),
        AuditLogRepository(pg),
        SimpleNamespace(password_length=20),
        eab_repo=EabCredentialRepository(pg),
        allowlist_repo=AllowedIdentifierRepository(pg),
        csr_profile_repo=CsrProfileRepository(pg),
    )
    count_audits = "SELECT count(*) FROM admin.audit_log"
    count_rows = f"SELECT count(*) FROM admin.{table}"  # noqa: S608
    audits, rows = pg.fetch_value(count_audits), pg.fetch_value(count_rows)
    both_looked = threading.Barrier(2)
    real_lookup = getattr(repo_class, lookup)

    def slow_lookup(*args):
        found = real_lookup(*args)
        both_looked.wait(10)
        return found

    monkeypatch.setattr(repo_class, lookup, slow_lookup)

    def attempt(_):
        try:
            create(service, name)
        except AcmeProblem as exc:
            return exc.status, "already exists" in exc.detail
        return "created"

    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(attempt, range(2)))
    assert sorted(results, key=str) == [(409, True), "created"]
    assert pg.fetch_value(count_rows) == rows + 1
    assert pg.fetch_value(count_audits) == audits + 1


def test_eab(pg, monkeypatch):
    _create_both(
        pg,
        monkeypatch,
        EabCredentialRepository,
        "find_by_kid",
        lambda service, name: service.create_eab(name),
        "eab_credentials",
    )


@pytest.mark.parametrize(
    ("repo_class", "lookup", "create", "table"),
    [
        (
            AdminUserRepository,
            "find_by_username",
            lambda service, name: service.create_user(name, "alice@example.com"),
            "users",
        ),
        (
            AllowedIdentifierRepository,
            "find_by_type_value",
            lambda service, name: service.create_allowed_identifier("dns", f"{name}.lu"),
            "allowed_identifiers",
        ),
        (
            CsrProfileRepository,
            "find_by_name",
            lambda service, name: service.create_csr_profile(name, {}),
            "csr_profiles",
        ),
    ],
    ids=["user", "identifier", "profile"],
)
def test_user_identifier_and_profile(pg, monkeypatch, repo_class, lookup, create, table):
    _create_both(pg, monkeypatch, repo_class, lookup, create, table)

"""Two administrators create the same thing at the same time (real PostgreSQL)."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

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
    service = AdminUserService(
        AdminUserRepository(pg),
        AuditLogRepository(pg),
        SimpleNamespace(password_length=20),
        eab_repo=EabCredentialRepository(pg),
        allowlist_repo=AllowedIdentifierRepository(pg),
        csr_profile_repo=CsrProfileRepository(pg),
    )
    count_audits = "SELECT count(*) FROM admin.audit_log"
    audits = pg.fetch_value(count_audits)
    both_looked = threading.Barrier(2)
    real_lookup = getattr(repo_class, lookup)

    def slow_lookup(*args):
        found = real_lookup(*args)
        both_looked.wait(10)
        return found

    monkeypatch.setattr(repo_class, lookup, slow_lookup)

    def attempt(_):
        try:
            create(service)
        except AcmeProblem as exc:
            return exc.status, "already exists" in exc.detail
        return "created"

    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(attempt, range(2)))
    assert sorted(results, key=str) == [(409, True), "created"]
    assert pg.fetch_value(f"SELECT count(*) FROM admin.{table}") == 1  # noqa: S608
    assert pg.fetch_value(count_audits) == audits + 1


def test_eab(pg, monkeypatch):
    _create_both(
        pg,
        monkeypatch,
        EabCredentialRepository,
        "find_by_kid",
        lambda service: service.create_eab("team"),
        "eab_credentials",
    )

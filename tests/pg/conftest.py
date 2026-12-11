"""Fixtures for the tests that run against a real PostgreSQL server.

The unit suite mocks the database, which cannot catch what only PostgreSQL does: column sizes,
NUL characters, bigint ranges, advisory locks, transactions.  The tests in this folder run the
real repositories and SQL.  They are skipped unless a server is configured::

    ACMEEH_TEST_PG_HOST=localhost ACMEEH_TEST_PG_PORT=5432 \\
    ACMEEH_TEST_PG_USER=postgres ACMEEH_TEST_PG_PASSWORD=... ACMEEH_TEST_PG_DB=acmeeh_test \\
        pytest tests/pg

The database must exist and is *emptied* by every test: never point this at real data.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from pypgkit import Database, DatabaseConfig

SCHEMA_PATH = Path(__file__).resolve().parents[2] / "src" / "acmeeh" / "db" / "schema.sql"


def _config() -> DatabaseConfig | None:
    host = os.environ.get("ACMEEH_TEST_PG_HOST")
    if not host:
        return None
    return DatabaseConfig(
        host=host,
        port=int(os.environ.get("ACMEEH_TEST_PG_PORT", "5432")),
        database=os.environ.get("ACMEEH_TEST_PG_DB", "acmeeh_test"),
        user=os.environ.get("ACMEEH_TEST_PG_USER", "postgres"),
        password=os.environ.get("ACMEEH_TEST_PG_PASSWORD", ""),
        sslmode=os.environ.get("ACMEEH_TEST_PG_SSLMODE", "prefer"),
        min_connections=1,
        max_connections=40,
        connection_timeout=15,
        options={"prepare_threshold": None},
    )


@pytest.fixture(scope="module")
def pg_config() -> DatabaseConfig:
    cfg = _config()
    if cfg is None:
        pytest.skip("no PostgreSQL server configured (set ACMEEH_TEST_PG_HOST)")
    return cfg


@pytest.fixture(scope="module")
def pg(pg_config):
    """The ``Database`` singleton, connected to the test server with the ACMEEH schema applied."""
    Database.reset_instance()
    db = Database.init(
        config=pg_config, schema_path=SCHEMA_PATH, auto_setup=False, interactive=False
    )
    yield db
    Database.reset_instance()


@pytest.fixture(autouse=True)
def _empty_tables(pg):
    """Every test starts from empty ACMEEH tables (the schema itself is kept)."""
    pg.execute(
        "TRUNCATE accounts, notifications, admin.login_failures, admin.login_lockouts CASCADE"
    )
    yield

"""Schema, column sizes and PostgreSQL behaviours the application guards depend on."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import psycopg
import pytest
from pypgkit.setup import init_schema
from tests.pg.conftest import SCHEMA_PATH

from acmeeh.admin.routes import ADMIN_USERNAME_MAX_LENGTH, EAB_LABEL_MAX_LENGTH
from acmeeh.db.init import expected_tables, find_missing_columns, find_missing_tables
from acmeeh.services.account import MAX_CONTACT_URI_LENGTH

pytestmark = pytest.mark.postgres


def _column_size(pg, table: str, column: str) -> int:
    schema, _, name = table.rpartition(".")
    return pg.fetch_value(
        "SELECT character_maximum_length FROM information_schema.columns "
        "WHERE table_schema = %s AND table_name = %s AND column_name = %s",
        (schema or "public", name, column),
    )


def test_applied_schema_has_every_expected_table(pg):
    assert find_missing_tables(pg) == []


def test_columns_are_found_by_a_role_without_rights_on_the_admin_schema(pg, pg_config):
    """``information_schema`` hides them from such a role, and the server refused to start."""
    kwargs = pg_config.get_connection_kwargs()
    kwargs.pop("conninfo", None)
    with psycopg.connect(**kwargs) as conn:  # rolled back: the role does not outlive the test
        conn.execute("CREATE ROLE acmeeh_restricted")
        conn.execute("SET LOCAL ROLE acmeeh_restricted")
        restricted = SimpleNamespace(fetch_value=lambda query: conn.execute(query).fetchone()[0])
        assert conn.execute(
            "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'admin'"
        ).fetchone() == (0,)
        missing = find_missing_columns(restricted)
        conn.rollback()
    assert missing == []


def test_nodes_started_together_all_apply_the_schema(pg, pg_config):
    """Without a lock, all but one failed with "tuple concurrently updated"."""
    nodes = 4
    barrier = threading.Barrier(nodes)

    def start(_):
        barrier.wait(10)
        init_schema(pg_config, schema_path=SCHEMA_PATH)

    with ThreadPoolExecutor(nodes) as pool:
        for _ in range(3):
            list(pool.map(start, range(nodes)))


def test_missing_table_is_reported_then_restored(pg, pg_config):
    """43a1c8a: an upgrade that adds tables is reported by `db status` and at startup."""
    pg.execute("DROP TABLE admin.login_lockouts")
    try:
        assert find_missing_tables(pg) == ["admin.login_lockouts"]
    finally:
        init_schema(pg_config, schema_path=SCHEMA_PATH)
    assert find_missing_tables(pg) == []


def test_expected_tables_are_all_created_by_the_schema(pg):
    present = {
        f"{schema}.{name}"
        for schema, name in pg.fetch_all(
            "SELECT table_schema, table_name FROM information_schema.tables "
            "WHERE table_schema IN ('public', 'admin')"
        )
    }
    assert set(expected_tables()) <= present


def test_code_limits_match_the_column_sizes(pg):
    """BUG-083 / BUG-086: a value the code accepts must fit its column."""
    assert _column_size(pg, "public.account_contacts", "contact_uri") == MAX_CONTACT_URI_LENGTH
    assert _column_size(pg, "admin.users", "username") == ADMIN_USERNAME_MAX_LENGTH
    assert _column_size(pg, "admin.eab_credentials", "label") == EAB_LABEL_MAX_LENGTH


def test_postgres_refuses_nul_characters(pg):
    """BUG-082 / BUG-086: why NUL must be refused before it reaches SQL."""
    with pytest.raises(psycopg.DataError):
        pg.fetch_value("SELECT %s::text", ("a\x00b",))


def test_postgres_refuses_a_bigint_overflowing_offset(pg):
    """BUG-088: why `offset` is bounded by the admin routes."""
    with pytest.raises(psycopg.errors.NumericValueOutOfRange):
        pg.fetch_all("SELECT 1 OFFSET %s", (10**20,))

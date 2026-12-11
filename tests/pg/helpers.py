"""Row builders for the PostgreSQL tests (plain SQL: no dependency on the repositories under test)."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID, uuid4

from psycopg.types.json import Jsonb


def now() -> datetime:
    return datetime.now(UTC)


def insert_account(pg, status: str = "valid") -> UUID:
    account_id = uuid4()
    pg.execute(
        "INSERT INTO accounts (id, jwk_thumbprint, jwk, status) VALUES (%s, %s, %s, %s)",
        (account_id, uuid4().hex, Jsonb({"kty": "EC"}), status),
    )
    return account_id


def insert_order(pg, account_id: UUID, status: str = "pending") -> UUID:
    order_id = uuid4()
    pg.execute(
        "INSERT INTO orders (id, account_id, status, identifiers, identifiers_hash) "
        "VALUES (%s, %s, %s, %s, %s)",
        (order_id, account_id, status, Jsonb([]), uuid4().hex),
    )
    return order_id


def insert_certificate(  # noqa: PLR0913
    pg,
    account_id: UUID,
    *,
    not_after: datetime,
    not_before: datetime | None = None,
    created_at: datetime | None = None,
    revoked_at: datetime | None = None,
) -> UUID:
    cert_id = uuid4()
    order_id = insert_order(pg, account_id, "valid")
    pg.execute(
        "INSERT INTO certificates (id, account_id, order_id, serial_number, fingerprint, "
        "pem_chain, not_before_cert, not_after_cert, revoked_at, created_at) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (
            cert_id,
            account_id,
            order_id,
            uuid4().hex,
            uuid4().hex,
            "pem",
            not_before or now(),
            not_after,
            revoked_at,
            created_at or now(),
        ),
    )
    return cert_id


def insert_authorization(  # noqa: PLR0913
    pg,
    account_id: UUID,
    value: str,
    *,
    status: str = "valid",
    wildcard: bool = False,
    expires: datetime | None = None,
) -> UUID:
    authz_id = uuid4()
    pg.execute(
        "INSERT INTO authorizations (id, account_id, identifier_type, identifier_value, "
        "status, expires, wildcard) VALUES (%s, %s, 'dns', %s, %s, %s, %s)",
        (authz_id, account_id, value, status, expires, wildcard),
    )
    return authz_id

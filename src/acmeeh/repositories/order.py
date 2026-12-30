"""Order repository."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any, Literal

from psycopg.types.json import Jsonb
from pypgkit import BaseRepository, Database

from acmeeh.core.types import AuthorizationStatus, IdentifierType, OrderStatus
from acmeeh.models.order import Identifier, Order

if TYPE_CHECKING:
    from datetime import date, datetime
    from uuid import UUID

log = logging.getLogger(__name__)


class OrderRepository(BaseRepository[Order]):
    table_name = "orders"
    primary_key = "id"

    def _row_to_entity(self, row: dict) -> Order:
        raw_ids = row["identifiers"]
        identifiers = tuple(
            Identifier(type=IdentifierType(i["type"]), value=i["value"]) for i in raw_ids
        )
        return Order(
            id=row["id"],
            account_id=row["account_id"],
            status=OrderStatus(row["status"]),
            identifiers=identifiers,
            identifiers_hash=row["identifiers_hash"],
            expires=row.get("expires"),
            not_before=row.get("not_before"),
            not_after=row.get("not_after"),
            error=row.get("error"),
            certificate_id=row.get("certificate_id"),
            replaces=row.get("replaces"),
            profile=row.get("profile"),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def _entity_to_row(self, entity: Order) -> dict:
        ids_json = [{"type": i.type.value, "value": i.value} for i in entity.identifiers]
        return {
            "id": entity.id,
            "account_id": entity.account_id,
            "status": entity.status.value,
            "identifiers": Jsonb(ids_json),
            "identifiers_hash": entity.identifiers_hash,
            "expires": entity.expires,
            "not_before": entity.not_before,
            "not_after": entity.not_after,
            "error": Jsonb(entity.error) if entity.error is not None else None,
            "certificate_id": entity.certificate_id,
            "replaces": entity.replaces,
            "profile": entity.profile,
        }

    def find_by_account(
        self,
        account_id: UUID,
        status: OrderStatus | None = None,
    ) -> list[Order]:
        """Find orders for an account, optionally filtered by status."""
        conditions: dict = {"account_id": account_id}
        if status is not None:
            conditions["status"] = status.value
        return self.find_by(conditions)

    def find_by_account_paginated(
        self,
        account_id: UUID,
        cursor: UUID | None = None,
        limit: int = 50,
    ) -> tuple[list[Order], UUID | None]:
        """Find orders for an account with cursor-based pagination.

        Returns ``(orders, next_cursor)`` where *next_cursor* is the
        last order's ID (to pass as *cursor* for the next page) or
        ``None`` when there are no more results.

        Invalid orders are left out (RFC 8555 §7.1.2.1: the orders list
        "SHOULD NOT include orders that are invalid").
        """
        db = Database.get_instance()
        # Fetch limit+1 to detect whether there is a next page
        fetch_limit = limit + 1
        invalid = OrderStatus.INVALID.value
        if cursor is not None:
            rows = db.fetch_all(
                "SELECT * FROM orders WHERE account_id = %s AND status <> %s AND id > %s "
                "ORDER BY id LIMIT %s",
                (account_id, invalid, cursor, fetch_limit),
                as_dict=True,
            )
        else:
            rows = db.fetch_all(
                "SELECT * FROM orders WHERE account_id = %s AND status <> %s ORDER BY id LIMIT %s",
                (account_id, invalid, fetch_limit),
                as_dict=True,
            )

        orders = [self._row_to_entity(r) for r in rows[:limit]]
        next_cursor = orders[-1].id if len(rows) > limit else None
        return orders, next_cursor

    def search(
        self,
        filters: dict[str, Any],
        limit: int = 50,
        offset: int = 0,
    ) -> list[Order]:
        """Search orders with dynamic filters, newest first.

        Supported filter keys: status, account_id, domain (an identifier of the
        order, exact match), created_before, created_after.
        """
        conditions: list[str] = []
        params: list[Any] = []
        for key, condition in (
            ("status", "status = %s"),
            ("account_id", "account_id = %s"),
            ("created_before", "created_at < %s"),
            ("created_after", "created_at > %s"),
        ):
            if key in filters:
                conditions.append(condition)
                params.append(filters[key])
        if "domain" in filters:
            conditions.append("identifiers @> %s")
            params.append(Jsonb([{"value": filters["domain"]}]))
        where = " AND ".join(conditions) if conditions else "TRUE"
        rows = Database.get_instance().fetch_all(
            f"SELECT * FROM orders WHERE {where} "
            "ORDER BY created_at DESC, id DESC LIMIT %s OFFSET %s",
            (*params, limit, offset),
            as_dict=True,
        )
        return [self._row_to_entity(r) for r in rows]

    def count_by_status(self) -> dict[str, int]:
        """Return the number of orders in each status (zero included)."""
        rows = Database.get_instance().fetch_all(
            "SELECT status, count(*) AS n FROM orders GROUP BY status", as_dict=True
        )
        return {s.value: 0 for s in OrderStatus} | {r["status"]: r["n"] for r in rows}

    def count_per_day(
        self, what: Literal["created", "failed"], start: datetime, end: datetime
    ) -> dict[date, int]:
        """Count orders per UTC day of creation, from *start* until before *end*.

        ``failed`` only counts those that are ``invalid`` now.
        """
        condition = " AND status = 'invalid'" if what == "failed" else ""
        rows = Database.get_instance().fetch_all(
            "SELECT (created_at AT TIME ZONE 'UTC')::date AS day, count(*) AS n "
            f"FROM orders WHERE created_at >= %s AND created_at < %s{condition} GROUP BY 1",
            (start, end),
            as_dict=True,
        )
        return {r["day"]: r["n"] for r in rows}

    def find_pending_for_dedup(
        self,
        account_id: UUID,
        identifiers_hash: str,
    ) -> Order | None:
        """Find a pending/ready order for deduplication (SELECT FOR UPDATE).

        Returns the matching order locked for update, or None.
        Must be called within a UnitOfWork / transaction.
        """
        db = Database.get_instance()
        row = db.fetch_one(
            "SELECT * FROM orders "
            "WHERE account_id = %s "
            "  AND identifiers_hash = %s "
            "  AND status IN (%s, %s) "
            "  AND (expires IS NULL OR expires > now()) "
            "FOR UPDATE",
            (
                account_id,
                identifiers_hash,
                OrderStatus.PENDING.value,
                OrderStatus.READY.value,
            ),
            as_dict=True,
        )
        return self._row_to_entity(row) if row else None

    def find_stale_processing(
        self, stale_threshold_seconds: int = 600, *, conn=None
    ) -> list[Order]:
        """Find orders stuck in PROCESSING longer than the threshold.

        These orders likely belong to an instance that crashed mid-finalization.
        """
        db = conn or Database.get_instance()
        rows = db.fetch_all(
            "SELECT * FROM orders "
            "WHERE status = %s "
            "  AND updated_at < now() - interval '1 second' * %s "
            "ORDER BY updated_at",
            (OrderStatus.PROCESSING.value, stale_threshold_seconds),
            as_dict=True,
        )
        return [self._row_to_entity(r) for r in rows]

    def find_expired_actionable(self, cutoff=None, *, conn=None) -> list[Order]:
        """Find orders whose expires timestamp has passed and are still actionable.

        Parameters
        ----------
        cutoff:
            Optional datetime cutoff.  Defaults to ``now()`` in SQL.

        """
        db = conn or Database.get_instance()
        if cutoff is not None:
            rows = db.fetch_all(
                "SELECT * FROM orders "
                "WHERE expires < %s "
                "  AND status IN (%s, %s, %s) "
                "ORDER BY expires",
                (
                    cutoff,
                    OrderStatus.PENDING.value,
                    OrderStatus.READY.value,
                    OrderStatus.PROCESSING.value,
                ),
                as_dict=True,
            )
        else:
            rows = db.fetch_all(
                "SELECT * FROM orders "
                "WHERE expires < now() "
                "  AND status IN (%s, %s, %s) "
                "ORDER BY expires",
                (
                    OrderStatus.PENDING.value,
                    OrderStatus.READY.value,
                    OrderStatus.PROCESSING.value,
                ),
                as_dict=True,
            )
        return [self._row_to_entity(r) for r in rows]

    def invalidate_open_for_account(self, account_id: UUID, error: dict) -> int:
        """Mark every ``pending`` / ``ready`` order of an account ``invalid``.

        Used when the account is deactivated or revoked (RFC 8555 §7.3.6: the
        server cancels pending operations authorized by the account's key).
        Orders already ``processing`` are left to complete.  Returns the count.
        """
        db = Database.get_instance()
        result = db.execute(
            "UPDATE orders SET status = %s, error = %s "
            "WHERE account_id = %s AND status IN (%s, %s)",
            (
                OrderStatus.INVALID.value,
                Jsonb(error),
                account_id,
                OrderStatus.PENDING.value,
                OrderStatus.READY.value,
            ),
        )
        return result if isinstance(result, int) else 0

    def transition_status(
        self,
        order_id: UUID,
        from_status: OrderStatus,
        to_status: OrderStatus,
        error: dict | None = None,
        certificate_id: UUID | None = None,
        conn=None,
    ) -> Order | None:
        """Atomic compare-and-swap status transition.

        Returns the updated order, or None if the current status did
        not match *from_status*.
        """
        db = conn or Database.get_instance()
        set_parts = ["status = %s"]
        params: list = [to_status.value]

        if error is not None:
            set_parts.append("error = %s")
            params.append(Jsonb(error))
        if certificate_id is not None:
            set_parts.append("certificate_id = %s")
            params.append(certificate_id)

        params.extend([order_id, from_status.value])

        row = db.fetch_one(
            f"UPDATE orders SET {', '.join(set_parts)} WHERE id = %s AND status = %s RETURNING *",
            tuple(params),
            as_dict=True,
        )
        if row is None:
            log.debug(
                "CAS guard failed: order %s not in %s for transition to %s",
                order_id,
                from_status.value,
                to_status.value,
            )
        return self._row_to_entity(row) if row else None

    def find_active_replacing(self, replaces: str) -> Order | None:
        """Return a non-failed order that already replaces the given certID.

        Used to refuse a second concurrent renewal of the same certificate
        (RFC 9773 §5, ``alreadyReplaced``).
        """
        db = Database.get_instance()
        row = db.fetch_one(
            "SELECT * FROM orders "
            "WHERE replaces = %s AND status IN (%s, %s, %s, %s) "
            "ORDER BY created_at LIMIT 1",
            (
                replaces,
                OrderStatus.PENDING.value,
                OrderStatus.READY.value,
                OrderStatus.PROCESSING.value,
                OrderStatus.VALID.value,
            ),
            as_dict=True,
        )
        return self._row_to_entity(row) if row else None

    def set_replaces(self, order_id: UUID, replaces: str) -> Order | None:
        """Record the ARI certID an order replaces, unless one is already set.

        Returns the updated order, or ``None`` when the order already
        carries a ``replaces`` value (or does not exist).
        """
        db = Database.get_instance()
        row = db.fetch_one(
            "UPDATE orders SET replaces = %s WHERE id = %s AND replaces IS NULL RETURNING *",
            (replaces, order_id),
            as_dict=True,
        )
        return self._row_to_entity(row) if row else None

    def link_authorization(self, order_id: UUID, authz_id: UUID) -> None:
        """Insert a row into the order_authorizations join table."""
        db = Database.get_instance()
        db.execute(
            "INSERT INTO order_authorizations (order_id, authorization_id) "
            "VALUES (%s, %s) "
            "ON CONFLICT DO NOTHING",
            (order_id, authz_id),
        )

    def find_authorization_ids(self, order_id: UUID) -> list[UUID]:
        """Return authorization IDs linked to an order."""
        db = Database.get_instance()
        rows = db.fetch_all(
            "SELECT authorization_id FROM order_authorizations WHERE order_id = %s",
            (order_id,),
            as_dict=True,
        )
        return [r["authorization_id"] for r in rows]

    def find_actionable_with_lapsed_authorization(self, *, conn=None) -> list[Order]:
        """Find pending/ready orders holding a valid authorization past its expiry."""
        db = conn or Database.get_instance()
        rows = db.fetch_all(
            "SELECT DISTINCT o.* FROM orders o "
            "JOIN order_authorizations oa ON oa.order_id = o.id "
            "JOIN authorizations a ON a.id = oa.authorization_id "
            "WHERE o.status IN (%s, %s) AND a.status = %s AND a.expires <= now()",
            (
                OrderStatus.PENDING.value,
                OrderStatus.READY.value,
                AuthorizationStatus.VALID.value,
            ),
            as_dict=True,
        )
        return [self._row_to_entity(r) for r in rows]

    def find_orders_by_authorization(self, authz_id: UUID) -> list[Order]:
        """Return orders linked to an authorization via the join table."""
        db = Database.get_instance()
        rows = db.fetch_all(
            "SELECT o.* FROM orders o "
            "JOIN order_authorizations oa ON oa.order_id = o.id "
            "WHERE oa.authorization_id = %s",
            (authz_id,),
            as_dict=True,
        )
        return [self._row_to_entity(r) for r in rows]

    def count_orders_since(self, account_id: UUID, since: datetime) -> int:
        """Count orders created by an account since a given timestamp.

        Used for per-account quota enforcement.
        """
        db = Database.get_instance()
        result = db.fetch_value(
            "SELECT COUNT(*) FROM orders WHERE account_id = %s AND created_at >= %s",
            (account_id, since),
        )
        return result if isinstance(result, int) else 0

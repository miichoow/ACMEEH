"""Certificate repository."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any, Literal

from pypgkit import BaseRepository, Database

from acmeeh.core.types import RevocationReason
from acmeeh.models.certificate import Certificate

if TYPE_CHECKING:
    from collections.abc import Iterator
    from datetime import date, datetime
    from uuid import UUID

log = logging.getLogger(__name__)


class CertificateRepository(BaseRepository[Certificate]):
    table_name = "certificates"
    primary_key = "id"

    def _row_to_entity(self, row: dict) -> Certificate:
        reason = row.get("revocation_reason")
        return Certificate(
            id=row["id"],
            account_id=row["account_id"],
            order_id=row["order_id"],
            serial_number=row["serial_number"],
            fingerprint=row["fingerprint"],
            pem_chain=row["pem_chain"],
            not_before_cert=row["not_before_cert"],
            not_after_cert=row["not_after_cert"],
            revoked_at=row.get("revoked_at"),
            revocation_reason=RevocationReason(reason) if reason is not None else None,
            public_key_fingerprint=row.get("public_key_fingerprint"),
            san_values=row.get("san_values"),
            renewal_requested_at=row.get("renewal_requested_at"),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def _entity_to_row(self, entity: Certificate) -> dict:
        from psycopg.types.json import Jsonb

        row = {
            "id": entity.id,
            "account_id": entity.account_id,
            "order_id": entity.order_id,
            "serial_number": entity.serial_number,
            "fingerprint": entity.fingerprint,
            "pem_chain": entity.pem_chain,
            "not_before_cert": entity.not_before_cert,
            "not_after_cert": entity.not_after_cert,
            "revoked_at": entity.revoked_at,
            "revocation_reason": (
                entity.revocation_reason.value if entity.revocation_reason is not None else None
            ),
        }
        if entity.public_key_fingerprint is not None:
            row["public_key_fingerprint"] = entity.public_key_fingerprint
        if entity.san_values is not None:
            row["san_values"] = Jsonb(entity.san_values)
        return row

    def find_by_serial(self, serial_number: str) -> Certificate | None:
        """Find a certificate by its serial number."""
        return self.find_one_by({"serial_number": serial_number})

    def find_by_fingerprint(self, fingerprint: str) -> Certificate | None:
        """Find a certificate by its fingerprint."""
        return self.find_one_by({"fingerprint": fingerprint})

    def find_by_account(self, account_id: UUID) -> list[Certificate]:
        """Return all certificates for a given account."""
        return self.find_by({"account_id": account_id})

    def revoke(
        self,
        certificate_id: UUID,
        reason: RevocationReason | None = None,
    ) -> Certificate | None:
        """Atomically revoke a certificate (only if not already revoked).

        Returns the updated certificate, or None if it was already
        revoked.
        """
        db = Database.get_instance()
        reason_value = reason.value if reason is not None else RevocationReason.UNSPECIFIED.value
        row = db.fetch_one(
            "UPDATE certificates "
            "SET revoked_at = now(), revocation_reason = %s "
            "WHERE id = %s AND revoked_at IS NULL "
            "RETURNING *",
            (reason_value, certificate_id),
            as_dict=True,
        )
        if row is None:
            log.debug(
                "CAS guard failed: certificate %s already revoked",
                certificate_id,
            )
        return self._row_to_entity(row) if row else None

    def next_serial(self) -> int:
        """Get the next certificate serial number from the database sequence."""
        db = Database.get_instance()
        return db.fetch_value(
            "SELECT nextval('certificate_serial_seq')",
        )

    def find_expiring(self, before: datetime, *, conn=None) -> list[Certificate]:
        """Find non-revoked certificates that are still valid but expire before *before*.

        Certificates that have already expired are left out: a warning that a
        certificate "expires soon" is wrong for one that expired long ago.
        """
        db = conn or Database.get_instance()
        rows = db.fetch_all(
            "SELECT * FROM certificates "
            "WHERE not_after_cert < %s "
            "  AND not_after_cert > now() "
            "  AND revoked_at IS NULL "
            "ORDER BY not_after_cert",
            (before,),
            as_dict=True,
        )
        return [self._row_to_entity(r) for r in rows]

    def find_revoked(self) -> list[Certificate]:
        """Return all revoked certificates (for CRL generation)."""
        db = Database.get_instance()
        rows = db.fetch_all(
            "SELECT * FROM certificates WHERE revoked_at IS NOT NULL ORDER BY revoked_at",
            as_dict=True,
        )
        return [self._row_to_entity(r) for r in rows]

    def count_revoked_since(self, since: datetime) -> int:
        """Count certificates revoked since a given timestamp."""
        db = Database.get_instance()
        count = db.fetch_value(
            "SELECT COUNT(*) FROM certificates WHERE revoked_at IS NOT NULL AND revoked_at > %s",
            (since,),
        )
        return count or 0

    def count_issued_or_in_progress(self, account_id: UUID, since: datetime) -> int:
        """Count certificates issued since *since*, plus those being signed right now.

        Quota enforcement.  A certificate is only stored once signing ends, so an
        order in ``processing`` already holds a slot.  Both counts are taken in ONE
        statement (one snapshot): with two statements an order finishing in between
        would be counted by neither, and a burst of finalizations overshoots.
        """
        db = Database.get_instance()
        result = db.fetch_value(
            "SELECT (SELECT COUNT(*) FROM certificates "
            "        WHERE account_id = %s AND created_at >= %s) "
            "     + (SELECT COUNT(*) FROM orders "
            "        WHERE account_id = %s AND status = %s)",
            (account_id, since, account_id, "processing"),
        )
        return result if isinstance(result, int) else 0

    def find_by_public_key_fingerprint(self, fingerprint: str) -> list[Certificate]:
        """Find certificates matching a SHA-256 hash of the public key DER."""
        db = Database.get_instance()
        rows = db.fetch_all(
            "SELECT * FROM certificates WHERE public_key_fingerprint = %s",
            (fingerprint,),
            as_dict=True,
        )
        return [self._row_to_entity(r) for r in rows]

    def find_valid_certs_for_hosts(
        self,
        hosts: list[str],
        not_after_cutoff: datetime,
        account_id: UUID | None = None,
    ) -> list[Certificate]:
        """Find active certs whose SANs overlap with hosts and expire after cutoff.

        With *account_id* only that account's certificates are considered.
        """
        db = Database.get_instance()
        query = (
            "SELECT * FROM certificates "
            "WHERE san_values ?| %s "
            "  AND revoked_at IS NULL "
            "  AND not_after_cert > %s"
        )
        params: tuple[Any, ...] = (hosts, not_after_cutoff)
        if account_id is not None:
            query += " AND account_id = %s"
            params = (*params, account_id)
        rows = db.fetch_all(query, params, as_dict=True)
        return [self._row_to_entity(r) for r in rows]

    def count_summary(self) -> dict[str, int]:
        """Count the certificates by state.

        ``active``, ``revoked`` and ``expired`` do not overlap: a revoked
        certificate stays ``revoked`` after its expiry.  The ``expiring``
        counts are part of ``active``.
        """
        row = Database.get_instance().fetch_one(
            "SELECT count(*) AS total, "
            "count(*) FILTER (WHERE revoked_at IS NULL AND not_after_cert > now()) AS active, "
            "count(*) FILTER (WHERE revoked_at IS NOT NULL) AS revoked, "
            "count(*) FILTER (WHERE revoked_at IS NULL AND not_after_cert <= now()) AS expired, "
            "count(*) FILTER (WHERE revoked_at IS NULL AND not_after_cert > now() "
            "    AND not_after_cert <= now() + interval '7 days') AS expiring_7_days, "
            "count(*) FILTER (WHERE revoked_at IS NULL AND not_after_cert > now() "
            "    AND not_after_cert <= now() + interval '30 days') AS expiring_30_days "
            "FROM certificates",
            as_dict=True,
        )
        assert row is not None  # noqa: S101 - an aggregate always returns a row
        return dict(row)

    @staticmethod
    def _search_conditions(  # noqa: C901, PLR0912
        filters: dict[str, Any], as_of: datetime | None = None
    ) -> tuple[str, list[Any]]:
        """Return the WHERE clause of a search and its parameters.

        With *as_of*, the active certificates are those that were active at that time.
        """
        conditions = []
        params: list[Any] = []

        if "account_id" in filters:
            conditions.append("account_id = %s")
            params.append(filters["account_id"])
        if "serial" in filters:
            conditions.append("serial_number = %s")
            params.append(filters["serial"])
        if "fingerprint" in filters:
            conditions.append("fingerprint = %s")
            params.append(filters["fingerprint"])
        if "public_key_fingerprint" in filters:
            conditions.append("public_key_fingerprint = %s")
            params.append(filters["public_key_fingerprint"])
        if "eab_kid" in filters:
            conditions.append(
                "account_id IN (SELECT a.id FROM accounts a "
                "JOIN admin.eab_credentials e ON e.id = a.eab_credential_id WHERE e.kid = %s)"
            )
            params.append(filters["eab_kid"])
        if "status" in filters:
            status = filters["status"]
            if status == "revoked":
                conditions.append("revoked_at IS NOT NULL")
            elif status in ("active", "valid") and as_of is not None:
                conditions.append(
                    "(revoked_at IS NULL OR revoked_at >= %s) AND not_after_cert > %s"
                )
                params.extend([as_of, as_of])
            elif status in ("active", "valid"):
                conditions.append("revoked_at IS NULL AND not_after_cert > now()")
            elif status == "expired":
                conditions.append("not_after_cert <= now()")
        if "serial_numbers" in filters:
            serial_list = filters["serial_numbers"]
            if serial_list:
                placeholders = ", ".join(["%s"] * len(serial_list))
                conditions.append(f"serial_number IN ({placeholders})")
                params.extend(serial_list)
        if "domain" in filters:
            conditions.append("san_values @> %s::jsonb")
            import json

            params.append(json.dumps([filters["domain"]]))
        if "expiring_before" in filters:
            conditions.append("not_after_cert < %s")
            params.append(filters["expiring_before"])
        if "issued_before" in filters:
            conditions.append("not_before_cert < %s")
            params.append(filters["issued_before"])
        if "issued_after" in filters:
            conditions.append("not_before_cert > %s")
            params.append(filters["issued_after"])

        return " AND ".join(conditions) if conditions else "TRUE", params

    def search(
        self,
        filters: dict,
        limit: int = 50,
        offset: int = 0,
    ) -> list[Certificate]:
        """Search certificates with dynamic filters.

        Supported filter keys: account_id, serial, fingerprint, status,
        domain (SAN match), expiring_before, issued_before, issued_after,
        public_key_fingerprint, eab_kid (of the account).
        """
        db = Database.get_instance()
        where, params = self._search_conditions(filters)
        query = (
            f"SELECT * FROM certificates WHERE {where} "
            "ORDER BY created_at DESC, id DESC LIMIT %s OFFSET %s"
        )
        params.extend([limit, offset])

        rows = db.fetch_all(query, tuple(params), as_dict=True)
        return [self._row_to_entity(r) for r in rows]

    def count_matching(self, filters: dict[str, Any]) -> int:
        """Count the certificates that :meth:`search` finds."""
        where, params = self._search_conditions(filters)
        return Database.get_instance().fetch_value(
            f"SELECT count(*) FROM certificates WHERE {where}", tuple(params)
        )

    def count_as_of_now(self, filters: dict[str, Any]) -> tuple[int, datetime]:
        """Count the matching certificates; also return the time, for :meth:`iter_pages`."""
        row = Database.get_instance().fetch_one("SELECT now() AS as_of", as_dict=True)
        assert row is not None  # noqa: S101 - there is always a row
        where, params = self._search_conditions(filters, row["as_of"])
        count = Database.get_instance().fetch_value(
            f"SELECT count(*) FROM certificates WHERE {where}", tuple(params)
        )
        return count, row["as_of"]

    def request_renewal(self, filters: dict[str, Any]) -> int:
        """Record that the matching certificates have to be renewed now; return their number."""
        where, params = self._search_conditions(filters)
        return Database.get_instance().fetch_value(
            "WITH requested AS (UPDATE certificates SET renewal_requested_at = now() "
            f"WHERE {where} RETURNING 1) SELECT count(*) FROM requested",
            tuple(params),
        )

    def iter_pages(
        self, filters: dict[str, Any], page_size: int = 1000, as_of: datetime | None = None
    ) -> Iterator[list[Certificate]]:
        """Yield every matching certificate, newest first, with an empty ``pem_chain``.

        No connection is held between two pages, however slow the reader is.  There is
        always at least one page, which may be empty.  With *as_of*, the certificates
        that are revoked or expire in the meantime are still among the active ones.
        """
        where, params = self._search_conditions(filters, as_of)
        after: tuple[Any, ...] = ()
        while True:
            cursor = " AND (created_at, id) < (%s, %s)" if after else ""
            rows = Database.get_instance().fetch_all(
                "SELECT id, account_id, order_id, serial_number, fingerprint, '' AS pem_chain, "
                "not_before_cert, not_after_cert, revoked_at, revocation_reason, "
                "public_key_fingerprint, san_values, renewal_requested_at, created_at, updated_at "
                f"FROM certificates WHERE {where}{cursor} "
                "ORDER BY created_at DESC, id DESC LIMIT %s",
                (*params, *after, page_size),
                as_dict=True,
            )
            yield [self._row_to_entity(r) for r in rows]
            if len(rows) < page_size:
                return
            after = (rows[-1]["created_at"], rows[-1]["id"])

    def count_per_day(
        self, what: Literal["issued", "revoked", "expiring"], start: datetime, end: datetime
    ) -> dict[date, int]:
        """Count certificates per UTC day, from *start* until before *end*.

        ``expiring`` counts those that expire on that day and are not revoked.
        """
        column, condition = {
            "issued": ("created_at", ""),
            "revoked": ("revoked_at", ""),
            "expiring": ("not_after_cert", " AND revoked_at IS NULL"),
        }[what]
        rows = Database.get_instance().fetch_all(
            f"SELECT ({column} AT TIME ZONE 'UTC')::date AS day, count(*) AS n "
            f"FROM certificates WHERE {column} >= %s AND {column} < %s{condition} GROUP BY 1",
            (start, end),
            as_dict=True,
        )
        return {r["day"]: r["n"] for r in rows}

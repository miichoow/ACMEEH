"""Admin API data access layer."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from psycopg.types.json import Jsonb
from pypgkit import BaseRepository, Database

from acmeeh.admin.models import (
    AdminUser,
    AllowedIdentifier,
    AuditLogEntry,
    CsrProfile,
    EabCredential,
)
from acmeeh.core.types import AdminRole
from acmeeh.db.unit_of_work import UnitOfWork
from acmeeh.repositories.account import account_row, contact_row

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable
    from uuid import UUID

    from acmeeh.models.account import Account, AccountContact


class AdminUserRepository(BaseRepository[AdminUser]):
    schema = "admin"
    table_name = "users"
    primary_key = "id"

    def _row_to_entity(self, row: dict) -> AdminUser:
        return AdminUser(
            id=row["id"],
            username=row["username"],
            email=row["email"],
            password_hash=row["password_hash"],
            role=AdminRole(row["role"]),
            enabled=row["enabled"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            last_login_at=row.get("last_login_at"),
            password_changed_at=row["password_changed_at"],
        )

    def _entity_to_row(self, entity: AdminUser) -> dict:
        return {
            "id": entity.id,
            "username": entity.username,
            "email": entity.email,
            "password_hash": entity.password_hash,
            "role": entity.role.value,
            "enabled": entity.enabled,
            # Not the default of the column, now(): if the clock of the database is
            # ahead, it would refuse the first tokens of a new user.
            "password_changed_at": entity.password_changed_at,
        }

    def find_all_ordered(self, limit: int | None = None, offset: int = 0) -> list[AdminUser]:
        """Return the users, oldest first; all of them without a *limit*."""
        rows = Database.get_instance().fetch_all(
            "SELECT * FROM admin.users ORDER BY created_at, id LIMIT %s OFFSET %s",
            (limit, offset),
            as_dict=True,
        )
        return [self._row_to_entity(r) for r in rows]

    def find_by_username(self, username: str) -> AdminUser | None:
        """Find a user by username."""
        return self.find_one_by({"username": username})

    def update_password(self, user_id: UUID, password_hash: str) -> AdminUser | None:
        """Update a user's password hash and refuse the tokens issued so far.

        The date comes from the clock that dates the tokens, not from the database's:
        if they disagree, old tokens would stay valid or new ones be refused.
        """
        db = Database.get_instance()
        row = db.fetch_one(
            "UPDATE admin.users "
            "SET password_hash = %s, password_changed_at = %s "
            "WHERE id = %s RETURNING *",
            (password_hash, datetime.now(UTC), user_id),
            as_dict=True,
        )
        return self._row_to_entity(row) if row else None

    def invalidate_tokens(self, user_id: UUID) -> AdminUser | None:
        """Refuse every token issued to a user so far.

        ``password_changed_at`` is the date before which tokens are refused; it has no
        other use.  Moving it also works on nodes that run an older version.  See
        :meth:`update_password` for the clock.
        """
        row = Database.get_instance().fetch_one(
            "UPDATE admin.users SET password_changed_at = %s WHERE id = %s RETURNING *",
            (datetime.now(UTC), user_id),
            as_dict=True,
        )
        return self._row_to_entity(row) if row else None

    def count_enabled_admins(self) -> int:
        """Return the number of enabled users holding the ``admin`` role."""
        db = Database.get_instance()
        row = db.fetch_one(
            "SELECT count(*) AS n FROM admin.users WHERE role = %s AND enabled = true",
            (AdminRole.ADMIN.value,),
            as_dict=True,
        )
        return int(row["n"]) if row else 0

    def update_enabled(self, user_id: UUID, enabled: bool) -> AdminUser | None:
        """Enable or disable a user."""
        db = Database.get_instance()
        row = db.fetch_one(
            "UPDATE admin.users SET enabled = %s WHERE id = %s RETURNING *",
            (enabled, user_id),
            as_dict=True,
        )
        return self._row_to_entity(row) if row else None

    def update_role(self, user_id: UUID, role: AdminRole) -> AdminUser | None:
        """Change a user's role."""
        db = Database.get_instance()
        row = db.fetch_one(
            "UPDATE admin.users SET role = %s WHERE id = %s RETURNING *",
            (role.value, user_id),
            as_dict=True,
        )
        return self._row_to_entity(row) if row else None

    def update_email(self, user_id: UUID, email: str) -> AdminUser | None:
        """Change a user's e-mail address."""
        db = Database.get_instance()
        row = db.fetch_one(
            "UPDATE admin.users SET email = %s WHERE id = %s RETURNING *",
            (email, user_id),
            as_dict=True,
        )
        return self._row_to_entity(row) if row else None

    def update_last_login(self, user_id: UUID) -> None:
        """Touch last_login_at timestamp."""
        db = Database.get_instance()
        db.execute(
            "UPDATE admin.users SET last_login_at = now() WHERE id = %s",
            (user_id,),
        )

    def count_all(self) -> int:
        """Return the total number of admin users."""
        db = Database.get_instance()
        return db.fetch_value("SELECT count(*) FROM admin.users")


def audit_row(entity: AuditLogEntry) -> dict:
    """Return the ``admin.audit_log`` columns of *entity*."""
    row: dict = {
        "id": entity.id,
        "action": entity.action,
    }
    if entity.user_id is not None:
        row["user_id"] = entity.user_id
    if entity.target_user_id is not None:
        row["target_user_id"] = entity.target_user_id
    if entity.details is not None:
        row["details"] = Jsonb(entity.details)
    if entity.ip_address is not None:
        row["ip_address"] = entity.ip_address
    return row


class AuditLogRepository(BaseRepository[AuditLogEntry]):
    schema = "admin"
    table_name = "audit_log"
    primary_key = "id"

    def _row_to_entity(self, row: dict) -> AuditLogEntry:
        return AuditLogEntry(
            id=row["id"],
            user_id=row.get("user_id"),
            action=row["action"],
            target_user_id=row.get("target_user_id"),
            details=row.get("details"),
            ip_address=row.get("ip_address"),
            created_at=row["created_at"],
        )

    def _entity_to_row(self, entity: AuditLogEntry) -> dict:
        return audit_row(entity)

    def find_by_user(self, user_id: UUID, limit: int = 100) -> list[AuditLogEntry]:
        """Return recent audit log entries for a specific user."""
        db = Database.get_instance()
        rows = db.fetch_all(
            "SELECT * FROM admin.audit_log WHERE user_id = %s ORDER BY created_at DESC LIMIT %s",
            (user_id, limit),
            as_dict=True,
        )
        return [self._row_to_entity(r) for r in rows]

    def find_recent(
        self,
        limit: int = 100,
        before_id: UUID | None = None,
    ) -> list[AuditLogEntry]:
        """Return the most recent audit log entries, optionally only those older than *before_id*."""
        return self.search({}, limit, before_id=before_id)

    def delete_older_than(self, days: int) -> int:
        """Delete audit log entries older than *days*.

        Returns the number of deleted entries.
        """
        db = Database.get_instance()
        return db.execute(
            "DELETE FROM admin.audit_log WHERE created_at < now() - make_interval(days => %s)",
            (days,),
        )

    def search(
        self,
        filters: dict,
        limit: int = 1000,
        before_id: UUID | None = None,
    ) -> list[AuditLogEntry]:
        """Search audit log entries with filters, newest first.

        *before_id* is a keyset cursor: only entries strictly older than that entry
        (by ``created_at``, ties broken by ``id``) are returned.
        """
        db = Database.get_instance()
        conditions = []
        params = []

        if "action" in filters:
            conditions.append("action = %s")
            params.append(filters["action"])
        if "user_id" in filters:
            conditions.append("user_id = %s")
            params.append(filters["user_id"])
        if "since" in filters:
            conditions.append("created_at >= %s")
            params.append(filters["since"])
        if "until" in filters:
            conditions.append("created_at <= %s")
            params.append(filters["until"])

        if before_id is not None:
            conditions.append(
                "(created_at, id) < (SELECT created_at, id FROM admin.audit_log WHERE id = %s)"
            )
            params.append(before_id)

        where = " AND ".join(conditions) if conditions else "TRUE"
        query = (
            f"SELECT * FROM admin.audit_log WHERE {where} "  # noqa: S608
            "ORDER BY created_at DESC, id DESC LIMIT %s"
        )
        params.append(limit)

        rows = db.fetch_all(query, tuple(params), as_dict=True)
        return [self._row_to_entity(r) for r in rows]


# SQL fragment selecting every account an EAB credential grants rights to:
# the accounts registered with it (immutable ``accounts.eab_credential_id``,
# so all accounts of a reusable EAB are covered) plus the account it is
# currently bound to (covers an existing account re-registered with this EAB,
# which only moves the mutable ``eab_credentials.account_id`` pointer).
# Takes the EAB id twice.
_EAB_ACCOUNTS_PREDICATE = (
    "(a.eab_credential_id = %s "
    "OR a.id = (SELECT ec.account_id FROM admin.eab_credentials ec WHERE ec.id = %s))"
)

# Same account set as above for the *other* EABs, used to keep a grant that a
# second EAB still provides.  Takes the removed EAB id, aliased ``ec2``.
_OTHER_EAB_GRANTS_ACCOUNT = "(ec2.id = a.eab_credential_id OR ec2.account_id = a.id)"


# Copying the links of an EAB to an account and changing them on the accounts exclude each
# other. Otherwise a copy that has read a domain (or profile) but not written it yet would give
# it back to the account right after its removal. Changes wait for the copies in progress; a
# later copy reads the new links.
_LOCK_LINKS_FOR_CHANGE_SQL = "SELECT 1 FROM admin.eab_credentials WHERE id = %s FOR UPDATE"
_LOCK_LINKS_BY_KID_SQL = "SELECT 1 FROM admin.eab_credentials WHERE kid = %s FOR SHARE"
_LOCK_LINKS_BY_ACCOUNT_SQL = (
    "SELECT 1 FROM admin.eab_credentials "
    "WHERE id = (SELECT eab_credential_id FROM accounts WHERE id = %s) FOR SHARE"
)

# Takes a place on an EAB credential.  Parameters: id, HMAC key that verified the signature,
# ``acme.eab_reusable``.  No row: revoked, rotated since the verification, or full.
# ``used`` counts for one account: older nodes set it without knowing the counter.
_RESERVE_ACCOUNT_SQL = """
UPDATE admin.eab_credentials
   SET accounts_registered = GREATEST(accounts_registered, used::int) + 1,
       used = true,
       used_at = COALESCE(used_at, now())
 WHERE id = %s
   AND revoked = false
   AND hmac_key = %s
   AND (CASE
          WHEN max_accounts = 0 THEN true
          WHEN max_accounts IS NULL AND %s THEN true
          ELSE GREATEST(accounts_registered, used::int) < COALESCE(max_accounts, 1)
        END)
RETURNING id
"""


class EabCredentialRepository(BaseRepository[EabCredential]):
    schema = "admin"
    table_name = "eab_credentials"
    primary_key = "id"

    def _row_to_entity(self, row: dict) -> EabCredential:
        return EabCredential(
            id=row["id"],
            kid=row["kid"],
            hmac_key=row["hmac_key"],
            label=row.get("label", ""),
            account_id=row.get("account_id"),
            created_by=row.get("created_by"),
            used=row.get("used", False),
            used_at=row.get("used_at"),
            revoked=row.get("revoked", False),
            created_at=row["created_at"],
            max_accounts=row.get("max_accounts"),
            accounts_registered=row.get("accounts_registered", 0),
            hmac_rotated_at=row.get("hmac_rotated_at"),
        )

    def _entity_to_row(self, entity: EabCredential) -> dict:
        row: dict = {
            "id": entity.id,
            "kid": entity.kid,
            "hmac_key": entity.hmac_key,
            "label": entity.label,
            "used": entity.used,
            "revoked": entity.revoked,
        }
        if entity.created_by is not None:
            row["created_by"] = entity.created_by
        if entity.account_id is not None:
            row["account_id"] = entity.account_id
        if entity.max_accounts is not None:
            row["max_accounts"] = entity.max_accounts
        return row

    def find_by_kid(self, kid: str) -> EabCredential | None:
        """Find an EAB credential by its Key ID."""
        return self.find_one_by({"kid": kid})

    def find_all_ordered(
        self,
        filters: dict[str, Any] | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[EabCredential]:
        """Return the EAB credentials, newest first; all of them without a *limit*.

        Supported filters: ``kid`` (exact), ``label`` (part of it, in any case) and ``revoked``.
        """
        filters = filters or {}
        conditions: list[str] = []
        params: list[Any] = []
        if "kid" in filters:
            conditions.append("kid = %s")
            params.append(filters["kid"])
        if "label" in filters:
            conditions.append("position(lower(%s) in lower(label)) > 0")
            params.append(filters["label"])
        if "revoked" in filters:
            conditions.append("revoked = %s")
            params.append(filters["revoked"])
        where = " AND ".join(conditions) or "TRUE"
        rows = Database.get_instance().fetch_all(
            f"SELECT * FROM admin.eab_credentials WHERE {where} "
            "ORDER BY created_at DESC, id DESC LIMIT %s OFFSET %s",
            (*params, limit, offset),
            as_dict=True,
        )
        return [self._row_to_entity(r) for r in rows]

    def register_account(
        self,
        cred: EabCredential,
        account: Account,
        contacts: Iterable[AccountContact],
        *,
        reusable_default: bool,
    ) -> bool:
        """Create *account* and its contacts on a place of *cred*, all or nothing.

        ``cred.hmac_key`` must be the key that verified the registration: a rotation
        made since then refuses it.  The row lock is held until the commit, so a
        concurrent revocation of the credential either comes first (nothing is
        written) or waits, and its cascade then sees the account.

        Returns ``False``, with nothing written, when no place could be taken.
        """
        with UnitOfWork(Database.get_instance()) as uow:
            reserved = uow.fetch_one(
                _RESERVE_ACCOUNT_SQL, (cred.id, cred.hmac_key, reusable_default)
            )
            if reserved is None:
                return False
            uow.insert("accounts", account_row(account))
            for contact in contacts:
                uow.insert("account_contacts", contact_row(contact))
            uow.execute(
                "UPDATE admin.eab_credentials SET account_id = %s WHERE id = %s",
                (account.id, cred.id),
            )
        return True

    def update_max_accounts(
        self,
        cred_id: UUID,
        max_accounts: int | None,
        build_audit: Callable[[EabCredential, EabCredential, int], AuditLogEntry],
    ) -> tuple[EabCredential, AuditLogEntry] | None:
        """Change the account limit and write its audit entry in one transaction.

        *build_audit* receives the credential before and after, and the number of its
        valid accounts.  Returns ``None`` when the credential is absent or revoked.
        """
        with UnitOfWork(Database.get_instance()) as uow:
            row = uow.fetch_one(
                "SELECT * FROM admin.eab_credentials WHERE id = %s AND revoked = false FOR UPDATE",
                (cred_id,),
            )
            if row is None:
                return None
            old = self._row_to_entity(row)
            updated = uow.fetch_one(
                "UPDATE admin.eab_credentials SET max_accounts = %s WHERE id = %s RETURNING *",
                (max_accounts, cred_id),
            )
            active = uow.fetch_one(
                "SELECT count(*) AS n FROM accounts "
                "WHERE eab_credential_id = %s AND status = 'valid'",
                (cred_id,),
            )
            assert updated is not None  # noqa: S101 - the row is locked
            assert active is not None  # noqa: S101 - count(*) always returns a row
            new = self._row_to_entity(updated)
            entry = build_audit(old, new, active["n"])
            uow.insert("admin.audit_log", audit_row(entry))
        return new, entry

    def update_label(
        self,
        cred_id: UUID,
        label: str,
        build_audit: Callable[[EabCredential, EabCredential], AuditLogEntry],
    ) -> tuple[EabCredential, AuditLogEntry] | None:
        """Change the label and write its audit entry in one transaction.

        *build_audit* receives the credential before and after.  Returns ``None`` when
        the credential is absent or revoked.
        """
        with UnitOfWork(Database.get_instance()) as uow:
            row = uow.fetch_one(
                "SELECT * FROM admin.eab_credentials WHERE id = %s AND revoked = false FOR UPDATE",
                (cred_id,),
            )
            if row is None:
                return None
            updated = uow.fetch_one(
                "UPDATE admin.eab_credentials SET label = %s WHERE id = %s RETURNING *",
                (label, cred_id),
            )
            assert updated is not None  # noqa: S101 - the row is locked
            new = self._row_to_entity(updated)
            entry = build_audit(self._row_to_entity(row), new)
            uow.insert("admin.audit_log", audit_row(entry))
        return new, entry

    def count_active_accounts(self, cred_ids: list[UUID]) -> dict[UUID, int]:
        """Return the number of valid accounts per credential (absent means none)."""
        if not cred_ids:
            return {}
        rows = Database.get_instance().fetch_all(
            "SELECT eab_credential_id, count(*) AS n FROM accounts "
            "WHERE eab_credential_id = ANY(%s) AND status = 'valid' "
            "GROUP BY eab_credential_id",
            (cred_ids,),
            as_dict=True,
        )
        return {r["eab_credential_id"]: r["n"] for r in rows}

    def rotate_hmac(
        self, cred_id: UUID, hmac_key: str, audit: AuditLogEntry
    ) -> EabCredential | None:
        """Replace the HMAC key and store *audit* in one transaction.

        Should the audit entry fail, the former key stays valid: the admin would never
        have seen the new one.  Returns ``None`` when the credential is absent or revoked.
        """
        with UnitOfWork(Database.get_instance()) as uow:
            row = uow.fetch_one(
                "UPDATE admin.eab_credentials SET hmac_key = %s, hmac_rotated_at = now() "
                "WHERE id = %s AND revoked = false RETURNING *",
                (hmac_key, cred_id),
            )
            if row is None:
                return None
            uow.insert("admin.audit_log", audit_row(audit))
        return self._row_to_entity(row)

    def revoke(self, cred_id: UUID) -> EabCredential | None:
        """Revoke an EAB credential."""
        db = Database.get_instance()
        row = db.fetch_one(
            "UPDATE admin.eab_credentials SET revoked = true WHERE id = %s RETURNING *",
            (cred_id,),
            as_dict=True,
        )
        return self._row_to_entity(row) if row else None

    # -- EAB ↔ Allowed Identifier linkage --

    def add_identifier_association(self, eab_id: UUID, identifier_id: UUID) -> None:
        """Link an allowed identifier to an EAB credential."""
        db = Database.get_instance()
        db.execute(
            "INSERT INTO admin.eab_allowed_identifiers "
            "(eab_credential_id, allowed_identifier_id) VALUES (%s, %s) "
            "ON CONFLICT DO NOTHING",
            (eab_id, identifier_id),
        )

    def remove_identifier_association(self, eab_id: UUID, identifier_id: UUID) -> None:
        """Unlink an allowed identifier from an EAB credential."""
        db = Database.get_instance()
        db.execute(
            "DELETE FROM admin.eab_allowed_identifiers "
            "WHERE eab_credential_id = %s AND allowed_identifier_id = %s",
            (eab_id, identifier_id),
        )

    def propagate_identifier_add(self, eab_id: UUID, identifier_id: UUID) -> None:
        """Copy an identifier to every account that holds this EAB.

        Covers all accounts registered with the credential (``reusable`` EABs
        can have several) as well as the account it is currently bound to.
        No-op when no account uses the EAB. Mirrors ``copy_to_account_by_kid``
        so linkage edits made after registration take effect without
        requiring the ACME client to re-register.
        """
        db = Database.get_instance()
        db.execute(
            "INSERT INTO admin.account_allowed_identifiers "
            "(allowed_identifier_id, account_id) "
            "SELECT %s, a.id FROM accounts a "
            f"WHERE {_EAB_ACCOUNTS_PREDICATE} "
            "ON CONFLICT DO NOTHING",
            (identifier_id, eab_id, eab_id),
        )

    def propagate_identifier_remove(self, eab_id: UUID, identifier_id: UUID) -> None:
        """Remove the identifier from every account that holds this EAB.

        Only deletes an ``account_allowed_identifiers`` row when no *other*
        EAB held by the same account still grants the identifier, so coverage
        from additional EABs is preserved. Direct admin assignments made via
        ``/allowed-identifiers/{id}/accounts`` share the same row and cannot be
        distinguished from EAB-derived ones; removing the EAB link revokes them
        too.
        """
        with UnitOfWork(Database.get_instance()) as uow:
            uow.execute(_LOCK_LINKS_FOR_CHANGE_SQL, (eab_id,))
            uow.execute(
                "DELETE FROM admin.account_allowed_identifiers aai "
                "USING accounts a "
                "WHERE aai.allowed_identifier_id = %s "
                "  AND aai.account_id = a.id "
                f"  AND {_EAB_ACCOUNTS_PREDICATE} "
                "  AND NOT EXISTS ("
                "    SELECT 1 FROM admin.eab_allowed_identifiers eai2 "
                "    JOIN admin.eab_credentials ec2 "
                "      ON ec2.id = eai2.eab_credential_id "
                "    WHERE eai2.allowed_identifier_id = aai.allowed_identifier_id "
                "      AND ec2.id <> %s "
                f"      AND {_OTHER_EAB_GRANTS_ACCOUNT}"
                "  )",
                (identifier_id, eab_id, eab_id, eab_id),
            )

    def find_identifiers_for_eab(
        self, eab_id: UUID, limit: int | None = None, offset: int = 0
    ) -> list[AllowedIdentifier]:
        """Return the allowed identifiers linked to an EAB credential, newest first."""
        db = Database.get_instance()
        rows = db.fetch_all(
            "SELECT ai.* "
            "FROM admin.allowed_identifiers ai "
            "JOIN admin.eab_allowed_identifiers eai "
            "  ON eai.allowed_identifier_id = ai.id "
            "WHERE eai.eab_credential_id = %s "
            "ORDER BY ai.created_at DESC, ai.id DESC LIMIT %s OFFSET %s",
            (eab_id, limit, offset),
            as_dict=True,
        )
        return [
            AllowedIdentifier(
                id=r["id"],
                identifier_type=r["identifier_type"],
                identifier_value=r["identifier_value"],
                created_by=r.get("created_by"),
                created_at=r["created_at"],
            )
            for r in rows
        ]

    # -- EAB ↔ CSR Profile linkage --

    def assign_csr_profile(
        self,
        eab_id: UUID,
        profile_id: UUID,
        assigned_by: UUID | None = None,
    ) -> None:
        """Assign a CSR profile to an EAB credential (UPSERT)."""
        db = Database.get_instance()
        db.execute(
            "INSERT INTO admin.eab_csr_profiles "
            "(eab_credential_id, csr_profile_id, assigned_by) "
            "VALUES (%s, %s, %s) "
            "ON CONFLICT (eab_credential_id) DO UPDATE "
            "SET csr_profile_id = EXCLUDED.csr_profile_id, "
            "    assigned_by = EXCLUDED.assigned_by",
            (eab_id, profile_id, assigned_by),
        )

    def unassign_csr_profile(self, eab_id: UUID, profile_id: UUID) -> None:
        """Remove the CSR profile assignment from an EAB credential."""
        db = Database.get_instance()
        db.execute(
            "DELETE FROM admin.eab_csr_profiles "
            "WHERE eab_credential_id = %s AND csr_profile_id = %s",
            (eab_id, profile_id),
        )

    def propagate_csr_profile_assign(
        self,
        eab_id: UUID,
        profile_id: UUID,
        assigned_by: UUID | None = None,
    ) -> None:
        """Upsert the CSR profile onto every account that holds this EAB.

        No-op when no account uses the EAB.
        """
        with UnitOfWork(Database.get_instance()) as uow:
            uow.execute(_LOCK_LINKS_FOR_CHANGE_SQL, (eab_id,))
            uow.execute(
                "INSERT INTO admin.account_csr_profiles "
                "(account_id, csr_profile_id, assigned_by) "
                "SELECT a.id, %s, %s FROM accounts a "
                f"WHERE {_EAB_ACCOUNTS_PREDICATE} "
                "ON CONFLICT (account_id) DO UPDATE "
                "SET csr_profile_id = EXCLUDED.csr_profile_id, "
                "    assigned_by = EXCLUDED.assigned_by",
                (profile_id, assigned_by, eab_id, eab_id),
            )

    def propagate_csr_profile_unassign(self, eab_id: UUID, profile_id: UUID) -> None:
        """Remove the CSR profile from every account that holds this EAB.

        Only deletes an ``account_csr_profiles`` row when it matches the
        removed profile *and* no other EAB held by the same account still
        assigns it.
        """
        with UnitOfWork(Database.get_instance()) as uow:
            uow.execute(_LOCK_LINKS_FOR_CHANGE_SQL, (eab_id,))
            uow.execute(
                "DELETE FROM admin.account_csr_profiles acp "
                "USING accounts a "
                "WHERE acp.csr_profile_id = %s "
                "  AND acp.account_id = a.id "
                f"  AND {_EAB_ACCOUNTS_PREDICATE} "
                "  AND NOT EXISTS ("
                "    SELECT 1 FROM admin.eab_csr_profiles ecp2 "
                "    JOIN admin.eab_credentials ec2 "
                "      ON ec2.id = ecp2.eab_credential_id "
                "    WHERE ecp2.csr_profile_id = acp.csr_profile_id "
                "      AND ec2.id <> %s "
                f"      AND {_OTHER_EAB_GRANTS_ACCOUNT}"
                "  )",
                (profile_id, eab_id, eab_id, eab_id),
            )

    def find_csr_profile_for_eab(self, eab_id: UUID) -> CsrProfile | None:
        """Return the CSR profile assigned to an EAB credential, or None."""
        db = Database.get_instance()
        row = db.fetch_one(
            "SELECT cp.* "
            "FROM admin.csr_profiles cp "
            "JOIN admin.eab_csr_profiles ecp "
            "  ON ecp.csr_profile_id = cp.id "
            "WHERE ecp.eab_credential_id = %s",
            (eab_id,),
            as_dict=True,
        )
        if row is None:
            return None
        return CsrProfile(
            id=row["id"],
            name=row["name"],
            profile_data=row["profile_data"],
            description=row.get("description", ""),
            created_by=row.get("created_by"),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    # -- Account binding (called by AccountService) --

    def bind_account(self, kid: str, account_id: UUID) -> None:
        """Bind an EAB credential to an account (without marking as used)."""
        db = Database.get_instance()
        db.execute(
            "UPDATE admin.eab_credentials SET account_id = %s WHERE kid = %s AND revoked = false",
            (account_id, kid),
        )

    def copy_to_account_by_kid(self, kid: str, account_id: UUID) -> None:
        """Copy EAB-linked identifiers and CSR profile to the account."""
        with UnitOfWork(Database.get_instance()) as uow:
            uow.execute(_LOCK_LINKS_BY_KID_SQL, (kid,))
            # Copy allowed identifiers
            uow.execute(
                "INSERT INTO admin.account_allowed_identifiers "
                "(allowed_identifier_id, account_id) "
                "SELECT eai.allowed_identifier_id, %s "
                "FROM admin.eab_allowed_identifiers eai "
                "JOIN admin.eab_credentials ec ON ec.id = eai.eab_credential_id "
                "WHERE ec.kid = %s "
                "ON CONFLICT DO NOTHING",
                (account_id, kid),
            )
            # Copy CSR profile
            uow.execute(
                "INSERT INTO admin.account_csr_profiles "
                "(account_id, csr_profile_id, assigned_by) "
                "SELECT %s, ecp.csr_profile_id, ecp.assigned_by "
                "FROM admin.eab_csr_profiles ecp "
                "JOIN admin.eab_credentials ec ON ec.id = ecp.eab_credential_id "
                "WHERE ec.kid = %s "
                "ON CONFLICT (account_id) DO UPDATE "
                "SET csr_profile_id = EXCLUDED.csr_profile_id, "
                "    assigned_by = EXCLUDED.assigned_by",
                (account_id, kid),
            )

    def sync_linkage_to_account(self, account_id: UUID) -> None:
        """Sync EAB-linked identifiers and CSR profile to an account.

        Joins via accounts.eab_credential_id (immutable, set at registration)
        rather than eab_credentials.account_id (mutable back-pointer that
        bind_account() overwrites on every reusable-EAB registration).
        Using the mutable pointer meant that with eab_reusable=true only the
        last account to call bind_account() could see the EAB's identifiers
        via this sync; all earlier accounts got zero rows.
        """
        with UnitOfWork(Database.get_instance()) as uow:
            uow.execute(_LOCK_LINKS_BY_ACCOUNT_SQL, (account_id,))
            # Copy allowed identifiers via the immutable accounts.eab_credential_id
            uow.execute(
                "INSERT INTO admin.account_allowed_identifiers "
                "(allowed_identifier_id, account_id) "
                "SELECT eai.allowed_identifier_id, %s "
                "FROM admin.eab_allowed_identifiers eai "
                "JOIN accounts a ON a.eab_credential_id = eai.eab_credential_id "
                "WHERE a.id = %s "
                "ON CONFLICT DO NOTHING",
                (account_id, account_id),
            )
            # Copy CSR profile via the immutable accounts.eab_credential_id
            uow.execute(
                "INSERT INTO admin.account_csr_profiles "
                "(account_id, csr_profile_id, assigned_by) "
                "SELECT %s, ecp.csr_profile_id, ecp.assigned_by "
                "FROM admin.eab_csr_profiles ecp "
                "JOIN accounts a ON a.eab_credential_id = ecp.eab_credential_id "
                "WHERE a.id = %s "
                "LIMIT 1 "
                "ON CONFLICT (account_id) DO UPDATE "
                "SET csr_profile_id = EXCLUDED.csr_profile_id, "
                "    assigned_by = EXCLUDED.assigned_by",
                (account_id, account_id),
            )


class AllowedIdentifierRepository(BaseRepository[AllowedIdentifier]):
    schema = "admin"
    table_name = "allowed_identifiers"
    primary_key = "id"

    def _row_to_entity(self, row: dict) -> AllowedIdentifier:
        return AllowedIdentifier(
            id=row["id"],
            identifier_type=row["identifier_type"],
            identifier_value=row["identifier_value"],
            created_by=row.get("created_by"),
            created_at=row["created_at"],
        )

    def _entity_to_row(self, entity: AllowedIdentifier) -> dict:
        row: dict = {
            "id": entity.id,
            "identifier_type": entity.identifier_type,
            "identifier_value": entity.identifier_value,
        }
        if entity.created_by is not None:
            row["created_by"] = entity.created_by
        return row

    def find_all_with_accounts(
        self,
        filters: dict[str, Any] | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[tuple]:
        """Return the identifiers with their account IDs, newest first.

        Supported filters: ``type``, and ``values``, the accepted spellings of one
        identifier in lower case (old entries may be stored as they were typed).
        """
        filters = filters or {}
        conditions: list[str] = []
        params: list[Any] = []
        if "type" in filters:
            conditions.append("ai.identifier_type = %s")
            params.append(filters["type"])
        if "values" in filters:
            conditions.append("lower(ai.identifier_value) = ANY(%s)")
            params.append(filters["values"])
        where = " AND ".join(conditions) or "TRUE"
        db = Database.get_instance()
        rows = db.fetch_all(
            "SELECT ai.*, array_remove(array_agg(aai.account_id), NULL) AS account_ids "
            "FROM admin.allowed_identifiers ai "
            "LEFT JOIN admin.account_allowed_identifiers aai "
            "  ON aai.allowed_identifier_id = ai.id "
            f"WHERE {where} "
            "GROUP BY ai.id "
            "ORDER BY ai.created_at DESC, ai.id DESC LIMIT %s OFFSET %s",
            (*params, limit, offset),
            as_dict=True,
        )
        return [(self._row_to_entity(r), list(r.get("account_ids") or [])) for r in rows]

    def find_one_with_accounts(self, identifier_id: UUID) -> tuple | None:
        """Return a single identifier with its associated account IDs."""
        db = Database.get_instance()
        row = db.fetch_one(
            "SELECT ai.*, array_remove(array_agg(aai.account_id), NULL) AS account_ids "
            "FROM admin.allowed_identifiers ai "
            "LEFT JOIN admin.account_allowed_identifiers aai "
            "  ON aai.allowed_identifier_id = ai.id "
            "WHERE ai.id = %s "
            "GROUP BY ai.id",
            (identifier_id,),
            as_dict=True,
        )
        if row is None:
            return None
        return (self._row_to_entity(row), list(row.get("account_ids") or []))

    def find_by_type_value(
        self,
        identifier_type: str,
        identifier_value: str,
    ) -> AllowedIdentifier | None:
        """Find by the unique (type, value) pair."""
        return self.find_one_by(
            {
                "identifier_type": identifier_type,
                "identifier_value": identifier_value,
            }
        )

    def find_by_account(
        self, account_id: UUID, limit: int | None = None, offset: int = 0
    ) -> list[AllowedIdentifier]:
        """Return the identifiers associated with an account, newest first."""
        db = Database.get_instance()
        rows = db.fetch_all(
            "SELECT ai.* "
            "FROM admin.allowed_identifiers ai "
            "JOIN admin.account_allowed_identifiers aai "
            "  ON aai.allowed_identifier_id = ai.id "
            "WHERE aai.account_id = %s "
            "ORDER BY ai.created_at DESC, ai.id DESC LIMIT %s OFFSET %s",
            (account_id, limit, offset),
            as_dict=True,
        )
        return [self._row_to_entity(r) for r in rows]

    def add_account_association(self, identifier_id: UUID, account_id: UUID) -> None:
        """Link an identifier to an account."""
        db = Database.get_instance()
        db.execute(
            "INSERT INTO admin.account_allowed_identifiers "
            "(allowed_identifier_id, account_id) VALUES (%s, %s) "
            "ON CONFLICT DO NOTHING",
            (identifier_id, account_id),
        )

    def remove_account_association(self, identifier_id: UUID, account_id: UUID) -> None:
        """Unlink an identifier from an account."""
        db = Database.get_instance()
        db.execute(
            "DELETE FROM admin.account_allowed_identifiers "
            "WHERE allowed_identifier_id = %s AND account_id = %s",
            (identifier_id, account_id),
        )

    def find_allowed_values_for_account(self, account_id: UUID) -> list[tuple]:
        """Return (type, value) pairs for enforcement queries."""
        db = Database.get_instance()
        rows = db.fetch_all(
            "SELECT ai.identifier_type, ai.identifier_value "
            "FROM admin.allowed_identifiers ai "
            "JOIN admin.account_allowed_identifiers aai "
            "  ON aai.allowed_identifier_id = ai.id "
            "WHERE aai.account_id = %s",
            (account_id,),
            as_dict=True,
        )
        return [(r["identifier_type"], r["identifier_value"]) for r in rows]


class CsrProfileRepository(BaseRepository[CsrProfile]):
    schema = "admin"
    table_name = "csr_profiles"
    primary_key = "id"

    def _row_to_entity(self, row: dict) -> CsrProfile:
        return CsrProfile(
            id=row["id"],
            name=row["name"],
            profile_data=row["profile_data"],
            description=row.get("description", ""),
            created_by=row.get("created_by"),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def _entity_to_row(self, entity: CsrProfile) -> dict:
        row: dict = {
            "id": entity.id,
            "name": entity.name,
            "description": entity.description,
            "profile_data": Jsonb(entity.profile_data),
        }
        if entity.created_by is not None:
            row["created_by"] = entity.created_by
        return row

    def find_by_name(self, name: str) -> CsrProfile | None:
        """Find a profile by its unique name."""
        return self.find_one_by({"name": name})

    def find_all_ordered(self, limit: int | None = None, offset: int = 0) -> list[CsrProfile]:
        """Return the CSR profiles, newest first; all of them without a *limit*."""
        db = Database.get_instance()
        rows = db.fetch_all(
            "SELECT * FROM admin.csr_profiles ORDER BY created_at DESC, id DESC LIMIT %s OFFSET %s",
            (limit, offset),
            as_dict=True,
        )
        return [self._row_to_entity(r) for r in rows]

    def update_profile(
        self,
        profile_id: UUID,
        name: str,
        description: str,
        profile_data: dict,
    ) -> CsrProfile | None:
        """Full replacement update of a CSR profile."""
        db = Database.get_instance()
        row = db.fetch_one(
            "UPDATE admin.csr_profiles "
            "SET name = %s, description = %s, profile_data = %s "
            "WHERE id = %s RETURNING *",
            (name, description, Jsonb(profile_data), profile_id),
            as_dict=True,
        )
        return self._row_to_entity(row) if row else None

    def find_profile_for_account(self, account_id: UUID) -> CsrProfile | None:
        """Return the CSR profile assigned to an account, or None.

        Falls back to the profile linked via the account's EAB credential
        when no direct account-level assignment exists.
        """
        db = Database.get_instance()
        row = db.fetch_one(
            "SELECT cp.* "
            "FROM admin.csr_profiles cp "
            "JOIN admin.account_csr_profiles acp "
            "  ON acp.csr_profile_id = cp.id "
            "WHERE acp.account_id = %s",
            (account_id,),
            as_dict=True,
        )
        if row is not None:
            return self._row_to_entity(row)
        # Fallback: profile linked through the EAB credential bound to
        # this account.  Covers the case where the admin assigned a
        # profile to the EAB *after* account registration and the
        # client never triggered a newAccount sync.
        row = db.fetch_one(
            "SELECT cp.* "
            "FROM admin.csr_profiles cp "
            "JOIN admin.eab_csr_profiles ecp "
            "  ON ecp.csr_profile_id = cp.id "
            "JOIN admin.eab_credentials ec "
            "  ON ec.id = ecp.eab_credential_id "
            "WHERE ec.account_id = %s "
            "LIMIT 1",
            (account_id,),
            as_dict=True,
        )
        return self._row_to_entity(row) if row else None

    def assign_to_account(
        self,
        profile_id: UUID,
        account_id: UUID,
        assigned_by: UUID | None = None,
    ) -> None:
        """Assign a profile to an account (UPSERT — replaces existing)."""
        db = Database.get_instance()
        db.execute(
            "INSERT INTO admin.account_csr_profiles "
            "(account_id, csr_profile_id, assigned_by) "
            "VALUES (%s, %s, %s) "
            "ON CONFLICT (account_id) DO UPDATE "
            "SET csr_profile_id = EXCLUDED.csr_profile_id, "
            "    assigned_by = EXCLUDED.assigned_by",
            (account_id, profile_id, assigned_by),
        )

    def unassign_from_account(self, profile_id: UUID, account_id: UUID) -> None:
        """Remove the profile-account association."""
        db = Database.get_instance()
        db.execute(
            "DELETE FROM admin.account_csr_profiles WHERE csr_profile_id = %s AND account_id = %s",
            (profile_id, account_id),
        )

    def find_accounts_for_profile(self, profile_id: UUID) -> list[UUID]:
        """Return account IDs associated with a given profile."""
        db = Database.get_instance()
        rows = db.fetch_all(
            "SELECT account_id FROM admin.account_csr_profiles WHERE csr_profile_id = %s",
            (profile_id,),
            as_dict=True,
        )
        return [r["account_id"] for r in rows]

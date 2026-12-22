"""Admin API domain entities."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from uuid import UUID

    from acmeeh.core.types import AdminRole

_EPOCH = datetime(1970, 1, 1)


@dataclass(frozen=True)
class AdminUser:
    id: UUID
    username: str
    email: str
    password_hash: str
    role: AdminRole
    enabled: bool
    created_at: datetime = _EPOCH
    updated_at: datetime = _EPOCH
    last_login_at: datetime | None = None
    password_changed_at: datetime = _EPOCH


@dataclass(frozen=True)
class EabCredential:
    id: UUID
    kid: str
    hmac_key: str
    label: str = ""
    account_id: UUID | None = None
    created_by: UUID | None = None
    used: bool = False
    used_at: datetime | None = None
    revoked: bool = False
    created_at: datetime = _EPOCH
    # None: follow ``acme.eab_reusable``; 0: unlimited; N: at most N accounts.
    max_accounts: int | None = None
    # Accounts ever created with the credential; never decreases.
    accounts_registered: int = 0
    hmac_rotated_at: datetime | None = None

    @property
    def registered_count(self) -> int:
        """Accounts created so far.

        ``used`` counts for one: a node of an older version sets it without
        touching the counter.
        """
        return max(self.accounts_registered, int(self.used))

    def effective_max_accounts(self, *, reusable_default: bool) -> int | None:
        """Return the limit in force, ``None`` when there is none."""
        if self.max_accounts is None:
            return None if reusable_default else 1
        return self.max_accounts or None

    def remaining_accounts(self, *, reusable_default: bool) -> int | None:
        """Return how many accounts can still be created, ``None`` when unlimited."""
        if self.revoked:
            return 0
        limit = self.effective_max_accounts(reusable_default=reusable_default)
        return None if limit is None else max(limit - self.registered_count, 0)


@dataclass(frozen=True)
class AllowedIdentifier:
    id: UUID
    identifier_type: str  # "dns" or "ip"
    identifier_value: str
    created_by: UUID | None = None
    created_at: datetime = _EPOCH


@dataclass(frozen=True)
class CsrProfile:
    id: UUID
    name: str
    profile_data: dict[str, Any]
    description: str = ""
    created_by: UUID | None = None
    created_at: datetime = _EPOCH
    updated_at: datetime = _EPOCH


@dataclass(frozen=True)
class AuditLogEntry:
    id: UUID
    action: str
    user_id: UUID | None = None
    target_user_id: UUID | None = None
    details: dict[str, Any] | None = None
    ip_address: str | None = None
    created_at: datetime = _EPOCH

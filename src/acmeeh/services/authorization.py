"""Authorization service — ACME authorization lifecycle (RFC 8555 §7.5).

Handles authorization retrieval, deactivation, and readiness checks
for orders.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from acmeeh.app.errors import MALFORMED, UNAUTHORIZED, UNSUPPORTED_IDENTIFIER, AcmeProblem
from acmeeh.core.state import log_transition
from acmeeh.core.types import AuthorizationStatus, NotificationType, OrderStatus
from acmeeh.models.authorization import Authorization
from acmeeh.models.challenge import Challenge

if TYPE_CHECKING:
    from acmeeh.models.order import Order
    from acmeeh.repositories.authorization import AuthorizationRepository
    from acmeeh.repositories.challenge import ChallengeRepository
    from acmeeh.repositories.order import OrderRepository

log = logging.getLogger(__name__)


def invalidate_order_if_authorization_lapsed(
    order: Order,
    authz_repo: AuthorizationRepository,
    order_repo: OrderRepository,
) -> bool:
    """Invalidate a pending or ready *order* one of whose authorizations is no longer valid.

    RFC 8555 s7.1.6: a valid authorization becomes expired when its ``expires`` time passes,
    and the order becomes invalid once one of its authorizations reaches a final state other
    than valid.  A reused authorization can expire long before its order.  Valid
    authorizations past their expiry are moved to ``expired`` on the way.  A pending
    authorization only counts against a ready order.  Returns True when the order was
    invalidated (or another request invalidated it first).
    """
    if order.status not in (OrderStatus.PENDING, OrderStatus.READY):
        return False
    now = datetime.now(UTC)
    lapsed: list[tuple[Authorization, AuthorizationStatus]] = []
    for authz in authz_repo.find_by_order(order.id):
        if authz.status == AuthorizationStatus.VALID:
            if authz.expires is not None and authz.expires <= now:
                authz_repo.transition_status(
                    authz.id,
                    AuthorizationStatus.VALID,
                    AuthorizationStatus.EXPIRED,
                )
                lapsed.append((authz, AuthorizationStatus.EXPIRED))
        elif authz.status != AuthorizationStatus.PENDING or order.status == OrderStatus.READY:
            lapsed.append((authz, authz.status))
    if not lapsed:
        return False
    error = {
        "type": UNAUTHORIZED,
        "detail": "One or more authorizations of the order are no longer valid",
        "subproblems": [
            {
                "type": UNAUTHORIZED,
                "detail": f"Authorization is {status.value}",
                "identifier": {
                    "type": authz.identifier_type.value,
                    "value": authz.identifier_value,
                },
            }
            for authz, status in lapsed
        ],
    }
    if order_repo.transition_status(order.id, order.status, OrderStatus.INVALID, error=error):
        log_transition(
            "order",
            order.id,
            order.status,
            OrderStatus.INVALID,
            reason="authorization no longer valid",
        )
    return True


class AuthorizationService:
    """Manages ACME authorization lifecycle."""

    def __init__(
        self,
        authz_repo: AuthorizationRepository,
        challenge_repo: ChallengeRepository,
        pre_authorization_lifetime_days: int = 30,
        order_repo: OrderRepository | None = None,
        enabled_challenge_types: tuple[str, ...] = ("http-01",),
        notifier=None,
    ) -> None:
        self._authz = authz_repo
        self._challenges = challenge_repo
        self._pre_auth_lifetime_days = pre_authorization_lifetime_days
        self._orders = order_repo
        self._enabled_types = frozenset(enabled_challenge_types)
        self._notifier = notifier

    def get_authorization(
        self,
        authz_id: UUID,
        account_id: UUID,
    ) -> tuple[Authorization, list[Challenge]]:
        """Get an authorization with ownership check.

        Returns
        -------
        tuple
            ``(authorization, challenges)``

        Raises
        ------
        AcmeProblem
            ``MALFORMED`` if not found, ``UNAUTHORIZED`` if wrong account.

        """
        authz = self._authz.find_by_id(authz_id)
        if authz is None:
            raise AcmeProblem(MALFORMED, "Authorization not found", status=404)
        if authz.account_id != account_id:
            raise AcmeProblem(
                UNAUTHORIZED,
                "Authorization does not belong to this account",
                status=403,
            )
        authz = self._expire_if_due(authz)
        challenges = self._challenges.find_by_authorization(authz_id)
        # Filter out challenge types that are no longer enabled so stale
        # challenges from previous configurations are not proposed to clients.
        if self._enabled_types:
            challenges = [c for c in challenges if c.type.value in self._enabled_types]
        log.debug(
            "Retrieved authorization %s (%s:%s, status=%s) with %d challenges",
            authz_id,
            authz.identifier_type.value,
            authz.identifier_value,
            authz.status.value,
            len(challenges),
        )
        return authz, challenges

    def _expire_if_due(self, authz: Authorization) -> Authorization:
        """Move a valid authorization past its ``expires`` time to ``expired`` (RFC 8555 s7.1.6)."""
        if (
            authz.status != AuthorizationStatus.VALID
            or authz.expires is None
            or authz.expires > datetime.now(UTC)
        ):
            return authz
        updated = self._authz.transition_status(
            authz.id,
            AuthorizationStatus.VALID,
            AuthorizationStatus.EXPIRED,
        )
        if updated is not None:
            log.info("Authorization %s expired", authz.id)
            return updated
        return self._authz.find_by_id(authz.id) or authz

    def check_order_ready(self, order_id: UUID) -> bool:
        """Check if all authorizations for an order are valid.

        Returns True if every authorization linked to the order has
        status ``valid``. Uses a single COUNT query for efficiency.
        """
        result = self._authz.all_valid_for_order(order_id)
        log.debug("Order %s readiness check: all_valid=%s", order_id, result)
        return result

    def deactivate(self, authz_id: UUID, account_id: UUID) -> Authorization:
        """Deactivate an authorization.

        Only pending or valid authorizations can be deactivated.

        Returns the updated authorization.
        """
        authz = self._authz.find_by_id(authz_id)
        if authz is None:
            raise AcmeProblem(MALFORMED, "Authorization not found", status=404)
        if authz.account_id != account_id:
            raise AcmeProblem(
                UNAUTHORIZED,
                "Authorization does not belong to this account",
                status=403,
            )
        result, _ = self._deactivate(authz, "client")
        if result is None:
            raise AcmeProblem(
                MALFORMED,
                f"Authorization cannot be deactivated from status '{authz.status.value}'",
            )
        return result

    def deactivate_by_admin(self, authz_id: UUID) -> tuple[Authorization, int]:
        """Deactivate a pending or valid authorization, whatever its account.

        Returns it with the number of open orders that became invalid.
        """
        authz = self._authz.find_by_id(authz_id)
        if authz is None:
            raise AcmeProblem("about:blank", "Authorization not found", status=404)
        result, invalidated = self._deactivate(authz, "an administrator")
        if result is None:
            current = self._authz.find_by_id(authz_id) or authz
            raise AcmeProblem(
                "urn:acmeeh:admin:error:conflict",
                "Only a pending or valid authorization can be deactivated; "
                f"this one is '{current.status.value}'",
                status=409,
            )
        return result, invalidated

    def _deactivate(self, authz: Authorization, by: str) -> tuple[Authorization | None, int]:
        """Deactivate *authz* and invalidate its open orders; ``None`` if it is in a final state."""
        authz_id = authz.id
        # Try from pending first, then from valid
        result = self._authz.transition_status(
            authz_id,
            AuthorizationStatus.PENDING,
            AuthorizationStatus.DEACTIVATED,
        )
        if result is None:
            result = self._authz.transition_status(
                authz_id,
                AuthorizationStatus.VALID,
                AuthorizationStatus.DEACTIVATED,
            )
        if result is None:
            return None, 0

        log.info("Deactivated authorization %s (by %s)", authz_id, by)

        # RFC 8555 §7.1.6: deactivated authz → invalidate linked pending orders
        invalidated_count = 0
        if self._orders is not None:
            orders = self._orders.find_orders_by_authorization(authz_id)
            for order in orders:
                if order.status not in (OrderStatus.PENDING, OrderStatus.READY):
                    continue
                error = {
                    "type": UNAUTHORIZED,
                    "detail": (
                        f"Authorization deactivated by {by} for identifier "
                        f"'{authz.identifier_value}'"
                    ),
                }
                # A pending order may have become ready since it was read.
                statuses = (
                    (OrderStatus.PENDING, OrderStatus.READY)
                    if order.status == OrderStatus.PENDING
                    else (OrderStatus.READY,)
                )
                if not any(
                    self._orders.transition_status(
                        order.id, status, OrderStatus.INVALID, error=error
                    )
                    for status in statuses
                ):
                    continue
                invalidated_count += 1
                log.info(
                    "Invalidated order %s due to authz %s deactivation",
                    order.id,
                    authz_id,
                )

        if self._notifier:
            try:
                self._notifier.notify(
                    NotificationType.AUTHORIZATION_DEACTIVATED,
                    authz.account_id,
                    {
                        "authorization_id": str(authz_id),
                        "identifier": authz.identifier_value,
                        "identifier_type": authz.identifier_type.value,
                        "invalidated_orders": invalidated_count,
                        "deactivated_by": by,
                    },
                )
            except Exception:  # noqa: BLE001
                log.exception("Failed to send AUTHORIZATION_DEACTIVATED notification")

        return result, invalidated_count

    def create_pre_authorization(
        self,
        account_id: UUID,
        identifier_type: str,
        identifier_value: str,
    ) -> tuple[Authorization, list[Challenge]]:
        """Create a standalone pre-authorization with challenges.

        Returns (authorization, challenges).
        """
        import secrets
        from datetime import datetime, timedelta

        from acmeeh.core.types import ChallengeStatus, ChallengeType, IdentifierType

        # Normalize DNS identifiers: IDN to punycode, then lowercase
        if identifier_type == "dns":
            from acmeeh.services.order import _normalize_idn

            identifier_value = _normalize_idn(identifier_value)

        # Check for existing reusable authorization
        id_type = IdentifierType(identifier_type)
        reusable = self._authz.find_reusable(account_id, id_type, identifier_value)
        if reusable is not None:
            challenges = self._challenges.find_by_authorization(reusable.id)
            # Filter out challenge types that are no longer enabled
            if self._enabled_types:
                challenges = [c for c in challenges if c.type.value in self._enabled_types]
            return reusable, challenges

        # Challenge types that can validate this identifier
        is_wildcard = identifier_type == "dns" and identifier_value.startswith("*.")
        enabled_types = [ChallengeType(t) for t in self._enabled_types if not t.startswith("ext:")]
        applicable = []
        for ctype in enabled_types:
            # HTTP-01 not valid for wildcards (it does validate IPs, RFC 8738 §7)
            if ctype == ChallengeType.HTTP_01 and is_wildcard:
                continue
            # DNS-01 and DNS-PERSIST-01 not valid for IP identifiers
            if (
                ctype in (ChallengeType.DNS_01, ChallengeType.DNS_PERSIST_01)
                and identifier_type == "ip"
            ):
                continue
            applicable.append(ctype)
        if not applicable:
            raise AcmeProblem(
                UNSUPPORTED_IDENTIFIER,
                f"No enabled challenge type can validate this {identifier_type} identifier",
            )

        # Create new authorization
        authz_id = uuid4()
        authz_expires = datetime.now(UTC) + timedelta(days=self._pre_auth_lifetime_days)
        authz_value = identifier_value[2:] if is_wildcard else identifier_value

        authz = Authorization(
            id=authz_id,
            account_id=account_id,
            identifier_type=id_type,
            identifier_value=authz_value,
            status=AuthorizationStatus.PENDING,
            expires=authz_expires,
            wildcard=is_wildcard,
        )
        self._authz.create(authz)

        created_challenges = []
        for ctype in applicable:
            token = secrets.token_urlsafe(32)
            challenge = Challenge(
                id=uuid4(),
                authorization_id=authz_id,
                type=ctype,
                token=token,
                status=ChallengeStatus.PENDING,
            )
            self._challenges.create(challenge)
            created_challenges.append(challenge)

        log.info(
            "Created pre-authorization %s for %s:%s with %d challenges",
            authz_id,
            identifier_type,
            identifier_value,
            len(created_challenges),
        )

        return authz, created_challenges

"""Account service — ACME account lifecycle (RFC 8555 §7.3).

Handles account creation, lookup, contact update, and deactivation.
Enforces TOS agreement, contact validation, and key uniqueness.
"""

from __future__ import annotations

import base64
import json
import logging
import re
import secrets
from dataclasses import replace
from typing import TYPE_CHECKING, Any
from uuid import UUID, uuid4

from psycopg.errors import UniqueViolation
from pypgkit import RepositoryError

from acmeeh.app.errors import (
    ACCOUNT_DOES_NOT_EXIST,
    EXTERNAL_ACCOUNT_REQUIRED,
    INVALID_CONTACT,
    MALFORMED,
    UNAUTHORIZED,
    UNSUPPORTED_CONTACT,
    USER_ACTION_REQUIRED,
    AcmeProblem,
)
from acmeeh.core.jws import EabSignatureError, compute_thumbprint, validate_eab_jws
from acmeeh.core.types import AccountStatus, NotificationType
from acmeeh.logging import security_events
from acmeeh.models.account import Account, AccountContact

if TYPE_CHECKING:
    from acmeeh.admin.models import EabCredential
    from acmeeh.config.settings import AccountSettings, EmailSettings, TosSettings
    from acmeeh.hooks.registry import HookRegistry
    from acmeeh.repositories.account import (
        AccountContactRepository,
        AccountRepository,
    )
    from acmeeh.repositories.authorization import AuthorizationRepository
    from acmeeh.repositories.order import OrderRepository
    from acmeeh.services.notification import NotificationService

log = logging.getLogger(__name__)

# A single bare address: no hfields (``?subject=``), fragment, list (``,``/``;``), whitespace or
# control character (PostgreSQL text cannot even hold NUL).
_MAILTO_RE = re.compile(
    r"mailto:([^@\s?#,;<>\x00-\x1f\x7f]+@[^@\s?#,;<>\x00-\x1f\x7f]+"
    r"\.[^@\s?#,;<>\x00-\x1f\x7f]+)",
    re.IGNORECASE,
)

# Size of ``account_contacts.contact_uri``: longer URIs are refused before any write.
MAX_CONTACT_URI_LENGTH = 512

_MAILTO_PREFIX = "mailto:"


class EabFullError(AcmeProblem):
    """The EAB credential has no free place for a new account."""


class AccountService:
    """Manage ACME account lifecycle."""

    def __init__(  # noqa: PLR0913
        self,
        account_repo: AccountRepository,
        contact_repo: AccountContactRepository,
        email_settings: EmailSettings,
        tos_settings: TosSettings,
        notification_service: NotificationService | None = None,
        hook_registry: HookRegistry | None = None,
        eab_repo: Any = None,  # noqa: ANN401
        eab_required: bool = False,  # noqa: FBT001, FBT002
        eab_reusable: bool = False,  # noqa: FBT001, FBT002
        metrics: Any = None,  # noqa: ANN401
        authz_repo: AuthorizationRepository | None = None,
        account_settings: AccountSettings | None = None,
        order_repo: OrderRepository | None = None,
    ) -> None:
        """Initialize the account service with its dependencies."""
        self._accounts = account_repo
        self._contacts = contact_repo
        self._email = email_settings
        self._tos = tos_settings
        self._notifier = notification_service
        self._hooks = hook_registry
        self._eab_repo = eab_repo
        self._eab_required = eab_required
        self._eab_reusable = eab_reusable
        self._metrics = metrics
        self._authz_repo = authz_repo
        self._account_settings = account_settings
        self._order_repo = order_repo

    def create_or_find(  # noqa: C901, PLR0912, PLR0915
        self,
        jwk: dict[str, Any],
        contact: list[str] | None = None,
        tos_agreed: bool = False,  # noqa: FBT001, FBT002
        eab_payload: dict[str, Any] | None = None,
        request_url: str | None = None,
        ip_address: str | None = None,
    ) -> tuple[Account, list[AccountContact], bool]:
        """Create a new account or return existing one for the same key.

        Parameters
        ----------
        jwk:
            The account's JWK dictionary.
        contact:
            Optional list of ``mailto:`` URIs.
        tos_agreed:
            Whether the client agreed to the terms of service.
        ip_address:
            Client address, reported with the registration event.

        Returns
        -------
        tuple
            ``(account, contacts, created)`` where *created* is True
            if a new account was just created.

        """
        thumbprint = compute_thumbprint(jwk)

        # Check for existing account with same key
        existing = self._accounts.find_by_thumbprint(thumbprint)
        if existing is not None:
            return self._return_existing(existing, jwk, eab_payload, request_url)

        # Enforce TOS agreement
        if self._tos.require_agreement and not tos_agreed:
            # RFC 8555 §7.3 / §7.3.3: the user has to read and agree to the
            # terms -- userActionRequired, pointing at the terms document.
            tos_url = getattr(self._tos, "url", None)
            raise AcmeProblem(
                USER_ACTION_REQUIRED,
                "Terms of service agreement is required; set 'termsOfServiceAgreed' to true",
                status=403,
                headers=({"Link": f'<{tos_url}>;rel="terms-of-service"'} if tos_url else None),
                extra=({"instance": tos_url} if tos_url else None),
            )

        # EAB validation
        if self._eab_required and eab_payload is None:
            raise AcmeProblem(
                EXTERNAL_ACCOUNT_REQUIRED,
                "External account binding is required",
            )

        eab_cred: EabCredential | None = None
        if eab_payload is not None and self._eab_repo is not None:
            try:
                eab_cred = self._parse_and_verify_eab(eab_payload, jwk, request_url=request_url)
            except EabFullError:
                # The place may have gone to a concurrent request with the same key.
                twin = self._accounts.find_by_thumbprint(thumbprint)
                if twin is None:
                    raise
                return self._return_existing(twin, jwk, eab_payload, request_url)
        elif eab_payload is not None and self._eab_required:
            raise AcmeProblem(
                EXTERNAL_ACCOUNT_REQUIRED,
                "EAB credential verification is unavailable",
            )

        # Validate contacts
        try:
            contact_entities = self._validate_and_build_contacts(
                contact,
                account_id=None,
            )
        except AcmeProblem:
            if self._notifier and contact:
                self._notify_registration_failure(contact)
            raise

        # Enforce contact requirement
        if self._email.require_contact and not contact_entities:
            raise AcmeProblem(
                INVALID_CONTACT,
                "At least one contact email is required",
            )

        # ``eab_credential_id`` is set immutably at registration time so EAB revocation
        # can later cascade to every account ever registered with that credential
        # (RFC 8555 §7.1.2).
        account_id = uuid4()
        eab_kid = eab_cred.kid if eab_cred is not None else None
        account = Account(
            id=account_id,
            jwk_thumbprint=thumbprint,
            jwk=jwk,
            status=AccountStatus.VALID,
            tos_agreed=tos_agreed,
            eab_credential_id=eab_cred.id if eab_cred is not None else None,
        )
        created_contacts = [replace(entity, account_id=account_id) for entity in contact_entities]
        try:
            if eab_cred is not None:
                self._create_with_eab(eab_cred, account, created_contacts)
            else:
                self._create_without_eab(account, created_contacts)
        except (UniqueViolation, EabFullError):
            # The same key may have been registered by a concurrent request.
            twin = self._accounts.find_by_thumbprint(thumbprint)
            if twin is None:
                raise
            return self._return_existing(twin, jwk, eab_payload, request_url)

        # Auto-copy EAB-linked identifiers and CSR profile to the new account
        if eab_kid is not None and self._eab_repo is not None:
            try:
                self._eab_repo.copy_to_account_by_kid(eab_kid, account_id)
            except Exception:  # noqa: BLE001
                log.warning(
                    "Failed to auto-copy EAB linkage for kid=%s to account %s",
                    eab_kid,
                    account_id,
                    exc_info=True,
                )

        log.info(
            "Created account %s (thumbprint=%s)",
            account_id,
            thumbprint,
        )
        security_events.account_created(
            account_id,
            thumbprint,
            [c.contact_uri for c in created_contacts],
            eab_kid=eab_kid,
            ip_address=ip_address,
        )

        if self._metrics:
            self._metrics.increment("acmeeh_accounts_created_total")

        if self._notifier:
            contact_uris = [c.contact_uri for c in created_contacts]
            self._notifier.notify(
                NotificationType.REGISTRATION_SUCCEEDED,
                account_id,
                {
                    "account_id": str(account_id),
                    "contacts": contact_uris,
                },
            )

        if self._hooks:
            self._hooks.dispatch(
                "account.registration",
                {
                    "account_id": str(account_id),
                    "contacts": [c.contact_uri for c in created_contacts],
                    "jwk_thumbprint": thumbprint,
                    "tos_agreed": tos_agreed,
                    "eab_kid": eab_kid,
                    "eab_credential_id": str(eab_cred.id) if eab_cred is not None else None,
                    "ip_address": ip_address,
                },
            )

        return account, created_contacts, True

    def _return_existing(
        self,
        existing: Account,
        jwk: dict[str, Any],
        eab_payload: dict[str, Any] | None,
        request_url: str | None,
    ) -> tuple[Account, list[AccountContact], bool]:
        """Return the account that already holds this key."""
        self._require_usable(existing)
        if eab_payload is not None and self._eab_repo is not None:
            # The binding must be cryptographically verified and must belong to the
            # credential the account was registered with; otherwise any account could
            # attach itself to another team's EAB (and inherit its grants).
            try:
                cred = self._parse_and_verify_eab(
                    eab_payload,
                    jwk,
                    allow_used=True,
                    request_url=request_url,
                )
            except EabSignatureError:
                if not self._is_own_eab(existing, eab_payload):
                    raise
                # Signed before a key rotation. The request is authenticated by the account
                # key and the account already holds what this EAB grants, so a client that
                # keeps sending it is let through; the binding itself is ignored.
                log.info("Ignoring the outdated EAB re-sent by account %s", existing.id)
            else:
                if cred.id != existing.eab_credential_id:
                    raise AcmeProblem(
                        UNAUTHORIZED,
                        "Account is not bound to this EAB credential",
                    )
                if cred.effective_max_accounts(reusable_default=self._eab_reusable) != 1:
                    self._eab_repo.bind_account(cred.kid, existing.id)
        # Always sync EAB→account linkage by account_id so that
        # profiles/identifiers added to the EAB after registration
        # are picked up without requiring a new newAccount call.
        if self._eab_repo is not None:
            try:
                self._eab_repo.sync_linkage_to_account(existing.id)
            except Exception:  # noqa: BLE001
                log.debug("EAB linkage sync skipped for account %s", existing.id, exc_info=True)
        contacts = self._contacts.find_by_account(existing.id)
        log.debug("Found existing account %s for thumbprint", existing.id)
        return existing, contacts, False

    def _is_own_eab(self, existing: Account, eab_payload: dict[str, Any]) -> bool:
        """Tell whether a well-formed EAB names the account's own, unrevoked credential."""
        protected = eab_payload["protected"]
        header = json.loads(base64.urlsafe_b64decode(protected + "=" * (-len(protected) % 4)))
        cred = self._eab_repo.find_by_kid(header["kid"])
        return cred is not None and not cred.revoked and cred.id == existing.eab_credential_id

    def _create_with_eab(
        self,
        cred: EabCredential,
        account: Account,
        contacts: list[AccountContact],
    ) -> None:
        """Create the account on a place of *cred*, or raise ``unauthorized``."""
        if self._eab_repo.register_account(
            cred, account, contacts, reusable_default=self._eab_reusable
        ):
            return
        # Revoked, rotated or filled since the verification: read it again to say which.
        current = self._eab_repo.find_by_kid(cred.kid)
        if current is None or current.hmac_key != cred.hmac_key:
            raise AcmeProblem(UNAUTHORIZED, "Invalid EAB credential")
        if current.revoked:
            raise AcmeProblem(UNAUTHORIZED, "EAB credential has been revoked")
        raise self._eab_full(current)

    def _create_without_eab(self, account: Account, contacts: list[AccountContact]) -> None:
        """Create the account and its contacts.

        Should the contacts fail, the account is removed again: the client got an error,
        so it must not be left with a half-registered account (missing contacts,
        ``email.require_contact`` bypassed) that a retry with the same key would find.
        """
        try:
            self._accounts.create(account)
        except RepositoryError as exc:
            # PyPGKit wraps the database error; the caller handles a key registered meanwhile.
            if isinstance(exc.__cause__, UniqueViolation):
                raise exc.__cause__ from None
            raise
        if not contacts:
            return
        try:
            self._contacts.replace_for_account(account.id, contacts)
        except Exception:
            try:
                self._accounts.delete(account.id)
            except Exception:
                log.exception("Could not remove account %s after a contact failure", account.id)
            raise

    def _eab_full(self, cred: EabCredential) -> EabFullError:
        """Return the refusal for a credential without a free place."""
        single = cred.effective_max_accounts(reusable_default=self._eab_reusable) == 1
        return EabFullError(
            UNAUTHORIZED,
            "EAB credential has already been used"
            if single
            else "EAB credential has reached its account limit",
        )

    def _parse_and_verify_eab(
        self,
        eab_payload: dict[str, Any],
        jwk: dict[str, Any],
        *,
        allow_used: bool = False,
        request_url: str | None = None,
    ) -> EabCredential:
        """Parse the EAB protected header and verify the HMAC binding.

        With *allow_used* an already-consumed single-use credential is
        accepted (an existing account re-presenting its own binding).

        Returns the verified :class:`EabCredential` on success so the
        caller can record its ``id`` on the new account.

        Raises
        ------
        AcmeProblem
            On malformed headers or invalid/revoked/already-used credentials.

        """
        protected = eab_payload.get("protected", "")
        try:
            if not isinstance(protected, str):
                msg = "'protected' must be a string"
                raise ValueError(msg)  # noqa: TRY301
            inner_header = json.loads(base64.urlsafe_b64decode(protected + "=="))
            kid = inner_header.get("kid", "") if isinstance(inner_header, dict) else None
            if not isinstance(kid, str) or "\x00" in kid:
                msg = "the header must be an object with a string 'kid'"
                raise ValueError(msg)  # noqa: TRY301
            eab_kid: str = inner_header.get("kid", "")
        except (ValueError, RecursionError) as err:
            raise AcmeProblem(
                MALFORMED,
                "Cannot parse EAB protected header",
            ) from err

        cred = self._eab_repo.find_by_kid(eab_kid)
        # Always perform HMAC verification to prevent timing-based
        # enumeration of valid EAB credentials
        hmac_key = (
            cred.hmac_key
            if cred is not None
            else base64.urlsafe_b64encode(
                secrets.token_bytes(32),  # noqa: PLR2004
            ).decode()
        )
        try:
            validate_eab_jws(eab_payload, jwk, hmac_key, request_url)
        except AcmeProblem:
            if cred is None:
                raise AcmeProblem(  # noqa: TRY301
                    UNAUTHORIZED,
                    "Invalid EAB credential",
                )
            raise
        if cred is None:
            raise AcmeProblem(UNAUTHORIZED, "Invalid EAB credential")
        if cred.revoked:
            raise AcmeProblem(
                UNAUTHORIZED,
                "EAB credential has been revoked",
            )
        if not allow_used and cred.remaining_accounts(reusable_default=self._eab_reusable) == 0:
            raise self._eab_full(cred)
        return cred

    def _notify_registration_failure(
        self,
        contact: list[str],
    ) -> None:
        """Send a notification about a failed registration attempt."""
        # The contacts failed validation, so they may not even be strings.
        uris = [uri for uri in contact if isinstance(uri, str)] if isinstance(contact, list) else []
        recipients = [
            uri.removeprefix(_MAILTO_PREFIX)
            for uri in uris
            if uri.lower().startswith(_MAILTO_PREFIX)
        ]
        if recipients and self._notifier is not None:
            self._notifier.notify(
                NotificationType.REGISTRATION_FAILED,
                None,
                {
                    "error_detail": "Contact validation failed",
                    "contacts": uris,
                },
                explicit_recipients=recipients,
            )

    @staticmethod
    def _require_usable(account: Account) -> None:
        """Refuse an account that was deactivated or revoked (RFC 8555 s7.3.6).

        Its key must not be handed an account URL again, neither by
        ``newAccount`` nor by ``onlyReturnExisting``.
        """
        if account.status != AccountStatus.VALID:
            raise AcmeProblem(
                UNAUTHORIZED,
                "Account is deactivated or revoked",
                status=403,
            )

    def find_by_jwk(self, jwk: dict[str, Any]) -> Account:
        """Find an account by its JWK (for ``onlyReturnExisting``).

        Raises
        ------
        AcmeProblem
            ``ACCOUNT_DOES_NOT_EXIST`` if no account matches.

        """
        thumbprint = compute_thumbprint(jwk)
        account = self._accounts.find_by_thumbprint(thumbprint)
        if account is None:
            raise AcmeProblem(
                ACCOUNT_DOES_NOT_EXIST,
                "No account exists for the provided key",
                status=400,
            )
        self._require_usable(account)
        return account

    def find_by_id(self, account_id: UUID) -> Account:
        """Find an account by ID.

        Raises
        ------
        AcmeProblem
            ``ACCOUNT_DOES_NOT_EXIST`` if no account matches.

        """
        account = self._accounts.find_by_id(account_id)
        if account is None:
            raise AcmeProblem(
                ACCOUNT_DOES_NOT_EXIST,
                "Account not found",
                status=404,
            )
        return account

    def update_contacts(
        self,
        account_id: UUID,
        contacts: list[str],
    ) -> list[AccountContact]:
        """Replace all contacts for an account.

        Parameters
        ----------
        account_id:
            The account ID.
        contacts:
            New list of ``mailto:`` URIs.

        Returns
        -------
        list[AccountContact]
            The new contact entities.

        """
        if self._account_settings is not None and not self._account_settings.allow_contact_update:
            raise AcmeProblem(
                UNAUTHORIZED,
                "Account contact updates are disabled by server policy",
                status=403,
            )

        account = self.find_by_id(account_id)
        if account.status != AccountStatus.VALID:
            raise AcmeProblem(
                UNAUTHORIZED,
                "Account is not in valid status",
                status=403,
            )

        return self._replace_contacts(account_id, contacts)

    def replace_contacts_by_admin(
        self, account_id: UUID, contacts: list[str]
    ) -> list[AccountContact]:
        """Replace all contacts of a valid account, even if clients may not do it themselves.

        ``account.allow_contact_update`` only restricts the clients.
        """
        if self.find_by_id(account_id).status != AccountStatus.VALID:
            raise AcmeProblem(
                "urn:acmeeh:admin:error:conflict", "The account is not valid", status=409
            )
        if self._email.require_contact and not contacts:
            raise AcmeProblem(INVALID_CONTACT, "At least one contact email is required")
        return self._replace_contacts(account_id, contacts)

    def _replace_contacts(self, account_id: UUID, contacts: list[str]) -> list[AccountContact]:
        entities = self._validate_and_build_contacts(contacts, account_id)
        result = self._contacts.replace_for_account(account_id, entities)
        log.info(
            "Updated contacts for account %s (%d contacts)",
            account_id,
            len(result),
        )
        return result

    def deactivate(self, account_id: UUID) -> Account:
        """Deactivate an account.

        Return the updated account.

        Raises
        ------
        AcmeProblem
            ``UNAUTHORIZED`` if account is not in valid status.

        """
        if self._account_settings is not None and not self._account_settings.allow_deactivation:
            raise AcmeProblem(
                UNAUTHORIZED,
                "Account deactivation is disabled by server policy",
                status=403,
            )

        result = self._accounts.deactivate(account_id)
        if result is None:
            raise AcmeProblem(
                UNAUTHORIZED,
                "Account cannot be deactivated (not in valid status)",
                status=403,
            )
        log.info("Deactivated account %s", account_id)
        security_events.account_deactivated(account_id)
        if self._metrics:
            self._metrics.increment(
                "acmeeh_accounts_deactivated_total",
            )

        # Cascade: deactivate all pending/valid authorizations
        deactivated_count = 0
        if self._authz_repo is not None:
            deactivated_count = self._authz_repo.deactivate_for_account(account_id)
            if deactivated_count > 0:
                log.info(
                    "Cascaded deactivation: %d authorizations deactivated for account %s",
                    deactivated_count,
                    account_id,
                )

        self._cancel_open_orders(account_id, "deactivated")

        if self._notifier:
            try:
                self._notifier.notify(
                    NotificationType.ACCOUNT_DEACTIVATED,
                    account_id,
                    {
                        "account_id": str(account_id),
                        "deactivated_authorizations": deactivated_count,
                    },
                )
            except Exception:  # noqa: BLE001
                log.exception("Failed to send ACCOUNT_DEACTIVATED notification")

        return result

    def revoke(
        self,
        account_id: UUID,
        *,
        reason: str = "",
        public_reason: str | None = None,
    ) -> Account | None:
        """Server-initiated account revocation (RFC 8555 §7.1.2).

        Transitions a valid account to ``revoked`` and cascades to its
        pending/valid authorizations. Unlike :meth:`deactivate`, this is
        not subject to the ``allow_deactivation`` client-policy flag —
        it is triggered by operators (e.g. when the account's EAB
        credential is revoked).

        *reason* goes to the logs. The account owner is notified with
        *public_reason* when it is given, with *reason* otherwise.

        Returns the updated account, or ``None`` when the account was
        not in ``valid`` status (already deactivated or revoked).
        """
        result = self._accounts.revoke(account_id)
        if result is None:
            log.info(
                "Account %s not in valid status; skipping revocation cascade",
                account_id,
            )
            return None

        log.info("Revoked account %s (reason=%s)", account_id, reason or "unspecified")
        security_events.account_revoked(account_id, reason=reason)
        if self._metrics:
            self._metrics.increment("acmeeh_accounts_revoked_total")

        deactivated_count = 0
        if self._authz_repo is not None:
            deactivated_count = self._authz_repo.deactivate_for_account(account_id)
            if deactivated_count > 0:
                log.info(
                    "Cascaded revocation: %d authorizations deactivated for account %s",
                    deactivated_count,
                    account_id,
                )

        self._cancel_open_orders(account_id, "revoked")

        if self._notifier:
            try:
                self._notifier.notify(
                    NotificationType.ACCOUNT_REVOKED,
                    account_id,
                    {
                        "account_id": str(account_id),
                        "reason": public_reason or reason or "unspecified",
                        "deactivated_authorizations": deactivated_count,
                    },
                )
            except Exception:  # noqa: BLE001
                log.exception("Failed to send ACCOUNT_REVOKED notification")

        return result

    def _cancel_open_orders(self, account_id: UUID, what: str) -> int:
        """RFC 8555 §7.3.6: cancel the account's pending and ready orders."""
        if self._order_repo is None:
            return 0
        count = self._order_repo.invalidate_open_for_account(
            account_id,
            {"type": UNAUTHORIZED, "detail": f"The account was {what}"},
        )
        if count:
            log.info("Cancelled %d open order(s) of %s account %s", count, what, account_id)
        return count

    def _validate_and_build_contacts(
        self,
        contact_uris: list[str] | None,
        account_id: UUID | None,
    ) -> list[AccountContact]:
        """Validate contact URIs and build entity objects.

        Return an empty list if *contact_uris* is None or empty.
        """
        if not contact_uris:
            return []
        if not isinstance(contact_uris, list):
            raise AcmeProblem(INVALID_CONTACT, "'contact' must be an array of URIs")

        entities: list[AccountContact] = []
        seen: set[str] = set()
        for uri in contact_uris:
            if not isinstance(uri, str):
                raise AcmeProblem(INVALID_CONTACT, "Each contact must be a string URI")
            if len(uri) > MAX_CONTACT_URI_LENGTH:
                raise AcmeProblem(
                    INVALID_CONTACT,
                    f"Contact URI is longer than {MAX_CONTACT_URI_LENGTH} characters",
                )
            if uri in seen:
                raise AcmeProblem(INVALID_CONTACT, f"Duplicate contact URI '{uri}'")
            seen.add(uri)
            match = _MAILTO_RE.fullmatch(uri)
            if match is None:
                # RFC 8555 §7.3 / §6.7: a scheme the server does not support is
                # unsupportedContact; a mailto: URI that is not a valid address is
                # invalidContact.
                if uri[: len(_MAILTO_PREFIX)].lower() == _MAILTO_PREFIX:
                    raise AcmeProblem(
                        INVALID_CONTACT,
                        f"Contact URI is not a valid mailto: address (got '{uri}')",
                    )
                raise AcmeProblem(
                    UNSUPPORTED_CONTACT,
                    f"Contact URI must be a mailto: URI (got '{uri}')",
                )

            email_addr = match.group(1)

            # Check allowed domains
            if self._email.allowed_domains:
                domain = email_addr.rsplit("@", 1)[-1].lower()
                allowed = (d.lower() for d in self._email.allowed_domains)
                if domain not in allowed:
                    raise AcmeProblem(
                        INVALID_CONTACT,
                        f"Email domain '{domain}' is not in the allowed list",
                    )

            entities.append(
                AccountContact(
                    id=uuid4(),
                    account_id=account_id or UUID(int=0),
                    contact_uri=uri,
                ),
            )

        return entities

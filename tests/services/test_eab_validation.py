"""Tests for EAB (External Account Binding) validation."""

from __future__ import annotations

import base64
import hmac
import json
from dataclasses import dataclass
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from acmeeh.admin.models import EabCredential
from acmeeh.app.errors import AcmeProblem
from acmeeh.core.jws import validate_eab_jws
from acmeeh.core.types import AccountStatus
from acmeeh.services.account import AccountService

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_json(obj) -> str:
    return _b64url(json.dumps(obj, separators=(",", ":")).encode("utf-8"))


def _make_eab_jws(kid: str, hmac_key_b64: str, outer_jwk: dict) -> dict:
    """Build a valid EAB inner JWS."""
    hmac_key = base64.urlsafe_b64decode(hmac_key_b64 + "==")
    protected = {"alg": "HS256", "kid": kid, "url": "https://acme.test/new-account"}
    protected_b64 = _b64url_json(protected)
    payload_b64 = _b64url_json(outer_jwk)
    signing_input = f"{protected_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(hmac_key, signing_input, "sha256").digest()
    return {
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": _b64url(sig),
    }


def _make_ec_jwk():
    """Generate a fresh EC key and return (private_key, jwk_dict)."""
    key = ec.generate_private_key(ec.SECP256R1())
    pub = key.public_key()
    nums = pub.public_numbers()
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": _b64url(nums.x.to_bytes(32, "big")),
        "y": _b64url(nums.y.to_bytes(32, "big")),
    }
    return key, jwk


def _make_hmac_key() -> str:
    """Generate a random base64url HMAC key."""
    import secrets

    raw = secrets.token_bytes(32)
    return _b64url(raw)


# ---------------------------------------------------------------------------
# Stub EAB repository
# ---------------------------------------------------------------------------


@dataclass
class FakeEabCredential:
    id: UUID
    kid: str
    hmac_key: str
    revoked: bool = False
    used: bool = False
    account_id: UUID | None = None
    max_accounts: int | None = None
    accounts_registered: int = 0

    registered_count = EabCredential.registered_count
    effective_max_accounts = EabCredential.effective_max_accounts
    remaining_accounts = EabCredential.remaining_accounts


class StubEabRepo:
    def __init__(self, accounts=None):
        self._creds: dict[str, FakeEabCredential] = {}
        self._accounts = accounts

    def add(self, cred: FakeEabCredential):
        self._creds[cred.kid] = cred

    def find_by_kid(self, kid: str) -> FakeEabCredential | None:
        return self._creds.get(kid)

    def register_account(self, cred, account, contacts, *, reusable_default):
        current = self._creds[cred.kid]
        full = current.remaining_accounts(reusable_default=reusable_default) == 0
        if current.revoked or full:
            return False
        if self._accounts is not None:
            self._accounts.create(account)
        current.accounts_registered = current.registered_count + 1
        current.used = True
        current.account_id = account.id
        return True

    def bind_account(self, kid: str, account_id: UUID):
        cred = self._creds.get(kid)
        if cred:
            cred.account_id = account_id

    def copy_to_account_by_kid(self, kid: str, account_id: UUID):
        pass

    def sync_linkage_to_account(self, account_id: UUID):
        pass


# ---------------------------------------------------------------------------
# Stub repos for AccountService
# ---------------------------------------------------------------------------


@dataclass
class FakeAccount:
    id: UUID
    jwk_thumbprint: str
    jwk: dict
    status: AccountStatus
    tos_agreed: bool = True

    # Make it look like a frozen dataclass to the replace() calls
    __dataclass_fields__ = {}


class StubAccountRepo:
    def __init__(self):
        self._accounts: dict[UUID, FakeAccount] = {}

    def find_by_thumbprint(self, thumbprint):
        for a in self._accounts.values():
            if a.jwk_thumbprint == thumbprint:
                return a
        return None

    def create(self, entity):
        self._accounts[entity.id] = entity


class StubContactRepo:
    def __init__(self):
        self._contacts = []

    def find_by_account(self, account_id):
        return []

    def create(self, entity):
        self._contacts.append(entity)

    def replace_for_account(self, account_id, entities):
        return entities


@dataclass(frozen=True)
class FakeEmailSettings:
    require_contact: bool = False
    allowed_domains: tuple = ()


@dataclass(frozen=True)
class FakeTosSettings:
    require_agreement: bool = False
    url: str = ""


# ---------------------------------------------------------------------------
# Tests for validate_eab_jws directly
# ---------------------------------------------------------------------------


class TestValidateEabJws:
    """Test the low-level EAB JWS validation function."""

    def test_valid_eab_succeeds(self):
        _, jwk = _make_ec_jwk()
        hmac_key = _make_hmac_key()
        eab_jws = _make_eab_jws("test-kid", hmac_key, jwk)
        result = validate_eab_jws(eab_jws, jwk, hmac_key)
        assert result == "test-kid"

    def test_invalid_hmac_signature_fails(self):
        _, jwk = _make_ec_jwk()
        hmac_key = _make_hmac_key()
        eab_jws = _make_eab_jws("test-kid", hmac_key, jwk)
        # Tamper with the signature
        eab_jws["signature"] = _b64url(b"\x00" * 32)
        with pytest.raises(AcmeProblem) as exc_info:
            validate_eab_jws(eab_jws, jwk, hmac_key)
        assert "HMAC" in exc_info.value.detail or "signature" in exc_info.value.detail

    def test_wrong_algorithm_fails(self):
        _, jwk = _make_ec_jwk()
        hmac_key = _make_hmac_key()
        # Build EAB with wrong algorithm
        protected = {"alg": "HS384", "kid": "test-kid", "url": "https://acme.test/new-account"}
        protected_b64 = _b64url_json(protected)
        payload_b64 = _b64url_json(jwk)
        eab_jws = {"protected": protected_b64, "payload": payload_b64, "signature": _b64url(b"x")}
        with pytest.raises(AcmeProblem) as exc_info:
            validate_eab_jws(eab_jws, jwk, hmac_key)
        assert "HS256" in exc_info.value.detail

    def test_missing_kid_fails(self):
        _, jwk = _make_ec_jwk()
        hmac_key = _make_hmac_key()
        protected = {"alg": "HS256", "url": "https://acme.test/new-account"}
        protected_b64 = _b64url_json(protected)
        payload_b64 = _b64url_json(jwk)
        eab_jws = {"protected": protected_b64, "payload": payload_b64, "signature": _b64url(b"x")}
        with pytest.raises(AcmeProblem) as exc_info:
            validate_eab_jws(eab_jws, jwk, hmac_key)
        assert "kid" in exc_info.value.detail.lower()

    def test_payload_mismatch_fails(self):
        _, jwk = _make_ec_jwk()
        _, other_jwk = _make_ec_jwk()  # Different key
        hmac_key = _make_hmac_key()
        # Build EAB with the other JWK as payload
        eab_jws = _make_eab_jws("test-kid", hmac_key, other_jwk)
        with pytest.raises(AcmeProblem) as exc_info:
            validate_eab_jws(eab_jws, jwk, hmac_key)
        assert "does not match" in exc_info.value.detail


# ---------------------------------------------------------------------------
# Tests for EAB flow through AccountService
# ---------------------------------------------------------------------------


class TestEabRequiredFlow:
    """Valid EAB with eab_required=True succeeds."""

    def test_valid_eab_creates_account(self):
        _, jwk = _make_ec_jwk()
        hmac_key = _make_hmac_key()

        eab_repo = StubEabRepo()
        eab_repo.add(FakeEabCredential(id=uuid4(), kid="my-kid", hmac_key=hmac_key))

        service = AccountService(
            account_repo=StubAccountRepo(),
            contact_repo=StubContactRepo(),
            email_settings=FakeEmailSettings(),
            tos_settings=FakeTosSettings(),
            eab_repo=eab_repo,
            eab_required=True,
        )

        eab_payload = _make_eab_jws("my-kid", hmac_key, jwk)
        account, contacts, created = service.create_or_find(
            jwk,
            tos_agreed=True,
            eab_payload=eab_payload,
        )
        assert created is True

    def test_missing_eab_when_required_raises(self):
        _, jwk = _make_ec_jwk()
        service = AccountService(
            account_repo=StubAccountRepo(),
            contact_repo=StubContactRepo(),
            email_settings=FakeEmailSettings(),
            tos_settings=FakeTosSettings(),
            eab_required=True,
        )
        with pytest.raises(AcmeProblem) as exc_info:
            service.create_or_find(jwk, tos_agreed=True, eab_payload=None)
        assert "externalAccountRequired" in exc_info.value.error_type


class TestEabRequiredButRepoUnavailable:
    """EAB payload provided but eab_repo is None (admin API disabled)."""

    def test_eab_payload_without_repo_raises(self):
        _, jwk = _make_ec_jwk()
        hmac_key = _make_hmac_key()
        service = AccountService(
            account_repo=StubAccountRepo(),
            contact_repo=StubContactRepo(),
            email_settings=FakeEmailSettings(),
            tos_settings=FakeTosSettings(),
            eab_repo=None,
            eab_required=True,
        )
        eab_payload = _make_eab_jws("some-kid", hmac_key, jwk)
        with pytest.raises(AcmeProblem) as exc_info:
            service.create_or_find(jwk, tos_agreed=True, eab_payload=eab_payload)
        assert "externalAccountRequired" in exc_info.value.error_type


class TestEabInvalidHmac:
    """Invalid HMAC signature -> error."""

    def test_tampered_signature_raises(self):
        _, jwk = _make_ec_jwk()
        hmac_key = _make_hmac_key()
        wrong_key = _make_hmac_key()  # Different key

        eab_repo = StubEabRepo()
        eab_repo.add(FakeEabCredential(id=uuid4(), kid="my-kid", hmac_key=hmac_key))

        service = AccountService(
            account_repo=StubAccountRepo(),
            contact_repo=StubContactRepo(),
            email_settings=FakeEmailSettings(),
            tos_settings=FakeTosSettings(),
            eab_repo=eab_repo,
            eab_required=True,
        )

        # Build EAB signed with the wrong key
        eab_payload = _make_eab_jws("my-kid", wrong_key, jwk)
        with pytest.raises(AcmeProblem) as exc_info:
            service.create_or_find(jwk, tos_agreed=True, eab_payload=eab_payload)
        assert "HMAC" in exc_info.value.detail or "unauthorized" in exc_info.value.error_type


class TestEabKidWithNul:
    """BUG-082: a NUL in the inner ``kid`` is refused before the credential lookup."""

    def test_refused_as_malformed(self):
        _, jwk = _make_ec_jwk()
        hmac_key = _make_hmac_key()
        eab_repo = StubEabRepo()
        lookups: list[str] = []
        eab_repo.find_by_kid = lambda kid: lookups.append(kid)  # type: ignore[method-assign]
        service = AccountService(
            account_repo=StubAccountRepo(),
            contact_repo=StubContactRepo(),
            email_settings=FakeEmailSettings(),
            tos_settings=FakeTosSettings(),
            eab_repo=eab_repo,
            eab_required=True,
        )
        eab_payload = _make_eab_jws("my\x00kid", hmac_key, jwk)
        with pytest.raises(AcmeProblem) as exc_info:
            service.create_or_find(jwk, tos_agreed=True, eab_payload=eab_payload)
        assert exc_info.value.error_type.endswith(":malformed")
        assert lookups == []


class TestEabRevokedCredential:
    """Revoked credential -> error."""

    def test_revoked_eab_raises(self):
        _, jwk = _make_ec_jwk()
        hmac_key = _make_hmac_key()

        eab_repo = StubEabRepo()
        eab_repo.add(
            FakeEabCredential(
                id=uuid4(),
                kid="revoked-kid",
                hmac_key=hmac_key,
                revoked=True,
            )
        )

        service = AccountService(
            account_repo=StubAccountRepo(),
            contact_repo=StubContactRepo(),
            email_settings=FakeEmailSettings(),
            tos_settings=FakeTosSettings(),
            eab_repo=eab_repo,
            eab_required=True,
        )

        eab_payload = _make_eab_jws("revoked-kid", hmac_key, jwk)
        with pytest.raises(AcmeProblem) as exc_info:
            service.create_or_find(jwk, tos_agreed=True, eab_payload=eab_payload)
        assert "revoked" in exc_info.value.detail.lower()


class TestEabAlreadyUsed:
    """Already-used credential -> error."""

    def test_used_eab_raises(self):
        _, jwk = _make_ec_jwk()
        hmac_key = _make_hmac_key()

        eab_repo = StubEabRepo()
        eab_repo.add(
            FakeEabCredential(
                id=uuid4(),
                kid="used-kid",
                hmac_key=hmac_key,
                used=True,
            )
        )

        service = AccountService(
            account_repo=StubAccountRepo(),
            contact_repo=StubContactRepo(),
            email_settings=FakeEmailSettings(),
            tos_settings=FakeTosSettings(),
            eab_repo=eab_repo,
            eab_required=True,
        )

        eab_payload = _make_eab_jws("used-kid", hmac_key, jwk)
        with pytest.raises(AcmeProblem) as exc_info:
            service.create_or_find(jwk, tos_agreed=True, eab_payload=eab_payload)
        assert "already been used" in exc_info.value.detail.lower()


class TestEabOptional:
    """EAB optional when eab_required=False (no EAB provided -> still works)."""

    def test_no_eab_when_not_required_succeeds(self):
        _, jwk = _make_ec_jwk()
        service = AccountService(
            account_repo=StubAccountRepo(),
            contact_repo=StubContactRepo(),
            email_settings=FakeEmailSettings(),
            tos_settings=FakeTosSettings(),
            eab_required=False,
        )
        account, contacts, created = service.create_or_find(
            jwk,
            tos_agreed=True,
            eab_payload=None,
        )
        assert created is True

    def test_eab_still_validated_when_provided_and_not_required(self):
        _, jwk = _make_ec_jwk()
        hmac_key = _make_hmac_key()

        eab_repo = StubEabRepo()
        eab_repo.add(FakeEabCredential(id=uuid4(), kid="opt-kid", hmac_key=hmac_key))

        service = AccountService(
            account_repo=StubAccountRepo(),
            contact_repo=StubContactRepo(),
            email_settings=FakeEmailSettings(),
            tos_settings=FakeTosSettings(),
            eab_repo=eab_repo,
            eab_required=False,
        )

        eab_payload = _make_eab_jws("opt-kid", hmac_key, jwk)
        account, contacts, created = service.create_or_find(
            jwk,
            tos_agreed=True,
            eab_payload=eab_payload,
        )
        assert created is True


# ---------------------------------------------------------------------------
# Tests for reusable EAB credentials
# ---------------------------------------------------------------------------


class TestEabReusable:
    """Tests for the eab_reusable configuration option."""

    def test_used_eab_accepted_when_reusable(self):
        """A used credential should be accepted when eab_reusable=True."""
        _, jwk = _make_ec_jwk()
        hmac_key = _make_hmac_key()

        eab_repo = StubEabRepo()
        eab_repo.add(
            FakeEabCredential(
                id=uuid4(),
                kid="reuse-kid",
                hmac_key=hmac_key,
                used=True,
            )
        )

        service = AccountService(
            account_repo=StubAccountRepo(),
            contact_repo=StubContactRepo(),
            email_settings=FakeEmailSettings(),
            tos_settings=FakeTosSettings(),
            eab_repo=eab_repo,
            eab_required=True,
            eab_reusable=True,
        )

        eab_payload = _make_eab_jws("reuse-kid", hmac_key, jwk)
        account, contacts, created = service.create_or_find(
            jwk,
            tos_agreed=True,
            eab_payload=eab_payload,
        )
        assert created is True

    def test_used_is_set_in_reusable_mode_and_freezes_the_credential_later(self):
        """Turning eab_reusable off must not leave one more account to credentials in use."""
        key = _make_hmac_key()
        repo = StubEabRepo()
        repo.add(FakeEabCredential(id=uuid4(), kid="shared", hmac_key=key))

        def register(reusable):
            _, jwk = _make_ec_jwk()
            service = AccountService(
                account_repo=StubAccountRepo(),
                contact_repo=StubContactRepo(),
                email_settings=FakeEmailSettings(),
                tos_settings=FakeTosSettings(),
                eab_repo=repo,
                eab_required=True,
                eab_reusable=reusable,
            )
            return service.create_or_find(
                jwk, tos_agreed=True, eab_payload=_make_eab_jws("shared", key, jwk)
            )

        register(reusable=True)
        assert repo.find_by_kid("shared").used is True
        with pytest.raises(AcmeProblem) as exc_info:
            register(reusable=False)
        assert "already been used" in exc_info.value.detail

    def test_used_eab_still_rejected_when_not_reusable(self):
        """Default behaviour: used credential is rejected when eab_reusable=False."""
        _, jwk = _make_ec_jwk()
        hmac_key = _make_hmac_key()

        eab_repo = StubEabRepo()
        eab_repo.add(
            FakeEabCredential(
                id=uuid4(),
                kid="single-use",
                hmac_key=hmac_key,
                used=True,
            )
        )

        service = AccountService(
            account_repo=StubAccountRepo(),
            contact_repo=StubContactRepo(),
            email_settings=FakeEmailSettings(),
            tos_settings=FakeTosSettings(),
            eab_repo=eab_repo,
            eab_required=True,
            eab_reusable=False,
        )

        eab_payload = _make_eab_jws("single-use", hmac_key, jwk)
        with pytest.raises(AcmeProblem) as exc_info:
            service.create_or_find(jwk, tos_agreed=True, eab_payload=eab_payload)
        assert "already been used" in exc_info.value.detail.lower()

    def test_revoked_still_rejected_when_reusable(self):
        """Revoked credentials must always be rejected, even when reusable."""
        _, jwk = _make_ec_jwk()
        hmac_key = _make_hmac_key()

        eab_repo = StubEabRepo()
        eab_repo.add(
            FakeEabCredential(
                id=uuid4(),
                kid="revoked-reuse",
                hmac_key=hmac_key,
                revoked=True,
            )
        )

        service = AccountService(
            account_repo=StubAccountRepo(),
            contact_repo=StubContactRepo(),
            email_settings=FakeEmailSettings(),
            tos_settings=FakeTosSettings(),
            eab_repo=eab_repo,
            eab_required=True,
            eab_reusable=True,
        )

        eab_payload = _make_eab_jws("revoked-reuse", hmac_key, jwk)
        with pytest.raises(AcmeProblem) as exc_info:
            service.create_or_find(jwk, tos_agreed=True, eab_payload=eab_payload)
        assert "revoked" in exc_info.value.detail.lower()


# ---------------------------------------------------------------------------
# Existing account re-presenting an EAB (BUG-051)
# ---------------------------------------------------------------------------


class TestExistingAccountEab:
    """An existing account must prove the EAB and own it."""

    @staticmethod
    def _service(eab_repo, accounts, *, reusable=False):
        return AccountService(
            account_repo=accounts,
            contact_repo=StubContactRepo(),
            email_settings=FakeEmailSettings(),
            tos_settings=FakeTosSettings(),
            eab_repo=eab_repo,
            eab_required=True,
            eab_reusable=reusable,
        )

    def _register(self, reusable=False):
        _, jwk = _make_ec_jwk()
        key_a = _make_hmac_key()
        key_b = _make_hmac_key()
        accounts = StubAccountRepo()
        eab_repo = StubEabRepo(accounts)
        cred_a = FakeEabCredential(id=uuid4(), kid="kid-a", hmac_key=key_a)
        cred_b = FakeEabCredential(id=uuid4(), kid="kid-b", hmac_key=key_b)
        eab_repo.add(cred_a)
        eab_repo.add(cred_b)
        service = self._service(eab_repo, accounts, reusable=reusable)
        account, _, created = service.create_or_find(
            jwk,
            tos_agreed=True,
            eab_payload=_make_eab_jws("kid-a", key_a, jwk),
        )
        assert created is True
        return service, jwk, eab_repo, cred_a, cred_b, key_a, key_b, account

    def test_forged_hmac_for_foreign_kid_is_rejected(self):
        service, jwk, eab_repo, _, cred_b, _, _, _ = self._register()
        forged = _make_eab_jws("kid-b", _make_hmac_key(), jwk)
        with pytest.raises(AcmeProblem):
            service.create_or_find(jwk, tos_agreed=True, eab_payload=forged)
        assert cred_b.account_id is None

    def test_valid_foreign_eab_is_refused_and_not_rebound(self):
        service, jwk, eab_repo, _, cred_b, _, key_b, _ = self._register()
        with pytest.raises(AcmeProblem) as exc_info:
            service.create_or_find(
                jwk,
                tos_agreed=True,
                eab_payload=_make_eab_jws("kid-b", key_b, jwk),
            )
        assert "not bound" in exc_info.value.detail
        assert cred_b.account_id is None

    def test_own_used_eab_is_accepted(self):
        service, jwk, _, _, _, key_a, _, account = self._register()
        found, _, created = service.create_or_find(
            jwk,
            tos_agreed=True,
            eab_payload=_make_eab_jws("kid-a", key_a, jwk),
        )
        assert created is False
        assert found.id == account.id

    def test_reusable_own_eab_rebinds_pointer(self):
        service, jwk, _, cred_a, _, key_a, _, account = self._register(reusable=True)
        cred_a.account_id = None
        service.create_or_find(
            jwk,
            tos_agreed=True,
            eab_payload=_make_eab_jws("kid-a", key_a, jwk),
        )
        assert cred_a.account_id == account.id

    def test_existing_account_without_payload_still_works(self):
        service, jwk, *_ = self._register()
        _, _, created = service.create_or_find(jwk, tos_agreed=True)
        assert created is False

    def test_own_eab_signed_with_a_rotated_key_is_ignored(self):
        """A client that re-sends its configured EAB must survive a rotation."""
        service, jwk, _, cred_a, _, key_a, _, account = self._register(reusable=True)
        cred_a.hmac_key = _make_hmac_key()
        cred_a.account_id = None
        found, _, created = service.create_or_find(
            jwk, tos_agreed=True, eab_payload=_make_eab_jws("kid-a", key_a, jwk)
        )
        assert (found.id, created) == (account.id, False)
        assert cred_a.account_id is None

    def test_stale_key_of_a_revoked_eab_is_refused(self):
        service, jwk, _, cred_a, _, key_a, _, _ = self._register()
        cred_a.hmac_key = _make_hmac_key()
        cred_a.revoked = True
        with pytest.raises(AcmeProblem):
            service.create_or_find(
                jwk, tos_agreed=True, eab_payload=_make_eab_jws("kid-a", key_a, jwk)
            )

    def test_own_eab_for_another_account_key_is_refused(self):
        service, jwk, _, _, _, key_a, _, _ = self._register()
        _, other_jwk = _make_ec_jwk()
        with pytest.raises(AcmeProblem) as exc_info:
            service.create_or_find(
                jwk, tos_agreed=True, eab_payload=_make_eab_jws("kid-a", key_a, other_jwk)
            )
        assert "does not match" in exc_info.value.detail

    def test_new_account_with_a_rotated_key_is_refused(self):
        service, _, _, cred_a, _, key_a, _, _ = self._register(reusable=True)
        cred_a.hmac_key = _make_hmac_key()
        _, new_jwk = _make_ec_jwk()
        with pytest.raises(AcmeProblem):
            service.create_or_find(
                new_jwk, tos_agreed=True, eab_payload=_make_eab_jws("kid-a", key_a, new_jwk)
            )


class TestSingleUseClaim:
    """The single-use credential is claimed atomically (BUG-050)."""

    def _service(self, eab_repo, accounts=None):
        return AccountService(
            account_repo=accounts or StubAccountRepo(),
            contact_repo=StubContactRepo(),
            email_settings=FakeEmailSettings(),
            tos_settings=FakeTosSettings(),
            eab_repo=eab_repo,
            eab_required=True,
        )

    def test_lost_claim_race_is_rejected_without_creating_an_account(self):
        _, jwk = _make_ec_jwk()
        key = _make_hmac_key()
        repo = StubEabRepo()
        repo.add(FakeEabCredential(id=uuid4(), kid="race", hmac_key=key))
        accounts = StubAccountRepo()

        # Another worker consumes the credential between verification and claim
        def lost(cred, account, contacts, *, reusable_default):
            repo.find_by_kid("race").used = True
            return False

        repo.register_account = lost
        service = self._service(repo, accounts)
        with pytest.raises(AcmeProblem) as exc_info:
            service.create_or_find(
                jwk, tos_agreed=True, eab_payload=_make_eab_jws("race", key, jwk)
            )
        assert "already been used" in exc_info.value.detail
        assert accounts._accounts == {}

    @pytest.mark.parametrize(
        ("change", "message"),
        [
            ({"revoked": True}, "has been revoked"),
            ({"hmac_key": "rotated"}, "Invalid EAB credential"),
            ({"max_accounts": 2, "accounts_registered": 2}, "reached its account limit"),
        ],
    )
    def test_refusal_tells_what_changed_since_the_verification(self, change, message):
        from dataclasses import replace

        _, jwk = _make_ec_jwk()
        key = _make_hmac_key()
        repo = StubEabRepo()
        repo.add(FakeEabCredential(id=uuid4(), kid="late", hmac_key=key))

        def refused(cred, account, contacts, *, reusable_default):
            repo.add(replace(cred, **change))
            return False

        repo.register_account = refused
        with pytest.raises(AcmeProblem) as exc_info:
            self._service(repo).create_or_find(
                jwk, tos_agreed=True, eab_payload=_make_eab_jws("late", key, jwk)
            )
        assert message in exc_info.value.detail

    def test_same_key_registered_meanwhile_returns_that_account(self):
        from psycopg.errors import UniqueViolation

        _, jwk = _make_ec_jwk()
        key = _make_hmac_key()
        accounts = StubAccountRepo()
        repo = StubEabRepo(accounts)
        repo.add(FakeEabCredential(id=uuid4(), kid="twin", hmac_key=key))

        def twin_wins(cred, account, contacts, *, reusable_default):
            accounts.create(account)
            raise UniqueViolation("idx_accounts_jwk_thumbprint")

        repo.register_account = twin_wins
        account, _, created = self._service(repo, accounts).create_or_find(
            jwk, tos_agreed=True, eab_payload=_make_eab_jws("twin", key, jwk)
        )
        assert created is False
        assert accounts.find_by_thumbprint(account.jwk_thumbprint) is account

    @pytest.mark.parametrize("when", ["before_verification", "before_reservation"])
    def test_single_use_eab_taken_by_the_same_key_returns_that_account(self, when):
        _, jwk = _make_ec_jwk()
        key = _make_hmac_key()
        accounts = StubAccountRepo()
        repo = StubEabRepo(accounts)
        repo.add(FakeEabCredential(id=uuid4(), kid="twin", hmac_key=key))
        payload = _make_eab_jws("twin", key, jwk)
        twin = []

        def register_twin():
            if not twin:
                twin.append(None)
                twin[0] = self._service(repo, accounts).create_or_find(
                    jwk, tos_agreed=True, eab_payload=payload
                )[0]

        name = "find_by_kid" if when == "before_verification" else "register_account"
        original = getattr(repo, name)

        def after_twin(*args, **kwargs):
            register_twin()
            return original(*args, **kwargs)

        setattr(repo, name, after_twin)
        account, _, created = self._service(repo, accounts).create_or_find(
            jwk, tos_agreed=True, eab_payload=payload
        )
        assert (account, created) == (twin[0], False)
        assert repo.find_by_kid("twin").accounts_registered == 1

    def test_deeply_nested_header_is_malformed_not_500(self):
        _, jwk = _make_ec_jwk()
        payload = _make_eab_jws("web-01", _make_hmac_key(), jwk)
        payload["protected"] = _b64url(b'{"kid":' + b"[" * 20000 + b"]" * 20000 + b"}")
        with pytest.raises(AcmeProblem) as exc_info:
            self._service(StubEabRepo()).create_or_find(jwk, tos_agreed=True, eab_payload=payload)
        assert exc_info.value.status == 400

    def test_registration_event_names_the_credential_and_the_address(self):
        from unittest.mock import MagicMock

        _, jwk = _make_ec_jwk()
        key = _make_hmac_key()
        repo = StubEabRepo()
        cred = FakeEabCredential(id=uuid4(), kid="web-01", hmac_key=key)
        repo.add(cred)
        service = self._service(repo)
        service._hooks = MagicMock()
        service.create_or_find(
            jwk,
            tos_agreed=True,
            eab_payload=_make_eab_jws("web-01", key, jwk),
            ip_address="192.0.2.7",
        )
        event, ctx = service._hooks.dispatch.call_args.args
        assert event == "account.registration"
        assert ctx["eab_kid"] == "web-01"
        assert ctx["eab_credential_id"] == str(cred.id)
        assert ctx["ip_address"] == "192.0.2.7"

    def test_successful_registration_consumes_credential(self):
        _, jwk = _make_ec_jwk()
        key = _make_hmac_key()
        repo = StubEabRepo()
        repo.add(FakeEabCredential(id=uuid4(), kid="once", hmac_key=key))
        service = self._service(repo)
        _, _, created = service.create_or_find(
            jwk, tos_agreed=True, eab_payload=_make_eab_jws("once", key, jwk)
        )
        assert created is True
        cred = repo.find_by_kid("once")
        assert cred.used is True
        assert cred.account_id is not None

"""Unit tests for the admin data access layer (``acmeeh.admin.repository``).

The database is mocked at the module boundary, so these tests pin the
row <-> entity mapping, the statement parameters and the ``None`` handling
of every repository method.  SQL semantics are covered by the integration
tests against a real PostgreSQL.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from psycopg.types.json import Jsonb

from acmeeh.admin.models import (
    AdminUser,
    AllowedIdentifier,
    AuditLogEntry,
    CsrProfile,
    EabCredential,
)
from acmeeh.admin.repository import (
    AdminUserRepository,
    AllowedIdentifierRepository,
    AuditLogRepository,
    CsrProfileRepository,
    EabCredentialRepository,
)
from acmeeh.core.types import AccountStatus, AdminRole
from acmeeh.models.account import Account, AccountContact

NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def _squash(sql: str) -> str:
    return re.sub(r"\s+", " ", sql).strip()


@pytest.fixture()
def db():
    with patch("acmeeh.admin.repository.Database") as database:
        instance = MagicMock()
        database.get_instance.return_value = instance
        yield instance


def _user_row(**kw):
    row = {
        "id": uuid4(),
        "username": "alice",
        "email": "alice@example.org",
        "password_hash": "h",
        "role": "admin",
        "enabled": True,
        "created_at": NOW,
        "updated_at": NOW,
        "last_login_at": None,
        "password_changed_at": NOW,
    }
    row.update(kw)
    return row


def _audit_row(**kw):
    row = {"id": uuid4(), "action": "login", "created_at": NOW}
    row.update(kw)
    return row


def _eab_row(**kw):
    row = {"id": uuid4(), "kid": "kid-1", "hmac_key": "k", "created_at": NOW}
    row.update(kw)
    return row


def _ident_row(**kw):
    row = {
        "id": uuid4(),
        "identifier_type": "dns",
        "identifier_value": "example.org",
        "created_at": NOW,
    }
    row.update(kw)
    return row


def _profile_row(**kw):
    row = {
        "id": uuid4(),
        "name": "web",
        "profile_data": {"key_types": ["ec"]},
        "created_at": NOW,
        "updated_at": NOW,
    }
    row.update(kw)
    return row


# ---------------------------------------------------------------------------
# AdminUserRepository
# ---------------------------------------------------------------------------


class TestAdminUserRepository:
    repo = AdminUserRepository(MagicMock())

    def test_row_roundtrip(self):
        row = _user_row(role="auditor", last_login_at=NOW)
        user = self.repo._row_to_entity(row)
        assert user.role is AdminRole.AUDITOR
        assert user.last_login_at == NOW
        assert self.repo._entity_to_row(user) == {
            "id": row["id"],
            "username": "alice",
            "email": "alice@example.org",
            "password_hash": "h",
            "role": "auditor",
            "enabled": True,
        }

    def test_last_login_is_optional(self):
        row = _user_row()
        del row["last_login_at"]
        assert self.repo._row_to_entity(row).last_login_at is None

    def test_count_enabled_admins(self):
        db = MagicMock()
        db.fetch_one.return_value = {"n": 3}
        with patch("acmeeh.admin.repository.Database") as database:
            database.get_instance.return_value = db
            assert self.repo.count_enabled_admins() == 3
            db.fetch_one.return_value = None
            assert self.repo.count_enabled_admins() == 0

    def test_find_by_username(self):
        with patch.object(AdminUserRepository, "find_one_by", return_value="u") as find:
            assert self.repo.find_by_username("alice") == "u"
        find.assert_called_once_with({"username": "alice"})

    @pytest.mark.parametrize(
        ("method", "arg", "param"),
        [
            ("update_password", "newhash", "newhash"),
            ("update_enabled", False, False),
            ("update_role", AdminRole.AUDITOR, "auditor"),
        ],
    )
    def test_updates(self, db, method, arg, param):
        uid = uuid4()
        db.fetch_one.return_value = _user_row(id=uid)
        user = getattr(self.repo, method)(uid, arg)
        assert isinstance(user, AdminUser)
        assert user.id == uid
        assert db.fetch_one.call_args.args[1] == (param, uid)
        assert "RETURNING *" in db.fetch_one.call_args.args[0]

    @pytest.mark.parametrize(
        ("method", "arg"),
        [
            ("update_password", "h"),
            ("update_enabled", True),
            ("update_role", AdminRole.ADMIN),
        ],
    )
    def test_updates_of_missing_user(self, db, method, arg):
        db.fetch_one.return_value = None
        assert getattr(self.repo, method)(uuid4(), arg) is None

    def test_update_last_login(self, db):
        uid = uuid4()
        self.repo.update_last_login(uid)
        sql, params = db.execute.call_args.args
        assert "last_login_at = now()" in sql
        assert params == (uid,)

    def test_count_all(self, db):
        db.fetch_value.return_value = 3
        assert self.repo.count_all() == 3


# ---------------------------------------------------------------------------
# AuditLogRepository
# ---------------------------------------------------------------------------


class TestAuditLogRepository:
    repo = AuditLogRepository(MagicMock())

    def test_row_to_entity_with_optional_columns_missing(self):
        entry = self.repo._row_to_entity(_audit_row())
        assert entry.user_id is None
        assert entry.target_user_id is None
        assert entry.details is None
        assert entry.ip_address is None

    def test_entity_to_row_minimal(self):
        entry = AuditLogEntry(id=uuid4(), action="login")
        assert self.repo._entity_to_row(entry) == {"id": entry.id, "action": "login"}

    def test_entity_to_row_full(self):
        entry = AuditLogEntry(
            id=uuid4(),
            action="update_user",
            user_id=uuid4(),
            target_user_id=uuid4(),
            details={"field": "role"},
            ip_address="192.0.2.1",
        )
        row = self.repo._entity_to_row(entry)
        assert row["user_id"] == entry.user_id
        assert row["target_user_id"] == entry.target_user_id
        assert isinstance(row["details"], Jsonb)
        assert row["details"].obj == {"field": "role"}
        assert row["ip_address"] == "192.0.2.1"

    def test_find_by_user(self, db):
        uid = uuid4()
        db.fetch_all.return_value = [_audit_row(user_id=uid), _audit_row(user_id=uid)]
        entries = self.repo.find_by_user(uid, limit=5)
        assert [e.user_id for e in entries] == [uid, uid]
        assert db.fetch_all.call_args.args[1] == (uid, 5)

    def test_find_recent(self, db):
        db.fetch_all.return_value = [_audit_row()]
        assert len(self.repo.find_recent(limit=7)) == 1
        assert db.fetch_all.call_args.args[1] == (7,)

    def test_find_recent_keyset_cursor(self, db):
        before = uuid4()
        db.fetch_all.return_value = []
        self.repo.find_recent(limit=7, before_id=before)
        sql, params = db.fetch_all.call_args.args
        assert (
            "(created_at, id) < (SELECT created_at, id FROM admin.audit_log WHERE id = %s)" in sql
        )
        assert "ORDER BY created_at DESC, id DESC" in sql
        assert params == (before, 7)

    def test_search_keyset_cursor_combines_with_filters(self, db):
        before = uuid4()
        db.fetch_all.return_value = []
        self.repo.search({"action": "login"}, limit=3, before_id=before)
        sql, params = db.fetch_all.call_args.args
        assert "action = %s AND (created_at, id) < (SELECT" in sql
        assert params == ("login", before, 3)

    def test_delete_older_than(self, db):
        db.execute.return_value = 12
        assert self.repo.delete_older_than(30) == 12
        assert db.execute.call_args.args[1] == (30,)

    def test_search_without_filters(self, db):
        db.fetch_all.return_value = []
        assert self.repo.search({}) == []
        sql, params = db.fetch_all.call_args.args
        assert "WHERE TRUE" in sql
        assert params == (1000,)

    def test_search_with_all_filters(self, db):
        uid = uuid4()
        since = datetime(2026, 1, 1, tzinfo=UTC)
        until = datetime(2026, 2, 1, tzinfo=UTC)
        db.fetch_all.return_value = [_audit_row(action="login", user_id=uid)]

        entries = self.repo.search(
            {"action": "login", "user_id": uid, "since": since, "until": until}, limit=10
        )

        assert entries[0].action == "login"
        sql, params = db.fetch_all.call_args.args
        assert "WHERE action = %s AND user_id = %s AND created_at >= %s AND created_at <= %s" in sql
        assert params == ("login", uid, since, until, 10)


# ---------------------------------------------------------------------------
# EabCredentialRepository
# ---------------------------------------------------------------------------


class TestEabCredentialRepository:
    repo = EabCredentialRepository(MagicMock())

    def test_row_to_entity_defaults(self):
        cred = self.repo._row_to_entity(_eab_row())
        assert cred.label == ""
        assert cred.used is False
        assert cred.revoked is False
        assert cred.account_id is None

    def test_entity_to_row(self):
        minimal = EabCredential(id=uuid4(), kid="k", hmac_key="h")
        assert set(self.repo._entity_to_row(minimal)) == {
            "id",
            "kid",
            "hmac_key",
            "label",
            "used",
            "revoked",
        }
        full = EabCredential(
            id=uuid4(), kid="k", hmac_key="h", created_by=uuid4(), account_id=uuid4()
        )
        row = self.repo._entity_to_row(full)
        assert row["created_by"] == full.created_by
        assert row["account_id"] == full.account_id

    def test_find_by_kid(self):
        with patch.object(EabCredentialRepository, "find_one_by", return_value=None) as find:
            assert self.repo.find_by_kid("kid-1") is None
        find.assert_called_once_with({"kid": "kid-1"})

    def test_find_all_ordered(self, db):
        db.fetch_all.return_value = [_eab_row(kid="a"), _eab_row(kid="b")]
        assert [c.kid for c in self.repo.find_all_ordered()] == ["a", "b"]

    def test_mark_used(self, db):
        acct = uuid4()
        db.fetch_one.return_value = _eab_row(used=True, account_id=acct)
        cred = self.repo.mark_used("kid-1", acct)
        assert cred.used is True
        assert cred.account_id == acct
        assert db.fetch_one.call_args.args[1] == (acct, "kid-1")

    def test_mark_used_already_used(self, db):
        db.fetch_one.return_value = None
        assert self.repo.mark_used("kid-1", uuid4()) is None

    def test_claim(self, db):
        db.fetch_one.return_value = _eab_row(used=True)
        cred = self.repo.claim("kid-1")
        assert cred.used is True
        sql, params = db.fetch_one.call_args.args[:2]
        assert "used = false" in sql
        assert params == ("kid-1",)

    def test_claim_already_used(self, db):
        db.fetch_one.return_value = None
        assert self.repo.claim("kid-1") is None

    def test_release(self, db):
        self.repo.release("kid-1")
        sql, params = db.execute.call_args.args
        assert "used = false" in sql
        assert "account_id IS NULL" in sql
        assert params == ("kid-1",)

    def test_revoke(self, db):
        cid = uuid4()
        db.fetch_one.return_value = _eab_row(id=cid, revoked=True)
        assert self.repo.revoke(cid).revoked is True
        db.fetch_one.return_value = None
        assert self.repo.revoke(cid) is None

    def test_identifier_association(self, db):
        eab, ident = uuid4(), uuid4()
        self.repo.add_identifier_association(eab, ident)
        assert "ON CONFLICT DO NOTHING" in db.execute.call_args.args[0]
        assert db.execute.call_args.args[1] == (eab, ident)
        self.repo.remove_identifier_association(eab, ident)
        assert db.execute.call_args.args[0].startswith("DELETE")
        assert db.execute.call_args.args[1] == (eab, ident)

    def test_find_identifiers_for_eab(self, db):
        eab = uuid4()
        db.fetch_all.return_value = [_ident_row(), _ident_row(created_by=uuid4())]
        idents = self.repo.find_identifiers_for_eab(eab)
        assert all(isinstance(i, AllowedIdentifier) for i in idents)
        assert idents[0].created_by is None
        assert idents[1].created_by is not None
        assert db.fetch_all.call_args.args[1] == (eab,)

    def test_csr_profile_assignment(self, db):
        eab, profile, admin = uuid4(), uuid4(), uuid4()
        self.repo.assign_csr_profile(eab, profile, assigned_by=admin)
        assert "ON CONFLICT (eab_credential_id)" in _squash(db.execute.call_args.args[0])
        assert db.execute.call_args.args[1] == (eab, profile, admin)
        self.repo.unassign_csr_profile(eab, profile)
        assert db.execute.call_args.args[1] == (eab, profile)

    def test_find_csr_profile_for_eab(self, db):
        db.fetch_one.return_value = _profile_row(description="desc")
        profile = self.repo.find_csr_profile_for_eab(uuid4())
        assert isinstance(profile, CsrProfile)
        assert profile.description == "desc"

    def test_find_csr_profile_for_eab_none(self, db):
        db.fetch_one.return_value = None
        assert self.repo.find_csr_profile_for_eab(uuid4()) is None

    def test_bind_account(self, db):
        acct = uuid4()
        self.repo.bind_account("kid-1", acct)
        sql, params = db.execute.call_args.args
        assert "revoked = false" in sql
        assert params == (acct, "kid-1")

    def test_copy_to_account_by_kid(self, db):
        acct = uuid4()
        self.repo.copy_to_account_by_kid("kid-1", acct)
        assert db.execute.call_count == 2
        (ident_sql, ident_params), (prof_sql, prof_params) = (
            c.args for c in db.execute.call_args_list
        )
        assert "account_allowed_identifiers" in ident_sql
        assert "account_csr_profiles" in prof_sql
        assert ident_params == prof_params == (acct, "kid-1")

    def test_sync_linkage_to_account(self, db):
        acct = uuid4()
        self.repo.sync_linkage_to_account(acct)
        assert db.execute.call_count == 2
        for call in db.execute.call_args_list:
            sql, params = call.args
            assert "a.eab_credential_id" in sql
            assert params == (acct, acct)


# ---------------------------------------------------------------------------
# AllowedIdentifierRepository
# ---------------------------------------------------------------------------


class TestAllowedIdentifierRepository:
    repo = AllowedIdentifierRepository(MagicMock())

    def test_entity_to_row(self):
        ident = AllowedIdentifier(id=uuid4(), identifier_type="dns", identifier_value="a.org")
        assert "created_by" not in self.repo._entity_to_row(ident)
        ident = AllowedIdentifier(
            id=uuid4(), identifier_type="ip", identifier_value="192.0.2.1", created_by=uuid4()
        )
        assert self.repo._entity_to_row(ident)["created_by"] == ident.created_by

    def test_find_all_with_accounts(self, db):
        acct = uuid4()
        db.fetch_all.return_value = [
            _ident_row(account_ids=[acct]),
            _ident_row(account_ids=None),
            _ident_row(),
        ]
        result = self.repo.find_all_with_accounts()
        assert [accounts for _, accounts in result] == [[acct], [], []]
        assert all(isinstance(i, AllowedIdentifier) for i, _ in result)

    def test_find_one_with_accounts(self, db):
        acct = uuid4()
        db.fetch_one.return_value = _ident_row(account_ids=(acct,))
        ident, accounts = self.repo.find_one_with_accounts(uuid4())
        assert ident.identifier_value == "example.org"
        assert accounts == [acct]

    def test_find_one_with_accounts_missing(self, db):
        db.fetch_one.return_value = None
        assert self.repo.find_one_with_accounts(uuid4()) is None

    def test_find_by_type_value(self):
        with patch.object(AllowedIdentifierRepository, "find_one_by", return_value=None) as find:
            self.repo.find_by_type_value("dns", "a.org")
        find.assert_called_once_with({"identifier_type": "dns", "identifier_value": "a.org"})

    def test_find_by_account(self, db):
        db.fetch_all.return_value = [_ident_row()]
        assert len(self.repo.find_by_account(uuid4())) == 1

    def test_account_association(self, db):
        ident, acct = uuid4(), uuid4()
        self.repo.add_account_association(ident, acct)
        assert db.execute.call_args.args[1] == (ident, acct)
        self.repo.remove_account_association(ident, acct)
        assert db.execute.call_args.args[0].startswith("DELETE")
        assert db.execute.call_args.args[1] == (ident, acct)

    def test_find_allowed_values_for_account(self, db):
        db.fetch_all.return_value = [
            {"identifier_type": "dns", "identifier_value": "*.example.org"},
            {"identifier_type": "ip", "identifier_value": "192.0.2.0/24"},
        ]
        assert self.repo.find_allowed_values_for_account(uuid4()) == [
            ("dns", "*.example.org"),
            ("ip", "192.0.2.0/24"),
        ]


# ---------------------------------------------------------------------------
# CsrProfileRepository
# ---------------------------------------------------------------------------


class TestCsrProfileRepository:
    repo = CsrProfileRepository(MagicMock())

    def test_entity_to_row(self):
        profile = CsrProfile(id=uuid4(), name="web", profile_data={"a": 1})
        row = self.repo._entity_to_row(profile)
        assert isinstance(row["profile_data"], Jsonb)
        assert row["profile_data"].obj == {"a": 1}
        assert "created_by" not in row
        profile = CsrProfile(id=uuid4(), name="web", profile_data={}, created_by=uuid4())
        assert self.repo._entity_to_row(profile)["created_by"] == profile.created_by

    def test_find_by_name(self):
        with patch.object(CsrProfileRepository, "find_one_by", return_value=None) as find:
            self.repo.find_by_name("web")
        find.assert_called_once_with({"name": "web"})

    def test_find_all_ordered(self, db):
        db.fetch_all.return_value = [_profile_row(name="a"), _profile_row(name="b")]
        assert [p.name for p in self.repo.find_all_ordered()] == ["a", "b"]

    def test_update_profile(self, db):
        pid = uuid4()
        db.fetch_one.return_value = _profile_row(id=pid, name="new", description="d")
        profile = self.repo.update_profile(pid, "new", "d", {"x": 1})
        assert profile.name == "new"
        name, desc, data, ident = db.fetch_one.call_args.args[1]
        assert (name, desc, ident) == ("new", "d", pid)
        assert isinstance(data, Jsonb)
        assert data.obj == {"x": 1}

    def test_update_missing_profile(self, db):
        db.fetch_one.return_value = None
        assert self.repo.update_profile(uuid4(), "n", "", {}) is None

    def test_find_profile_for_account_direct(self, db):
        db.fetch_one.return_value = _profile_row(name="direct")
        assert self.repo.find_profile_for_account(uuid4()).name == "direct"
        assert db.fetch_one.call_count == 1

    def test_find_profile_for_account_via_eab(self, db):
        acct = uuid4()
        db.fetch_one.side_effect = [None, _profile_row(name="from-eab")]
        assert self.repo.find_profile_for_account(acct).name == "from-eab"
        fallback_sql, params = db.fetch_one.call_args_list[1].args
        assert "eab_csr_profiles" in fallback_sql
        assert params == (acct,)

    def test_find_profile_for_account_none(self, db):
        db.fetch_one.side_effect = [None, None]
        assert self.repo.find_profile_for_account(uuid4()) is None

    def test_account_assignment(self, db):
        pid, acct, admin = uuid4(), uuid4(), uuid4()
        self.repo.assign_to_account(pid, acct, assigned_by=admin)
        assert db.execute.call_args.args[1] == (acct, pid, admin)
        self.repo.unassign_from_account(pid, acct)
        assert db.execute.call_args.args[1] == (pid, acct)

    def test_find_accounts_for_profile(self, db):
        a, b = uuid4(), uuid4()
        db.fetch_all.return_value = [{"account_id": a}, {"account_id": b}]
        assert self.repo.find_accounts_for_profile(uuid4()) == [a, b]


class TestRegisterAccount:
    repo = EabCredentialRepository(MagicMock())

    def _call(self, reserved):
        cred = EabCredential(id=uuid4(), kid="k", hmac_key="verified")
        account = Account(
            id=uuid4(),
            jwk_thumbprint="tp",
            jwk={},
            status=AccountStatus.VALID,
            eab_credential_id=cred.id,
        )
        contact = AccountContact(id=uuid4(), account_id=account.id, contact_uri="mailto:a@b.lu")
        with (
            patch("acmeeh.admin.repository.Database"),
            patch("acmeeh.admin.repository.UnitOfWork") as uow_class,
        ):
            uow = uow_class.return_value.__enter__.return_value
            uow_class.return_value.__exit__.return_value = None
            uow.fetch_one.return_value = reserved
            done = self.repo.register_account(cred, account, [contact], reusable_default=False)
        return done, uow, cred, account

    def test_writes_everything_in_one_unit_of_work(self):
        done, uow, cred, account = self._call({"id": 1})
        assert done is True
        assert uow.fetch_one.call_args.args[1] == (cred.id, "verified", False)
        assert [c.args[0] for c in uow.insert.call_args_list] == ["accounts", "account_contacts"]
        assert uow.execute.call_args.args[1] == (account.id, cred.id)

    def test_writes_nothing_without_a_reservation(self):
        done, uow, _, _ = self._call(None)
        assert done is False
        uow.insert.assert_not_called()
        uow.execute.assert_not_called()

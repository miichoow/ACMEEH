"""``acmeeh inspect`` prints the resource as JSON on stdout, and errors on stderr."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest

from acmeeh.cli.commands.inspect import run_inspect
from acmeeh.core.types import (
    AccountStatus,
    AuthorizationStatus,
    ChallengeStatus,
    ChallengeType,
    IdentifierType,
    OrderStatus,
    RevocationReason,
)
from acmeeh.models.authorization import Authorization
from acmeeh.models.certificate import Certificate
from acmeeh.models.challenge import Challenge
from acmeeh.models.order import Identifier, Order

NOW = datetime(2026, 12, 1, tzinfo=UTC)

_REPO_PATHS = {
    "orders": (
        "acmeeh.repositories.order.OrderRepository",
        "acmeeh.repositories.OrderRepository",
    ),
    "authorizations": ("acmeeh.repositories.authorization.AuthorizationRepository",),
    "challenges": ("acmeeh.repositories.challenge.ChallengeRepository",),
    "certificates": ("acmeeh.repositories.certificate.CertificateRepository",),
    "accounts": ("acmeeh.repositories.account.AccountRepository",),
    "contacts": ("acmeeh.repositories.AccountContactRepository",),
}


def _run(command: str, resource_id: str, **repos: MagicMock) -> None:
    patches = [patch("acmeeh.db.init_database", return_value=MagicMock())]
    for name, paths in _REPO_PATHS.items():
        repo = repos.get(name, MagicMock())
        patches += [patch(path, return_value=repo) for path in paths]
    for p in patches:
        p.start()
    try:
        run_inspect(MagicMock(), SimpleNamespace(inspect_command=command, resource_id=resource_id))
    finally:
        for p in patches:
            p.stop()


def _order(**kwargs) -> Order:
    fields = {
        "id": uuid4(),
        "account_id": uuid4(),
        "status": OrderStatus.INVALID,
        "identifiers": (Identifier(IdentifierType.DNS, "www.example.com"),),
        "identifiers_hash": "h",
        "created_at": NOW,
    }
    return Order(**{**fields, **kwargs})


def test_order_is_printed_with_its_challenges(capsys):
    order = _order()
    authz = Authorization(
        uuid4(),
        order.account_id,
        IdentifierType.DNS,
        "www.example.com",
        AuthorizationStatus.INVALID,
    )
    challenge = Challenge(
        uuid4(),
        authz.id,
        ChallengeType.HTTP_01,
        "t" * 43,
        ChallengeStatus.INVALID,
        error={"detail": "connection refused"},
        retry_count=3,
    )
    orders, authzs, challenges = MagicMock(), MagicMock(), MagicMock()
    orders.find_by_id.return_value = order
    orders.find_authorization_ids.return_value = [authz.id]
    authzs.find_by_id.return_value = authz
    challenges.find_by_authorization.return_value = [challenge]

    _run("order", str(order.id), orders=orders, authorizations=authzs, challenges=challenges)

    out = json.loads(capsys.readouterr().out)
    assert out["id"] == str(order.id)
    assert out["status"] == "invalid"
    shown = out["authorizations"][0]["challenges"][0]
    assert shown["error"] == {"detail": "connection refused"}
    assert shown["retry_count"] == 3


@pytest.mark.parametrize(
    "reason", [RevocationReason.SUPERSEDED, RevocationReason.UNSPECIFIED, None]
)
def test_certificate_is_printed(reason, capsys):
    cert = Certificate(
        id=uuid4(),
        account_id=uuid4(),
        order_id=uuid4(),
        serial_number="0abc",
        fingerprint="ff",
        pem_chain="pem",
        not_before_cert=NOW,
        not_after_cert=NOW,
        revoked_at=NOW,
        revocation_reason=reason,
        san_values=["www.example.com"],
    )
    certs = MagicMock()
    certs.find_by_serial.return_value = cert
    _run("certificate", "0abc", certificates=certs)
    out = json.loads(capsys.readouterr().out)
    assert out["serial_number"] == "0abc"
    assert out["revocation_reason"] == (reason.name if reason is not None else None)
    assert out["san_values"] == ["www.example.com"]


def test_account_is_printed_with_its_order_counts(capsys):
    account = SimpleNamespace(
        id=uuid4(), status=AccountStatus.VALID, tos_agreed=True, created_at=NOW
    )
    accounts, contacts, orders = MagicMock(), MagicMock(), MagicMock()
    accounts.find_by_id.return_value = account
    contacts.find_by_account.return_value = [SimpleNamespace(contact_uri="mailto:a@example.com")]
    orders.find_by_account.return_value = [_order(), _order(status=OrderStatus.VALID), _order()]
    _run("account", str(account.id), accounts=accounts, contacts=contacts, orders=orders)
    out = json.loads(capsys.readouterr().out)
    assert out["contacts"] == ["mailto:a@example.com"]
    assert out["orders_by_status"] == {"invalid": 2, "valid": 1}


@pytest.mark.parametrize("command", ["order", "account"])
def test_unknown_and_malformed_ids_are_explained_on_stderr(command, capsys):
    repo = MagicMock()
    repo.find_by_id.return_value = None
    for resource_id, message in ((str(uuid4()), "not found"), ("nope", "not a valid UUID")):
        with pytest.raises(SystemExit) as exc:
            _run(command, resource_id, orders=repo, accounts=repo)
        assert exc.value.code == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        assert message in captured.err


def test_unknown_certificate_is_explained_on_stderr(capsys):
    certs = MagicMock()
    certs.find_by_serial.return_value = None
    with pytest.raises(SystemExit):
        _run("certificate", "0abc", certificates=certs)
    assert "certificate not found: 0abc" in capsys.readouterr().err

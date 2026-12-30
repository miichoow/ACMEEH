"""GET /accounts/{id}/check-identifier."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from acmeeh.core.types import AccountStatus
from acmeeh.services.order import OrderService

ACCOUNT = uuid4()


@pytest.fixture()
def check(api):
    """Check identifiers with the real order service; the policy can be changed."""
    api.policy = SimpleNamespace(
        allowed_domains=(),
        forbidden_domains=("*.forbidden.example",),
        allow_wildcards=True,
        allow_ip=True,
        max_identifier_value_length=253,
        enforce_account_allowlist=True,
    )
    api.challenge_settings = SimpleNamespace(enabled=("http-01", "dns-01"), auto_accept=False)
    api.allowlist = MagicMock()
    api.allowlist.find_allowed_values_for_account.return_value = [
        ("dns", "*.example.com"),
        ("dns", "plain.example"),
        ("ip", "2001:DB8::1"),
    ]
    api.notifier = MagicMock()
    api.account = SimpleNamespace(status=AccountStatus.VALID, id=ACCOUNT)
    api.accounts.find_by_id.side_effect = {ACCOUNT: api.account}.get
    api.container.order_service = OrderService(
        api.orders,
        api.authorizations,
        api.challenges,
        MagicMock(),
        api.challenge_settings,
        api.policy,
        MagicMock(),
        allowlist_repo=api.allowlist,
        notifier=api.notifier,
    )

    def call(status=200, account=ACCOUNT, role="admin", **params):
        resp = api.get(f"/accounts/{account}/check-identifier", query_string=params, role=role)
        assert resp.status_code == status, resp.get_json()
        return resp.get_json()

    return call


def _rules(body):
    assert body["allowed"] is (not body["problems"])
    return [p["rule"] for p in body["problems"]]


@pytest.mark.parametrize(
    ("value", "kind", "stored"),
    [
        ("www.example.com", "dns", "www.example.com"),
        ("*.Example.com", "dns", "*.example.com"),
        ("plain.example", "dns", "plain.example"),
        ("2001:0db8:0::1", "ip", "2001:db8::1"),
    ],
)
def test_allowed(check, value, kind, stored):
    assert check(value=value) == {
        "identifier": {"type": kind, "value": stored},
        "allowed": True,
        "problems": [],
    }


@pytest.mark.parametrize("value", ["other.example", "*.plain.example", "10.0.0.1"])
def test_outside_the_allowlist(api, check, value):
    body = check(value=value)
    assert _rules(body) == ["allowlist"]
    assert body["problems"][0]["type"].endswith(":rejectedIdentifier")
    assert value in body["problems"][0]["detail"]
    api.policy.enforce_account_allowlist = False
    assert check(value=value)["allowed"] is True


def test_nothing_is_recorded_and_nobody_is_told(api, check):
    """An order refused for the same reason would e-mail the account owner."""
    check(value="other.example")
    assert api.notifier.method_calls == []
    assert api.orders.method_calls == []
    assert api.authorizations.method_calls == []
    assert api.audit_entries() == []


@pytest.mark.parametrize("value", ["a.forbidden.example", "bad_name.example", "a..b"])
def test_refused_by_the_policy(check, value):
    body = check(value=value)
    assert _rules(body) == ["policy"]
    assert body["identifier"] == {"type": "dns", "value": value}


def test_a_given_type_is_kept(check):
    assert _rules(check(value="example.com", type="ip")) == ["policy"]


def test_no_challenge_for_a_wildcard(api, check):
    api.challenge_settings.enabled = ("http-01", "ext:my.Validator")
    assert _rules(check(value="*.example.com")) == ["challenge"]
    assert _rules(check(value="*.other.example")) == ["allowlist", "challenge"]
    api.challenge_settings.auto_accept = True
    assert check(value="*.example.com")["allowed"] is True


@pytest.mark.parametrize("status", [AccountStatus.REVOKED, AccountStatus.DEACTIVATED])
def test_an_account_that_cannot_order(api, check, status):
    api.account.status = status
    body = check(value="www.example.com")
    assert _rules(body) == ["account"]
    assert status.value in body["problems"][0]["detail"]


@pytest.mark.parametrize("params", [{}, {"value": ""}, {"value": "a.example", "type": "mail"}])
def test_bad_request(check, params):
    check(status=400, **params)


def test_unknown_account(check):
    check(status=404, account=uuid4(), value="www.example.com")


def test_roles(check):
    assert check(role="auditor", value="www.example.com")["allowed"] is True
    check(status=401, role=None, value="www.example.com")

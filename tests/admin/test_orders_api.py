"""GET /orders and GET /orders/{id}."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest

from acmeeh.core.types import (
    AuthorizationStatus,
    ChallengeStatus,
    ChallengeType,
    IdentifierType,
    OrderStatus,
)
from acmeeh.models.authorization import Authorization
from acmeeh.models.challenge import Challenge
from acmeeh.models.order import Identifier, Order

NOW = datetime(2026, 12, 1, tzinfo=UTC)


def make_order(**kwargs) -> Order:
    fields = {
        "id": uuid4(),
        "account_id": uuid4(),
        "status": OrderStatus.INVALID,
        "identifiers": (Identifier(IdentifierType.DNS, "www.example.com"),),
        "identifiers_hash": "h",
        "error": {"detail": "validation failed"},
        "created_at": NOW,
        "updated_at": NOW,
    }
    return Order(**{**fields, **kwargs})


@pytest.mark.parametrize("role", ["admin", "auditor"])
def test_list_orders(api, role):
    order = make_order()
    api.orders.search.return_value = [order]
    resp = api.get("/orders", role=role)
    assert resp.status_code == 200
    (shown,) = resp.get_json()
    assert shown["id"] == str(order.id)
    assert shown["status"] == "invalid"
    assert shown["identifiers"] == [{"type": "dns", "value": "www.example.com"}]
    assert shown["error"] == {"detail": "validation failed"}
    assert "Link" not in resp.headers


def test_list_orders_requires_a_token(api):
    assert api.get("/orders", role=None).status_code == 401


def test_list_orders_passes_normalized_filters(api):
    api.orders.search.return_value = []
    account_id = uuid4()
    resp = api.get(
        "/orders",
        query_string={
            "status": "invalid",
            "account_id": str(account_id),
            "domain": "WWW.Example.com.",
            "created_after": "2026-12-01T00:00:00",
            "created_before": "2026-12-02T00:00:00Z",
        },
    )
    assert resp.status_code == 200
    filters, limit, offset = api.orders.search.call_args.args
    assert filters == {
        "status": "invalid",
        "account_id": account_id,
        "domain": "www.example.com",
        "created_after": datetime(2026, 12, 1, tzinfo=UTC),
        "created_before": datetime(2026, 12, 2, tzinfo=UTC),
    }
    assert (limit, offset) == (51, 0)


def test_list_orders_links_to_the_next_page(api):
    api.orders.search.return_value = [make_order() for _ in range(3)]
    resp = api.get("/orders?status=invalid&limit=2")
    assert len(resp.get_json()) == 2
    link = resp.headers["Link"]
    assert link.startswith("<https://acme.test/api/orders?")
    assert "status=invalid" in link
    assert "offset=2" in link


@pytest.mark.parametrize(
    "query",
    ["status=nope", "status=", "account_id=nope", "created_after=nope", "limit=0", "offset=-1"],
)
def test_list_orders_refuses_invalid_filters(api, query):
    assert api.get(f"/orders?{query}").status_code == 400
    api.orders.search.assert_not_called()


@pytest.mark.parametrize("role", ["admin", "auditor"])
def test_get_order_shows_why_validation_failed(api, role):
    order = make_order()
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
        "secret-looking-token",
        ChallengeStatus.INVALID,
        error={"detail": "connection refused"},
        retry_count=3,
        next_retry_at=NOW,
    )
    api.orders.find_by_id.return_value = order
    api.authorizations.find_by_order.return_value = [authz]
    api.challenges.find_by_authorization.return_value = [challenge]

    resp = api.get(f"/orders/{order.id}", role=role)

    assert resp.status_code == 200
    body = resp.get_json()
    assert body["id"] == str(order.id)
    (shown_authz,) = body["authorizations"]
    assert shown_authz["identifier"] == {"type": "dns", "value": "www.example.com"}
    (shown,) = shown_authz["challenges"]
    assert shown["type"] == "http-01"
    assert shown["error"] == {"detail": "connection refused"}
    assert shown["retry_count"] == 3
    assert shown["next_retry_at"] == NOW.isoformat()
    assert "secret-looking-token" not in resp.get_data(as_text=True)
    api.authorizations.find_by_order.assert_called_once_with(order.id)


def test_get_unknown_order(api):
    api.orders.find_by_id.return_value = None
    assert api.get(f"/orders/{uuid4()}").status_code == 404


def test_get_order_requires_a_token(api):
    assert api.get(f"/orders/{uuid4()}", role=None).status_code == 401


@pytest.mark.parametrize(
    ("typed", "stored"),
    [
        ("WWW.Example.com.", "www.example.com"),
        ("*.example.com", "*.example.com"),
        ("bücher.example", "xn--bcher-kva.example"),
        ("*.BÜCHER.example", "*.xn--bcher-kva.example"),
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
        ("192.0.2.1", "192.0.2.1"),
        ("2001:0DB8:0:0::1", "2001:db8::1"),
        ("bad_name..example", "bad_name..example"),
        ("a\u0378.example", "a\u0378.example"),
    ],
)
def test_the_domain_filter_uses_the_stored_form(api, typed, stored):
    api.orders.search.return_value = []
    assert api.get("/orders", query_string={"domain": typed}).status_code == 200
    assert api.orders.search.call_args.args[0] == {"domain": stored}


def test_a_domain_without_a_name_is_refused_and_does_not_list_everything(api):
    assert api.get("/orders", query_string={"domain": "."}).status_code == 400
    api.orders.search.assert_not_called()

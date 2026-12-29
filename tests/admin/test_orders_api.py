"""GET /orders and GET /orders/{id}."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest

from acmeeh.core.types import IdentifierType, OrderStatus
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

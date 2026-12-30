"""POST /orders/{id}/cancel."""

from __future__ import annotations

from dataclasses import replace
from uuid import uuid4

import pytest

from acmeeh.core.types import IdentifierType, OrderStatus
from acmeeh.models.order import Identifier, Order


@pytest.fixture()
def store(api):
    """Orders by ID, behind the same compare-and-swap as the database."""
    orders: dict = {}

    def transition(order_id, from_status, to_status, error=None):
        order = orders[order_id]
        if order.status != from_status:
            return None
        orders[order_id] = replace(order, status=to_status, error=error)
        return orders[order_id]

    api.orders.find_by_id.side_effect = orders.get
    api.orders.transition_status.side_effect = transition
    return orders


def _add(store, status: OrderStatus) -> Order:
    order = Order(
        id=uuid4(),
        account_id=uuid4(),
        status=status,
        identifiers=(Identifier(IdentifierType.DNS, "www.example.com"),),
        identifiers_hash="h",
    )
    store[order.id] = order
    return order


@pytest.mark.parametrize("status", [OrderStatus.PENDING, OrderStatus.READY])
def test_an_open_order_is_cancelled(api, store, status):
    order = _add(store, status)
    resp = api.post(f"/orders/{order.id}/cancel", json={"description": "INC-1"})
    assert resp.status_code == 200
    body = resp.get_json()
    assert (body["id"], body["status"]) == (str(order.id), "invalid")
    assert "cancelled by an administrator" in body["error"]["detail"]
    assert store[order.id].status == OrderStatus.INVALID

    (entry,) = api.audit_entries()
    assert entry.action == "cancel_order"
    assert entry.user_id == api.admin.id
    assert entry.details == {
        "order_id": str(order.id),
        "account_id": str(order.account_id),
        "previous_status": status.value,
        "description": "INC-1",
    }


@pytest.mark.parametrize("status", [OrderStatus.PROCESSING, OrderStatus.VALID, OrderStatus.INVALID])
def test_any_other_order_is_left_alone(api, store, status):
    order = _add(store, status)
    resp = api.post(f"/orders/{order.id}/cancel")
    assert resp.status_code == 409
    assert f"'{status.value}'" in resp.get_json()["detail"]
    assert store[order.id] == order
    assert api.audit_entries() == []


def test_an_order_that_becomes_ready_meanwhile(api, store):
    """The validation can finish between the two attempts."""
    order = _add(store, OrderStatus.PENDING)
    swap = api.orders.transition_status.side_effect

    def ready_first(order_id, from_status, to_status, error=None):
        if from_status == OrderStatus.PENDING:
            store[order_id] = replace(store[order_id], status=OrderStatus.READY)
        return swap(order_id, from_status, to_status, error)

    api.orders.transition_status.side_effect = ready_first
    assert api.post(f"/orders/{order.id}/cancel").status_code == 200
    assert store[order.id].status == OrderStatus.INVALID


def test_unknown_order(api, store):
    assert api.post(f"/orders/{uuid4()}/cancel").status_code == 404
    api.orders.transition_status.assert_not_called()


@pytest.mark.parametrize(("role", "status"), [("auditor", 403), (None, 401)])
def test_admins_only(api, store, role, status):
    order = _add(store, OrderStatus.PENDING)
    assert api.post(f"/orders/{order.id}/cancel", role=role).status_code == status
    assert store[order.id] == order

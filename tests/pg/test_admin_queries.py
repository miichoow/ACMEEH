"""SQL behind the admin API inspection endpoints."""

from __future__ import annotations

from datetime import timedelta

import pytest
from psycopg.types.json import Jsonb
from tests.pg.helpers import insert_account, insert_order, now

from acmeeh.repositories.order import OrderRepository

pytestmark = pytest.mark.postgres


def _order(pg, account, *names, status="pending", age=timedelta(0)):
    order_id = insert_order(pg, account, status)
    pg.execute(
        "UPDATE orders SET identifiers = %s, created_at = %s WHERE id = %s",
        (Jsonb([{"type": "dns", "value": n} for n in names]), now() - age, order_id),
    )
    return order_id


def test_order_search_filters(pg):
    first, second = insert_account(pg), insert_account(pg)
    old = _order(pg, first, "a.example", "b.example", status="invalid", age=timedelta(days=2))
    recent = _order(pg, first, "*.a.example", status="invalid")
    other = _order(pg, second, "a.example", status="valid", age=timedelta(hours=1))

    def ids(limit=50, offset=0, **filters):
        return [o.id for o in OrderRepository(pg).search(filters, limit, offset)]

    assert ids() == [recent, other, old]
    assert ids(status="invalid") == [recent, old]
    assert ids(account_id=second) == [other]
    assert ids(domain="a.example") == [other, old]
    assert ids(domain="b.example") == [old]
    assert ids(created_after=now() - timedelta(days=1)) == [recent, other]
    assert ids(created_before=now() - timedelta(days=1)) == [old]
    assert ids(status="invalid", domain="a.example") == [old]
    assert ids(limit=1, offset=1) == [other]

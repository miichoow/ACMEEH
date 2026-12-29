"""GET /stats."""

from __future__ import annotations

import pytest


@pytest.mark.parametrize("role", ["admin", "auditor"])
def test_stats(api, role):
    api.accounts.count_by_status.return_value = {"valid": 2}
    api.orders.count_by_status.return_value = {"invalid": 1}
    api.certificates.count_summary.return_value = {"total": 5}
    resp = api.get("/stats", role=role)
    assert resp.status_code == 200
    assert resp.get_json() == {
        "accounts": {"valid": 2},
        "orders": {"invalid": 1},
        "certificates": {"total": 5},
    }


def test_a_token_is_required(api):
    assert api.get("/stats", role=None).status_code == 401

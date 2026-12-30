"""GET /stats/timeseries."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta

import pytest

URL = "/stats/timeseries"


@pytest.fixture(autouse=True)
def _counts(api):
    api.certificates.count_per_day.side_effect = lambda what, start, end: (
        {date(2026, 1, 2): 3} if what == "issued" else {}
    )
    api.orders.count_per_day.side_effect = lambda what, start, end: (
        {date(2026, 1, 1): 4} if what == "created" else {}
    )


@pytest.mark.parametrize("role", ["admin", "auditor"])
def test_every_day_is_listed(api, role):
    resp = api.get(f"{URL}?since=2026-01-01&until=2026-01-02", role=role)
    assert resp.status_code == 200
    zero = dict.fromkeys(
        (
            "orders_created",
            "orders_failed",
            "certificates_issued",
            "certificates_revoked",
            "certificates_expiring",
        ),
        0,
    )
    assert resp.get_json() == {
        "since": "2026-01-01",
        "until": "2026-01-02",
        "days": [
            {**zero, "date": "2026-01-01", "orders_created": 4},
            {**zero, "date": "2026-01-02", "certificates_issued": 3},
        ],
    }
    api.orders.count_per_day.assert_any_call(
        "failed", datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 3, tzinfo=UTC)
    )


def test_default_is_the_last_30_days(api):
    body = api.get(URL).get_json()
    today = datetime.now(UTC).date()
    assert len(body["days"]) == 30
    assert date.fromisoformat(body["until"]) in (today, today - timedelta(days=1))


@pytest.mark.parametrize(
    "query",
    [
        "since=yesterday",
        "until=2026-13-01",
        "since=2026-01-02&until=2026-01-01",
        "since=2025-01-01&until=2026-01-02",
        "since=9999-12-31&until=9999-12-31",
        "until=0001-01-01",
    ],
)
def test_bad_request(api, query):
    assert api.get(f"{URL}?{query}").status_code == 400
    api.orders.count_per_day.assert_not_called()


def test_the_longest_period_is_366_days(api):
    body = api.get(f"{URL}?since=2025-01-01&until=2026-01-01").get_json()
    assert len(body["days"]) == 366


def test_a_token_is_required(api):
    assert api.get(URL, role=None).status_code == 401

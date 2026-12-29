"""GET /login-lockouts and DELETE /login-lockouts/{key}."""

from __future__ import annotations

from urllib.parse import quote

import pytest

from acmeeh.admin.auth import LoginRateLimiter
from acmeeh.app.errors import AcmeProblem


@pytest.fixture()
def limiter(monkeypatch):
    limiter = LoginRateLimiter(max_attempts=2, lockout_seconds=900)
    monkeypatch.setattr("acmeeh.admin.routes.get_login_limiter", lambda: limiter)
    return limiter


def _lock(limiter, key):
    for _ in range(2):
        limiter.record_failure(key)


def test_list_shows_the_lockouts_in_force(api, limiter):
    _lock(limiter, "192.0.2.10:jdoe")
    limiter.record_failure("192.0.2.11:other")  # one failure is not a lockout
    resp = api.get("/login-lockouts")
    assert resp.status_code == 200
    (entry,) = resp.get_json()
    assert entry["key"] == "192.0.2.10:jdoe"
    assert 890 <= entry["remaining_seconds"] <= 900


def test_an_elapsed_lockout_is_not_listed(api, limiter):
    limiter._lockout = -1
    _lock(limiter, "192.0.2.10:jdoe")
    assert api.get("/login-lockouts").get_json() == []


@pytest.mark.parametrize(
    "key", ["192.0.2.10:jdoe", "2001:db8::1:jdoe", "192.0.2.10:a//b/c", "192.0.2.10:50%?#"]
)
def test_clear_lifts_the_lockout(api, limiter, key):
    _lock(limiter, key)
    _lock(limiter, "192.0.2.99:other")
    resp = api.call("DELETE", f"/login-lockouts/{quote(key, safe='')}")
    assert resp.status_code == 204
    limiter.check(key)
    limiter.record_failure(key)  # the earlier failures are forgotten too
    limiter.check(key)
    with pytest.raises(AcmeProblem):
        limiter.check("192.0.2.99:other")
    (entry,) = api.audit_entries()
    assert entry.action == "clear_login_lockout"
    assert entry.details == {"key": key}


def test_clear_unknown_key(api, limiter):
    assert api.call("DELETE", "/login-lockouts/192.0.2.10%3Ajdoe").status_code == 404
    assert api.audit_entries() == []


@pytest.mark.parametrize(("role", "status"), [("auditor", 403), (None, 401)])
def test_admins_only(api, limiter, role, status):
    _lock(limiter, "192.0.2.10:jdoe")
    assert api.get("/login-lockouts", role=role).status_code == status
    assert api.call("DELETE", "/login-lockouts/192.0.2.10:jdoe", role=role).status_code == status
    assert len(limiter.list_lockouts()) == 1

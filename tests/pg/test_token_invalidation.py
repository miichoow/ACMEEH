"""Tokens and session revocation when ACMEEH and PostgreSQL disagree on the time."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest

from acmeeh.admin.models import AdminUser
from acmeeh.admin.repository import AdminUserRepository
from acmeeh.core.types import AdminRole

pytestmark = pytest.mark.postgres


class _DatabaseWithAnotherClock:
    """Shift what ``now()`` returns in the queries of the repository."""

    def __init__(self, pg, seconds):
        self._pg = pg
        self._now = f"(now() + interval '{seconds} seconds')"

    def fetch_one(self, sql, *args, **kwargs):
        return self._pg.fetch_one(sql.replace("now()", self._now), *args, **kwargs)


@pytest.mark.parametrize("skew", [-30, 30])
@pytest.mark.parametrize("action", ["invalidate_tokens", "update_password"])
def test_the_limit_is_dated_by_the_clock_of_the_tokens(pg, monkeypatch, action, skew):
    repo = AdminUserRepository(pg)
    name = uuid4().hex
    user = repo.create(AdminUser(uuid4(), name, "a@example.com", "x", AdminRole.ADMIN, True))
    monkeypatch.setattr(
        "acmeeh.admin.repository.Database.get_instance",
        lambda: _DatabaseWithAnotherClock(pg, skew),
    )
    before = datetime.now(UTC)
    args = ("new-hash",) if action == "update_password" else ()
    updated = getattr(repo, action)(user.id, *args)
    # An older token is refused, one issued from now on is accepted.
    assert before <= updated.password_changed_at <= datetime.now(UTC)

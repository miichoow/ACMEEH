"""The first login of a new admin user."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from acmeeh.admin.models import AdminUser
from acmeeh.admin.repository import AdminUserRepository
from acmeeh.core.types import AdminRole

pytestmark = pytest.mark.postgres


def test_a_new_user_can_log_in_when_the_database_clock_is_ahead(pg):
    repo = AdminUserRepository(pg)
    name = uuid4().hex
    user = repo.create(AdminUser(uuid4(), name, "a@example.com", "x", AdminRole.ADMIN, True))
    # Tokens are dated by ACMEEH, here one minute behind PostgreSQL.
    issued_at = datetime.now(UTC) - timedelta(minutes=1)
    assert repo.find_by_id(user.id).password_changed_at < issued_at

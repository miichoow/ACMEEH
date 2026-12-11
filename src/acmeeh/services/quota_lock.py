"""Per-account serialisation of quota checks."""

from __future__ import annotations

import contextlib
from typing import TYPE_CHECKING, Any

from acmeeh.app.errors import SERVER_INTERNAL, AcmeProblem
from acmeeh.db.init import AccountLockTimeout, account_lock

if TYPE_CHECKING:
    from collections.abc import Generator

_RETRY_AFTER_SECONDS = "5"


@contextlib.contextmanager
def account_quota_guard(
    db: Any,  # noqa: ANN401
    scope: int,
    account_id: Any,  # noqa: ANN401
) -> Generator[None, None, None]:
    """Hold the per-account quota lock; a timeout becomes a retryable HTTP 503."""
    try:
        with account_lock(db, scope, account_id):
            yield
    except AccountLockTimeout as exc:
        raise AcmeProblem(
            SERVER_INTERNAL,
            "Too many concurrent requests for this account; retry shortly",
            status=503,
            headers={"Retry-After": _RETRY_AFTER_SECONDS},
        ) from exc

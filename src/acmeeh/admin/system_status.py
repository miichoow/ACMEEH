"""Runtime details of the process that answers an admin request."""

from __future__ import annotations

import os
import socket
from typing import TYPE_CHECKING, Any

from acmeeh import __version__
from acmeeh.ca.circuit_breaker import CircuitBreakerCABackend
from acmeeh.db.init import get_pool_health

if TYPE_CHECKING:
    from acmeeh.app.context import Container
    from acmeeh.app.shutdown import ShutdownCoordinator

_WORKERS = (
    "challenge_worker",
    "control_worker",
    "cleanup_worker",
    "expiration_worker",
    "notification_retry_worker",
)


def _worker_state(worker: Any) -> str:  # noqa: ANN401
    if worker is None:
        return "disabled"
    thread = getattr(worker, "_thread", None)
    if thread is None:
        return "not_started"
    return "running" if thread.is_alive() else "stopped"


def collect_system_status(
    container: Container,
    shutdown_coordinator: ShutdownCoordinator | None,
) -> dict[str, Any]:
    """Describe this process, without contacting the CA or the database."""
    backend = container.ca_backend
    pool_health, pool_stats = get_pool_health(container.db)
    return {
        "version": __version__,
        "hostname": socket.gethostname(),
        "pid": os.getpid(),
        "shutting_down": shutdown_coordinator is not None and shutdown_coordinator.is_shutting_down,
        "ca": {
            "backend": container.settings.ca.backend,
            "circuit_breaker": (
                backend.state if isinstance(backend, CircuitBreakerCABackend) else None
            ),
        },
        "database_pool": {"health": pool_health, **pool_stats},
        "workers": {name: _worker_state(getattr(container, name, None)) for name in _WORKERS},
        "hooks": container.hook_registry.stats(),
    }

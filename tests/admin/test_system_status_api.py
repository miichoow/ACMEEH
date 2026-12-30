"""GET /system/status."""

from __future__ import annotations

import os
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from acmeeh import __version__
from acmeeh.ca.circuit_breaker import CircuitBreakerCABackend
from acmeeh.config.settings import HookSettings
from acmeeh.hooks.registry import HookRegistry


def _worker(alive: bool | None) -> SimpleNamespace:
    thread = None if alive is None else SimpleNamespace(is_alive=lambda: alive)
    return SimpleNamespace(_thread=thread)


@pytest.fixture()
def system(api, monkeypatch):
    api.container.settings.ca = SimpleNamespace(backend="internal")
    api.raw_backend = MagicMock()
    api.container.ca_backend = CircuitBreakerCABackend(api.raw_backend, MagicMock())
    api.container.db = MagicMock()
    api.container.hook_registry = HookRegistry(HookSettings(30, 2, 0, None, ()))
    api.container.challenge_worker = None
    api.container.cleanup_worker = _worker(True)
    api.container.control_worker = _worker(True)
    api.container.expiration_worker = _worker(False)
    api.container.notification_retry_worker = _worker(None)
    monkeypatch.setattr(
        "acmeeh.admin.system_status.get_pool_health",
        lambda db: ("pressure", {"available": 1, "waiting": 0, "size": 10, "max": 10}),
    )
    return api


def test_status(system):
    system.app.extensions["shutdown_coordinator"] = SimpleNamespace(is_shutting_down=True)
    resp = system.get("/system/status")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["version"] == __version__
    assert body["pid"] == os.getpid()
    assert body["hostname"]
    assert body["shutting_down"] is True
    assert body["ca"] == {"backend": "internal", "circuit_breaker": "closed"}
    assert body["database_pool"] == {
        "health": "pressure",
        "available": 1,
        "waiting": 0,
        "size": 10,
        "max": 10,
    }
    assert body["workers"] == {
        "challenge_worker": "disabled",
        "cleanup_worker": "running",
        "control_worker": "running",
        "expiration_worker": "stopped",
        "notification_retry_worker": "not_started",
    }
    assert body["hooks"] == {"dispatched": 0, "errors": 0, "loaded": []}


def test_status_does_not_contact_the_ca(system):
    assert system.get("/system/status").get_json()["shutting_down"] is False
    assert system.raw_backend.method_calls == []


def test_status_is_for_admins_only(system):
    assert system.get("/system/status", role="auditor").status_code == 403
    assert system.get("/system/status", role=None).status_code == 401

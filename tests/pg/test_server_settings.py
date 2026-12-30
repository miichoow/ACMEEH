"""Commands and flags shared through ``server_settings``."""

from __future__ import annotations

import pytest

from acmeeh.app.control import ControlWorker
from acmeeh.repositories.server_settings import ServerSettingsRepository

pytestmark = pytest.mark.postgres


def test_get_many(pg):
    repo = ServerSettingsRepository(pg)
    repo.set("test.a", "x")
    repo.set("test.b", {"n": 1})
    try:
        assert repo.get_many(["test.a", "test.b", "test.c"]) == {"test.a": "x", "test.b": {"n": 1}}
    finally:
        pg.execute("DELETE FROM server_settings WHERE key LIKE 'test.%%'")


def test_a_command_reaches_another_process(pg):
    calls = []
    workers = [ControlWorker(ServerSettingsRepository(pg)) for _ in range(2)]
    for name, worker in zip("ab", workers, strict=True):
        worker.register("test", lambda name=name: calls.append(name))
        worker.poll()
    try:
        workers[0].broadcast("test")
        for worker in workers * 2:
            worker.poll()
        assert calls == ["a", "b"]
    finally:
        pg.execute("DELETE FROM server_settings WHERE key = 'command.test'")

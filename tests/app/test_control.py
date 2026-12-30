"""Commands sent to every process through the database."""

from __future__ import annotations

import logging
import time

import pytest

from acmeeh.app.control import CommandFailedError, ControlWorker


class Store:
    """``ServerSettingsRepository`` in memory, shared by the processes of a test."""

    def __init__(self) -> None:
        self.values = {}
        self.error = None

    def get_many(self, keys):
        if self.error:
            raise self.error
        return {k: self.values[k] for k in keys if k in self.values}

    def set(self, key, value):
        self.values[key] = value


class Process:
    def __init__(self, store, **options) -> None:
        self.calls = 0
        self.error = None
        self.worker = ControlWorker(store, poll_seconds=0.01)
        self.worker.register("go", self._go, **options)

    def _go(self):
        self.calls += 1
        if self.error:
            raise self.error
        return "done"


@pytest.fixture()
def store():
    return Store()


def test_every_process_runs_the_command_once(store):
    first, second = Process(store), Process(store)
    for process in (first, second):
        process.worker.poll()
    assert first.worker.broadcast("go") == "done"
    for process in (first, second, first, second):
        process.worker.poll()
    assert (first.calls, second.calls) == (1, 1)
    second.worker.broadcast("go")
    first.worker.poll()
    assert (first.calls, second.calls) == (2, 2)


@pytest.mark.parametrize(("options", "calls"), [({}, 0), ({"run_at_start": True}, 1)])
def test_a_process_started_after_the_command(store, options, calls):
    Process(store).worker.broadcast("go")
    late = Process(store, **options)
    late.worker.poll()
    late.worker.poll()
    assert late.calls == calls


def test_a_new_process_does_nothing_without_a_command(store):
    process = Process(store, run_at_start=True)
    process.worker.poll()
    assert process.calls == 0


def test_a_command_that_fails_here_is_not_sent(store):
    process = Process(store)
    process.error = ValueError("bad file")
    with pytest.raises(CommandFailedError) as raised:
        process.worker.broadcast("go")
    assert isinstance(raised.value.__cause__, ValueError)
    assert store.values == {}


def test_a_failure_elsewhere_is_logged_and_not_repeated(store, caplog):
    first, second = Process(store), Process(store)
    second.worker.poll()
    second.error = ValueError("bad file")
    first.worker.broadcast("go")
    second.worker.poll()
    second.worker.poll()
    assert second.calls == 1
    assert "failed in this process" in caplog.text


def _wait_for(condition):
    deadline = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < deadline
        time.sleep(0.005)


def test_the_thread_survives_a_database_outage(store, caplog):
    first, second = Process(store), Process(store)
    store.error = ConnectionError("down")
    second.worker.start()
    try:
        _wait_for(lambda: "Cannot look for administrator commands" in caplog.text)
        time.sleep(0.05)
        store.error = None
        _wait_for(lambda: "go" in second.worker._seen)
        first.worker.broadcast("go")
        _wait_for(lambda: second.calls == 1)
    finally:
        second.worker.stop()
    assert not second.worker._thread.is_alive()
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1

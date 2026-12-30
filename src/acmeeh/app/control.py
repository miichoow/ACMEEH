"""Commands that an administrator sends to every process of the cluster.

An admin request reaches one process, while the configuration and the CA circuit breaker
live in the memory of each one.  The process that answers runs the command, then stores a
new token in ``server_settings``.  The others look at the tokens every few seconds and run
the command whose token has changed.
"""

from __future__ import annotations

import logging
import threading
from typing import TYPE_CHECKING, Any
from uuid import uuid4

if TYPE_CHECKING:
    from collections.abc import Callable

    from acmeeh.repositories.server_settings import ServerSettingsRepository

log = logging.getLogger(__name__)

POLL_SECONDS = 5.0
_KEY_PREFIX = "command."


class CommandFailedError(Exception):
    """The process that got the request could not run the command; no other one will."""


class ControlWorker:
    """Runs the commands sent by this process and by the others."""

    def __init__(
        self, store: ServerSettingsRepository, *, poll_seconds: float = POLL_SECONDS
    ) -> None:
        self._store = store
        self._poll_seconds = poll_seconds
        self._actions: dict[str, Callable[[], Any]] = {}
        self._run_at_start: set[str] = set()
        self._seen: dict[str, str | None] = {}
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def register(self, name: str, action: Callable[[], Any], *, run_at_start: bool = False) -> None:
        """Declare a command; running it twice must be harmless.

        With *run_at_start*, a new process also runs a command sent before it started: a
        gunicorn worker inherits the state that its parent had at startup.
        """
        self._actions[name] = action
        if run_at_start:
            self._run_at_start.add(name)

    def broadcast(self, name: str) -> Any:  # noqa: ANN401
        """Run a command here, then have the other processes run it; return the result here."""
        with self._lock:
            try:
                result = self._actions[name]()
            except Exception as exc:
                raise CommandFailedError(name) from exc
            token = uuid4().hex
            self._store.set(_KEY_PREFIX + name, token)
            self._seen[name] = token
        return result

    def poll(self) -> None:
        """Run the commands sent since the last call."""
        with self._lock:
            tokens = self._store.get_many([_KEY_PREFIX + name for name in self._actions])
            for name, action in self._actions.items():
                token = tokens.get(_KEY_PREFIX + name)
                first = name not in self._seen
                if token == self._seen.get(name):
                    self._seen[name] = token
                    continue
                self._seen[name] = token
                if first and name not in self._run_at_start:
                    continue
                log.info("Running the command '%s' sent by an administrator", name)
                try:
                    action()
                except Exception:
                    log.exception("The command '%s' failed in this process", name)

    def start(self) -> None:
        """Start the background thread."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, name="control-worker", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Stop the background thread and wait for it."""
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5)

    def _run(self) -> None:
        reachable = True
        while not self._stop_event.is_set():
            try:
                self.poll()
                reachable = True
            except Exception:  # noqa: BLE001
                # Once per outage: the next attempt is only seconds away.
                if reachable:
                    log.warning("Cannot look for administrator commands", exc_info=True)
                reachable = False
            self._stop_event.wait(self._poll_seconds)

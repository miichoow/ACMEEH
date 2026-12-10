"""Programmatic gunicorn runner for ACMEEH.

Starts gunicorn with settings derived from the ACMEEH config
rather than requiring a separate gunicorn config file.

Usage::

    from acmeeh.server.gunicorn_app import run_gunicorn

    run_gunicorn(flask_app, settings.server)
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from flask import Flask

    from acmeeh.config.settings import ServerSettings

log = logging.getLogger(__name__)


def run_gunicorn(app: Flask, settings: ServerSettings) -> None:
    """Start a gunicorn server from ACMEEH :class:`ServerSettings`.

    Raises :class:`RuntimeError` if gunicorn is not installed (e.g. on
    Windows).
    """
    try:
        from gunicorn.app.base import BaseApplication
    except ImportError:
        msg = (
            "gunicorn is not installed.  Install it with:\n"
            "    pip install gunicorn\n\n"
            "gunicorn only runs on Unix.  Use --dev for the Flask "
            "development server on Windows."
        )
        raise RuntimeError(
            msg,
        )

    flask_app = app  # captured by _post_fork closure below

    def _post_fork(server, worker) -> None:  # noqa: ANN001, ARG001
        """Re-initialize the DB pool and start background workers after fork.

        The master process's connection pool is inherited by child workers
        via shared file descriptors.  We must close those stale connections
        and open fresh ones before any DB access.  Threads created before
        ``fork()`` are silently killed in the child, so we also (re-)start
        background workers here.

        """
        import atexit  # noqa: PLC0415

        from acmeeh.db import reinit_pool_after_fork  # noqa: PLC0415

        reinit_pool_after_fork()

        # gevent monkey-patches threading.Thread, so psycopg_pool's background
        # threads become greenlets.  On worker exit the gevent hub is finalized
        # before Python GC runs __del__ on the pool, causing:
        #   RuntimeError: greenlet is being finalized
        # in psycopg_pool._acompat.gather().  Marking the pool closed during
        # atexit (while the hub is still alive) prevents __del__ from running
        # the teardown that fails.  File descriptors are reclaimed by the OS.
        def _suppress_pool_del() -> None:
            try:
                from pypgkit import Database  # noqa: PLC0415

                from acmeeh.db.init import _get_raw_pool  # noqa: PLC0415

                if Database.is_initialized():
                    raw_pool = _get_raw_pool(Database.get_instance())
                    if raw_pool is not None and hasattr(raw_pool, "_closed"):
                        raw_pool._closed = True  # noqa: SLF001
            except Exception:  # noqa: BLE001, S110
                pass

        atexit.register(_suppress_pool_del)

        from acmeeh.app.factory import start_workers  # noqa: PLC0415

        start_workers(flask_app)

    def _worker_exit(server, worker) -> None:  # noqa: ANN001, ARG001
        """Stop background workers, then close the DB pool, on worker exit.

        Runs in the worker process while the gevent hub is still alive, so
        psycopg_pool can stop and join its own threads.  Without this they
        are still blocked in ``q.get()`` at interpreter teardown and die
        with ``_queue.Empty`` / ``KeyError`` tracebacks.
        """
        from acmeeh.app.factory import stop_workers  # noqa: PLC0415
        from acmeeh.db import close_pool  # noqa: PLC0415

        stop_workers(flask_app)
        close_pool()

    def _on_reload(server) -> None:  # noqa: ANN001, ARG001
        """``kill -HUP <master>``: re-read the config before workers are recycled.

        gunicorn calls this in the master, then re-forks the workers from it,
        so the safe changes applied here reach every new worker.
        """
        from acmeeh.app.reload import reload_app_config  # noqa: PLC0415

        try:
            reload_app_config(flask_app)
        except Exception:
            log.exception("Config reload failed; keeping the running configuration")

    def _post_worker_init(worker) -> None:  # noqa: ANN001, ARG001
        """Let ``kill -HUP <worker>`` flag a reload instead of killing the worker.

        gunicorn installs its own signal handlers after ``post_fork``; this hook
        runs afterwards, so the ACMEEH handler is the one that stays.
        """
        coordinator = flask_app.extensions.get("shutdown_coordinator")
        if coordinator is not None:
            coordinator.register_reload_signal()

    class _App(BaseApplication):
        def __init__(self, flask_app: Flask, server: ServerSettings) -> None:
            self.application = flask_app
            self._server = server
            super().__init__()

        def load_config(self) -> None:
            s = self._server
            self.cfg.set("bind", f"{s.bind}:{s.port}")
            self.cfg.set("workers", s.workers)
            self.cfg.set("worker_class", s.worker_class)
            if s.worker_class == "gthread":
                # gunicorn defaults to 1 thread per gthread worker, i.e. one request at a time:
                # a stalled database call then blocks the worker, health checks included.
                self.cfg.set("threads", s.threads)
            self.cfg.set("timeout", s.timeout)
            self.cfg.set("graceful_timeout", s.graceful_timeout)
            self.cfg.set("keepalive", s.keepalive)
            if s.max_requests:
                self.cfg.set("max_requests", s.max_requests)
            if s.max_requests_jitter:
                self.cfg.set("max_requests_jitter", s.max_requests_jitter)
            # Silence gunicorn's own access log — we handle it ourselves
            self.cfg.set("accesslog", None)
            # Start background workers after fork so threads survive
            self.cfg.set("post_fork", _post_fork)
            self.cfg.set("worker_exit", _worker_exit)
            self.cfg.set("on_reload", _on_reload)
            self.cfg.set("post_worker_init", _post_worker_init)

        def load(self) -> Flask:
            return self.application

    log.info(
        "Starting gunicorn — %s:%s (%d workers, %s)",
        settings.bind,
        settings.port,
        settings.workers,
        settings.worker_class,
    )
    _App(app, settings).run()

"""Tests for the connection-pool load shedding, pool teardown monitor and the
optional health checks wired by ``acmeeh.app.factory``."""

from __future__ import annotations

import logging
from unittest.mock import MagicMock, patch

import pytest
from flask import Flask

from acmeeh.app.factory import _register_health, create_app, start_workers
from acmeeh.app.rate_limiter import DatabaseRateLimiter


def _settings(*, rate_limits=False):
    s = MagicMock()
    s.security.rate_limits.enabled = rate_limits
    s.security.rate_limits.gc_interval_seconds = 60
    s.security.max_request_body_bytes = 1_048_576
    s.security.hsts_max_age_seconds = 0
    s.proxy.enabled = False
    s.server.graceful_timeout = 5
    s.server.external_url = "http://localhost"
    s.metrics.enabled = False
    s.admin_api.enabled = False
    return s


class _Pool:
    """Stand-in for a psycopg_pool with settable stats."""

    def __init__(self, **stats):
        self.stats = stats
        self.error: Exception | None = None

    def get_stats(self):
        if self.error is not None:
            raise self.error
        return dict(self.stats)


def _build(pool, *, container=None, settings=None, rate_limiter=None):
    container = container or MagicMock(challenge_worker=None)
    config = MagicMock()
    config.settings = settings or _settings()
    patches = [
        patch("acmeeh.app.factory.atexit"),
        patch("acmeeh.db.init._get_raw_pool", return_value=pool),
        patch("acmeeh.app.context.Container", return_value=container),
        patch("acmeeh.api.register_blueprints"),
    ]
    if rate_limiter is not None:
        patches.append(
            patch("acmeeh.app.rate_limiter.create_rate_limiter", return_value=rate_limiter)
        )
    for p in patches:
        p.start()
    try:
        app = create_app(config=config, database=MagicMock())
    finally:
        for p in reversed(patches):
            p.stop()

    @app.route("/work")
    def work():
        return "done"

    return app


# ---------------------------------------------------------------------------
# Pool pressure guard (pool_max=10 -> critical<=3, pressure<=5)
# ---------------------------------------------------------------------------


@pytest.fixture()
def small_pool():
    return _Pool(pool_max=10, pool_size=10, pool_available=8, requests_waiting=0)


def _get(app, path="/work"):
    return app.test_client().get(path)


class TestPoolPressureGuard:
    def test_healthy_pool_lets_requests_through(self, small_pool):
        assert _get(_build(small_pool)).status_code == 200

    def test_growth_headroom_skips_shedding(self, small_pool):
        small_pool.stats.update(pool_size=4, pool_available=0, requests_waiting=9)
        assert _get(_build(small_pool)).status_code == 200

    def test_growing_pool_lets_waiters_through(self, small_pool):
        small_pool.stats.update(pool_size=8, pool_available=0, requests_waiting=2)
        assert _get(_build(small_pool)).status_code == 200

    def test_exhausted_pool_allows_one_probe_then_rejects(self, small_pool):
        app = _build(small_pool)
        small_pool.stats.update(pool_available=0, requests_waiting=3)

        assert _get(app).status_code == 200  # recovery probe
        resp = _get(app)
        assert resp.status_code == 503
        assert resp.headers["Retry-After"] == "5"
        assert resp.get_json()["type"] == "urn:ietf:params:acme:error:serverInternal"

    def test_critical_pool_rejects(self, small_pool):
        small_pool.stats.update(pool_available=2, requests_waiting=0)
        resp = _get(_build(small_pool))
        assert resp.status_code == 503
        assert resp.headers["Retry-After"] == "3"

    def test_pressure_with_waiters_sheds_load(self, small_pool):
        small_pool.stats.update(pool_available=4, requests_waiting=1)
        resp = _get(_build(small_pool))
        assert resp.status_code == 503
        assert resp.headers["Retry-After"] == "2"

    def test_pressure_without_waiters_is_allowed(self, small_pool):
        small_pool.stats.update(pool_available=4, requests_waiting=0)
        assert _get(_build(small_pool)).status_code == 200

    def test_health_paths_are_never_shed(self, small_pool):
        app = _build(small_pool)
        small_pool.stats.update(pool_available=2)
        assert _get(app, "/livez").status_code == 200

    def test_stats_error_fails_open(self, small_pool):
        app = _build(small_pool)
        small_pool.error = RuntimeError("pool closed")
        assert _get(app).status_code == 200

    def test_no_raw_pool_disables_guard(self):
        assert _get(_build(None)).status_code == 200

    def test_startup_stats_error_falls_back_to_default_max(self, small_pool):
        small_pool.error = RuntimeError("not open yet")
        app = _build(small_pool)
        small_pool.error = None
        # pool_max assumed 50 -> size 10 has growth headroom: never shed
        small_pool.stats.update(pool_available=0, requests_waiting=5)
        assert _get(app).status_code == 200

    def test_large_pool_thresholds(self):
        # pool_max=100 -> critical<=10, pressure<=20
        pool = _Pool(pool_max=100, pool_size=100, pool_available=10, requests_waiting=0)
        resp = _get(_build(pool))
        assert resp.status_code == 503
        assert resp.headers["Retry-After"] == "3"
        pool.stats.update(pool_available=11)
        assert _get(_build(pool)).status_code == 200


class TestPoolTeardownMonitor:
    def test_logs_when_requests_are_waiting(self, small_pool, caplog):
        small_pool.stats.update(pool_size=4, requests_waiting=2)
        app = _build(small_pool)
        with caplog.at_level(logging.WARNING, logger="acmeeh.app.factory"):
            _get(app)
        assert "Pool pressure at request teardown" in caplog.text

    def test_quiet_without_waiters(self, small_pool, caplog):
        app = _build(small_pool)
        with caplog.at_level(logging.WARNING, logger="acmeeh.app.factory"):
            _get(app)
        assert "Pool pressure" not in caplog.text

    def test_stats_error_is_swallowed(self, small_pool):
        app = _build(small_pool)
        small_pool.error = RuntimeError("boom")
        assert _get(app).status_code == 200


# ---------------------------------------------------------------------------
# Container wiring
# ---------------------------------------------------------------------------


class TestContainerWiring:
    def test_failed_ca_startup_check_aborts_app_creation(self, caplog):
        container = MagicMock(challenge_worker=None)
        container.ca_backend.startup_check.side_effect = RuntimeError("no root cert")
        with (
            caplog.at_level(logging.ERROR, logger="acmeeh.app.factory"),
            pytest.raises(RuntimeError, match="no root cert"),
        ):
            _build(None, container=container)
        assert "CA backend startup check failed" in caplog.text

    def test_database_rate_limiter_gc_task_registered(self):
        container = MagicMock(challenge_worker=None)
        container.cleanup_worker._tasks = []
        limiter = MagicMock(spec=DatabaseRateLimiter)

        _build(
            None, container=container, settings=_settings(rate_limits=True), rate_limiter=limiter
        )

        (task,) = container.cleanup_worker._tasks
        assert task.name == "rate_limit_gc"
        assert task.interval_seconds == 60
        conn = object()
        task.func(conn)
        limiter.gc.assert_called_once_with(conn=conn)

    def test_start_workers_without_container_is_noop(self):
        start_workers(Flask("no-container"))


# ---------------------------------------------------------------------------
# Optional /healthz and /readyz checks
# ---------------------------------------------------------------------------


def _health_app(**settings):
    container = MagicMock()
    container.db.pool = None
    container.db._pool = None
    container.crl_manager = None
    container.settings.smtp.enabled = settings.get("smtp", False)
    container.settings.smtp.host = "smtp.example.org"
    container.settings.smtp.port = 25
    container.settings.dns.resolvers = settings.get("resolvers", ())
    container.settings.challenges.dns01.resolvers = ()
    for attr in ("challenge_worker", "cleanup_worker", "expiration_worker"):
        setattr(container, attr, None)
    app = Flask("health")
    app.extensions["container"] = container
    _register_health(app)
    return app, container


class TestOptionalHealthChecks:
    def test_smtp_reachable(self):
        app, _ = _health_app(smtp=True)
        with patch("smtplib.SMTP") as smtp:
            data = app.test_client().get("/healthz").get_json()
        smtp.return_value.__enter__.return_value.ehlo.assert_called_once()
        assert data["checks"]["smtp"] == "ok"
        assert data["status"] == "ok"

    def test_smtp_unreachable_is_not_fatal(self):
        app, _ = _health_app(smtp=True)
        with patch("smtplib.SMTP", side_effect=OSError("refused")):
            resp = app.test_client().get("/healthz")
        assert resp.get_json()["checks"]["smtp"] == "unreachable"
        assert resp.status_code == 200

    def test_dns_resolver_reachable(self):
        app, _ = _health_app(resolvers=("192.0.2.53",))
        with patch("socket.create_connection") as connect:
            data = app.test_client().get("/healthz").get_json()
        connect.assert_called_once_with(("192.0.2.53", 53), timeout=3)
        assert data["checks"]["dns_resolver"] == "ok"

    def test_dns_resolver_unreachable(self):
        app, _ = _health_app(resolvers=("192.0.2.53",))
        with patch("socket.create_connection", side_effect=OSError("timeout")):
            data = app.test_client().get("/healthz").get_json()
        assert data["checks"]["dns_resolver"] == "unreachable"

    def test_pool_stats_failure_still_probes_database(self):
        app, _ = _health_app()
        with (
            patch("acmeeh.db.init._get_raw_pool", side_effect=RuntimeError("boom")),
            patch("acmeeh.db.init.probe_database") as probe,
        ):
            data = app.test_client().get("/healthz").get_json()
        probe.assert_called_once()
        assert data["checks"]["database"] == "ok"

    def test_readyz_rejects_exhausted_pool(self):
        app, _ = _health_app()
        with patch("acmeeh.db.init.get_pool_health", return_value=("critical", {})):
            resp = app.test_client().get("/readyz")
        assert resp.status_code == 503
        assert resp.get_json()["reason"] == "Connection pool exhausted"

    def test_readyz_rejects_stale_crl(self):
        app, container = _health_app()
        container.crl_manager = MagicMock()
        container.crl_manager.health_status.return_value = {"stale": True}
        with patch("acmeeh.db.init.probe_database"):
            resp = app.test_client().get("/readyz")
        assert resp.status_code == 503
        assert resp.get_json()["reason"] == "CRL is stale"

    def test_readyz_with_fresh_crl(self):
        app, container = _health_app()
        container.crl_manager = MagicMock()
        container.crl_manager.health_status.return_value = {"stale": False}
        with patch("acmeeh.db.init.probe_database"):
            assert app.test_client().get("/readyz").status_code == 200

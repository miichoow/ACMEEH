"""Live configuration reload: only safe sections are applied (BUG-043)."""

from __future__ import annotations

import logging
import re
import threading
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import yaml
from flask import Flask

from acmeeh.app.reload import reload_app_config
from acmeeh.config.acmeeh_config import _SCHEMA_PATH, AcmeehConfig
from acmeeh.config.settings import build_settings
from acmeeh.services.expiration_worker import ExpirationWorker
from acmeeh.services.notification_retry_worker import NotificationRetryWorker

BASE = {
    "server": {"external_url": "https://acme.example.com"},
    "database": {"database": "acmeeh_test", "user": "testuser"},
    "ca": {"internal": {"root_cert_path": "/tmp/root.pem", "root_key_path": "/tmp/root.key"}},
}


def _data(**sections):
    data = {k: dict(v) for k, v in BASE.items()}
    data.update(sections)
    return data


def _app(current_data, new_data, *, limiter=True, notifier=True):
    current = build_settings(current_data)
    app = Flask("reload-test")
    app.config["ACMEEH_SETTINGS"] = current
    config = MagicMock()
    config.reload_settings.return_value = build_settings(new_data)
    app.config["ACMEEH_CONFIG"] = config
    if limiter:
        app.extensions["rate_limiter"] = MagicMock(_settings=current.security.rate_limits)
    if notifier:
        app.extensions["container"] = MagicMock(
            notification_service=MagicMock(_settings=current.notifications)
        )
    return app, current


@pytest.fixture(autouse=True)
def _restore_log_level():
    acmeeh = logging.getLogger("acmeeh")
    level = acmeeh.level
    yield
    acmeeh.setLevel(level)


def test_no_config_is_a_noop():
    app = Flask("x")
    assert reload_app_config(app) == ([], [])


def test_log_level_is_applied_and_nothing_else_leaks():
    """Only the log level changes: an unrelated edit (HSTS) must not be picked up."""
    app, current = _app(
        _data(logging={"level": "WARNING"}),
        _data(logging={"level": "DEBUG"}, security={"hsts_max_age_seconds": 111}),
    )
    logging.getLogger("acmeeh").setLevel("WARNING")

    applied, restart = reload_app_config(app)

    assert applied == ["logging.level=DEBUG"]
    # not the root logger: configure_logging() sets the level of "acmeeh", which wins
    assert logging.getLogger("acmeeh.services").isEnabledFor(logging.DEBUG)
    settings = app.config["ACMEEH_SETTINGS"]
    assert settings.logging.level == "DEBUG"
    # the unsafe change was NOT applied ...
    assert settings.security.hsts_max_age_seconds == current.security.hsts_max_age_seconds
    # ... and is reported as needing a restart
    assert restart == ["security"]


def test_other_logging_options_still_need_a_restart():
    app, _ = _app(
        _data(logging={"level": "INFO", "format": "text"}),
        _data(logging={"level": "DEBUG", "format": "json"}),
    )
    applied, restart = reload_app_config(app)
    assert applied == ["logging.level=DEBUG"]
    assert restart == ["logging"]
    assert app.config["ACMEEH_SETTINGS"].logging.format == "text"


def test_rate_limits_are_pushed_to_the_running_limiter():
    app, _ = _app(
        _data(security={"rate_limits": {"enabled": True, "backend": "memory"}}),
        _data(
            security={
                "rate_limits": {
                    "enabled": True,
                    "backend": "memory",
                    "new_order": {"requests": 7, "window_seconds": 60},
                }
            }
        ),
    )
    applied, restart = reload_app_config(app)
    assert applied == ["security.rate_limits"]
    assert restart == []
    new_limits = app.config["ACMEEH_SETTINGS"].security.rate_limits
    assert app.extensions["rate_limiter"]._settings is new_limits
    assert new_limits.new_order.requests == 7


def test_rate_limit_backend_change_needs_a_restart():
    app, current = _app(
        _data(security={"rate_limits": {"enabled": True, "backend": "memory"}}),
        _data(security={"rate_limits": {"enabled": True, "backend": "database"}}),
    )
    applied, restart = reload_app_config(app)
    assert applied == []
    assert restart == ["security"]
    assert app.config["ACMEEH_SETTINGS"] is current


def test_rate_limits_without_a_running_limiter_need_a_restart():
    app, _ = _app(
        _data(security={"rate_limits": {"enabled": False}}),
        _data(security={"rate_limits": {"enabled": True}}),
        limiter=False,
    )
    applied, restart = reload_app_config(app)
    assert applied == []
    assert restart == ["security"]


def test_notification_settings_reach_the_service():
    app, _ = _app(
        _data(notifications={"enabled": True, "max_retries": 3}),
        _data(notifications={"enabled": True, "max_retries": 9}),
    )
    applied, _ = reload_app_config(app)
    assert applied == ["notifications"]
    service = app.extensions["container"].notification_service
    assert service._settings.max_retries == 9
    assert app.config["ACMEEH_SETTINGS"].notifications.max_retries == 9


@pytest.fixture()
def workers():
    """Build the two workers that follow the notification settings, and stop them afterwards."""
    built = []

    def build(app):
        container = app.extensions["container"]
        settings = app.config["ACMEEH_SETTINGS"].notifications
        certs = MagicMock()
        certs.find_expiring.return_value = []
        container.expiration_worker = ExpirationWorker(
            certs, container.notification_service, settings
        )
        container.notification_retry_worker = NotificationRetryWorker(
            container.notification_service, settings
        )
        built.extend([container.expiration_worker, container.notification_retry_worker])
        for worker in built:
            worker.start()
        return built

    yield build
    for worker in built:
        worker.stop()


def test_notification_settings_reach_the_running_workers(workers):
    """The interval counts at once: the wait in progress may be a day long."""
    app, _ = _app(
        _data(notifications={"expiration_warning_days": [30]}),
        _data(notifications={"expiration_warning_days": [60, 7], "retry_interval_seconds": 60}),
    )
    expiration, retry = workers(app)
    before = [expiration._thread, retry._thread]

    reload_app_config(app)

    assert expiration._settings.expiration_warning_days == (60, 7)
    assert retry._settings.retry_interval_seconds == 60
    for thread in before:
        thread.join(timeout=5)
        assert not thread.is_alive()
    assert expiration._thread.is_alive()
    assert retry._thread.is_alive()


@pytest.mark.parametrize("enabled", [True, False])
def test_workers_follow_the_notifications_switched_on_or_off(workers, enabled):
    app, _ = _app(
        _data(notifications={"enabled": not enabled}), _data(notifications={"enabled": enabled})
    )
    both = workers(app)
    old = [w._thread for w in both]

    reload_app_config(app)

    for thread in filter(None, old):
        thread.join(timeout=5)
    assert [w._thread is not None and w._thread.is_alive() for w in both] == [enabled] * 2


def test_a_replaced_worker_thread_ends_even_if_it_had_not_begun(workers):
    app, _ = _app(_data(), _data())
    for worker in workers(app):
        replaced = threading.Event()
        replaced.set()
        worker._run(replaced)  # would not return with the event of the next thread


def test_the_gunicorn_master_does_not_get_worker_threads():
    """On ``kill -HUP`` it reloads the configuration too, but only its children work."""
    app, _ = _app(_data(), _data(notifications={"retry_interval_seconds": 60}))
    container = app.extensions["container"]
    settings = app.config["ACMEEH_SETTINGS"].notifications
    both = [
        ExpirationWorker(MagicMock(), container.notification_service, settings),
        NotificationRetryWorker(container.notification_service, settings),
    ]
    container.expiration_worker, container.notification_retry_worker = both
    reload_app_config(app)
    assert [w._thread for w in both] == [None, None]
    assert [w._settings.retry_interval_seconds for w in both] == [60, 60]


def test_nothing_to_do(caplog):
    data = _data(logging={"level": "INFO"})
    app, current = _app(data, data)
    with caplog.at_level(logging.INFO):
        assert reload_app_config(app) == ([], [])
    assert app.config["ACMEEH_SETTINGS"] is current
    assert "no safe-to-reload changes" in caplog.text


def test_restart_required_is_warned(caplog):
    app, _ = _app(_data(), _data(server={"external_url": "https://other.example.com"}))
    with caplog.at_level(logging.WARNING):
        _, restart = reload_app_config(app)
    assert restart == ["server"]
    assert "need a restart" in caplog.text


class TestConfigRecordsItsSource:
    """AcmeehConfig must remember its file: reloads used to fail with 'no source file'."""

    def test_reload_settings_works_without_manual_stamping(self, tmp_path):
        path = tmp_path / "config.yaml"
        path.write_text(yaml.safe_dump(_data()), encoding="utf-8")
        config = AcmeehConfig(config_file=path, schema_file=_SCHEMA_PATH)
        assert "_source" not in config.data  # nothing stamps it

        path.write_text(yaml.safe_dump(_data(logging={"level": "DEBUG"})), encoding="utf-8")

        assert config.reload_settings().logging.level == "DEBUG"
        assert config.settings.logging.level == "INFO"
        assert str(path.resolve()) in repr(config)

    def test_json_files_are_supported(self, tmp_path):
        import json

        path = tmp_path / "config.json"
        path.write_text(json.dumps(_data()), encoding="utf-8")
        config = AcmeehConfig(config_file=path, schema_file=_SCHEMA_PATH)
        path.write_text(json.dumps(_data(logging={"level": "ERROR"})), encoding="utf-8")
        assert config.reload_settings().logging.level == "ERROR"

    def test_reload_without_any_source_fails_clearly(self, tmp_path):
        path = tmp_path / "config.yaml"
        path.write_text(yaml.safe_dump(_data()), encoding="utf-8")
        config = AcmeehConfig(config_file=path, schema_file=_SCHEMA_PATH)
        config._source_path = ""
        with pytest.raises(RuntimeError, match="no source file"):
            config.reload_settings()


def test_the_documentation_lists_the_sections_applied_live():
    """It used to promise that ``metrics.enabled`` is reloaded."""
    app, _ = _app(_data(metrics={"enabled": False}), _data(metrics={"enabled": True}))
    assert reload_app_config(app) == ([], ["metrics"])

    guide = Path(__file__).resolve().parents[2] / "docs" / "deployment.rst"
    text = guide.read_text(encoding="utf-8")
    table = text[text.index("* - Safely Reloaded") : text.index("``POST /api/system/reload``")]
    reloaded = re.findall(r"^   \* - ``([^`]+)``", table, re.MULTILINE)
    assert reloaded == ["logging.level", "security.rate_limits", "notifications"]

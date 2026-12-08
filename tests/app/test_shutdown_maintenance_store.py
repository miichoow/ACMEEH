"""Maintenance mode backed by the shared settings store, and signal registration failures."""

from __future__ import annotations

import logging
import signal
from unittest.mock import MagicMock, patch

import pytest

from acmeeh.app.shutdown import ShutdownCoordinator


class TestSharedMaintenanceMode:
    def test_attached_repo_is_consulted_immediately(self):
        coord = ShutdownCoordinator(maintenance_cache_ttl=60)
        assert coord.maintenance_mode is False  # in-memory flag

        repo = MagicMock()
        repo.get.return_value = True
        coord.attach_settings_repo(repo)

        assert coord.maintenance_mode is True
        repo.get.assert_called_once_with("maintenance_mode")

    def test_value_is_cached_for_ttl(self):
        repo = MagicMock()
        repo.get.return_value = True
        coord = ShutdownCoordinator(settings_repo=repo, maintenance_cache_ttl=60)

        assert coord.maintenance_mode is True
        repo.get.return_value = False
        assert coord.maintenance_mode is True  # served from cache
        assert repo.get.call_count == 1

    def test_store_read_failure_falls_back_to_cached_flag(self, caplog):
        repo = MagicMock()
        repo.get.side_effect = RuntimeError("db down")
        coord = ShutdownCoordinator(settings_repo=repo, maintenance_cache_ttl=0)
        coord._maintenance_flag.set()

        with caplog.at_level(logging.ERROR, logger="acmeeh.app.shutdown"):
            assert coord.maintenance_mode is True
        assert "Failed to read maintenance_mode" in caplog.text

    def test_set_maintenance_persists_to_store(self):
        repo = MagicMock()
        coord = ShutdownCoordinator(settings_repo=repo, maintenance_cache_ttl=60)
        coord.set_maintenance(True)
        repo.set.assert_called_once_with("maintenance_mode", True)
        assert coord.maintenance_mode is True
        repo.get.assert_not_called()  # local cache refreshed by the write

    def test_set_maintenance_store_failure_is_raised_and_flag_unchanged(self, caplog):
        repo = MagicMock()
        repo.set.side_effect = RuntimeError("db down")
        coord = ShutdownCoordinator(settings_repo=repo)

        with (
            caplog.at_level(logging.ERROR, logger="acmeeh.app.shutdown"),
            pytest.raises(RuntimeError, match="db down"),
        ):
            coord.set_maintenance(True)

        assert not coord._maintenance_flag.is_set()
        assert "Failed to persist maintenance_mode" in caplog.text


class TestSignalRegistration:
    def test_register_signals_outside_main_thread_is_tolerated(self):
        coord = ShutdownCoordinator()
        with patch("acmeeh.app.shutdown.signal.signal", side_effect=ValueError("not main")):
            coord.register_signals()  # must not raise

    def test_reload_signal_unavailable(self):
        coord = ShutdownCoordinator()
        with patch("acmeeh.app.shutdown.signal", spec=[]) as fake_signal:
            coord.register_reload_signal()
        assert not hasattr(fake_signal, "SIGHUP")

    @pytest.mark.parametrize("error", [None, OSError("unsupported")])
    def test_reload_signal_registration(self, error):
        coord = ShutdownCoordinator()
        with patch("acmeeh.app.shutdown.signal") as fake_signal:
            fake_signal.SIGHUP = getattr(signal, "SIGHUP", 1)
            fake_signal.signal.side_effect = error
            coord.register_reload_signal()
        fake_signal.signal.assert_called_once_with(fake_signal.SIGHUP, coord._reload_handler)

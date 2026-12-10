"""Tests for config hot-reload via SIGHUP.

Covers:
- ShutdownCoordinator reload flag lifecycle (_reload_flag, consume_reload)
- register_reload_signal on platforms without SIGHUP (Windows)
- AcmeehConfig.reload_settings() re-reads JSON and returns new settings
(the live reload itself is covered by ``tests/app/test_reload.py``)
"""

from __future__ import annotations

import signal
from pathlib import Path

import yaml

from acmeeh.app.shutdown import ShutdownCoordinator
from acmeeh.config.acmeeh_config import _SCHEMA_PATH, AcmeehConfig

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _write_config(tmp_path: Path, overrides: dict | None = None) -> Path:
    """Write a complete valid config, merging *overrides*, and return the path."""
    cfg: dict = {
        "server": {"external_url": "https://acme.example.com"},
        "database": {"database": "acmeeh_test", "user": "testuser"},
        "ca": {
            "internal": {
                "root_cert_path": "/tmp/root.pem",
                "root_key_path": "/tmp/root.key",
            }
        },
    }
    if overrides:
        cfg.update(overrides)
    path = tmp_path / "config.yaml"
    path.write_text(
        yaml.safe_dump(cfg, default_flow_style=False, sort_keys=False), encoding="utf-8"
    )
    return path


def _make_config(tmp_path: Path, overrides: dict | None = None) -> AcmeehConfig:
    """Create an AcmeehConfig and stamp ``_source`` so reload_settings works."""
    path = _write_config(tmp_path, overrides)
    config = AcmeehConfig(config_file=path, schema_file=_SCHEMA_PATH)
    # reload_settings() looks up self.data["_source"] to find the file
    config.data["_source"] = str(path)
    return config


# ---------------------------------------------------------------------------
# ShutdownCoordinator — reload flag
# ---------------------------------------------------------------------------


class TestShutdownCoordinatorReload:
    def test_reload_flag_initially_false(self):
        """A fresh ShutdownCoordinator has reload_requested == False."""
        sc = ShutdownCoordinator()
        assert sc.reload_requested is False

    def test_reload_handler_sets_flag(self):
        """Calling _reload_handler directly sets reload_requested to True."""
        sc = ShutdownCoordinator()
        # _reload_handler expects (signum, frame); values are irrelevant
        sc._reload_handler(1, None)
        assert sc.reload_requested is True

    def test_consume_reload_clears_flag(self):
        """consume_reload() resets the flag back to False."""
        sc = ShutdownCoordinator()
        sc._reload_handler(1, None)
        assert sc.reload_requested is True

        sc.consume_reload()
        assert sc.reload_requested is False

    def test_register_reload_signal_no_sighup(self):
        """On platforms without SIGHUP, register_reload_signal is a no-op."""
        sc = ShutdownCoordinator()

        # Temporarily hide SIGHUP from the signal module
        sighup_backup = getattr(signal, "SIGHUP", None)
        try:
            if hasattr(signal, "SIGHUP"):
                delattr(signal, "SIGHUP")

            # Should return without raising or registering anything
            sc.register_reload_signal()

            # Flag must remain unset — no handler was installed
            assert sc.reload_requested is False
        finally:
            # Restore SIGHUP if it existed (Linux/macOS)
            if sighup_backup is not None:
                signal.SIGHUP = sighup_backup


# ---------------------------------------------------------------------------
# AcmeehConfig.reload_settings
# ---------------------------------------------------------------------------


class TestReloadSettings:
    def test_reload_settings_reads_file(self, tmp_path):
        """reload_settings() re-reads the config file and returns updated values."""
        config = _make_config(tmp_path)
        original_level = config.settings.logging.level
        assert original_level == "INFO"  # default

        # Mutate the YAML file on disk — change the logging level
        cfg_path = Path(config.data["_source"])
        new_data = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
        new_data["logging"] = {"level": "DEBUG"}
        cfg_path.write_text(
            yaml.safe_dump(new_data, default_flow_style=False, sort_keys=False), encoding="utf-8"
        )

        # reload_settings should pick up the change
        new_settings = config.reload_settings()
        assert new_settings.logging.level == "DEBUG"

        # Original settings on the singleton must be unchanged
        assert config.settings.logging.level == "INFO"

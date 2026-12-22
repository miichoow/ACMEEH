"""Unit tests for acmeeh.db.init — database initialisation."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_db_settings(
    host="localhost",
    port=5432,
    database="acmeeh_test",
    user="testuser",
    password="secret",
    sslmode="prefer",
    min_connections=1,
    max_connections=10,
    connection_timeout=5.0,
    auto_setup=True,
    max_idle_seconds=300.0,
    sslrootcert="",
    sslcert="",
    sslkey="",
):
    return SimpleNamespace(
        host=host,
        port=port,
        database=database,
        user=user,
        password=password,
        sslmode=sslmode,
        min_connections=min_connections,
        max_connections=max_connections,
        connection_timeout=connection_timeout,
        auto_setup=auto_setup,
        max_idle_seconds=max_idle_seconds,
        sslrootcert=sslrootcert,
        sslcert=sslcert,
        sslkey=sslkey,
    )


# ---------------------------------------------------------------------------
# _settings_to_config
# ---------------------------------------------------------------------------


class TestSettingsToConfig:
    @patch("acmeeh.db.init.DatabaseConfig")
    def test_maps_all_fields_correctly(self, mock_db_config_class):
        from acmeeh.db.init import _settings_to_config

        settings = _make_db_settings(
            host="db.example.com",
            port=5433,
            database="mydb",
            user="admin",
            password="pw123",
            sslmode="require",
            min_connections=2,
            max_connections=20,
            connection_timeout=10.0,
        )

        _settings_to_config(settings)

        mock_db_config_class.assert_called_once_with(
            host="db.example.com",
            port=5433,
            database="mydb",
            user="admin",
            password="pw123",
            sslmode="require",
            min_connections=2,
            max_connections=20,
            connection_timeout=10.0,
            max_idle_time=300.0,
            options={"prepare_threshold": None},
        )

    @patch("acmeeh.db.init.DatabaseConfig")
    def test_maps_default_fields(self, mock_db_config_class):
        from acmeeh.db.init import _settings_to_config

        settings = _make_db_settings()
        _settings_to_config(settings)

        mock_db_config_class.assert_called_once_with(
            host="localhost",
            port=5432,
            database="acmeeh_test",
            user="testuser",
            password="secret",
            sslmode="prefer",
            min_connections=1,
            max_connections=10,
            connection_timeout=5.0,
            max_idle_time=300.0,
            options={"prepare_threshold": None},
        )


# ---------------------------------------------------------------------------
# init_database — already initialised
# ---------------------------------------------------------------------------


class TestInitDatabaseAlreadyInitialized:
    @patch("acmeeh.db.init.Database")
    def test_returns_existing_when_already_initialized(self, mock_db_class):
        from acmeeh.db.init import init_database

        mock_instance = MagicMock()
        mock_db_class.is_initialized.return_value = True
        mock_db_class.get_instance.return_value = mock_instance

        settings = _make_db_settings()
        result = init_database(settings)

        assert result is mock_instance
        mock_db_class.is_initialized.assert_called_once()
        mock_db_class.get_instance.assert_called_once()
        mock_db_class.init.assert_not_called()


# ---------------------------------------------------------------------------
# init_database — new instance
# ---------------------------------------------------------------------------


class TestInitDatabaseNew:
    @patch("acmeeh.db.init._settings_to_config")
    @patch("acmeeh.db.init.Database")
    def test_creates_new_database_instance_with_auto_setup(
        self, mock_db_class, mock_settings_to_config
    ):
        from acmeeh.db.init import _SCHEMA_PATH, init_database

        mock_db_class.is_initialized.return_value = False
        mock_config = MagicMock()
        mock_settings_to_config.return_value = mock_config
        mock_instance = MagicMock()
        mock_db_class.init.return_value = mock_instance

        settings = _make_db_settings(auto_setup=True)
        result = init_database(settings)

        assert result is mock_instance
        mock_settings_to_config.assert_called_once_with(settings)
        mock_db_class.init.assert_called_once_with(
            config=mock_config,
            schema_path=_SCHEMA_PATH,
            auto_setup=True,
            interactive=False,
        )

    @patch("acmeeh.db.init._settings_to_config")
    @patch("acmeeh.db.init.Database")
    def test_creates_new_database_instance_without_auto_setup(
        self, mock_db_class, mock_settings_to_config
    ):
        from acmeeh.db.init import init_database

        mock_db_class.is_initialized.return_value = False
        mock_config = MagicMock()
        mock_settings_to_config.return_value = mock_config
        mock_instance = MagicMock()
        mock_db_class.init.return_value = mock_instance

        settings = _make_db_settings(auto_setup=False)
        result = init_database(settings)

        assert result is mock_instance
        mock_db_class.init.assert_called_once_with(
            config=mock_config,
            schema_path=None,
            auto_setup=False,
            interactive=False,
        )


# ---------------------------------------------------------------------------
# TLS certificate files (sslmode=verify-full needs a root certificate)
# ---------------------------------------------------------------------------


class TestSslFiles:
    @patch("acmeeh.db.init.DatabaseConfig")
    def test_ssl_files_are_passed_as_connection_options(self, mock_db_config_class):
        from acmeeh.db.init import _settings_to_config

        settings = _make_db_settings(
            sslmode="verify-full",
            sslrootcert="/etc/acmeeh/pg-ca.pem",
            sslcert="/etc/acmeeh/client.crt",
            sslkey="/etc/acmeeh/client.key",
        )
        _settings_to_config(settings)

        options = mock_db_config_class.call_args.kwargs["options"]
        assert options == {
            "prepare_threshold": None,
            "sslrootcert": "/etc/acmeeh/pg-ca.pem",
            "sslcert": "/etc/acmeeh/client.crt",
            "sslkey": "/etc/acmeeh/client.key",
        }

    @patch("acmeeh.db.init.DatabaseConfig")
    def test_only_the_configured_files_are_passed(self, mock_db_config_class):
        from acmeeh.db.init import _settings_to_config

        _settings_to_config(_make_db_settings(sslmode="verify-full", sslrootcert="/pg-ca.pem"))

        options = mock_db_config_class.call_args.kwargs["options"]
        assert options == {"prepare_threshold": None, "sslrootcert": "/pg-ca.pem"}

    def test_the_options_reach_the_libpq_connection_parameters(self):
        """End to end with the real PyPGKit config: they must end up in the connection kwargs."""
        from acmeeh.db.init import _settings_to_config

        config = _settings_to_config(
            _make_db_settings(sslmode="verify-full", sslrootcert="/pg-ca.pem"),
        )
        kwargs = config.get_connection_kwargs()
        assert kwargs["sslmode"] == "verify-full"
        assert kwargs["sslrootcert"] == "/pg-ca.pem"


class TestSchemaTables:
    """Detection of tables a schema upgrade added."""

    def test_expected_tables_include_the_login_limiter_tables(self):
        from acmeeh.db.init import expected_tables

        tables = expected_tables()
        assert "admin.login_failures" in tables
        assert "admin.login_lockouts" in tables
        assert "public.accounts" in tables

    def test_find_missing_tables_reports_only_absent_ones(self):
        from unittest.mock import MagicMock

        from acmeeh.db.init import expected_tables, find_missing_tables

        db = MagicMock()
        db.fetch_value.return_value = [
            t
            for t in expected_tables()
            if t not in ("admin.login_failures", "admin.login_lockouts")
        ]
        assert find_missing_tables(db) == ["admin.login_failures", "admin.login_lockouts"]

    def test_find_missing_tables_empty_database(self):
        from unittest.mock import MagicMock

        from acmeeh.db.init import expected_tables, find_missing_tables

        db = MagicMock()
        db.fetch_value.return_value = None
        assert find_missing_tables(db) == expected_tables()

    def test_schema_statements_are_idempotent(self):
        """Every table is created with IF NOT EXISTS so an upgrade can be re-run."""
        import re

        from acmeeh.db import init as init_mod

        sql = init_mod._SCHEMA_PATH.read_text(encoding="utf-8")
        assert not re.search(r"CREATE TABLE (?!IF NOT EXISTS)", sql)

    @patch("acmeeh.db.init._settings_to_config")
    @patch("acmeeh.db.init.Database")
    def test_warns_about_missing_tables_without_auto_setup(
        self, mock_db_class, mock_settings_to_config, caplog
    ):
        import logging

        from acmeeh.db.init import init_database

        mock_db_class.is_initialized.return_value = False
        instance = MagicMock()
        instance.fetch_value.return_value = ["public.accounts"]
        mock_db_class.init.return_value = instance

        with caplog.at_level(logging.WARNING, logger="acmeeh.db.init"):
            init_database(_make_db_settings(auto_setup=False))

        assert "schema is out of date" in caplog.text
        assert "admin.login_failures" in caplog.text

    @patch("acmeeh.db.init._settings_to_config")
    @patch("acmeeh.db.init.Database")
    def test_no_schema_check_with_auto_setup(self, mock_db_class, mock_settings_to_config, caplog):
        from acmeeh.db.init import init_database

        mock_db_class.is_initialized.return_value = False
        instance = MagicMock()
        mock_db_class.init.return_value = instance

        init_database(_make_db_settings(auto_setup=True))

        assert "schema is out of date" not in caplog.text


class TestRequiredColumns:
    ALL = [
        "admin.eab_credentials.accounts_registered",
        "admin.eab_credentials.hmac_rotated_at",
        "admin.eab_credentials.max_accounts",
    ]

    def _db(self, present):
        from unittest.mock import MagicMock

        db = MagicMock()
        db.fetch_value.return_value = present
        return db

    def test_reports_only_absent_columns(self):
        from acmeeh.db.init import find_missing_columns

        assert find_missing_columns(self._db(self.ALL)) == []
        assert find_missing_columns(self._db(self.ALL[:2])) == [self.ALL[2]]
        assert find_missing_columns(self._db(None)) == self.ALL

    def test_startup_is_refused_when_columns_are_missing(self):
        import pytest

        from acmeeh.db.init import SchemaOutOfDateError, require_current_schema

        with pytest.raises(SchemaOutOfDateError, match="acmeeh db migrate"):
            require_current_schema(self._db(None))
        require_current_schema(self._db(self.ALL))

    def test_startup_goes_on_when_the_check_itself_fails(self):
        from acmeeh.db.init import require_current_schema

        db = self._db(None)
        db.fetch_value.side_effect = ConnectionError("down")
        require_current_schema(db)

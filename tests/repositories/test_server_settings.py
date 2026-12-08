"""Tests for the cross-worker key/value store ``ServerSettingsRepository``."""

from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest

from acmeeh.repositories.server_settings import ServerSettingsRepository


@pytest.fixture()
def db():
    return MagicMock()


def test_get_missing_key(db):
    db.fetch_value.return_value = None
    assert ServerSettingsRepository(db).get("maintenance") is None
    assert db.fetch_value.call_args.args[1] == ("maintenance",)


def test_get_decoded_jsonb(db):
    db.fetch_value.return_value = {"enabled": True}
    assert ServerSettingsRepository(db).get("maintenance") == {"enabled": True}


@pytest.mark.parametrize("raw", ['{"enabled": false}', b'{"enabled": false}'])
def test_get_raw_json_text(db, raw):
    db.fetch_value.return_value = raw
    assert ServerSettingsRepository(db).get("maintenance") == {"enabled": False}


def test_set_upserts_json(db):
    ServerSettingsRepository(db).set("maintenance", {"enabled": True})
    sql, params = db.execute.call_args.args
    assert "ON CONFLICT (key) DO UPDATE" in sql
    assert params[0] == "maintenance"
    assert json.loads(params[1]) == {"enabled": True}

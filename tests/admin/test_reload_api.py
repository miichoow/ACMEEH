"""POST /system/reload."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from acmeeh.app.control import ControlWorker

URL = "/system/reload"


@pytest.fixture()
def action(api):
    api.store = MagicMock()
    api.container.control_worker = ControlWorker(api.store)
    action = MagicMock(return_value=(["logging.level=DEBUG"], ["database"]))
    api.container.control_worker.register("reload", action)
    return action


def test_reload(api, action):
    resp = api.post(URL, json={"description": "Debugging"})
    assert resp.status_code == 200
    result = {"applied": ["logging.level=DEBUG"], "restart_required": ["database"]}
    assert resp.get_json() == result
    api.store.set.assert_called_once()
    (entry,) = api.audit_entries()
    assert entry.action == "reload_config"
    assert entry.details == {**result, "description": "Debugging"}


def test_invalid_file(api, action, caplog):
    action.side_effect = ValueError("password: s3cret")
    resp = api.post(URL)
    assert resp.status_code == 409
    assert "s3cret" not in resp.text
    assert "s3cret" in caplog.text
    api.store.set.assert_not_called()
    assert api.audit_entries() == []


def test_not_available(api):
    api.container.control_worker = None
    assert api.post(URL).status_code == 503


@pytest.mark.parametrize(("role", "status"), [("auditor", 403), (None, 401)])
def test_admins_only(api, action, role, status):
    assert api.post(URL, role=role).status_code == status
    action.assert_not_called()

"""GET /crl."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

STATUS = {"last_rebuild": 12.5, "stale": False, "error": None, "revoked_count": 3}


@pytest.mark.parametrize("role", ["admin", "auditor"])
def test_status_does_not_rebuild(api, role):
    api.container.crl_manager = MagicMock()
    api.container.crl_manager.health_status.return_value = STATUS
    resp = api.get("/crl", role=role)
    assert resp.status_code == 200
    assert resp.get_json() == STATUS
    api.container.crl_manager.force_rebuild.assert_not_called()
    assert api.audit_entries() == []


def test_crl_disabled(api):
    api.container.crl_manager = None
    assert api.get("/crl").status_code == 503


def test_a_token_is_required(api):
    assert api.get("/crl", role=None).status_code == 401

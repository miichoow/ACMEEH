"""An audit export cut at its cap says so instead of truncating silently."""

from __future__ import annotations

import dataclasses

import pytest
from flask import Flask
from tests.admin.test_audit_log_export import (
    StubAdminService,
    StubContainer,
    _auth_header,
    _FakeSettings,
    _make_settings,
)

from acmeeh.admin.routes import admin_bp
from acmeeh.app.errors import register_error_handlers
from acmeeh.core.types import AdminRole

CAP = 10  # max_page_size=1 -> export cap of max_page_size * 10


@pytest.fixture()
def service():
    return StubAdminService()


@pytest.fixture()
def logged(service):
    calls: list[dict] = []
    service._log_action = lambda user_id, action, **kw: calls.append({"action": action, **kw})
    return calls


@pytest.fixture()
def client(service, logged):
    flask_app = Flask("test")
    flask_app.config["TESTING"] = True
    settings = _FakeSettings(dataclasses.replace(_make_settings(), max_page_size=1))
    flask_app.extensions["container"] = StubContainer(service, settings)
    register_error_handlers(flask_app)
    flask_app.register_blueprint(admin_bp, url_prefix="/api")
    return flask_app.test_client()


def _export(client, service):
    admin = service.add_user(role=AdminRole.ADMIN)
    return client.post("/api/audit-log/export", json={}, headers=_auth_header(admin))


def _lines(resp) -> list[str]:
    return [line for line in resp.data.decode().split("\n") if line]


def test_below_the_cap_is_not_flagged(client, service, logged):
    for i in range(CAP - 1):
        service.add_audit_entry(action=f"a{i}")
    resp = _export(client, service)
    assert len(_lines(resp)) == CAP - 1
    assert "X-Export-Truncated" not in resp.headers
    assert logged[-1]["details"]["truncated"] is False


def test_exactly_the_cap_is_not_flagged(client, service, logged):
    for i in range(CAP):
        service.add_audit_entry(action=f"a{i}")
    resp = _export(client, service)
    assert len(_lines(resp)) == CAP
    assert "X-Export-Truncated" not in resp.headers
    assert logged[-1]["details"]["truncated"] is False


def test_above_the_cap_is_cut_and_flagged(client, service, logged):
    for i in range(CAP + 5):
        service.add_audit_entry(action=f"a{i}")
    resp = _export(client, service)
    assert resp.status_code == 200
    assert len(_lines(resp)) == CAP
    assert resp.headers["X-Export-Truncated"] == "true"
    assert resp.headers["X-Export-Limit"] == str(CAP)
    assert logged[-1]["details"]["truncated"] is True
    assert logged[-1]["details"]["count"] == CAP

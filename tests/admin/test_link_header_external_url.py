"""``Link`` headers use ``server.external_url``, not the Host header of the request."""

from __future__ import annotations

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


def _app(service: StubAdminService, external_url: str) -> Flask:
    flask_app = Flask("test")
    flask_app.config["TESTING"] = True
    settings = _FakeSettings(_make_settings())
    settings.server.external_url = external_url
    flask_app.extensions["container"] = StubContainer(service, settings)
    register_error_handlers(flask_app)
    flask_app.register_blueprint(admin_bp, url_prefix="/api")
    return flask_app


def _link_target(resp) -> str:
    link = resp.headers["Link"]
    return link[link.index("<") + 1 : link.index(">")]


def _two_entries() -> tuple[StubAdminService, object]:
    service = StubAdminService()
    admin = service.add_user(role=AdminRole.ADMIN)
    service.add_audit_entry(action="a")
    service.add_audit_entry(action="b")
    return service, admin


def test_link_ignores_the_host_header_behind_a_proxy():
    service, admin = _two_entries()
    client = _app(service, "https://acme.example.com").test_client()
    resp = client.get(
        "/api/audit-log?limit=1",
        headers=_auth_header(admin),
        base_url="http://acmeeh:8443",
    )
    assert resp.status_code == 200
    assert _link_target(resp).startswith("https://acme.example.com/api/audit-log?")
    assert "acmeeh:8443" not in resp.headers["Link"]


def test_link_keeps_the_filters_and_the_cursor():
    service, admin = _two_entries()
    service.add_audit_entry(action="a")
    client = _app(service, "https://acme.example.com").test_client()
    resp = client.get("/api/audit-log?limit=1&action=a", headers=_auth_header(admin))
    target = _link_target(resp)
    assert "cursor=" in target
    assert "action=a" in target
    assert "limit=1" in target


def test_trailing_slash_of_external_url_is_not_doubled():
    service, admin = _two_entries()
    client = _app(service, "https://acme.example.com/").test_client()
    resp = client.get("/api/audit-log?limit=1", headers=_auth_header(admin))
    assert _link_target(resp).startswith("https://acme.example.com/api/audit-log?")


def test_forwarded_prefix_is_kept():
    service, admin = _two_entries()
    client = _app(service, "https://acme.example.com").test_client()
    resp = client.get(
        "/api/audit-log?limit=1",
        headers=_auth_header(admin),
        base_url="http://acmeeh:8443/acmeeh",
    )
    assert _link_target(resp).startswith("https://acme.example.com/acmeeh/api/audit-log?")

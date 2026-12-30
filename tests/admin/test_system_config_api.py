"""GET /system/config."""

from __future__ import annotations

import dataclasses
import typing

import pytest

from acmeeh.admin.system_config import SHOWN
from acmeeh.config.settings import AcmeehSettings, build_settings

SECRET = "do-not-show"
HIDDEN = {
    "admin_api.token_secret",
    "audit_export.webhook_url",
    "ca.acme_proxy.challenge_handler_config",
    "ca.acme_proxy.eab_hmac_key",
    "ca.acme_proxy.proxy_url",
    "ca.external.auth_value",
    "ca.hsm.pin",
    "database.password",
    "hooks.registered.*.config",
    "smtp.password",
}


def _settings():
    return build_settings(
        {
            "server": {"external_url": "https://acme.example.com"},
            "database": {"database": "acmeeh", "user": "acmeeh", "password": SECRET},
            "ca": {
                "backend": "external",
                "external": {
                    "sign_url": f"https://bob:{SECRET}@ca.example.com:8443/sign?key={SECRET}",
                    "auth_value": SECRET,
                },
                "acme_proxy": {
                    "eab_hmac_key": SECRET,
                    "proxy_url": f"http://bob:{SECRET}@proxy",
                    "challenge_handler_config": {"token": SECRET},
                },
                "hsm": {"pin": SECRET},
                "profiles": {"web": {"validity_days": 30}},
            },
            "smtp": {"password": SECRET},
            "admin_api": {"token_secret": SECRET},
            "audit_export": {"webhook_url": f"https://hooks.example.com/{SECRET}"},
            "hooks": {"registered": [{"class": "a.Hook", "config": {"token": SECRET}}]},
        }
    )


def test_settings_without_the_secrets(api):
    api.app.config["ACMEEH_SETTINGS"] = _settings()
    resp = api.get("/system/config")
    assert resp.status_code == 200
    assert SECRET not in resp.text
    body = resp.get_json()
    assert body["pid"]
    assert set(body["hidden"]) == HIDDEN
    settings = body["settings"]
    assert settings["database"]["database"] == "acmeeh"
    assert settings["ca"]["external"]["sign_url"] == "https://ca.example.com:8443/sign"
    assert settings["ca"]["profiles"]["web"]["validity_days"] == 30
    assert "a.Hook" in [h["class_path"] for h in settings["hooks"]["registered"]]
    assert all("config" not in h for h in settings["hooks"]["registered"])


def test_empty_collections_are_shown(api):
    settings = _settings()
    api.app.config["ACMEEH_SETTINGS"] = dataclasses.replace(
        settings, hooks=dataclasses.replace(settings.hooks, registered=())
    )
    assert api.get("/system/config").get_json()["settings"]["hooks"]["registered"] == []


def _leaves(cls, path=""):
    hints = typing.get_type_hints(cls)
    for field in dataclasses.fields(cls):
        hint, name = hints[field.name], path + field.name
        nested = [a for a in typing.get_args(hint) if dataclasses.is_dataclass(a)]
        if dataclasses.is_dataclass(hint):
            yield from _leaves(hint, f"{name}.")
        elif nested:
            yield from _leaves(nested[0], f"{name}.*.")
        else:
            yield name


def test_every_setting_is_either_shown_or_known_to_be_secret():
    """A new setting fails here until somebody decides whether it may be shown."""
    assert set(_leaves(AcmeehSettings)) == SHOWN | HIDDEN
    assert not SHOWN & HIDDEN


@pytest.mark.parametrize(("role", "status"), [("auditor", 403), (None, 401)])
def test_admins_only(api, role, status):
    api.app.config["ACMEEH_SETTINGS"] = _settings()
    assert api.get("/system/config", role=role).status_code == status

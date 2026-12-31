"""The name and the description of a CSR profile."""

from __future__ import annotations

from dataclasses import replace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from acmeeh.admin.models import CsrProfile

PROFILE = CsrProfile(id=uuid4(), name="old", profile_data={})
WRITES = [("POST", "/csr-profiles"), ("PUT", f"/csr-profiles/{PROFILE.id}")]


@pytest.fixture()
def profiles(api):
    repo = api.service._csr_profiles = MagicMock()
    repo.find_by_id.return_value = PROFILE
    repo.find_by_name.return_value = None
    repo.create.side_effect = lambda profile: profile
    repo.update_profile.side_effect = lambda _id, name, description, data: replace(
        PROFILE, name=name, description=description, profile_data=data
    )
    return repo


def _write(api, method, path, **fields):
    return api.call(method, path, json={"name": "tls", "profile_data": {}, **fields})


def _assert_refused(resp, profiles, detail):
    assert resp.status_code == 400
    assert resp.get_json()["detail"] == detail
    profiles.create.assert_not_called()
    profiles.update_profile.assert_not_called()


@pytest.mark.parametrize(("method", "path"), WRITES)
@pytest.mark.parametrize(
    ("description", "detail"),
    [
        (None, "'description' must be a string"),
        (["a"], "'description' must be a string"),
        ("a" * 10001, "'description' must not exceed 10000 characters"),
    ],
    ids=["null", "list", "too long"],
)
def test_the_type_and_size_of_the_description(api, profiles, method, path, description, detail):
    _assert_refused(_write(api, method, path, description=description), profiles, detail)


@pytest.mark.parametrize(("method", "path"), WRITES)
@pytest.mark.parametrize("char", ["\x1b", "\x9b", "\r", "\u2028", "\u202e", "\u200b"], ids=ascii)
@pytest.mark.parametrize("field", ["name", "description"])
def test_control_characters_are_refused(api, profiles, method, path, field, char):
    resp = _write(api, method, path, **{field: f"a{char}b"})
    detail = f"'{field}' must not contain control or invisible characters"
    _assert_refused(resp, profiles, detail)


@pytest.mark.parametrize(("method", "path"), WRITES)
@pytest.mark.parametrize("char", ["\n", "\t"], ids=ascii)
def test_the_name_is_a_single_line(api, profiles, method, path, char):
    resp = _write(api, method, path, name=f"a{char}b")
    _assert_refused(resp, profiles, "'name' must not contain control or invisible characters")


@pytest.mark.parametrize(("method", "path"), WRITES)
def test_the_description_can_have_several_lines(api, profiles, method, path):
    resp = _write(api, method, path, name="Réseau A", description="Été\r\n\tfin")
    assert resp.status_code in (200, 201)
    body = resp.get_json()
    assert (body["name"], body["description"]) == ("Réseau A", "Été\n\tfin")

"""Control and invisible characters in the kid and the label of an EAB credential."""

from __future__ import annotations

from uuid import uuid4

import pytest

BAD = {
    "line feed": "a\nb",
    "tab": "a\tb",
    "terminal escape": "a\x1b[2Jb",
    "C1 control": "a\x9bb",
    "line separator": "a\u2028b",
    "right-to-left override": "a\u202eb",
    "zero width space": "a\u200bb",
}


@pytest.mark.parametrize("value", BAD.values(), ids=BAD.keys())
@pytest.mark.parametrize("field", ["kid", "label"])
def test_create_refuses_them(api, field, value):
    resp = api.post("/eab", json={"kid": "team-a", "label": "Team A", field: value})
    assert resp.status_code == 400
    assert resp.get_json()["detail"] == (
        f"'{field}' must not contain control or invisible characters"
    )
    api.eab.create.assert_not_called()


@pytest.mark.parametrize("value", BAD.values(), ids=BAD.keys())
def test_update_refuses_them(api, value):
    resp = api.call("PATCH", f"/eab/{uuid4()}", json={"label": value, "max_accounts": 3})
    assert resp.status_code == 400
    api.eab.update_label.assert_not_called()
    api.eab.update_max_accounts.assert_not_called()


def test_spaces_and_accents_are_still_accepted(api):
    api.eab.find_by_kid.return_value = None
    api.eab.count_active_accounts.return_value = {}
    api.eab.create.side_effect = lambda cred, *_a, **_k: cred
    resp = api.post("/eab", json={"kid": "équipe a", "label": "Équipe réseau (n° 1) 日本"})
    assert resp.status_code == 201
    assert resp.get_json()["kid"] == "équipe a"

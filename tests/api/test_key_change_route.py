"""POST /key-change: inner JWS policy checks and 409 Location (BUG-011, BUG-013)."""

from __future__ import annotations

import base64
import json
from unittest.mock import MagicMock, patch

from acmeeh.app.errors import BAD_PUBLIC_KEY, BAD_SIGNATURE_ALGORITHM, AcmeProblem

from .test_acme_routes_full import (
    _BASE,
    _container,
    _jws_patches,
    _make_app,
    _make_jws_object,
    _mock_account,
)

_NEW_JWK = {"kty": "EC", "crv": "P-256", "x": "xx", "y": "yy"}
_OLD_JWK = {"kty": "RSA", "n": "abc", "e": "AQAB"}


def _b64(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


def _inner(account, *, header_extra=None):
    header = {
        "alg": "ES256",
        "jwk": _NEW_JWK,
        "url": f"{_BASE}/key-change",
        **(header_extra or {}),
    }
    return {
        "protected": _b64(header),
        "payload": _b64({"account": f"{_BASE}/acct/{account.id}", "oldKey": _OLD_JWK}),
        "signature": "AA",
    }


def _setup():
    acct = _mock_account()
    container = _container()
    container.account_service.find_by_id.return_value = acct
    container.urls.key_change = f"{_BASE}/key-change"
    container.account_contacts.find_by_account.return_value = []
    container.key_change_service.rollover.return_value = acct
    container.settings.security.allowed_algorithms = ["ES256"]
    return acct, container


def _post(container, acct, inner, *, policy=None, algorithm=None):
    from acmeeh.api.key_change import key_change_bp

    kid = f"{_BASE}/acct/{acct.id}"
    jws_obj = _make_jws_object(payload=inner, kid=kid, payload_b64="notempty")
    app = _make_app(key_change_bp, "", container)
    p1, p2, p3, p4, p5 = _jws_patches(jws_obj)
    with (
        p1,
        p2,
        p3,
        p4,
        p5,
        patch("acmeeh.api.key_change.verify_signature"),
        patch("acmeeh.api.key_change.jwk_to_public_key", return_value=MagicMock()),
        patch("acmeeh.api.key_change.validate_key_policy", policy or MagicMock()) as vkp,
        patch("acmeeh.api.key_change._check_algorithm", algorithm or MagicMock()) as chk,
        app.test_client() as c,
    ):
        resp = c.post("/key-change", data=b"{}", content_type="application/jose+json")
    return resp, vkp, chk


def test_inner_jws_goes_through_key_and_algorithm_policy():
    acct, container = _setup()
    resp, vkp, chk = _post(container, acct, _inner(acct))
    assert resp.status_code == 200
    vkp.assert_called_once_with(_NEW_JWK, container.settings.security)
    chk.assert_called_once()
    assert chk.call_args.args[1] == ["ES256"]


def test_weak_new_key_is_rejected():
    acct, container = _setup()
    policy = MagicMock(side_effect=AcmeProblem(BAD_PUBLIC_KEY, "RSA key too small"))
    resp, _, _ = _post(container, acct, _inner(acct), policy=policy)
    assert resp.status_code == 400
    assert resp.get_json()["type"] == BAD_PUBLIC_KEY
    container.key_change_service.rollover.assert_not_called()


def test_disallowed_inner_algorithm_is_rejected():
    acct, container = _setup()
    alg = MagicMock(side_effect=AcmeProblem(BAD_SIGNATURE_ALGORITHM, "not allowed"))
    resp, _, _ = _post(container, acct, _inner(acct), algorithm=alg)
    assert resp.get_json()["type"] == BAD_SIGNATURE_ALGORITHM
    container.key_change_service.rollover.assert_not_called()


def test_inner_nonce_is_rejected():
    acct, container = _setup()
    resp, _, _ = _post(container, acct, _inner(acct, header_extra={"nonce": "abc"}))
    assert resp.status_code == 400
    assert "nonce" in resp.get_json()["detail"]
    container.key_change_service.rollover.assert_not_called()


def test_inner_nul_is_rejected():
    """BUG-082: a NUL in the inner header or payload is malformed, not a 500."""
    acct, container = _setup()
    resp, _, _ = _post(container, acct, _inner(acct, header_extra={"x": "a\x00"}))
    assert resp.status_code == 400
    assert "NUL" in resp.get_json()["detail"]
    container.key_change_service.rollover.assert_not_called()


def test_inner_alg_of_another_type_is_rejected():
    """BUG-082: the real algorithm check refuses a list instead of raising TypeError."""
    from acmeeh.core.jws import _check_algorithm

    acct, container = _setup()
    inner = _inner(acct, header_extra={"alg": ["ES256"]})
    resp, _, _ = _post(container, acct, inner, algorithm=_check_algorithm)
    assert resp.status_code == 400
    assert resp.get_json()["type"] == BAD_SIGNATURE_ALGORITHM
    container.key_change_service.rollover.assert_not_called()


def test_conflict_carries_location_of_the_owning_account():
    acct, container = _setup()
    owner = _mock_account()
    container.key_change_service.rollover.side_effect = AcmeProblem(
        "urn:ietf:params:acme:error:malformed", "key in use", status=409
    )
    container.accounts.find_by_thumbprint.return_value = owner
    resp, _, _ = _post(container, acct, _inner(acct))
    assert resp.status_code == 409
    assert resp.headers["Location"] == f"{_BASE}/acct/{owner.id}"


def test_conflict_without_a_known_owner_has_no_location():
    acct, container = _setup()
    container.key_change_service.rollover.side_effect = AcmeProblem(
        "urn:ietf:params:acme:error:malformed", "key in use", status=409
    )
    container.accounts.find_by_thumbprint.return_value = None
    resp, _, _ = _post(container, acct, _inner(acct))
    assert resp.status_code == 409
    assert "Location" not in resp.headers


def test_other_errors_are_not_given_a_location():
    acct, container = _setup()
    container.key_change_service.rollover.side_effect = AcmeProblem(
        "urn:ietf:params:acme:error:malformed", "old key mismatch", status=400
    )
    resp, _, _ = _post(container, acct, _inner(acct))
    assert resp.status_code == 400
    container.accounts.find_by_thumbprint.assert_not_called()

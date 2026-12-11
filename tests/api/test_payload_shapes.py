"""Malformed JSON shapes must give HTTP 400, never 500 (BUG-018)."""

from __future__ import annotations

import pytest

from .test_acme_routes_full import (
    _BASE,
    _container,
    _jws_patches,
    _make_app,
    _make_jws_object,
    _mock_account,
)


def _post(blueprint, path, payload, *, prefix=""):
    acct = _mock_account()
    container = _container()
    container.account_service.find_by_id.return_value = acct
    jws_obj = _make_jws_object(
        payload=payload, kid=f"{_BASE}/acct/{acct.id}", payload_b64="notempty"
    )
    app = _make_app(blueprint, prefix, container)
    p1, p2, p3, p4, p5 = _jws_patches(jws_obj)
    with p1, p2, p3, p4, p5, app.test_client() as client:
        resp = client.post(path, data=b"{}", content_type="application/jose+json")
    return resp, container


@pytest.mark.parametrize("payload", [[1, 2], "text", 42, True])
def test_non_object_payload_is_malformed(payload):
    from acmeeh.api.order import order_bp

    resp, _ = _post(order_bp, "/new-order", payload)
    assert resp.status_code == 400
    assert resp.get_json()["type"].endswith(":malformed")


@pytest.mark.parametrize("identifier", ["example.com", 5, ["a"], {"type": 1, "value": "a"}])
def test_new_authz_identifier_shape(identifier):
    from acmeeh.api.new_authz import new_authz_bp

    resp, container = _post(
        new_authz_bp, "/new-authz", {"identifier": identifier}, prefix="/new-authz"
    )
    assert resp.status_code == 400
    container.authorization_service.create_pre_authorization.assert_not_called()


@pytest.mark.parametrize("contact", ["mailto:a@example.com", 5, [5], [None], [["x"]]])
def test_contact_shape_is_checked(contact):
    from unittest.mock import MagicMock

    from acmeeh.app.errors import INVALID_CONTACT, AcmeProblem
    from acmeeh.services.account import AccountService

    service = AccountService(
        account_repo=MagicMock(),
        contact_repo=MagicMock(),
        email_settings=MagicMock(allowed_domains=()),
        tos_settings=MagicMock(),
    )
    with pytest.raises(AcmeProblem) as exc_info:
        service._validate_and_build_contacts(contact, None)
    assert exc_info.value.error_type in (
        INVALID_CONTACT,
        "urn:ietf:params:acme:error:unsupportedContact",
    )


@pytest.mark.parametrize(
    "uri",
    [
        "mailto:a@example.com?subject=hi",
        "mailto:a@example.com#frag",
        "mailto:a@example.com,b@example.com",
        "mailto:a@example.com;b@example.com",
        "mailto:a b@example.com",
        "mailto:<a>@example.com",
        "mailto:a@example.com\n",
    ],
)
def test_mailto_with_hfields_or_lists_is_refused(uri):
    from unittest.mock import MagicMock

    from acmeeh.app.errors import AcmeProblem
    from acmeeh.services.account import AccountService

    service = AccountService(
        account_repo=MagicMock(),
        contact_repo=MagicMock(),
        email_settings=MagicMock(allowed_domains=()),
        tos_settings=MagicMock(),
    )
    with pytest.raises(AcmeProblem):
        service._validate_and_build_contacts([uri], None)


def test_plain_mailto_is_accepted():
    from unittest.mock import MagicMock

    from acmeeh.services.account import AccountService

    service = AccountService(
        account_repo=MagicMock(),
        contact_repo=MagicMock(),
        email_settings=MagicMock(allowed_domains=()),
        tos_settings=MagicMock(),
    )
    contacts = service._validate_and_build_contacts(["mailto:Admin@Example.com"], None)
    assert contacts[0].contact_uri == "mailto:Admin@Example.com"


@pytest.mark.parametrize(
    "raw",
    [
        "example.com",
        5,
        ["example.com"],
        [1],
        [{"type": 1, "value": "a"}],
        [{"type": "dns", "value": 3}],
    ],
)
def test_parse_identifiers_rejects_wrong_shapes(raw):
    from unittest.mock import MagicMock

    from acmeeh.app.errors import MALFORMED, AcmeProblem
    from acmeeh.services.order import OrderService

    service = OrderService.__new__(OrderService)
    service._policy = MagicMock(max_identifier_value_length=253)
    with pytest.raises(AcmeProblem) as exc_info:
        service._parse_identifiers(raw)
    assert exc_info.value.error_type == MALFORMED


def test_order_service_rejects_non_list_identifiers_before_using_them():
    from unittest.mock import MagicMock

    from acmeeh.app.errors import MALFORMED, AcmeProblem
    from acmeeh.services.order import OrderService

    service = OrderService.__new__(OrderService)
    service._policy = MagicMock(max_identifiers_per_order=10)
    service._quota_settings = None
    for bad in (5, "example.com", [1], {"type": "dns"}):
        with pytest.raises(AcmeProblem) as exc_info:
            service.create_order(MagicMock(), bad)
        assert exc_info.value.error_type == MALFORMED


# ---------------------------------------------------------------------------
# BUG-080: members of the wrong JSON type are a 400, never a 500
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("replaces", [5, True, {"a": 1}, ["x"]])
def test_new_order_replaces_must_be_a_string(replaces):
    from acmeeh.api.order import order_bp

    resp, container = _post(
        order_bp,
        "/new-order",
        {"identifiers": [{"type": "dns", "value": "example.com"}], "replaces": replaces},
    )
    assert resp.status_code == 400
    assert resp.get_json()["type"].endswith(":malformed")
    container.order_service.create_renewal_order.assert_not_called()


def _post_new_account(payload):
    from acmeeh.api.account import account_bp

    container = _container()
    jws_obj = _make_jws_object(
        payload=payload,
        jwk={"kty": "EC", "crv": "P-256", "x": "a", "y": "b"},
        payload_b64="notempty",
    )
    app = _make_app(account_bp, "", container)
    p1, p2, p3, p4, p5 = _jws_patches(jws_obj)
    with p1, p2, p3, p4, p5, app.test_client() as client:
        resp = client.post("/new-account", data=b"{}", content_type="application/jose+json")
    return resp, container


@pytest.mark.parametrize("tos", ["yes", 1, [1], {"a": 1}])
def test_new_account_tos_must_be_a_boolean(tos):
    resp, container = _post_new_account({"termsOfServiceAgreed": tos})
    assert resp.status_code == 400
    assert "termsOfServiceAgreed" in resp.get_json()["detail"]
    container.account_service.create_or_find.assert_not_called()


@pytest.mark.parametrize("eab", ["abc", [1], 7, True])
def test_new_account_eab_must_be_an_object(eab):
    resp, container = _post_new_account(
        {"termsOfServiceAgreed": True, "externalAccountBinding": eab}
    )
    assert resp.status_code == 400
    assert "externalAccountBinding" in resp.get_json()["detail"]
    container.account_service.create_or_find.assert_not_called()


@pytest.mark.parametrize(
    "eab",
    [
        {"protected": 5},
        {"protected": [1]},
        {"protected": {"kid": "k"}},
        {"protected": "W10"},  # base64url of "[]": a JSON array, not an object
        {"protected": "eyJraWQiOjV9"},  # {"kid": 5}
    ],
)
def test_eab_protected_header_shape(eab):
    from unittest.mock import MagicMock

    from acmeeh.app.errors import MALFORMED, AcmeProblem
    from acmeeh.services.account import AccountService

    service = AccountService(
        account_repo=MagicMock(),
        contact_repo=MagicMock(),
        email_settings=MagicMock(),
        tos_settings=MagicMock(),
        eab_repo=MagicMock(),
    )
    with pytest.raises(AcmeProblem) as exc_info:
        service._parse_and_verify_eab(eab, {"kty": "EC"})
    assert exc_info.value.error_type == MALFORMED


@pytest.mark.parametrize(
    "eab",
    [
        {"protected": 5, "payload": "", "signature": "AA"},
        {"protected": "AA", "payload": 5, "signature": "AA"},
        {"protected": "AA", "payload": "", "signature": ["x"]},
        {"protected": "W10", "payload": "", "signature": "AA"},  # header is a JSON array
    ],
)
def test_validate_eab_jws_rejects_wrong_types(eab):
    from acmeeh.app.errors import MALFORMED, AcmeProblem
    from acmeeh.core.jws import validate_eab_jws

    with pytest.raises(AcmeProblem) as exc_info:
        validate_eab_jws(eab, {"kty": "EC"}, "AAAA")
    assert exc_info.value.error_type == MALFORMED


@pytest.mark.parametrize("jwk", ["abc", ["x"], 5, {"kty": "RSA"}, {"kty": "EC", "crv": "P-256"}])
def test_thumbprint_of_a_malformed_jwk_is_a_400(jwk):
    from acmeeh.app.errors import BAD_PUBLIC_KEY, AcmeProblem
    from acmeeh.core.jws import compute_thumbprint

    with pytest.raises(AcmeProblem) as exc_info:
        compute_thumbprint(jwk)
    assert exc_info.value.error_type == BAD_PUBLIC_KEY


def test_key_change_inner_header_must_be_an_object():
    import base64

    from acmeeh.api.key_change import _parse_inner_jws
    from acmeeh.app.errors import MALFORMED, AcmeProblem

    inner = {
        "protected": base64.urlsafe_b64encode(b"[1]").decode(),
        "payload": "",
        "signature": "AA",
    }
    with pytest.raises(AcmeProblem) as exc_info:
        _parse_inner_jws(inner)
    assert exc_info.value.error_type == MALFORMED


def _post_key_change(inner_payload, *, inner_jwk="valid"):
    """Run the key-change route with a really signed inner JWS."""
    import base64
    import json
    from types import SimpleNamespace

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    from acmeeh.api.key_change import key_change_bp

    def b64(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    new_key = ec.generate_private_key(ec.SECP256R1())
    n = new_key.public_key().public_numbers()
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": b64(n.x.to_bytes(32, "big")),
        "y": b64(n.y.to_bytes(32, "big")),
    }
    url = f"{_BASE}/key-change"
    protected = {"alg": "ES256", "url": url, "jwk": jwk if inner_jwk == "valid" else inner_jwk}
    p64 = b64(json.dumps(protected).encode())
    pl64 = b64(json.dumps(inner_payload).encode())
    r, s = utils.decode_dss_signature(
        new_key.sign(f"{p64}.{pl64}".encode(), ec.ECDSA(hashes.SHA256()))
    )
    outer = {
        "protected": p64,
        "payload": pl64,
        "signature": b64(r.to_bytes(32, "big") + s.to_bytes(32, "big")),
    }

    acct = _mock_account()
    container = _container()
    container.account_service.find_by_id.return_value = acct
    container.urls.key_change = url
    container.urls.account_url.side_effect = lambda i: f"{_BASE}/acct/{i}"
    container.settings.security = SimpleNamespace(
        allowed_algorithms=("ES256",),
        allowed_ec_curves=("P-256",),
        min_rsa_key_size=2048,
        max_rsa_key_size=8192,
    )
    jws_obj = _make_jws_object(payload=outer, kid=f"{_BASE}/acct/{acct.id}", payload_b64="notempty")
    app = _make_app(key_change_bp, "", container)
    p1, p2, p3, p4, p5 = _jws_patches(jws_obj)
    with p1, p2, p3, p4, p5, app.test_client() as client:
        resp = client.post("/key-change", data=b"{}", content_type="application/jose+json")
    return resp, container, acct


@pytest.mark.parametrize("old_key", ["abc", [1], 5])
def test_key_change_old_key_must_be_an_object(old_key):
    probe, container, acct = _post_key_change({"account": "x", "oldKey": {"kty": "EC"}})
    assert probe.status_code == 400  # sanity: the harness reaches the payload checks
    resp, container, acct = _post_key_change(
        {"account": f"{_BASE}/acct/{acct.id}", "oldKey": old_key}
    )
    assert resp.status_code == 400
    assert "oldKey" in resp.get_json()["detail"]
    container.key_change_service.rollover.assert_not_called()


@pytest.mark.parametrize("account", [["x"], {"a": 1}, 5])
def test_key_change_account_must_be_a_string(account):
    resp, container, _ = _post_key_change({"account": account, "oldKey": {"kty": "EC"}})
    assert resp.status_code == 400
    container.key_change_service.rollover.assert_not_called()


@pytest.mark.parametrize("inner_jwk", ["abc", [1], 5])
def test_key_change_inner_jwk_must_be_an_object(inner_jwk):
    resp, container, _ = _post_key_change(
        {"account": "x", "oldKey": {"kty": "EC"}}, inner_jwk=inner_jwk
    )
    assert resp.status_code == 400
    container.key_change_service.rollover.assert_not_called()

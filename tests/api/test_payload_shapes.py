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

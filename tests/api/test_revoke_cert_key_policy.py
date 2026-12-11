"""``revokeCert`` signed with the certificate key is not bound by the account key policy."""

from __future__ import annotations

import base64
import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils
from flask import Flask, g, jsonify

from acmeeh.api.decorators import require_jws
from acmeeh.app.errors import register_error_handlers

URL = "https://acme.test/revoke-cert"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _ec_jwk(key, crv, size):
    n = key.public_key().public_numbers()
    return {
        "kty": "EC",
        "crv": crv,
        "x": _b64(n.x.to_bytes(size, "big")),
        "y": _b64(n.y.to_bytes(size, "big")),
    }


def _body(key, alg, jwk, kid=None):
    protected = {"alg": alg, "nonce": "n", "url": URL}
    protected["kid" if kid else "jwk"] = kid or jwk
    p64 = _b64(json.dumps(protected).encode())
    pl64 = _b64(json.dumps({"certificate": "AA"}).encode())
    digest, size = {
        "ES256": (hashes.SHA256(), 32),
        "ES384": (hashes.SHA384(), 48),
        "ES512": (hashes.SHA512(), 66),
    }[alg]
    r, s = utils.decode_dss_signature(key.sign(f"{p64}.{pl64}".encode(), ec.ECDSA(digest)))
    sig = r.to_bytes(size, "big") + s.to_bytes(size, "big")
    return json.dumps({"protected": p64, "payload": pl64, "signature": _b64(sig)})


@pytest.fixture
def client():
    security = SimpleNamespace(
        allowed_algorithms=("ES256", "RS256"),
        allowed_ec_curves=("P-256",),
        min_rsa_key_size=3072,
        max_rsa_key_size=8192,
    )
    container = MagicMock()
    container.settings = SimpleNamespace(
        security=security,
        api=SimpleNamespace(base_path=""),
        server=SimpleNamespace(external_url="https://acme.test"),
    )
    container.nonce_service.consume.return_value = True
    container.urls.account_url.side_effect = lambda i: f"https://acme.test/acct/{i}"
    app = Flask("t")
    register_error_handlers(app)

    @app.post("/revoke-cert")
    @require_jws(use_kid=False, allow_kid_or_jwk=True)
    def revoke():
        return jsonify(ok=True, kid=g.account is not None)

    with patch("acmeeh.api.decorators.get_container", return_value=container):
        yield app.test_client(), container


def _post(c, body):
    return c.post("/revoke-cert", data=body, content_type="application/jose+json")


@pytest.mark.parametrize(
    ("curve", "alg", "crv", "size"),
    [
        (ec.SECP256R1(), "ES256", "P-256", 32),
        (ec.SECP384R1(), "ES384", "P-384", 48),  # not in allowed_algorithms / allowed_ec_curves
        (ec.SECP521R1(), "ES512", "P-521", 66),
    ],
)
def test_certificate_key_of_any_issued_type_can_revoke(client, curve, alg, crv, size):
    c, _ = client
    key = ec.generate_private_key(curve)
    resp = _post(c, _body(key, alg, _ec_jwk(key, crv, size)))
    assert resp.status_code == 200, resp.data


def test_account_key_policy_still_applies_to_kid_requests(client):
    """With kid auth the account's key is checked as before (algorithm policy)."""
    c, container = client
    key = ec.generate_private_key(ec.SECP384R1())
    account = SimpleNamespace(status=SimpleNamespace(), jwk=_ec_jwk(key, "P-384", 48), id="1")
    from acmeeh.core.types import AccountStatus

    account.status = AccountStatus.VALID
    container.account_service.find_by_id.return_value = account
    kid = "https://acme.test/acct/00000000-0000-0000-0000-000000000001"
    resp = _post(c, _body(key, "ES384", None, kid=kid))
    assert resp.status_code == 400
    assert b"badSignatureAlgorithm" in resp.data


def test_signature_is_still_verified_for_certificate_keys(client):
    c, _ = client
    key = ec.generate_private_key(ec.SECP521R1())
    other = ec.generate_private_key(ec.SECP521R1())
    resp = _post(c, _body(other, "ES512", _ec_jwk(key, "P-521", 66)))
    assert resp.status_code in (400, 401, 403)


def test_non_canonical_certificate_jwk_is_refused(client):
    c, _ = client
    key = ec.generate_private_key(ec.SECP256R1())
    jwk = _ec_jwk(key, "P-256", 32)
    jwk["d"] = "AAAA"
    resp = _post(c, _body(key, "ES256", jwk))
    assert resp.status_code == 400
    assert b"private key material" in resp.data


def test_rsa_certificate_key_below_the_account_minimum_is_accepted(client):
    """A 2048-bit certificate key (valid under the CSR policy) is below min_rsa_key_size 3072."""
    from cryptography.hazmat.primitives.asymmetric import padding

    c, _ = client
    key = rsa.generate_private_key(65537, 2048)
    n = key.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "n": _b64(n.n.to_bytes(256, "big")),
        "e": _b64(n.e.to_bytes(3, "big")),
    }
    protected = {"alg": "RS256", "nonce": "n", "url": URL, "jwk": jwk}
    p64 = _b64(json.dumps(protected).encode())
    pl64 = _b64(json.dumps({"certificate": "AA"}).encode())
    sig = key.sign(f"{p64}.{pl64}".encode(), padding.PKCS1v15(), hashes.SHA256())
    resp = _post(c, json.dumps({"protected": p64, "payload": pl64, "signature": _b64(sig)}))
    assert resp.status_code == 200, resp.data

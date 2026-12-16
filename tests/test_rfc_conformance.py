"""RFC conformance regression tests (RFC 8555, 8737, 8738, 8659, 9773, 5280, profiles draft).

Each test pins a behaviour an RFC compliance audit found wrong, now fixed.
Real code paths run: real JWS (ES256 / EdDSA) signatures through the real
``require_jws`` pipeline with the ``add_acme_headers`` hook, real TLS / HTTP
servers on localhost for the challenge validators, real services with mocked
repositories.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import http.server
import ipaddress
import json
import socket
import ssl
import tempfile
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID, ObjectIdentifier
from flask import Flask

from acmeeh.app.errors import (
    CONNECTION,
    DNS,
    INVALID_PROFILE,
    MALFORMED,
    ORDER_NOT_READY,
    UNAUTHORIZED,
    USER_ACTION_REQUIRED,
    AcmeProblem,
    register_error_handlers,
)
from acmeeh.core.types import (
    AccountStatus,
    ChallengeStatus,
    ChallengeType,
    IdentifierType,
    OrderStatus,
)

BASE = "https://acme.example.com"


# ---------------------------------------------------------------------------
# JWS helpers (real ES256 signatures)
# ---------------------------------------------------------------------------


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def jwk_of(key: ec.EllipticCurvePrivateKey) -> dict:
    n = key.public_key().public_numbers()
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": b64u(n.x.to_bytes(32, "big")),
        "y": b64u(n.y.to_bytes(32, "big")),
    }


def sign_jws(key, protected: dict, payload_b64: str, extra: dict | None = None) -> dict:
    prot_b64 = b64u(json.dumps(protected).encode())
    der = key.sign(f"{prot_b64}.{payload_b64}".encode(), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    jws = {
        "protected": prot_b64,
        "payload": payload_b64,
        "signature": b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big")),
    }
    if extra:
        jws.update(extra)
    return jws


ACCT_KEY = ec.generate_private_key(ec.SECP256R1())
ACCT_ID = uuid4()
ACCT_URL = f"{BASE}/acct/{ACCT_ID}"


def make_container():
    c = MagicMock()
    c.urls.directory = f"{BASE}/directory"
    c.urls.account_url = lambda aid: f"{BASE}/acct/{aid}"
    c.urls.order_url = lambda oid: f"{BASE}/order/{oid}"
    c.urls.orders_url = lambda aid: f"{BASE}/acct/{aid}/orders"
    c.urls.authorization_url = lambda aid: f"{BASE}/authz/{aid}"
    c.urls.challenge_url = lambda cid: f"{BASE}/chall/{cid}"
    c.urls.key_change = f"{BASE}/key-change"
    c.nonce_service.consume.return_value = True
    c.nonce_service.create_if_healthy.return_value = "fresh-nonce"
    c.settings.api.base_path = "/"
    c.settings.server.external_url = BASE
    c.settings.security.allowed_algorithms = ("ES256",)
    c.settings.security.allowed_ec_curves = ("P-256",)
    c.settings.acme.orders_page_size = 1
    c.settings.challenges.dnspersist01.issuer_domain_names = ()
    c.settings.challenges.retry_after_seconds = 3
    acct = MagicMock()
    acct.id = ACCT_ID
    acct.status = AccountStatus.VALID
    acct.jwk = jwk_of(ACCT_KEY)
    acct.tos_agreed = True
    c.account_service.find_by_id.return_value = acct
    c.account_contacts.find_by_account.return_value = []
    return c


def make_app(container):
    """Real blueprints + real after-request hook, exactly as register_blueprints wires them."""
    from acmeeh.api.account import account_bp
    from acmeeh.api.challenge_routes import challenge_bp
    from acmeeh.api.decorators import add_acme_headers
    from acmeeh.api.key_change import key_change_bp

    app = Flask("rfc_conformance")
    register_error_handlers(app)
    app.extensions["container"] = container
    app.config["ACMEEH_SETTINGS"] = container.settings
    for bp in (account_bp, challenge_bp, key_change_bp):
        app.register_blueprint(bp, url_prefix="")
    app.after_request(add_acme_headers)
    return app


def post(app, path: str, payload_b64: str, kid: str = ACCT_URL, extra_prot=None):
    prot = {"alg": "ES256", "nonce": "n1", "url": BASE + path, "kid": kid}
    if extra_prot:
        prot.update(extra_prot)
    body = sign_jws(ACCT_KEY, prot, payload_b64)
    return app.test_client().post(path, data=json.dumps(body), content_type="application/jose+json")


def mock_challenge():
    ch = MagicMock()
    ch.id = uuid4()
    ch.authorization_id = uuid4()
    ch.type = ChallengeType.HTTP_01
    ch.token = "tok"
    ch.status = ChallengeStatus.PENDING
    ch.validated_at = None
    ch.error = None
    return ch


# ---------------------------------------------------------------------------
# Certificates for TLS servers
# ---------------------------------------------------------------------------


def self_signed(sans: list, extra_ext=None, cn="test"):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.UTC)
    b = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
    )
    for ext, crit in extra_ext or []:
        b = b.add_extension(ext, critical=crit)
    cert = b.sign(key, hashes.SHA256())
    return cert, key


def write_pem(cert, key) -> tuple[str, str]:
    d = Path(tempfile.mkdtemp())
    (d / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "k.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(d / "c.pem"), str(d / "k.pem")


def run_alpn_server(cert, key, record: dict) -> int:
    """TLS server on 127.0.0.1 negotiating acme-tls/1, recording the SNI received."""
    cpath, kpath = write_pem(cert, key)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cpath, kpath)
    ctx.set_alpn_protocols(["acme-tls/1"])

    def sni_cb(sslsock, server_name, _ctx):
        record["sni"] = server_name

    ctx.sni_callback = sni_cb
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def loop():
        while True:
            conn, _ = srv.accept()
            try:
                with ctx.wrap_socket(conn, server_side=True) as t:
                    record["called"] = True
                    t.recv(1)
            except Exception:  # noqa: BLE001
                pass

    threading.Thread(target=loop, daemon=True).start()
    return port


def acme_ext(token, jwk):
    from acmeeh.core.jws import key_authorization

    digest = hashlib.sha256(key_authorization(token, jwk).encode()).digest()
    return x509.UnrecognizedExtension(ObjectIdentifier("1.3.6.1.5.5.7.1.31"), b"\x04\x20" + digest)


def alpn_validator(port):
    from acmeeh.challenge.tls_alpn01 import TlsAlpn01Validator
    from acmeeh.config.settings import TlsAlpn01Settings

    return TlsAlpn01Validator(
        TlsAlpn01Settings(
            port=port, timeout_seconds=5, max_retries=0, auto_validate=False, blocked_networks=()
        )
    )


# ===========================================================================
# RFC 8555 §7.5.1 / §7.1.2.1 - the index Link must not replace route links
# ===========================================================================


def test_challenge_keeps_link_up_next_to_index():
    c = make_container()
    ch = mock_challenge()
    c.challenge_service.get_challenge.return_value = ch
    resp = post(make_app(c), f"/chall/{ch.id}", "")
    links = resp.headers.getlist("Link")
    assert resp.status_code == 200
    assert any('rel="up"' in link for link in links)
    assert any('rel="index"' in link for link in links)


def test_orders_pagination_keeps_link_next():
    c = make_container()
    o = MagicMock()
    o.id = uuid4()
    c.order_service.list_orders_paginated.return_value = ([o], uuid4())
    resp = post(make_app(c), f"/acct/{ACCT_ID}/orders", "")
    links = resp.headers.getlist("Link")
    assert resp.status_code == 200
    assert any('rel="next"' in link for link in links)
    assert any('rel="index"' in link for link in links)


# ===========================================================================
# RFC 8738 §6 / RFC 8737 §3 - TLS-ALPN-01
# ===========================================================================


def test_tls_alpn_ip_sends_reverse_dns_sni():
    token, jwk = "tok-ip", jwk_of(ACCT_KEY)
    cert, key = self_signed(
        [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))], [(acme_ext(token, jwk), True)]
    )
    rec: dict = {}
    port = run_alpn_server(cert, key, rec)
    alpn_validator(port).validate(
        token=token, jwk=jwk, identifier_type="ip", identifier_value="127.0.0.1"
    )
    assert rec.get("sni") == "1.0.0.127.in-addr.arpa"


def test_tls_alpn_refuses_extra_sans():
    from acmeeh.challenge.base import ChallengeError

    token, jwk = "tok-dns", jwk_of(ACCT_KEY)
    cert, key = self_signed(
        [x509.DNSName("localhost"), x509.DNSName("other.example"), x509.DNSName("evil.test")],
        [(acme_ext(token, jwk), True)],
    )
    port = run_alpn_server(cert, key, {})
    with pytest.raises(ChallengeError, match="exactly one entry"):
        alpn_validator(port).validate(
            token=token, jwk=jwk, identifier_type="dns", identifier_value="localhost"
        )


# ===========================================================================
# RFC 8555 §7.6 - revocation by an account holding authorizations
# ===========================================================================


def _revoke_setup(authorized: bool):
    from acmeeh.services.certificate import CertificateService

    cert, _ = self_signed([x509.DNSName("example.com"), x509.DNSName("*.example.net")])
    certs = MagicMock()
    rec = MagicMock()
    rec.revoked_at = None
    rec.account_id = uuid4()  # issued by account A
    certs.find_by_fingerprint.return_value = rec
    authz = MagicMock()
    authz.find_reusable.return_value = MagicMock() if authorized else None
    svc = CertificateService(certs, MagicMock(), MagicMock(), MagicMock(), authorization_repo=authz)
    return svc, cert.public_bytes(serialization.Encoding.DER), authz


def test_revoke_by_account_holding_authorizations():
    svc, der, authz = _revoke_setup(authorized=True)
    account_b = uuid4()
    with patch.object(svc, "_execute_revocation") as execute:
        svc.revoke(cert_der=der, account_id=account_b)
    execute.assert_called_once()
    checked = {(c.args[2], c.kwargs["wildcard"]) for c in authz.find_reusable.call_args_list}
    assert checked == {("example.com", False), ("example.net", True)}


def test_revoke_by_unrelated_account_still_refused():
    svc, der, _ = _revoke_setup(authorized=False)
    with pytest.raises(AcmeProblem) as ei:
        svc.revoke(cert_der=der, account_id=uuid4())
    assert ei.value.status == 403 and ei.value.error_type == UNAUTHORIZED


# ===========================================================================
# RFC 8659 §4.2 - a CAA RRset without issue property restricts nothing
# ===========================================================================


def test_caa_iodef_only_permits_issuance():
    from acmeeh.ca.caa import CAAValidator

    rr = MagicMock()
    rr.flags = 0
    rr.tag = b"iodef"
    rr.value = b"mailto:security@example.com"
    resolver = MagicMock()
    resolver.resolve.return_value = [rr]
    with patch("acmeeh.ca.caa.build_resolver", return_value=resolver):
        v = CAAValidator(("ca.example",), MagicMock(resolvers=(), timeout_seconds=1))
        v.check("example.com")  # must not raise


# ===========================================================================
# RFC 8555 §6.1 - padded / non-URL-safe base64 is refused
# ===========================================================================


def test_padded_payload_refused_end_to_end():
    c = make_container()
    ch = mock_challenge()
    c.challenge_service.initiate_validation.return_value = ch
    resp = post(make_app(c), f"/chall/{ch.id}", "e30=")  # b64u('{}') + '='
    assert resp.status_code == 400
    assert resp.get_json()["type"] == MALFORMED
    c.challenge_service.initiate_validation.assert_not_called()


@pytest.mark.parametrize("value", ["e30=", "e30==", "e3+0", "e3/0", "e", " e30"])
def test_decoder_refuses_non_base64url(value):
    from acmeeh.core.jws import _b64url_decode

    with pytest.raises(ValueError):
        _b64url_decode(value)


def test_decoder_accepts_base64url():
    from acmeeh.core.jws import _b64url_decode

    assert _b64url_decode("e30") == b"{}"
    assert _b64url_decode("-_8") == b"\xfb\xff"


# ===========================================================================
# RFC 8555 §7.4 - finalize on a non-ready order is 403 orderNotReady
# ===========================================================================


def _cert_service(orders):
    from acmeeh.services.certificate import CertificateService

    return CertificateService(MagicMock(), orders, MagicMock(), MagicMock())


def _order(status, acct):
    o = MagicMock()
    o.id = uuid4()
    o.account_id = acct
    o.status = status
    o.expires = None
    o.not_after = None
    o.replaces = None
    o.profile = None
    return o


@pytest.mark.parametrize("status", [OrderStatus.VALID, OrderStatus.PROCESSING])
def test_finalize_not_ready_order(status):
    acct = uuid4()
    orders = MagicMock()
    o = _order(status, acct)
    orders.find_by_id.return_value = o
    with pytest.raises(AcmeProblem) as ei:
        _cert_service(orders).finalize_order(o.id, b"junk", acct)
    assert ei.value.error_type == ORDER_NOT_READY and ei.value.status == 403


def test_finalize_cas_miss_is_403():
    acct = uuid4()
    orders = MagicMock()
    orders.find_by_id.return_value = _order(OrderStatus.READY, acct)
    orders.transition_status.return_value = None
    svc = _cert_service(orders)
    svc._quotas = None
    with pytest.raises(AcmeProblem) as ei:
        svc.finalize_order(uuid4(), b"junk", acct)
    assert ei.value.error_type == ORDER_NOT_READY and ei.value.status == 403


# ===========================================================================
# draft-ietf-acme-profiles - requested profile is validated, stored and used
# ===========================================================================


def _order_service(profile_names=("default", "short")):
    from acmeeh.config.settings import _build_challenges, _build_identifier_policy
    from acmeeh.services.order import OrderService

    policy = _build_identifier_policy(None)
    chs = _build_challenges({"enabled": ["dns-01"]})
    osets = MagicMock()
    osets.expiry_seconds = 3600
    osets.authorization_expiry_seconds = 3600
    return OrderService(
        MagicMock(),
        MagicMock(),
        MagicMock(),
        osets,
        chs,
        policy,
        MagicMock(),
        profile_names=profile_names,
    )


def test_profile_is_forwarded_and_stored():
    svc = _order_service()
    svc._orders.find_pending_for_dedup.return_value = None
    svc._authz.find_reusable.return_value = None
    order, _ = svc.create_order(uuid4(), [{"type": "dns", "value": "example.com"}], profile="short")
    assert order.profile == "short"
    assert svc._orders.create.call_args.args[0].profile == "short"


def test_unknown_profile_is_invalid_profile():
    svc = _order_service()
    with pytest.raises(AcmeProblem) as ei:
        svc.create_order(uuid4(), [{"type": "dns", "value": "example.com"}], profile="nope")
    assert ei.value.error_type == INVALID_PROFILE
    svc._orders.create.assert_not_called()


def test_dedup_does_not_cross_profiles():
    svc = _order_service()
    existing = MagicMock()
    existing.profile = "default"
    svc._orders.find_pending_for_dedup.return_value = existing
    svc._authz.find_reusable.return_value = None
    order, _ = svc.create_order(uuid4(), [{"type": "dns", "value": "example.com"}], profile="short")
    assert order is not existing
    svc._orders.create.assert_called_once()


def test_issuance_uses_requested_profile():
    from acmeeh.api.serializers import serialize_order
    from acmeeh.services.certificate import CertificateService

    acct = uuid4()
    orders = MagicMock()
    o = _order(OrderStatus.READY, acct)
    o.profile = "short"
    o.not_before = o.not_after = None  # no requested validity window
    orders.find_by_id.return_value = o
    orders.transition_status.return_value = o
    ca = MagicMock()
    ca.profiles = {
        "default": MagicMock(validity_days=90, max_validity_days=None),
        "short": MagicMock(validity_days=6, max_validity_days=None),
    }
    ca.default_validity_days = 90
    ca.max_validity_days = 397
    svc = CertificateService(MagicMock(), orders, ca, MagicMock(deferred=False))
    svc._quotas = None
    svc._caa = None
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.com")]), False)
        .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
    )
    with (
        patch.object(svc, "_parse_and_validate_csr", return_value=csr),
        patch.object(svc, "_complete_signing", return_value=o) as sign,
    ):
        svc.finalize_order(o.id, b"x", acct)
    assert sign.call_args.args[2] is ca.profiles["short"]
    o.identifiers = ()
    o.certificate_id = None
    o.error = None
    o.not_before = None
    o.expires = None
    urls = make_container().urls
    urls.finalize_url = lambda oid: f"{BASE}/order/{oid}/finalize"
    assert serialize_order(o, [], urls)["profile"] == "short"


# ===========================================================================
# RFC 8555 §8 - challenge errors are typed by cause
# ===========================================================================


def test_connection_refused_recorded_as_connection_error():
    from acmeeh.challenge.base import ChallengeError
    from acmeeh.services.challenge import ChallengeService

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    closed_port = s.getsockname()[1]
    s.close()
    with pytest.raises(ChallengeError) as ei:
        alpn_validator(closed_port).validate(
            token="t", jwk=jwk_of(ACCT_KEY), identifier_type="ip", identifier_value="127.0.0.1"
        )
    repo = MagicMock()
    chs = MagicMock()
    chs.background_worker.enabled = False
    svc = ChallengeService(repo, MagicMock(), MagicMock(), MagicMock(), challenge_settings=chs)
    ch = MagicMock()
    ch.retry_count = 0
    svc._handle_challenge_error(ei.value, ch, "w", MagicMock(max_retries=0), {})
    assert repo.complete_validation.call_args.kwargs["error"]["type"] == CONNECTION


def test_content_mismatch_still_incorrect_response():
    from acmeeh.challenge.base import ChallengeError
    from acmeeh.services.challenge import ChallengeService

    repo = MagicMock()
    chs = MagicMock()
    chs.background_worker.enabled = False
    svc = ChallengeService(repo, MagicMock(), MagicMock(), MagicMock(), challenge_settings=chs)
    ch = MagicMock()
    ch.retry_count = 0
    svc._handle_challenge_error(ChallengeError("bad body"), ch, "w", MagicMock(max_retries=0), {})
    err_type = repo.complete_validation.call_args.kwargs["error"]["type"]
    assert err_type.endswith(":incorrectResponse")


# ===========================================================================
# RFC 8555 §6.2 - EdDSA
# ===========================================================================


def test_eddsa_jws_is_verified():
    from cryptography.hazmat.primitives.asymmetric import ed25519

    from acmeeh.core.jws import (
        compute_thumbprint,
        jwk_to_public_key,
        parse_jws,
        validate_protected_header,
        verify_signature,
    )

    key = ed25519.Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64u(raw)}
    prot = b64u(json.dumps({"alg": "EdDSA", "nonce": "n", "url": "u", "jwk": jwk}).encode())
    payload = b64u(b"{}")
    sig = key.sign(f"{prot}.{payload}".encode())
    jws = parse_jws(
        json.dumps({"protected": prot, "payload": payload, "signature": b64u(sig)}).encode()
    )
    validate_protected_header(jws.protected_header, require_jwk=True)
    verify_signature(jws, jwk_to_public_key(jwk))
    # RFC 8037 appendix A.3 thumbprint vector
    assert (
        compute_thumbprint(
            {"crv": "Ed25519", "kty": "OKP", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
        )
        == "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
    )


def test_eddsa_signature_tampering_is_refused():
    from cryptography.hazmat.primitives.asymmetric import ed25519

    from acmeeh.core.jws import jwk_to_public_key, parse_jws, verify_signature

    key = ed25519.Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64u(raw)}
    prot = b64u(json.dumps({"alg": "EdDSA", "nonce": "n", "url": "u", "jwk": jwk}).encode())
    sig = key.sign(f"{prot}.{b64u(b'{}')}".encode())
    jws = parse_jws(
        json.dumps(
            {"protected": prot, "payload": b64u(b'{"a":1}'), "signature": b64u(sig)}
        ).encode()
    )
    with pytest.raises(AcmeProblem) as ei:
        verify_signature(jws, jwk_to_public_key(jwk))
    assert ei.value.error_type == UNAUTHORIZED


# ===========================================================================
# RFC 8555 §6.2 - kid must be this server's account URL
# ===========================================================================


def test_kid_with_foreign_host_refused():
    c = make_container()
    ch = mock_challenge()
    c.challenge_service.get_challenge.return_value = ch
    resp = post(make_app(c), f"/chall/{ch.id}", "", kid=f"https://evil.example/x/acct/{ACCT_ID}")
    assert resp.status_code == 400
    assert resp.get_json()["type"].endswith(":accountDoesNotExist")


# ===========================================================================
# RFC 8738 §7 / RFC 8555 §8.3 - HTTP-01
# ===========================================================================


def test_http01_offered_for_ip():
    from acmeeh.models.order import Identifier
    from acmeeh.services.order import OrderService

    ident = Identifier(type=IdentifierType.IP, value="192.0.2.1")
    assert OrderService._challenge_applicable(ChallengeType.HTTP_01, ident, False)


def _http01(port):
    from acmeeh.challenge.http01 import Http01Validator
    from acmeeh.config.settings import Http01Settings

    return Http01Validator(
        Http01Settings(
            port=port,
            timeout_seconds=5,
            max_retries=0,
            auto_validate=False,
            blocked_networks=(),
            max_response_bytes=4096,
        )
    )


def _serve_http(handler_fn) -> int:
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            handler_fn(self)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


def _serve_body(body: bytes) -> int:
    def h(req):
        req.send_response(200)
        req.end_headers()
        req.wfile.write(body)

    return _serve_http(h)


def test_http01_ip_identifier_end_to_end():
    from acmeeh.core.jws import key_authorization

    jwk = jwk_of(ACCT_KEY)
    port = _serve_body(key_authorization("tok", jwk).encode())
    _http01(port).validate(token="tok", jwk=jwk, identifier_type="ip", identifier_value="127.0.0.1")


def test_http01_leading_whitespace_refused_trailing_ignored():
    from acmeeh.challenge.base import ChallengeError
    from acmeeh.core.jws import key_authorization

    jwk = jwk_of(ACCT_KEY)
    ka = key_authorization("tok", jwk)
    with pytest.raises(ChallengeError, match="does not match"):
        _http01(_serve_body(("  \n\t" + ka).encode())).validate(
            token="tok", jwk=jwk, identifier_type="dns", identifier_value="localhost"
        )
    _http01(_serve_body((ka + " \r\n").encode())).validate(
        token="tok", jwk=jwk, identifier_type="dns", identifier_value="localhost"
    )


def test_http01_https_redirect_self_signed_succeeds():
    """One port serves plain HTTP (302 -> https://localhost:PORT/...) and HTTPS (self-signed)."""
    from acmeeh.core.jws import key_authorization

    jwk = jwk_of(ACCT_KEY)
    ka = key_authorization("tok", jwk).encode()
    cert, key = self_signed([x509.DNSName("localhost")])
    cpath, kpath = write_pem(cert, key)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(cpath, kpath)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    seen = {"https_hits": 0}

    def handle(conn):
        try:
            if conn.recv(1, socket.MSG_PEEK) == b"\x16":
                conn = sctx.wrap_socket(conn, server_side=True)
                conn.recv(4096)
                seen["https_hits"] += 1
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(ka)
                    + ka
                )
            else:
                conn.recv(4096)
                loc = f"https://localhost:{port}/.well-known/acme-challenge/tok"
                conn.sendall(
                    f"HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\n"
                    "Connection: close\r\n\r\n".encode()
                )
        except (OSError, ssl.SSLError):
            pass
        finally:
            conn.close()

    def loop():
        while True:
            c, _ = srv.accept()
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    _http01(port).validate(
        token="tok", jwk=jwk, identifier_type="dns", identifier_value="localhost"
    )
    assert seen["https_hits"] == 1


# ===========================================================================
# RFC 9773 - ARI
# ===========================================================================


def test_ari_cert_id_with_wrong_aki_not_found():
    from acmeeh.services.renewal_info import find_cert_by_cert_id

    aki = b"\x11" * 20
    cert, _ = self_signed(
        [x509.DNSName("example.com")],
        [(x509.AuthorityKeyIdentifier(aki, None, None), False)],
    )
    rec = MagicMock()
    rec.pem_chain = cert.public_bytes(serialization.Encoding.PEM).decode()
    repo = MagicMock()
    repo.find_by_serial.side_effect = lambda s: rec if s == "1234abcd" else None
    serial = (0x1234ABCD).to_bytes(4, "big")
    assert find_cert_by_cert_id(repo, b64u(b"totally-wrong-aki") + "." + b64u(serial)) is None
    assert find_cert_by_cert_id(repo, b64u(aki) + "." + b64u(serial)) is rec


def test_ari_replacement_must_share_an_identifier():
    svc = _order_service()
    acct = uuid4()
    cert = MagicMock()
    cert.account_id = acct
    cert.san_values = ["a.example.com"]
    repo = MagicMock()
    repo.find_by_serial.return_value = cert
    with pytest.raises(AcmeProblem, match="shares no identifier"):
        svc.create_renewal_order(
            acct, "1234", cert_repo=repo, identifiers=[{"type": "dns", "value": "unrelated.org"}]
        )


# ===========================================================================
# RFC 8555 §6.7 / §7.3 - error types
# ===========================================================================


def test_account_mismatch_is_unauthorized():
    resp = post(make_app(make_container()), f"/acct/{uuid4()}", "")
    assert resp.status_code == 403 and resp.get_json()["type"] == UNAUTHORIZED


def test_tos_refusal_is_user_action_required():
    from acmeeh.services.account import AccountService

    svc = AccountService.__new__(AccountService)
    svc._accounts = MagicMock()
    svc._accounts.find_by_thumbprint.return_value = None
    svc._tos = MagicMock(require_agreement=True, url="https://acme.example.com/tos")
    with pytest.raises(AcmeProblem) as ei:
        svc.create_or_find(jwk=jwk_of(ACCT_KEY), contact=None, tos_agreed=False)
    assert ei.value.error_type == USER_ACTION_REQUIRED
    assert ei.value.extra["instance"] == "https://acme.example.com/tos"
    assert 'rel="terms-of-service"' in ei.value.extra_headers["Link"]


# ===========================================================================
# RFC 8555 §7.3.5 - the key-change inner JWS is a plain flattened JWS
# ===========================================================================


def _key_change(extra_prot=None, extra_members=None):
    c = make_container()
    new_key = ec.generate_private_key(ec.SECP256R1())
    inner_payload = b64u(json.dumps({"account": ACCT_URL, "oldKey": jwk_of(ACCT_KEY)}).encode())
    prot = {"alg": "ES256", "jwk": jwk_of(new_key), "url": f"{BASE}/key-change"}
    prot.update(extra_prot or {})
    inner = sign_jws(new_key, prot, inner_payload, extra=extra_members)
    c.key_change_service.rollover.return_value = c.account_service.find_by_id.return_value
    resp = post(make_app(c), "/key-change", b64u(json.dumps(inner).encode()))
    return resp, c


@pytest.mark.parametrize(
    ("extra_prot", "extra_members"),
    [({"crit": ["exp"], "exp": 1}, None), (None, {"header": {"x": 1}})],
)
def test_key_change_inner_crit_or_extra_member_refused(extra_prot, extra_members):
    resp, c = _key_change(extra_prot, extra_members)
    assert resp.status_code == 400
    assert resp.get_json()["type"] == MALFORMED
    c.key_change_service.rollover.assert_not_called()


# ===========================================================================
# RFC 5280 §5.2.3 - CRL numbers increase across instances
# ===========================================================================


def _crl_der(number: int) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ca")])
    now = dt.datetime.now(dt.UTC)
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(name)
        .last_update(now)
        .next_update(now + dt.timedelta(days=1))
        .add_extension(x509.CRLNumber(number), critical=False)
        .sign(key, hashes.SHA256())
    )
    return crl.public_bytes(serialization.Encoding.DER)


def test_crl_number_never_below_shared_crl():
    from acmeeh.ca.crl import CRLManager

    shared = 1_800_000_000_000_000  # built by a node whose clock runs ahead
    db = MagicMock()
    db.fetch_one.return_value = {"crl_der": _crl_der(shared)}
    m = CRLManager.__new__(CRLManager)
    m._number_lock = threading.Lock()
    m._last_crl_number = 0
    m._db = db
    with patch("acmeeh.ca.crl.time.time_ns", return_value=(shared - 3_000_000) * 1000):
        assert m._next_crl_number() == shared + 1


def test_crl_number_floor_from_observed_crl():
    from acmeeh.ca.crl import CRLManager

    m = CRLManager.__new__(CRLManager)
    m._number_lock = threading.Lock()
    m._last_crl_number = 0
    m._db = None
    m._observe_crl_number(_crl_der(5_000_000_000_000_000))
    assert m._next_crl_number() == 5_000_000_000_000_001


def test_issuance_refused_when_requested_profile_was_removed():
    from acmeeh.services.certificate import CertificateService

    acct = uuid4()
    orders = MagicMock()
    o = _order(OrderStatus.READY, acct)
    o.profile = "gone"
    orders.find_by_id.return_value = o
    orders.transition_status.return_value = o
    ca = MagicMock()
    ca.profiles = {"default": MagicMock(validity_days=90, max_validity_days=None)}
    svc = CertificateService(MagicMock(), orders, ca, MagicMock(deferred=False))
    svc._quotas = None
    svc._caa = None
    with (
        patch.object(svc, "_parse_and_validate_csr", return_value=MagicMock()),
        patch.object(svc, "_complete_signing") as sign,
    ):
        with pytest.raises(AcmeProblem) as ei:
            svc.finalize_order(o.id, b"x", acct)
    assert ei.value.error_type == INVALID_PROFILE
    sign.assert_not_called()
    last = orders.transition_status.call_args
    assert last.args[1:] == (OrderStatus.PROCESSING, OrderStatus.INVALID)
    assert last.kwargs["error"]["type"] == INVALID_PROFILE


# ===========================================================================
# Second compliance audit: deviations reproduced against a live instance
# (qa-lab/rfc), each pinned here once fixed.
# ===========================================================================


# --- RFC 8555 §7.4: requested notBefore / notAfter --------------------------


def test_upstream_backends_do_not_claim_exact_validity():
    """Backends that cannot set the validity make newOrder refuse notBefore/notAfter."""
    from acmeeh.ca.acme_proxy import AcmeProxyBackend
    from acmeeh.ca.external import ExternalCABackend
    from acmeeh.ca.hsm import HsmCABackend
    from acmeeh.ca.internal import InternalCABackend

    assert not ExternalCABackend.supports_validity_window
    assert not AcmeProxyBackend.supports_validity_window
    assert InternalCABackend.supports_validity_window
    assert HsmCABackend.supports_validity_window


# --- RFC 8555 §6.4 / §7.1.2.1: the rel="next" orders page is reachable -------


def test_orders_next_page_signed_with_its_query_string():
    c = make_container()
    c.order_service.list_orders_paginated.return_value = ([], None)
    cursor = uuid4()
    resp = post(make_app(c), f"/acct/{ACCT_ID}/orders?cursor={cursor}", "")
    assert resp.status_code == 200, resp.get_json()
    assert c.order_service.list_orders_paginated.call_args.kwargs["cursor"] == cursor


def test_orders_next_page_signed_without_query_string_refused():
    c = make_container()
    path = f"/acct/{ACCT_ID}/orders"
    resp = post(make_app(c), f"{path}?cursor={uuid4()}", "", extra_prot={"url": BASE + path})
    # RFC 8555 §6.4: a "url" that is not the request URL is rejected as unauthorized
    assert resp.status_code == 403
    assert resp.get_json()["type"] == UNAUTHORIZED
    c.order_service.list_orders_paginated.assert_not_called()


# --- RFC 8555 §8.2: retry state of a challenge ------------------------------


def test_challenge_being_retried_reports_error_and_retry_after():
    c = make_container()
    ch = mock_challenge()
    ch.status = ChallengeStatus.PROCESSING
    ch.error = {"type": "urn:ietf:params:acme:error:dns", "detail": "NXDOMAIN"}
    ch.next_retry_at = dt.datetime.now(dt.UTC) + dt.timedelta(seconds=40)
    c.challenge_service.get_challenge.return_value = ch
    resp = post(make_app(c), f"/chall/{ch.id}", "")
    body = resp.get_json()
    assert body["status"] == "processing"
    assert body["error"]["detail"] == "NXDOMAIN"
    assert 39 <= int(resp.headers["Retry-After"]) <= 40


def test_retryable_failure_keeps_challenge_processing_with_error():
    from acmeeh.challenge.base import ChallengeError
    from acmeeh.services.challenge import ChallengeService

    challenges, authzs = MagicMock(), MagicMock()
    ch = mock_challenge()
    ch.retry_count = 0
    authz = MagicMock(account_id=ACCT_ID, expires=None, wildcard=False)
    authz.identifier_type.value = "dns"
    authz.identifier_value = "example.com"
    challenges.find_by_id.return_value = ch
    challenges.claim_for_processing.return_value = ch
    authzs.find_by_id.return_value = authz
    validator = MagicMock(auto_validate=True, max_retries=3, requires_context=False)
    validator.validate.side_effect = ChallengeError("NXDOMAIN", retryable=True, error_type=DNS)
    registry = MagicMock()
    registry.get_validator_or_none.return_value = validator
    settings = MagicMock(backoff_base_seconds=5, backoff_max_seconds=300)
    settings.background_worker.enabled = True
    svc = ChallengeService(challenges, authzs, MagicMock(), registry, challenge_settings=settings)

    svc.initiate_validation(ch.id, ACCT_ID, jwk_of(ACCT_KEY))

    kwargs = challenges.retry_challenge.call_args.kwargs
    assert kwargs["error"] == {"type": DNS, "detail": "NXDOMAIN"}
    challenges.complete_validation.assert_not_called()
    authzs.transition_status.assert_not_called()  # authorization stays pending


# --- RFC 8738 §3 / RFC 5952: IP identifiers in canonical form ---------------


@pytest.mark.parametrize(
    ("raw", "canonical"),
    [
        ("2001:0DB8:0000::1", "2001:db8::1"),
        ("2001:db8:0:0:0:0:0:1", "2001:db8::1"),
        ("10.0.0.1", "10.0.0.1"),
    ],
)
def test_ip_identifier_is_stored_canonical(raw, canonical):
    import dataclasses

    svc = _order_service()
    svc._policy = dataclasses.replace(svc._policy, allow_ip=True)
    [ident] = svc._parse_identifiers([{"type": "ip", "value": raw}])
    assert ident.value == canonical
    # ...which is what the CSR's iPAddress SAN reads as
    assert str(ipaddress.ip_address(canonical)) == canonical


# --- RFC 5280 §5.3.1 / RFC 8555 §7.6: revocation reasons ---------------------


@pytest.mark.parametrize("code", [2, 6, 7, 8, 10, 11])
def test_subscriber_cannot_use_ca_hold_or_delta_reasons(code):
    from acmeeh.app.errors import BAD_REVOCATION_REASON
    from acmeeh.services.certificate import parse_revocation_reason

    with pytest.raises(AcmeProblem) as ei:
        parse_revocation_reason(code)
    assert ei.value.error_type == BAD_REVOCATION_REASON


@pytest.mark.parametrize("code", [0, 1, 3, 4, 5, 9])
def test_subscriber_revocation_reasons_accepted(code):
    from acmeeh.services.certificate import parse_revocation_reason

    assert int(parse_revocation_reason(code)) == code


def test_admin_revocation_reasons_exclude_hold_and_remove_from_crl():
    from acmeeh.core.types import RevocationReason
    from acmeeh.services.certificate import ADMIN_REVOCATION_REASONS, parse_revocation_reason

    assert RevocationReason.CERTIFICATE_HOLD not in ADMIN_REVOCATION_REASONS
    assert RevocationReason.REMOVE_FROM_CRL not in ADMIN_REVOCATION_REASONS
    assert parse_revocation_reason(2, ADMIN_REVOCATION_REASONS) == RevocationReason.CA_COMPROMISE
    with pytest.raises(AcmeProblem):
        parse_revocation_reason(8, ADMIN_REVOCATION_REASONS)


def test_full_crl_never_carries_remove_from_crl():
    """A certificate recorded with reason 8 before it was refused stays listed, without reason."""
    from acmeeh.ca.crl import CRLManager
    from acmeeh.core.types import RevocationReason

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ca")])
    now = dt.datetime.now(dt.UTC)
    root = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    rows = []
    for serial, reason in (
        (0xA8, RevocationReason.REMOVE_FROM_CRL),
        (0xA1, RevocationReason.KEY_COMPROMISE),
    ):
        row = MagicMock(serial_number=format(serial, "x"), revoked_at=now)
        row.revocation_reason = reason
        rows.append(row)
    repo = MagicMock()
    repo.find_revoked.return_value = rows
    settings = MagicMock(next_update_seconds=86400, hash_algorithm="sha256")
    crl = x509.load_der_x509_crl(CRLManager(root, key, repo, settings)._build())

    legacy = crl.get_revoked_certificate_by_serial_number(0xA8)
    assert legacy is not None
    with pytest.raises(x509.ExtensionNotFound):
        legacy.extensions.get_extension_for_class(x509.CRLReason)
    kc = crl.get_revoked_certificate_by_serial_number(0xA1)
    reason = kc.extensions.get_extension_for_class(x509.CRLReason).value.reason
    assert reason == x509.ReasonFlags.key_compromise


# --- RFC 8555 §7.1.2.1: invalid orders are not listed -----------------------


def test_orders_list_query_excludes_invalid_orders():
    from acmeeh.repositories.order import OrderRepository

    with patch("acmeeh.repositories.order.Database") as database:
        db = database.get_instance.return_value
        db.fetch_all.return_value = []
        repo = OrderRepository(MagicMock())
        for cursor in (None, uuid4()):
            repo.find_by_account_paginated(ACCT_ID, cursor, 10)
            sql, params = db.fetch_all.call_args.args
            assert "status <> %s" in sql
            assert OrderStatus.INVALID.value in params


# --- RFC 8555 §7.2 / §6.5: never a newNonce or badNonce without a nonce ------


def _nonce_app(container):
    from acmeeh.api.nonce import nonce_bp

    app = make_app(container)
    app.register_blueprint(nonce_bp, url_prefix="/new-nonce")
    return app


@pytest.mark.parametrize("method", ["HEAD", "GET"])
def test_new_nonce_without_nonce_is_503(method):
    c = make_container()
    c.nonce_service.create_if_healthy.return_value = None
    resp = _nonce_app(c).test_client().open("/new-nonce", method=method)
    assert resp.status_code == 503
    assert resp.headers["Retry-After"]
    assert resp.headers["Cache-Control"] == "no-store"
    assert "Replay-Nonce" not in resp.headers


def test_new_nonce_with_nonce_unchanged():
    c = make_container()
    resp = _nonce_app(c).test_client().head("/new-nonce")
    assert resp.status_code == 200
    assert resp.headers["Replay-Nonce"] == "fresh-nonce"


def test_bad_nonce_without_fresh_nonce_becomes_503():
    c = make_container()
    c.nonce_service.consume.return_value = False
    c.nonce_service.create_if_healthy.return_value = None
    resp = post(make_app(c), f"/acct/{ACCT_ID}", "")
    assert resp.status_code == 503
    assert resp.get_json()["type"].endswith(":serverInternal")
    assert resp.headers["Retry-After"]


def test_bad_nonce_with_fresh_nonce_unchanged():
    c = make_container()
    c.nonce_service.consume.return_value = False
    resp = post(make_app(c), f"/acct/{ACCT_ID}", "")
    assert resp.status_code == 400
    assert resp.get_json()["type"].endswith(":badNonce")
    assert resp.headers["Replay-Nonce"] == "fresh-nonce"


# --- RFC 5890 / 5891: IDNA2008 ----------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("straße.example", "xn--strae-oqa.example"),  # IDNA2003 would give "strasse"
        ("Bücher.example", "xn--bcher-kva.example"),
        ("XN--BCHER-KVA.example", "xn--bcher-kva.example"),
        ("*.bücher.example", "*.xn--bcher-kva.example"),
        ("ab--c.example", "ab--c.example"),  # plain LDH label, untouched
    ],
)
def test_idn_is_encoded_with_idna2008(value, expected):
    from acmeeh.services.order import _normalize_idn

    assert _normalize_idn(value) == expected


@pytest.mark.parametrize("value", ["xn--a.example", "xn--zca-.example", "a.xn--.example"])
def test_invalid_a_label_refused(value):
    from acmeeh.services.order import _normalize_idn

    with pytest.raises(AcmeProblem) as ei:
        _normalize_idn(value)
    assert ei.value.error_type == MALFORMED


# --- RFC 8555 §7.3.6: deactivation cancels the account's open orders --------


def _account_service(**kw):
    from acmeeh.services.account import AccountService

    return AccountService(
        MagicMock(), MagicMock(), MagicMock(allowed_domains=()), MagicMock(), **kw
    )


def test_account_deactivation_cancels_open_orders():
    orders = MagicMock()
    orders.invalidate_open_for_account.return_value = 2
    svc = _account_service(order_repo=orders)
    svc.deactivate(ACCT_ID)
    account_id, error = orders.invalidate_open_for_account.call_args.args
    assert account_id == ACCT_ID
    assert error["type"] == UNAUTHORIZED


def test_invalidate_open_orders_only_touches_pending_and_ready():
    from acmeeh.repositories.order import OrderRepository

    with patch("acmeeh.repositories.order.Database") as database:
        db = database.get_instance.return_value
        db.execute.return_value = 3
        assert OrderRepository(MagicMock()).invalidate_open_for_account(ACCT_ID, {"t": 1}) == 3
        sql, params = db.execute.call_args.args
        assert "status IN (%s, %s)" in sql
        assert params[0] == OrderStatus.INVALID.value
        assert set(params[-2:]) == {OrderStatus.PENDING.value, OrderStatus.READY.value}


# --- RFC 8555 §6.6: rateLimited carries Retry-After --------------------------


def test_order_quota_exceeded_has_retry_after():
    svc = _order_service()
    svc._quota_settings = MagicMock(enabled=True, max_orders_per_account_per_day=1)
    svc._orders.count_orders_since.return_value = 1
    with pytest.raises(AcmeProblem) as ei:
        svc._check_account_quota(ACCT_ID)
    assert ei.value.status == 429
    assert int(ei.value.extra_headers["Retry-After"]) > 0


# --- RFC 8555 §7.3 / §6.7: invalidContact vs unsupportedContact --------------


@pytest.mark.parametrize(
    ("uri", "suffix"),
    [
        ("mailto:not-an-address", ":invalidContact"),
        ("MAILTO:a@b", ":invalidContact"),
        ("tel:+352123", ":unsupportedContact"),
        ("https://example.com", ":unsupportedContact"),
    ],
)
def test_contact_error_types(uri, suffix):
    with pytest.raises(AcmeProblem) as ei:
        _account_service()._validate_and_build_contacts([uri], None)
    assert ei.value.error_type.endswith(suffix)


# --- RFC 8555 §6.2: "jwk" and "kid" are exclusive, inner keyChange JWS too ---


def test_key_change_inner_with_kid_refused():
    resp, c = _key_change({"kid": ACCT_URL})
    assert resp.status_code == 400
    assert resp.get_json()["type"] == MALFORMED
    c.key_change_service.rollover.assert_not_called()


# --- CRL distribution keeps its own caching headers, no nonce minted ---------


def test_crl_endpoint_keeps_cache_headers_and_mints_no_nonce():
    from acmeeh.api.crl import crl_bp

    c = make_container()
    c.crl_manager.get_crl.return_value = b"\x30\x00"
    c.settings.crl.rebuild_interval_seconds = 3600
    app = make_app(c)
    app.register_blueprint(crl_bp, url_prefix="/crl")
    resp = app.test_client().get("/crl")
    assert resp.status_code == 200
    assert resp.headers["Cache-Control"] == "public, max-age=3600"
    assert "Replay-Nonce" not in resp.headers
    c.nonce_service.create_if_healthy.assert_not_called()

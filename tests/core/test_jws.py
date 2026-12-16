"""Unit tests for acmeeh.core.jws — JWS parsing, verification, and JWK utilities."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils

from acmeeh.app.errors import AcmeProblem
from acmeeh.core.jws import (
    JWSObject,
    _b64url_decode,
    _b64url_encode,
    compute_thumbprint,
    contains_invalid_text,
    contains_nul,
    jwk_to_public_key,
    key_authorization,
    parse_jws,
    validate_eab_jws,
    validate_key_policy,
    validate_protected_header,
    verify_signature,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_jws_body(protected: dict, payload, signature: bytes = b"\x00") -> bytes:
    """Build a JWS Flattened JSON body from components."""
    prot_b64 = _b64(json.dumps(protected).encode())
    if payload is None:
        pay_b64 = ""
    elif isinstance(payload, bytes):
        pay_b64 = _b64(payload)
    else:
        pay_b64 = _b64(json.dumps(payload).encode())
    sig_b64 = _b64(signature)
    return json.dumps(
        {
            "protected": prot_b64,
            "payload": pay_b64,
            "signature": sig_b64,
        }
    ).encode()


def _generate_ec_key(curve=ec.SECP256R1):
    return ec.generate_private_key(curve())


def _generate_rsa_key(size=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=size)


def _ec_jwk(key) -> dict:
    """Extract the public JWK dict from an EC private key."""
    pub = key.public_key()
    nums = pub.public_numbers()
    curve_name = {
        "secp256r1": "P-256",
        "secp384r1": "P-384",
        "secp521r1": "P-521",
    }[pub.curve.name]
    size = {
        "P-256": 32,
        "P-384": 48,
        "P-521": 66,
    }[curve_name]
    return {
        "kty": "EC",
        "crv": curve_name,
        "x": _b64(nums.x.to_bytes(size, "big")),
        "y": _b64(nums.y.to_bytes(size, "big")),
    }


def _rsa_jwk(key) -> dict:
    """Extract the public JWK dict from an RSA private key."""
    pub = key.public_key()
    nums = pub.public_numbers()
    n_bytes = nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")
    e_bytes = nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")
    return {
        "kty": "RSA",
        "n": _b64(n_bytes),
        "e": _b64(e_bytes),
    }


# ---------------------------------------------------------------------------
# TestB64url
# ---------------------------------------------------------------------------


class TestB64url:
    def test_round_trip(self):
        data = b"hello world"
        assert _b64url_decode(_b64url_encode(data)) == data

    def test_missing_padding_handled(self):
        # Produce a base64url string that needs padding
        data = b"ab"
        encoded = _b64url_encode(data)
        assert "=" not in encoded
        assert _b64url_decode(encoded) == data

    def test_empty_input(self):
        assert _b64url_encode(b"") == ""
        assert _b64url_decode("") == b""


# ---------------------------------------------------------------------------
# TestParseJws
# ---------------------------------------------------------------------------


class TestParseJws:
    def test_valid_jws(self):
        body = _make_jws_body({"alg": "ES256"}, {"foo": "bar"})
        jws = parse_jws(body)
        assert jws.protected_header["alg"] == "ES256"
        assert jws.payload == {"foo": "bar"}

    def test_missing_protected(self):
        raw = json.dumps({"payload": "", "signature": ""}).encode()
        with pytest.raises(AcmeProblem, match="missing required field 'protected'"):
            parse_jws(raw)

    def test_missing_payload(self):
        raw = json.dumps({"protected": _b64(b'{"alg":"ES256"}'), "signature": ""}).encode()
        with pytest.raises(AcmeProblem, match="missing required field 'payload'"):
            parse_jws(raw)

    def test_missing_signature(self):
        raw = json.dumps({"protected": _b64(b'{"alg":"ES256"}'), "payload": ""}).encode()
        with pytest.raises(AcmeProblem, match="missing required field 'signature'"):
            parse_jws(raw)

    def test_non_json_body(self):
        with pytest.raises(AcmeProblem, match="not valid JSON"):
            parse_jws(b"not json")

    def test_non_dict_body(self):
        with pytest.raises(AcmeProblem, match="must be a JSON object"):
            parse_jws(b'["list"]')

    def test_invalid_base64_header(self):
        raw = json.dumps({"protected": "!!!invalid!!!", "payload": "", "signature": ""}).encode()
        with pytest.raises(AcmeProblem, match="Cannot decode JWS protected header"):
            parse_jws(raw)

    def test_non_dict_header(self):
        raw = json.dumps(
            {
                "protected": _b64(b'"just a string"'),
                "payload": "",
                "signature": _b64(b"\x00"),
            }
        ).encode()
        with pytest.raises(AcmeProblem, match="protected header must be a JSON object"):
            parse_jws(raw)

    @pytest.mark.parametrize(
        "body",
        [
            b"[" * 100000 + b"]" * 100000,  # RecursionError
            b'{"protected": ' + b"9" * 6000 + b"}",  # integer beyond the digit limit
            b"\xff\xfe",  # not UTF-8
        ],
        # Short ids: pytest copies the id into PYTEST_CURRENT_TEST, and a 200 KB
        # id overflows the environment-variable size limit.
        ids=["deep-nesting", "huge-integer", "not-utf8"],
    )
    def test_pathological_bodies_are_malformed_not_500(self, body):
        """BUG-017: RecursionError and over-long integers must not escape."""
        with pytest.raises(AcmeProblem) as exc_info:
            parse_jws(body)
        assert "not valid JSON" in exc_info.value.detail

    def test_empty_payload_post_as_get(self):
        body = _make_jws_body({"alg": "ES256"}, None)
        jws = parse_jws(body)
        assert jws.is_post_as_get
        assert jws.payload is None


# ---------------------------------------------------------------------------
# TestJWSObject
# ---------------------------------------------------------------------------


class TestJWSObject:
    def _make(self, **header_overrides):
        header = {"alg": "ES256", "nonce": "abc", "url": "https://example.com/acme"}
        header.update(header_overrides)
        return JWSObject(
            protected_header=header,
            protected_b64="x",
            payload=None,
            payload_b64="",
            signature=b"\x00",
            signature_b64="AA",
        )

    def test_algorithm(self):
        assert self._make().algorithm == "ES256"

    def test_nonce(self):
        assert self._make().nonce == "abc"

    def test_url(self):
        assert self._make().url == "https://example.com/acme"

    def test_kid(self):
        assert self._make(kid="https://acme/acct/1").kid == "https://acme/acct/1"

    def test_kid_absent(self):
        assert self._make().kid is None

    def test_jwk(self):
        jwk = {"kty": "EC"}
        assert self._make(jwk=jwk).jwk == jwk

    def test_is_post_as_get_true(self):
        assert self._make().is_post_as_get is True

    def test_is_post_as_get_false(self):
        obj = JWSObject(
            protected_header={"alg": "ES256"},
            protected_b64="x",
            payload={"a": 1},
            payload_b64="notempty",
            signature=b"\x00",
            signature_b64="AA",
        )
        assert obj.is_post_as_get is False


# ---------------------------------------------------------------------------
# TestValidateProtectedHeader
# ---------------------------------------------------------------------------


class TestParseJwsNul:
    """A NUL anywhere in the decoded header or payload is malformed (BUG-082)."""

    @pytest.mark.parametrize(
        ("protected", "payload"),
        [
            ({"alg": "ES256", "nonce": "a\x00"}, {}),
            ({"alg": "ES256", "k\x00": 1}, {}),
            ({"alg": "ES256"}, {"contact": ["mailto:a\x00b@example.com"]}),
            ({"alg": "ES256"}, {"a": [{"b": ["c\x00"]}]}),
        ],
    )
    def test_refused(self, protected, payload):
        with pytest.raises(AcmeProblem, match="NUL") as exc:
            parse_jws(_make_jws_body(protected, payload))
        assert exc.value.error_type.endswith(":malformed")

    def test_contains_nul(self):
        assert not contains_nul({"a": ["b", {"c": 1, "d": None}], "e": True})
        assert contains_nul({"a": ["b", {"c": "x\x00"}]})
        deep: list = []
        node = deep
        for _ in range(5000):
            node.append([])
            node = node[0]
        node.append("\x00")
        assert contains_nul(deep)


class TestParseJwsUnpairedSurrogate:
    """A lone surrogate (JSON ``"\\ud800"``) cannot be stored as text: malformed (BUG-092)."""

    @pytest.mark.parametrize(
        ("protected", "payload"),
        [
            ({"alg": "ES256", "nonce": "\ud800"}, {}),
            ({"alg": "ES256", "\udfff": 1}, {}),
            ({"alg": "ES256"}, {"contact": ["mailto:a\ud800@example.com"]}),
            ({"alg": "ES256"}, {"replaces": "\ud800.\ud800"}),
        ],
    )
    def test_refused(self, protected, payload):
        with pytest.raises(AcmeProblem, match="unpaired surrogates") as exc:
            parse_jws(_make_jws_body(protected, payload))
        assert exc.value.error_type.endswith(":malformed")

    def test_paired_surrogates_are_fine(self):
        """``json.dumps`` escapes a non-BMP character as a valid surrogate pair."""
        jws = parse_jws(_make_jws_body({"alg": "ES256"}, {"a": "\U0001f600"}))
        assert jws.payload == {"a": "\U0001f600"}

    def test_contains_invalid_text(self):
        assert not contains_invalid_text({"a": ["b", {"c": 1, "\u00e9": "\U0001f600"}]})
        assert contains_invalid_text({"a": ["x\x00"]})
        assert contains_invalid_text({"a": [{"b": "\ud800"}]})
        assert contains_invalid_text(["\udc00"])
        assert not contains_nul(["\udc00"])


class TestHeaderMemberTypes:
    """``alg``, ``kid`` and ``nonce`` of another JSON type: 4xx, not 500 (BUG-082)."""

    BASE = {"alg": "ES256", "nonce": "n1", "url": "https://example.com", "kid": "https://x/acct/1"}

    @pytest.mark.parametrize("alg", [["ES256"], {"a": 1}, 5, True])
    def test_alg(self, alg):
        with pytest.raises(AcmeProblem, match="Unsupported algorithm") as exc:
            validate_protected_header({**self.BASE, "alg": alg}, require_kid=True)
        assert exc.value.error_type.endswith(":badSignatureAlgorithm")

    @pytest.mark.parametrize("kid", [5, ["https://x/acct/1"], {"a": 1}, None])
    def test_kid(self, kid):
        with pytest.raises(AcmeProblem, match="'kid' must be a string") as exc:
            validate_protected_header({**self.BASE, "kid": kid}, require_kid=True)
        assert exc.value.error_type.endswith(":malformed")

    @pytest.mark.parametrize("nonce", [5, ["x"], {"a": 1}, None])
    def test_nonce(self, nonce):
        with pytest.raises(AcmeProblem, match="'nonce' must be a string") as exc:
            validate_protected_header({**self.BASE, "nonce": nonce}, require_kid=True)
        assert exc.value.error_type.endswith(":badNonce")


class TestValidateProtectedHeader:
    BASE = {"alg": "ES256", "nonce": "n1", "url": "https://example.com", "jwk": {"kty": "EC"}}

    def test_valid_header(self):
        validate_protected_header(self.BASE)

    def test_missing_alg(self):
        h = {**self.BASE}
        del h["alg"]
        with pytest.raises(AcmeProblem, match="missing 'alg'"):
            validate_protected_header(h)

    def test_unsupported_alg(self):
        h = {**self.BASE, "alg": "NONE"}
        with pytest.raises(AcmeProblem, match="Unsupported algorithm"):
            validate_protected_header(h)

    def test_alg_not_in_allowed_list(self):
        h = {**self.BASE, "alg": "RS256"}
        with pytest.raises(AcmeProblem, match="not allowed by server policy"):
            validate_protected_header(h, allowed_algorithms=["ES256"])

    @pytest.mark.parametrize(("name", "value"), [("crit", ["exp"]), ("b64", False), ("crit", [])])
    def test_unsupported_extensions_are_refused(self, name, value):
        """BUG-016: ``crit`` and ``b64`` change the meaning of a JWS; refuse them."""
        h = {**self.BASE, name: value}
        with pytest.raises(AcmeProblem, match=f"'{name}'"):
            validate_protected_header(h)

    def test_bad_signature_algorithm_lists_the_accepted_algorithms(self):
        """OBS-003: RFC 8555 §6.2 — the problem carries ``algorithms``."""
        h = {**self.BASE, "alg": "RS256"}
        with pytest.raises(AcmeProblem) as exc_info:
            validate_protected_header(h, allowed_algorithms=["ES256", "ES384"])
        problem = exc_info.value.to_dict()
        assert problem["algorithms"] == ["ES256", "ES384"]
        assert "RS512" not in exc_info.value.detail

    def test_unknown_algorithm_also_lists_the_accepted_ones(self):
        h = {**self.BASE, "alg": "none"}
        with pytest.raises(AcmeProblem) as exc_info:
            validate_protected_header(h, allowed_algorithms=["ES256"])
        assert exc_info.value.to_dict()["algorithms"] == ["ES256"]

    def test_without_a_policy_all_supported_algorithms_are_listed(self):
        h = {**self.BASE, "alg": "none"}
        with pytest.raises(AcmeProblem) as exc_info:
            validate_protected_header(h)
        assert "ES256" in exc_info.value.to_dict()["algorithms"]

    def test_missing_nonce_when_required(self):
        h = {**self.BASE}
        del h["nonce"]
        with pytest.raises(AcmeProblem, match="missing 'nonce'"):
            validate_protected_header(h, require_nonce=True)

    def test_nonce_not_required(self):
        h = {**self.BASE}
        del h["nonce"]
        validate_protected_header(h, require_nonce=False)

    def test_missing_url(self):
        h = {**self.BASE}
        del h["url"]
        with pytest.raises(AcmeProblem, match="missing 'url'"):
            validate_protected_header(h)

    def test_url_mismatch(self):
        with pytest.raises(AcmeProblem, match="url.*mismatch") as exc_info:
            validate_protected_header(self.BASE, request_url="https://other.com")
        # RFC 8555 §6.4: rejected as unauthorized
        assert exc_info.value.error_type == "urn:ietf:params:acme:error:unauthorized"
        assert exc_info.value.status == 403

    def test_kid_jwk_mutual_exclusion(self):
        h = {**self.BASE, "kid": "https://acme/acct/1", "jwk": {"kty": "EC"}}
        with pytest.raises(AcmeProblem, match="must not contain both"):
            validate_protected_header(h)

    def test_require_kid_without_kid(self):
        h = {**self.BASE}  # has jwk, not kid
        with pytest.raises(AcmeProblem, match="missing 'kid'"):
            validate_protected_header(h, require_kid=True)

    def test_require_jwk_without_jwk(self):
        h = {**self.BASE}
        del h["jwk"]
        h["kid"] = "https://acme/acct/1"
        with pytest.raises(AcmeProblem, match="missing 'jwk'"):
            validate_protected_header(h, require_jwk=True)

    def test_neither_kid_nor_jwk(self):
        h = {**self.BASE}
        del h["jwk"]
        with pytest.raises(AcmeProblem, match="must contain either"):
            validate_protected_header(h)


# ---------------------------------------------------------------------------
# TestJwkToPublicKey
# ---------------------------------------------------------------------------


class TestJwkToPublicKey:
    def test_valid_rsa_jwk(self):
        key = _generate_rsa_key()
        jwk = _rsa_jwk(key)
        pub = jwk_to_public_key(jwk)
        assert isinstance(pub, rsa.RSAPublicKey)

    def test_valid_ec_p256(self):
        key = _generate_ec_key(ec.SECP256R1)
        jwk = _ec_jwk(key)
        pub = jwk_to_public_key(jwk)
        assert isinstance(pub, ec.EllipticCurvePublicKey)

    def test_valid_ec_p384(self):
        key = _generate_ec_key(ec.SECP384R1)
        jwk = _ec_jwk(key)
        pub = jwk_to_public_key(jwk)
        assert isinstance(pub, ec.EllipticCurvePublicKey)

    def test_valid_ec_p521(self):
        key = _generate_ec_key(ec.SECP521R1)
        jwk = _ec_jwk(key)
        pub = jwk_to_public_key(jwk)
        assert isinstance(pub, ec.EllipticCurvePublicKey)

    def test_unsupported_curve(self):
        with pytest.raises(AcmeProblem, match="Unsupported EC curve"):
            jwk_to_public_key({"kty": "EC", "crv": "P-192", "x": "AA", "y": "AA"})

    @pytest.mark.parametrize("crv", [["P-256"], {"a": 1}, None, 256])
    def test_curve_of_another_json_type(self, crv):
        """A list or an object is unhashable: 400 badPublicKey, not 500 (BUG-093)."""
        with pytest.raises(AcmeProblem, match="Unsupported EC curve") as exc:
            jwk_to_public_key({"kty": "EC", "crv": crv, "x": "AA", "y": "AA"})
        assert exc.value.error_type.endswith(":badPublicKey")

    def test_unsupported_kty(self):
        with pytest.raises(AcmeProblem, match="Unsupported key type"):
            jwk_to_public_key({"kty": "oct", "k": "c2VjcmV0"})

    def test_malformed_rsa(self):
        with pytest.raises(AcmeProblem, match="Invalid RSA JWK"):
            jwk_to_public_key({"kty": "RSA", "n": "!!!", "e": "!!!"})

    def test_malformed_ec(self):
        with pytest.raises(AcmeProblem, match="Invalid EC JWK"):
            jwk_to_public_key({"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"})


# ---------------------------------------------------------------------------
# TestValidateKeyPolicy
# ---------------------------------------------------------------------------


class TestValidateKeyPolicy:
    class _FakeSecuritySettings:
        def __init__(
            self,
            min_rsa=2048,
            max_rsa=8192,
            allowed_ec=("P-256", "P-384", "P-521"),
        ):
            self.min_rsa_key_size = min_rsa
            self.max_rsa_key_size = max_rsa
            self.allowed_ec_curves = allowed_ec

    def test_rsa_below_min(self):
        key = _generate_rsa_key(2048)
        jwk = _rsa_jwk(key)
        with pytest.raises(AcmeProblem, match="below minimum"):
            validate_key_policy(jwk, self._FakeSecuritySettings(min_rsa=4096))

    def test_rsa_above_max(self):
        key = _generate_rsa_key(4096)
        jwk = _rsa_jwk(key)
        with pytest.raises(AcmeProblem, match="exceeds maximum"):
            validate_key_policy(jwk, self._FakeSecuritySettings(max_rsa=2048))

    def test_bad_rsa_exponent_too_small(self):
        # Craft a JWK with e=3 (too small)
        jwk = {"kty": "RSA", "n": _b64(b"\x80" + b"\x00" * 255), "e": _b64(b"\x03")}
        with pytest.raises(AcmeProblem, match="not acceptable"):
            validate_key_policy(jwk, self._FakeSecuritySettings())

    def test_bad_rsa_exponent_even(self):
        # Even exponent
        jwk = {
            "kty": "RSA",
            "n": _b64(b"\x80" + b"\x00" * 255),
            "e": _b64((65538).to_bytes(3, "big")),
        }
        with pytest.raises(AcmeProblem, match="not acceptable"):
            validate_key_policy(jwk, self._FakeSecuritySettings())

    def test_ec_curve_not_allowed(self):
        key = _generate_ec_key(ec.SECP384R1)
        jwk = _ec_jwk(key)
        with pytest.raises(AcmeProblem, match="not allowed"):
            validate_key_policy(jwk, self._FakeSecuritySettings(allowed_ec=("P-256",)))

    def test_valid_rsa_key(self):
        key = _generate_rsa_key(2048)
        jwk = _rsa_jwk(key)
        validate_key_policy(jwk, self._FakeSecuritySettings())  # no exception

    def test_valid_ec_key(self):
        key = _generate_ec_key(ec.SECP256R1)
        jwk = _ec_jwk(key)
        validate_key_policy(jwk, self._FakeSecuritySettings())  # no exception

    def test_rsa_modulus_padded_with_zeros_cannot_hide_a_small_key(self):
        """A 2048-bit key padded to 3072 bits must still count as 2048 bits."""
        jwk = _rsa_jwk(_generate_rsa_key(2048))
        jwk["n"] = _b64(b"\x00" * 128 + base64.urlsafe_b64decode(jwk["n"] + "=="))
        with pytest.raises(AcmeProblem, match="leading zero"):
            validate_key_policy(jwk, self._FakeSecuritySettings(min_rsa=3072))

    def test_rsa_bit_length_is_measured_not_byte_length(self):
        """A 2041-bit modulus stored in 256 bytes is below a 2048-bit minimum."""
        jwk = {"kty": "RSA", "n": _b64(b"\x01" + b"\xff" * 255), "e": _b64(b"\x01\x00\x01")}
        with pytest.raises(AcmeProblem, match="below minimum"):
            validate_key_policy(jwk, self._FakeSecuritySettings(min_rsa=2048))

    def test_rsa_exponent_with_leading_zero_rejected(self):
        jwk = _rsa_jwk(_generate_rsa_key(2048))
        jwk["e"] = _b64(b"\x00\x01\x00\x01")
        with pytest.raises(AcmeProblem, match="leading zero"):
            validate_key_policy(jwk, self._FakeSecuritySettings())

    @pytest.mark.parametrize("member", ["x", "y"])
    def test_ec_coordinate_with_wrong_length_rejected(self, member):
        """The same point with a leading zero is another thumbprint (second account)."""
        jwk = _ec_jwk(_generate_ec_key(ec.SECP256R1))
        jwk[member] = _b64(b"\x00" + base64.urlsafe_b64decode(jwk[member] + "=="))
        with pytest.raises(AcmeProblem, match="exactly 32 bytes"):
            validate_key_policy(jwk, self._FakeSecuritySettings())

    @pytest.mark.parametrize("private", ["d", "p", "q", "dp", "dq", "qi", "k"])
    def test_private_key_members_rejected(self, private):
        jwk = _ec_jwk(_generate_ec_key(ec.SECP256R1))
        jwk[private] = "AAAA"
        with pytest.raises(AcmeProblem, match="private key material"):
            validate_key_policy(jwk, self._FakeSecuritySettings())

    @pytest.mark.parametrize("bad", ["abc", ["x"], 5, None])
    def test_jwk_must_be_an_object(self, bad):
        with pytest.raises(AcmeProblem, match="JSON object"):
            validate_key_policy(bad, self._FakeSecuritySettings())
        with pytest.raises(AcmeProblem, match="JSON object"):
            jwk_to_public_key(bad)

    @pytest.mark.parametrize("value", [5, ["a"], "", None, "!!!"])
    def test_rsa_member_must_be_base64url_string(self, value):
        jwk = {"kty": "RSA", "n": value, "e": _b64(b"\x01\x00\x01")}
        with pytest.raises(AcmeProblem):
            validate_key_policy(jwk, self._FakeSecuritySettings())


# ---------------------------------------------------------------------------
# TestVerifySignature
# ---------------------------------------------------------------------------


class TestVerifySignature:
    @patch("acmeeh.logging.security_events.jws_signature_failed")
    def test_valid_es256(self, mock_se):
        key = _generate_ec_key(ec.SECP256R1)
        jwk = _ec_jwk(key)
        payload = {"test": True}
        prot_b64 = _b64(json.dumps({"alg": "ES256"}).encode())
        pay_b64 = _b64(json.dumps(payload).encode())
        signing_input = f"{prot_b64}.{pay_b64}".encode("ascii")

        # Sign
        der_sig = key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = utils.decode_dss_signature(der_sig)
        raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")

        jws = JWSObject(
            protected_header={"alg": "ES256"},
            protected_b64=prot_b64,
            payload=payload,
            payload_b64=pay_b64,
            signature=raw_sig,
            signature_b64=_b64(raw_sig),
        )
        verify_signature(jws, key.public_key())  # should not raise

    @patch("acmeeh.logging.security_events.jws_signature_failed")
    def test_valid_rs256(self, mock_se):
        from cryptography.hazmat.primitives.asymmetric import padding

        key = _generate_rsa_key()
        prot_b64 = _b64(json.dumps({"alg": "RS256"}).encode())
        pay_b64 = _b64(json.dumps({"test": True}).encode())
        signing_input = f"{prot_b64}.{pay_b64}".encode("ascii")

        sig = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())

        jws = JWSObject(
            protected_header={"alg": "RS256"},
            protected_b64=prot_b64,
            payload={"test": True},
            payload_b64=pay_b64,
            signature=sig,
            signature_b64=_b64(sig),
        )
        verify_signature(jws, key.public_key())  # should not raise

    def test_rsa_alg_with_ec_key(self):
        ec_key = _generate_ec_key()
        jws = JWSObject(
            protected_header={"alg": "RS256"},
            protected_b64="x",
            payload=None,
            payload_b64="",
            signature=b"\x00" * 32,
            signature_b64="x",
        )
        with pytest.raises(AcmeProblem, match="requires an RSA key"):
            verify_signature(jws, ec_key.public_key())

    def test_ec_alg_with_rsa_key(self):
        rsa_key = _generate_rsa_key()
        jws = JWSObject(
            protected_header={"alg": "ES256"},
            protected_b64="x",
            payload=None,
            payload_b64="",
            signature=b"\x00" * 64,
            signature_b64="x",
        )
        with pytest.raises(AcmeProblem, match="requires an EC key"):
            verify_signature(jws, rsa_key.public_key())

    def test_ec_curve_alg_mismatch(self):
        key = _generate_ec_key(ec.SECP384R1)
        jws = JWSObject(
            protected_header={"alg": "ES256"},
            protected_b64="x",
            payload=None,
            payload_b64="",
            signature=b"\x00" * 64,
            signature_b64="x",
        )
        with pytest.raises(AcmeProblem, match="requires curve P-256"):
            verify_signature(jws, key.public_key())

    def test_wrong_ec_signature_length(self):
        key = _generate_ec_key(ec.SECP256R1)
        jws = JWSObject(
            protected_header={"alg": "ES256"},
            protected_b64="x",
            payload=None,
            payload_b64="",
            signature=b"\x00" * 63,  # wrong length
            signature_b64="x",
        )
        with pytest.raises(AcmeProblem, match="incorrect length"):
            verify_signature(jws, key.public_key())

    @patch("acmeeh.logging.security_events.jws_signature_failed")
    def test_invalid_signature_bytes(self, mock_se):
        key = _generate_ec_key(ec.SECP256R1)
        jws = JWSObject(
            protected_header={"alg": "ES256"},
            protected_b64=_b64(b'{"alg":"ES256"}'),
            payload=None,
            payload_b64="",
            signature=b"\x00" * 64,
            signature_b64="x",
        )
        with pytest.raises(AcmeProblem, match="signature verification failed"):
            verify_signature(jws, key.public_key())


# ---------------------------------------------------------------------------
# TestComputeThumbprint
# ---------------------------------------------------------------------------


class TestComputeThumbprint:
    def test_ec_canonical_order(self):
        key = _generate_ec_key()
        jwk = _ec_jwk(key)
        tp = compute_thumbprint(jwk)
        # Verify manually
        canonical = json.dumps(
            {"crv": jwk["crv"], "kty": "EC", "x": jwk["x"], "y": jwk["y"]},
            sort_keys=True,
            separators=(",", ":"),
        )
        expected = _b64(hashlib.sha256(canonical.encode()).digest())
        assert tp == expected

    def test_rsa_canonical_order(self):
        key = _generate_rsa_key()
        jwk = _rsa_jwk(key)
        tp = compute_thumbprint(jwk)
        canonical = json.dumps(
            {"e": jwk["e"], "kty": "RSA", "n": jwk["n"]},
            sort_keys=True,
            separators=(",", ":"),
        )
        expected = _b64(hashlib.sha256(canonical.encode()).digest())
        assert tp == expected

    def test_unsupported_kty(self):
        with pytest.raises(AcmeProblem, match="Cannot compute thumbprint"):
            compute_thumbprint({"kty": "oct", "k": "c2VjcmV0"})

    def test_deterministic(self):
        key = _generate_ec_key()
        jwk = _ec_jwk(key)
        assert compute_thumbprint(jwk) == compute_thumbprint(jwk)


# ---------------------------------------------------------------------------
# TestValidateEabJws
# ---------------------------------------------------------------------------


class TestValidateEabJws:
    def _build_eab(self, outer_jwk, hmac_key_bytes, kid="eab-kid-1", alg="HS256"):
        """Build a valid EAB inner JWS."""
        header = {"alg": alg, "kid": kid, "url": "https://acme/new-account"}
        header_b64 = _b64(json.dumps(header).encode())
        payload_b64 = _b64(json.dumps(outer_jwk).encode())
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        sig = hmac.new(hmac_key_bytes, signing_input, "sha256").digest()
        sig_b64 = _b64(sig)
        return {
            "protected": header_b64,
            "payload": payload_b64,
            "signature": sig_b64,
        }

    @patch("acmeeh.logging.security_events.jws_signature_failed")
    def test_valid_eab(self, mock_se):
        key = _generate_ec_key()
        jwk = _ec_jwk(key)
        hmac_key = b"supersecrethmackey1234567890abcde"
        hmac_key_b64 = _b64(hmac_key)
        eab = self._build_eab(jwk, hmac_key)
        kid = validate_eab_jws(eab, jwk, hmac_key_b64)
        assert kid == "eab-kid-1"

    def test_wrong_algorithm(self):
        key = _generate_ec_key()
        jwk = _ec_jwk(key)
        hmac_key = b"supersecrethmackey1234567890abcde"
        hmac_key_b64 = _b64(hmac_key)
        eab = self._build_eab(jwk, hmac_key, alg="HS384")
        with pytest.raises(AcmeProblem, match="must use HS256"):
            validate_eab_jws(eab, jwk, hmac_key_b64)

    def test_missing_kid(self):
        header = {"alg": "HS256", "url": "https://acme/new-account"}
        header_b64 = _b64(json.dumps(header).encode())
        eab = {"protected": header_b64, "payload": _b64(b"{}"), "signature": _b64(b"\x00")}
        with pytest.raises(AcmeProblem, match="missing 'kid'"):
            validate_eab_jws(eab, {}, _b64(b"key"))

    @patch("acmeeh.logging.security_events.jws_signature_failed")
    def test_payload_mismatch(self, mock_se):
        key = _generate_ec_key()
        jwk = _ec_jwk(key)
        different_jwk = {"kty": "EC", "crv": "P-256", "x": "different", "y": "different"}
        hmac_key = b"supersecrethmackey1234567890abcde"
        hmac_key_b64 = _b64(hmac_key)
        # Build EAB with different_jwk as payload but pass jwk as outer
        eab = self._build_eab(different_jwk, hmac_key)
        with pytest.raises(AcmeProblem, match="does not match"):
            validate_eab_jws(eab, jwk, hmac_key_b64)

    @patch("acmeeh.logging.security_events.jws_signature_failed")
    def test_invalid_hmac(self, mock_se):
        key = _generate_ec_key()
        jwk = _ec_jwk(key)
        hmac_key = b"supersecrethmackey1234567890abcde"
        wrong_key = b"wrongkeywrongkeywrongkeywrongkey1"
        eab = self._build_eab(jwk, hmac_key)
        with pytest.raises(AcmeProblem, match="HMAC signature verification failed"):
            validate_eab_jws(eab, jwk, _b64(wrong_key))

    def test_missing_required_fields(self):
        with pytest.raises(AcmeProblem, match="missing required fields"):
            validate_eab_jws({"protected": "", "payload": "", "signature": ""}, {}, "")

    @staticmethod
    def _sign(header, payload_b64, hmac_key):
        header_b64 = _b64(json.dumps(header).encode())
        sig = hmac.new(hmac_key, f"{header_b64}.{payload_b64}".encode("ascii"), "sha256").digest()
        return {"protected": header_b64, "payload": payload_b64, "signature": _b64(sig)}

    @patch("acmeeh.logging.security_events.jws_signature_failed")
    def test_empty_payload_is_refused_even_with_a_valid_hmac(self, mock_se):
        """BUG-003: an HMAC over ``protected.`` alone does not bind the account key."""
        jwk = _ec_jwk(_generate_ec_key())
        key = b"supersecrethmackey1234567890abcde"
        eab = self._sign({"alg": "HS256", "kid": "k", "url": "https://acme/new-account"}, "", key)
        with pytest.raises(AcmeProblem, match="payload.*required"):
            validate_eab_jws(eab, jwk, _b64(key), "https://acme/new-account")

    def test_inner_nonce_is_refused(self):
        jwk = _ec_jwk(_generate_ec_key())
        key = b"supersecrethmackey1234567890abcde"
        header = {"alg": "HS256", "kid": "k", "url": "u", "nonce": "abc"}
        eab = self._sign(header, _b64(json.dumps(jwk).encode()), key)
        with pytest.raises(AcmeProblem, match="must not contain 'nonce'"):
            validate_eab_jws(eab, jwk, _b64(key))

    @patch("acmeeh.logging.security_events.jws_signature_failed")
    def test_inner_url_must_match_the_request_url(self, mock_se):
        jwk = _ec_jwk(_generate_ec_key())
        key = b"supersecrethmackey1234567890abcde"
        header = {"alg": "HS256", "kid": "k", "url": "https://acme/other"}
        eab = self._sign(header, _b64(json.dumps(jwk).encode()), key)
        with pytest.raises(AcmeProblem, match="does not match the request URL"):
            validate_eab_jws(eab, jwk, _b64(key), "https://acme/new-account")
        # the check is skipped when no URL is supplied
        assert validate_eab_jws(eab, jwk, _b64(key)) == "k"
        assert validate_eab_jws(eab, jwk, _b64(key), "https://acme/other") == "k"


# ---------------------------------------------------------------------------
# TestKeyAuthorization
# ---------------------------------------------------------------------------


class TestKeyAuthorization:
    def test_format(self):
        key = _generate_ec_key()
        jwk = _ec_jwk(key)
        token = "testtoken123"
        ka = key_authorization(token, jwk)
        thumbprint = compute_thumbprint(jwk)
        assert ka == f"{token}.{thumbprint}"


class TestOkpJwk:
    """OKP (RFC 8037) JWKs: only Ed25519, with a 32-byte public key."""

    class _Settings:
        min_rsa_key_size = 2048
        max_rsa_key_size = 8192
        allowed_ec_curves = ("P-256",)

    @staticmethod
    def _ed25519_x() -> str:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519

        raw = (
            ed25519.Ed25519PrivateKey.generate()
            .public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        )
        return _b64(raw)

    def test_valid_ed25519_key_is_accepted(self):
        jwk = {"kty": "OKP", "crv": "Ed25519", "x": self._ed25519_x()}
        validate_key_policy(jwk, self._Settings())
        assert jwk_to_public_key(jwk) is not None

    @pytest.mark.parametrize("crv", ["Ed448", "X25519", None, 1])
    def test_unsupported_curve_rejected_on_conversion(self, crv):
        with pytest.raises(AcmeProblem, match="Unsupported OKP curve"):
            jwk_to_public_key({"kty": "OKP", "crv": crv, "x": _b64(b"\x01" * 32)})

    @pytest.mark.parametrize(
        "jwk",
        [
            {"kty": "OKP", "crv": "Ed25519"},
            {"kty": "OKP", "crv": "Ed25519", "x": _b64(b"\x01" * 31)},
        ],
    )
    def test_invalid_key_rejected_on_conversion(self, jwk):
        with pytest.raises(AcmeProblem, match="Invalid OKP JWK"):
            jwk_to_public_key(jwk)

    def test_wrong_key_length_rejected_by_policy(self):
        jwk = {"kty": "OKP", "crv": "Ed25519", "x": _b64(b"\x01" * 31)}
        with pytest.raises(AcmeProblem, match="exactly 32 bytes"):
            validate_key_policy(jwk, self._Settings())

    def test_curve_not_allowed_by_policy(self):
        jwk = {"kty": "OKP", "crv": "Ed448", "x": _b64(b"\x01" * 57)}
        with pytest.raises(AcmeProblem, match="not allowed"):
            validate_key_policy(jwk, self._Settings())


@pytest.mark.parametrize("value", [None, 123, b"abc"])
def test_b64url_decode_rejects_non_string(value):
    with pytest.raises(ValueError, match="must be a string"):
        _b64url_decode(value)

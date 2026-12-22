"""JWS parsing, verification, and JWK utilities (RFC 7515 / 7517 / 7638).

Uses the ``cryptography`` library directly -- no josepy dependency.
All functions raise :class:`~acmeeh.app.errors.AcmeProblem` on failure
so they integrate cleanly with the Flask error-handling pipeline.

Security note:
    This module handles raw cryptographic operations.  Changes should
    be reviewed carefully for timing-safe comparisons, algorithm
    confusion attacks, and key-policy enforcement.
"""

from __future__ import annotations

import base64
import hashlib
import hmac as _hmac
import json
import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils

from acmeeh.app.errors import (
    BAD_NONCE,
    BAD_PUBLIC_KEY,
    BAD_SIGNATURE_ALGORITHM,
    MALFORMED,
    UNAUTHORIZED,
    AcmeProblem,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

log = logging.getLogger(__name__)

# --- Constants -----------------------------------------------------------

_MIN_RSA_EXPONENT = 65537
"""Minimum acceptable RSA public exponent (RFC 8555)."""

_EC_SIG_COMPONENT_MULTIPLIER = 2
"""EC signatures consist of two equal-length components (r || s)."""


# --- Base64url helpers (RFC 7515 S2) -------------------------------------


_B64URL_ALPHABET = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
)


def _b64url_decode(s: str) -> bytes:
    """Decode a strict base64url string (RFC 7515 §2, RFC 8555 §6.1).

    Only the URL-safe alphabet is accepted and trailing ``=`` padding is
    refused: RFC 8555 §6.1 requires the server to reject padded or
    non-URL-safe encodings of binary fields.

    Parameters
    ----------
    s:
        Base64url-encoded string without padding.

    Returns
    -------
    bytes
        Decoded bytes.

    Raises
    ------
    ValueError
        If ``s`` is not a string, contains padding or characters outside
        the base64url alphabet, or has an impossible length.

    """
    if not isinstance(s, str):
        msg = "base64url value must be a string"
        raise ValueError(msg)  # noqa: TRY004
    if not _B64URL_ALPHABET.issuperset(s):
        msg = "value is not unpadded base64url (RFC 8555 §6.1)"
        raise ValueError(msg)
    if len(s) % 4 == 1:  # noqa: PLR2004
        msg = "invalid base64url length"
        raise ValueError(msg)
    return _b64url_decode_lenient(s)


def _b64url_decode_lenient(s: str) -> bytes:
    """Decode base64url, tolerating padding and the standard alphabet.

    Used for JWK members, which are also re-read from accounts stored before
    strict decoding (refusing them would lock those accounts out), and for
    operator-supplied secrets such as EAB HMAC keys.
    """
    s = s.replace("-", "+").replace("_", "/").rstrip("=")
    remainder = len(s) % 4  # noqa: PLR2004
    if remainder:
        s += "=" * (4 - remainder)  # noqa: PLR2004
    return base64.b64decode(s)


def _b64url_encode(b: bytes) -> str:
    """Encode bytes to base64url without padding.

    Parameters
    ----------
    b:
        Raw bytes to encode.

    Returns
    -------
    str
        Base64url-encoded string.

    """
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


# --- Algorithm dispatch --------------------------------------------------

# Maps JWA algorithm name to (hash, key_type)
_RSA_ALGORITHMS: dict[str, hashes.HashAlgorithm] = {
    "RS256": hashes.SHA256(),
    "RS384": hashes.SHA384(),
    "RS512": hashes.SHA512(),
}

_EC_ALGORITHMS: dict[str, tuple[hashes.HashAlgorithm, str, int]] = {
    "ES256": (hashes.SHA256(), "P-256", 32),
    "ES384": (hashes.SHA384(), "P-384", 48),
    "ES512": (hashes.SHA512(), "P-521", 66),
}

# RFC 8037: EdDSA over an OKP key (only Ed25519 is supported)
_EDDSA_ALGORITHM = "EdDSA"
_OKP_CURVES = frozenset({"Ed25519"})
_OKP_KEY_BYTES = {"Ed25519": 32}

# Canonical JWK curve names to cryptography curve classes
_EC_CURVES: dict[str, type[ec.EllipticCurve]] = {
    "P-256": ec.SECP256R1,
    "P-384": ec.SECP384R1,
    "P-521": ec.SECP521R1,
}


# --- JWSObject dataclass ------------------------------------------------


@dataclass(frozen=True)
class JWSObject:
    """Parsed JWS Flattened JSON Serialization.

    Attributes
    ----------
    protected_header:
        Decoded protected header dictionary.
    protected_b64:
        Base64url-encoded protected header string.
    payload:
        Decoded JSON payload (``None`` for POST-as-GET).
    payload_b64:
        Base64url-encoded payload string.
    signature:
        Raw signature bytes.
    signature_b64:
        Base64url-encoded signature string.

    """

    protected_header: dict[str, Any]
    protected_b64: str
    payload: Any  # noqa: ANN401
    payload_b64: str
    signature: bytes
    signature_b64: str

    @property
    def algorithm(self) -> str:
        """Return the ``alg`` value from the protected header."""
        return self.protected_header.get("alg", "")

    @property
    def nonce(self) -> str | None:
        """Return the ``nonce`` value from the protected header."""
        return self.protected_header.get("nonce")

    @property
    def url(self) -> str | None:
        """Return the ``url`` value from the protected header."""
        return self.protected_header.get("url")

    @property
    def kid(self) -> str | None:
        """Return the ``kid`` value from the protected header."""
        return self.protected_header.get("kid")

    @property
    def jwk(self) -> dict[str, Any] | None:
        """Return the ``jwk`` value from the protected header."""
        return self.protected_header.get("jwk")

    @property
    def is_post_as_get(self) -> bool:
        """Return ``True`` when the payload is empty (POST-as-GET per RFC 8555 S6.3)."""
        return self.payload_b64 == ""


# --- JWS parsing ---------------------------------------------------------


def _any_string(value: Any, predicate: Callable[[str], bool]) -> bool:  # noqa: ANN401
    """Whether ``predicate`` holds for any string (key or value) of a decoded JSON value.

    Iterative, so a deeply nested document cannot exhaust the stack.
    """
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if predicate(item):
                return True
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return False


def contains_nul(value: Any) -> bool:  # noqa: ANN401
    """Whether a decoded JSON value holds a NUL character in any string (key or value).

    No ACME member may contain one, and PostgreSQL text cannot store it: a NUL that reached
    a query would fail there instead of being refused as malformed.
    """
    return _any_string(value, lambda s: "\x00" in s)


def _not_storable(text: str) -> bool:
    """NUL, or a lone UTF-16 surrogate (JSON ``"\\ud800"``) that has no UTF-8 encoding."""
    if "\x00" in text:
        return True
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def contains_invalid_text(value: Any) -> bool:  # noqa: ANN401
    """Whether a decoded JSON value holds a string PostgreSQL text cannot store.

    That is a NUL character or an unpaired surrogate, which ``json.loads`` accepts from a
    ``\\uXXXX`` escape: either would fail in the query (HTTP 500) instead of being refused.
    """
    return _any_string(value, _not_storable)


def parse_jws(body: bytes) -> JWSObject:
    """Parse a JWS Flattened JSON Serialization from a request body.

    Parameters
    ----------
    body:
        Raw bytes of the HTTP request body.

    Returns
    -------
    JWSObject
        The parsed JWS components.

    Raises
    ------
    AcmeProblem
        ``MALFORMED`` if the body is not valid JWS JSON.

    """
    try:
        outer = json.loads(body)
    except (ValueError, RecursionError) as exc:
        # JSONDecodeError and UnicodeDecodeError are ValueErrors; the others are
        # absurdly deep nesting and integers beyond the interpreter's digit limit.
        msg = f"Request body is not valid JSON: {exc}"
        raise AcmeProblem(MALFORMED, msg) from exc

    if not isinstance(outer, dict):
        raise AcmeProblem(MALFORMED, "JWS must be a JSON object")

    for field in ("protected", "payload", "signature"):
        if field not in outer:
            msg = f"JWS missing required field '{field}'"
            raise AcmeProblem(MALFORMED, msg)

    # RFC 8555 §6.2: JWS Flattened Serialization must contain exactly
    # "protected", "payload", and "signature" — reject unexpected fields.
    _allowed_fields = {"protected", "payload", "signature"}
    extra = set(outer) - _allowed_fields
    if extra:
        msg = f"JWS contains unexpected fields: {', '.join(sorted(extra))}"
        raise AcmeProblem(MALFORMED, msg)

    protected_b64: str = outer["protected"]
    payload_b64: str = outer["payload"]
    signature_b64: str = outer["signature"]

    # Decode protected header
    try:
        protected_bytes = _b64url_decode(protected_b64)
        protected_header: dict[str, Any] = json.loads(protected_bytes)
    except AcmeProblem:
        raise
    except Exception as exc:  # noqa: BLE001
        msg = f"Cannot decode JWS protected header: {exc}"
        raise AcmeProblem(MALFORMED, msg) from exc

    if not isinstance(protected_header, dict):
        raise AcmeProblem(
            MALFORMED,
            "JWS protected header must be a JSON object",
        )
    if contains_invalid_text(protected_header):
        raise AcmeProblem(
            MALFORMED,
            "JWS protected header must not contain NUL characters or unpaired surrogates",
        )

    # Decode payload (may be empty for POST-as-GET)
    payload: Any = None  # noqa: ANN401
    if payload_b64:
        try:
            payload_bytes = _b64url_decode(payload_b64)
            payload = json.loads(payload_bytes)
        except AcmeProblem:
            raise
        except Exception as exc:  # noqa: BLE001
            msg = f"Cannot decode JWS payload: {exc}"
            raise AcmeProblem(MALFORMED, msg) from exc
        if contains_invalid_text(payload):
            raise AcmeProblem(
                MALFORMED,
                "JWS payload must not contain NUL characters or unpaired surrogates",
            )

    # Decode signature
    try:
        signature = _b64url_decode(signature_b64)
    except AcmeProblem:
        raise
    except Exception as exc:  # noqa: BLE001
        msg = f"Cannot decode JWS signature: {exc}"
        raise AcmeProblem(MALFORMED, msg) from exc

    return JWSObject(
        protected_header=protected_header,
        protected_b64=protected_b64,
        payload=payload,
        payload_b64=payload_b64,
        signature=signature,
        signature_b64=signature_b64,
    )


# --- Protected header validation -----------------------------------------


def validate_protected_header(  # noqa: PLR0913
    header: dict[str, Any],
    *,
    require_nonce: bool = True,  # noqa: FBT001, FBT002
    require_kid: bool = False,  # noqa: FBT001, FBT002
    require_jwk: bool = False,  # noqa: FBT001, FBT002
    request_url: str | None = None,
    allowed_algorithms: Sequence[str] | None = None,
) -> None:
    """Enforce RFC 8555 S6.2 constraints on the protected header.

    Parameters
    ----------
    header:
        The decoded protected header dictionary.
    require_nonce:
        Whether to require a ``nonce`` field.
    require_kid:
        Whether to require a ``kid`` field.
    require_jwk:
        Whether to require a ``jwk`` field.
    request_url:
        If given, verify the ``url`` field matches.
    allowed_algorithms:
        If given, restrict ``alg`` to this set.

    Raises
    ------
    AcmeProblem
        With appropriate error type on any violation.

    """
    _check_algorithm(header, allowed_algorithms)
    _check_unsupported_extensions(header)
    _check_nonce(header, require_nonce=require_nonce)
    _check_url(header, request_url)
    _check_kid_jwk(
        header,
        require_kid=require_kid,
        require_jwk=require_jwk,
    )


def _check_unsupported_extensions(header: dict[str, Any]) -> None:
    """Reject JWS extensions this server does not implement (RFC 7515 §4.1.11, RFC 7797)."""
    if "crit" in header:
        raise AcmeProblem(MALFORMED, "JWS 'crit' header is not supported")
    if "b64" in header:
        raise AcmeProblem(MALFORMED, "JWS 'b64' (unencoded payload) is not supported")


def _check_algorithm(
    header: dict[str, Any],
    allowed_algorithms: Sequence[str] | None,
) -> None:
    """Validate the ``alg`` field in the protected header.

    Parameters
    ----------
    header:
        Decoded protected header.
    allowed_algorithms:
        Permitted algorithm names, or ``None`` for any known algorithm.

    Raises
    ------
    AcmeProblem
        On missing or unsupported algorithm.

    """
    alg = header.get("alg")
    if not alg:
        raise AcmeProblem(
            MALFORMED,
            "JWS protected header missing 'alg'",
        )

    all_known = set(_RSA_ALGORITHMS) | set(_EC_ALGORITHMS) | {_EDDSA_ALGORITHM}
    # RFC 8555 §6.2: the problem lists the algorithms the server *accepts*
    accepted = (
        sorted(set(allowed_algorithms) & all_known) if allowed_algorithms else sorted(all_known)
    )
    if not isinstance(alg, str) or alg not in all_known:
        msg = f"Unsupported algorithm '{alg}'; supported: {accepted}"
        raise AcmeProblem(BAD_SIGNATURE_ALGORITHM, msg, extra={"algorithms": accepted})

    if allowed_algorithms and alg not in allowed_algorithms:
        msg = f"Algorithm '{alg}' not allowed by server policy; allowed: {accepted}"
        raise AcmeProblem(BAD_SIGNATURE_ALGORITHM, msg, extra={"algorithms": accepted})


def _check_nonce(
    header: dict[str, Any],
    *,
    require_nonce: bool,  # noqa: FBT001
) -> None:
    """Validate the ``nonce`` field in the protected header.

    Parameters
    ----------
    header:
        Decoded protected header.
    require_nonce:
        Whether a ``nonce`` field is required.

    Raises
    ------
    AcmeProblem
        If nonce is required but missing.

    """
    if require_nonce and "nonce" not in header:
        raise AcmeProblem(
            BAD_NONCE,
            "JWS protected header missing 'nonce'",
        )
    if "nonce" in header and not isinstance(header["nonce"], str):
        raise AcmeProblem(BAD_NONCE, "JWS 'nonce' must be a string")


def _check_url(
    header: dict[str, Any],
    request_url: str | None,
) -> None:
    """Validate the ``url`` field in the protected header.

    Parameters
    ----------
    header:
        Decoded protected header.
    request_url:
        Expected URL to match, or ``None`` to skip matching.

    Raises
    ------
    AcmeProblem
        If URL is missing or does not match.

    """
    if "url" not in header:
        raise AcmeProblem(
            MALFORMED,
            "JWS protected header missing 'url'",
        )

    if request_url is not None and header["url"] != request_url:
        # RFC 8555 §6.4: a "url" that is not the request URL is rejected as unauthorized
        msg = f"JWS 'url' mismatch: header has '{header['url']}', expected '{request_url}'"
        raise AcmeProblem(UNAUTHORIZED, msg, status=403)


def _check_kid_jwk(
    header: dict[str, Any],
    *,
    require_kid: bool,  # noqa: FBT001
    require_jwk: bool,  # noqa: FBT001
) -> None:
    """Validate ``kid``/``jwk`` mutual exclusion per RFC 8555 S6.2.

    Parameters
    ----------
    header:
        Decoded protected header.
    require_kid:
        Whether ``kid`` is required.
    require_jwk:
        Whether ``jwk`` is required.

    Raises
    ------
    AcmeProblem
        On mutual exclusion violation or missing field.

    """
    has_kid = "kid" in header
    has_jwk = "jwk" in header

    if has_kid and has_jwk:
        raise AcmeProblem(
            MALFORMED,
            "JWS protected header must not contain both 'kid' and 'jwk'",
        )

    if has_kid and not isinstance(header["kid"], str):
        raise AcmeProblem(MALFORMED, "JWS 'kid' must be a string (the account URL)")

    if require_kid and not has_kid:
        raise AcmeProblem(
            MALFORMED,
            "JWS protected header missing 'kid'",
        )

    if require_jwk and not has_jwk:
        raise AcmeProblem(
            MALFORMED,
            "JWS protected header missing 'jwk'",
        )

    if not has_kid and not has_jwk:
        raise AcmeProblem(
            MALFORMED,
            "JWS protected header must contain either 'kid' or 'jwk'",
        )


# --- JWK to public key conversion ----------------------------------------


def jwk_to_public_key(
    jwk_dict: dict[str, Any],
) -> rsa.RSAPublicKey | ec.EllipticCurvePublicKey | ed25519.Ed25519PublicKey:
    """Convert a JWK dictionary to a ``cryptography`` public key.

    Support RSA and EC key types.

    Parameters
    ----------
    jwk_dict:
        The JWK dictionary with ``kty`` and key-type-specific fields.

    Raises
    ------
    AcmeProblem
        ``BAD_PUBLIC_KEY`` if the JWK is malformed or unsupported.

    Returns
    -------
    rsa.RSAPublicKey | ec.EllipticCurvePublicKey | ed25519.Ed25519PublicKey
        The deserialized public key object.

    """
    _require_jwk_object(jwk_dict)
    kty = jwk_dict.get("kty")

    if kty == "RSA":
        return _jwk_to_rsa(jwk_dict)

    if kty == "EC":
        return _jwk_to_ec(jwk_dict)

    if kty == "OKP":
        return _jwk_to_okp(jwk_dict)

    msg = f"Unsupported key type '{kty}'"
    raise AcmeProblem(BAD_PUBLIC_KEY, msg)


def _jwk_to_rsa(jwk_dict: dict[str, Any]) -> rsa.RSAPublicKey:
    """Decode an RSA JWK to a public key.

    Parameters
    ----------
    jwk_dict:
        JWK dictionary with ``n`` and ``e`` fields.

    Returns
    -------
    rsa.RSAPublicKey
        The RSA public key.

    Raises
    ------
    AcmeProblem
        On invalid RSA parameters.

    """
    try:
        n = int.from_bytes(_b64url_decode_lenient(jwk_dict["n"]), "big")  # noqa: N806
        e = int.from_bytes(_b64url_decode_lenient(jwk_dict["e"]), "big")
        return rsa.RSAPublicNumbers(e, n).public_key()
    except AcmeProblem:
        raise
    except Exception as exc:  # noqa: BLE001
        msg = f"Invalid RSA JWK: {exc}"
        raise AcmeProblem(BAD_PUBLIC_KEY, msg) from exc


def _jwk_to_okp(jwk_dict: dict[str, Any]) -> ed25519.Ed25519PublicKey:
    """Decode an OKP (RFC 8037) JWK to an Ed25519 public key."""
    crv = jwk_dict.get("crv")
    if not isinstance(crv, str) or crv not in _OKP_CURVES:
        msg = f"Unsupported OKP curve '{crv}'; supported: {sorted(_OKP_CURVES)}"
        raise AcmeProblem(BAD_PUBLIC_KEY, msg)
    try:
        return ed25519.Ed25519PublicKey.from_public_bytes(
            _b64url_decode_lenient(jwk_dict["x"]),
        )
    except Exception as exc:  # noqa: BLE001
        msg = f"Invalid OKP JWK: {exc}"
        raise AcmeProblem(BAD_PUBLIC_KEY, msg) from exc


def _jwk_to_ec(
    jwk_dict: dict[str, Any],
) -> ec.EllipticCurvePublicKey:
    """Decode an EC JWK to a public key.

    Parameters
    ----------
    jwk_dict:
        JWK dictionary with ``crv``, ``x``, and ``y`` fields.

    Returns
    -------
    ec.EllipticCurvePublicKey
        The EC public key.

    Raises
    ------
    AcmeProblem
        On invalid EC parameters or unsupported curve.

    """
    crv = jwk_dict.get("crv")
    # A list or an object is not hashable: check the type before the lookup
    curve_cls = _EC_CURVES.get(crv) if isinstance(crv, str) else None
    if curve_cls is None:
        msg = f"Unsupported EC curve '{crv}'; supported: {sorted(_EC_CURVES)}"
        raise AcmeProblem(BAD_PUBLIC_KEY, msg)
    try:
        x = int.from_bytes(_b64url_decode_lenient(jwk_dict["x"]), "big")
        y = int.from_bytes(_b64url_decode_lenient(jwk_dict["y"]), "big")
        return ec.EllipticCurvePublicNumbers(
            x,
            y,
            curve_cls(),
        ).public_key()
    except AcmeProblem:
        raise
    except Exception as exc:  # noqa: BLE001
        msg = f"Invalid EC JWK: {exc}"
        raise AcmeProblem(BAD_PUBLIC_KEY, msg) from exc


# --- Key policy validation ------------------------------------------------


# Members that carry private (or symmetric) key material (RFC 7518 s6.2.2, s6.3.2, s6.4).
_JWK_PRIVATE_MEMBERS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})
_EC_COORDINATE_BYTES = {"P-256": 32, "P-384": 48, "P-521": 66}


def _require_jwk_object(jwk_dict: Any) -> None:  # noqa: ANN401
    if not isinstance(jwk_dict, dict):
        raise AcmeProblem(BAD_PUBLIC_KEY, "The JWK must be a JSON object")


def _jwk_member_bytes(jwk_dict: dict[str, Any], name: str) -> bytes:
    """Decode a mandatory base64url JWK member, rejecting anything but a string."""
    value = jwk_dict.get(name)
    if not isinstance(value, str) or not value:
        raise AcmeProblem(BAD_PUBLIC_KEY, f"JWK member '{name}' must be a non-empty string")
    try:
        data = _b64url_decode_lenient(value)
    except ValueError as exc:
        raise AcmeProblem(BAD_PUBLIC_KEY, f"JWK member '{name}' is not valid base64url") from exc
    if not data:
        raise AcmeProblem(BAD_PUBLIC_KEY, f"JWK member '{name}' is empty")
    return data


def check_jwk_shape(jwk_dict: Any) -> None:  # noqa: ANN401
    """Reject JWKs that are not a canonical public key.

    * No private or symmetric members: they would be stored and re-served
      (admin API) as is.
    * Integers use the minimal big-endian encoding (RFC 7518 s6.3.1) and EC
      coordinates have the curve's fixed length (s6.2.1.2): otherwise the same
      key has several spellings, each with its own RFC 7638 thumbprint, which
      defeats the one-account-per-key rule and the key-size policy.
    """
    _require_jwk_object(jwk_dict)
    private = sorted(_JWK_PRIVATE_MEMBERS & jwk_dict.keys())
    if private:
        raise AcmeProblem(
            BAD_PUBLIC_KEY,
            f"The JWK must not contain private key material ({', '.join(private)})",
        )
    kty = jwk_dict.get("kty")
    if kty == "RSA":
        for name in ("n", "e"):
            if _jwk_member_bytes(jwk_dict, name)[0] == 0:
                raise AcmeProblem(
                    BAD_PUBLIC_KEY,
                    f"JWK member '{name}' must not have leading zero bytes",
                )
    elif kty == "OKP":
        expected = _OKP_KEY_BYTES.get(str(jwk_dict.get("crv")))
        if expected is not None and len(_jwk_member_bytes(jwk_dict, "x")) != expected:
            raise AcmeProblem(
                BAD_PUBLIC_KEY,
                f"JWK member 'x' must be exactly {expected} bytes for {jwk_dict['crv']}",
            )
    elif kty == "EC":
        expected = _EC_COORDINATE_BYTES.get(str(jwk_dict.get("crv")))
        if expected is None:
            return  # unknown curve: refused by the curve policy / key conversion
        for name in ("x", "y"):
            if len(_jwk_member_bytes(jwk_dict, name)) != expected:
                raise AcmeProblem(
                    BAD_PUBLIC_KEY,
                    f"JWK member '{name}' must be exactly {expected} bytes for {jwk_dict['crv']}",
                )


def validate_key_policy(
    jwk_dict: dict[str, Any],
    security_settings: Any,  # noqa: ANN401
) -> None:
    """Enforce server key-policy constraints (RSA size, EC curves).

    Parameters
    ----------
    jwk_dict:
        The JWK dictionary from the request.
    security_settings:
        :class:`~acmeeh.config.settings.SecuritySettings` instance.

    Raises
    ------
    AcmeProblem
        ``BAD_PUBLIC_KEY`` on policy violation.

    """
    check_jwk_shape(jwk_dict)
    kty = jwk_dict.get("kty")

    if kty == "RSA":
        _validate_rsa_policy(jwk_dict, security_settings)
    elif kty == "EC":
        _validate_ec_policy(jwk_dict, security_settings)
    elif kty == "OKP" and jwk_dict.get("crv") not in _OKP_CURVES:
        msg = f"OKP curve '{jwk_dict.get('crv')}' not allowed; allowed: {sorted(_OKP_CURVES)}"
        raise AcmeProblem(BAD_PUBLIC_KEY, msg)


def _validate_rsa_policy(
    jwk_dict: dict[str, Any],
    security_settings: Any,  # noqa: ANN401
) -> None:
    """Enforce RSA key size and exponent constraints.

    Parameters
    ----------
    jwk_dict:
        JWK dictionary with ``n`` and ``e`` fields.
    security_settings:
        Server security configuration.

    Raises
    ------
    AcmeProblem
        On policy violation.

    """
    n_bytes = _b64url_decode_lenient(jwk_dict.get("n", ""))
    key_bits = int.from_bytes(n_bytes, "big").bit_length()
    min_bits: int = security_settings.min_rsa_key_size
    if key_bits < min_bits:
        msg = f"RSA key size {key_bits} bits is below minimum {min_bits}"
        raise AcmeProblem(BAD_PUBLIC_KEY, msg)
    max_bits: int = security_settings.max_rsa_key_size
    if key_bits > max_bits:
        msg = f"RSA key size {key_bits} bits exceeds maximum {max_bits}"
        raise AcmeProblem(BAD_PUBLIC_KEY, msg)
    # Validate RSA public exponent (must be odd and >= 65537)
    e_bytes = _b64url_decode_lenient(jwk_dict.get("e", ""))
    e_val = int.from_bytes(e_bytes, "big") if e_bytes else 0
    if e_val < _MIN_RSA_EXPONENT or e_val % 2 == 0:  # noqa: PLR2004
        msg = (
            f"RSA public exponent {e_val} is not acceptable; must be odd and >= {_MIN_RSA_EXPONENT}"
        )
        raise AcmeProblem(BAD_PUBLIC_KEY, msg)


def _validate_ec_policy(
    jwk_dict: dict[str, Any],
    security_settings: Any,  # noqa: ANN401
) -> None:
    """Enforce EC curve restrictions.

    Parameters
    ----------
    jwk_dict:
        JWK dictionary with ``crv`` field.
    security_settings:
        Server security configuration.

    Raises
    ------
    AcmeProblem
        On policy violation.

    """
    crv = jwk_dict.get("crv", "")
    if crv not in security_settings.allowed_ec_curves:
        msg = f"EC curve '{crv}' not allowed; allowed: {list(security_settings.allowed_ec_curves)}"
        raise AcmeProblem(BAD_PUBLIC_KEY, msg)


# --- Signature verification -----------------------------------------------


def verify_signature(
    jws: JWSObject,
    public_key: rsa.RSAPublicKey | ec.EllipticCurvePublicKey | ed25519.Ed25519PublicKey,
) -> None:
    """Verify the JWS signature against the given public key.

    Verify ``ASCII(protected) || '.' || ASCII(payload)`` against
    the decoded signature using the algorithm from the protected header.

    Parameters
    ----------
    jws:
        The parsed JWS object.
    public_key:
        The public key to verify against.

    Raises
    ------
    AcmeProblem
        ``UNAUTHORIZED`` if the signature is invalid.
        ``BAD_SIGNATURE_ALGORITHM`` on algorithm mismatch.

    """
    alg = jws.algorithm
    signing_input = f"{jws.protected_b64}.{jws.payload_b64}".encode("ascii")

    try:
        if alg in _RSA_ALGORITHMS:
            _verify_rsa(alg, public_key, jws.signature, signing_input)
        elif alg in _EC_ALGORITHMS:
            _verify_ec(alg, public_key, jws.signature, signing_input)
        elif alg == _EDDSA_ALGORITHM:
            if not isinstance(public_key, ed25519.Ed25519PublicKey):
                msg = "Algorithm 'EdDSA' requires an Ed25519 (OKP) key"
                raise AcmeProblem(BAD_SIGNATURE_ALGORITHM, msg)  # noqa: TRY301
            public_key.verify(jws.signature, signing_input)
        else:
            msg = f"Unsupported algorithm '{alg}'"
            raise AcmeProblem(BAD_SIGNATURE_ALGORITHM, msg)
    except InvalidSignature:
        from acmeeh.logging import security_events  # noqa: PLC0415

        security_events.jws_signature_failed(
            "",
            "",
            "JWS signature verification failed",
        )
        msg = "JWS signature verification failed"
        raise AcmeProblem(UNAUTHORIZED, msg) from None


def _verify_rsa(
    alg: str,
    public_key: rsa.RSAPublicKey | ec.EllipticCurvePublicKey | ed25519.Ed25519PublicKey,
    signature: bytes,
    signing_input: bytes,
) -> None:
    """Verify an RSA JWS signature.

    Parameters
    ----------
    alg:
        The JWA algorithm name (e.g. ``RS256``).
    public_key:
        The public key to verify against.
    signature:
        Raw signature bytes.
    signing_input:
        The signing input (``protected.payload``).

    Raises
    ------
    AcmeProblem
        If the key is not RSA.

    """
    if not isinstance(public_key, rsa.RSAPublicKey):
        msg = f"Algorithm '{alg}' requires an RSA key"
        raise AcmeProblem(BAD_SIGNATURE_ALGORITHM, msg)
    hash_alg = _RSA_ALGORITHMS[alg]
    public_key.verify(
        signature,
        signing_input,
        padding.PKCS1v15(),
        hash_alg,
    )


def _verify_ec(  # noqa: PLR0913
    alg: str,
    public_key: rsa.RSAPublicKey | ec.EllipticCurvePublicKey | ed25519.Ed25519PublicKey,
    signature: bytes,
    signing_input: bytes,
) -> None:
    """Verify an EC JWS signature.

    Parameters
    ----------
    alg:
        The JWA algorithm name (e.g. ``ES256``).
    public_key:
        The public key to verify against.
    signature:
        Raw signature bytes (r || s concatenation).
    signing_input:
        The signing input (``protected.payload``).

    Raises
    ------
    AcmeProblem
        If the key is not EC or the curve does not match.

    """
    if not isinstance(public_key, ec.EllipticCurvePublicKey):
        msg = f"Algorithm '{alg}' requires an EC key"
        raise AcmeProblem(BAD_SIGNATURE_ALGORITHM, msg)
    hash_alg, expected_curve, component_len = _EC_ALGORITHMS[alg]

    # Verify curve matches algorithm
    actual_curve = public_key.curve.name
    expected_curve_cls = _EC_CURVES[expected_curve]
    if not isinstance(public_key.curve, expected_curve_cls):
        msg = f"Algorithm '{alg}' requires curve {expected_curve}, but key uses {actual_curve}"
        raise AcmeProblem(BAD_SIGNATURE_ALGORITHM, msg)

    # JWS EC signatures are raw r||s (not DER), convert to DER
    if len(signature) != _EC_SIG_COMPONENT_MULTIPLIER * component_len:
        raise AcmeProblem(
            UNAUTHORIZED,
            "EC signature has incorrect length",
        )
    r = int.from_bytes(signature[:component_len], "big")
    s = int.from_bytes(signature[component_len:], "big")
    der_sig = utils.encode_dss_signature(r, s)

    public_key.verify(
        der_sig,
        signing_input,
        ec.ECDSA(hash_alg),
    )


# --- JWK thumbprint (RFC 7638) -------------------------------------------


def compute_thumbprint(jwk_dict: dict[str, Any]) -> str:
    """Compute the RFC 7638 JWK Thumbprint using SHA-256.

    Construct the canonical JSON representation with required members
    in lexicographic order, then return the base64url-encoded SHA-256
    hash.

    Parameters
    ----------
    jwk_dict:
        The JWK dictionary.

    Returns
    -------
    str
        Base64url-encoded thumbprint.

    """
    _require_jwk_object(jwk_dict)
    kty = jwk_dict.get("kty")

    try:
        if kty == "RSA":
            canonical = {
                "e": jwk_dict["e"],
                "kty": "RSA",
                "n": jwk_dict["n"],
            }
        elif kty == "EC":
            canonical = {
                "crv": jwk_dict["crv"],
                "kty": "EC",
                "x": jwk_dict["x"],
                "y": jwk_dict["y"],
            }
        elif kty == "OKP":
            # RFC 8037 §2: required members crv, kty, x
            canonical = {
                "crv": jwk_dict["crv"],
                "kty": "OKP",
                "x": jwk_dict["x"],
            }
        else:
            canonical = {}
    except KeyError as exc:
        msg = f"JWK is missing the required member {exc}"
        raise AcmeProblem(BAD_PUBLIC_KEY, msg) from exc
    if not canonical:
        msg = f"Cannot compute thumbprint for kty '{kty}'"
        raise AcmeProblem(BAD_PUBLIC_KEY, msg)

    # RFC 7638 requires members in lexicographic order, no whitespace
    canonical_json = json.dumps(
        canonical,
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(  # noqa: S324
        canonical_json.encode("ascii"),
    ).digest()
    return _b64url_encode(digest)


# --- EAB inner JWS validation (RFC 8555 S7.3.4) --------------------------


class EabSignatureError(AcmeProblem):
    """A well-formed EAB whose HMAC does not match the credential's key."""


def validate_eab_jws(
    eab_jws: dict[str, Any],
    outer_jwk: dict[str, Any],
    hmac_key_b64: str,
    expected_url: str | None = None,
) -> str:
    """Validate an externalAccountBinding inner JWS.

    The inner JWS must:
    - Use ``alg=HS256`` in the protected header
    - Include ``kid`` (the EAB key identifier)
    - Include ``url`` matching the newAccount URL
    - Have the outer account JWK as its payload
    - Have a valid HMAC-SHA256 signature

    Parameters
    ----------
    eab_jws:
        The parsed inner JWS dict (protected, payload, signature).
    outer_jwk:
        The outer JWS's account JWK -- must match the inner payload.
    hmac_key_b64:
        Base64url-encoded HMAC key from the EAB credential.
    expected_url:
        The newAccount URL the inner ``url`` must equal (``None`` skips the check).

    Returns
    -------
    str
        The EAB ``kid`` from the inner protected header.

    Raises
    ------
    AcmeProblem
        On any validation failure.

    """
    inner_protected_b64 = eab_jws.get("protected", "")
    inner_payload_b64 = eab_jws.get("payload", "")
    inner_sig_b64 = eab_jws.get("signature", "")

    if not all(isinstance(v, str) for v in (inner_protected_b64, inner_payload_b64, inner_sig_b64)):
        raise AcmeProblem(MALFORMED, "EAB inner JWS members must be strings")
    if not inner_protected_b64 or not inner_sig_b64:
        raise AcmeProblem(
            MALFORMED,
            "EAB inner JWS missing required fields",
        )

    try:
        inner_header: dict[str, Any] = json.loads(
            _b64url_decode(inner_protected_b64),
        )
    except AcmeProblem:
        raise
    except Exception as exc:  # noqa: BLE001
        msg = f"Cannot decode EAB inner protected header: {exc}"
        raise AcmeProblem(MALFORMED, msg) from exc

    if not isinstance(inner_header, dict):
        raise AcmeProblem(MALFORMED, "EAB inner JWS protected header must be an object")

    # Verify algorithm is HS256
    if inner_header.get("alg") != "HS256":
        msg = f"EAB inner JWS must use HS256, got '{inner_header.get('alg')}'"
        raise AcmeProblem(MALFORMED, msg)

    # Extract kid
    eab_kid: str | None = inner_header.get("kid")
    if not eab_kid:
        raise AcmeProblem(
            MALFORMED,
            "EAB inner JWS missing 'kid'",
        )

    if "nonce" in inner_header:
        raise AcmeProblem(MALFORMED, "EAB inner JWS must not contain 'nonce'")
    if expected_url is not None and inner_header.get("url") != expected_url:
        raise AcmeProblem(
            MALFORMED,
            f"EAB inner JWS 'url' does not match the request URL ({expected_url})",
        )

    # The payload must be present and be the outer JWK: it is what binds the
    # credential to this account key (constant-time comparison)
    if not inner_payload_b64:
        raise AcmeProblem(MALFORMED, "EAB inner JWS payload (the account JWK) is required")
    if inner_payload_b64:
        try:
            inner_payload = json.loads(
                _b64url_decode(inner_payload_b64),
            )
        except AcmeProblem:
            raise
        except Exception as exc:  # noqa: BLE001
            msg = f"Cannot decode EAB payload: {exc}"
            raise AcmeProblem(MALFORMED, msg) from exc

        outer_canonical = json.dumps(
            outer_jwk,
            sort_keys=True,
            separators=(",", ":"),
        )
        inner_canonical = json.dumps(
            inner_payload,
            sort_keys=True,
            separators=(",", ":"),
        )
        if not _hmac.compare_digest(
            outer_canonical.encode(),
            inner_canonical.encode(),
        ):
            raise AcmeProblem(
                MALFORMED,
                "EAB inner JWS payload does not match the outer account JWK",
            )

    # Verify HMAC-SHA256 signature (constant-time comparison)
    hmac_key = _b64url_decode_lenient(hmac_key_b64)
    signing_input = f"{inner_protected_b64}.{inner_payload_b64}".encode("ascii")
    expected_sig = _hmac.new(
        hmac_key,
        signing_input,
        "sha256",
    ).digest()

    try:
        actual_sig = _b64url_decode(inner_sig_b64)
    except AcmeProblem:
        raise
    except Exception as exc:  # noqa: BLE001
        msg = f"Cannot decode EAB signature: {exc}"
        raise AcmeProblem(MALFORMED, msg) from exc

    if not _hmac.compare_digest(expected_sig, actual_sig):
        from acmeeh.logging import security_events  # noqa: PLC0415

        security_events.jws_signature_failed(
            "",
            "",
            f"EAB HMAC verification failed for kid={eab_kid}",
        )
        msg = "EAB HMAC signature verification failed"
        raise EabSignatureError(UNAUTHORIZED, msg)

    return eab_kid


# --- Key authorization (RFC 8555 S8.1) ------------------------------------


def key_authorization(token: str, jwk_dict: dict[str, Any]) -> str:
    """Compute the key authorization string: ``token.thumbprint``.

    Use by all ACME challenge types.

    Parameters
    ----------
    token:
        The challenge token.
    jwk_dict:
        The account's JWK dictionary.

    Returns
    -------
    str
        The key authorization string.

    """
    thumbprint = compute_thumbprint(jwk_dict)
    return f"{token}.{thumbprint}"

"""The default JWS algorithm policy must accept what current ACME clients send.

lego >= 5.9 generates P-384 account keys by default, so it signs with ES384.  A default
that only allowed ES256/RS256 made such clients fail at registration with
``badSignatureAlgorithm``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from acmeeh.app.errors import AcmeProblem
from acmeeh.config.settings import build_settings
from acmeeh.core.jws import _EC_ALGORITHMS, _RSA_ALGORITHMS, _check_algorithm

SCHEMA_PATH = (
    Path(__file__).resolve().parent.parent.parent / "src" / "acmeeh" / "config" / "schema.json"
)

# RFC 8555 §6.2: ES256 is mandatory to implement and EdDSA is recommended
EXPECTED_DEFAULT = ("ES256", "ES384", "RS256", "EdDSA")


def _security_defaults():
    data = {
        "server": {"external_url": "https://acme.example.com"},
        "database": {"database": "acmeeh", "user": "acmeeh"},
    }
    return build_settings(data).security


def test_default_allows_es384():
    assert _security_defaults().allowed_algorithms == EXPECTED_DEFAULT


def test_schema_default_matches_settings_default():
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    schema_default = schema["properties"]["security"]["properties"]["allowed_algorithms"]["default"]
    assert tuple(schema_default) == _security_defaults().allowed_algorithms


@pytest.mark.parametrize("alg", EXPECTED_DEFAULT)
def test_default_algorithm_passes_header_check(alg):
    _check_algorithm({"alg": alg}, _security_defaults().allowed_algorithms)


@pytest.mark.parametrize("alg", ["ES512", "RS384", "RS512"])
def test_algorithms_outside_default_are_still_rejected(alg):
    with pytest.raises(AcmeProblem, match="not allowed by server policy"):
        _check_algorithm({"alg": alg}, _security_defaults().allowed_algorithms)


def test_every_default_ec_algorithm_has_its_curve_allowed():
    """An ES* account key is rejected unless its curve is in allowed_ec_curves too."""
    security = _security_defaults()
    for alg in security.allowed_algorithms:
        if alg in _EC_ALGORITHMS:
            _hash, curve, _size = _EC_ALGORITHMS[alg]
            assert curve in security.allowed_ec_curves, f"{alg} needs curve {curve}"
        else:
            assert alg in _RSA_ALGORITHMS or alg == "EdDSA"

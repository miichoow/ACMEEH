"""The CA test signing refuses the certificates that an order would refuse."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, sentinel

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from tests.ca.certs import issue_for

from acmeeh.ca.base import CAError, IssuedCertificate
from acmeeh.ca.probe import sign_probe_certificate


def _probe(answer):
    backend = MagicMock()
    backend.sign.side_effect = lambda csr, **_: answer(csr)
    return sign_probe_certificate(backend, sentinel.profile)


def test_the_requested_certificate_is_accepted():
    assert _probe(issue_for).serial_number == "abc"


@pytest.mark.parametrize(
    ("wrong", "message"),
    [
        ({"key": ec.generate_private_key(ec.SECP256R1()).public_key()}, "different public key"),
        ({"name": "other.example"}, "SANs differ"),
        ({"not_before": datetime.now(UTC) - timedelta(days=9)}, "expired"),
        ({"not_before": datetime.now(UTC) + timedelta(days=9)}, "not yet valid"),
    ],
)
def test_another_certificate_is_a_failure(wrong, message):
    with pytest.raises(CAError, match=message):
        _probe(lambda csr: issue_for(csr, **wrong))


def test_an_unreadable_certificate_is_a_failure():
    now = datetime.now(UTC)
    with pytest.raises(CAError, match="unparseable"):
        _probe(lambda csr: IssuedCertificate("junk", now, now, "1", "ff"))


def test_the_failure_names_the_certificate_to_revoke():
    with pytest.raises(CAError, match="serial number abc"):
        _probe(lambda csr: issue_for(csr, name="other.example"))

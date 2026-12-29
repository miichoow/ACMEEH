"""GET /certificates/{serial}/pem."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

CHAIN = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"


@pytest.mark.parametrize("role", ["admin", "auditor"])
def test_download_the_chain(api, role):
    api.certificates.find_by_serial.return_value = SimpleNamespace(pem_chain=CHAIN)
    resp = api.get("/certificates/0abc/pem", role=role)
    assert resp.status_code == 200
    assert resp.mimetype == "application/pem-certificate-chain"
    assert resp.get_data(as_text=True) == CHAIN
    api.certificates.find_by_serial.assert_called_once_with("0abc")


def test_unknown_serial(api):
    api.certificates.find_by_serial.return_value = None
    assert api.get("/certificates/0abc/pem").status_code == 404


def test_a_token_is_required(api):
    assert api.get("/certificates/0abc/pem", role=None).status_code == 401

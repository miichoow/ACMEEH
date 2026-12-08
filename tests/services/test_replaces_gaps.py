"""Edge cases of ARI certID resolution and of the replaced-certificate lookup at issuance."""

from __future__ import annotations

import base64
import logging
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from acmeeh.services.certificate import CertificateService
from acmeeh.services.renewal_info import find_cert_by_cert_id, serial_from_cert_id


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class TestSerialFromCertId:
    def test_serial_part_with_impossible_base64_length(self):
        # 5 base64url characters cannot encode whole octets: decoding fails.
        assert serial_from_cert_id(f"{_b64(b'aki')}.ABCDE") is None

    def test_empty_serial_part(self):
        assert serial_from_cert_id(f"{_b64(b'aki')}.") is None

    def test_rfc9773_serial_with_leading_zero_octet(self):
        assert serial_from_cert_id(f"{_b64(b'aki')}.{_b64(bytes([0x00, 0x8A, 0x01]))}") == "8a01"


class TestFindCertByCertIdFallback:
    def test_verbatim_lookup_when_parsed_serial_is_unknown(self):
        cert = object()
        cert_id = _b64(b"aki.0102")  # pre-RFC draft form, parses to serial "0102"
        repo = MagicMock()
        repo.find_by_serial.side_effect = lambda s: cert if s == cert_id else None

        assert find_cert_by_cert_id(repo, cert_id) is cert
        assert [c.args[0] for c in repo.find_by_serial.call_args_list] == ["0102", cert_id]

    def test_unparseable_cert_id_is_looked_up_verbatim(self):
        repo = MagicMock()
        repo.find_by_serial.return_value = None
        cert_id = _b64(b"no-dot-here")  # decodes, but not to "AKI.serial"

        assert find_cert_by_cert_id(repo, cert_id) is None
        repo.find_by_serial.assert_called_once_with(cert_id)


class TestReplacedCertificatePem:
    def _call(self, repo, order):
        return CertificateService._replaced_certificate_pem(SimpleNamespace(_certs=repo), order)

    def _order(self, replaces="AABB", account_id=None):
        return SimpleNamespace(id=uuid4(), account_id=account_id or uuid4(), replaces=replaces)

    def test_not_a_renewal(self):
        repo = MagicMock()
        assert self._call(repo, self._order(replaces=None)) is None
        repo.find_by_serial.assert_not_called()

    def test_lookup_failure_does_not_block_issuance(self, caplog):
        repo = MagicMock()
        repo.find_by_serial.side_effect = RuntimeError("db down")

        with caplog.at_level(logging.WARNING, logger="acmeeh.services.certificate"):
            assert self._call(repo, self._order()) is None
        assert "Could not look up certificate replaced by order" in caplog.text

    def test_certificate_of_another_account_is_ignored(self):
        repo = MagicMock()
        repo.find_by_serial.return_value = SimpleNamespace(account_id=uuid4(), pem_chain="PEM")
        assert self._call(repo, self._order()) is None

    @pytest.mark.parametrize("found", [True, False])
    def test_own_certificate_pem_is_returned(self, found):
        order = self._order()
        repo = MagicMock()
        repo.find_by_serial.return_value = (
            SimpleNamespace(account_id=order.account_id, pem_chain="PEM") if found else None
        )
        assert self._call(repo, order) == ("PEM" if found else None)

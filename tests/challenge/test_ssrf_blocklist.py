"""SSRF block list: IPv4-mapped IPv6 and unspecified addresses must not slip through."""

from __future__ import annotations

import ipaddress
import socket
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from acmeeh.challenge.base import ChallengeError, address_is_blocked
from acmeeh.challenge.http01 import Http01Validator
from acmeeh.challenge.tls_alpn01 import _pick_allowed_address
from acmeeh.config.settings import DEFAULT_BLOCKED_NETWORKS

DEFAULT_NETS = [ipaddress.ip_network(cidr) for cidr in DEFAULT_BLOCKED_NETWORKS]


def _addrinfo(*addresses: str) -> list[tuple]:
    out = []
    for address in addresses:
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        out.append((family, socket.SOCK_STREAM, 6, "", (address, 80)))
    return out


class TestAddressIsBlocked:
    @pytest.mark.parametrize(
        "address",
        [
            "127.0.0.1",
            "::1",
            "169.254.169.254",
            "fe80::1",
            "0.0.0.0",  # noqa: S104
            "::",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:0.0.0.0",
        ],
    )
    def test_default_list_blocks(self, address):
        assert address_is_blocked(ipaddress.ip_address(address), DEFAULT_NETS)

    @pytest.mark.parametrize("address", ["203.0.113.10", "2001:db8::1", "::ffff:203.0.113.10"])
    def test_default_list_allows_public(self, address):
        assert not address_is_blocked(ipaddress.ip_address(address), DEFAULT_NETS)

    def test_mapped_address_checked_against_custom_ipv4_network(self):
        nets = [ipaddress.ip_network("10.0.0.0/8")]
        assert address_is_blocked(ipaddress.ip_address("::ffff:10.1.2.3"), nets)

    def test_empty_list_blocks_nothing(self):
        assert not address_is_blocked(ipaddress.ip_address("::ffff:127.0.0.1"), [])


class TestHttp01MappedAddress:
    @patch("acmeeh.challenge.http01.key_authorization", return_value="tok.thumb")
    @patch("acmeeh.challenge.http01.socket.getaddrinfo")
    @pytest.mark.parametrize("address", ["::ffff:127.0.0.1", "0.0.0.0", "::"])  # noqa: S104
    def test_aaaa_to_loopback_is_refused(self, mock_getaddrinfo, _mock_keyauthz, address):
        mock_getaddrinfo.return_value = _addrinfo(address)
        settings = SimpleNamespace(
            port=80,
            timeout_seconds=10,
            blocked_networks=DEFAULT_BLOCKED_NETWORKS,
            max_response_bytes=1048576,
        )
        with pytest.raises(ChallengeError, match="blocked networks") as exc_info:
            Http01Validator(settings=settings).validate(
                token="tok",
                jwk={"kty": "EC", "crv": "P-256"},
                identifier_type="dns",
                identifier_value="rebind.example.com",
            )
        assert exc_info.value.retryable is False


class TestTlsAlpn01MappedAddress:
    @pytest.mark.parametrize("address", ["::ffff:127.0.0.1", "::ffff:169.254.169.254", "::"])
    def test_mapped_loopback_is_refused(self, address):
        with (
            patch(
                "acmeeh.challenge.tls_alpn01.socket.getaddrinfo",
                return_value=_addrinfo(address),
            ),
            pytest.raises(ChallengeError, match="blocked networks"),
        ):
            _pick_allowed_address("rebind.example.com", 443, DEFAULT_BLOCKED_NETWORKS)

    def test_public_address_is_kept_next_to_a_mapped_one(self):
        with patch(
            "acmeeh.challenge.tls_alpn01.socket.getaddrinfo",
            return_value=_addrinfo("::ffff:127.0.0.1", "203.0.113.10"),
        ):
            assert (
                _pick_allowed_address("mixed.example.com", 443, DEFAULT_BLOCKED_NETWORKS)
                == "203.0.113.10"
            )

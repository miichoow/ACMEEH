"""HTTP-01 SSRF hardening: redirect re-checks and connections pinned to the validated IP."""

from __future__ import annotations

import socket
import urllib.request
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from acmeeh.challenge.base import ChallengeError
from acmeeh.challenge.http01 import Http01Validator, _make_pinned_connection_classes

KEY_AUTHZ = "tok.thumb"
PUBLIC_IP = "203.0.113.7"


def _addrinfo(ip):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 80))]


@pytest.fixture()
def opener_handlers():
    """Run a successful validation with a blocklist and return the opener handlers."""
    settings = SimpleNamespace(
        port=80,
        timeout_seconds=5,
        blocked_networks=("169.254.0.0/16",),
        max_response_bytes=1024,
    )
    resp = MagicMock(status=200)
    resp.read.return_value = KEY_AUTHZ.encode()
    with (
        patch("acmeeh.challenge.http01.key_authorization", return_value=KEY_AUTHZ),
        patch("acmeeh.challenge.http01.socket.getaddrinfo", return_value=_addrinfo(PUBLIC_IP)),
        patch("acmeeh.challenge.http01.urllib.request.build_opener") as build_opener,
    ):
        build_opener.return_value.open.return_value = resp
        Http01Validator(settings=settings).validate(
            token="tok", jwk={}, identifier_type="dns", identifier_value="example.com"
        )
        yield build_opener.call_args.args


class TestRedirectChecks:
    def _redirect(self, handler, url):
        req = urllib.request.Request("http://example.com/.well-known/acme-challenge/tok")
        return handler.redirect_request(req, None, 302, "Found", {}, url)

    @pytest.mark.parametrize("url", ["ftp://example.org/x", "file:///etc/passwd"])
    def test_unsupported_scheme(self, opener_handlers, url):
        with pytest.raises(ChallengeError, match="unsupported scheme") as exc_info:
            self._redirect(opener_handlers[0], url)
        assert exc_info.value.retryable is False

    def test_redirect_without_host(self, opener_handlers):
        with pytest.raises(ChallengeError, match="has no host"):
            self._redirect(opener_handlers[0], "http:///path")

    @pytest.mark.parametrize(
        ("url", "port"),
        [("https://other.example/x", 443), ("http://other.example:80/x", 80)],
    )
    def test_allowed_redirect_is_followed(self, opener_handlers, url, port):
        with patch(
            "acmeeh.challenge.http01.socket.getaddrinfo", return_value=_addrinfo(PUBLIC_IP)
        ) as gai:
            new_req = self._redirect(opener_handlers[0], url)
        assert gai.call_args.args[:2] == ("other.example", port)
        assert new_req.full_url == url

    @pytest.mark.parametrize("url", ["http://other.example:8080/x", "https://other.example:8443/x"])
    def test_redirect_to_non_standard_port_is_refused(self, opener_handlers, url):
        with pytest.raises(ChallengeError, match="port .* is not allowed") as exc_info:
            self._redirect(opener_handlers[0], url)
        assert exc_info.value.retryable is False

    def test_pinned_handlers_open_with_pinned_classes(self, opener_handlers):
        _, http_handler, https_handler = opener_handlers
        with (
            patch.object(type(http_handler), "do_open", return_value="h") as http_open,
            patch.object(type(https_handler), "do_open", return_value="s") as https_open,
        ):
            assert http_handler.http_open("req") == "h"
            assert https_handler.https_open("req") == "s"
        assert http_open.call_args.args[0].__name__ == "_PinnedHTTPConnection"
        assert https_open.call_args.args[0].__name__ == "_PinnedHTTPSConnection"


class TestPinnedConnections:
    @pytest.fixture()
    def classes(self):
        return _make_pinned_connection_classes({"pinned.example": PUBLIC_IP})

    def test_http_connects_to_pinned_ip(self, classes):
        http_cls, _ = classes
        conn = http_cls("pinned.example", 8080, timeout=3)
        with patch("acmeeh.challenge.http01.socket.create_connection") as create:
            conn.connect()
        create.assert_called_once_with((PUBLIC_IP, 8080), 3, None)
        assert conn.sock is create.return_value

    def test_http_through_tunnel(self, classes):
        http_cls, _ = classes
        conn = http_cls("pinned.example", 80)
        conn.set_tunnel("target.example", 443)
        with (
            patch("acmeeh.challenge.http01.socket.create_connection"),
            patch.object(http_cls, "_tunnel") as tunnel,
        ):
            conn.connect()
        tunnel.assert_called_once()

    def test_http_unpinned_host_resolves_normally(self, classes):
        http_cls, _ = classes
        conn = http_cls("other.example", 80)
        with patch("http.client.HTTPConnection.connect") as base_connect:
            conn.connect()
        base_connect.assert_called_once()

    def test_https_wraps_pinned_socket_with_sni(self, classes):
        _, https_cls = classes
        context = MagicMock()
        conn = https_cls("pinned.example", 443, timeout=3, context=context)
        with patch("acmeeh.challenge.http01.socket.create_connection") as create:
            conn.connect()
        create.assert_called_once_with((PUBLIC_IP, 443), 3, None)
        context.wrap_socket.assert_called_once_with(
            create.return_value, server_hostname="pinned.example"
        )
        assert conn.sock is context.wrap_socket.return_value

    def test_https_through_tunnel(self, classes):
        _, https_cls = classes
        conn = https_cls("pinned.example", 443, context=MagicMock())
        conn.set_tunnel("target.example", 443)
        with (
            patch("acmeeh.challenge.http01.socket.create_connection"),
            patch.object(https_cls, "_tunnel") as tunnel,
        ):
            conn.connect()
        tunnel.assert_called_once()

    def test_https_unpinned_host_resolves_normally(self, classes):
        _, https_cls = classes
        conn = https_cls("other.example", 443, context=MagicMock())
        with patch("http.client.HTTPSConnection.connect") as base_connect:
            conn.connect()
        base_connect.assert_called_once()

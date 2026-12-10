"""Shared DNS helpers: resolver syntax, resolver construction, authoritative lookup."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import dns.exception
import dns.flags
import dns.nameserver
import pytest

from acmeeh.challenge.dnsutil import (
    authoritative_nameserver_ips,
    build_resolver,
    parse_nameserver,
    validate_nameserver_spec,
)


class TestParseNameserver:
    def test_plain_address(self):
        assert parse_nameserver("192.0.2.53") == "192.0.2.53"
        assert parse_nameserver("2001:db8::1") == "2001:db8::1"

    def test_address_with_port(self):
        ns = parse_nameserver("192.0.2.53:5353")
        assert isinstance(ns, dns.nameserver.Do53Nameserver)
        assert (ns.answer_nameserver(), ns.answer_port()) == ("192.0.2.53", 5353)

    def test_bracketed_ipv6(self):
        ns = parse_nameserver("[::1]:5353")
        assert (ns.answer_nameserver(), ns.answer_port()) == ("::1", 5353)
        assert parse_nameserver("[2001:db8::1]") == "2001:db8::1"

    def test_whitespace_is_ignored(self):
        assert parse_nameserver("  192.0.2.1 ") == "192.0.2.1"

    @pytest.mark.parametrize(
        "spec",
        ["", "dns.example.com", "192.0.2.1:abc", "192.0.2.1:0", "192.0.2.1:70000", "[::1", "1.2.3"],
    )
    def test_invalid_specs(self, spec):
        with pytest.raises(ValueError):
            parse_nameserver(spec)
        with pytest.raises(ValueError):
            validate_nameserver_spec(spec)

    def test_validate_accepts_valid(self):
        validate_nameserver_spec("192.0.2.1:53")


class TestBuildResolver:
    def test_configured_servers_replace_the_system_ones(self):
        resolver = build_resolver(["192.0.2.1", "192.0.2.2:5353"], timeout=7)
        assert resolver.lifetime == 7
        assert len(resolver.nameservers) == 2

    def test_system_resolver_when_nothing_configured(self):
        with patch("acmeeh.challenge.dnsutil.dns.resolver.Resolver") as cls:
            build_resolver((), timeout=3)
        cls.assert_called_once_with()

    def test_dnssec_sets_the_do_flag(self):
        resolver = build_resolver(["192.0.2.1"], timeout=3, dnssec=True)
        assert resolver.edns == 0
        assert resolver.ednsflags & dns.flags.DO

    def test_no_dnssec_by_default(self):
        assert build_resolver(["192.0.2.1"], timeout=3).edns == -1


class TestAuthoritativeNameserverIps:
    @staticmethod
    def _ns(name):
        rdata = MagicMock()
        rdata.target.to_text.return_value = name
        return rdata

    def test_collects_a_and_aaaa_through_the_given_resolver(self):
        resolver = MagicMock()
        answers = {
            ("example.com.", "NS"): [self._ns("ns1.example.com."), self._ns("ns2.example.com.")],
            ("ns1.example.com.", "A"): [MagicMock(address="192.0.2.1")],
            ("ns1.example.com.", "AAAA"): [MagicMock(address="2001:db8::1")],
            ("ns2.example.com.", "A"): [MagicMock(address="192.0.2.2")],
        }

        def resolve(name, rdtype, *args, **kwargs):
            if (str(name), rdtype) in answers:
                return answers[(str(name), rdtype)]
            raise dns.exception.DNSException("nothing")

        resolver.resolve.side_effect = resolve
        with patch("dns.resolver.zone_for_name", return_value="example.com.") as zone:
            ips = authoritative_nameserver_ips("www.example.com", resolver)

        assert ips == ["192.0.2.1", "2001:db8::1", "192.0.2.2"]
        assert zone.call_args.kwargs["resolver"] is resolver

    def test_zone_lookup_failure_propagates(self):
        with (
            patch("dns.resolver.zone_for_name", side_effect=dns.exception.Timeout()),
            pytest.raises(dns.exception.DNSException),
        ):
            authoritative_nameserver_ips("example.com", MagicMock())

    def test_unresolvable_nameservers_are_skipped(self):
        resolver = MagicMock()

        def resolve(name, rdtype, *args, **kwargs):
            if rdtype == "NS":
                return [self._ns("ns1.example.com.")]
            raise dns.exception.DNSException("no address")

        resolver.resolve.side_effect = resolve
        with patch("dns.resolver.zone_for_name", return_value="example.com."):
            assert authoritative_nameserver_ips("example.com", resolver) == []

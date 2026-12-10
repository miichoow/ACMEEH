"""Shared DNS helpers for challenge validators and CAA checking.

* :func:`parse_nameserver` / :func:`validate_nameserver_spec` — configured
  resolvers may be written ``ip``, ``ip:port`` or ``[ipv6]:port``.
* :func:`build_resolver` — a resolver pinned to the configured servers.
* :func:`authoritative_nameserver_ips` — the addresses of a zone's
  authoritative servers, looked up through the *configured* resolver.
"""

from __future__ import annotations

import ipaddress
from typing import TYPE_CHECKING

import dns.exception
import dns.flags
import dns.nameserver
import dns.resolver

if TYPE_CHECKING:
    from collections.abc import Iterable

_MAX_PORT = 65535


def validate_nameserver_spec(spec: str) -> None:
    """Raise :class:`ValueError` unless *spec* is ``ip``, ``ip:port`` or ``[ipv6]:port``."""
    parse_nameserver(spec)


def parse_nameserver(spec: str) -> str | dns.nameserver.Do53Nameserver:
    """Parse a configured resolver into something dnspython accepts.

    A plain address is returned unchanged. An ``address:port`` form — needed
    for split-horizon resolvers that do not listen on 53 — becomes a
    :class:`dns.nameserver.Do53Nameserver`, since ``Resolver.nameservers``
    itself carries no port. IPv6 addresses use the bracketed ``[::1]:5353``
    form, because a bare IPv6 address is full of colons.

    Raises
    ------
    ValueError
        If the address or the port is not valid.

    Examples
    --------
    >>> parse_nameserver("192.0.2.53")
    '192.0.2.53'
    >>> parse_nameserver("192.0.2.53:5353").port
    5353

    """
    spec = spec.strip()
    port: int | None = None

    if spec.startswith("["):
        if "]" not in spec:
            msg = f"invalid resolver address in '{spec}'"
            raise ValueError(msg)
        address, _, rest = spec.partition("]")
        address = address[1:]
        rest = rest.lstrip(":")
        if rest:
            port = _parse_port(rest, spec)
    # A bare IPv6 address has several colons; only a single one can be a
    # port separator.
    elif spec.count(":") == 1:
        address, _, rest = spec.partition(":")
        port = _parse_port(rest, spec)
    else:
        address = spec

    try:
        ipaddress.ip_address(address)
    except ValueError:
        msg = f"invalid resolver address in '{spec}'"
        raise ValueError(msg) from None

    if port is None:
        return address
    return dns.nameserver.Do53Nameserver(address, port)


def _parse_port(text: str, spec: str) -> int:
    try:
        port = int(text)
    except ValueError:
        msg = f"invalid resolver port in '{spec}'"
        raise ValueError(msg) from None
    if not 0 < port <= _MAX_PORT:
        msg = f"resolver port out of range in '{spec}'"
        raise ValueError(msg)
    return port


def build_resolver(
    nameservers: Iterable[str] = (),
    *,
    timeout: float,
    dnssec: bool = False,
) -> dns.resolver.Resolver:
    """Return a resolver using *nameservers* (the system's when empty)."""
    servers = [parse_nameserver(n) for n in nameservers]
    if servers:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = servers
    else:
        resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    if dnssec:
        resolver.use_edns(edns=0, ednsflags=dns.flags.DO)
    return resolver


def authoritative_nameserver_ips(domain: str, resolver: dns.resolver.Resolver) -> list[str]:
    """Return the addresses of the authoritative servers of *domain*'s zone.

    Every lookup goes through *resolver* (the configured one), never the
    system resolver.  Failing to find the zone or its NS set raises a
    :class:`dns.exception.DNSException`; an NS host that cannot be resolved
    is skipped.
    """
    zone = dns.resolver.zone_for_name(domain, resolver=resolver)
    ns_answer = resolver.resolve(zone, "NS")
    ips: list[str] = []
    for rdata in ns_answer:
        ns_name = rdata.target.to_text()
        for rrtype in ("A", "AAAA"):
            try:
                ips.extend(a.address for a in resolver.resolve(ns_name, rrtype))
            except dns.exception.DNSException:  # noqa: PERF203
                continue
    return ips

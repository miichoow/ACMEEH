"""CAA record validation (RFC 8659).

Checks CAA DNS records to verify that the ACME server is authorized
to issue certificates for the requested domain.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import TYPE_CHECKING

import dns.exception
import dns.name
import dns.rdatatype
import dns.resolver

from acmeeh.app.errors import CAA, DNS, AcmeProblem
from acmeeh.challenge.dnsutil import build_resolver

if TYPE_CHECKING:
    from acmeeh.config.settings import DnsSettings

log = logging.getLogger(__name__)

_CAA_CRITICAL_FLAG = 0x80
# Tags this CA understands or may safely ignore (RFC 8659 §4, RFC 9495,
# CA/Browser Forum contact properties).
_KNOWN_CAA_TAGS = frozenset(
    {"issue", "issuewild", "iodef", "issuemail", "contactemail", "contactphone"}
)
_KNOWN_PARAMETERS = frozenset({"accounturi", "validationmethods"})


def _parse_issue_value(value: str) -> tuple[str, dict[str, str]]:
    """Split an ``issue`` / ``issuewild`` value into issuer and parameters (RFC 8659 §4.2)."""
    issuer, *raw_params = (part.strip() for part in value.split(";"))
    params: dict[str, str] = {}
    for raw in raw_params:
        if not raw:
            continue
        key, _, val = raw.partition("=")
        params[key.strip().lower()] = val.strip()
    return issuer.lower(), params


def _authorizes(
    value: str,
    identities: set[str],
    account_uri: str | None,
    validation_method: str | None,
) -> bool:
    """Whether one ``issue`` value authorizes this CA for this request."""
    issuer, params = _parse_issue_value(value)
    if issuer not in identities:
        return False
    if set(params) - _KNOWN_PARAMETERS:
        return False  # a parameter we do not understand must not widen authorization
    if "accounturi" in params and (account_uri is None or params["accounturi"] != account_uri):
        return False
    if "validationmethods" in params:
        allowed = {m.strip() for m in params["validationmethods"].split(",") if m.strip()}
        if validation_method is None or validation_method not in allowed:
            return False
    return True


class CAAValidator:
    """Validates CAA records per RFC 8659.

    Includes a thread-safe TTL cache for negative results (no CAA records
    found) to avoid redundant DNS queries for multi-level subdomains.
    """

    def __init__(
        self,
        caa_identities: tuple[str, ...],
        dns_settings: DnsSettings,
        negative_cache_ttl: int = 60,
    ) -> None:
        self._identities = caa_identities
        self._dns = dns_settings
        self._negative_cache_ttl = negative_cache_ttl
        # Cache: domain -> expiry timestamp (monotonic)
        self._negative_cache: dict[str, float] = {}
        self._cache_lock = threading.Lock()

    def check(  # noqa: C901, PLR0912, PLR0913
        self,
        domain: str,
        *,
        is_wildcard: bool = False,
        account_uri: str | None = None,
        validation_method: str | None = None,
        use_cache: bool = False,
    ) -> None:
        """Check CAA records for *domain*.

        Walks up the domain tree if no CAA records are found at the
        queried name.  If CAA records exist but none authorize this
        server, raises an ``AcmeProblem``.

        Per RFC 8659 §4.2:
        - For wildcard domains (``is_wildcard=True``): check ``issuewild``
          tags first; fall back to ``issue`` if no ``issuewild`` present.
        - For non-wildcard domains: check only ``issue`` tags.

        The property value is parsed as ``issuer-domain-name *(; param=value)``
        (RFC 8659 §4.2): only the issuer part is compared with the configured
        identities.  The RFC 8657 parameters ``accounturi`` and
        ``validationmethods`` are enforced against *account_uri* and
        *validation_method*; a record whose parameters cannot be satisfied (or
        are unknown) does not authorize issuance.  A CAA record carrying the
        critical flag with an unrecognised tag forbids issuance (§4.1).

        The negative-result cache is only consulted with ``use_cache=True``:
        issuance-time checks must see the current DNS (RFC 8555 §8.3).

        Skips validation if no ``caa_identities`` are configured.
        """
        if not self._identities:
            return

        # Strip wildcard prefix for DNS lookup
        lookup_domain = domain
        if is_wildcard and lookup_domain.startswith("*."):
            lookup_domain = lookup_domain[2:]

        # Optional negative cache (never used at issuance time)
        if use_cache and self._check_negative_cache(lookup_domain):
            log.debug(
                "CAA check skipped for %s — negative cache hit",
                domain,
            )
            return

        resolver = build_resolver(self._dns.resolvers, timeout=self._dns.timeout_seconds)
        identities = {i.lower() for i in self._identities}

        # Walk up the domain tree
        labels = lookup_domain.rstrip(".").split(".")
        for i in range(len(labels)):
            name = ".".join(labels[i:])
            try:
                answer = resolver.resolve(name, "CAA")
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                continue
            except dns.exception.DNSException as exc:
                log.warning("CAA lookup failed for %s: %s", name, exc)
                # Fail closed: an unresolvable CAA lookup must not be treated
                # as "no CAA records found". RFC 8659 §4.1 requires issuance
                # to be refused if CAA records cannot be retrieved due to an
                # error, to avoid an attacker using DNS failures to bypass
                # CAA restrictions.  The failure is temporary: ask to retry.
                raise AcmeProblem(
                    DNS,
                    f"CAA lookup for {name} failed: {exc}",
                    status=503,
                    headers={"Retry-After": "30"},
                ) from exc

            # CAA records found — collect tags
            issue_values = []
            issuewild_values = []
            for rdata in answer:
                caa_tag = rdata.tag.decode("ascii", errors="replace").lower()
                caa_value = rdata.value.decode("ascii", errors="replace").strip('"')
                if (getattr(rdata, "flags", 0) & _CAA_CRITICAL_FLAG) and (
                    caa_tag not in _KNOWN_CAA_TAGS
                ):
                    raise AcmeProblem(
                        CAA,
                        f"CAA record at {name} carries the critical flag with the "
                        f"unrecognised tag '{caa_tag}'; issuance for {domain} is refused",
                        status=403,
                    )
                if caa_tag == "issue":
                    issue_values.append(caa_value)
                elif caa_tag == "issuewild":
                    issuewild_values.append(caa_value)

            if is_wildcard:
                # RFC 8659 §4.2: use issuewild if present, else fall back to issue
                check_values = issuewild_values or issue_values
            else:
                check_values = issue_values

            if not check_values:
                # RFC 8659 §4.2/§4.3: the relevant RRset holds no issue (or,
                # for a wildcard, no issuewild nor issue) property -- e.g. only
                # iodef or unknown non-critical tags.  It restricts nothing.
                log.debug(
                    "CAA RRset at %s has no issue/issuewild property for %s — issuance permitted",
                    name,
                    domain,
                )
                return

            for val in check_values:
                if _authorizes(val, identities, account_uri, validation_method):
                    log.debug(
                        "CAA check passed for %s (matched %s at %s)",
                        domain,
                        val,
                        name,
                    )
                    return

            # CAA records exist but none authorize us
            raise AcmeProblem(
                CAA,
                f"CAA records at {name} do not authorize this server "
                f"to issue certificates for {domain}. "
                f"Expected one of: {list(self._identities)}",
                status=403,
            )

        # No CAA records found anywhere — issuance is permitted
        # Cache this negative result (only used by callers that opt in)
        self._set_negative_cache(lookup_domain)
        log.debug("No CAA records found for %s — issuance permitted", domain)

    def _check_negative_cache(self, domain: str) -> bool:
        """Return True if domain is in the negative cache and not expired."""
        with self._cache_lock:
            expiry = self._negative_cache.get(domain)
            if expiry is None:
                return False
            if time.monotonic() > expiry:
                del self._negative_cache[domain]
                return False
            return True

    def _set_negative_cache(self, domain: str) -> None:
        """Store a negative result in the cache."""
        with self._cache_lock:
            self._negative_cache[domain] = time.monotonic() + self._negative_cache_ttl

    def clear_cache(self) -> None:
        """Clear the negative result cache (useful for testing)."""
        with self._cache_lock:
            self._negative_cache.clear()

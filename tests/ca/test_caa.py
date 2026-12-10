"""Tests for CAA record validation (RFC 8659)."""

from __future__ import annotations

from unittest.mock import patch

import dns.exception
import dns.resolver
import pytest

from acmeeh.app.errors import AcmeProblem
from acmeeh.ca.caa import CAAValidator
from acmeeh.config.settings import DnsSettings

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _dns_settings(**kwargs) -> DnsSettings:
    defaults = dict(resolvers=(), timeout_seconds=5, retries=1)
    defaults.update(kwargs)
    return DnsSettings(**defaults)


class FakeCAARecord:
    """Mock a single CAA rdata record with tag and value byte attributes."""

    def __init__(self, tag: str, value: str, flags: int = 0) -> None:
        self.tag = tag.encode("ascii")
        self.value = value.encode("ascii")
        self.flags = flags


def _make_answer(records: list[FakeCAARecord]):
    """Wrap a list of FakeCAARecord objects to behave like a dns.resolver answer."""
    return records


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestWildcardIssuewild:
    """Wildcard domain vs issuewild records -- passes when issuewild matches."""

    def test_wildcard_passes_with_matching_issuewild(self):
        validator = CAAValidator(("ca.example.com",), _dns_settings())
        answer = _make_answer(
            [
                FakeCAARecord("issuewild", "ca.example.com"),
            ]
        )
        with patch("dns.resolver.Resolver") as MockResolver:
            instance = MockResolver.return_value
            instance.resolve.return_value = answer
            instance.nameservers = []
            instance.lifetime = 5
            # Should not raise
            validator.check("*.example.com", is_wildcard=True)

    def test_wildcard_fails_when_issuewild_does_not_match(self):
        validator = CAAValidator(("ca.example.com",), _dns_settings())
        answer = _make_answer(
            [
                FakeCAARecord("issuewild", "other-ca.example.com"),
            ]
        )
        with patch("dns.resolver.Resolver") as MockResolver:
            instance = MockResolver.return_value
            instance.resolve.return_value = answer
            instance.nameservers = []
            instance.lifetime = 5
            with pytest.raises(AcmeProblem) as exc_info:
                validator.check("*.example.com", is_wildcard=True)
            assert exc_info.value.status == 403


class TestNonWildcardIssue:
    """Non-wildcard domain vs issue records -- passes when issue matches."""

    def test_non_wildcard_passes_with_matching_issue(self):
        validator = CAAValidator(("ca.example.com",), _dns_settings())
        answer = _make_answer(
            [
                FakeCAARecord("issue", "ca.example.com"),
            ]
        )
        with patch("dns.resolver.Resolver") as MockResolver:
            instance = MockResolver.return_value
            instance.resolve.return_value = answer
            instance.nameservers = []
            instance.lifetime = 5
            validator.check("www.example.com", is_wildcard=False)

    def test_non_wildcard_fails_when_issue_does_not_match(self):
        validator = CAAValidator(("ca.example.com",), _dns_settings())
        answer = _make_answer(
            [
                FakeCAARecord("issue", "other-ca.example.com"),
            ]
        )
        with patch("dns.resolver.Resolver") as MockResolver:
            instance = MockResolver.return_value
            instance.resolve.return_value = answer
            instance.nameservers = []
            instance.lifetime = 5
            with pytest.raises(AcmeProblem) as exc_info:
                validator.check("www.example.com", is_wildcard=False)
            assert exc_info.value.status == 403


class TestIssueFallbackForWildcard:
    """RFC 8659 fallback: issue authorizes wildcards when no issuewild present."""

    def test_wildcard_falls_back_to_issue_when_no_issuewild(self):
        validator = CAAValidator(("ca.example.com",), _dns_settings())
        answer = _make_answer(
            [
                FakeCAARecord("issue", "ca.example.com"),
            ]
        )
        with patch("dns.resolver.Resolver") as MockResolver:
            instance = MockResolver.return_value
            instance.resolve.return_value = answer
            instance.nameservers = []
            instance.lifetime = 5
            # Should not raise -- issue tag is used as fallback
            validator.check("*.example.com", is_wildcard=True)


class TestNoCAARecords:
    """No CAA records found -> issuance permitted (no error)."""

    def test_no_records_anywhere_permits_issuance(self):
        validator = CAAValidator(("ca.example.com",), _dns_settings())
        with patch("dns.resolver.Resolver") as MockResolver:
            instance = MockResolver.return_value
            instance.resolve.side_effect = dns.resolver.NoAnswer()
            instance.nameservers = []
            instance.lifetime = 5
            # Should not raise
            validator.check("www.example.com")


class TestCAARecordsUnauthorized:
    """CAA records exist but none authorize server -> raises AcmeProblem 403."""

    def test_unauthorized_raises_403(self):
        validator = CAAValidator(("ca.example.com",), _dns_settings())
        answer = _make_answer(
            [
                FakeCAARecord("issue", "only-this-ca.example.com"),
                FakeCAARecord("issue", "another-ca.example.com"),
            ]
        )
        with patch("dns.resolver.Resolver") as MockResolver:
            instance = MockResolver.return_value
            instance.resolve.return_value = answer
            instance.nameservers = []
            instance.lifetime = 5
            with pytest.raises(AcmeProblem) as exc_info:
                validator.check("www.example.com")
            assert exc_info.value.status == 403
            assert "do not authorize" in exc_info.value.detail


class TestDomainTreeWalking:
    """CAA record at parent domain is still checked."""

    def test_parent_domain_caa_is_checked(self):
        validator = CAAValidator(("ca.example.com",), _dns_settings())
        # First query (subdomain) -> NoAnswer
        # Second query (parent domain) -> has CAA records
        parent_answer = _make_answer(
            [
                FakeCAARecord("issue", "ca.example.com"),
            ]
        )

        def side_effect(name, rtype):
            if name == "sub.example.com":
                raise dns.resolver.NoAnswer()
            return parent_answer

        with patch("dns.resolver.Resolver") as MockResolver:
            instance = MockResolver.return_value
            instance.resolve.side_effect = side_effect
            instance.nameservers = []
            instance.lifetime = 5
            # Should not raise -- parent domain authorizes
            validator.check("sub.example.com")


class TestDNSErrorFailClosed:
    """Fail-closed on DNS errors (dns.exception.DNSException)."""

    def test_dns_error_fails_closed(self):
        validator = CAAValidator(("ca.example.com",), _dns_settings())
        with patch("dns.resolver.Resolver") as MockResolver:
            instance = MockResolver.return_value
            instance.resolve.side_effect = dns.exception.DNSException("timeout")
            instance.nameservers = []
            instance.lifetime = 5
            # Must raise -- an unresolvable CAA lookup must not be treated
            # as "no CAA records found" (RFC 8659 §4.1)
            with pytest.raises(AcmeProblem) as exc_info:
                validator.check("www.example.com")
            assert exc_info.value.status == 503
            assert exc_info.value.extra_headers["Retry-After"] == "30"


class TestEmptyCAAIdentities:
    """Empty caa_identities tuple -> always skip validation."""

    def test_empty_identities_skips_validation(self):
        validator = CAAValidator((), _dns_settings())
        # No DNS calls should happen at all; no mock needed
        validator.check("www.example.com")
        validator.check("*.example.com", is_wildcard=True)

    def test_empty_tuple_with_unauthorized_records_still_passes(self):
        """Even if CAA records deny us, empty identities means skip."""
        validator = CAAValidator((), _dns_settings())
        # Should not even attempt DNS resolution
        validator.check("blocked.example.com")


def _check(records, identities=("ca.example.com",), domain="www.example.com", **kwargs):
    validator = CAAValidator(identities, _dns_settings())
    with patch("dns.resolver.Resolver") as MockResolver:
        MockResolver.return_value.resolve.return_value = _make_answer(records)
        validator.check(domain, **kwargs)


class TestCriticalFlag:
    """RFC 8659 §4.1: an unrecognised critical property forbids issuance (OBS-008)."""

    def test_unknown_critical_tag_refuses_issuance(self):
        with pytest.raises(AcmeProblem) as exc_info:
            _check(
                [
                    FakeCAARecord("issue", "ca.example.com"),
                    FakeCAARecord("futuretag", "x", flags=128),
                ]
            )
        assert exc_info.value.status == 403
        assert "futuretag" in exc_info.value.detail

    def test_unknown_non_critical_tag_is_ignored(self):
        _check(
            [
                FakeCAARecord("issue", "ca.example.com"),
                FakeCAARecord("futuretag", "x", flags=0),
            ]
        )

    def test_known_critical_tags_are_understood(self):
        _check(
            [
                FakeCAARecord("issue", "ca.example.com"),
                FakeCAARecord("iodef", "mailto:sec@example.com", flags=128),
            ]
        )


class TestPropertyParameters:
    """RFC 8659 §4.2 value syntax and RFC 8657 parameters (OBS-008)."""

    def test_issuer_is_compared_without_parameters(self):
        _check([FakeCAARecord("issue", "CA.Example.com")])

    def test_matching_account_uri(self):
        _check(
            [FakeCAARecord("issue", "ca.example.com; accounturi=https://acme/acct/1")],
            account_uri="https://acme/acct/1",
        )

    def test_other_account_uri_is_refused(self):
        with pytest.raises(AcmeProblem):
            _check(
                [FakeCAARecord("issue", "ca.example.com; accounturi=https://acme/acct/1")],
                account_uri="https://acme/acct/2",
            )

    def test_account_uri_unknown_to_the_caller_is_refused(self):
        with pytest.raises(AcmeProblem):
            _check([FakeCAARecord("issue", "ca.example.com; accounturi=https://acme/acct/1")])

    def test_validation_methods(self):
        record = FakeCAARecord("issue", "ca.example.com; validationmethods=dns-01, http-01")
        _check([record], validation_method="dns-01")
        _check([record], validation_method="http-01")
        with pytest.raises(AcmeProblem):
            _check([record], validation_method="tls-alpn-01")
        with pytest.raises(AcmeProblem):
            _check([record])

    def test_both_parameters_must_match(self):
        record = FakeCAARecord(
            "issue",
            "ca.example.com; accounturi=https://acme/acct/1; validationmethods=dns-01",
        )
        _check([record], account_uri="https://acme/acct/1", validation_method="dns-01")
        with pytest.raises(AcmeProblem):
            _check([record], account_uri="https://acme/acct/1", validation_method="http-01")

    def test_unknown_parameter_never_widens_authorization(self):
        with pytest.raises(AcmeProblem):
            _check([FakeCAARecord("issue", "ca.example.com; futureparam=1")])

    def test_empty_issuer_forbids_issuance(self):
        with pytest.raises(AcmeProblem):
            _check([FakeCAARecord("issue", ";")])

    def test_another_record_can_still_authorize(self):
        _check(
            [
                FakeCAARecord("issue", "ca.example.com; accounturi=https://acme/acct/9"),
                FakeCAARecord("issue", "ca.example.com"),
            ],
            account_uri="https://acme/acct/1",
        )


class TestNegativeCache:
    """A CAA record added after a first issuance must be seen at the next one (BUG-057)."""

    def test_issuance_time_checks_bypass_the_cache(self):
        validator = CAAValidator(("ca.example.com",), _dns_settings())
        with patch("dns.resolver.Resolver") as MockResolver:
            resolver = MockResolver.return_value
            resolver.resolve.side_effect = dns.resolver.NXDOMAIN()
            validator.check("www.example.com")  # nothing published: allowed
            resolver.resolve.side_effect = None
            resolver.resolve.return_value = _make_answer(
                [FakeCAARecord("issue", "other-ca.example.com")]
            )
            with pytest.raises(AcmeProblem) as exc_info:
                validator.check("www.example.com")
        assert exc_info.value.status == 403

    def test_opt_in_cache_is_used_and_short_lived(self):
        validator = CAAValidator(("ca.example.com",), _dns_settings())
        assert validator._negative_cache_ttl == 60
        with patch("dns.resolver.Resolver") as MockResolver:
            resolver = MockResolver.return_value
            resolver.resolve.side_effect = dns.resolver.NXDOMAIN()
            validator.check("www.example.com")
            first = resolver.resolve.call_count
            validator.check("www.example.com", use_cache=True)
            assert resolver.resolve.call_count == first  # served from the cache
            validator.clear_cache()
            validator.check("www.example.com", use_cache=True)
            assert resolver.resolve.call_count > first

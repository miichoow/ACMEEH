"""Unit tests for acmeeh.services.order — Order service."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest

from acmeeh.app.errors import (
    RATE_LIMITED,
    UNSUPPORTED_IDENTIFIER,
    AcmeProblem,
)
from acmeeh.core.types import ChallengeType, IdentifierType
from acmeeh.models.order import Identifier
from acmeeh.services.order import OrderService, _normalize_idn, _parse_optional_datetime

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _policy(
    max_identifiers=100,
    max_value_length=253,
    allow_wildcards=True,
    allow_ip=True,
    forbidden_domains=(),
    allowed_domains=(),
    enforce_account_allowlist=False,
):
    return SimpleNamespace(
        max_identifiers_per_order=max_identifiers,
        max_identifier_value_length=max_value_length,
        allow_wildcards=allow_wildcards,
        allow_ip=allow_ip,
        forbidden_domains=list(forbidden_domains),
        allowed_domains=list(allowed_domains),
        enforce_account_allowlist=enforce_account_allowlist,
    )


def _order_settings(expiry=3600, authz_expiry=3600):
    return SimpleNamespace(
        expiry_seconds=expiry,
        authorization_expiry_seconds=authz_expiry,
    )


def _challenge_settings(enabled=("http-01", "dns-01", "tls-alpn-01"), auto_accept=False):
    return SimpleNamespace(enabled=list(enabled), auto_accept=auto_accept)


def _make_service(
    order_repo=None,
    authz_repo=None,
    challenge_repo=None,
    identifier_policy=None,
    order_settings=None,
    challenge_settings=None,
    db=None,
    quota_settings=None,
    **kwargs,
):
    return OrderService(
        order_repo=order_repo or MagicMock(),
        authz_repo=authz_repo or MagicMock(),
        challenge_repo=challenge_repo or MagicMock(),
        order_settings=order_settings or _order_settings(),
        challenge_settings=challenge_settings or _challenge_settings(),
        identifier_policy=identifier_policy or _policy(),
        db=db or MagicMock(),
        quota_settings=quota_settings,
        **kwargs,
    )


# ---------------------------------------------------------------------------
# Order quota: the check and the insertion share one per-account lock
# ---------------------------------------------------------------------------


class TestOrderQuotaLock:
    @staticmethod
    def _quota(**kw):
        from acmeeh.config.settings import QuotaSettings

        base = {
            "enabled": True,
            "max_orders_per_account_per_day": 5,
            "max_certificates_per_account_per_day": 0,
        }
        return QuotaSettings(**{**base, **kw})

    def test_check_and_insert_run_under_the_account_lock(self):
        from unittest.mock import patch

        from acmeeh.db.init import LOCK_SCOPE_ORDER_QUOTA

        orders = MagicMock()
        orders.count_orders_since.return_value = 0
        orders.find_pending_for_dedup.return_value = None
        events = []
        orders.count_orders_since.side_effect = lambda *a, **k: events.append("count") or 0
        orders.create.side_effect = lambda *a, **k: events.append("insert")

        class Guard:
            def __enter__(self):
                events.append("lock")

            def __exit__(self, *exc):
                events.append("unlock")

        svc = _make_service(order_repo=orders, quota_settings=self._quota())
        account_id = uuid4()
        with patch("acmeeh.services.order.account_quota_guard", return_value=Guard()) as g:
            svc.create_order(account_id, [{"type": "dns", "value": "example.com"}])
        assert g.call_args.args[1:] == (LOCK_SCOPE_ORDER_QUOTA, account_id)
        assert events[0] == "lock" and events[-1] == "unlock"
        assert events.index("count") < events.index("insert")

    @pytest.mark.parametrize(
        "quota", [None, {"enabled": False}, {"max_orders_per_account_per_day": 0}]
    )
    def test_no_lock_without_an_active_quota(self, quota):
        from unittest.mock import patch

        settings = None if quota is None else self._quota(**quota)
        svc = _make_service(quota_settings=settings)
        with patch("acmeeh.services.order.account_quota_guard") as g:
            svc.create_order(uuid4(), [{"type": "dns", "value": "example.com"}])
        g.assert_not_called()

    def test_quota_still_refuses_when_reached(self):
        orders = MagicMock()
        orders.count_orders_since.return_value = 5
        svc = _make_service(order_repo=orders, quota_settings=self._quota())
        with pytest.raises(AcmeProblem) as exc_info:
            svc.create_order(uuid4(), [{"type": "dns", "value": "example.com"}])
        assert exc_info.value.status == 429


# ---------------------------------------------------------------------------
# TestNormalizeIdn
# ---------------------------------------------------------------------------


class TestNormalizeIdn:
    def test_ascii_passthrough_lowercased(self):
        assert _normalize_idn("Example.COM") == "example.com"

    def test_idn_punycode_encoding(self):
        # "münchen.de" → "xn--mnchen-3ya.de"
        result = _normalize_idn("münchen.de")
        assert result.startswith("xn--")
        assert result.endswith(".de")

    def test_label_over_63_bytes_rejected(self):
        long_label = "a" * 64
        with pytest.raises(AcmeProblem, match="63-byte limit"):
            _normalize_idn(f"{long_label}.example.com")

    def test_wildcard_preserved(self):
        assert _normalize_idn("*.example.com") == "*.example.com"

    def test_invalid_idn_label(self):
        # Construct a string that will fail IDNA encoding
        with pytest.raises(AcmeProblem):
            _normalize_idn("xn--invalid\ud800.com")

    def test_non_canonical_a_label_rejected(self):
        """An xn-- label must encode back to itself (RFC 5891 §5.4)."""
        with (
            patch("acmeeh.services.order.idna.encode", return_value=b"xn--other"),
            pytest.raises(AcmeProblem, match="canonical A-label"),
        ):
            _normalize_idn("xn--mnchen-3ya.de")


# ---------------------------------------------------------------------------
# TestParseIdentifiers
# ---------------------------------------------------------------------------


class TestParseIdentifiers:
    @patch("acmeeh.services.order.security_events")
    def test_valid_dns(self, mock_se):
        svc = _make_service()
        result = svc._parse_identifiers([{"type": "dns", "value": "example.com"}])
        assert len(result) == 1
        assert result[0].type == IdentifierType.DNS
        assert result[0].value == "example.com"

    @patch("acmeeh.services.order.security_events")
    def test_valid_ip(self, mock_se):
        svc = _make_service()
        result = svc._parse_identifiers([{"type": "ip", "value": "192.168.1.1"}])
        assert result[0].type == IdentifierType.IP

    def test_missing_type(self):
        svc = _make_service()
        with pytest.raises(AcmeProblem, match="must have 'type' and 'value'"):
            svc._parse_identifiers([{"value": "example.com"}])

    def test_missing_value(self):
        svc = _make_service()
        with pytest.raises(AcmeProblem, match="must have 'type' and 'value'"):
            svc._parse_identifiers([{"type": "dns"}])

    def test_unsupported_type(self):
        svc = _make_service()
        with pytest.raises(AcmeProblem) as exc_info:
            svc._parse_identifiers([{"type": "foobar", "value": "x"}])
        assert exc_info.value.error_type == UNSUPPORTED_IDENTIFIER

    def test_ip_when_policy_disallows(self):
        svc = _make_service(identifier_policy=_policy(allow_ip=False))
        with pytest.raises(AcmeProblem) as exc_info:
            svc._parse_identifiers([{"type": "ip", "value": "1.2.3.4"}])
        assert exc_info.value.error_type == UNSUPPORTED_IDENTIFIER

    def test_multiple_failures_produce_subproblems(self):
        svc = _make_service()
        with pytest.raises(AcmeProblem) as exc_info:
            svc._parse_identifiers(
                [
                    {"type": "foobar", "value": "a"},
                    {"type": "foobar", "value": "b"},
                ]
            )
        assert exc_info.value.subproblems is not None
        assert len(exc_info.value.subproblems) == 2

    def test_single_failure_raises_directly(self):
        svc = _make_service()
        with pytest.raises(AcmeProblem) as exc_info:
            svc._parse_identifiers([{"type": "foobar", "value": "x"}])
        assert exc_info.value.subproblems is None

    def test_max_identifier_value_length_enforced(self):
        svc = _make_service(identifier_policy=_policy(max_value_length=10))
        with pytest.raises(AcmeProblem, match="too long"):
            svc._parse_identifiers([{"type": "dns", "value": "a" * 11}])


# ---------------------------------------------------------------------------
# TestValidateDnsIdentifier
# ---------------------------------------------------------------------------


class TestValidateDnsIdentifier:
    def test_multi_level_wildcard_rejected(self):
        svc = _make_service()
        with pytest.raises(AcmeProblem, match="Multi-level wildcard"):
            svc._validate_dns_identifier("*.*.example.com")

    @pytest.mark.parametrize(
        "name",
        [
            "a*.example.com",  # partial wildcard: not a wildcard, must not bypass allow_wildcards
            "x.*.example.com",  # '*' not leftmost
            "a_b.example.com",
            "a b.example.com",
            "a..example.com",
            "-a.example.com",
            "a-.example.com",
            "example.com.",  # trailing dot
            "a/b.example.com",
            "a@b.example.com",
            "0x7f.1",  # all-numeric last label
            "10.0.0.1",
            "*.",
            ("a" * 64) + ".example.com",
            ".".join(["a" * 60] * 5),  # > 253 characters
        ],
    )
    def test_invalid_host_names_rejected(self, name):
        svc = _make_service()
        with pytest.raises(AcmeProblem):
            svc._validate_dns_identifier(name)

    @pytest.mark.parametrize(
        "name",
        [
            "example.com",
            "*.example.com",
            "a-b.example.com",
            "xn--bcher-kva.example",
            "localhost",
            "a1.b2.c3",
        ],
    )
    def test_valid_host_names_accepted(self, name):
        _make_service()._validate_dns_identifier(name)

    def test_wildcard_when_policy_disallows(self):
        svc = _make_service(identifier_policy=_policy(allow_wildcards=False))
        with pytest.raises(AcmeProblem, match="not allowed"):
            svc._validate_dns_identifier("*.example.com")

    def test_forbidden_domain_match(self):
        svc = _make_service(
            identifier_policy=_policy(forbidden_domains=["evil.com"]),
        )
        with pytest.raises(AcmeProblem, match="forbidden"):
            svc._validate_dns_identifier("evil.com")

    def test_allowed_domains_enforcement(self):
        svc = _make_service(
            identifier_policy=_policy(allowed_domains=["corp.internal"]),
        )
        with pytest.raises(AcmeProblem, match="not in the allowed"):
            svc._validate_dns_identifier("other.com")

    def test_allowed_domains_with_wildcard_pattern(self):
        svc = _make_service(
            identifier_policy=_policy(allowed_domains=["*.corp.internal"]),
        )
        svc._validate_dns_identifier("sub.corp.internal")  # should pass
        svc._validate_dns_identifier("corp.internal")  # should pass


# ---------------------------------------------------------------------------
# TestValidateIpIdentifier
# ---------------------------------------------------------------------------


class TestValidateIpIdentifier:
    def test_valid_ipv4(self):
        svc = _make_service()
        svc._validate_ip_identifier("192.168.1.1")  # no exception

    def test_valid_ipv6(self):
        svc = _make_service()
        svc._validate_ip_identifier("::1")  # no exception

    def test_invalid_ip(self):
        svc = _make_service()
        with pytest.raises(AcmeProblem, match="Invalid IP address"):
            svc._validate_ip_identifier("not-an-ip")

    @pytest.mark.parametrize("value", ["fe80::1%eth0", "fe80::1%1", "2001:db8::1%" + "z" * 300])
    def test_zone_rejected(self, value):
        """BUG-089: a zoned IPv6 address cannot go in a certificate."""
        svc = _make_service()
        with pytest.raises(AcmeProblem, match="zone"):
            svc._validate_ip_identifier(value)


def test_canonical_ip():
    from acmeeh.services.order import canonical_ip

    assert canonical_ip("2001:0DB8:0:0::1") == "2001:db8::1"
    assert canonical_ip("10.0.0.1") == "10.0.0.1"
    assert canonical_ip("not-an-ip") is None


# ---------------------------------------------------------------------------
# TestDomainMatches
# ---------------------------------------------------------------------------


class TestDomainMatches:
    def test_exact_match(self):
        assert OrderService._domain_matches("example.com", "example.com")

    def test_wildcard_subdomain(self):
        assert OrderService._domain_matches("sub.corp.internal", "*.corp.internal")

    def test_wildcard_base(self):
        assert OrderService._domain_matches("corp.internal", "*.corp.internal")

    def test_non_match(self):
        assert not OrderService._domain_matches("other.com", "example.com")

    def test_trailing_dot(self):
        assert OrderService._domain_matches("example.com.", "example.com")

    def test_case_insensitive(self):
        assert OrderService._domain_matches("EXAMPLE.COM", "example.com")


# ---------------------------------------------------------------------------
# TestChallengeApplicable
# ---------------------------------------------------------------------------


class TestChallengeApplicable:
    def test_http01_not_for_wildcards(self):
        ident = Identifier(type=IdentifierType.DNS, value="*.example.com")
        assert not OrderService._challenge_applicable(ChallengeType.HTTP_01, ident, True)

    def test_http01_for_ip(self):
        # RFC 8738 §7: HTTP-01 validates IP identifiers
        ident = Identifier(type=IdentifierType.IP, value="1.2.3.4")
        assert OrderService._challenge_applicable(ChallengeType.HTTP_01, ident, False)

    def test_dns01_not_for_ip(self):
        ident = Identifier(type=IdentifierType.IP, value="1.2.3.4")
        assert not OrderService._challenge_applicable(ChallengeType.DNS_01, ident, False)

    def test_tls_alpn01_for_dns(self):
        ident = Identifier(type=IdentifierType.DNS, value="example.com")
        assert OrderService._challenge_applicable(ChallengeType.TLS_ALPN_01, ident, False)

    def test_tls_alpn01_for_ip(self):
        ident = Identifier(type=IdentifierType.IP, value="1.2.3.4")
        assert OrderService._challenge_applicable(ChallengeType.TLS_ALPN_01, ident, False)

    def test_http01_for_dns(self):
        ident = Identifier(type=IdentifierType.DNS, value="example.com")
        assert OrderService._challenge_applicable(ChallengeType.HTTP_01, ident, False)

    def test_dns01_for_dns(self):
        ident = Identifier(type=IdentifierType.DNS, value="example.com")
        assert OrderService._challenge_applicable(ChallengeType.DNS_01, ident, False)


# ---------------------------------------------------------------------------
# TestComputeHash
# ---------------------------------------------------------------------------


class TestComputeHash:
    def test_deterministic(self):
        ids = [
            Identifier(type=IdentifierType.DNS, value="a.com"),
            Identifier(type=IdentifierType.DNS, value="b.com"),
        ]
        assert OrderService._compute_hash(ids) == OrderService._compute_hash(ids)

    def test_order_independent(self):
        a = [
            Identifier(type=IdentifierType.DNS, value="a.com"),
            Identifier(type=IdentifierType.DNS, value="b.com"),
        ]
        b = [
            Identifier(type=IdentifierType.DNS, value="b.com"),
            Identifier(type=IdentifierType.DNS, value="a.com"),
        ]
        assert OrderService._compute_hash(a) == OrderService._compute_hash(b)


# ---------------------------------------------------------------------------
# TestCreateOrder
# ---------------------------------------------------------------------------


class TestCreateOrder:
    @patch("acmeeh.services.order.security_events")
    def test_empty_identifiers_rejected(self, mock_se):
        svc = _make_service()
        with pytest.raises(AcmeProblem, match="at least one identifier"):
            svc.create_order(uuid4(), [])

    @patch("acmeeh.services.order.security_events")
    def test_too_many_identifiers_rejected(self, mock_se):
        svc = _make_service(identifier_policy=_policy(max_identifiers=1))
        with pytest.raises(AcmeProblem, match="Too many identifiers"):
            svc.create_order(
                uuid4(),
                [
                    {"type": "dns", "value": "a.com"},
                    {"type": "dns", "value": "b.com"},
                ],
            )

    @patch("acmeeh.services.order.security_events")
    def test_quota_exceeded(self, mock_se):
        order_repo = MagicMock()
        order_repo.count_orders_since.return_value = 100
        quota = SimpleNamespace(enabled=True, max_orders_per_account_per_day=10)

        svc = _make_service(order_repo=order_repo, quota_settings=quota)
        with pytest.raises(AcmeProblem) as exc_info:
            svc.create_order(uuid4(), [{"type": "dns", "value": "a.com"}])
        assert exc_info.value.error_type == RATE_LIMITED

    @patch("acmeeh.services.order.security_events")
    def test_dedup_returns_existing(self, mock_se):
        from acmeeh.models.order import Order

        existing_order = Order(
            id=uuid4(),
            account_id=uuid4(),
            status="pending",
            identifiers=(Identifier(type=IdentifierType.DNS, value="a.com"),),
            identifiers_hash="h",
        )
        order_repo = MagicMock()
        order_repo.find_pending_for_dedup.return_value = existing_order
        order_repo.find_authorization_ids.return_value = []

        svc = _make_service(order_repo=order_repo)
        order, authz_ids = svc.create_order(uuid4(), [{"type": "dns", "value": "a.com"}])
        assert order is existing_order
        order_repo.create.assert_not_called()

    @patch("acmeeh.services.order.security_events")
    def test_dedup_skips_an_order_with_another_validity_window(self, mock_se):
        """RFC 8555 §7.4: a requested notAfter is never answered with another order's window."""
        from acmeeh.models.order import Order

        existing_order = Order(
            id=uuid4(),
            account_id=uuid4(),
            status="pending",
            identifiers=(Identifier(type=IdentifierType.DNS, value="a.com"),),
            identifiers_hash="h",
        )
        order_repo = MagicMock()
        order_repo.find_pending_for_dedup.return_value = existing_order
        order_repo.find_authorization_ids.return_value = []

        svc = _make_service(order_repo=order_repo)
        svc._validity_window_supported = True
        not_after = (datetime.now(UTC) + timedelta(days=10)).replace(microsecond=0)
        order, _ = svc.create_order(
            uuid4(), [{"type": "dns", "value": "a.com"}], not_after=not_after.isoformat()
        )
        assert order is not existing_order
        assert order.not_after == not_after
        order_repo.create.assert_called_once()


# ---------------------------------------------------------------------------
# TestGetOrder
# ---------------------------------------------------------------------------


class TestGetOrder:
    def test_ownership_check(self):
        from acmeeh.models.order import Order

        aid = uuid4()
        other_aid = uuid4()
        order = Order(
            id=uuid4(),
            account_id=aid,
            status="pending",
            identifiers=(),
            identifiers_hash="h",
        )
        repo = MagicMock()
        repo.find_by_id.return_value = order

        svc = _make_service(order_repo=repo)
        with pytest.raises(AcmeProblem, match="does not belong"):
            svc.get_order(order.id, other_aid)

    def test_not_found(self):
        repo = MagicMock()
        repo.find_by_id.return_value = None

        svc = _make_service(order_repo=repo)
        with pytest.raises(AcmeProblem, match="not found"):
            svc.get_order(uuid4(), uuid4())


# ---------------------------------------------------------------------------
# TestParseOptionalDatetime
# ---------------------------------------------------------------------------


class TestParseOptionalDatetime:
    def test_valid_iso8601(self):
        dt = _parse_optional_datetime("2025-01-15T10:30:00+00:00")
        assert dt.year == 2025
        assert dt.month == 1

    def test_invalid_format(self):
        with pytest.raises(AcmeProblem, match="Invalid date-time"):
            _parse_optional_datetime("not-a-date")

    @pytest.mark.parametrize("value", ["2027-02-30T12:00:00Z", "2027-01-31T25:00:00Z"])
    def test_rfc3339_shape_but_impossible_date(self, value):
        with pytest.raises(AcmeProblem, match="Invalid date-time"):
            _parse_optional_datetime(value)


class TestValidateProfile:
    @pytest.mark.parametrize("profile", ["", 5, ["default"]])
    def test_profile_must_be_non_empty_string(self, profile):
        with pytest.raises(AcmeProblem, match="non-empty string"):
            _make_service()._validate_profile(profile)


# ---------------------------------------------------------------------------
# TestOrderReadyWhenAuthorizationsAlreadyValid
# ---------------------------------------------------------------------------


class TestOrderReadyWhenAuthorizationsAlreadyValid:
    """An order is READY once every authorization is valid (RFC 8555 §7.1.6).

    Reusing still-valid authorizations is the renewal path: no challenge is
    left to run, so nothing else would ever move the order out of PENDING and
    finalize would fail with orderNotReady forever.
    """

    @staticmethod
    def _authz(status):
        from acmeeh.core.types import AuthorizationStatus
        from acmeeh.models.authorization import Authorization

        return Authorization(
            id=uuid4(),
            account_id=uuid4(),
            identifier_type=IdentifierType.DNS,
            identifier_value="example.com",
            status=AuthorizationStatus(status),
            wildcard=False,
        )

    def _create(self, reusable, *, auto_accept=False, identifiers=None):
        from datetime import UTC, datetime, timedelta

        from acmeeh.core.types import OrderStatus

        orders = MagicMock()
        orders.find_pending_for_dedup.return_value = None
        authz_repo = MagicMock()
        authz_repo.find_reusable.return_value = reusable
        self._last_authz_repo = authz_repo

        service = _make_service(order_repo=orders, authz_repo=authz_repo)
        now = datetime.now(UTC)
        order, _ = service._create_order_atomic(  # noqa: SLF001
            account_id=uuid4(),
            parsed=identifiers or [Identifier(type=IdentifierType.DNS, value="example.com")],
            id_hash="hash",
            expires=now + timedelta(hours=1),
            authz_expires=now + timedelta(days=30),
            nb=None,
            na=None,
            enabled_types=[ChallengeType.HTTP_01],
            auto_accept=auto_accept,
        )
        return order, orders, OrderStatus

    def test_reused_valid_authorization_makes_order_ready(self):
        order, orders, OrderStatus = self._create(self._authz("valid"))
        assert order.status == OrderStatus.READY
        orders.transition_status.assert_called_once()

    def test_wildcard_identifier_asks_for_a_wildcard_authorization(self):
        """A plain-name authorization must not satisfy *.name (RFC 8555 s7.1.3)."""
        from acmeeh.core.types import IdentifierType
        from acmeeh.models.order import Identifier

        wild = Identifier(type=IdentifierType.DNS, value="*.example.com")
        plain = Identifier(type=IdentifierType.DNS, value="example.com")
        _, orders, _ = self._create(None, identifiers=[wild, plain])
        calls = self._last_authz_repo.find_reusable.call_args_list
        assert [c.kwargs["wildcard"] for c in calls] == [True, False]
        assert [c.args[2] for c in calls] == ["example.com", "example.com"]

    @pytest.mark.parametrize(
        ("enabled", "ident", "refused"),
        [
            (("http-01",), "*.example.com", True),  # http-01 cannot validate a wildcard
            (("http-01",), "example.com", False),
            (("dns-01",), "*.example.com", False),
            (("http-01", "dns-01"), "*.example.com", False),
        ],
    )
    def test_identifier_without_applicable_challenge(self, enabled, ident, refused):
        """No challenge type can validate it: refuse at new-order instead of a dead authz."""
        from acmeeh.core.types import IdentifierType
        from acmeeh.models.order import Identifier

        svc = _make_service(challenge_settings=_challenge_settings(enabled=enabled))
        parsed = [Identifier(type=IdentifierType.DNS, value=ident)]
        enabled_types = [ChallengeType(t) for t in enabled]
        if refused:
            with pytest.raises(AcmeProblem, match="No enabled challenge type") as exc_info:
                svc._require_applicable_challenges(parsed, enabled_types)
            assert exc_info.value.error_type == UNSUPPORTED_IDENTIFIER
        else:
            svc._require_applicable_challenges(parsed, enabled_types)

    def test_ip_identifier_needs_http01_or_tls_alpn(self):
        from acmeeh.core.types import IdentifierType
        from acmeeh.models.order import Identifier

        svc = _make_service()
        ip = [Identifier(type=IdentifierType.IP, value="10.0.0.1")]
        with pytest.raises(AcmeProblem):
            svc._require_applicable_challenges(ip, [ChallengeType.DNS_01])
        svc._require_applicable_challenges(ip, [ChallengeType.TLS_ALPN_01])
        svc._require_applicable_challenges(ip, [ChallengeType.HTTP_01])

    def test_create_order_refuses_wildcard_with_http01_only(self):
        orders = MagicMock()
        svc = _make_service(
            order_repo=orders,
            challenge_settings=_challenge_settings(enabled=("http-01",)),
        )
        with pytest.raises(AcmeProblem, match="No enabled challenge type"):
            svc.create_order(uuid4(), [{"type": "dns", "value": "*.example.com"}])
        orders.create.assert_not_called()

    def test_auto_accept_needs_no_challenge(self):
        svc = _make_service(
            challenge_settings=_challenge_settings(enabled=("http-01",), auto_accept=True)
        )
        order, _ = svc.create_order(uuid4(), [{"type": "dns", "value": "*.example.com"}])
        assert order is not None

    def test_new_authorization_leaves_order_pending(self):
        order, orders, OrderStatus = self._create(None)
        assert order.status == OrderStatus.PENDING
        orders.transition_status.assert_not_called()

    def test_reused_pending_authorization_leaves_order_pending(self):
        order, _, OrderStatus = self._create(self._authz("pending"))
        assert order.status == OrderStatus.PENDING

    def test_auto_accept_still_makes_order_ready(self):
        order, _, OrderStatus = self._create(None, auto_accept=True)
        assert order.status == OrderStatus.READY

    def test_one_unvalidated_identifier_keeps_order_pending(self):
        """A multi-SAN order is only ready when every name is authorized."""
        from acmeeh.core.types import AuthorizationStatus
        from acmeeh.models.authorization import Authorization

        valid = self._authz("valid")
        pending = Authorization(
            id=uuid4(),
            account_id=valid.account_id,
            identifier_type=IdentifierType.DNS,
            identifier_value="other.example.com",
            status=AuthorizationStatus.PENDING,
            wildcard=False,
        )

        orders = MagicMock()
        orders.find_pending_for_dedup.return_value = None
        authz_repo = MagicMock()
        authz_repo.find_reusable.side_effect = [valid, pending]

        from datetime import UTC, datetime, timedelta

        from acmeeh.core.types import OrderStatus

        service = _make_service(order_repo=orders, authz_repo=authz_repo)
        now = datetime.now(UTC)
        order, _ = service._create_order_atomic(  # noqa: SLF001
            account_id=uuid4(),
            parsed=[
                Identifier(type=IdentifierType.DNS, value="example.com"),
                Identifier(type=IdentifierType.DNS, value="other.example.com"),
            ],
            id_hash="hash",
            expires=now + timedelta(hours=1),
            authz_expires=now + timedelta(days=30),
            nb=None,
            na=None,
            enabled_types=[ChallengeType.HTTP_01],
            auto_accept=False,
        )
        assert order.status == OrderStatus.PENDING

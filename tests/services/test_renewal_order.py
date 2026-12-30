"""Tests for ARI certificate renewal orders.

Covers OrderService.create_renewal_order() — looking up a certificate by
serial, verifying ownership, extracting SAN values, and delegating to
create_order() — and RenewalInfoService.should_renew().
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest

from acmeeh.app.errors import (
    ALREADY_REPLACED,
    MALFORMED,
    REJECTED_IDENTIFIER,
    UNAUTHORIZED,
    UNSUPPORTED_IDENTIFIER,
    AcmeProblem,
)
from acmeeh.config.settings import (
    AriSettings,
    BackgroundWorkerSettings,
    ChallengeSettings,
    Dns01Settings,
    Http01Settings,
    IdentifierPolicySettings,
    OrderSettings,
    TlsAlpn01Settings,
)
from acmeeh.core.types import IdentifierType, OrderStatus
from acmeeh.models.order import Order
from acmeeh.services.order import OrderService
from acmeeh.services.renewal_info import RenewalInfoService

# ---------------------------------------------------------------------------
# Stubs (same pattern as test_order_allowlist.py)
# ---------------------------------------------------------------------------


class StubOrderRepo:
    def __init__(self):
        self._orders: dict[UUID, Order] = {}
        self._authz_links: dict[UUID, list[UUID]] = {}

    def create(self, order: Order) -> Order:
        self._orders[order.id] = order
        return order

    def find_by_id(self, id_: UUID) -> Order | None:
        return self._orders.get(id_)

    def find_pending_for_dedup(self, account_id, id_hash):
        return None

    def find_authorization_ids(self, order_id):
        return self._authz_links.get(order_id, [])

    def link_authorization(self, order_id, authz_id):
        self._authz_links.setdefault(order_id, []).append(authz_id)

    def find_by_account(self, account_id):
        return [o for o in self._orders.values() if o.account_id == account_id]

    def find_active_replacing(self, replaces):
        live = (OrderStatus.PENDING, OrderStatus.READY, OrderStatus.PROCESSING, OrderStatus.VALID)
        for order in self._orders.values():
            if order.replaces == replaces and order.status in live:
                return order
        return None

    def set_replaces(self, order_id, replaces):
        order = self._orders.get(order_id)
        if order is None or order.replaces is not None:
            return None
        order = replace(order, replaces=replaces)
        self._orders[order_id] = order
        return order


class StubAuthzRepo:
    def __init__(self):
        self._authzs = {}

    def create(self, authz):
        self._authzs[authz.id] = authz
        return authz

    def find_reusable(self, account_id, id_type, id_value, *, wildcard=False):
        return None

    def find_by_order(self, order_id):
        return []


class StubChallengeRepo:
    def __init__(self):
        self._challenges = {}

    def create(self, challenge):
        self._challenges[challenge.id] = challenge
        return challenge


class StubDatabase:
    """Fake database that provides a no-op transaction context manager."""

    def transaction(self):
        return _NoOpTx()


class _NoOpTx:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


@dataclass(frozen=True)
class FakeCert:
    """Lightweight certificate stand-in for renewal tests."""

    id: UUID
    account_id: UUID
    order_id: UUID
    serial_number: str
    fingerprint: str
    pem_chain: str
    not_before_cert: datetime
    not_after_cert: datetime
    revoked_at: datetime | None = None
    san_values: list | None = None


class StubCertRepo:
    """In-memory certificate repository keyed by serial number."""

    def __init__(self):
        self._by_serial: dict[str, FakeCert] = {}

    def add(self, cert: FakeCert):
        self._by_serial[cert.serial_number] = cert

    def find_by_serial(self, serial_hex: str) -> FakeCert | None:
        return self._by_serial.get(serial_hex)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _order_settings() -> OrderSettings:
    return OrderSettings(
        expiry_seconds=604800,
        authorization_expiry_seconds=2592000,
        cleanup_interval_seconds=3600,
        stale_processing_threshold_seconds=600,
        pre_authorization_lifetime_days=30,
        retry_after_seconds=3,
    )


def _challenge_settings() -> ChallengeSettings:
    return ChallengeSettings(
        enabled=("http-01", "dns-01", "tls-alpn-01"),
        auto_accept=False,
        http01=Http01Settings(
            port=80,
            timeout_seconds=10,
            max_retries=3,
            auto_validate=True,
            blocked_networks=("127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10"),
            max_response_bytes=1048576,
        ),
        dns01=Dns01Settings(
            resolvers=(),
            timeout_seconds=30,
            propagation_wait_seconds=10,
            max_retries=5,
            auto_validate=False,
            require_dnssec=False,
            require_authoritative=False,
        ),
        tlsalpn01=TlsAlpn01Settings(
            port=443, timeout_seconds=10, max_retries=3, auto_validate=True
        ),
        background_worker=BackgroundWorkerSettings(
            enabled=False, poll_seconds=10, stale_seconds=300
        ),
        retry_after_seconds=3,
        backoff_base_seconds=5,
        backoff_max_seconds=300,
    )


def _id_policy(allow_ip: bool = False) -> IdentifierPolicySettings:
    return IdentifierPolicySettings(
        allowed_domains=(),
        forbidden_domains=(),
        allow_wildcards=True,
        allow_ip=allow_ip,
        max_identifiers_per_order=100,
        max_identifier_value_length=253,
        enforce_account_allowlist=False,
    )


def _make_service(allow_ip: bool = False) -> OrderService:
    return OrderService(
        order_repo=StubOrderRepo(),
        authz_repo=StubAuthzRepo(),
        challenge_repo=StubChallengeRepo(),
        order_settings=_order_settings(),
        challenge_settings=_challenge_settings(),
        identifier_policy=_id_policy(allow_ip=allow_ip),
        db=StubDatabase(),
    )


def _leaf_pem_with_aki(aki: bytes) -> str:
    """A real certificate whose AuthorityKeyIdentifier is *aki*."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "b.example.com")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(0xABC123)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=60))
        .add_extension(x509.AuthorityKeyIdentifier(aki, None, None), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _make_cert(
    account_id: UUID,
    serial: str = "abc123",
    san_values: list | None = None,
    pem_chain: str = "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----",
) -> FakeCert:
    now = datetime.now(UTC)
    return FakeCert(
        id=uuid4(),
        account_id=account_id,
        order_id=uuid4(),
        serial_number=serial,
        fingerprint="sha256:fake",
        pem_chain=pem_chain,
        not_before_cert=now - timedelta(days=30),
        not_after_cert=now + timedelta(days=60),
        san_values=san_values,
    )


def _ari_settings(**kwargs) -> AriSettings:
    defaults = dict(enabled=True, renewal_percentage=0.6667, path="/renewalInfo")
    defaults.update(kwargs)
    return AriSettings(**defaults)


# ---------------------------------------------------------------------------
# OrderService.create_renewal_order tests
# ---------------------------------------------------------------------------


class TestCreateRenewalOrder:
    """Tests for OrderService.create_renewal_order()."""

    def test_create_renewal_order_success(self):
        """Renewal order from a cert with san_values=['example.com'] succeeds.

        Verifies the returned order has PENDING status and the identifiers
        contain a DNS entry for 'example.com'.
        """

        account_id = uuid4()
        cert_repo = StubCertRepo()
        cert = _make_cert(account_id, serial="serial001", san_values=["example.com"])
        cert_repo.add(cert)

        svc = _make_service()
        order, authz_ids = svc.create_renewal_order(
            account_id=account_id,
            replacing_cert_id="serial001",
            cert_repo=cert_repo,
        )

        assert order.status == OrderStatus.PENDING
        assert order.replaces == "serial001"
        assert len(order.identifiers) == 1
        assert order.identifiers[0].type == IdentifierType.DNS
        assert order.identifiers[0].value == "example.com"
        assert len(authz_ids) >= 1

    def test_create_renewal_order_cert_not_found(self):
        """Renewal with a non-existent serial raises MALFORMED (404)."""

        account_id = uuid4()
        cert_repo = StubCertRepo()
        # No certificate added -- find_by_serial will return None

        svc = _make_service()
        with pytest.raises(AcmeProblem) as exc_info:
            svc.create_renewal_order(
                account_id=account_id,
                replacing_cert_id="nonexistent",
                cert_repo=cert_repo,
            )

        assert exc_info.value.error_type == MALFORMED
        assert exc_info.value.status == 404
        assert "not found" in exc_info.value.detail.lower()

    def test_create_renewal_order_wrong_account(self):
        """Renewal for a cert owned by a different account raises UNAUTHORIZED."""

        owner_id = uuid4()
        requester_id = uuid4()
        cert_repo = StubCertRepo()
        cert = _make_cert(owner_id, serial="serial002", san_values=["owned.example.com"])
        cert_repo.add(cert)

        svc = _make_service()
        with pytest.raises(AcmeProblem) as exc_info:
            svc.create_renewal_order(
                account_id=requester_id,
                replacing_cert_id="serial002",
                cert_repo=cert_repo,
            )

        assert exc_info.value.error_type == UNAUTHORIZED
        assert exc_info.value.status == 403
        assert "does not belong" in exc_info.value.detail.lower()

    def test_create_renewal_order_no_sans(self):
        """Renewal for a cert with no SAN values raises MALFORMED."""

        account_id = uuid4()
        cert_repo = StubCertRepo()
        cert = _make_cert(account_id, serial="serial003", san_values=[])
        cert_repo.add(cert)

        svc = _make_service()
        with pytest.raises(AcmeProblem) as exc_info:
            svc.create_renewal_order(
                account_id=account_id,
                replacing_cert_id="serial003",
                cert_repo=cert_repo,
            )

        assert exc_info.value.error_type == MALFORMED
        assert "no san values" in exc_info.value.detail.lower()

    def test_create_renewal_order_no_sans_none(self):
        """Renewal for a cert with san_values=None also raises MALFORMED."""

        account_id = uuid4()
        cert_repo = StubCertRepo()
        cert = _make_cert(account_id, serial="serial004", san_values=None)
        cert_repo.add(cert)

        svc = _make_service()
        with pytest.raises(AcmeProblem) as exc_info:
            svc.create_renewal_order(
                account_id=account_id,
                replacing_cert_id="serial004",
                cert_repo=cert_repo,
            )

        assert exc_info.value.error_type == MALFORMED
        assert "no san values" in exc_info.value.detail.lower()

    def test_create_renewal_order_mixed_sans(self):
        """Renewal for a cert with both DNS and IP SANs produces correct
        identifier types (dns -> DNS, valid IP -> IP).
        """

        account_id = uuid4()
        cert_repo = StubCertRepo()
        cert = _make_cert(
            account_id,
            serial="serial005",
            san_values=["web.example.com", "10.0.0.1", "api.example.com", "192.168.1.100"],
        )
        cert_repo.add(cert)

        # allow_ip=True so IP identifiers are accepted by the policy
        svc = _make_service(allow_ip=True)
        order, authz_ids = svc.create_renewal_order(
            account_id=account_id,
            replacing_cert_id="serial005",
            cert_repo=cert_repo,
        )

        assert order.status == OrderStatus.PENDING
        assert order.replaces == "serial005"
        assert len(order.identifiers) == 4

        # Build a lookup by value for easy assertion
        id_map = {ident.value: ident.type for ident in order.identifiers}

        assert id_map["web.example.com"] == IdentifierType.DNS
        assert id_map["api.example.com"] == IdentifierType.DNS
        assert id_map["10.0.0.1"] == IdentifierType.IP
        assert id_map["192.168.1.100"] == IdentifierType.IP

    def test_replaces_is_persisted(self):
        """The replaces value is written to the repository, not only returned."""
        account_id = uuid4()
        cert_repo = StubCertRepo()
        cert_repo.add(_make_cert(account_id, serial="serial006", san_values=["a.example.com"]))

        svc = _make_service()
        order, _ = svc.create_renewal_order(
            account_id=account_id,
            replacing_cert_id="serial006",
            cert_repo=cert_repo,
        )

        assert svc._orders.find_by_id(order.id).replaces == "serial006"

    def test_rfc9773_cert_id_is_resolved(self):
        """A standard RFC 9773 certID (AKI.serial) finds the stored certificate."""
        account_id = uuid4()
        cert_repo = StubCertRepo()
        cert_repo.add(
            _make_cert(
                account_id,
                serial="abc123",
                san_values=["b.example.com"],
                pem_chain=_leaf_pem_with_aki(b"some-aki"),
            )
        )

        def b64url(data: bytes) -> str:
            return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

        # DER INTEGER value octets: 0xabc123 has its high bit set -> leading 0x00
        cert_id = f"{b64url(b'some-aki')}.{b64url(bytes.fromhex('00abc123'))}"

        svc = _make_service()
        order, _ = svc.create_renewal_order(
            account_id=account_id,
            replacing_cert_id=cert_id,
            cert_repo=cert_repo,
        )

        assert order.replaces == cert_id
        assert order.identifiers[0].value == "b.example.com"

    def test_client_identifiers_win_over_the_replaced_certificate(self):
        """A renewal may add a name: the order follows the request (BUG-055)."""
        account_id = uuid4()
        cert_repo = StubCertRepo()
        cert_repo.add(_make_cert(account_id, serial="serial020", san_values=["a.example.com"]))

        order, _ = _make_service().create_renewal_order(
            account_id=account_id,
            replacing_cert_id="serial020",
            cert_repo=cert_repo,
            identifiers=[
                {"type": "dns", "value": "a.example.com"},
                {"type": "dns", "value": "b.example.com"},
            ],
        )

        assert sorted(i.value for i in order.identifiers) == ["a.example.com", "b.example.com"]
        assert order.replaces == "serial020"

    def test_validity_window_is_forwarded(self):
        account_id = uuid4()
        cert_repo = StubCertRepo()
        cert_repo.add(_make_cert(account_id, serial="serial021", san_values=["a.example.com"]))
        na = (datetime.now(UTC) + timedelta(days=10)).isoformat()

        order, _ = _make_service().create_renewal_order(
            account_id=account_id,
            replacing_cert_id="serial021",
            cert_repo=cert_repo,
            not_after=na,
        )

        assert order.not_after is not None
        assert order.not_after.tzinfo is not None

    def test_second_live_order_for_same_certificate_is_refused(self):
        """RFC 9773: a certificate has at most one live replacement (BUG-047)."""
        account_id = uuid4()
        cert_repo = StubCertRepo()
        cert_repo.add(_make_cert(account_id, serial="serial022", san_values=["a.example.com"]))
        svc = _make_service()
        svc.create_renewal_order(
            account_id=account_id, replacing_cert_id="serial022", cert_repo=cert_repo
        )

        with pytest.raises(AcmeProblem) as exc_info:
            svc.create_renewal_order(
                account_id=account_id,
                replacing_cert_id="serial022",
                cert_repo=cert_repo,
                identifiers=[
                    {"type": "dns", "value": "a.example.com"},
                    {"type": "dns", "value": "other.example.com"},
                ],
            )
        assert exc_info.value.error_type == ALREADY_REPLACED
        assert exc_info.value.status == 409

    def test_rfc9773_cert_id_with_another_issuer_aki_is_not_found(self):
        """RFC 9773 §4.1: the AKI half of the certID must name the certificate's issuer."""
        account_id = uuid4()
        cert_repo = StubCertRepo()
        cert_repo.add(
            _make_cert(
                account_id,
                serial="abc123",
                san_values=["b.example.com"],
                pem_chain=_leaf_pem_with_aki(b"some-aki"),
            )
        )

        def b64url(data: bytes) -> str:
            return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

        cert_id = f"{b64url(b'other-aki')}.{b64url(bytes.fromhex('00abc123'))}"
        with pytest.raises(AcmeProblem) as exc_info:
            _make_service().create_renewal_order(
                account_id=account_id, replacing_cert_id=cert_id, cert_repo=cert_repo
            )
        assert exc_info.value.status == 404

    def test_replacement_must_share_an_identifier(self):
        """RFC 9773 §5: the new order shares at least one identifier with the old certificate."""
        account_id = uuid4()
        cert_repo = StubCertRepo()
        cert_repo.add(_make_cert(account_id, serial="serial030", san_values=["a.example.com"]))

        with pytest.raises(AcmeProblem) as exc_info:
            _make_service().create_renewal_order(
                account_id=account_id,
                replacing_cert_id="serial030",
                cert_repo=cert_repo,
                identifiers=[{"type": "dns", "value": "unrelated.org"}],
            )
        assert exc_info.value.error_type == MALFORMED
        assert "shares no identifier" in exc_info.value.detail

    def test_identical_retry_is_idempotent(self):
        account_id = uuid4()
        cert_repo = StubCertRepo()
        cert_repo.add(_make_cert(account_id, serial="serial023", san_values=["a.example.com"]))
        svc = _make_service()
        first, _ = svc.create_renewal_order(
            account_id=account_id, replacing_cert_id="serial023", cert_repo=cert_repo
        )
        svc._orders.find_pending_for_dedup = lambda *_: svc._orders.find_by_id(first.id)

        again, _ = svc.create_renewal_order(
            account_id=account_id, replacing_cert_id="serial023", cert_repo=cert_repo
        )
        assert again.id == first.id

    @pytest.mark.parametrize("status", [OrderStatus.PROCESSING, OrderStatus.VALID])
    def test_certificate_already_replaced_is_refused(self, status):
        """RFC 9773 §5: once the replacing order is finalizing or valid, alreadyReplaced."""
        account_id = uuid4()
        cert_repo = StubCertRepo()
        cert_repo.add(_make_cert(account_id, serial="serial025", san_values=["a.example.com"]))
        svc = _make_service()
        first, _ = svc.create_renewal_order(
            account_id=account_id, replacing_cert_id="serial025", cert_repo=cert_repo
        )
        svc._orders._orders[first.id] = replace(svc._orders._orders[first.id], status=status)

        with pytest.raises(AcmeProblem) as exc_info:
            svc.create_renewal_order(
                account_id=account_id, replacing_cert_id="serial025", cert_repo=cert_repo
            )
        assert exc_info.value.error_type == ALREADY_REPLACED
        assert exc_info.value.status == 409

    def test_retry_with_another_profile_is_refused(self):
        """A retry that deduplication would not merge must not create a second replacement."""
        account_id = uuid4()
        cert_repo = StubCertRepo()
        cert_repo.add(_make_cert(account_id, serial="serial026", san_values=["a.example.com"]))
        svc = _make_service()
        svc._profile_names = frozenset({"default", "short"})
        svc.create_renewal_order(
            account_id=account_id, replacing_cert_id="serial026", cert_repo=cert_repo
        )

        with pytest.raises(AcmeProblem) as exc_info:
            svc.create_renewal_order(
                account_id=account_id,
                replacing_cert_id="serial026",
                cert_repo=cert_repo,
                profile="short",
            )
        assert exc_info.value.error_type == ALREADY_REPLACED

    def test_invalid_replacement_does_not_block_a_new_one(self):
        account_id = uuid4()
        cert_repo = StubCertRepo()
        cert_repo.add(_make_cert(account_id, serial="serial024", san_values=["a.example.com"]))
        svc = _make_service()
        first, _ = svc.create_renewal_order(
            account_id=account_id, replacing_cert_id="serial024", cert_repo=cert_repo
        )
        svc._orders._orders[first.id] = replace(first, status=OrderStatus.INVALID)

        second, _ = svc.create_renewal_order(
            account_id=account_id, replacing_cert_id="serial024", cert_repo=cert_repo
        )
        assert second.id != first.id

    def test_dedup_order_keeps_existing_replaces(self):
        """An order that already replaces a certificate is not overwritten."""
        account_id = uuid4()
        cert_repo = StubCertRepo()
        cert_repo.add(_make_cert(account_id, serial="serial007", san_values=["c.example.com"]))

        svc = _make_service()
        first, _ = svc.create_renewal_order(
            account_id=account_id,
            replacing_cert_id="serial007",
            cert_repo=cert_repo,
        )
        # Simulate create_order() returning the same pending order (dedup).
        svc._orders.find_pending_for_dedup = lambda *_: svc._orders.find_by_id(first.id)
        cert_repo.add(_make_cert(account_id, serial="serial008", san_values=["c.example.com"]))

        second, _ = svc.create_renewal_order(
            account_id=account_id,
            replacing_cert_id="serial008",
            cert_repo=cert_repo,
        )

        assert second.id == first.id
        assert second.replaces == "serial007"


class TestPreAuthorizationPolicy:
    """newAuthz identifiers obey the order identifier policy (BUG-020)."""

    def test_wildcard_is_rejected(self):
        with pytest.raises(AcmeProblem) as exc_info:
            _make_service().validate_preauthorization_identifier(uuid4(), "dns", "*.example.com")
        assert exc_info.value.error_type == REJECTED_IDENTIFIER

    def test_name_is_normalised(self):
        ident = _make_service().validate_preauthorization_identifier(uuid4(), "dns", "EXAMPLE.com")
        assert (ident.type, ident.value) == (IdentifierType.DNS, "example.com")

    def test_ip_identifiers_follow_the_ip_policy(self):
        with pytest.raises(AcmeProblem) as exc_info:
            _make_service().validate_preauthorization_identifier(uuid4(), "ip", "10.0.0.1")
        assert exc_info.value.error_type == UNSUPPORTED_IDENTIFIER
        ident = _make_service(allow_ip=True).validate_preauthorization_identifier(
            uuid4(), "ip", "10.0.0.1"
        )
        assert ident.value == "10.0.0.1"

    def test_account_allowlist_is_enforced(self):
        svc = _make_service()
        svc._policy = replace(svc._policy, enforce_account_allowlist=True)
        svc._allowlist_repo = type(
            "Repo", (), {"find_allowed_values_for_account": lambda self, a: []}
        )()
        with pytest.raises(AcmeProblem) as exc_info:
            svc.validate_preauthorization_identifier(uuid4(), "dns", "example.com")
        assert exc_info.value.error_type == REJECTED_IDENTIFIER


class TestRequestedValidityWindow:
    """notBefore / notAfter are validated at new-order (BUG-022)."""

    @staticmethod
    def _create(**kwargs):
        return _make_service().create_order(
            account_id=uuid4(),
            identifiers=[{"type": "dns", "value": "example.com"}],
            **kwargs,
        )

    @staticmethod
    def _iso(**delta):
        return (datetime.now(UTC) + timedelta(**delta)).isoformat()

    def test_valid_window_is_stored(self):
        order, _ = self._create(not_after=self._iso(days=30))
        assert order.not_after is not None

    def test_offset_is_normalised_to_utc_whole_seconds(self):
        local = datetime.now(UTC).astimezone(timezone(timedelta(hours=2))) + timedelta(days=30)
        order, _ = self._create(not_after=local.isoformat())
        assert order.not_after.utcoffset() == timedelta(0)
        assert order.not_after.microsecond == 0
        assert order.not_after == local.replace(microsecond=0)

    @pytest.mark.parametrize(
        "value",
        [
            "2027-01-15",  # date only
            "2027-01-15T10:00:00",  # no offset (naive)
            "2027-01-15 10:00:00Z",  # space instead of "T"
            "2027-01-15T10:00Z",  # no seconds
            "20270115T100000Z",  # basic ISO 8601 format
            12345,  # not a string
        ],
    )
    def test_non_rfc3339_timestamps_are_rejected(self, value):
        """RFC 8555 §7.4: notBefore / notAfter are RFC 3339 date-times."""
        with pytest.raises(AcmeProblem) as exc_info:
            self._create(not_after=value)
        assert exc_info.value.error_type == MALFORMED
        assert "RFC 3339" in exc_info.value.detail

    def test_window_longer_than_the_maximum_is_rejected(self):
        svc = _make_service()
        svc._max_validity_days = 30
        with pytest.raises(AcmeProblem) as exc_info:
            svc.create_order(
                account_id=uuid4(),
                identifiers=[{"type": "dns", "value": "example.com"}],
                not_after=self._iso(days=31),
            )
        assert "exceeds the maximum of 30 days" in exc_info.value.detail

    def test_window_refused_when_backend_cannot_honour_it(self):
        """RFC 8555 §7.4: the server MUST return an error if it cannot fulfil the request."""
        svc = _make_service()
        svc._validity_window_supported = False
        for kwargs in ({"not_after": self._iso(days=30)}, {"not_before": self._iso(hours=-1)}):
            with pytest.raises(AcmeProblem) as exc_info:
                svc.create_order(
                    account_id=uuid4(),
                    identifiers=[{"type": "dns", "value": "example.com"}],
                    **kwargs,
                )
            assert exc_info.value.error_type == MALFORMED
            assert "not supported by this server's CA backend" in exc_info.value.detail
        order, _ = svc.create_order(
            account_id=uuid4(), identifiers=[{"type": "dns", "value": "example.com"}]
        )
        assert order.not_after is None

    @pytest.mark.parametrize(
        ("kwargs", "message"),
        [
            ({"not_after": "yesterday"}, "Invalid date-time"),
            ({"not_after": lambda: TestRequestedValidityWindow._iso(days=-1)}, "in the future"),
            ({"not_after": lambda: TestRequestedValidityWindow._iso(hours=2)}, "one day"),
            ({"not_before": lambda: TestRequestedValidityWindow._iso(days=2)}, "not supported"),
            (
                {
                    "not_before": lambda: TestRequestedValidityWindow._iso(minutes=-5),
                    "not_after": lambda: TestRequestedValidityWindow._iso(days=-3),
                },
                "in the future",
            ),
        ],
    )
    def test_invalid_windows_are_rejected(self, kwargs, message):
        kwargs = {k: (v() if callable(v) else v) for k, v in kwargs.items()}
        with pytest.raises(AcmeProblem) as exc_info:
            self._create(**kwargs)
        assert exc_info.value.error_type == MALFORMED
        assert message in exc_info.value.detail

    def test_inverted_window(self):
        with pytest.raises(AcmeProblem) as exc_info:
            self._create(not_before=self._iso(minutes=4), not_after=self._iso(minutes=3))
        assert exc_info.value.error_type == MALFORMED
        assert "earlier" in exc_info.value.detail


# ---------------------------------------------------------------------------
# RenewalInfoService.should_renew tests
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FakeRenewalCert:
    """Minimal cert for RenewalInfoService tests."""

    id: UUID
    serial_number: str
    not_before_cert: datetime
    not_after_cert: datetime
    revoked_at: datetime | None = None
    renewal_requested_at: datetime | None = None


class RenewalCertRepo:
    """In-memory cert repo for RenewalInfoService tests."""

    def __init__(self):
        self._by_serial: dict[str, FakeRenewalCert] = {}

    def add(self, cert: FakeRenewalCert):
        self._by_serial[cert.serial_number] = cert

    def find_by_serial(self, serial_hex: str) -> FakeRenewalCert | None:
        return self._by_serial.get(serial_hex)


class TestShouldRenew:
    """Tests for RenewalInfoService.should_renew()."""

    def test_should_renew_within_window(self):
        """Certificate in the renewal window: should_renew returns True.

        A 90-day cert with 66.67% renewal_percentage has a window starting
        60 days after issuance.  80 days after issuance we are past the
        window start, so should_renew must be True.
        """
        now = datetime.now(UTC)
        not_before = now - timedelta(days=80)
        not_after = now + timedelta(days=10)
        # validity = 90 days; window_start = not_before + 60 days = now - 20 days

        cert_repo = RenewalCertRepo()
        cert = FakeRenewalCert(
            id=uuid4(),
            serial_number="renew01",
            not_before_cert=not_before,
            not_after_cert=not_after,
        )
        cert_repo.add(cert)

        settings = _ari_settings(renewal_percentage=0.6667)
        service = RenewalInfoService(cert_repo, settings)

        assert service.should_renew("renew01") is True

    def test_should_renew_before_window(self):
        """Certificate NOT yet in the renewal window: should_renew returns False.

        A 90-day cert with 66.67% renewal percentage has a window starting
        60 days after issuance.  Only 20 days after issuance we are still
        before the window start, so should_renew must be False.
        """
        now = datetime.now(UTC)
        not_before = now - timedelta(days=20)
        not_after = now + timedelta(days=70)
        # validity = 90 days; window_start = not_before + 60 days = now + 40 days

        cert_repo = RenewalCertRepo()
        cert = FakeRenewalCert(
            id=uuid4(),
            serial_number="renew02",
            not_before_cert=not_before,
            not_after_cert=not_after,
        )
        cert_repo.add(cert)

        settings = _ari_settings(renewal_percentage=0.6667)
        service = RenewalInfoService(cert_repo, settings)

        assert service.should_renew("renew02") is False

    def test_should_renew_cert_not_found(self):
        """Unknown cert ID: should_renew returns False."""
        cert_repo = RenewalCertRepo()
        settings = _ari_settings()
        service = RenewalInfoService(cert_repo, settings)

        assert service.should_renew("does-not-exist") is False

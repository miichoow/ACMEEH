"""A valid authorization past its expiry is expired and cannot back an issuance.

RFC 8555 s7.1.6: a valid authorization becomes expired when its ``expires`` time passes,
and an order becomes invalid once one of its authorizations reaches a final state other than
valid.  A reused authorization can expire long before the order it was attached to, so
finalize must check the authorizations, not only the order expiry.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest

from acmeeh.app.errors import ORDER_NOT_READY, UNAUTHORIZED, AcmeProblem
from acmeeh.core.state import AUTHORIZATION_TRANSITIONS, assert_transition
from acmeeh.core.types import AuthorizationStatus, IdentifierType, OrderStatus
from acmeeh.models.authorization import Authorization
from acmeeh.models.order import Identifier, Order
from acmeeh.repositories.authorization import AuthorizationRepository
from acmeeh.services.authorization import AuthorizationService
from acmeeh.services.certificate import CertificateService


def _authz(status=AuthorizationStatus.VALID, expires_in=timedelta(days=1), account_id=None):
    return Authorization(
        id=uuid4(),
        account_id=account_id or uuid4(),
        identifier_type=IdentifierType.DNS,
        identifier_value="example.com",
        status=status,
        expires=datetime.now(UTC) + expires_in,
    )


def _order():
    return Order(
        id=uuid4(),
        account_id=uuid4(),
        status=OrderStatus.READY,
        identifiers=(Identifier(type=IdentifierType.DNS, value="example.com"),),
        identifiers_hash="h",
        expires=datetime.now(UTC) + timedelta(days=7),
    )


def _cert_service(authorizations):
    order_repo = MagicMock()
    authz_repo = MagicMock()
    authz_repo.find_by_order.return_value = authorizations
    svc = CertificateService(
        certificate_repo=MagicMock(),
        order_repo=order_repo,
        ca_settings=MagicMock(),
        ca_backend=MagicMock(),
        db=MagicMock(),
        authorization_repo=authz_repo,
    )
    return svc, order_repo, authz_repo


def test_state_machine_allows_valid_to_expired():
    assert_transition(
        AuthorizationStatus.VALID, AuthorizationStatus.EXPIRED, AUTHORIZATION_TRANSITIONS
    )


class TestFinalize:
    def test_expired_authorization_invalidates_the_order(self):
        authz = _authz(expires_in=-timedelta(seconds=5))
        svc, order_repo, authz_repo = _cert_service([authz])
        order = _order()
        order_repo.find_by_id.return_value = order

        with pytest.raises(AcmeProblem) as exc_info:
            svc.finalize_order(order.id, b"csr", order.account_id)

        assert exc_info.value.error_type == ORDER_NOT_READY
        assert exc_info.value.status == 403
        authz_repo.transition_status.assert_called_once_with(
            authz.id, AuthorizationStatus.VALID, AuthorizationStatus.EXPIRED
        )
        args, kwargs = order_repo.transition_status.call_args
        assert args == (order.id, OrderStatus.READY, OrderStatus.INVALID)
        assert kwargs["error"]["type"] == UNAUTHORIZED
        (sub,) = kwargs["error"]["subproblems"]
        assert sub["identifier"] == {"type": "dns", "value": "example.com"}
        assert "expired" in sub["detail"]
        assert OrderStatus.PROCESSING not in [
            c.args[2] for c in order_repo.transition_status.call_args_list
        ]

    def test_deactivated_authorization_invalidates_the_order(self):
        svc, order_repo, authz_repo = _cert_service([_authz(AuthorizationStatus.DEACTIVATED)])
        order = _order()
        order_repo.find_by_id.return_value = order

        with pytest.raises(AcmeProblem) as exc_info:
            svc.finalize_order(order.id, b"csr", order.account_id)

        assert exc_info.value.error_type == ORDER_NOT_READY
        authz_repo.transition_status.assert_not_called()
        assert order_repo.transition_status.call_args.args[2] == OrderStatus.INVALID

    def test_unexpired_authorizations_let_finalization_start(self):
        svc, order_repo, authz_repo = _cert_service([_authz(), _authz()])
        order = _order()
        order_repo.find_by_id.return_value = order
        order_repo.transition_status.return_value = None  # stop right after the claim

        with pytest.raises(AcmeProblem, match="no longer ready"):
            svc.finalize_order(order.id, b"csr", order.account_id)

        authz_repo.transition_status.assert_not_called()
        assert order_repo.transition_status.call_args.args == (
            order.id,
            OrderStatus.READY,
            OrderStatus.PROCESSING,
        )


class TestAuthorizationRead:
    def _service(self, authz):
        authz_repo = MagicMock()
        authz_repo.find_by_id.return_value = authz
        challenges = MagicMock()
        challenges.find_by_authorization.return_value = []
        return AuthorizationService(authz_repo, challenges), authz_repo

    def test_valid_authorization_past_expiry_is_reported_expired(self):
        authz = _authz(expires_in=-timedelta(seconds=1))
        svc, repo = self._service(authz)
        repo.transition_status.return_value = replace(authz, status=AuthorizationStatus.EXPIRED)

        result, _ = svc.get_authorization(authz.id, authz.account_id)

        assert result.status == AuthorizationStatus.EXPIRED
        repo.transition_status.assert_called_once_with(
            authz.id, AuthorizationStatus.VALID, AuthorizationStatus.EXPIRED
        )

    def test_concurrent_transition_rereads_the_authorization(self):
        authz = _authz(expires_in=-timedelta(seconds=1))
        svc, repo = self._service(authz)
        repo.transition_status.return_value = None
        repo.find_by_id.side_effect = [authz, replace(authz, status=AuthorizationStatus.REVOKED)]

        result, _ = svc.get_authorization(authz.id, authz.account_id)

        assert result.status == AuthorizationStatus.REVOKED

    @pytest.mark.parametrize(
        "authz",
        [_authz(), _authz(AuthorizationStatus.PENDING, expires_in=-timedelta(seconds=1))],
        ids=["valid-unexpired", "pending"],
    )
    def test_other_authorizations_are_left_alone(self, authz):
        svc, repo = self._service(authz)

        result, _ = svc.get_authorization(authz.id, authz.account_id)

        assert result is authz
        repo.transition_status.assert_not_called()


@patch("acmeeh.repositories.authorization.Database")
def test_readiness_ignores_expired_valid_authorizations(mock_db):
    db = mock_db.get_instance.return_value
    db.fetch_one.return_value = {"total": 1, "valid_count": 0}
    repo = AuthorizationRepository.__new__(AuthorizationRepository)

    assert repo.all_valid_for_order(uuid4()) is False
    sql = db.fetch_one.call_args.args[0]
    assert "a.expires IS NULL OR a.expires > now()" in sql


class TestOrderRead:
    """An order whose authorization lapsed is reported invalid, not ready or pending."""

    @staticmethod
    def _get(order, authorizations, transitioned=True):
        from tests.services.test_order_service import _make_service

        order_repo = MagicMock()
        invalid = replace(order, status=OrderStatus.INVALID)
        order_repo.find_by_id.side_effect = [order, invalid]
        order_repo.transition_status.return_value = invalid if transitioned else None
        authz_repo = MagicMock()
        authz_repo.find_by_order.return_value = authorizations
        svc = _make_service(order_repo=order_repo, authz_repo=authz_repo)
        result, _ = svc.get_order(order.id, order.account_id)
        return result, order_repo, authz_repo

    def test_ready_order_with_expired_authorization_is_invalid(self):
        order = _order()
        authz = _authz(expires_in=-timedelta(seconds=1))
        result, order_repo, authz_repo = self._get(order, [authz])

        assert result.status == OrderStatus.INVALID
        authz_repo.transition_status.assert_called_once_with(
            authz.id, AuthorizationStatus.VALID, AuthorizationStatus.EXPIRED
        )
        args, kwargs = order_repo.transition_status.call_args
        assert args == (order.id, OrderStatus.READY, OrderStatus.INVALID)
        assert kwargs["error"]["subproblems"][0]["detail"] == "Authorization is expired"

    def test_pending_order_with_revoked_authorization_is_invalid(self):
        order = replace(_order(), status=OrderStatus.PENDING)
        result, order_repo, _ = self._get(order, [_authz(AuthorizationStatus.REVOKED)])

        assert result.status == OrderStatus.INVALID
        assert order_repo.transition_status.call_args.args[1:] == (
            OrderStatus.PENDING,
            OrderStatus.INVALID,
        )

    def test_pending_order_with_pending_authorization_is_unchanged(self):
        order = replace(_order(), status=OrderStatus.PENDING)
        authorizations = [_authz(), _authz(AuthorizationStatus.PENDING)]
        result, order_repo, authz_repo = self._get(order, authorizations)

        assert result is order
        order_repo.transition_status.assert_not_called()
        authz_repo.transition_status.assert_not_called()

    def test_final_order_is_not_checked(self):
        order = replace(_order(), status=OrderStatus.VALID)
        result, order_repo, authz_repo = self._get(order, [_authz(expires_in=-timedelta(days=1))])

        assert result is order
        authz_repo.find_by_order.assert_not_called()
        order_repo.transition_status.assert_not_called()

    def test_order_invalidated_concurrently_is_reread(self):
        order = _order()
        result, _, _ = self._get(order, [_authz(expires_in=-timedelta(seconds=1))], False)

        assert result.status == OrderStatus.INVALID


class TestDedup:
    """newOrder does not hand back a pending/ready order whose authorization lapsed."""

    @staticmethod
    def _create(existing, authorizations):
        from tests.services.test_order_service import _make_service

        order_repo = MagicMock()
        order_repo.find_pending_for_dedup.return_value = existing
        authz_repo = MagicMock()
        authz_repo.find_by_order.return_value = authorizations
        authz_repo.find_reusable.return_value = None
        svc = _make_service(order_repo=order_repo, authz_repo=authz_repo)
        order, _ = svc._create_order_atomic(
            account_id=existing.account_id,
            parsed=list(existing.identifiers),
            id_hash="h",
            expires=datetime.now(UTC) + timedelta(days=7),
            authz_expires=datetime.now(UTC) + timedelta(days=30),
            nb=None,
            na=None,
            enabled_types=[],
        )
        return order, order_repo

    def test_order_with_expired_authorization_is_not_reused(self):
        existing = _order()
        order, order_repo = self._create(existing, [_authz(expires_in=-timedelta(seconds=1))])

        assert order.id != existing.id
        order_repo.create.assert_called_once()
        assert order_repo.transition_status.call_args.args == (
            existing.id,
            OrderStatus.READY,
            OrderStatus.INVALID,
        )

    def test_order_with_valid_authorizations_is_reused(self):
        existing = _order()
        order, order_repo = self._create(existing, [_authz()])

        assert order is existing
        order_repo.create.assert_not_called()
        order_repo.transition_status.assert_not_called()


class TestCleanupSweep:
    def test_task_is_registered_with_an_authorization_repo(self):
        from acmeeh.services.cleanup_worker import CleanupWorker

        settings = MagicMock()
        settings.order.cleanup_interval_seconds = 60
        with_authz = CleanupWorker(
            order_repo=MagicMock(), settings=settings, authz_repo=MagicMock()
        )
        without = CleanupWorker(order_repo=MagicMock(), settings=settings)

        assert "authorization_expiry" in [t.name for t in with_authz._tasks]
        assert "authorization_expiry" not in [t.name for t in without._tasks]

    def test_sweep_invalidates_orders_holding_a_lapsed_authorization(self):
        from acmeeh.services.cleanup_worker import CleanupWorker

        order = _order()
        authz = _authz(expires_in=-timedelta(minutes=1))
        order_repo = MagicMock()
        order_repo.find_actionable_with_lapsed_authorization.return_value = [order]
        authz_repo = MagicMock()
        authz_repo.find_by_order.return_value = [authz]

        CleanupWorker._authorization_expiry(order_repo, authz_repo)

        authz_repo.transition_status.assert_called_once_with(
            authz.id, AuthorizationStatus.VALID, AuthorizationStatus.EXPIRED
        )
        assert order_repo.transition_status.call_args.args == (
            order.id,
            OrderStatus.READY,
            OrderStatus.INVALID,
        )

    @patch("acmeeh.repositories.order.Database")
    def test_repository_query_selects_lapsed_valid_authorizations(self, mock_db):
        from acmeeh.repositories.order import OrderRepository

        db = mock_db.get_instance.return_value
        db.fetch_all.return_value = []
        repo = OrderRepository.__new__(OrderRepository)

        assert repo.find_actionable_with_lapsed_authorization() == []
        sql, params = db.fetch_all.call_args.args
        assert "a.expires <= now()" in sql
        assert params == ("pending", "ready", "valid")

"""POST /authorizations/{id}/deactivate."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from uuid import uuid4

import pytest

from acmeeh.core.types import (
    AuthorizationStatus,
    IdentifierType,
    NotificationType,
    OrderStatus,
)
from acmeeh.models.authorization import Authorization


@pytest.fixture()
def store(api):
    """Authorizations by ID, behind the same compare-and-swap as the database."""
    authorizations: dict = {}

    def transition(authz_id, from_status, to_status):
        authz = authorizations[authz_id]
        if authz.status != from_status:
            return None
        authorizations[authz_id] = replace(authz, status=to_status)
        return authorizations[authz_id]

    api.authorizations.find_by_id.side_effect = authorizations.get
    api.authorizations.transition_status.side_effect = transition
    api.orders.find_orders_by_authorization.return_value = []
    api.challenges.find_by_authorization.return_value = []
    return authorizations


def _add(store, status: AuthorizationStatus) -> Authorization:
    authz = Authorization(uuid4(), uuid4(), IdentifierType.DNS, "www.example.com", status)
    store[authz.id] = authz
    return authz


@pytest.mark.parametrize("status", [AuthorizationStatus.PENDING, AuthorizationStatus.VALID])
def test_an_authorization_is_deactivated(api, store, status):
    authz = _add(store, status)
    resp = api.post(f"/authorizations/{authz.id}/deactivate", json={"description": "moved"})
    assert resp.status_code == 200
    body = resp.get_json()
    assert (body["id"], body["status"]) == (str(authz.id), "deactivated")
    assert store[authz.id].status == AuthorizationStatus.DEACTIVATED

    (entry,) = api.audit_entries()
    assert entry.action == "deactivate_authorization"
    assert entry.user_id == api.admin.id
    assert entry.details == {
        "authorization_id": str(authz.id),
        "account_id": str(authz.account_id),
        "identifier": "dns:www.example.com",
        "invalidated_orders": 0,
        "description": "moved",
    }


def test_open_orders_become_invalid_and_the_owner_is_told_who_did_it(api, store):
    authz = _add(store, AuthorizationStatus.VALID)
    ready, processing = (
        SimpleNamespace(id=uuid4(), status=s) for s in (OrderStatus.READY, OrderStatus.PROCESSING)
    )
    api.orders.find_orders_by_authorization.return_value = [ready, processing]
    assert api.post(f"/authorizations/{authz.id}/deactivate").status_code == 200

    (call,) = api.orders.transition_status.call_args_list
    assert call.args == (ready.id, OrderStatus.READY, OrderStatus.INVALID)
    assert "by an administrator" in call.kwargs["error"]["detail"]
    assert api.audit_entries()[0].details["invalidated_orders"] == 1
    kind, account_id, context = api.notification_service.notify.call_args.args
    assert (kind, account_id) == (NotificationType.AUTHORIZATION_DEACTIVATED, authz.account_id)
    assert context["deactivated_by"] == "an administrator"


@pytest.mark.parametrize(
    "status",
    [
        AuthorizationStatus.INVALID,
        AuthorizationStatus.DEACTIVATED,
        AuthorizationStatus.EXPIRED,
        AuthorizationStatus.REVOKED,
    ],
)
def test_a_final_state_is_refused(api, store, status):
    authz = _add(store, status)
    resp = api.post(f"/authorizations/{authz.id}/deactivate")
    assert resp.status_code == 409
    assert f"'{status.value}'" in resp.get_json()["detail"]
    assert api.audit_entries() == []
    api.notification_service.notify.assert_not_called()


def test_unknown_authorization(api, store):
    assert api.post(f"/authorizations/{uuid4()}/deactivate").status_code == 404


@pytest.mark.parametrize(("role", "status"), [("auditor", 403), (None, 401)])
def test_admins_only(api, store, role, status):
    authz = _add(store, AuthorizationStatus.VALID)
    assert api.post(f"/authorizations/{authz.id}/deactivate", role=role).status_code == status
    assert store[authz.id] == authz


@pytest.mark.parametrize(
    ("now", "invalidated"), [(OrderStatus.READY, 1), (OrderStatus.PROCESSING, 0)]
)
def test_an_order_that_moves_on_meanwhile(api, store, now, invalidated):
    """The order was read as pending, but its last challenge has just been validated."""
    authz = _add(store, AuthorizationStatus.VALID)
    order = SimpleNamespace(id=uuid4(), status=OrderStatus.PENDING)
    api.orders.find_orders_by_authorization.return_value = [order]
    api.orders.transition_status.side_effect = lambda order_id, old, new, error: (
        order if old == now else None
    )
    assert api.post(f"/authorizations/{authz.id}/deactivate").status_code == 200
    assert api.audit_entries()[0].details["invalidated_orders"] == invalidated
    attempts = [c.args[1] for c in api.orders.transition_status.call_args_list]
    assert attempts == [OrderStatus.PENDING, OrderStatus.READY]

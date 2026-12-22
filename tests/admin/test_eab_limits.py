"""Account limit arithmetic of an EAB credential."""

from __future__ import annotations

from uuid import uuid4

import pytest

from acmeeh.admin.models import EabCredential


def _cred(**kwargs) -> EabCredential:
    return EabCredential(id=uuid4(), kid="k", hmac_key="h", **kwargs)


@pytest.mark.parametrize(
    ("max_accounts", "reusable_default", "expected"),
    [
        (None, False, 1),
        (None, True, None),
        (0, False, None),
        (0, True, None),
        (1, False, 1),
        (1, True, 1),
        (3, False, 3),
        (3, True, 3),
    ],
)
def test_effective_limit(max_accounts, reusable_default, expected):
    cred = _cred(max_accounts=max_accounts)
    assert cred.effective_max_accounts(reusable_default=reusable_default) == expected


@pytest.mark.parametrize(
    ("max_accounts", "registered", "remaining"),
    [(3, 1, 2), (3, 3, 0), (1, 5, 0), (2, 5, 0), (6, 5, 1), (0, 99, None)],
)
def test_remaining_accounts(max_accounts, registered, remaining):
    cred = _cred(max_accounts=max_accounts, accounts_registered=registered, used=True)
    assert cred.remaining_accounts(reusable_default=False) == remaining


@pytest.mark.parametrize("max_accounts", [None, 0, 3])
@pytest.mark.parametrize("reusable_default", [True, False])
def test_revoked_credential_has_no_place_left(max_accounts, reusable_default):
    cred = _cred(max_accounts=max_accounts, accounts_registered=1, used=True, revoked=True)
    assert cred.remaining_accounts(reusable_default=reusable_default) == 0


def test_used_without_counter_counts_for_one():
    """A node of an older version sets ``used`` but does not know the counter."""
    cred = _cred(used=True, accounts_registered=0)
    assert cred.registered_count == 1
    assert cred.remaining_accounts(reusable_default=False) == 0

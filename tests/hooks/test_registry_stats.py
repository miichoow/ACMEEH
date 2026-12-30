"""Counters of the hook registry."""

from __future__ import annotations

from tests.hooks.conftest import make_hook_entry

from acmeeh.hooks.events import KNOWN_EVENTS


def test_stats_count_each_hook_apart(registry_with_hooks):
    registry = registry_with_hooks(
        entries=[
            make_hook_entry(),
            make_hook_entry(
                "fake_hooks.FailingHook", events=("order.creation", "certificate.issuance")
            ),
            make_hook_entry("fake_hooks.SlowHook", enabled=False),
        ]
    )
    for event in ("certificate.issuance", "order.creation", "account.registration"):
        registry.dispatch(event, {})
    registry.shutdown(wait=True)
    assert registry.stats() == {
        "dispatched": 5,
        "errors": 2,
        "loaded": [
            {
                "class": "fake_hooks.DummyHook",
                "events": sorted(KNOWN_EVENTS),
                "dispatched": 3,
                "errors": 0,
            },
            {
                "class": "fake_hooks.FailingHook",
                "events": ["certificate.issuance", "order.creation"],
                "dispatched": 2,
                "errors": 2,
            },
        ],
    }

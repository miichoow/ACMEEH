"""Live configuration reload (SIGHUP, or the admin API).

Only a small set of settings can change without a restart; everything else
is reported as "restart required" and left untouched, so the running
services never see a half-applied configuration.

Safe to apply live:

* ``logging.level``
* ``security.rate_limits`` (same backend, limiter already running)
* ``notifications`` (the notification service and its two workers follow)
"""

from __future__ import annotations

import dataclasses
import logging
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from flask import Flask

    from acmeeh.config.settings import AcmeehSettings

log = logging.getLogger(__name__)


def reload_app_config(app: Flask) -> tuple[list[str], list[str]]:
    """Re-read the configuration file and apply the safe changes to *app*.

    Returns ``(applied, restart_required)``: the sections applied live and
    the top-level sections that changed on disk but need a restart.
    """
    cfg = app.config.get("ACMEEH_CONFIG")
    if cfg is None:
        return [], []

    new = cfg.reload_settings()
    current: AcmeehSettings = app.config["ACMEEH_SETTINGS"]
    applied: list[str] = []
    updates: dict[str, Any] = {}

    # -- logging.level ------------------------------------------------------
    if new.logging.level != current.logging.level:
        # Set by configure_logging() on this logger, which does not follow the root logger.
        logging.getLogger("acmeeh").setLevel(new.logging.level)
        updates["logging"] = dataclasses.replace(current.logging, level=new.logging.level)
        applied.append(f"logging.level={new.logging.level}")

    # -- security.rate_limits ----------------------------------------------
    security = current.security
    limiter = app.extensions.get("rate_limiter")
    if (
        new.security.rate_limits != current.security.rate_limits
        and limiter is not None
        and new.security.rate_limits.enabled
        and new.security.rate_limits.backend == current.security.rate_limits.backend
    ):
        limiter._settings = new.security.rate_limits  # noqa: SLF001
        security = dataclasses.replace(security, rate_limits=new.security.rate_limits)
        updates["security"] = security
        applied.append("security.rate_limits")

    # -- notifications ------------------------------------------------------
    container = app.extensions.get("container")
    notifier = getattr(container, "notification_service", None)
    if new.notifications != current.notifications and notifier is not None:
        notifier._settings = new.notifications  # noqa: SLF001
        for name in ("expiration_worker", "notification_retry_worker"):
            getattr(container, name).apply_settings(new.notifications)
        updates["notifications"] = new.notifications
        applied.append("notifications")

    candidate = dataclasses.replace(current, **updates) if updates else current

    # Whatever else differs needs a restart; never apply it silently.
    restart_required = [
        f.name
        for f in dataclasses.fields(new)
        if getattr(new, f.name) != getattr(candidate, f.name)
    ]

    if updates:
        app.config["ACMEEH_SETTINGS"] = candidate
        log.info("Config hot-reloaded sections: %s", ", ".join(applied))
    else:
        log.info("Config reload requested but no safe-to-reload changes detected")
    if restart_required:
        log.warning(
            "Config sections changed on disk but need a restart to take effect: %s",
            ", ".join(restart_required),
        )
    return applied, restart_required

"""ACME challenge endpoint (RFC 8555 §7.5.1).

``POST /chall/{id}`` — trigger challenge validation.
The client sends ``{}`` as the payload to signal readiness.
"""

from __future__ import annotations

import logging
import math
from datetime import UTC, datetime

from flask import Blueprint, current_app, g, jsonify

from acmeeh.api.decorators import require_jws
from acmeeh.api.serializers import serialize_challenge
from acmeeh.app.context import get_container

log = logging.getLogger(__name__)

challenge_bp = Blueprint("challenge", __name__)


def _add_retry_after(response, challenge) -> None:
    """RFC 8555 §8.2: tell the client when to poll a challenge still being validated.

    While the server waits before its next attempt, that is the time left until it;
    otherwise the configured polling interval.
    """
    from acmeeh.core.types import ChallengeStatus  # noqa: PLC0415

    if challenge.status != ChallengeStatus.PROCESSING:
        return
    settings = current_app.config.get("ACMEEH_SETTINGS")
    retry_after = settings.challenges.retry_after_seconds if settings else 3
    next_retry = getattr(challenge, "next_retry_at", None)
    if isinstance(next_retry, datetime):
        remaining = (next_retry - datetime.now(UTC)).total_seconds()
        if remaining > 0:
            retry_after = max(1, math.ceil(remaining))
    response.headers["Retry-After"] = str(retry_after)


@challenge_bp.route(
    "/chall/<uuid:challenge_id>",
    methods=["POST"],
    endpoint="challenge",
)
@require_jws(use_kid=True)
def trigger_challenge(challenge_id):
    """POST /chall/{id} — trigger challenge validation.

    Per RFC 8555 §7.5.1, the client POSTs ``{}`` to indicate it is
    ready for the server to validate.  POST-as-GET (empty payload)
    returns the current challenge state.
    """
    container = get_container()
    payload = g.payload

    if payload is None:
        # POST-as-GET: return current state, to the owning account only
        challenge = container.challenge_service.get_challenge(challenge_id, g.account.id)
        body = serialize_challenge(
            challenge,
            container.urls,
            account_uri=container.urls.account_url(g.account.id),
            issuer_domain_names=(container.settings.challenges.dnspersist01.issuer_domain_names),
        )
        response = jsonify(body)
        response.status_code = 200
        # RFC 8555 §7.5.1: Link rel="up" to parent authorization
        response.headers["Link"] = (
            f'<{container.urls.authorization_url(challenge.authorization_id)}>;rel="up"'
        )
        _add_retry_after(response, challenge)
        return response

    # Trigger validation (payload should be {})
    log.info("Challenge validation triggered: %s by account %s", challenge_id, g.account.id)
    challenge = container.challenge_service.initiate_validation(
        challenge_id,
        g.account.id,
        g.jwk_dict,
    )

    body = serialize_challenge(
        challenge,
        container.urls,
        account_uri=container.urls.account_url(g.account.id),
        issuer_domain_names=(container.settings.challenges.dnspersist01.issuer_domain_names),
    )
    response = jsonify(body)
    response.status_code = 200
    response.headers["Link"] = (
        f'<{container.urls.authorization_url(challenge.authorization_id)}>;rel="up"'
    )

    # RFC 8555 §7.5.1 / §8.2: include Retry-After while the challenge is processing
    _add_retry_after(response, challenge)

    return response

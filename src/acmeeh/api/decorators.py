"""Request pipeline decorators for ACME API routes.

Provides:
- ``add_acme_headers``: after-request hook adding Replay-Nonce, Link, Cache-Control
- ``require_jws``: decorator that parses, validates, and verifies JWS requests

These enforce RFC 8555 §6.2 requirements for all ACME POST endpoints.
"""

from __future__ import annotations

import functools
import logging
from uuid import UUID

from flask import current_app, g, request

from acmeeh.app.context import get_container
from acmeeh.app.errors import (
    ACCOUNT_DOES_NOT_EXIST,
    BAD_NONCE,
    MALFORMED,
    SERVER_INTERNAL,
    UNAUTHORIZED,
    AcmeProblem,
)
from acmeeh.core.jws import (
    check_jwk_shape,
    jwk_to_public_key,
    parse_jws,
    validate_key_policy,
    validate_protected_header,
    verify_signature,
)
from acmeeh.core.types import AccountStatus

log = logging.getLogger(__name__)


# Endpoints that must never waste a DB connection on nonce generation.
# Health probes, directory (static GET), and admin routes are not ACME
# protocol exchanges and don't need Replay-Nonce.
_NONCE_SKIP_ENDPOINTS = frozenset(
    {
        "livez",
        "healthz",
        "readyz",
    }
)

_NONCE_SKIP_PREFIXES = (
    "admin_api.",
    "metrics.",
    # CRL distribution (RFC 5280): not an ACME exchange; it sets its own caching headers.
    "crl.",
)

# newNonce (RFC 8555 §7.2): a response without a nonce is useless to the client.
_NEW_NONCE_ENDPOINTS = frozenset({"nonce.head_new_nonce", "nonce.get_new_nonce"})
_NONCE_UNAVAILABLE_RETRY_AFTER_SECONDS = 5

# Retry-After hint for maintenance-mode 503s.  Kept short enough that a
# client holding a cached nonce can retry within the nonce TTL; long
# enough that a brief maintenance window completes between retries.
_MAINTENANCE_RETRY_AFTER_SECONDS = 60
_DATABASE_RETRY_AFTER_SECONDS = 5


def add_acme_headers(response):
    """After-request hook: add standard ACME headers to every response.

    - ``Replay-Nonce``: a fresh nonce for the next request
    - ``Link``: directory URL with rel="index"
    - ``Cache-Control: no-store``

    Skips health probes, admin API, and error responses to avoid
    wasting pool connections on non-ACME traffic.
    """
    endpoint = request.endpoint or ""

    # Fast path: skip non-ACME endpoints entirely
    if endpoint in _NONCE_SKIP_ENDPOINTS or endpoint.startswith(_NONCE_SKIP_PREFIXES):
        return response

    container = get_container()

    # Fresh nonce — uses create_if_healthy() which never blocks
    # waiting for a pool connection.  Returns None when the pool is
    # exhausted, so the response goes out without Replay-Nonce and
    # the client will request one explicitly via HEAD /new-nonce.
    # RFC 8555 §6.5 requires Replay-Nonce on badNonce errors and
    # recommends it on other error responses so clients can retry
    # without an extra round-trip to HEAD /new-nonce.
    nonce = None
    try:
        nonce = container.nonce_service.create_if_healthy()
    except Exception:
        log.exception("Failed to generate replay nonce")
        from acmeeh.db.init import log_pool_stats  # noqa: PLC0415

        log_pool_stats(container.db, "replay_nonce")
    if nonce is not None:
        response.headers["Replay-Nonce"] = nonce
    elif endpoint in _NEW_NONCE_ENDPOINTS or _is_bad_nonce_problem(response):
        # RFC 8555 §7.2 / §6.5: newNonce and badNonce responses MUST carry a fresh
        # nonce.  None can be minted right now: ask the client to retry later.
        response = AcmeProblem(
            SERVER_INTERNAL,
            "No replay nonce can be issued right now. Please retry.",
            status=503,
            headers={"Retry-After": str(_NONCE_UNAVAILABLE_RETRY_AFTER_SECONDS)},
        ).to_response()

    # Directory link.  RFC 8555 §7.1 / §7.5.1 / §7.1.2.1: routes set their own
    # Link relations (rel="up", rel="next", rel="alternate"); append the index
    # relation instead of overwriting them.
    index_link = f'<{container.urls.directory}>;rel="index"'
    existing_links = response.headers.getlist("Link")
    if not any('rel="index"' in value for value in existing_links):
        response.headers.add("Link", index_link)

    # Cache control
    response.headers["Cache-Control"] = "no-store"

    return response


def _is_bad_nonce_problem(response) -> bool:
    """Whether *response* is a ``badNonce`` problem document."""
    if response.status_code != 400 or response.mimetype != "application/problem+json":  # noqa: PLR2004
        return False
    body = response.get_json(silent=True)
    return isinstance(body, dict) and body.get("type") == BAD_NONCE


def require_jws(
    *,
    use_kid: bool = True,
    allow_kid_or_jwk: bool = False,
    block_on_maintenance: bool = False,
):
    """Decorator that enforces JWS authentication on an ACME endpoint.

    Parameters
    ----------
    use_kid:
        If True, the request must use ``kid`` (account URL) for
        authentication.  If False, ``jwk`` is required.
    allow_kid_or_jwk:
        If True, either ``kid`` or ``jwk`` is accepted (used for
        ``revokeCert``).
    block_on_maintenance:
        If True, reject the request with 503 when the server is in
        maintenance mode.  The check runs *before* the nonce is
        consumed so the client can retry the same JWS once the window
        closes without triggering a ``badNonce``.

    """

    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            container = get_container()
            settings = container.settings

            # 1. Content-Type check
            content_type = request.content_type or ""
            if "application/jose+json" not in content_type:
                raise AcmeProblem(
                    MALFORMED,
                    "Content-Type must be application/jose+json",
                    status=415,
                )

            # 2. Parse JWS
            jws = parse_jws(request.get_data())

            # 3. Determine key mode
            require_kid = use_kid and not allow_kid_or_jwk
            require_jwk = not use_kid and not allow_kid_or_jwk

            # 4. Reconstruct request URL (proxy-safe)
            # Use external_url + path (never trust request.url directly)
            # RFC 8555 §6.4: "url" is the exact URL the client POSTs to, query string
            # included (e.g. the rel="next" page of an orders list).
            base_path = settings.api.base_path.rstrip("/")
            request_url = settings.server.external_url + base_path + request.path
            if request.query_string:
                request_url += "?" + request.query_string.decode("latin-1")

            # A revocation signed with the certificate's own key (RFC 8555 s7.6) is not
            # an account: the key policy for account keys (allowed JWS algorithms and
            # curves, minimum RSA size) does not apply, or a certificate the CA issued
            # for a P-384 / P-521 key could never be revoked by its holder.  The CSR
            # policy already vetted that key at issuance.
            cert_key_auth = allow_kid_or_jwk and "jwk" in jws.protected_header

            # 5. Validate protected header
            validate_protected_header(
                jws.protected_header,
                require_nonce=True,
                require_kid=require_kid,
                require_jwk=require_jwk,
                request_url=request_url,
                allowed_algorithms=None if cert_key_auth else settings.security.allowed_algorithms,
            )

            # 5b. Reject in maintenance mode *before* consuming the
            # nonce so the client can retry with the same JWS once
            # maintenance clears (otherwise it would see badNonce on
            # retry, since error responses used to also omit
            # Replay-Nonce).
            if block_on_maintenance:
                shutdown_coord = current_app.extensions.get("shutdown_coordinator")
                if shutdown_coord is not None and shutdown_coord.maintenance_mode:
                    raise AcmeProblem(
                        SERVER_INTERNAL,
                        "Server is in maintenance mode — new orders and "
                        "pre-authorizations are temporarily unavailable. "
                        "Existing orders can still be finalized.",
                        status=503,
                        headers={
                            "Retry-After": str(_MAINTENANCE_RETRY_AFTER_SECONDS),
                        },
                    )

            # 5c. Database unreachable: refuse BEFORE the nonce is consumed.  The request then
            # fails fast (no worker held for the pool timeout) and the client can replay the very
            # same signed request once the database is back; failing later would have burned the
            # nonce and turned the replay into badNonce.
            db_gate = getattr(container, "db_gate", None)
            if db_gate is not None:
                try:
                    db_gate.check()
                except Exception as exc:
                    raise AcmeProblem(
                        SERVER_INTERNAL,
                        "Database temporarily unavailable. Please retry.",
                        status=503,
                        headers={"Retry-After": str(_DATABASE_RETRY_AFTER_SECONDS)},
                    ) from exc

            # 6. Consume nonce
            if not container.nonce_service.consume(jws.nonce, request.remote_addr):
                raise AcmeProblem(BAD_NONCE, "Invalid or expired nonce")

            # 7. Key resolution
            account = None
            jwk_dict = None

            if jws.kid:
                # Extract account ID from kid URL
                account_id = _extract_account_id(jws.kid, container.urls)
                acct = container.account_service.find_by_id(account_id)
                if acct.status != AccountStatus.VALID:
                    raise AcmeProblem(
                        UNAUTHORIZED,
                        "Account is deactivated or revoked",
                        status=403,
                    )
                account = acct
                jwk_dict = acct.jwk
                public_key = jwk_to_public_key(jwk_dict)

            elif jws.jwk:
                jwk_dict = jws.jwk
                public_key = jwk_to_public_key(jwk_dict)

            else:
                raise AcmeProblem(
                    MALFORMED,
                    "JWS must contain either 'kid' or 'jwk'",
                )

            # 8. Validate key policy
            if cert_key_auth:
                check_jwk_shape(jwk_dict)
            else:
                validate_key_policy(jwk_dict, settings.security)

            # 9. Verify signature
            verify_signature(jws, public_key)

            # 10. Store on flask.g
            g.jws = jws
            g.account = account
            g.jwk_dict = jwk_dict
            if jws.payload is not None and not isinstance(jws.payload, dict):
                raise AcmeProblem(MALFORMED, "The JWS payload must be a JSON object")
            g.payload = jws.payload

            return fn(*args, **kwargs)

        return wrapper

    return decorator


def _extract_account_id(kid_url: str, urls) -> UUID:
    """Extract the account UUID from a kid URL.

    Expected format: ``https://acme.example.com/.../acct/{uuid}``
    """
    # Find the "/acct/" segment and extract the UUID after it
    marker = "/acct/"
    idx = kid_url.rfind(marker)
    if idx == -1:
        raise AcmeProblem(
            ACCOUNT_DOES_NOT_EXIST,
            f"Cannot extract account ID from kid URL: {kid_url}",
        )

    raw_id = kid_url[idx + len(marker) :]
    # Strip any trailing path segments
    if "/" in raw_id:
        raw_id = raw_id.split("/")[0]

    try:
        account_id = UUID(raw_id)
    except ValueError:
        raise AcmeProblem(
            ACCOUNT_DOES_NOT_EXIST,
            f"Invalid account ID in kid URL: {raw_id}",
        )

    # RFC 8555 §6.2 / §7.3: "kid" is the account URL this server returned in
    # the Location header -- refuse any other host, scheme or path prefix.
    if kid_url != urls.account_url(account_id):
        raise AcmeProblem(
            ACCOUNT_DOES_NOT_EXIST,
            f"kid is not an account URL of this server: {kid_url}",
        )
    return account_id

"""Admin API Flask blueprint."""

from __future__ import annotations

import json as _json
import logging
import os as _os
import re as _re
import socket as _socket
import time as _time
import unicodedata as _unicodedata
from datetime import UTC as _UTC
from datetime import date as _date
from datetime import datetime as _datetime
from datetime import timedelta as _timedelta
from ipaddress import ip_address as _ip_address
from typing import TYPE_CHECKING, Any
from uuid import UUID as _UUID

from flask import Blueprint, Response, current_app, g, jsonify, request

from acmeeh.admin.auth import (
    get_login_limiter,
    get_token_blacklist,
    require_admin_auth,
    require_role,
)
from acmeeh.admin.certificate_export import certificates_as_csv, certificates_as_ndjson
from acmeeh.admin.description import with_description
from acmeeh.admin.pagination import (
    build_link_header,
    build_offset_link_header,
    decode_cursor,
    encode_cursor,
)
from acmeeh.admin.serializers import (
    serialize_account,
    serialize_admin_user,
    serialize_allowed_identifier,
    serialize_audit_log,
    serialize_authorization,
    serialize_certificate,
    serialize_csr_profile,
    serialize_eab_credential,
    serialize_login_response,
    serialize_notification,
    serialize_order,
)
from acmeeh.admin.service import storable_text
from acmeeh.admin.system_config import describe_config
from acmeeh.admin.system_status import collect_system_status
from acmeeh.app.context import get_container
from acmeeh.app.control import CommandFailedError
from acmeeh.app.errors import ALREADY_REVOKED, UNAUTHORIZED, AcmeProblem
from acmeeh.ca.circuit_breaker import CircuitBreakerCABackend
from acmeeh.ca.probe import sign_probe_certificate
from acmeeh.core.jws import contains_invalid_text
from acmeeh.core.types import (
    AccountStatus,
    AdminRole,
    AuthorizationStatus,
    OrderStatus,
    RevocationReason,
)
from acmeeh.logging import security_events
from acmeeh.services.certificate import ADMIN_REVOCATION_REASONS
from acmeeh.services.order import _normalize_idn

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from uuid import UUID

    from flask.typing import ResponseReturnValue

    from acmeeh.admin.models import EabCredential
    from acmeeh.admin.service import AdminUserService

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Input validation helpers
# ---------------------------------------------------------------------------

_USERNAME_BAD_RE = _re.compile(r"[\s\x00-\x1f\x7f]")
_SHA256_RE = _re.compile(r"[0-9a-f]{64}")
_EMAIL_RE = _re.compile(r"[^\s@]+@[^\s@]+\.[^\s@]+")


def _json_body() -> Any:  # noqa: ANN401
    """Return the request's JSON body; a non-empty body must be a JSON object."""
    data = request.get_json(silent=True)
    if data and not isinstance(data, dict):
        raise AcmeProblem("about:blank", "Request body must be a JSON object", status=400)
    return data


def _require_str(data: dict, field: str, *, max_length: int = 0) -> str:
    """Validate that a field is a string, optionally with max length."""
    val = data.get(field, "")
    if not isinstance(val, str):
        raise AcmeProblem("about:blank", f"'{field}' must be a string", status=400)
    if "\x00" in val:
        raise AcmeProblem("about:blank", f"'{field}' contains invalid characters", status=400)
    if max_length and len(val) > max_length:
        raise AcmeProblem(
            "about:blank",
            f"'{field}' must not exceed {max_length} characters",
            status=400,
        )
    return val


def _require_strict_bool(data: dict, field: str) -> bool:
    """Validate that a field is strictly a boolean (not int/str)."""
    val = data[field]
    if not isinstance(val, bool):
        raise AcmeProblem("about:blank", f"'{field}' must be a boolean (true/false)", status=400)
    return val


def _validate_username(val: str) -> None:
    """Reject control characters, whitespace, and invisible Unicode."""
    if _USERNAME_BAD_RE.search(val):
        raise AcmeProblem(
            "about:blank",
            "Username must not contain control characters or whitespace",
            status=400,
        )
    for ch in val:
        cat = _unicodedata.category(ch)
        if cat in ("Cf", "Cc", "Cs", "Co"):
            raise AcmeProblem(
                "about:blank",
                "Username must not contain control characters or whitespace",
                status=400,
            )


def _require_printable(val: str, field: str) -> None:
    """Refuse control and invisible characters: they forge log lines or alter a terminal."""
    if any(_unicodedata.category(ch) in ("Cc", "Cf", "Co", "Zl", "Zp") for ch in val):
        raise AcmeProblem(
            "about:blank",
            f"'{field}' must not contain control or invisible characters",
            status=400,
        )


def _profile_name_and_description(data: dict[str, Any]) -> tuple[str, str]:
    """Return the name and the description of a CSR profile; only the latter has several lines."""
    name = _require_str(data, "name", max_length=255)
    if not name:
        raise AcmeProblem("about:blank", "'name' is required", status=400)
    _require_printable(name, "name")
    description = _require_str(data, "description", max_length=10000).replace("\r\n", "\n")
    _require_printable(description.replace("\n", "").replace("\t", ""), "description")
    return name, description


def _validate_email(val: str) -> None:
    """Basic email validation (must have @ and dot in domain)."""
    if not _EMAIL_RE.fullmatch(val):
        raise AcmeProblem("about:blank", "Invalid email address", status=400)


def _parse_iso_datetime(val: str, field: str) -> _datetime:
    """Parse an ISO 8601 datetime string, raising 400 on failure."""
    try:
        return _datetime.fromisoformat(val)
    except (ValueError, TypeError):
        raise AcmeProblem(  # noqa: B904
            "about:blank",
            f"'{field}' must be a valid ISO 8601 datetime",
            status=400,
        )


def _normalize_identifier(raw: str, name: str) -> str:
    """Return an identifier in the form orders and certificates store it.

    That is the RFC 5952 form of an IPv6 address, and lower case A-labels for a
    domain.  A name that has no such form is only lowercased: it matches nothing,
    or an entry created before the syntax was checked.
    """
    raw = raw.strip()
    try:
        return str(_ip_address(raw))
    except ValueError:
        value = raw.lower().removesuffix(".")
    if not value:
        raise AcmeProblem("about:blank", f"'{name}' is not a valid identifier", status=400)
    try:
        return _normalize_idn(value)
    except AcmeProblem:
        return value


def _parse_identifier_param(name: str) -> str | None:
    """Return an identifier query parameter in its stored form, or ``None`` when blank."""
    raw = request.args.get(name, "")
    return _normalize_identifier(raw, name) if raw.strip() else None


def _normalize_sha256(value: str, name: str) -> str:
    """Return a SHA-256 hash as stored: 64 lower case hex digits, without colons."""
    digest = value.strip().lower().replace(":", "")
    if not _SHA256_RE.fullmatch(digest):
        raise AcmeProblem(
            "about:blank", f"'{name}' must be a SHA-256 hash in hexadecimal", status=400
        )
    return digest


def _parse_int_param(name: str) -> int | None:
    """Parse an integer query parameter, raising 400 on non-integer."""
    raw = request.args.get(name)
    if raw is None:
        return None
    try:
        return int(raw)
    except (ValueError, TypeError):
        raise AcmeProblem(  # noqa: B904
            "about:blank", f"'{name}' must be an integer", status=400
        )


# Sizes of the columns the admin API fills (checked against the schema by tests/pg).
ADMIN_USERNAME_MAX_LENGTH = 100  # admin.users.username
EAB_LABEL_MAX_LENGTH = 255  # admin.eab_credentials.label

# Upper bound for ``offset`` (PostgreSQL OFFSET is a bigint; anything near it is nonsense anyway).
_MAX_OFFSET = 2_147_483_647
_MAX_INTEGER = 2_147_483_647  # PostgreSQL integer
# Upper bound for the notification purge age (100 years); ``make_interval`` overflows long before int max.
_MAX_PURGE_DAYS = 36_500


def _listing_url() -> str:
    """Return the public URL of the current listing, for ``Link`` headers.

    Built from ``server.external_url`` and not from the ``Host`` header the
    request arrived with: behind a reverse proxy that does not forward the
    original host, the latter is an internal name the client cannot reach (and
    would be handed the bearer token).
    """
    external_url = get_container().settings.server.external_url.rstrip("/")
    return f"{external_url}{request.script_root}{request.path}"


def _validate_pagination_params(page_settings: Any) -> tuple[int, int]:
    """Parse and validate limit/offset from query string."""
    limit = _parse_int_param("limit")
    offset = _parse_int_param("offset")
    if limit is None:
        limit = page_settings.default_page_size
    if offset is None:
        offset = 0
    if limit < 1:
        raise AcmeProblem("about:blank", "'limit' must be at least 1", status=400)
    if limit > page_settings.max_page_size:
        raise AcmeProblem(
            "about:blank",
            f"'limit' must not exceed {page_settings.max_page_size}",
            status=400,
        )
    if offset < 0:
        raise AcmeProblem("about:blank", "'offset' must not be negative", status=400)
    if offset > _MAX_OFFSET:
        raise AcmeProblem("about:blank", f"'offset' must not exceed {_MAX_OFFSET}", status=400)
    return limit, offset


def _optional_page() -> dict[str, int]:
    """Return the ``limit`` and ``offset`` to read for a listing that is only paged on request.

    Empty when the request has neither: clients made before these listings had pages do
    not follow ``Link`` headers and would take the first page for the whole list.  The
    limit is one more than requested, to tell whether there is a next page.
    """
    if "limit" not in request.args and "offset" not in request.args:
        return {}
    limit, offset = _validate_pagination_params(get_container().settings.admin_api)
    return {"limit": limit + 1, "offset": offset}


def _optional_page_response(
    rows: list[Any], page: dict[str, int], to_json: Callable[[list[Any]], list[Any]]
) -> Response:
    """Answer with *rows*, read with *page*, and link to the next page if there is one."""
    if not page or len(rows) < page["limit"]:
        return jsonify(to_json(rows))
    limit = page["limit"] - 1
    response = jsonify(to_json(rows[:limit]))
    response.headers["Link"] = build_offset_link_header(
        _listing_url(), request.args, page["offset"], limit
    )
    return response


def _parse_bool_param(name: str) -> bool | None:
    """Parse a boolean query parameter, raising 400 on anything else."""
    raw = request.args.get(name)
    if raw is None:
        return None
    if raw.lower() not in ("true", "false", "1", "0"):
        raise AcmeProblem("about:blank", f"'{name}' must be true or false", status=400)
    return raw.lower() in ("true", "1")


admin_bp = Blueprint("admin_api", __name__)


@admin_bp.before_request
def _require_json_object() -> None:
    """Reject non-dict JSON bodies on mutating requests."""
    if request.method in ("POST", "PATCH", "PUT"):
        ct = request.content_type or ""
        if "json" in ct:
            data = _json_body()
            if not isinstance(data, dict):
                raise AcmeProblem(
                    "about:blank",
                    "Request body must be a JSON object",
                    status=400,
                )


@admin_bp.before_request
def _reject_nul_characters() -> None:
    """Refuse NUL characters and unpaired surrogates in the query, the path and the JSON body.

    PostgreSQL text cannot hold either: such a value would fail in the query (HTTP 500)
    instead of being refused as invalid input.
    """
    values: list[Any] = [*request.args.keys(), *request.args.values()]
    values += [v for v in (request.view_args or {}).values() if isinstance(v, str)]
    if request.method in ("POST", "PATCH", "PUT", "DELETE") and "json" in (
        request.content_type or ""
    ):
        values.append(request.get_json(silent=True))
    if contains_invalid_text(values):
        raise AcmeProblem(
            "about:blank",
            "Request must not contain NUL characters or unpaired surrogates",
            status=400,
        )


def _get_admin_service() -> AdminUserService:
    """Return the admin service, raising 503 if admin is not enabled."""
    svc = get_container().admin_service
    if svc is None:
        raise AcmeProblem(
            "about:blank",
            "Admin API is not enabled",
            status=503,
        )
    return svc


@admin_bp.route("/auth/login", methods=["POST"])
def login() -> ResponseReturnValue:
    """Authenticate and return a bearer token."""
    data = _json_body()
    if not data:
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            "Request body must be JSON",
            status=400,
        )

    username = _require_str(data, "username", max_length=128)
    password = _require_str(data, "password", max_length=1000)
    if not username or not password:
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            "Both 'username' and 'password' are required",
            status=400,
        )
    _validate_username(username)

    limiter = get_login_limiter()
    rate_key = f"{request.remote_addr}:{username}"
    limiter.check(rate_key)

    container = get_container()
    try:
        user, token = _get_admin_service().authenticate(
            username,
            password,
            ip_address=request.remote_addr,
        )
    except AcmeProblem:
        limiter.record_failure(rate_key)
        raise
    limiter.record_success(rate_key)
    return jsonify(serialize_login_response(user, token))


@admin_bp.route("/auth/logout", methods=["POST"])
@require_admin_auth
def logout() -> ResponseReturnValue:
    """Revoke the current bearer token."""
    token = request.headers.get("Authorization", "")[7:]
    # The entry has to outlive the token: with a shorter TTL a logged-out token
    # would be accepted again while it is still valid.
    get_token_blacklist().revoke_token(
        token,
        max_age_seconds=get_container().settings.admin_api.token_expiry_seconds,
    )
    return jsonify({"status": "logged_out"}), 200


@admin_bp.route("/login-lockouts", methods=["GET"])
@require_admin_auth
@require_role("admin")
def list_login_lockouts() -> ResponseReturnValue:
    """List the logins blocked after too many failures."""
    page = _optional_page()
    lockouts = get_login_limiter().list_lockouts()
    if page:
        lockouts = lockouts[page["offset"] : page["offset"] + page["limit"]]
    return _optional_page_response(
        lockouts,
        page,
        lambda rows: [{"key": key, "remaining_seconds": left} for key, left in rows],
    )


# A user name may contain slashes, even doubled ones: take the rest of the path as it is.
@admin_bp.route("/login-lockouts/<path:key>", methods=["DELETE"], merge_slashes=False)
@require_admin_auth
@require_role("admin")
def clear_login_lockout(key: str) -> ResponseReturnValue:
    """Let a blocked login try again at once."""
    if not get_login_limiter().clear_lockout(key):
        raise AcmeProblem("about:blank", "No lockout in force for this key", status=404)
    _get_admin_service()._log_action(  # noqa: SLF001
        g.admin_user.id,
        "clear_login_lockout",
        details={"key": key},
        ip_address=request.remote_addr,
    )
    return "", 204


@admin_bp.route("/users", methods=["GET"])
@require_admin_auth
@require_role("admin", "auditor")
def list_users() -> ResponseReturnValue:
    """List all admin users."""
    page = _optional_page()
    users = _get_admin_service().list_users(**page)
    return _optional_page_response(
        users, page, lambda rows: [serialize_admin_user(u) for u in rows]
    )


@admin_bp.route("/users", methods=["POST"])
@require_admin_auth
@require_role("admin")
def create_user() -> ResponseReturnValue:
    """Create a new admin user."""
    data = _json_body()
    if not data:
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            "Request body must be JSON",
            status=400,
        )

    username = _require_str(data, "username", max_length=ADMIN_USERNAME_MAX_LENGTH)
    email = _require_str(data, "email", max_length=512)
    role_str = _require_str(data, "role") if "role" in data else "auditor"

    if not username or not email:
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            "Both 'username' and 'email' are required",
            status=400,
        )
    _validate_username(username)
    _validate_email(email)

    try:
        role = AdminRole(role_str)
    except ValueError:
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            f"Invalid role '{role_str}'. Must be 'admin' or 'auditor'",
            status=400,
        ) from None

    container = get_container()
    user, password = _get_admin_service().create_user(
        username,
        email,
        role,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )

    resp = serialize_admin_user(user)
    resp["password"] = password
    return jsonify(resp), 201


@admin_bp.route("/users/<uuid:user_id>", methods=["GET"])
@require_admin_auth
@require_role("admin", "auditor")
def get_user(user_id: UUID) -> ResponseReturnValue:
    """Get a specific admin user."""
    container = get_container()
    user = _get_admin_service().get_user(user_id)
    return jsonify(serialize_admin_user(user))


@admin_bp.route("/users/<uuid:user_id>", methods=["PATCH"])
@require_admin_auth
@require_role("admin")
def update_user(user_id: UUID) -> ResponseReturnValue:
    """Update an admin user (enable/disable, role or e-mail change)."""
    data = _json_body()
    if not data:
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            "Request body must be JSON",
            status=400,
        )

    kwargs: dict[str, Any] = {}
    if "enabled" in data:
        kwargs["enabled"] = _require_strict_bool(data, "enabled")
    if "role" in data:
        try:
            kwargs["role"] = AdminRole(data["role"])
        except ValueError:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                f"Invalid role '{data['role']}'. Must be 'admin' or 'auditor'",
                status=400,
            ) from None
    if "email" in data:
        kwargs["email"] = _require_str(data, "email", max_length=512)
        _validate_email(kwargs["email"])

    container = get_container()
    user = _get_admin_service().update_user(
        user_id,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
        **kwargs,
    )
    return jsonify(serialize_admin_user(user))


@admin_bp.route("/users/<uuid:user_id>", methods=["DELETE"])
@require_admin_auth
@require_role("admin")
def delete_user(user_id: UUID) -> ResponseReturnValue:
    """Delete an admin user."""
    container = get_container()
    _get_admin_service().delete_user(
        user_id,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return "", 204


@admin_bp.route("/users/<uuid:user_id>/revoke-sessions", methods=["POST"])
@require_admin_auth
@require_role("admin")
def revoke_user_sessions(user_id: UUID) -> ResponseReturnValue:
    """Invalidate every token of an admin user."""
    user = _get_admin_service().revoke_sessions(
        user_id,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return jsonify(serialize_admin_user(user))


@admin_bp.route("/users/<uuid:user_id>/reset-password", methods=["POST"])
@require_admin_auth
@require_role("admin")
def reset_user_password(user_id: UUID) -> ResponseReturnValue:
    """Give an admin user a new generated password."""
    user, password = _get_admin_service().reset_password(
        user_id,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return jsonify({**serialize_admin_user(user), "password": password})


@admin_bp.route("/me", methods=["GET"])
@require_admin_auth
@require_role("admin", "auditor")
def get_me() -> ResponseReturnValue:
    """Get the current user's profile."""
    return jsonify(serialize_admin_user(g.admin_user))


@admin_bp.route("/me/reset-password", methods=["POST"])
@require_admin_auth
@require_role("admin", "auditor")
def reset_own_password() -> ResponseReturnValue:
    """Reset the current user's password."""
    container = get_container()
    user, password = _get_admin_service().reset_password(
        g.admin_user.id,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    resp = serialize_admin_user(user)
    resp["password"] = password
    return jsonify(resp)


def _audit_log_filters(source: Any) -> dict[str, Any]:  # noqa: ANN401
    """Validate the audit-log filters of a query string or a JSON body.

    ``action`` must be a string, ``user_id`` a UUID, ``since``/``until`` ISO 8601 datetimes;
    empty values are ignored.  The datetimes are handed to PostgreSQL parsed (UTC when naive):
    Python accepts ISO forms (week dates...) that PostgreSQL does not.
    """
    filters: dict[str, Any] = {}
    for key in ("action", "user_id", "since", "until"):
        val = source.get(key)
        if val is None or val == "":
            continue
        if not isinstance(val, str):
            raise AcmeProblem("about:blank", f"'{key}' must be a string", status=400)
        if key == "user_id":
            try:
                val = str(_UUID(val))
            except ValueError:
                raise AcmeProblem(  # noqa: B904
                    "about:blank", "'user_id' must be a valid UUID", status=400
                )
        elif key in ("since", "until"):
            parsed = _parse_iso_datetime(val, key)
            val = parsed if parsed.tzinfo else parsed.replace(tzinfo=_UTC)
        filters[key] = val
    return filters


@admin_bp.route("/audit-log", methods=["GET"])
@require_admin_auth
@require_role("admin", "auditor")
def get_audit_log() -> ResponseReturnValue:
    """View the admin audit log with optional filters.

    Supports cursor-based pagination via ``?cursor=...&limit=...``.
    Falls back to offset-based for backward compatibility.
    """
    container = get_container()
    page_settings = container.settings.admin_api

    # Validate limit
    limit_raw = _parse_int_param("limit")
    if limit_raw is not None:
        if limit_raw < 1:
            raise AcmeProblem("about:blank", "'limit' must be at least 1", status=400)
        if limit_raw > page_settings.max_page_size:
            raise AcmeProblem(
                "about:blank",
                f"'limit' must not exceed {page_settings.max_page_size}",
                status=400,
            )
        limit = limit_raw
    else:
        limit = page_settings.default_page_size

    filters = _audit_log_filters(request.args)

    cursor_param = request.args.get("cursor")
    cursor_id = None
    if cursor_param:
        try:
            cursor_id = decode_cursor(cursor_param)
        except ValueError:
            msg = "about:blank"
            raise AcmeProblem(
                msg,
                "Invalid cursor parameter",
                status=400,
            ) from None

    # Keyset pagination is done in SQL: ids are random UUIDs, so they cannot be compared
    # in Python to continue a created_at-ordered listing.
    if filters:
        entries = _get_admin_service().search_audit_log(
            filters,
            limit + 1,
            before_id=cursor_id,
        )
    else:
        entries = _get_admin_service().get_audit_log(limit + 1, before_id=cursor_id)

    has_next = len(entries) > limit
    entries = entries[:limit]

    data = [serialize_audit_log(e) for e in entries]
    response = jsonify(data)

    if has_next and entries:
        next_cursor = encode_cursor(entries[-1].id)
        link = build_link_header(
            _listing_url(),
            next_cursor,
            limit,
            request.args,
        )
        if link:
            response.headers["Link"] = link
    return response


@admin_bp.route("/nonce-audit", methods=["GET"])
@require_admin_auth
@require_role("admin", "auditor")
def list_consumed_nonces() -> ResponseReturnValue:
    """List the nonces recorded by ``nonce.audit_consumed``, newest first."""
    filters: dict[str, Any] = {
        key: request.args[key] for key in ("nonce", "client_ip") if request.args.get(key)
    }
    for key in ("since", "until"):
        if request.args.get(key):
            parsed = _parse_iso_datetime(request.args[key], key)
            filters[key] = parsed if parsed.tzinfo else parsed.replace(tzinfo=_UTC)
    limit, offset = _validate_pagination_params(get_container().settings.admin_api)
    entries = _get_admin_service().list_consumed_nonces(filters, limit + 1, offset)
    response = jsonify(
        [{**e, "consumed_at": e["consumed_at"].isoformat()} for e in entries[:limit]]
    )
    if len(entries) > limit:
        response.headers["Link"] = build_offset_link_header(
            _listing_url(), request.args, offset, limit
        )
    return response


# -------------------------------------------------------------------
# EAB credential management
# -------------------------------------------------------------------


def _parse_max_accounts(value: Any) -> int | None:  # noqa: ANN401
    """Return the stored form of an account limit: ``None`` inherits, ``0`` is unlimited."""
    if value is None:
        return None
    if value == "unlimited":
        return 0
    if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= _MAX_INTEGER:
        return value
    raise AcmeProblem(
        "about:blank",
        "'max_accounts' must be a positive integer, \"unlimited\" or null",
        status=400,
    )


def _eab_response(cred: EabCredential, *, include_hmac: bool = False) -> dict[str, Any]:
    """Serialize one credential with its account limit and usage."""
    usage = _get_admin_service().eab_usage([cred]).get(cred.id)
    return serialize_eab_credential(cred, include_hmac=include_hmac, usage=usage)


@admin_bp.route("/eab", methods=["GET"])
@require_admin_auth
@require_role("admin")
def list_eab() -> ResponseReturnValue:
    """List the EAB credentials, in pages when ``limit`` or ``offset`` is given."""
    filters: dict[str, Any] = {k: request.args[k] for k in ("kid", "label") if request.args.get(k)}
    revoked = _parse_bool_param("revoked")
    if revoked is not None:
        filters["revoked"] = revoked

    def to_json(creds: list[EabCredential]) -> list[dict[str, Any]]:
        usage = _get_admin_service().eab_usage(creds)
        return [serialize_eab_credential(c, usage=usage.get(c.id)) for c in creds]

    page = _optional_page()
    arguments: dict[str, Any] = {**({"filters": filters} if filters else {}), **page}
    return _optional_page_response(_get_admin_service().list_eab(**arguments), page, to_json)


@admin_bp.route("/eab", methods=["POST"])
@require_admin_auth
@require_role("admin")
@with_description
def create_eab() -> ResponseReturnValue:
    """Create an EAB credential.

    Kid is provided, HMAC key is generated.
    """
    data = _json_body()
    if not data:
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            "Request body must be JSON",
            status=400,
        )

    kid = _require_str(data, "kid", max_length=255)
    if not kid:
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            "'kid' is required",
            status=400,
        )
    _require_printable(kid, "kid")

    label = _require_str(data, "label", max_length=EAB_LABEL_MAX_LENGTH) if "label" in data else ""
    _require_printable(label, "label")

    limit = {}
    if "max_accounts" in data:
        limit["max_accounts"] = _parse_max_accounts(data["max_accounts"])

    cred = _get_admin_service().create_eab(
        kid,
        label=label,
        **limit,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )

    return jsonify(_eab_response(cred, include_hmac=True)), 201


@admin_bp.route("/eab/<uuid:cred_id>", methods=["GET"])
@require_admin_auth
@require_role("admin")
def get_eab(cred_id: UUID) -> ResponseReturnValue:
    """Get a specific EAB credential."""
    container = get_container()
    cred = _get_admin_service().get_eab(cred_id)
    return jsonify(_eab_response(cred))


@admin_bp.route("/eab/<uuid:cred_id>", methods=["PATCH"])
@require_admin_auth
@require_role("admin")
@with_description
def update_eab(cred_id: UUID) -> ResponseReturnValue:
    """Change the label or the account limit of an EAB credential."""
    data = _json_body() or {}
    if "label" not in data and "max_accounts" not in data:
        raise AcmeProblem("about:blank", "'label' or 'max_accounts' is required", status=400)
    # Check both values before writing either of them.
    label = _require_str(data, "label", max_length=EAB_LABEL_MAX_LENGTH)
    _require_printable(label, "label")
    max_accounts = _parse_max_accounts(data.get("max_accounts"))

    service = _get_admin_service()
    actor = {"actor_id": g.admin_user.id, "ip_address": request.remote_addr}
    if "label" in data:
        cred = service.set_eab_label(cred_id, label, **actor)
    if "max_accounts" in data:
        cred = service.set_eab_max_accounts(cred_id, max_accounts, **actor)
    return jsonify(_eab_response(cred))


@admin_bp.route("/eab/<uuid:cred_id>/rotate-hmac", methods=["POST"])
@require_admin_auth
@require_role("admin")
@with_description
def rotate_eab_hmac(cred_id: UUID) -> ResponseReturnValue:
    """Replace the HMAC key; the new one is only shown in this response."""
    cred = _get_admin_service().rotate_eab_hmac(
        cred_id,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return jsonify(_eab_response(cred, include_hmac=True))


@admin_bp.route("/eab/<uuid:cred_id>/revoke", methods=["POST"])
@require_admin_auth
@require_role("admin")
@with_description
def revoke_eab(cred_id: UUID) -> ResponseReturnValue:
    """Revoke an EAB credential."""
    container = get_container()
    cred = _get_admin_service().revoke_eab(
        cred_id,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return jsonify(_eab_response(cred))


# -------------------------------------------------------------------
# EAB ↔ Allowed Identifier linkage
# -------------------------------------------------------------------


@admin_bp.route(
    "/eab/<uuid:cred_id>/allowed-identifiers",
    methods=["GET"],
)
@require_admin_auth
@require_role("admin")
def list_eab_identifiers(
    cred_id: UUID,
) -> ResponseReturnValue:
    """List allowed identifiers linked to an EAB credential."""
    page = _optional_page()
    idents = _get_admin_service().list_eab_identifiers(cred_id, **page)
    return _optional_page_response(
        idents, page, lambda rows: [serialize_allowed_identifier(i) for i in rows]
    )


@admin_bp.route(
    "/eab/<uuid:cred_id>/allowed-identifiers/<uuid:identifier_id>",
    methods=["PUT"],
)
@require_admin_auth
@require_role("admin")
@with_description
def add_eab_identifier(
    cred_id: UUID,
    identifier_id: UUID,
) -> ResponseReturnValue:
    """Associate an allowed identifier with an EAB credential."""
    _get_admin_service().add_eab_identifier(
        cred_id,
        identifier_id,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return "", 204


@admin_bp.route(
    "/eab/<uuid:cred_id>/allowed-identifiers/<uuid:identifier_id>",
    methods=["DELETE"],
)
@require_admin_auth
@require_role("admin")
@with_description
def remove_eab_identifier(
    cred_id: UUID,
    identifier_id: UUID,
) -> ResponseReturnValue:
    """Remove an identifier association from an EAB credential."""
    _get_admin_service().remove_eab_identifier(
        cred_id,
        identifier_id,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return "", 204


# -------------------------------------------------------------------
# EAB ↔ CSR Profile linkage
# -------------------------------------------------------------------


@admin_bp.route(
    "/eab/<uuid:cred_id>/csr-profile/<uuid:profile_id>",
    methods=["PUT"],
)
@require_admin_auth
@require_role("admin")
def assign_eab_csr_profile(
    cred_id: UUID,
    profile_id: UUID,
) -> ResponseReturnValue:
    """Assign a CSR profile to an EAB credential."""
    _get_admin_service().assign_eab_csr_profile(
        cred_id,
        profile_id,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return "", 204


@admin_bp.route(
    "/eab/<uuid:cred_id>/csr-profile/<uuid:profile_id>",
    methods=["DELETE"],
)
@require_admin_auth
@require_role("admin")
def unassign_eab_csr_profile(
    cred_id: UUID,
    profile_id: UUID,
) -> ResponseReturnValue:
    """Remove the CSR profile assignment from an EAB credential."""
    _get_admin_service().unassign_eab_csr_profile(
        cred_id,
        profile_id,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return "", 204


@admin_bp.route(
    "/eab/<uuid:cred_id>/csr-profile",
    methods=["GET"],
)
@require_admin_auth
@require_role("admin")
def get_eab_csr_profile(
    cred_id: UUID,
) -> ResponseReturnValue:
    """Get the CSR profile assigned to an EAB credential."""
    profile = _get_admin_service().get_eab_csr_profile(cred_id)
    if profile is None:
        return jsonify(None)
    return jsonify(serialize_csr_profile(profile))


# -------------------------------------------------------------------
# Allowed identifier management
# -------------------------------------------------------------------


@admin_bp.route("/allowed-identifiers", methods=["GET"])
@require_admin_auth
@require_role("admin")
def list_allowed_identifiers() -> ResponseReturnValue:
    """List the allowed identifiers with associated accounts."""
    filters: dict[str, Any] = {}
    type_val = request.args.get("type")
    if type_val:
        if type_val not in ("dns", "ip"):
            raise AcmeProblem("about:blank", "'type' must be 'dns' or 'ip'", status=400)
        filters["type"] = type_val
    value = _parse_identifier_param("value")
    if value is not None:
        filters["values"] = sorted({value, request.args["value"].strip().lower()})

    page = _optional_page()
    arguments: dict[str, Any] = {**({"filters": filters} if filters else {}), **page}
    return _optional_page_response(
        _get_admin_service().list_allowed_identifiers(**arguments),
        page,
        lambda rows: [serialize_allowed_identifier(ident, accounts) for ident, accounts in rows],
    )


@admin_bp.route("/allowed-identifiers", methods=["POST"])
@require_admin_auth
@require_role("admin")
@with_description
def create_allowed_identifier() -> ResponseReturnValue:
    """Create a new allowed identifier."""
    data = _json_body()
    if not data:
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            "Request body must be JSON",
            status=400,
        )

    id_type = _require_str(data, "type")
    id_value = _require_str(data, "value")
    if not id_type or not id_value:
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            "Both 'type' and 'value' are required",
            status=400,
        )

    container = get_container()
    ident = _get_admin_service().create_allowed_identifier(
        id_type,
        id_value,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return jsonify(serialize_allowed_identifier(ident)), 201


@admin_bp.route(
    "/allowed-identifiers/<uuid:identifier_id>",
    methods=["GET"],
)
@require_admin_auth
@require_role("admin")
def get_allowed_identifier(
    identifier_id: UUID,
) -> ResponseReturnValue:
    """Get an allowed identifier with its associated accounts."""
    container = get_container()
    ident, acct_ids = _get_admin_service().get_allowed_identifier(identifier_id)
    return jsonify(serialize_allowed_identifier(ident, acct_ids))


@admin_bp.route(
    "/allowed-identifiers/<uuid:identifier_id>",
    methods=["DELETE"],
)
@require_admin_auth
@require_role("admin")
@with_description
def delete_allowed_identifier(
    identifier_id: UUID,
) -> ResponseReturnValue:
    """Delete an allowed identifier (cascades associations)."""
    container = get_container()
    _get_admin_service().delete_allowed_identifier(
        identifier_id,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return "", 204


@admin_bp.route(
    "/allowed-identifiers/<uuid:identifier_id>/accounts/<uuid:account_id>",
    methods=["PUT"],
)
@require_admin_auth
@require_role("admin")
@with_description
def add_identifier_account(
    identifier_id: UUID,
    account_id: UUID,
) -> ResponseReturnValue:
    """Associate an allowed identifier with an ACME account."""
    container = get_container()
    _get_admin_service().add_identifier_account(
        identifier_id,
        account_id,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return "", 204


@admin_bp.route(
    "/allowed-identifiers/<uuid:identifier_id>/accounts/<uuid:account_id>",
    methods=["DELETE"],
)
@require_admin_auth
@require_role("admin")
@with_description
def remove_identifier_account(
    identifier_id: UUID,
    account_id: UUID,
) -> ResponseReturnValue:
    """Remove an identifier-account association."""
    container = get_container()
    _get_admin_service().remove_identifier_account(
        identifier_id,
        account_id,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return "", 204


@admin_bp.route(
    "/accounts/<uuid:account_id>/allowed-identifiers",
    methods=["GET"],
)
@require_admin_auth
@require_role("admin")
def list_account_identifiers(
    account_id: UUID,
) -> ResponseReturnValue:
    """List allowed identifiers for a specific ACME account."""
    container = get_container()
    acct_repo = getattr(container, "accounts", None)
    if acct_repo is not None and acct_repo.find_by_id(account_id) is None:
        raise AcmeProblem("about:blank", "Account not found", status=404)
    page = _optional_page()
    idents = _get_admin_service().list_account_identifiers(account_id, **page)
    return _optional_page_response(
        idents, page, lambda rows: [serialize_allowed_identifier(i) for i in rows]
    )


# -------------------------------------------------------------------
# CRL management
# -------------------------------------------------------------------


@admin_bp.route("/crl", methods=["GET"])
@require_admin_auth
@require_role("admin", "auditor")
def get_crl_status() -> ResponseReturnValue:
    """Return the CRL health status without rebuilding it."""
    crl_manager = get_container().crl_manager
    if crl_manager is None:
        raise AcmeProblem("about:blank", "CRL is not enabled", status=503)
    return jsonify(crl_manager.health_status())


@admin_bp.route("/crl/rebuild", methods=["POST"])
@require_admin_auth
@require_role("admin")
def rebuild_crl() -> ResponseReturnValue:
    """Force a CRL rebuild."""
    container = get_container()
    if container.crl_manager is None:
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            "CRL is not enabled",
            status=503,
        )
    container.crl_manager.force_rebuild()

    _get_admin_service()._log_action(  # noqa: SLF001
        g.admin_user.id,
        "crl_rebuild",
        ip_address=request.remote_addr,
    )

    return jsonify(container.crl_manager.health_status())


# -------------------------------------------------------------------
# CSR profile management
# -------------------------------------------------------------------


@admin_bp.route("/csr-profiles", methods=["GET"])
@require_admin_auth
@require_role("admin", "auditor")
def list_csr_profiles() -> ResponseReturnValue:
    """List all CSR profiles."""
    page = _optional_page()
    profiles = _get_admin_service().list_csr_profiles(**page)
    return _optional_page_response(
        profiles, page, lambda rows: [serialize_csr_profile(p) for p in rows]
    )


@admin_bp.route("/csr-profiles", methods=["POST"])
@admin_bp.route("/csr-profile", methods=["POST"])
@require_admin_auth
@require_role("admin")
def create_csr_profile() -> ResponseReturnValue:
    """Create a new CSR profile."""
    data = _json_body()
    if not data:
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            "Request body must be JSON",
            status=400,
        )

    name, description = _profile_name_and_description(data)

    profile_data = data.get("profile_data")
    if not isinstance(profile_data, dict):
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            "'profile_data' must be a JSON object",
            status=400,
        )

    container = get_container()
    profile = _get_admin_service().create_csr_profile(
        name,
        profile_data,
        description=description,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return jsonify(serialize_csr_profile(profile)), 201


@admin_bp.route(
    "/csr-profiles/<uuid:profile_id>/validate",
    methods=["POST"],
)
@require_admin_auth
@require_role("admin", "auditor")
def validate_csr_profile(
    profile_id: UUID,
) -> ResponseReturnValue:
    """Dry-run validate a CSR against a profile without issuing."""
    data = _json_body()
    if not data:
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            "Request body must be JSON",
            status=400,
        )

    csr_b64 = data.get("csr", "")
    if not csr_b64:
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            "'csr' (base64-DER) is required",
            status=400,
        )

    container = get_container()
    result = _get_admin_service().validate_csr(
        profile_id,
        csr_b64,
    )
    return jsonify(result)


@admin_bp.route(
    "/csr-profiles/<uuid:profile_id>",
    methods=["GET"],
)
@require_admin_auth
@require_role("admin", "auditor")
def get_csr_profile(
    profile_id: UUID,
) -> ResponseReturnValue:
    """Get a specific CSR profile with associated accounts."""
    container = get_container()
    profile, account_ids = _get_admin_service().get_csr_profile(profile_id)
    return jsonify(serialize_csr_profile(profile, account_ids))


@admin_bp.route(
    "/csr-profiles/<uuid:profile_id>",
    methods=["PUT"],
)
@admin_bp.route(
    "/csr-profile/<uuid:profile_id>",
    methods=["PUT"],
)
@require_admin_auth
@require_role("admin")
def update_csr_profile(
    profile_id: UUID,
) -> ResponseReturnValue:
    """Update a CSR profile (full replacement)."""
    data = _json_body()
    if not data:
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            "Request body must be JSON",
            status=400,
        )

    name, description = _profile_name_and_description(data)

    profile_data = data.get("profile_data")
    if not isinstance(profile_data, dict):
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            "'profile_data' must be a JSON object",
            status=400,
        )

    container = get_container()
    profile = _get_admin_service().update_csr_profile(
        profile_id,
        name,
        profile_data,
        description=description,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return jsonify(serialize_csr_profile(profile))


@admin_bp.route(
    "/csr-profiles/<uuid:profile_id>",
    methods=["DELETE"],
)
@require_admin_auth
@require_role("admin")
def delete_csr_profile(
    profile_id: UUID,
) -> ResponseReturnValue:
    """Delete a CSR profile."""
    container = get_container()
    _get_admin_service().delete_csr_profile(
        profile_id,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return "", 204


@admin_bp.route(
    "/csr-profiles/<uuid:profile_id>/accounts/<uuid:account_id>",
    methods=["PUT"],
)
@require_admin_auth
@require_role("admin")
def assign_profile_account(
    profile_id: UUID,
    account_id: UUID,
) -> ResponseReturnValue:
    """Assign a CSR profile to an ACME account."""
    container = get_container()
    _get_admin_service().assign_profile_to_account(
        profile_id,
        account_id,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return "", 204


@admin_bp.route(
    "/csr-profiles/<uuid:profile_id>/accounts/<uuid:account_id>",
    methods=["DELETE"],
)
@require_admin_auth
@require_role("admin")
def unassign_profile_account(
    profile_id: UUID,
    account_id: UUID,
) -> ResponseReturnValue:
    """Remove a CSR profile assignment from an account."""
    container = get_container()
    _get_admin_service().unassign_profile_from_account(
        profile_id,
        account_id,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return "", 204


@admin_bp.route(
    "/accounts/<uuid:account_id>/csr-profile",
    methods=["GET"],
)
@require_admin_auth
@require_role("admin", "auditor")
def get_account_csr_profile(
    account_id: UUID,
) -> ResponseReturnValue:
    """Get the CSR profile assigned to an ACME account."""
    container = get_container()
    acct_repo = getattr(container, "accounts", None)
    if acct_repo is not None and acct_repo.find_by_id(account_id) is None:
        raise AcmeProblem("about:blank", "Account not found", status=404)
    profile = _get_admin_service().get_account_csr_profile(
        account_id,
    )
    if profile is None:
        return jsonify(None)
    return jsonify(serialize_csr_profile(profile))


# -------------------------------------------------------------------
# Notification management
# -------------------------------------------------------------------


@admin_bp.route("/notifications", methods=["GET"])
@require_admin_auth
@require_role("admin")
def list_notifications() -> ResponseReturnValue:
    """List notifications with optional filters and pagination."""
    container = get_container()
    page_settings = container.settings.admin_api

    status = request.args.get("status")
    valid_statuses = ("pending", "sent", "failed")
    if status is not None and status not in valid_statuses:
        raise AcmeProblem(
            "about:blank",
            f"Invalid status '{status}'. Must be one of: {', '.join(valid_statuses)}",
            status=400,
        )

    limit, offset = _validate_pagination_params(page_settings)
    notifications = _get_admin_service().list_notifications(
        status,
        limit + 1,
        offset,
    )

    has_next = len(notifications) > limit
    notifications = notifications[:limit]

    data = [serialize_notification(n) for n in notifications]
    response = jsonify(data)

    if has_next:
        response.headers["Link"] = build_offset_link_header(
            _listing_url(), request.args, offset, limit
        )
    return response


@admin_bp.route("/notifications/retry", methods=["POST"])
@require_admin_auth
@require_role("admin")
def retry_notifications() -> ResponseReturnValue:
    """Retry failed notifications."""
    container = get_container()
    count = _get_admin_service().retry_failed_notifications()

    _get_admin_service()._log_action(  # noqa: SLF001
        g.admin_user.id,
        "retry_notifications",
        details={"count": count},
        ip_address=request.remote_addr,
    )

    return jsonify({"retried": count})


@admin_bp.route("/notifications/<uuid:notification_id>/retry", methods=["POST"])
@require_admin_auth
@require_role("admin")
def retry_notification(notification_id: UUID) -> ResponseReturnValue:
    """Resend one failed notification."""
    notification = _get_admin_service().retry_notification(
        notification_id,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return jsonify(serialize_notification(notification))


@admin_bp.route("/notifications/test", methods=["POST"])
@require_admin_auth
@require_role("admin")
def send_test_notification() -> ResponseReturnValue:
    """Send a test message to the address of the current user."""
    _get_admin_service().send_test_notification(g.admin_user, ip_address=request.remote_addr)
    return jsonify({"recipient": g.admin_user.email})


@admin_bp.route("/notifications/purge", methods=["POST"])
@require_admin_auth
@require_role("admin")
def purge_notifications() -> ResponseReturnValue:
    """Purge old sent notifications."""
    data = _json_body() or {}
    days = data.get("days", 30)
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= _MAX_PURGE_DAYS:
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            f"'days' must be an integer between 1 and {_MAX_PURGE_DAYS}",
            status=400,
        )

    container = get_container()
    count = _get_admin_service().purge_notifications(days)

    _get_admin_service()._log_action(  # noqa: SLF001
        g.admin_user.id,
        "purge_notifications",
        details={"days": days, "count": count},
        ip_address=request.remote_addr,
    )

    return jsonify({"purged": count})


# -------------------------------------------------------------------
# ACME account inspection
# -------------------------------------------------------------------


_ACCOUNT_STATUSES = ("valid", "deactivated", "revoked")


def _is_redacted_role() -> bool:
    """Auditor role sees the redacted view (no JWK)."""
    return g.admin_user.role.value == AdminRole.AUDITOR.value


@admin_bp.route("/accounts", methods=["GET"])
@require_admin_auth
@require_role("admin", "auditor")
def list_accounts() -> ResponseReturnValue:
    """List ACME accounts with optional filters."""
    container = get_container()
    page_settings = container.settings.admin_api

    filters: dict[str, Any] = {}

    status_val = request.args.get("status")
    if status_val is not None:
        if status_val not in _ACCOUNT_STATUSES:
            raise AcmeProblem(
                "about:blank",
                f"Invalid status '{status_val}'. Must be one of: {', '.join(_ACCOUNT_STATUSES)}",
                status=400,
            )
        filters["status"] = status_val

    if _parse_bool_param("eab_only"):
        filters["eab_only"] = True

    eab_kid = request.args.get("eab_kid")
    if eab_kid:
        filters["eab_kid"] = eab_kid

    contact = request.args.get("contact")
    if contact:
        filters["contact"] = contact

    for key in ("created_before", "created_after"):
        val = request.args.get(key)
        if val:
            filters[key] = _parse_iso_datetime(val, key)

    limit, offset = _validate_pagination_params(page_settings)

    accounts, eab_kids = _get_admin_service().list_accounts(
        filters,
        limit + 1,
        offset,
    )

    has_next = len(accounts) > limit
    accounts = accounts[:limit]

    redacted = _is_redacted_role()
    data = [serialize_account(a, eab_kid=eab_kids.get(a.id), redacted=redacted) for a in accounts]
    response = jsonify(data)

    if has_next:
        response.headers["Link"] = build_offset_link_header(
            _listing_url(), request.args, offset, limit
        )
    return response


@admin_bp.route("/accounts/<uuid:account_id>", methods=["GET"])
@require_admin_auth
@require_role("admin", "auditor")
def get_account(account_id: UUID) -> ResponseReturnValue:
    """Get an ACME account by ID, including contacts, EAB kid, and CSR profile."""
    account, contacts, eab_kid, profile_id = _get_admin_service().get_account(account_id)
    return jsonify(
        serialize_account(
            account,
            contacts=contacts,
            eab_kid=eab_kid,
            csr_profile_id=profile_id,
            redacted=_is_redacted_role(),
        ),
    )


@admin_bp.route("/accounts/<uuid:account_id>/contacts", methods=["PUT"])
@require_admin_auth
@require_role("admin")
@with_description
def replace_account_contacts(account_id: UUID) -> ResponseReturnValue:
    """Replace every contact of an ACME account."""
    contacts = (_json_body() or {}).get("contacts")
    if not isinstance(contacts, list):
        raise AcmeProblem(
            "about:blank", "'contacts' must be a list of mailto: addresses", status=400
        )
    _get_admin_service().replace_account_contacts(
        account_id,
        contacts,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return get_account(account_id)


@admin_bp.route("/accounts/<uuid:account_id>/check-identifier", methods=["GET"])
@require_admin_auth
@require_role("admin", "auditor")
def check_account_identifier(account_id: UUID) -> ResponseReturnValue:
    """Tell whether an account may order an identifier, and if not, why."""
    value = request.args.get("value", "")
    if not value:
        raise AcmeProblem("about:blank", "'value' is required", status=400)
    kind = request.args.get("type")
    if kind is None:
        try:
            _ip_address(value)
            kind = "ip"
        except ValueError:
            kind = "dns"
    elif kind not in ("dns", "ip"):
        raise AcmeProblem("about:blank", "'type' must be 'dns' or 'ip'", status=400)

    account = _get_admin_service().get_account(account_id)[0]
    identifier, problems = get_container().order_service.check_identifier(account_id, kind, value)
    if account.status != AccountStatus.VALID:
        problems.insert(
            0,
            {
                "rule": "account",
                "type": UNAUTHORIZED,
                "detail": f"The account is {account.status.value}",
            },
        )
    return jsonify(
        {
            "identifier": {"type": kind, "value": identifier.value if identifier else value},
            "allowed": not problems,
            "problems": problems,
        }
    )


@admin_bp.route("/accounts/<uuid:account_id>/revoke", methods=["POST"])
@require_admin_auth
@require_role("admin")
@with_description
def revoke_account(account_id: UUID) -> ResponseReturnValue:
    """Revoke one ACME account; its certificates are left alone."""
    data = _json_body() or {}
    reason = _require_str(data, "reason", max_length=255)
    if any(_unicodedata.category(ch) in ("Cc", "Zl", "Zp") for ch in reason):
        # It is written to the logs: a line break would forge an entry.
        raise AcmeProblem(
            "about:blank",
            "'reason' must not contain line breaks or control characters",
            status=400,
        )
    account, eab_kid = _get_admin_service().revoke_account(
        account_id,
        reason=reason,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return jsonify(serialize_account(account, eab_kid=eab_kid))


# -------------------------------------------------------------------
# ACME order inspection
# -------------------------------------------------------------------


@admin_bp.route("/orders", methods=["GET"])
@require_admin_auth
@require_role("admin", "auditor")
def list_orders() -> ResponseReturnValue:
    """List ACME orders with optional filters, newest first."""
    filters: dict[str, Any] = {}

    status_val = request.args.get("status")
    if status_val is not None:
        valid = [s.value for s in OrderStatus]
        if status_val not in valid:
            raise AcmeProblem(
                "about:blank",
                f"Invalid status '{status_val}'. Must be one of: {', '.join(valid)}",
                status=400,
            )
        filters["status"] = status_val

    account_id = request.args.get("account_id")
    if account_id:
        try:
            filters["account_id"] = _UUID(account_id)
        except ValueError:
            raise AcmeProblem("about:blank", "'account_id' must be a UUID", status=400) from None

    domain = _parse_identifier_param("domain")
    if domain is not None:
        filters["domain"] = domain

    for key in ("created_before", "created_after"):
        val = request.args.get(key)
        if val:
            parsed = _parse_iso_datetime(val, key)
            filters[key] = parsed if parsed.tzinfo else parsed.replace(tzinfo=_UTC)

    limit, offset = _validate_pagination_params(get_container().settings.admin_api)
    orders = _get_admin_service().search_orders(filters, limit + 1, offset)
    has_next = len(orders) > limit

    response = jsonify([serialize_order(o) for o in orders[:limit]])
    if has_next:
        response.headers["Link"] = build_offset_link_header(
            _listing_url(), request.args, offset, limit
        )
    return response


@admin_bp.route("/orders/<uuid:order_id>", methods=["GET"])
@require_admin_auth
@require_role("admin", "auditor")
def get_order(order_id: UUID) -> ResponseReturnValue:
    """Get an ACME order with its authorizations, challenges and validation errors."""
    order, authorizations = _get_admin_service().get_order(order_id)
    result = serialize_order(order)
    result["authorizations"] = [
        serialize_authorization(authz, challenges) for authz, challenges in authorizations
    ]
    return jsonify(result)


@admin_bp.route("/orders/<uuid:order_id>/cancel", methods=["POST"])
@require_admin_auth
@require_role("admin")
@with_description
def cancel_order(order_id: UUID) -> ResponseReturnValue:
    """Cancel a pending or ready order; its account is left alone."""
    order = _get_admin_service().cancel_order(
        order_id,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return jsonify(serialize_order(order))


# -------------------------------------------------------------------
# ACME authorizations
# -------------------------------------------------------------------


@admin_bp.route("/accounts/<uuid:account_id>/authorizations", methods=["GET"])
@require_admin_auth
@require_role("admin", "auditor")
def list_account_authorizations(account_id: UUID) -> ResponseReturnValue:
    """List the authorizations of an ACME account, newest first."""
    status = None
    status_val = request.args.get("status")
    if status_val is not None:
        try:
            status = AuthorizationStatus(status_val)
        except ValueError:
            valid = ", ".join(s.value for s in AuthorizationStatus)
            raise AcmeProblem(
                "about:blank",
                f"Invalid status '{status_val}'. Must be one of: {valid}",
                status=400,
            ) from None

    limit, offset = _validate_pagination_params(get_container().settings.admin_api)
    found = _get_admin_service().list_account_authorizations(account_id, status, limit + 1, offset)
    response = jsonify([serialize_authorization(a) for a in found[:limit]])
    if len(found) > limit:
        response.headers["Link"] = build_offset_link_header(
            _listing_url(), request.args, offset, limit
        )
    return response


@admin_bp.route("/authorizations/<uuid:authz_id>/deactivate", methods=["POST"])
@require_admin_auth
@require_role("admin")
@with_description
def deactivate_authorization(authz_id: UUID) -> ResponseReturnValue:
    """Deactivate a pending or valid authorization and invalidate its open orders."""
    authz, challenges = _get_admin_service().deactivate_authorization(
        authz_id,
        actor_id=g.admin_user.id,
        ip_address=request.remote_addr,
    )
    return jsonify(serialize_authorization(authz, challenges))


# -------------------------------------------------------------------
# Certificate search & inventory
# -------------------------------------------------------------------


def _certificate_filters() -> dict[str, Any]:
    """Return the certificate filters of the query string, as the repository takes them."""
    filters: dict[str, Any] = {}
    for key in (
        "account_id",
        "serial",
        "fingerprint",
        "domain",
        "eab_kid",
    ):
        val = request.args.get(key)
        if val:
            filters[key] = val
    if "domain" in filters:
        filters["domain"] = _normalize_identifier(filters["domain"], "domain")
    if "account_id" in filters:
        try:
            filters["account_id"] = str(_UUID(filters["account_id"]))
        except ValueError:
            raise AcmeProblem("about:blank", "'account_id' must be a UUID", status=400) from None

    # Validate status
    cert_status = request.args.get("status")
    valid_cert_statuses = ("active", "revoked", "expired")
    if cert_status is not None and cert_status not in valid_cert_statuses:
        raise AcmeProblem(
            "about:blank",
            f"Invalid status '{cert_status}'. Must be one of: {', '.join(valid_cert_statuses)}",
            status=400,
        )
    if cert_status:
        filters["status"] = cert_status

    key_hash = request.args.get("public_key_fingerprint")
    if key_hash:
        filters["public_key_fingerprint"] = _normalize_sha256(key_hash, "public_key_fingerprint")

    for key in ("expiring_before", "issued_before", "issued_after"):
        val = request.args.get(key)
        if val:
            # Hand PostgreSQL the parsed value: Python accepts ISO forms (week dates...) it does not
            parsed = _parse_iso_datetime(val, key)
            filters[key] = parsed if parsed.tzinfo else parsed.replace(tzinfo=_UTC)
    return filters


@admin_bp.route("/certificates", methods=["GET"])
@require_admin_auth
@require_role("admin", "auditor")
def search_certificates() -> ResponseReturnValue:
    """Search certificates with filters and pagination."""
    container = get_container()
    page_settings = container.settings.admin_api
    filters = _certificate_filters()
    limit, offset = _validate_pagination_params(page_settings)

    certs = _get_admin_service().search_certificates(
        filters,
        limit + 1,
        offset,
    )

    has_next = len(certs) > limit
    certs = certs[:limit]

    data = [serialize_certificate(c) for c in certs]
    response = jsonify(data)

    if has_next:
        response.headers["Link"] = build_offset_link_header(
            _listing_url(), request.args, offset, limit
        )
    return response


@admin_bp.route("/certificates/export", methods=["GET"])
@require_admin_auth
@require_role("admin", "auditor")
def export_certificates() -> ResponseReturnValue:
    """Stream every matching certificate as NDJSON or CSV."""
    filters = _certificate_filters()
    export_format = request.args.get("format", "ndjson")
    if export_format not in ("ndjson", "csv"):
        raise AcmeProblem("about:blank", "'format' must be ndjson or csv", status=400)
    # The first page is read now, so that a failure still gets an error response.
    count, pages = _get_admin_service().export_certificates(filters)
    _get_admin_service()._log_action(  # noqa: SLF001
        g.admin_user.id,
        "export_certificates",
        details={
            "filters": {
                k: v.isoformat() if isinstance(v, _datetime) else v for k, v in filters.items()
            },
            "format": export_format,
        },
        ip_address=request.remote_addr,
    )
    if export_format == "csv":
        response = Response(certificates_as_csv(pages), mimetype="text/csv")
    else:
        response = Response(certificates_as_ndjson(pages), mimetype="application/x-ndjson")
    response.headers["Content-Disposition"] = f'attachment; filename="certificates.{export_format}"'
    # A proxy that speaks HTTP/1.0 to this server cannot tell a cut transfer from a complete one.
    response.headers["X-Total-Count"] = str(count)
    return response


@admin_bp.route("/certificates/<serial>", methods=["GET"])
@require_admin_auth
@require_role("admin", "auditor")
def get_certificate_by_serial(
    serial: str,
) -> ResponseReturnValue:
    """Get a certificate by serial number."""
    container = get_container()
    cert = _get_admin_service().get_certificate_by_serial(
        serial,
    )
    return jsonify(serialize_certificate(cert))


@admin_bp.route("/certificates/<serial>/pem", methods=["GET"])
@require_admin_auth
@require_role("admin", "auditor")
def get_certificate_pem(serial: str) -> ResponseReturnValue:
    """Download the PEM chain of a certificate, as the ACME client received it."""
    cert = _get_admin_service().get_certificate_by_serial(serial)
    return Response(cert.pem_chain, mimetype="application/pem-certificate-chain")


@admin_bp.route(
    "/certificates/by-fingerprint/<fingerprint>",
    methods=["GET"],
)
@require_admin_auth
@require_role("admin", "auditor")
def get_certificate_by_fingerprint(
    fingerprint: str,
) -> ResponseReturnValue:
    """Get a certificate by its SHA-256 fingerprint (hex)."""
    container = get_container()
    cert = container.certificates.find_by_fingerprint(
        fingerprint,
    )
    if cert is None:
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            f"Certificate with fingerprint '{fingerprint}' not found",
            status=404,
        )
    return jsonify(serialize_certificate(cert))


@admin_bp.route("/certificates/by-id/<uuid:cert_id>", methods=["GET"])
@require_admin_auth
@require_role("admin", "auditor")
def get_certificate_by_id(cert_id: UUID) -> ResponseReturnValue:
    """Get a certificate by its ID, the ``certificate_id`` of an order."""
    return jsonify(serialize_certificate(_get_admin_service().get_certificate(cert_id)))


@admin_bp.route("/certificates/<serial>/revoke", methods=["POST"])
@require_admin_auth
@require_role("admin")
@with_description
def revoke_certificate(serial: str) -> ResponseReturnValue:
    """Revoke one certificate."""
    reason = (_json_body() or {}).get("reason")
    service = _get_admin_service()
    cert = service.get_certificate_by_serial(serial)
    try:
        get_container().certificate_service.revoke_by_admin(cert, reason)
    except AcmeProblem as exc:
        if exc.error_type != ALREADY_REVOKED:
            raise
        raise AcmeProblem(
            "urn:acmeeh:admin:error:conflict", "The certificate is already revoked", status=409
        ) from None
    service._log_action(  # noqa: SLF001
        g.admin_user.id,
        "revoke_certificate",
        details={
            "certificate_id": str(cert.id),
            "serial_number": cert.serial_number,
            "account_id": str(cert.account_id),
            "reason": RevocationReason(reason or 0).name,
        },
        ip_address=request.remote_addr,
    )
    return jsonify(serialize_certificate(service.get_certificate(cert.id)))


# -------------------------------------------------------------------
# Audit log export & enhanced search
# -------------------------------------------------------------------


@admin_bp.route("/audit-log/export", methods=["POST"])
@require_admin_auth
@require_role("admin")
def export_audit_log() -> ResponseReturnValue:
    """Export audit log as NDJSON."""
    filters = _audit_log_filters(_json_body() or {})

    container = get_container()
    export_limit = container.settings.admin_api.max_page_size * 10
    # One more than the cap, to tell "exactly the cap" from "cut at the cap".
    entries = _get_admin_service().search_audit_log(
        filters,
        limit=export_limit + 1,
    )
    truncated = len(entries) > export_limit
    entries = entries[:export_limit]

    def generate() -> Iterator[str]:
        for entry in entries:
            yield (_json.dumps(serialize_audit_log(entry)) + "\n")

    _get_admin_service()._log_action(  # noqa: SLF001
        g.admin_user.id,
        "export_audit_log",
        details={
            "filters": {
                k: v.isoformat() if isinstance(v, _datetime) else v for k, v in filters.items()
            },
            "count": len(entries),
            "truncated": truncated,
        },
        ip_address=request.remote_addr,
    )

    response = Response(
        generate(),
        mimetype="application/x-ndjson",
    )
    if truncated:
        # The newest entries come first: the oldest ones are the ones left out.
        response.headers["X-Export-Truncated"] = "true"
        response.headers["X-Export-Limit"] = str(export_limit)
    return response


# -------------------------------------------------------------------
# Statistics and system status
# -------------------------------------------------------------------


@admin_bp.route("/stats", methods=["GET"])
@require_admin_auth
@require_role("admin", "auditor")
def get_stats() -> ResponseReturnValue:
    """Count the accounts, orders and certificates by state."""
    return jsonify(_get_admin_service().get_stats())


_TIMESERIES_MAX_DAYS = 366


def _date_param(name: str) -> _date | None:
    raw = request.args.get(name)
    if not raw:
        return None
    try:
        return _date.fromisoformat(raw)
    except ValueError:
        raise AcmeProblem(
            "about:blank", f"'{name}' must be a date (YYYY-MM-DD)", status=400
        ) from None


@admin_bp.route("/stats/timeseries", methods=["GET"])
@require_admin_auth
@require_role("admin", "auditor")
def get_timeseries() -> ResponseReturnValue:
    """Count the orders and certificates of each day (UTC)."""
    until = _date_param("until") or _datetime.now(_UTC).date()
    try:
        since = _date_param("since") or until - _timedelta(days=29)
        end = until + _timedelta(days=1)
    except OverflowError:
        raise AcmeProblem("about:blank", "The date is out of range", status=400) from None
    if since > until:
        raise AcmeProblem("about:blank", "'since' must not be after 'until'", status=400)
    if (end - since).days > _TIMESERIES_MAX_DAYS:
        raise AcmeProblem(
            "about:blank", f"The period must not exceed {_TIMESERIES_MAX_DAYS} days", status=400
        )
    return jsonify(
        {
            "since": since.isoformat(),
            "until": until.isoformat(),
            "days": _get_admin_service().get_timeseries(since, until),
        }
    )


@admin_bp.route("/system/status", methods=["GET"])
@require_admin_auth
@require_role("admin")
def get_system_status() -> ResponseReturnValue:
    """Return the runtime details that ``/healthz`` leaves out on purpose."""
    return jsonify(
        collect_system_status(
            get_container(),
            current_app.extensions.get("shutdown_coordinator"),
        )
    )


@admin_bp.route("/system/config", methods=["GET"])
@require_admin_auth
@require_role("admin")
def get_system_config() -> ResponseReturnValue:
    """Return the settings in use in this process, without the secrets."""
    return jsonify(
        {
            "hostname": _socket.gethostname(),
            "pid": _os.getpid(),
            **describe_config(current_app.config["ACMEEH_SETTINGS"]),
        }
    )


@admin_bp.route("/system/reload", methods=["POST"])
@require_admin_auth
@require_role("admin")
@with_description
def reload_config() -> ResponseReturnValue:
    """Have every process read its configuration file again."""
    control = get_container().control_worker
    if control is None:
        raise AcmeProblem("about:blank", "The configuration cannot be reloaded", status=503)
    try:
        applied, restart_required = control.broadcast("reload")
    except CommandFailedError:
        # The reason may quote the file, secrets included.
        log.exception("Configuration reload refused")
        raise AcmeProblem(
            "urn:acmeeh:admin:error:conflict",
            "The configuration file cannot be read or is not valid; the server log has the "
            "reason. Nothing was changed",
            status=409,
        ) from None
    result = {"applied": applied, "restart_required": restart_required}
    _get_admin_service()._log_action(  # noqa: SLF001
        g.admin_user.id, "reload_config", details=dict(result), ip_address=request.remote_addr
    )
    return jsonify(result)


@admin_bp.route("/ca/circuit-breaker/reset", methods=["POST"])
@require_admin_auth
@require_role("admin")
@with_description
def reset_circuit_breaker() -> ResponseReturnValue:
    """Have every process call the CA again without waiting for the recovery timeout."""
    container = get_container()
    if container.control_worker is None or not isinstance(
        container.ca_backend, CircuitBreakerCABackend
    ):
        raise AcmeProblem("about:blank", "There is no circuit breaker to reset", status=503)
    previous = container.control_worker.broadcast("circuit_breaker_reset")
    _get_admin_service()._log_action(  # noqa: SLF001
        g.admin_user.id,
        "reset_circuit_breaker",
        details={"previous_state": previous},
        ip_address=request.remote_addr,
    )
    return jsonify({"previous_state": previous, "state": container.ca_backend.state})


@admin_bp.route("/ca/test-sign", methods=["POST"])
@require_admin_auth
@require_role("admin")
def test_sign() -> ResponseReturnValue:
    """Have the CA sign a throwaway certificate.

    The circuit breaker is bypassed: a failed test must not suspend the
    issuance, and the test has to reach the CA while the circuit is open.
    """
    data = _json_body() or {}
    if data.get("confirm") is not True:
        raise AcmeProblem(
            "about:blank",
            "This issues a real certificate: send 'confirm': true to proceed",
            status=400,
        )
    container = get_container()
    backend = container.ca_backend
    if isinstance(backend, CircuitBreakerCABackend):
        backend = backend.wrapped
    if backend.deferred:
        raise AcmeProblem(
            "about:blank",
            "This CA backend issues in the background and cannot be tested by a request",
            status=409,
        )

    details: dict[str, Any] = {"backend": container.settings.ca.backend}
    started = _time.monotonic()
    error: str | None = None
    try:
        backend.startup_check()
        issued = sign_probe_certificate(backend, container.settings.ca.profiles["default"])
    except Exception as exc:  # noqa: BLE001
        log.warning("CA test signing failed", exc_info=True)
        # It may quote the answer of the CA: any text at all.
        error = storable_text(str(exc))
        details.update(success=False, error=error)
    else:
        details.update(success=True, serial_number=issued.serial_number)
    duration_ms = round((_time.monotonic() - started) * 1000)

    _get_admin_service()._log_action(  # noqa: SLF001
        g.admin_user.id,
        "ca_test_sign",
        details=details,
        ip_address=request.remote_addr,
    )
    if error is not None:
        raise AcmeProblem("about:blank", f"CA test signing failed: {error}", status=502)
    return jsonify(
        {
            "backend": container.settings.ca.backend,
            "serial_number": issued.serial_number,
            "not_before": issued.not_before.isoformat(),
            "not_after": issued.not_after.isoformat(),
            "duration_ms": duration_ms,
        }
    )


# -------------------------------------------------------------------
# Maintenance mode
# -------------------------------------------------------------------


@admin_bp.route("/maintenance", methods=["GET"])
@require_admin_auth
@require_role("admin")
def get_maintenance_status() -> ResponseReturnValue:
    """Get current maintenance mode status."""
    shutdown_coord = current_app.extensions.get(
        "shutdown_coordinator",
    )
    enabled = shutdown_coord.maintenance_mode if shutdown_coord else False
    return jsonify({"maintenance_mode": enabled})


@admin_bp.route("/maintenance", methods=["POST"])
@require_admin_auth
@require_role("admin")
def set_maintenance_mode() -> ResponseReturnValue:
    """Enable or disable maintenance mode.

    Body: ``{"enabled": true}`` or ``{"enabled": false}``.
    """
    data = _json_body()
    if not data or "enabled" not in data:
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            "Request body must include 'enabled' (boolean)",
            status=400,
        )

    enabled = _require_strict_bool(data, "enabled")
    shutdown_coord = current_app.extensions.get(
        "shutdown_coordinator",
    )
    if shutdown_coord is None:
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            "Shutdown coordinator not available",
            status=500,
        )

    shutdown_coord.set_maintenance(enabled)
    security_events.maintenance_mode_changed(
        enabled,
        g.admin_user.username,
    )

    container = get_container()
    _get_admin_service()._log_action(  # noqa: SLF001
        g.admin_user.id,
        "maintenance_mode",
        details={"enabled": enabled},
        ip_address=request.remote_addr,
    )

    return jsonify({"maintenance_mode": enabled})


# -------------------------------------------------------------------
# Bulk certificate revocation
# -------------------------------------------------------------------


_BULK_FILTER_KEYS = frozenset(
    {
        "account_id",
        "domain",
        "eab_kid",
        "public_key_fingerprint",
        "serial_number",
        "serial_numbers",
        "issued_before",
        "issued_after",
        "expiring_before",
    }
)
_BULK_CONFIRM_THRESHOLD = 100
_BULK_REVOKE_LIMIT = 10_000
# A sync gunicorn worker is killed after server.timeout, without an answer or an audit entry.
# One request stops at half of it, and at this many seconds: clients and proxies give up too.
_BULK_REVOKE_SECONDS = 15


def _bulk_certificate_filter(  # noqa: C901, PLR0912
    data: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return the ``filter`` of a bulk request as received, and as the repository takes it.

    Unknown keys and empty filters are refused.  Only active certificates match.
    """
    if "filter" not in data:
        raise AcmeProblem("about:blank", "Request body must include 'filter' object", status=400)
    filt = data["filter"]
    if not isinstance(filt, dict):
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            "'filter' must be a JSON object",
            status=400,
        )
    unknown = sorted(set(filt) - _BULK_FILTER_KEYS)
    if unknown:
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            f"Unknown filter key(s): {', '.join(unknown)}. "
            f"Allowed: {', '.join(sorted(_BULK_FILTER_KEYS))}",
            status=400,
        )
    # Type-check every criterion first: a value of another type (false, 0, {}) would pass a
    # "not empty" test and then be ignored when the query is built, leaving only
    # "status = active", i.e. every active certificate.
    for key in sorted(_BULK_FILTER_KEYS):
        value = filt.get(key)
        if value is None:
            continue
        if key == "serial_numbers":
            if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
                msg = "about:blank"
                raise AcmeProblem(msg, "'serial_numbers' must be a list of strings", status=400)
        elif not isinstance(value, str):
            msg = "about:blank"
            raise AcmeProblem(msg, f"'{key}' must be a string", status=400)
    if not any(filt.get(k) for k in _BULK_FILTER_KEYS):
        msg = "about:blank"
        raise AcmeProblem(
            msg,
            "'filter' must contain at least one non-empty criterion",
            status=400,
        )
    search_filters: dict[str, Any] = {}
    if filt.get("account_id"):
        try:
            search_filters["account_id"] = str(_UUID(str(filt["account_id"])))
        except ValueError:
            msg = "about:blank"
            raise AcmeProblem(msg, "'account_id' must be a UUID", status=400) from None
    if filt.get("domain"):
        search_filters["domain"] = _normalize_identifier(filt["domain"], "domain")
    if filt.get("eab_kid"):
        search_filters["eab_kid"] = filt["eab_kid"]
    if filt.get("public_key_fingerprint"):
        search_filters["public_key_fingerprint"] = _normalize_sha256(
            filt["public_key_fingerprint"], "public_key_fingerprint"
        )
    for key, search_key in (
        ("issued_before", "issued_before"),
        ("issued_after", "issued_after"),
        ("expiring_before", "expiring_before"),
    ):
        if filt.get(key):
            try:
                parsed = _datetime.fromisoformat(str(filt[key]).replace("Z", "+00:00"))
            except ValueError:
                msg = "about:blank"
                raise AcmeProblem(
                    msg,
                    f"'{key}' must be an ISO 8601 timestamp",
                    status=400,
                ) from None
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=_UTC)
            search_filters[search_key] = parsed

    # Normalize serial_number (singular string) → serial_numbers (list)
    serial_numbers = filt.get("serial_numbers")
    if serial_numbers is None and filt.get("serial_number"):
        serial_numbers = [filt["serial_number"]]
    if serial_numbers:
        search_filters["serial_numbers"] = list(serial_numbers)

    # Default to active (non-revoked, non-expired) certificates
    search_filters["status"] = "active"
    return filt, search_filters


def _require_confirm_count(data: dict[str, Any], count: int) -> None:
    """Have the caller repeat *count* when a bulk request matches many certificates."""
    if count > _BULK_CONFIRM_THRESHOLD and data.get("confirm_count") != count:
        raise AcmeProblem(
            "about:blank",
            f"{count} certificates match; repeat the request with "
            f"'confirm_count': {count} to confirm",
            status=409,
        )


@admin_bp.route(
    "/certificates/bulk-revoke",
    methods=["POST"],
)
@require_admin_auth
@require_role("admin")
def bulk_revoke_certificates() -> ResponseReturnValue:  # noqa: C901
    """Revoke multiple certificates matching a filter.

    Body::

        {
            "filter": {
                "account_id": "...",
                "serial_numbers": [...],
                "domain": "...",
                "eab_kid": "...",
                "public_key_fingerprint": "...",
                "issued_before": "...",
                "issued_after": "...",
                "expiring_before": "..."
            },
            "reason": 4,
            "dry_run": false,
            "confirm_count": 120
        }

    Unknown filter keys and empty filters are rejected.  When more than
    ``_BULK_CONFIRM_THRESHOLD`` certificates match, the request
    must repeat the matching count in ``confirm_count`` (run a dry run
    first to obtain it).  At most ``_BULK_REVOKE_LIMIT`` certificates
    are handled, and fewer when time runs out; ``remaining`` counts
    the others.
    """
    started = _time.monotonic()
    data = _json_body() or {}
    filt, search_filters = _bulk_certificate_filter(data)
    reason_code = data.get("reason")
    dry_run = data.get("dry_run", False)

    rev_reason = None
    if reason_code is not None:
        try:
            if isinstance(reason_code, bool) or not isinstance(reason_code, int):
                raise ValueError(reason_code)  # noqa: TRY301
            rev_reason = RevocationReason(reason_code)
            if rev_reason not in ADMIN_REVOCATION_REASONS:
                raise ValueError(reason_code)  # noqa: TRY301
        except ValueError:
            msg = "about:blank"
            codes = ", ".join(str(int(r)) for r in sorted(ADMIN_REVOCATION_REASONS))
            raise AcmeProblem(
                msg,
                f"Invalid revocation reason code: {reason_code}; allowed codes: {codes}",
                status=400,
            ) from None

    container = get_container()

    # Get matching certificates
    certs = _get_admin_service().search_certificates(
        search_filters,
        limit=_BULK_REVOKE_LIMIT,
        offset=0,
    )
    remaining = 0
    if len(certs) == _BULK_REVOKE_LIMIT:
        count = _get_admin_service().count_certificates(search_filters)
        remaining = max(count - len(certs), 0)

    # Defence-in-depth: filter out already-revoked certificates
    certs = [c for c in certs if getattr(c, "revoked_at", None) is None]
    total = len(certs) + remaining

    if dry_run:
        return jsonify(
            {
                "dry_run": True,
                "matching_certificates": total,
                "serial_numbers": [c.serial_number for c in certs[:100]],
            }
        )

    _require_confirm_count(data, total)

    log.warning(
        "Bulk revocation by %s: filter=%s matching=%d",
        g.admin_user.username,
        filt,
        total,
    )

    # Perform revocation through the certificate service so the CA
    # backend, hooks, notifications and metrics are honoured.
    revoked_count = 0
    errors = []
    deadline = started + min(container.settings.server.timeout / 2, _BULK_REVOKE_SECONDS)
    for done, cert in enumerate(certs):
        # At least one, so that repeating the request always gets further.
        if done and _time.monotonic() >= deadline:
            remaining += len(certs) - done
            break
        try:
            container.certificate_service.revoke_by_admin(
                cert,
                rev_reason.value if rev_reason else None,
            )
            revoked_count += 1
        except AcmeProblem as exc:
            errors.append(
                {
                    "serial_number": cert.serial_number,
                    "error": exc.detail,
                }
            )
        except Exception:  # noqa: BLE001
            log.exception("Bulk revocation failed for serial %s", cert.serial_number)
            errors.append(
                {
                    "serial_number": cert.serial_number,
                    "error": "internal error",
                }
            )

    filter_desc = ", ".join(f"{k}={v}" for k, v in filt.items())
    reason_name = rev_reason.name if rev_reason else "unspecified"
    security_events.bulk_revocation(
        g.admin_user.username,
        revoked_count,
        reason=reason_name,
        filter_desc=filter_desc,
    )

    _get_admin_service()._log_action(  # noqa: SLF001
        g.admin_user.id,
        "bulk_revoke",
        details={
            "filter": filt,
            "reason": reason_name,
            "revoked": revoked_count,
            "errors": len(errors),
            **({"remaining": remaining} if remaining else {}),
        },
        ip_address=request.remote_addr,
    )

    return jsonify(
        {
            "revoked": revoked_count,
            "errors": errors[:50] if errors else [],
            "total_matched": total,
            "remaining": remaining,
        }
    )


@admin_bp.route("/certificates/request-renewal", methods=["POST"])
@require_admin_auth
@require_role("admin")
@with_description
def request_renewal() -> ResponseReturnValue:
    """Ask the ACME clients, through ARI, to renew the matching certificates now."""
    data = _json_body() or {}
    filt, search_filters = _bulk_certificate_filter(data)
    dry_run = _require_strict_bool(data, "dry_run") if "dry_run" in data else False
    if get_container().renewal_info_service is None:
        raise AcmeProblem(
            "about:blank", "ARI is not enabled: no client would see the request", status=503
        )
    service = _get_admin_service()
    count, serials = service.preview_renewal(search_filters)
    if dry_run:
        return jsonify({"dry_run": True, "matching_certificates": count, "serial_numbers": serials})
    _require_confirm_count(data, count)
    requested = service.request_renewal(search_filters)
    service._log_action(  # noqa: SLF001
        g.admin_user.id,
        "request_renewal",
        details={"filter": filt, "requested": requested},
        ip_address=request.remote_addr,
    )
    return jsonify({"requested": requested})

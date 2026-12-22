"""Free-text description of an admin operation (ticket number, reason).

:func:`with_description` reads it from the request and keeps it for the duration of the
route; the audit entry written by the service picks it up with :func:`current_description`.
"""

from __future__ import annotations

import functools
import unicodedata
from contextvars import ContextVar
from typing import TYPE_CHECKING, Any

from flask import request

from acmeeh.app.context import get_container
from acmeeh.app.errors import AcmeProblem

if TYPE_CHECKING:
    from collections.abc import Callable

DESCRIPTION_MAX_LENGTH = 1024

_description: ContextVar[str | None] = ContextVar("admin_description", default=None)


def current_description() -> str | None:
    """Return the description of the admin operation in progress, if any."""
    return _description.get()


def _bad_request(detail: str) -> AcmeProblem:
    return AcmeProblem("about:blank", detail, status=400)


def _request_body() -> dict[str, Any]:
    """Return the JSON body; an unreadable one is refused rather than ignored."""
    if not request.get_data(cache=True):
        return {}
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise _bad_request("Request body must be a JSON object sent as application/json")
    return data


def _read_description() -> str | None:
    if "description" in request.args:
        # It would end up in the access logs, and a long one does not fit in a URL.
        raise _bad_request("'description' must be sent in the JSON body, not in the URL")
    value = _request_body().get("description")
    if value is None:
        return None
    if not isinstance(value, str):
        raise _bad_request("'description' must be a string")
    value = value.replace("\r\n", "\n")
    if any(unicodedata.category(ch) == "Cc" and ch != "\n" for ch in value):
        raise _bad_request("'description' must not contain control characters")
    value = value.strip()
    if len(value) > DESCRIPTION_MAX_LENGTH:
        raise _bad_request(f"'description' must not exceed {DESCRIPTION_MAX_LENGTH} characters")
    return value or None


def with_description(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Validate the description of the request and attach it to the audit entry.

    Must be applied after ``@require_admin_auth`` and ``@require_role``.
    """

    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        description = _read_description()
        if description is None and get_container().settings.admin_api.require_description:
            raise _bad_request("'description' is required")
        token = _description.set(description)
        try:
            return fn(*args, **kwargs)
        finally:
            _description.reset(token)

    return wrapper

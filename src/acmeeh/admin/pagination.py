"""Cursor-based pagination helpers for the Admin API.

Provides a :func:`paginate_query` helper that repositories use
to fetch pages, and a :func:`build_link_header` helper that routes
use to emit ``Link`` headers.

Cursor values are opaque base64-encoded ``id`` strings.
"""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING
from urllib.parse import urlencode
from uuid import UUID

if TYPE_CHECKING:
    from collections.abc import Mapping


def encode_cursor(value: UUID) -> str:
    """Encode a UUID into an opaque cursor string."""
    return base64.urlsafe_b64encode(str(value).encode()).decode().rstrip("=")


def decode_cursor(cursor: str) -> UUID:
    """Decode an opaque cursor string back to a UUID.

    Raises ``ValueError`` if the cursor is malformed.
    """
    padded = cursor + "=" * (4 - len(cursor) % 4)
    raw = base64.urlsafe_b64decode(padded).decode()
    return UUID(raw)


def build_offset_link_header(
    base_url: str,
    query: Mapping[str, str],
    offset: int,
    limit: int,
) -> str:
    """Build the ``Link`` header of an offset/limit listing (RFC 8288).

    Keeps every filter of the current request (*query*) and moves ``offset``
    to the next page.  A ``cursor`` argument is dropped: these listings page
    by offset, so a cursor would be ignored and the same page returned again.
    """
    params = {k: v for k, v in query.items() if k not in ("offset", "cursor", "limit")}
    params["limit"] = str(limit)
    params["offset"] = str(offset + limit)
    return f'<{base_url}?{urlencode(params)}>;rel="next"'


def build_link_header(
    base_url: str,
    next_cursor: str | None,
    limit: int,
    query: Mapping[str, str] | None = None,
) -> str | None:
    """Build an RFC 8288 ``Link`` header for the next page.

    The filters of the current request (*query*) are kept, so the next page
    is a page of the same filtered listing.  Returns ``None`` when there is
    no next page.
    """
    if next_cursor is None:
        return None
    params = {k: v for k, v in (query or {}).items() if k not in ("cursor", "limit")}
    params = {"cursor": next_cursor, "limit": str(limit), **params}
    return f'<{base_url}?{urlencode(params)}>;rel="next"'

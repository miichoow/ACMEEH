"""Tests for the ``Link`` headers of the admin listings (BUG-078)."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from acmeeh.admin.pagination import build_link_header, build_offset_link_header, encode_cursor

BASE = "https://acme.test/admin/certificates"


def _query(link: str) -> dict[str, list[str]]:
    url = link[link.index("<") + 1 : link.index(">")]
    assert url.startswith(BASE + "?")
    return parse_qs(urlsplit(url).query)


def test_offset_link_moves_to_the_next_page():
    link = build_offset_link_header(BASE, {}, offset=0, limit=50)
    assert link.endswith('rel="next"')
    assert _query(link) == {"limit": ["50"], "offset": ["50"]}


def test_offset_link_keeps_the_filters_and_replaces_paging_arguments():
    args = {"status": "revoked", "domain": "a b&c", "offset": "100", "limit": "10", "cursor": "x"}
    query = _query(build_offset_link_header(BASE, args, offset=100, limit=10))
    assert query == {
        "status": ["revoked"],
        "domain": ["a b&c"],
        "limit": ["10"],
        "offset": ["110"],
    }


def test_cursor_link_keeps_the_filters():
    cursor = encode_cursor(uuid4())
    link = build_link_header(BASE, cursor, 25, {"action": "login", "cursor": "old", "limit": "5"})
    assert _query(link) == {"cursor": [cursor], "limit": ["25"], "action": ["login"]}


def test_cursor_link_without_filters_is_unchanged():
    cursor = encode_cursor(uuid4())
    assert build_link_header(BASE, cursor, 25) == f'<{BASE}?cursor={cursor}&limit=25>;rel="next"'
    assert build_link_header(BASE, None, 25) is None

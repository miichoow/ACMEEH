"""The ``domain`` filter of the certificate search, the export and the bulk actions.

Certificates are stored with A-labels and RFC 5952 addresses. A name typed in another form
used to match nothing, without an error: "no certificate to revoke".
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

FORMS = [
    ("WWW.Example.com.", "www.example.com"),
    (" www.example.com ", "www.example.com"),
    ("münchen.example", "xn--mnchen-3ya.example"),
    ("*.MÜNCHEN.example", "*.xn--mnchen-3ya.example"),
    ("2001:DB8:0:0:0:0:0:1", "2001:db8::1"),
    ("192.0.2.1", "192.0.2.1"),
    # No A-label form: searched as typed, for certificates older than the syntax check
    ("xn--not-valid-.example", "xn--not-valid-.example"),
]


@pytest.fixture(autouse=True)
def _no_certificate(api):
    api.container.certificate_service = MagicMock()
    api.container.renewal_info_service = object()
    api.certificates.search.return_value = []
    api.certificates.count_matching.return_value = 0


@pytest.mark.parametrize(("typed", "stored"), FORMS)
def test_search_uses_the_stored_form(api, typed, stored):
    assert api.get("/certificates", query_string={"domain": typed}).status_code == 200
    assert api.certificates.search.call_args.args[0] == {"domain": stored}


@pytest.mark.parametrize("path", ["/certificates/bulk-revoke", "/certificates/request-renewal"])
@pytest.mark.parametrize(("typed", "stored"), FORMS)
def test_bulk_actions_use_the_stored_form(api, path, typed, stored):
    resp = api.post(path, json={"filter": {"domain": typed}, "dry_run": True})
    assert resp.status_code == 200
    calls = api.certificates.search.call_args_list + api.certificates.count_matching.call_args_list
    assert calls
    assert all(call.args[0] == {"domain": stored, "status": "active"} for call in calls)


@pytest.mark.parametrize("typed", [".", " "])
def test_a_filter_without_a_name_is_refused(api, typed):
    assert api.get("/certificates", query_string={"domain": typed}).status_code == 400
    for path in ("/certificates/bulk-revoke", "/certificates/request-renewal"):
        resp = api.post(path, json={"filter": {"domain": typed}, "dry_run": True})
        assert resp.status_code == 400
    api.certificates.search.assert_not_called()

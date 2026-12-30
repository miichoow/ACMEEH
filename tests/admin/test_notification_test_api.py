"""POST /notifications/test."""

from __future__ import annotations

import smtplib
from email import message_from_string
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from acmeeh.services.notification import NotificationService


@pytest.fixture()
def smtp(api):
    """The real notification service in front of a fake SMTP relay."""
    api.smtp = SimpleNamespace(
        enabled=True,
        host="mail.test",
        port=25,
        username="",
        password="",
        use_tls=False,
        use_ssl=False,
        verify_tls=True,
        ca_cert_path=None,
        timeout_seconds=5,
        from_address="acme@example.com",
        cc=("cc@example.com",),
        bcc=("bcc@example.com",),
    )
    api.notification_settings = MagicMock(enabled=True)
    api.service._notifications = NotificationService(
        api.notifications,
        MagicMock(),
        api.smtp,
        api.notification_settings,
        MagicMock(),
        "https://acme.test",
    )
    with patch("acmeeh.services.notification.smtplib.SMTP") as relay:
        api.relay = relay
        yield relay.return_value.__enter__.return_value


def test_the_message_goes_to_the_caller_only(api, smtp):
    resp = api.post("/notifications/test", json={"recipient": "someone@example.com"})
    assert resp.status_code == 200
    assert resp.get_json() == {"recipient": api.admin.email}
    (sender, recipients, text) = smtp.sendmail.call_args.args
    assert (sender, recipients) == ("acme@example.com", [api.admin.email])
    message = message_from_string(text)
    assert message["To"] == api.admin.email
    assert message["Cc"] is None
    body = message.get_payload()[0].get_payload(decode=True).decode()
    assert api.admin.username in body
    assert "https://acme.test" in body

    (entry,) = api.audit_entries()
    assert entry.action == "test_notification"
    assert entry.details == {"recipient": api.admin.email, "success": True}
    assert api.notifications.method_calls == []


@pytest.mark.parametrize(
    ("error", "shown"),
    [
        (ConnectionRefusedError("connection refused"), "connection refused"),
        (TimeoutError(), "TimeoutError"),
        (OSError("bad\0answer"), "bad\ufffdanswer"),
    ],
)
def test_no_connection(api, smtp, error, shown):
    api.relay.side_effect = error
    resp = api.post("/notifications/test")
    assert resp.status_code == 502
    assert shown in resp.get_json()["detail"]
    (entry,) = api.audit_entries()
    assert entry.details == {"recipient": api.admin.email, "success": False, "error": shown}


def test_refused_recipient(api, smtp):
    smtp.sendmail.side_effect = smtplib.SMTPRecipientsRefused({"x": (550, b"unknown user")})
    resp = api.post("/notifications/test")
    assert resp.status_code == 502
    assert "unknown user" in resp.get_json()["detail"]


@pytest.mark.parametrize("disabled", ["smtp", "notification_settings"])
def test_disabled(api, smtp, disabled):
    getattr(api, disabled).enabled = False
    assert api.post("/notifications/test").status_code == 503
    api.relay.assert_not_called()


@pytest.mark.parametrize(("role", "status"), [("auditor", 403), (None, 401)])
def test_admins_only(api, smtp, role, status):
    assert api.post("/notifications/test", role=role).status_code == status
    api.relay.assert_not_called()

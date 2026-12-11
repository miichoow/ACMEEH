"""Tests for acmeeh.hooks.audit_export_hook.AuditWebhookHook."""

from __future__ import annotations

import json
from unittest.mock import patch

from acmeeh.hooks.audit_export_hook import AuditWebhookHook

# ---------------------------------------------------------------------------
# _send
# ---------------------------------------------------------------------------


class TestAuditWebhookHookSend:
    """Tests for AuditWebhookHook._send."""

    @patch("urllib.request.urlopen")
    def test_send_with_url_posts_json(self, mock_urlopen):
        """_send with a configured URL sends JSON POST request."""
        hook = AuditWebhookHook(
            config={
                "webhook_url": "https://siem.example.com/hook",
                "timeout_seconds": 5,
            }
        )

        hook._send("test.event", {"key": "value"})

        mock_urlopen.assert_called_once()
        call_args = mock_urlopen.call_args
        req = call_args[0][0]
        assert req.full_url == "https://siem.example.com/hook"
        assert req.method == "POST"
        assert req.get_header("Content-type") == "application/json"

        payload = json.loads(req.data.decode("utf-8"))
        assert payload["event"] == "test.event"
        assert payload["data"] == {"key": "value"}

    def test_send_with_empty_url_is_noop(self):
        """_send with empty URL does nothing (no-op)."""
        hook = AuditWebhookHook(config={"webhook_url": ""})

        with patch("urllib.request.urlopen") as mock_urlopen:
            hook._send("test.event", {"key": "value"})

        mock_urlopen.assert_not_called()

    def test_send_with_no_url_is_noop(self):
        """_send with no webhook_url in config does nothing."""
        hook = AuditWebhookHook(config={})

        with patch("urllib.request.urlopen") as mock_urlopen:
            hook._send("test.event", {"key": "value"})

        mock_urlopen.assert_not_called()

    @patch("urllib.request.urlopen")
    def test_send_handles_exception_gracefully(self, mock_urlopen):
        """_send catches exceptions and logs them, does not raise."""
        mock_urlopen.side_effect = ConnectionError("refused")

        hook = AuditWebhookHook(
            config={
                "webhook_url": "https://siem.example.com/hook",
            }
        )

        with patch("acmeeh.hooks.audit_export_hook.log") as mock_log:
            # Should not raise
            hook._send("test.event", {"key": "value"})

        mock_log.exception.assert_called_once()
        assert "test.event" in mock_log.exception.call_args[0][1]


# ---------------------------------------------------------------------------
# Event methods
# ---------------------------------------------------------------------------


class TestAuditWebhookHookEvents:
    """Tests for the event handler methods."""

    @patch.object(AuditWebhookHook, "_send")
    def test_on_certificate_issuance(self, mock_send):
        """on_certificate_issuance calls _send with correct event name."""
        hook = AuditWebhookHook(config={"webhook_url": "https://siem.example.com"})
        data = {"certificate_id": "cert-1", "serial_number": "ABC"}

        hook.on_certificate_issuance(data)

        mock_send.assert_called_once_with("certificate.issuance", data)

    @patch.object(AuditWebhookHook, "_send")
    def test_on_certificate_revocation(self, mock_send):
        """on_certificate_revocation calls _send with correct event name."""
        hook = AuditWebhookHook(config={"webhook_url": "https://siem.example.com"})
        data = {"certificate_id": "cert-1", "reason": "keyCompromise"}

        hook.on_certificate_revocation(data)

        mock_send.assert_called_once_with("certificate.revocation", data)

    @patch.object(AuditWebhookHook, "_send")
    def test_on_account_registration(self, mock_send):
        """on_account_registration calls _send with correct event name."""
        hook = AuditWebhookHook(config={"webhook_url": "https://siem.example.com"})
        data = {"account_id": "acct-1", "contacts": ["mailto:a@b.com"]}

        hook.on_account_registration(data)

        mock_send.assert_called_once_with("account.registration", data)

    @patch("urllib.request.urlopen")
    def test_on_certificate_issuance_full_round_trip(self, mock_urlopen):
        """Full integration: issuance event posts to webhook URL."""
        hook = AuditWebhookHook(
            config={
                "webhook_url": "https://siem.example.com/hook",
                "timeout_seconds": 3,
            }
        )
        data = {"certificate_id": "cert-1"}

        hook.on_certificate_issuance(data)

        mock_urlopen.assert_called_once()
        call_args = mock_urlopen.call_args
        req = call_args[0][0]
        payload = json.loads(req.data.decode("utf-8"))
        assert payload["event"] == "certificate.issuance"
        assert payload["data"] == data

    @patch("urllib.request.urlopen")
    def test_timeout_passed_to_urlopen(self, mock_urlopen):
        """Custom timeout is passed through to urlopen."""
        hook = AuditWebhookHook(
            config={
                "webhook_url": "https://siem.example.com/hook",
                "timeout_seconds": 7,
            }
        )

        hook._send("test.event", {})

        mock_urlopen.assert_called_once()
        call_args = mock_urlopen.call_args
        # urlopen is called as urlopen(req, timeout=7)
        assert call_args[1]["timeout"] == 7


class TestAuditSyslogHook:
    """UDP syslog export (BUG-064)."""

    def test_sends_an_rfc5424_datagram(self):
        from unittest.mock import MagicMock

        from acmeeh.hooks.audit_export_hook import AuditSyslogHook

        hook = AuditSyslogHook(config={"syslog_host": "10.0.0.9", "syslog_port": 1514})
        with patch("acmeeh.hooks.audit_export_hook.socket.socket") as sock_cls:
            sock = sock_cls.return_value.__enter__.return_value = MagicMock()
            hook.on_certificate_issuance({"serial_number": "AB", "id": object})
        payload, addr = sock.sendto.call_args.args
        assert addr == ("10.0.0.9", 1514)
        assert payload.startswith(b"<134>1 - - acmeeh - certificate.issuance - ")
        assert b'"serial_number": "AB"' in payload

    def test_no_host_sends_nothing(self):
        from acmeeh.hooks.audit_export_hook import AuditSyslogHook

        with patch("acmeeh.hooks.audit_export_hook.socket.socket") as sock_cls:
            AuditSyslogHook(config={}).on_account_registration({})
        sock_cls.assert_not_called()

    def test_network_error_is_logged_not_raised(self):
        from acmeeh.hooks.audit_export_hook import AuditSyslogHook

        hook = AuditSyslogHook(config={"syslog_host": "10.0.0.9"})
        with (
            patch("acmeeh.hooks.audit_export_hook.socket.socket", side_effect=OSError("down")),
            patch("acmeeh.hooks.audit_export_hook.log") as log,
        ):
            hook.on_certificate_revocation({})
        log.exception.assert_called_once()

    def test_webhook_serialises_non_json_values(self):
        import uuid

        with patch("urllib.request.urlopen") as urlopen:
            AuditWebhookHook(
                config={"webhook_url": "https://siem.example.com"}
            ).on_account_registration({"account_id": uuid.UUID(int=1)})
        assert b"00000000-0000-0000-0000-000000000001" in urlopen.call_args.args[0].data


class TestAuditExportWiring:
    """``audit_export`` registers its hooks automatically (BUG-064)."""

    @staticmethod
    def _hooks(export):
        from acmeeh.config.settings import (
            _build_audit_export,
            _build_hooks,
            _with_audit_export_hooks,
        )

        return _with_audit_export_hooks(_build_hooks(None), _build_audit_export(export))

    def test_nothing_configured_registers_nothing(self):
        assert self._hooks(None).registered == ()

    def test_webhook_and_syslog_are_registered(self):
        hooks = self._hooks(
            {"webhook_url": "https://siem/h", "syslog_host": "10.0.0.9", "syslog_port": 6514}
        )
        by_class = {e.class_path.rsplit(".", 1)[1]: e.config for e in hooks.registered}
        assert by_class == {
            "AuditWebhookHook": {"webhook_url": "https://siem/h"},
            "AuditSyslogHook": {"syslog_host": "10.0.0.9", "syslog_port": 6514},
        }

    def test_hook_already_registered_by_the_operator_is_not_duplicated(self):
        from acmeeh.config.settings import (
            _build_audit_export,
            _build_hooks,
            _with_audit_export_hooks,
        )

        base = _build_hooks(
            {
                "registered": [
                    {
                        "class": "acmeeh.hooks.audit_export_hook.AuditWebhookHook",
                        "config": {"webhook_url": "x"},
                    }
                ]
            }
        )
        out = _with_audit_export_hooks(base, _build_audit_export({"webhook_url": "https://siem/h"}))
        assert len(out.registered) == 1
        assert out.registered[0].config == {"webhook_url": "x"}

    def test_registry_loads_the_wired_hooks(self):
        from acmeeh.hooks.registry import HookRegistry

        registry = HookRegistry(
            self._hooks({"webhook_url": "https://siem/h", "syslog_host": "10.0.0.9"})
        )
        assert len(registry._hooks) == 2
        registry.shutdown()


class TestAuditEntryExport:
    """Admin audit entries are streamed through the ``audit.entry`` event (BUG-064)."""

    @patch.object(AuditWebhookHook, "_send")
    def test_webhook_forwards_audit_entries(self, mock_send):
        AuditWebhookHook(config={"webhook_url": "https://siem"}).on_audit_entry({"action": "x"})
        mock_send.assert_called_once_with("audit.entry", {"action": "x"})

    def test_syslog_forwards_audit_entries(self):
        from acmeeh.hooks.audit_export_hook import AuditSyslogHook

        with patch.object(AuditSyslogHook, "_send") as send:
            AuditSyslogHook(config={"syslog_host": "h"}).on_audit_entry({"action": "x"})
        send.assert_called_once_with("audit.entry", {"action": "x"})

    def test_admin_service_dispatches_every_logged_action(self):
        from unittest.mock import MagicMock
        from uuid import uuid4

        from acmeeh.admin.service import AdminUserService

        hooks = MagicMock()
        svc = AdminUserService(MagicMock(), MagicMock(), MagicMock(), hook_registry=hooks)
        uid = uuid4()
        svc._log_action(uid, "eab.create", details={"kid": "k"}, ip_address="10.0.0.1")
        event, ctx = hooks.dispatch.call_args.args
        assert event == "audit.entry"
        assert ctx["action"] == "eab.create"
        assert ctx["user_id"] == str(uid)
        assert ctx["details"] == {"kid": "k"}
        assert ctx["target_user_id"] is None

    def test_admin_service_without_registry_still_logs(self):
        from unittest.mock import MagicMock

        from acmeeh.admin.service import AdminUserService

        audit = MagicMock()
        AdminUserService(MagicMock(), audit, MagicMock())._log_action(None, "x")
        audit.create.assert_called_once()

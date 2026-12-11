"""Audit hooks for real-time event streaming to a SIEM (webhook and syslog)."""

from __future__ import annotations

import json
import logging
import socket
from typing import Any

from acmeeh.hooks.base import Hook

log = logging.getLogger(__name__)


class AuditWebhookHook(Hook):
    """Streams audit events to a webhook URL."""

    def __init__(self, config: dict) -> None:
        self._url = config.get("webhook_url", "")
        self._timeout = config.get("timeout_seconds", 10)

    def _send(self, event: str, data: dict[str, Any]) -> None:
        if not self._url:
            return
        try:
            import urllib.request

            payload = json.dumps({"event": event, "data": data}, default=str).encode("utf-8")
            req = urllib.request.Request(
                self._url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=self._timeout)
        except Exception:
            log.exception("Failed to send audit webhook for event %s", event)

    def on_certificate_issuance(self, data: dict[str, Any]) -> None:
        self._send("certificate.issuance", data)

    def on_certificate_revocation(self, data: dict[str, Any]) -> None:
        self._send("certificate.revocation", data)

    def on_account_registration(self, data: dict[str, Any]) -> None:
        self._send("account.registration", data)

    def on_audit_entry(self, data: dict[str, Any]) -> None:
        self._send("audit.entry", data)


class AuditSyslogHook(Hook):
    """Streams audit events to a syslog collector over UDP (RFC 5424 framing)."""

    _FACILITY_LOCAL0 = 16
    _SEVERITY_INFO = 6

    def __init__(self, config: dict) -> None:
        super().__init__(config)
        self._host = config.get("syslog_host", "")
        self._port = int(config.get("syslog_port", 514))

    def _send(self, event: str, data: dict[str, Any]) -> None:
        if not self._host:
            return
        pri = self._FACILITY_LOCAL0 * 8 + self._SEVERITY_INFO
        body = json.dumps({"event": event, "data": data}, default=str)
        message = f"<{pri}>1 - - acmeeh - {event} - {body}".encode()
        try:
            with socket.socket(
                socket.AF_INET6 if ":" in self._host else socket.AF_INET, socket.SOCK_DGRAM
            ) as sock:
                sock.settimeout(5)
                sock.sendto(message, (self._host, self._port))
        except OSError:
            log.exception("Failed to send audit syslog message for event %s", event)

    def on_certificate_issuance(self, data: dict[str, Any]) -> None:
        self._send("certificate.issuance", data)

    def on_certificate_revocation(self, data: dict[str, Any]) -> None:
        self._send("certificate.revocation", data)

    def on_account_registration(self, data: dict[str, Any]) -> None:
        self._send("account.registration", data)

    def on_audit_entry(self, data: dict[str, Any]) -> None:
        self._send("audit.entry", data)

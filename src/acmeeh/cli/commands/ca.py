"""CA management subcommands."""

from __future__ import annotations

import logging
import sys

log = logging.getLogger(__name__)


def run_ca(config, args) -> None:
    """Handle ca subcommands."""
    if args.ca_command == "test-sign":
        _ca_test_sign(config)
    else:
        sys.exit(1)


def _ca_test_sign(config) -> None:
    """Sign an ephemeral CSR to verify CA backend is working."""
    from acmeeh.ca.probe import sign_probe_certificate
    from acmeeh.ca.registry import load_ca_backend

    try:
        backend = load_ca_backend(config.settings.ca)
        backend.startup_check()
    except Exception as exc:
        print(f"Error: CA backend is not ready: {exc}", file=sys.stderr)
        sys.exit(1)

    try:
        issued = sign_probe_certificate(backend, config.settings.ca.profiles["default"])
    except Exception as exc:
        print(f"Error: CA test signing failed: {exc}", file=sys.stderr)
        sys.exit(1)

    print("CA test signing succeeded")
    print(f"Serial number: {issued.serial_number}")
    print(f"Not after: {issued.not_after}")

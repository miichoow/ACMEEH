"""Running configuration, as the admin API shows it.

Only the settings listed here are shown.  Any other one is hidden, so a new setting that
holds a secret does not leak because somebody forgot to mask it.
"""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit

if TYPE_CHECKING:
    from acmeeh.config.settings import AcmeehSettings

# ``*`` is any entry of a list or a mapping.
_SHOWN_BY_SECTION = {
    "server": (
        "external_url bind port workers worker_class timeout graceful_timeout keepalive "
        "max_requests max_requests_jitter threads"
    ),
    "proxy": "enabled trusted_proxies forwarded_for_header forwarded_proto_header",
    "security": (
        "allowed_algorithms min_rsa_key_size max_rsa_key_size allowed_ec_curves "
        "max_request_body_bytes allowed_csr_signature_algorithms min_csr_rsa_key_size "
        "min_csr_ec_key_size hsts_max_age_seconds require_csr_profile "
        "min_csr_mldsa_parameter_set"
    ),
    "security.rate_limits": "enabled backend gc_interval_seconds gc_max_age_seconds",
    "security.rate_limits.new_nonce": "requests window_seconds",
    "security.rate_limits.new_account": "requests window_seconds",
    "security.rate_limits.new_order": "requests window_seconds",
    "security.rate_limits.new_order_per_identifier": "requests window_seconds",
    "security.rate_limits.challenge": "requests window_seconds",
    "security.rate_limits.challenge_validation": "requests window_seconds",
    "security.identifier_policy": (
        "allowed_domains forbidden_domains allow_wildcards allow_ip max_identifiers_per_order "
        "max_identifier_value_length enforce_account_allowlist"
    ),
    "acme.paths": "directory new_nonce new_account new_order new_authz revoke_cert key_change",
    "acme": "website_url caa_identities eab_required eab_reusable caa_enforce orders_page_size",
    "api": "base_path",
    "challenges": (
        "enabled auto_accept retry_after_seconds backoff_base_seconds backoff_max_seconds"
    ),
    "challenges.http01": (
        "port timeout_seconds max_retries auto_validate blocked_networks max_response_bytes"
    ),
    "challenges.dns01": (
        "resolvers timeout_seconds propagation_wait_seconds max_retries auto_validate "
        "require_dnssec require_authoritative"
    ),
    "challenges.tlsalpn01": "port timeout_seconds max_retries auto_validate blocked_networks",
    "challenges.background_worker": "enabled poll_seconds stale_seconds",
    "challenges.dnspersist01": (
        "issuer_domain_names resolvers timeout_seconds propagation_wait_seconds max_retries "
        "auto_validate require_dnssec require_authoritative allow_wildcard_policy "
        "allow_subdomain_policy"
    ),
    "ca": (
        "backend default_validity_days max_validity_days circuit_breaker_failure_threshold "
        "circuit_breaker_recovery_timeout deferred_signing_timeout"
    ),
    "ca.profiles.*": "key_usages extended_key_usages validity_days max_validity_days description",
    "ca.internal": "root_cert_path root_key_path chain_path serial_source hash_algorithm",
    "ca.external": (
        "sign_url revoke_url auth_header ca_cert_path client_cert_path client_key_path "
        "timeout_seconds max_retries retry_delay_seconds"
    ),
    "ca.acme_proxy": (
        "directory_url email storage_path challenge_type challenge_handler eab_kid verify_ssl "
        "timeout_seconds max_retries order_ready_timeout upstream_profile "
        "startup_timeout_seconds terms_agreed"
    ),
    "ca.hsm": (
        "pkcs11_library token_label slot_id key_label key_id key_type hash_algorithm "
        "issuer_cert_path chain_path serial_source login_required session_pool_size "
        "session_pool_timeout_seconds"
    ),
    "dns": "resolvers timeout_seconds retries",
    "email": "require_contact allowed_domains validate_mx",
    "account": "allow_contact_update allow_deactivation",
    "smtp": (
        "enabled host port username use_tls from_address cc bcc templates_path "
        "timeout_seconds verify_tls ca_cert_path use_ssl"
    ),
    "logging": "level format",
    "logging.audit": "enabled file syslog max_file_size_bytes backup_count",
    "database": (
        "host port database user sslmode sslrootcert sslcert sslkey min_connections "
        "max_connections connection_timeout auto_setup max_idle_seconds"
    ),
    "notifications": (
        "enabled max_retries retry_delay_seconds batch_size retry_interval_seconds "
        "expiration_warning_days expiration_check_interval_seconds retry_backoff_multiplier "
        "retry_max_delay_seconds disabled_types"
    ),
    "hooks": "timeout_seconds max_workers max_retries dead_letter_log",
    "hooks.registered.*": "class_path enabled events timeout_seconds",
    "nonce": (
        "expiry_seconds gc_interval_seconds length audit_consumed max_age_seconds "
        "audit_max_age_days"
    ),
    "order": (
        "expiry_seconds authorization_expiry_seconds cleanup_interval_seconds "
        "stale_processing_threshold_seconds pre_authorization_lifetime_days "
        "retry_after_seconds"
    ),
    "quotas": "enabled max_certificates_per_account_per_day max_orders_per_account_per_day",
    "tos": "url require_agreement",
    "admin_api": (
        "enabled base_path token_expiry_seconds initial_admin_email password_length "
        "default_page_size max_page_size require_description"
    ),
    "crl": "enabled path rebuild_interval_seconds next_update_seconds hash_algorithm",
    "metrics": "enabled path auth_required",
    "ct_logging": "enabled submit_precert",
    "ct_logging.logs.*": "url public_key_path timeout_seconds",
    "audit_retention": "enabled max_age_days cleanup_interval_seconds",
    "ari": "enabled renewal_percentage path retry_after_seconds",
    "audit_export": "syslog_host syslog_port",
    "retention": (
        "enabled invalid_order_max_age_days expired_authz_max_age_days "
        "invalid_challenge_max_age_days expiration_notice_max_age_days "
        "cleanup_interval_seconds cleanup_loop_interval_seconds"
    ),
}
SHOWN = frozenset(
    f"{section}.{name}" for section, names in _SHOWN_BY_SECTION.items() for name in names.split()
)
_COLLECTIONS = frozenset(path.partition(".*")[0] for path in SHOWN if ".*" in path)


def _without_credentials(value: str) -> str:
    """Remove the login and the query string of a URL; return any other text unchanged."""
    if "://" not in value:
        return value
    try:
        parts = urlsplit(value)
    except ValueError:
        return "(not a valid URL)"
    return urlunsplit((parts.scheme, parts.netloc.rpartition("@")[2], parts.path, "", ""))


def _describe(value: Any, path: str, hidden: set[str]) -> Any:  # noqa: ANN401
    if dataclasses.is_dataclass(value):
        shown = {}
        for field in dataclasses.fields(value):
            child = f"{path}.{field.name}" if path else field.name
            item = getattr(value, field.name)
            if dataclasses.is_dataclass(item) or child in SHOWN or child in _COLLECTIONS:
                shown[field.name] = _describe(item, child, hidden)
            else:
                hidden.add(child)
        return shown
    if path in _COLLECTIONS:
        if isinstance(value, dict):
            return {k: _describe(v, f"{path}.*", hidden) for k, v in value.items()}
        return [_describe(v, f"{path}.*", hidden) for v in value]
    if isinstance(value, str):
        return _without_credentials(value)
    if isinstance(value, (list, tuple)):
        return [_without_credentials(v) if isinstance(v, str) else v for v in value]
    return value


def describe_config(settings: AcmeehSettings) -> dict[str, Any]:
    """Return the settings that may be shown, and the names of the others."""
    hidden: set[str] = set()
    shown = _describe(settings, "", hidden)
    return {"settings": shown, "hidden": sorted(hidden)}

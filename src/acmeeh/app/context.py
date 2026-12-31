"""Dependency injection container for ACMEEH.

Created once during application startup and stored on the Flask app
via ``app.extensions["container"]``.  Accessible from any request
context with :func:`get_container`.

Usage::

    from acmeeh.app.context import get_container

    c = get_container()
    account = c.accounts.find_by_id(account_id)
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from flask import current_app

if TYPE_CHECKING:
    from pypgkit import Database

    from acmeeh.admin.repository import (
        AdminUserRepository,
        AllowedIdentifierRepository,
        AuditLogRepository,
        CsrProfileRepository,
        EabCredentialRepository,
    )
    from acmeeh.admin.service import AdminUserService
    from acmeeh.app.control import ControlWorker
    from acmeeh.app.rate_limiter import (
        DatabaseRateLimiter,
        InMemoryRateLimiter,
    )
    from acmeeh.app.shutdown import ShutdownCoordinator
    from acmeeh.ca.base import CABackend
    from acmeeh.ca.crl import CRLManager
    from acmeeh.challenge.registry import ChallengeRegistry
    from acmeeh.config.settings import AcmeehSettings
    from acmeeh.core.urls import AcmeUrls
    from acmeeh.hooks.registry import HookRegistry
    from acmeeh.metrics.collector import MetricsCollector
    from acmeeh.repositories import (
        AccountContactRepository,
        AccountRepository,
        AuthorizationRepository,
        CertificateRepository,
        ChallengeRepository,
        NonceRepository,
        NotificationRepository,
        OrderRepository,
        ServerSettingsRepository,
    )
    from acmeeh.services import (
        AccountService,
        AuthorizationService,
        CertificateService,
        ChallengeService,
        KeyChangeService,
        NonceService,
        NotificationService,
        OrderService,
    )
    from acmeeh.services.cleanup_worker import CleanupWorker
    from acmeeh.services.expiration_worker import ExpirationWorker
    from acmeeh.services.notification_retry_worker import NotificationRetryWorker
    from acmeeh.services.renewal_info import RenewalInfoService
    from acmeeh.services.workers import ChallengeWorker


class Container:
    """Application-wide dependency container.

    Holds a reference to the :class:`Database` singleton and
    pre-built repository instances.  All repositories share the
    same database connection pool.
    """

    def _validation_methods(self, order: Any) -> dict[str, str]:  # noqa: ANN401
        """``{identifier: challenge type}`` of the validated challenges of an order."""
        from acmeeh.core.types import ChallengeStatus  # noqa: PLC0415

        methods: dict[str, str] = {}
        for authz_id in self.orders.find_authorization_ids(order.id):
            authz = self.authorizations.find_by_id(authz_id)
            if authz is None:
                continue
            for challenge in self.challenges.find_by_authorization(authz_id):
                if challenge.status == ChallengeStatus.VALID:
                    methods[authz.identifier_value] = challenge.type.value
        return methods

    def __init__(  # noqa: C901, PLR0912, PLR0915, PLR0913
        self,
        db: Database,
        settings: AcmeehSettings,
        shutdown_coordinator: ShutdownCoordinator | None = None,
        rate_limiter: (InMemoryRateLimiter | DatabaseRateLimiter | None) = None,
    ) -> None:
        """Initialise the container and wire up all dependencies."""
        from acmeeh.repositories import (  # noqa: PLC0415
            AccountContactRepository as _ACR,  # noqa: N814
        )
        from acmeeh.repositories import (  # noqa: PLC0415
            AccountRepository as _AR,  # noqa: N814
        )
        from acmeeh.repositories import (  # noqa: PLC0415
            AuthorizationRepository as _AuR,  # noqa: N814
        )
        from acmeeh.repositories import (  # noqa: PLC0415
            CertificateRepository as _CeR,  # noqa: N814
        )
        from acmeeh.repositories import (  # noqa: PLC0415
            ChallengeRepository as _ChR,  # noqa: N814
        )
        from acmeeh.repositories import (  # noqa: PLC0415
            NonceRepository as _NR,  # noqa: N814
        )
        from acmeeh.repositories import (  # noqa: PLC0415
            NotificationRepository as _NoR,  # noqa: N814
        )
        from acmeeh.repositories import (  # noqa: PLC0415
            OrderRepository as _OR,  # noqa: N814
        )
        from acmeeh.repositories import (  # noqa: PLC0415
            ServerSettingsRepository as _SSR,  # noqa: N814
        )

        self.db: Database = db
        # Lets request handlers refuse with 503 before consuming a nonce when the database is down.
        from acmeeh.db.init import AvailabilityGate, probe_database  # noqa: PLC0415

        self.db_gate = AvailabilityGate(lambda: probe_database(db))
        self.settings: AcmeehSettings = settings
        self.shutdown_coordinator = shutdown_coordinator

        # Repositories
        self.accounts: AccountRepository = _AR(db)
        self.account_contacts: AccountContactRepository = _ACR(db)
        self.orders: OrderRepository = _OR(db)
        self.authorizations: AuthorizationRepository = _AuR(db)
        self.challenges: ChallengeRepository = _ChR(db)
        self.certificates: CertificateRepository = _CeR(db)
        self.nonces: NonceRepository = _NR(
            db,
            audit_consumed=settings.nonce.audit_consumed,
        )
        self.notification_repo: NotificationRepository = _NoR(db)
        self.server_settings: ServerSettingsRepository = _SSR(db)

        # Set by the application factory
        self.control_worker: ControlWorker | None = None

        # Wire the shared-state store into the shutdown coordinator so
        # maintenance-mode toggles are visible to every gunicorn worker.
        if shutdown_coordinator is not None:
            shutdown_coordinator.attach_settings_repo(self.server_settings)

        # Core utilities
        from acmeeh.ca.registry import load_ca_backend as _load_ca  # noqa: PLC0415
        from acmeeh.challenge.registry import ChallengeRegistry as _CR  # noqa: E501, N814, PLC0415
        from acmeeh.core.urls import AcmeUrls as _AU  # noqa: N814, PLC0415
        from acmeeh.hooks.registry import HookRegistry as _HR  # noqa: N814, PLC0415

        self.urls: AcmeUrls = _AU(settings)
        self.challenge_registry: ChallengeRegistry = _CR(
            settings.challenges,
        )
        _raw_ca: CABackend = _load_ca(settings.ca)

        # Wrap CA backend with circuit breaker for resilience
        from acmeeh.ca.circuit_breaker import (
            CircuitBreakerCABackend as _CB,  # noqa: E501, N814, PLC0415
        )

        cb_threshold = settings.ca.circuit_breaker_failure_threshold
        cb_timeout = settings.ca.circuit_breaker_recovery_timeout
        self.ca_backend: CABackend = _CB(
            _raw_ca,
            settings.ca,
            failure_threshold=cb_threshold,
            recovery_timeout=cb_timeout,
        )
        self.hook_registry: HookRegistry = _HR(settings.hooks)

        # Services
        from acmeeh.notifications.renderer import (
            TemplateRenderer as _TR,  # noqa: E501, N814, PLC0415
        )
        from acmeeh.services import (  # noqa: PLC0415
            AccountService as _AccS,  # noqa: N814
        )
        from acmeeh.services import (  # noqa: PLC0415
            AuthorizationService as _AuS,  # noqa: N814
        )
        from acmeeh.services import (  # noqa: PLC0415
            CertificateService as _CeS,  # noqa: N814
        )
        from acmeeh.services import (  # noqa: PLC0415
            ChallengeService as _ChS,  # noqa: N814
        )
        from acmeeh.services import (  # noqa: PLC0415
            KeyChangeService as _KCS,  # noqa: N814
        )
        from acmeeh.services import (  # noqa: PLC0415
            NonceService as _NS,  # noqa: N814
        )
        from acmeeh.services import (  # noqa: PLC0415
            NotificationService as _NotS,  # noqa: N814
        )
        from acmeeh.services import (  # noqa: PLC0415
            OrderService as _OS,  # noqa: N814
        )

        renderer = _TR(settings.smtp.templates_path)
        self.notification_service: NotificationService = _NotS(
            self.notification_repo,
            self.account_contacts,
            settings.smtp,
            settings.notifications,
            renderer,
            settings.server.external_url,
        )

        self.nonce_service: NonceService = _NS(
            self.nonces,
            settings.nonce,
        )
        # Admin API repos (optional -- guarded by config). Created up
        # front so the EAB and allowlist repos are available to
        # AccountService and OrderService. The AdminUserService itself
        # is constructed below, after AccountService, so it can cascade
        # revocations to bound ACME accounts.
        self.admin_user_repo: AdminUserRepository | None = None
        self.admin_audit_repo: AuditLogRepository | None = None
        self.admin_eab_repo: EabCredentialRepository | None = None
        self.admin_allowlist_repo: AllowedIdentifierRepository | None = None
        self.admin_csr_profile_repo: CsrProfileRepository | None = None
        self.admin_service: AdminUserService | None = None

        if settings.admin_api.enabled:
            from acmeeh.admin.auth import (  # noqa: PLC0415
                get_login_limiter,
                get_token_blacklist,
            )
            from acmeeh.admin.repository import (  # noqa: PLC0415
                AdminUserRepository as _AUR,  # noqa: N814
            )
            from acmeeh.admin.repository import (  # noqa: PLC0415
                AllowedIdentifierRepository as _AIR,  # noqa: N814
            )
            from acmeeh.admin.repository import (  # noqa: PLC0415
                AuditLogRepository as _ALR,  # noqa: N814
            )
            from acmeeh.admin.repository import (  # noqa: PLC0415
                CsrProfileRepository as _CPR,  # noqa: N814
            )
            from acmeeh.admin.repository import (  # noqa: PLC0415
                EabCredentialRepository as _EAB,  # noqa: N814
            )

            # Wire DB into token blacklist for HA-safe revocation
            get_token_blacklist().set_db(db)
            get_login_limiter().set_db(db)

            self.admin_user_repo = _AUR(db)
            self.admin_audit_repo = _ALR(db)
            self.admin_eab_repo = _EAB(db)
            self.admin_allowlist_repo = _AIR(db)
            self.admin_csr_profile_repo = _CPR(db)

        self.account_service: AccountService = _AccS(
            self.accounts,
            self.account_contacts,
            settings.email,
            settings.tos,
            self.notification_service,
            hook_registry=self.hook_registry,
            eab_repo=self.admin_eab_repo,
            eab_required=settings.acme.eab_required,
            eab_reusable=settings.acme.eab_reusable,
            authz_repo=self.authorizations,
            account_settings=settings.account,
            order_repo=self.orders,
        )

        self.authorization_service: AuthorizationService = _AuS(
            self.authorizations,
            self.challenges,
            pre_authorization_lifetime_days=(settings.order.pre_authorization_lifetime_days),
            order_repo=self.orders,
            enabled_challenge_types=settings.challenges.enabled,
            notifier=self.notification_service,
        )

        if settings.admin_api.enabled:
            from acmeeh.admin.service import AdminUserService as _AUS  # noqa: E501, N814, PLC0415

            # Narrow Optional for mypy: these were assigned in the
            # identical ``if settings.admin_api.enabled`` block above.
            assert self.admin_user_repo is not None  # noqa: S101
            assert self.admin_audit_repo is not None  # noqa: S101

            self.admin_service = _AUS(
                self.admin_user_repo,
                self.admin_audit_repo,
                settings.admin_api,
                self.notification_service,
                eab_repo=self.admin_eab_repo,
                allowlist_repo=self.admin_allowlist_repo,
                csr_profile_repo=(self.admin_csr_profile_repo),
                notification_repo=self.notification_repo,
                cert_repo=self.certificates,
                account_repo=self.accounts,
                account_contact_repo=self.account_contacts,
                account_service=self.account_service,
                security_settings=settings.security,
                hook_registry=self.hook_registry,
                eab_reusable=settings.acme.eab_reusable,
                order_repo=self.orders,
                authorization_repo=self.authorizations,
                challenge_repo=self.challenges,
                nonce_repo=self.nonces,
                authorization_service=self.authorization_service,
            )
        self.order_service: OrderService = _OS(
            self.orders,
            self.authorizations,
            self.challenges,
            settings.order,
            settings.challenges,
            settings.security.identifier_policy,
            db,
            hook_registry=self.hook_registry,
            allowlist_repo=self.admin_allowlist_repo,
            quota_settings=settings.quotas,
            rate_limiter=rate_limiter,
            notifier=self.notification_service,
            profile_names=tuple(settings.ca.profiles),
            validity_window_supported=self.ca_backend.supports_validity_window,
            max_validity_days=settings.ca.max_validity_days,
        )
        self.challenge_service: ChallengeService = _ChS(
            self.challenges,
            self.authorizations,
            self.orders,
            self.challenge_registry,
            hook_registry=self.hook_registry,
            challenge_settings=settings.challenges,
            notifier=self.notification_service,
            urls=self.urls,
        )

        # Background challenge worker (optional)
        self.challenge_worker: ChallengeWorker | None = None
        if settings.challenges.background_worker.enabled:
            from acmeeh.services.workers import ChallengeWorker as _CW  # noqa: E501, N814, PLC0415

            bw = settings.challenges.background_worker
            self.challenge_worker = _CW(
                self.challenge_service,
                self.challenges,
                self.authorizations,
                self.accounts,
                poll_seconds=bw.poll_seconds,
                stale_seconds=bw.stale_seconds,
                db=db,
            )

        # CAA validator (optional -- only when configured)
        caa_validator = None
        if settings.acme.caa_identities and settings.acme.caa_enforce:
            from acmeeh.ca.caa import CAAValidator as _CAA  # noqa: N814, PLC0415

            caa_validator = _CAA(
                settings.acme.caa_identities,
                settings.dns,
            )

        # CT pre-certificate submitter (optional)
        ct_submitter = None
        if settings.ct_logging.enabled and settings.ct_logging.submit_precert:
            from acmeeh.ca.ct import CTPreCertSubmitter as _CTP  # noqa: N814, PLC0415

            ct_submitter = _CTP(settings.ct_logging)

        allowed_algs = settings.security.allowed_csr_signature_algorithms
        self.certificate_service: CertificateService = _CeS(
            self.certificates,
            self.orders,
            settings.ca,
            self.ca_backend,
            self.notification_service,
            hook_registry=self.hook_registry,
            caa_validator=caa_validator,
            csr_profile_repo=self.admin_csr_profile_repo,
            ct_submitter=ct_submitter,
            allowed_csr_signature_algorithms=allowed_algs,
            db=db,
            min_csr_rsa_key_size=(settings.security.min_csr_rsa_key_size),
            min_csr_ec_key_size=(settings.security.min_csr_ec_key_size),
            require_csr_profile=(settings.security.require_csr_profile),
            db_pool_max_connections=settings.database.max_connections,
            min_csr_mldsa_parameter_set=(settings.security.min_csr_mldsa_parameter_set),
            quota_settings=settings.quotas,
            url_builder=self.urls,
            account_repo=self.accounts,
            validation_method_lookup=self._validation_methods,
            authorization_repo=self.authorizations,
        )
        self.key_change_service: KeyChangeService = _KCS(
            self.accounts,
            notifier=self.notification_service,
        )

        # ARI service (optional)
        self.renewal_info_service: RenewalInfoService | None = None
        if settings.ari.enabled:
            from acmeeh.services.renewal_info import (
                RenewalInfoService as _RIS,  # noqa: E501, N814, PLC0415
            )

            self.renewal_info_service = _RIS(
                self.certificates,
                settings.ari,
            )

        # CRL manager (optional -- internal CA with CRL)
        self.crl_manager: CRLManager | None = None
        if settings.crl.enabled and settings.ca.backend == "internal":
            from acmeeh.ca.crl import CRLManager as _CRL  # noqa: N814, PLC0415

            # Trigger loading of internal CA keys
            self.ca_backend.startup_check()
            # Access root_cert/root_key on the unwrapped backend — the
            # CircuitBreakerCABackend wrapper does not expose these attrs.
            if hasattr(_raw_ca, "crl_url"):
                _raw_ca.crl_url = (  # type: ignore[attr-defined]
                    settings.server.external_url.rstrip("/") + settings.crl.path
                )
            if hasattr(_raw_ca, "root_cert") and _raw_ca.root_cert:
                self.crl_manager = _CRL(
                    _raw_ca.root_cert,  # type: ignore[attr-defined]
                    _raw_ca.root_key,  # type: ignore[attr-defined]
                    self.certificates,
                    settings.crl,
                    shutdown_coordinator=(shutdown_coordinator),
                    db=db,
                )

        # Metrics collector (optional)
        self.metrics_collector: MetricsCollector | None = None
        if settings.metrics.enabled:
            from acmeeh.metrics.collector import MetricsCollector as _MC  # noqa: N814, PLC0415

            self.metrics_collector = _MC()

        # Back-patch metrics into services created before collector
        _mc: Any = self.metrics_collector
        self.account_service._metrics = _mc  # noqa: SLF001
        self.order_service._metrics = _mc  # noqa: SLF001
        self.challenge_service._metrics = _mc  # noqa: SLF001
        self.certificate_service._metrics = _mc  # noqa: SLF001
        if self.challenge_worker is not None:
            self.challenge_worker._metrics = _mc  # noqa: SLF001

        # Cleanup worker
        from acmeeh.services.cleanup_worker import CleanupWorker as _CUW  # noqa: N814, PLC0415

        self.cleanup_worker: CleanupWorker = _CUW(
            nonce_service=self.nonce_service,
            order_repo=self.orders,
            settings=settings,
            db=db,
            notifier=self.notification_service,
            metrics=self.metrics_collector,
            authz_repo=self.authorizations,
        )

        # Expiration worker
        from acmeeh.services.expiration_worker import ExpirationWorker as _EW  # noqa: N814, PLC0415

        self.expiration_worker: ExpirationWorker = _EW(
            cert_repo=self.certificates,
            notification_service=self.notification_service,
            settings=settings.notifications,
            db=db,
            metrics=self.metrics_collector,
        )

        # Notification retry worker
        from acmeeh.services.notification_retry_worker import (  # noqa: PLC0415
            NotificationRetryWorker as _NRW,  # noqa: N814
        )

        self.notification_retry_worker: NotificationRetryWorker = _NRW(
            notification_service=self.notification_service,
            settings=settings.notifications,
            db=db,
            metrics=self.metrics_collector,
        )


def get_container() -> Container:
    """Return the :class:`Container` from the current Flask app.

    Raises :class:`RuntimeError` if the database was not
    initialised (i.e. ``create_app`` was called without a
    ``database`` argument).
    """
    container = current_app.extensions.get("container")
    if container is None:
        msg = (
            "Dependency container not available -- "
            "was the database initialised before "
            "create_app()?"
        )
        raise RuntimeError(
            msg,
        )
    return container

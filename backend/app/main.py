"""FastAPI application entrypoint.

Run locally:  uvicorn app.main:app --reload   (from the backend/ directory)
Production:   gunicorn -c gunicorn.conf.py app.main:app   (see the Dockerfile)
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import JSONResponse, RedirectResponse

from . import auth, config, db, locks, logging_setup, modules, remote_hub, tenancy
from .agent_payload import AgentVersionMiddleware
from .api import agent as agent_api
from .api import agent_update_auto as agent_update_auto_api
from .api import agent_updates as agent_updates_api
from .api import approvals as approvals_api
from .api import auth as auth_api
from .api import contact as contact_api
from .api import dashboard_layout as dashboard_layout_api
from .api import dashboards as dashboards_api
from .api import device_scripts as device_scripts_api
from .api import devices, inventory, platform, runtime, vulns
from .api import exposure as exposure_api
from .api import invitations as invitations_api
from .api import mfa_sso as mfa_sso_api
from .api import msp as msp_api
from .api import organization as organization_api
from .api import os_updates as os_updates_api
from .api import platform_admin as platform_admin_api
from .api import remote_relay as remote_relay_api
from .api import remote_sessions as remote_sessions_api
from .api import risk_overrides as risk_overrides_api
from .api import table_prefs as table_prefs_api
from .api import vuln_fixes as vuln_fixes_api
from .asset_lifecycle import api as it_assets_api
from .compliance import api as compliance_api
from .compliance.reports import ComplianceReportWorker
from .directory import agent_api as directory_agent_api
from .directory import api as directory_api
from .directory import collector_api
from .directory import deploy_api as directory_deploy_api
from .directory.scheduler import DirectoryScheduler
from .executive import api as executive_api
from .executive.delivery import ExecReportWorker
from .external import api as external_api
from .external import demo as external_demo
from .external.reputation import api as reputation_api
from .external.scheduler import ExternalScheduler
from .geoip.update import GeoipUpdater
from .network import api as network_api
from .notifications import api as notifications_api
from .notifications import settings as notification_settings
from .notifications.worker import NotificationWorker, set_worker
from .reports import api as overview_report_api
from .security import BodySizeLimitMiddleware, SecurityHeadersMiddleware
from .services.agent_update_auto import AgentUpdateWorker
from .services.cloud_lifecycle import CloudPurgeWorker
from .services.dashboard_snapshots import DashboardSnapshotWorker
from .services.risk_overrides import RiskOverrideWorker
from .services.scan_schedule import ScanScheduler
from .services.simulation import RuntimeSimulator, seed_if_empty
from .tracking import api as tracking_api
from .tracking import missing_api as tracking_missing_api
from .tracking.worker import TrackingAlertWorker
from .vulnmatch import worker as vuln_worker

log = logging.getLogger("cnapp")


@asynccontextmanager
async def lifespan(app: FastAPI):
    s = config.settings
    db.init_engine(s.database_url)
    # Several replicas / workers may start together: one at a time creates the
    # first admin and seeds the simulated environment.
    with locks.advisory_lock("startup"):
        with db.get_session(tenancy.DEFAULT_ORG_ID) as session:
            auth.bootstrap_admin(session)
        if s.simulation_mode:
            seed_if_empty(s.seed)
        external_demo.seed_at_startup()
    app.state.simulator = None
    if s.simulation_mode:
        if s.simulator_enabled:
            app.state.simulator = RuntimeSimulator(
                interval=s.simulator_interval_seconds, attack_probability=s.simulator_attack_probability
            )
            app.state.simulator.start()
            log.info("Runtime simulator started (every %.0fs)", s.simulator_interval_seconds)
    ns = notification_settings.get()
    for p in ns.problems():
        log.warning("notifications: %s", p)
    app.state.notifier = None
    if ns.worker_enabled:
        # Leader election: only one replica / worker sends.
        app.state.notifier = NotificationWorker(interval=ns.poll_seconds)
        set_worker(app.state.notifier)
        app.state.notifier.start()
    # Automatic agent rollout + GitHub Releases auto-import (leader-elected).
    app.state.agent_updates = None
    if s.agent_update_worker_enabled:
        app.state.agent_updates = AgentUpdateWorker()
        app.state.agent_updates.start()
    # Scheduled cloud posture scans (leader-elected; enabled / interval are read
    # from the database on every tick, so console changes apply without a restart).
    app.state.scan_scheduler = None
    if s.scan_scheduler_worker_enabled:
        app.state.scan_scheduler = ScanScheduler()
        app.state.scan_scheduler.start()
    # Directory discovery syncs, failover and re-evaluation (leader-elected).
    app.state.directory_scheduler = None
    if s.directory_scheduler_worker_enabled:
        app.state.directory_scheduler = DirectoryScheduler()
        app.state.directory_scheduler.start()
    # Weekly attack-surface scans (leader-elected; only organisations with the external module).
    app.state.external_scheduler = None
    if s.external_scheduler_worker_enabled:
        app.state.external_scheduler = ExternalScheduler()
        app.state.external_scheduler.start()
    # Permanent deletion of removed cloud assets past their retention (leader-elected).
    app.state.cloud_purge = None
    if s.cloud_purge_worker_enabled:
        app.state.cloud_purge = CloudPurgeWorker()
        app.state.cloud_purge.start()
    # Daily dashboard metric snapshots ("vs previous period" changes; leader-elected).
    app.state.dashboard_snapshots = None
    if s.dashboard_snapshot_worker_enabled:
        app.state.dashboard_snapshots = DashboardSnapshotWorker()
        app.state.dashboard_snapshots.start()
    # Scheduled compliance report emails (leader-elected).
    app.state.compliance_reports = None
    if s.compliance_report_worker_enabled:
        app.state.compliance_reports = ComplianceReportWorker()
        app.state.compliance_reports.start()
    # Scheduled executive report emails (leader-elected).
    app.state.exec_reports = None
    if s.executive_report_worker_enabled:
        app.state.exec_reports = ExecReportWorker()
        app.state.exec_reports.start()
    # Ends accepted risks / severity changes whose date passed, with the reminder emails (leader-elected).
    app.state.risk_overrides = None
    if s.risk_override_worker_enabled:
        app.state.risk_overrides = RiskOverrideWorker()
        app.state.risk_overrides.start()
    # Monthly refresh of the DB-IP location databases for device tracking (leader-elected).
    app.state.geoip_updater = None
    if s.geoip_auto_update:
        app.state.geoip_updater = GeoipUpdater()
        app.state.geoip_updater.start()
    # Device tracking alerts that depend on time (not seen for N days, agent stopped; leader-elected).
    app.state.tracking_alerts = None
    if s.tracking_alert_worker_enabled:
        app.state.tracking_alerts = TrackingAlertWorker()
        app.state.tracking_alerts.start()
    # Vulnerability (CVE) matching: feeds, debounced re-matching, KEV / EPSS
    # (leader-elected; never runs inside a request).
    app.state.vuln_worker = None
    if s.vuln_worker_enabled and s.vuln_matching_enabled:
        app.state.vuln_worker = vuln_worker.VulnWorker()
        vuln_worker.set_worker(app.state.vuln_worker)
        app.state.vuln_worker.start()
    yield
    await remote_hub.hub.shutdown()
    if app.state.vuln_worker:
        app.state.vuln_worker.stop()
        vuln_worker.set_worker(None)
    if app.state.scan_scheduler:
        app.state.scan_scheduler.stop()
    if app.state.directory_scheduler:
        app.state.directory_scheduler.stop()
    if app.state.external_scheduler:
        app.state.external_scheduler.stop()
    if app.state.dashboard_snapshots:
        app.state.dashboard_snapshots.stop()
    if app.state.cloud_purge:
        app.state.cloud_purge.stop()
    if app.state.compliance_reports:
        app.state.compliance_reports.stop()
    if app.state.exec_reports:
        app.state.exec_reports.stop()
    if app.state.risk_overrides:
        app.state.risk_overrides.stop()
    if app.state.geoip_updater:
        app.state.geoip_updater.stop()
    if app.state.tracking_alerts:
        app.state.tracking_alerts.stop()
    if app.state.simulator:
        app.state.simulator.stop()
    if app.state.notifier:
        app.state.notifier.stop()
        set_worker(None)
    if app.state.agent_updates:
        app.state.agent_updates.stop()


def create_app() -> FastAPI:
    s = config.settings
    logging_setup.configure(s.effective_log_format, s.log_level)
    problems = s.production_problems() if s.is_production else s.auth_config_problems()
    if problems:
        for p in problems:
            log.critical("refusing to start: %s", p)
        kind = "insecure production" if s.is_production else "invalid"
        raise RuntimeError(f"{kind} configuration: " + "; ".join(problems))
    if s.contact_to and not contact_api.EMAIL_RE.match(s.contact_to):
        log.warning("CONTACT_TO is not a single email address: the website contact form answers 503")
    if "*" in s.cors_origins:
        log.warning("CORS_ORIGINS contains '*': any website can read this API from a browser")
    auth.login_limiter.reset()
    contact_api.reset_limits()
    agent_api.device_limiter.reset()
    agent_api.enroll_limiter.reset()
    app = FastAPI(
        exception_handlers={modules.ModuleDisabled: modules.module_disabled_handler},
        debug=s.debug and not s.is_production,
        title=f"{s.brand_name} CNAPP",
        version="0.1.0",
        description="Runtime-first cloud security platform MVP: inventory, CSPM, runtime-aware "
        "vulnerability prioritization, CDR and attack paths.",
        lifespan=lifespan,
        # Served below under /api/ so they work through the frontend's /api proxy,
        # and require a login unless API_DOCS_PUBLIC=true.
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    origins = config.settings.cors_origins
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials="*" not in origins,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE"],
        allow_headers=["Authorization", "Content-Type", auth.CSRF_HEADER],
    )
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=s.max_request_bytes,
                       path_limits={"/api/agent/": max(s.agent_max_request_bytes, s.max_request_bytes),
                                    # directory collectors: gzip JSON batches of up to 5000 objects
                                    "/api/collector/directory/": collector_api.MAX_COMPRESSED + 1024,
                                    "/api/agent/directory/": max(directory_agent_api.MAX_COMPRESSED,
                                                                 s.max_request_bytes),
                                    "/api/updates/releases": max(s.agent_update_max_bundle_bytes, s.max_request_bytes),
                                    # IT assets: CSV import and wipe / destruction certificate uploads
                                    it_assets_api.UPLOAD_PREFIXES[0]: max(s.asset_import_max_bytes,
                                                                          s.max_request_bytes),
                                    it_assets_api.UPLOAD_PREFIXES[1]: max(s.asset_certificate_max_bytes,
                                                                          s.max_request_bytes),
                                    "/api/scripts/bundles": max(s.device_script_max_bundle_bytes, s.max_request_bytes),
                                    # sensor package inventory (a few thousand packages per host)
                                    "/api/runtime/packages": max(8 * 1024 * 1024, s.max_request_bytes)})
    app.add_middleware(AgentVersionMiddleware)
    app.add_middleware(SecurityHeadersMiddleware, hsts_max_age=s.hsts_max_age if s.is_production else 0)

    # Public: health probe, login, sensor ingest (own bearer-token auth) and the
    # endpoint-agent API (per-device credentials, never user sessions).
    app.include_router(platform.public_router)
    app.include_router(runtime.ingest_router)
    app.include_router(agent_api.router)
    app.include_router(agent_updates_api.device_router)  # /api/agent/updates/*: device credentials
    app.include_router(device_scripts_api.device_router)  # /api/agent/scripts/*: device credentials
    app.include_router(directory_agent_api.router)  # /api/agent/directory/*: device credential + sync token
    app.include_router(collector_api.router)  # /api/collector/*: dedicated directory collector credential
    app.include_router(network_api.collector_router)  # /api/collector/network/batches: collector credential
    app.include_router(os_updates_api.agent_router)  # /api/agent/os-updates: device credential
    app.include_router(auth_api.router)  # /login is public; the others depend on the session
    app.include_router(mfa_sso_api.router)  # /login/mfa*, /providers and /sso/* are public
    app.include_router(contact_api.router)  # POST /api/contact: the public website's demo request form
    # Everything else requires a logged-in user (viewer or higher). Write
    # endpoints additionally require analyst/admin via their own dependencies.
    session_required = [Depends(auth.require_viewer)]
    # Product modules (app/modules.py): the organisation must have the module on.
    cloud, endpoints, vulns_mod, assets = (
        [Depends(modules.require_module(m))] for m in (modules.CLOUD, modules.ENDPOINTS, modules.VULNERABILITIES,
                                                       modules.ASSETS))
    for r, extra in ((platform.router, []), (inventory.router, cloud), (inventory.shared_router, []),
                     (vulns.router, vulns_mod),
                     (runtime.router, endpoints),
                     (devices.enrol_router, [Depends(modules.require_module(modules.ENDPOINTS, modules.ASSETS))]),
                     (devices.router, endpoints), (remote_sessions_api.router, endpoints),
                     (os_updates_api.router, endpoints), (vuln_fixes_api.router, vulns_mod)):
        app.include_router(r, dependencies=session_required + extra)
    # Remote-session WebSockets (own authentication: device credential + single-use
    # token, or session cookie + Origin). Served only with REMOTE_RELAY_MODE=all|relay.
    app.include_router(remote_relay_api.router)
    app.include_router(tracking_api.router, dependencies=session_required)  # /api/device-tracking/*
    app.include_router(tracking_api.device_router, dependencies=session_required)  # /api/devices/{id}/location
    app.include_router(tracking_missing_api.router, dependencies=session_required)  # /api/devices/{id}/missing
    app.include_router(exposure_api.router, dependencies=session_required + cloud)  # /api/exposure: any signed-in user
    app.include_router(dashboards_api.router, dependencies=session_required)  # /api/dashboards/*: any signed-in user
    app.include_router(dashboard_layout_api.router, dependencies=session_required)  # /api/dashboard/layout: viewer / admin
    app.include_router(table_prefs_api.router, dependencies=session_required)  # /api/table-prefs/{id}: the user's own
    app.include_router(auth_api.admin_router)
    app.include_router(agent_update_auto_api.router)  # /api/updates/automation, /api/updates/update-now
    app.include_router(notifications_api.router)  # analyst read-only, admin writes
    app.include_router(mfa_sso_api.admin_router)
    app.include_router(it_assets_api.router, dependencies=assets)  # /api/it-assets/*: viewer reads, analyst/admin writes
    app.include_router(directory_api.router, dependencies=assets)  # /api/directory/*: viewer reads, admin writes
    app.include_router(collector_api.admin_router, dependencies=assets)  # /api/collectors/*: viewer reads, admin writes
    app.include_router(network_api.router, dependencies=assets)  # /api/network/*: viewer reads, analyst exports, admin writes
    app.include_router(directory_deploy_api.router, dependencies=assets)  # /api/directory/deployments/*
    app.include_router(risk_overrides_api.router)  # /api/risk-overrides/*: viewer reads, analyst extends / ends
    app.include_router(reputation_api.router)  # /api/external/reputation/*: before the generic external routes
    app.include_router(external_api.router)  # /api/external/*: the Attack surface & pre-ASV module
    app.include_router(external_api.platform_router)  # /api/platform/external/*: approvals and dispute reviews
    app.include_router(executive_api.public_router)  # /api/reports/executive/unsubscribe: the signed link is the credential
    app.include_router(executive_api.router)  # /api/reports/executive/*: viewer reads / downloads, admin schedules
    app.include_router(overview_report_api.router)  # /api/reports/overview/pdf: the Overview as a PDF, viewer
    app.include_router(compliance_api.router)  # /api/compliance/*: viewer reads / exports, admin schedules
    app.include_router(agent_updates_api.router)  # /api/updates/*: viewer reads, admin writes (all audited)
    app.include_router(approvals_api.router)  # /api/approvals/*: admin only (two-person rule)
    app.include_router(device_scripts_api.router)  # /api/scripts/*: viewer reads, admin imports / runs
    app.include_router(organization_api.router)  # /api/organization/*: the session's organisation
    app.include_router(invitations_api.router)  # /api/organization/invitations: org admins
    app.include_router(invitations_api.public_router)  # /api/invitations/*: public, the token is the credential
    app.include_router(msp_api.router)  # /api/msp/*: MSP staff (partner organisations)
    app.include_router(platform_admin_api.router)  # /api/platform/*: platform owners only
    if s.api_docs_enabled:
        _add_docs(app)
    return app


def _add_docs(app: FastAPI) -> None:
    deps = [] if config.settings.api_docs_public else [Depends(auth.require_viewer)]

    @app.get("/api/openapi.json", include_in_schema=False, dependencies=deps)
    def openapi_json():
        return JSONResponse(app.openapi())

    @app.get("/api/docs", include_in_schema=False, dependencies=deps)
    def swagger_ui():
        return get_swagger_ui_html(openapi_url="/api/openapi.json", title=f"{app.title} - API docs")

    @app.get("/docs", include_in_schema=False)
    def docs_redirect():
        return RedirectResponse("/api/docs")


app = create_app()

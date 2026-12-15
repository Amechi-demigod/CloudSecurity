"""Device management domain logic: credentials, check-in processing, derived
health/issues and the remote-command lifecycle.

Issues are deliberately simple, built-in signals (encryption off, firewall off,
...), not configurable compliance policies. They are derived on read from the
latest posture and timestamps, so time-based ones (stale / inactive, updates
pending for too long) are always current.
"""
from __future__ import annotations

import hashlib
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from .. import config, device_class
from ..models import (
    Device,
    DeviceCommand,
    DeviceCredential,
    DevicePostureSnapshot,
    DeviceSoftware,
    EnrollmentToken,
    utcnow,
)
from ..notifications import device_source
from ..schemas_devices import MAX_INTERVAL_SECONDS, MIN_INTERVAL_SECONDS, CheckinRequest
from ..vulnmatch import state as vuln_state
from . import os_updates

ENROLL_TOKEN_PREFIX = "cne_"  # noqa: S105 (a public prefix, not a secret)
DEVICE_SECRET_PREFIX = "cnd_"  # noqa: S105
COMMAND_POLL_SECONDS = 60
DEFAULT_INTERVAL_SECONDS = 900
FINAL_COMMAND_STATES = frozenset({"succeeded", "failed", "rejected", "expired", "cancelled"})

SEVERITY_RANK = {"critical": 3, "high": 2, "medium": 1, "low": 0}


def hash_secret(value: str) -> str:
    """SHA-256 hex. The tokens are 256-bit random values, so a fast hash is
    enough (no dictionary attack is possible) and lookups stay O(1)."""
    return hashlib.sha256(value.encode()).hexdigest()


def new_enrollment_token() -> str:
    return ENROLL_TOKEN_PREFIX + secrets.token_urlsafe(32)


def new_device_secret() -> str:
    return DEVICE_SECRET_PREFIX + secrets.token_urlsafe(32)


# ----------------------------------------------------------------------------- tokens
def token_state(t: EnrollmentToken, now: datetime | None = None) -> str:
    now = now or utcnow()
    if t.revoked_at is not None:
        return "revoked"
    if t.expires_at <= now:
        return "expired"
    if t.max_uses is not None and t.use_count >= t.max_uses:
        return "exhausted"
    return "active"


def consume_enrollment_token(db: Session, raw: str, kind: str = "agent") -> EnrollmentToken | None:
    """Atomically use one enrollment of a valid token of `kind` ("agent" or
    "collector": a collector token never enrolls an agent and vice versa); None if invalid.

    The conditional UPDATE makes concurrent enrollments with a single-use token
    race-safe on both PostgreSQL and SQLite."""
    now = utcnow()
    th = hash_secret(raw)
    res = db.execute(
        update(EnrollmentToken)
        .where(EnrollmentToken.token_hash == th, EnrollmentToken.revoked_at.is_(None),
               EnrollmentToken.kind == kind, EnrollmentToken.expires_at > now,
               (EnrollmentToken.max_uses.is_(None)) | (EnrollmentToken.use_count < EnrollmentToken.max_uses))
        .values(use_count=EnrollmentToken.use_count + 1, last_used_at=now)
        .execution_options(synchronize_session=False)
    )
    if res.rowcount != 1:
        return None
    return db.scalar(select(EnrollmentToken).where(EnrollmentToken.token_hash == th))


def issue_credential(db: Session, device: Device) -> str:
    """Revoke the device's existing credentials and return a fresh secret."""
    now = utcnow()
    db.execute(update(DeviceCredential).where(DeviceCredential.device_id == device.id,
                                              DeviceCredential.revoked_at.is_(None)).values(revoked_at=now))
    secret = new_device_secret()
    db.add(DeviceCredential(device_id=device.id, secret_hash=hash_secret(secret), created_at=now))
    return secret


def revoke_device(db: Session, device: Device) -> None:
    from . import remote_sessions  # (imports this module)

    now = utcnow()
    remote_sessions.end_for_device(db, device, "device_revoked")
    device.status = "revoked"
    device.revoked_at = now
    db.execute(update(DeviceCredential).where(DeviceCredential.device_id == device.id,
                                              DeviceCredential.revoked_at.is_(None)).values(revoked_at=now))
    db.execute(update(DeviceCommand).where(DeviceCommand.device_id == device.id,
                                           DeviceCommand.status.in_(("pending", "delivered")))
               .values(status="cancelled", completed_at=now, output="device revoked"))


# ----------------------------------------------------------------------------- check-in
def _pending_updates(posture: dict[str, Any]) -> int | None:
    upd = posture.get("os_updates") or {}
    n = (upd.get("data") or {}).get("pending_count")
    return n if isinstance(n, int) and n >= 0 else None


def apply_checkin(db: Session, device: Device, body: CheckinRequest, ip: str | None) -> list[str]:
    """Store a check-in: latest inventory/posture on the device, a history
    snapshot, and (if sent) the installed-software list. Returns issue codes."""
    s = config.settings
    now = utcnow()
    info = body.device
    device.hostname = info.hostname
    device.os_name, device.os_version, device.os_build = info.os_name, info.os_version, info.os_build
    device.architecture = info.architecture
    device.serial_number = info.serial_number or device.serial_number
    device.manufacturer, device.model = info.manufacturer, info.model
    if info.agent_version:
        device.agent_version = info.agent_version
    device.inventory = info.model_dump(mode="json", exclude={"directory_join"})
    apply_directory_join(device, info.directory_join)
    device_class.apply(device, info.classification)
    posture = {k: v.model_dump(mode="json") for k, v in body.posture.items()}
    device.posture = posture
    device.collection_errors = dict(body.errors)
    device.last_seen_at = device.last_checkin_at = now
    device.last_ip = ip
    _reconcile_lost_mode(device, posture, now)
    _reconcile_isolation(db, device, posture, now)
    pending = _pending_updates(posture)
    if pending:
        device.updates_pending_since = device.updates_pending_since or now
    elif pending == 0:
        device.updates_pending_since = None

    if body.software is not None:
        db.execute(delete(DeviceSoftware).where(DeviceSoftware.device_id == device.id))
        seen: set[tuple[str, str]] = set()
        rows = []
        for item in body.software:
            key = (item.name.lower(), item.version)
            if key in seen:
                continue
            seen.add(key)
            rows.append(DeviceSoftware(device_id=device.id, name=item.name, version=item.version,
                                       publisher=item.publisher, identifier=item.identifier,
                                       install_date=item.install_date, source=item.source,
                                       ecosystem=item.ecosystem, source_name=item.source_name,
                                       source_version=item.source_version))
        db.add_all(rows)
        device.software_count = len(rows)
        # Re-match against CVE data after the debounce period (background worker;
        # no network here, never blocks the check-in).
        vuln_state.inventory_changed(db, vuln_state.DEVICE, device.id,
                                     vuln_state.device_inventory_digest(device, rows), now)

    from . import endpoint_actions  # (imports this module)

    endpoint_actions.apply_services(db, device, body.services)
    if device.os_family == "linux":
        from . import linux_agent  # (imports this module)

        linux_agent.reconcile_sensor(db, device, now)

    # Issue codes at the previous check-in (None: first check-in), to notify about new ones only.
    prev = db.scalar(select(DevicePostureSnapshot.issues).where(DevicePostureSnapshot.device_id == device.id)
                     .order_by(DevicePostureSnapshot.id.desc()).limit(1))
    current = device_issues(device, now)
    issues = [i["code"] for i in current]
    record_issue_times(device, issues, now)
    device_source.issues_raised(db, device, current, set(prev) if prev is not None else None)
    collected = body.collected_at
    if collected is not None and collected.tzinfo is not None:
        collected = collected.astimezone(UTC).replace(tzinfo=None)
    db.add(DevicePostureSnapshot(device_id=device.id, received_at=now, collected_at=collected,
                                 agent_version=device.agent_version, os_version=info.os_version, posture=posture,
                                 issues=issues,
                                 software_count=device.software_count if body.software is not None else None))
    db.flush()
    _prune_history(db, device.id, s.device_history_limit)
    from ..tracking import service as tracking  # (imports this module)

    tracking.observe(db, device, now)
    return issues


def apply_directory_join(device: Device, join: Any) -> None:
    """Store the directory membership an agent reports (None: not joined / older agent)."""
    data = join.model_dump(mode="json") if join is not None else {}
    data = {k: v for k, v in data.items() if v}
    device.directory_join = data or None
    device.ad_domain = data.get("ad_domain") or None
    device.ad_computer_sid = (data.get("ad_computer_sid") or "").upper() or None
    device.entra_device_id = data.get("entra_device_id") or None


def _reconcile_lost_mode(device: Device, posture: dict[str, Any], now: datetime) -> None:
    """The agent reports whether lost mode is active (posture check `lost_mode`).
    While an enable/disable command is in flight the server state wins."""
    data = (posture.get("lost_mode") or {}).get("data") or {}
    active = data.get("active")
    if not isinstance(active, bool) or device.lost_mode_status in ("enabling", "disabling"):
        return
    if active and device.lost_mode_status is None:
        device.lost_mode_status, device.lost_mode_since = "active", device.lost_mode_since or now
    elif not active and device.lost_mode_status == "active":
        device.lost_mode_status = None


def _reconcile_isolation(db: Session, device: Device, posture: dict[str, Any], now: datetime) -> None:
    """The agent reports whether sign-in is suspended (posture check
    `isolation`, data.active - data.isolated is read as a fallback for older
    agents that predate the rename). While an isolate/restore command is in
    flight the server state normally wins; _resolve_stuck_isolate_host is the
    one exception, for a command a crash left permanently stuck."""
    data = (posture.get("isolation") or {}).get("data") or {}
    active = data.get("active")
    if active is None:
        active = data.get("isolated")
    _resolve_stuck_isolate_host(db, device, data, now)
    if not isinstance(active, bool) or device.isolation_status in ("isolating", "restoring"):
        return
    if active and device.isolation_status is None:
        device.isolation_status, device.isolation_since = "isolated", device.isolation_since or now
    elif not active and device.isolation_status == "isolated":
        device.isolation_status = None


def _resolve_stuck_isolate_host(db: Session, device: Device, data: dict[str, Any], now: datetime) -> None:
    """A crash mid-Suspend can leave the server's isolate_host command stuck
    `delivered` forever: the agent's Manager.OnStart resolves it locally
    (finishes forward or rolls back - see endpoint-agent/internal/signin) and
    never POSTs a result for that original command, since none was ever
    reported before the crash. When the agent's one-time crash-recovery
    outcome arrives on check-in, resolve that stuck command (and
    isolation_status, via the same command_finished() used by a normal
    result) instead of waiting for a result that will never come."""
    if device.isolation_status != "isolating":
        return
    outcome = data.get("recovery_outcome")
    if data.get("recovered_at_boot") is not True or outcome not in ("rolled_back", "completed"):
        return
    cmd = db.scalar(select(DeviceCommand).where(DeviceCommand.device_id == device.id,
                                                DeviceCommand.type == "isolate_host",
                                                DeviceCommand.status.in_(("pending", "delivered")))
                    .order_by(DeviceCommand.created_at.desc()).limit(1))
    if cmd is not None:
        cmd.status = "succeeded" if outcome == "completed" else "failed"
        cmd.completed_at = now
        cmd.output = cmd.output or f"{outcome} after an agent restart (crash recovery)"
        command_finished(device, cmd)
    elif outcome == "completed":
        device.isolation_status = "isolated"
    else:
        device.isolation_status = device.isolation_since = device.isolation_by = None


def _prune_history(db: Session, device_id: str, keep: int) -> None:
    cutoff = db.scalar(select(DevicePostureSnapshot.id).where(DevicePostureSnapshot.device_id == device_id)
                       .order_by(DevicePostureSnapshot.id.desc()).offset(keep).limit(1))
    if cutoff is not None:
        db.execute(delete(DevicePostureSnapshot).where(DevicePostureSnapshot.device_id == device_id,
                                                       DevicePostureSnapshot.id <= cutoff))


# ----------------------------------------------------------------------------- health
def connectivity(device: Device, now: datetime | None = None) -> str:
    s = config.settings
    now = now or utcnow()
    if device.last_seen_at is None:
        return "never"
    age = now - device.last_seen_at
    if age > timedelta(days=s.device_inactive_days):
        return "inactive"
    if age > timedelta(hours=s.device_stale_hours):
        return "stale"
    return "active"


def _check(posture: dict[str, Any], name: str) -> tuple[str | None, dict[str, Any], str]:
    c = posture.get(name)
    if not isinstance(c, dict):
        return None, {}, ""
    return c.get("status"), c.get("data") or {}, c.get("detail") or ""


ISSUE_DEFS: dict[str, tuple[str, str]] = {
    # code: (severity, title)
    "disk_encryption_off": ("high", "Disk encryption is off"),
    "firewall_off": ("high", "Firewall is off"),
    "antivirus_off": ("high", "Antivirus / real-time protection is off"),
    "av_signatures_outdated": ("medium", "Antivirus signatures are outdated"),
    "os_updates_pending": ("medium", "OS updates pending"),
    "screen_lock_off": ("low", "Screen lock / password on wake not enforced"),
    "sip_disabled": ("high", "System Integrity Protection is disabled"),
    "gatekeeper_off": ("medium", "Gatekeeper is disabled"),
    "secure_boot_off": ("medium", "Secure Boot is off"),
    "stale": ("medium", "No check-in for over a day"),
    "inactive": ("high", "No check-in for over a week"),
    "revoked": ("low", "Device credential revoked"),
    "lost_mode": ("high", "Device is in lost mode"),
    "wipe_pending": ("critical", "Remote wipe requested / in progress"),
    # Windows Update report (agents 1.4.0+, app/services/os_updates.py, docs/PATCHING.md).
    "os_critical_updates_missing": ("high", "Critical security updates missing"),
    "os_security_updates_missing": ("medium", "Security updates missing"),
    "os_reboot_pending": ("medium", "Restart pending to finish installing updates"),
    "windows_update_disabled": ("high", "Windows Update service is disabled"),
    "os_update_scan_stale": ("medium", "No successful update search for over a week"),
    # Linux servers (agent 1.7.0+, app/services/linux_agent.py, docs/DEVICE_MANAGEMENT.md#linux-servers).
    # security updates pending / reboot required reuse os_security_updates_missing / os_reboot_pending above.
    "auto_updates_off": ("medium", "Automatic security updates are not enabled"),
    "ssh_root_login_allowed": ("high", "SSH root login with a password is allowed"),
    "ssh_password_login_allowed": ("medium", "SSH password login is allowed"),
    "admin_accounts_risky": ("high", "Extra UID 0 account or account with an empty password"),
    "endpoint_protection_off": ("medium", "No endpoint protection running"),
    "mac_not_enforcing": ("medium", "SELinux / AppArmor is not enforcing"),
    "audit_logging_off": ("low", "Audit logging (auditd) is not running"),
    "time_not_synced": ("low", "System clock is not synchronised"),
}

# Linux server posture checks (agent 1.7.0+) -> issue codes: a failing check raises its issue.
linux_agent_simple = [("security_updates", "os_security_updates_missing"), ("reboot_required", "os_reboot_pending"),
                      ("auto_updates", "auto_updates_off"), ("ssh_root_login", "ssh_root_login_allowed"),
                      ("ssh_password_login", "ssh_password_login_allowed"), ("admin_accounts", "admin_accounts_risky"),
                      ("endpoint_protection", "endpoint_protection_off"),
                      ("mandatory_access_control", "mac_not_enforcing"), ("audit_logging", "audit_logging_off"),
                      ("time_sync", "time_not_synced")]

LOST_STATES = ("enabling", "active", "disabling")
ISOLATION_STATES = ("isolating", "isolated", "restoring")
WIPE_PENDING_STATES = ("queued", "acknowledged", "started")
# Remote actions that are never queued directly: they need a two-person approval
# (app/services/approvals.py), or for low-risk scripts go through /api/scripts/run.
APPROVAL_COMMANDS = ("wipe_device", "run_script")


def record_issue_times(device: Device, codes: list[str], now: datetime) -> None:
    """Remember when each failing check was first seen failing; forget it when the check passes (fix-by dates start here)."""
    since = {c: t for c, t in (device.issue_since or {}).items() if c in codes}
    for c in codes:
        since.setdefault(c, now.replace(microsecond=0).isoformat())
    if since != (device.issue_since or {}):
        device.issue_since = since


def issue_first_seen(device: Device, code: str) -> datetime | None:
    raw = (device.issue_since or {}).get(code)
    try:
        return datetime.fromisoformat(raw).replace(tzinfo=None) if raw else None
    except (TypeError, ValueError):
        return None


def device_issues(device: Device, now: datetime | None = None) -> list[dict[str, str]]:
    s = config.settings
    now = now or utcnow()
    p = device.posture or {}
    out: list[dict[str, str]] = []

    def add(code: str, detail: str = "") -> None:
        sev, title = ISSUE_DEFS[code]
        out.append({"code": code, "severity": sev, "title": title, "detail": detail})

    if device.status == "revoked":
        add("revoked")
    if device.wipe_status in WIPE_PENDING_STATES:
        add("wipe_pending", f"wipe {device.wipe_status}")
    elif device.lost_mode_status in LOST_STATES:
        add("lost_mode", f"lost mode {device.lost_mode_status}")
    simple = [("disk_encryption", "disk_encryption_off"), ("firewall", "firewall_off"),
              ("antivirus", "antivirus_off"), ("screen_lock", "screen_lock_off"), ("sip", "sip_disabled"),
              ("gatekeeper", "gatekeeper_off"), ("secure_boot", "secure_boot_off")]
    if device.os_family == "linux":
        simple += linux_agent_simple
    for check, code in simple:
        status, _, detail = _check(p, check)
        if status == "fail":
            add(code, detail)
    _, av, _ = _check(p, "antivirus")
    age = av.get("signature_age_days")
    if isinstance(age, int | float) and age > s.device_av_signature_max_age_days:
        add("av_signatures_outdated", f"signatures are {age:g} days old")
    # A Windows Update report (os_updates below) supersedes the posture's pending count.
    if device.updates_pending_since is not None and device.os_updates is None:
        days = (now - device.updates_pending_since).total_seconds() / 86400
        if days >= s.device_updates_grace_days:
            n = _pending_updates(p)
            add("os_updates_pending", f"{n if n is not None else 'some'} update(s) pending for {int(days)} days")
    for code, detail in os_updates.issues(device, now):
        add(code, detail)
    conn = connectivity(device, now)
    if conn == "inactive":
        add("inactive")
    elif conn == "stale":
        add("stale")
    out.sort(key=lambda i: -SEVERITY_RANK[i["severity"]])
    return out


def health_from_issues(device: Device, issues: list[dict[str, str]]) -> str:
    if device.last_checkin_at is None:
        return "unknown"
    worst = max((SEVERITY_RANK[i["severity"]] for i in issues if i["code"] != "revoked"), default=-1)
    if worst >= SEVERITY_RANK["high"]:
        return "critical"
    if worst >= 0:
        return "warning"
    return "healthy"


def summarize(device: Device, now: datetime | None = None) -> dict[str, Any]:
    now = now or utcnow()
    issues = device_issues(device, now)
    inv = device.inventory or {}
    return {
        "id": device.id, "hostname": device.hostname, "os_family": device.os_family, "os_name": device.os_name,
        "os_version": device.os_version, "architecture": device.architecture,
        "serial_number": device.serial_number, "manufacturer": device.manufacturer, "model": device.model,
        "agent_version": device.agent_version, "status": device.status, "enrolled_at": device.enrolled_at,
        "last_seen_at": device.last_seen_at, "last_checkin_at": device.last_checkin_at,
        "logged_in_users": list(inv.get("logged_in_users") or [])[:10],
        "device_group": device.device_group,
        "health": health_from_issues(device, issues), "connectivity": connectivity(device, now), "issues": issues,
        "device_state": device_state(device), "usb_storage": usb_storage_state(device),
        "missing": device.missing_since is not None and device.missing_recovered_at is None,
        "os_updates": os_updates.summary(device, now) or _linux_patching(device),
        **device_class.summary(device),
    }


def _linux_patching(device: Device) -> dict[str, Any] | None:
    """Linux servers: the Devices list's updates column from the agent's posture checks (security updates
    pending, reboot required, package cache age), in the shape of the Windows Update summary."""
    if device.os_family != "linux":
        return None
    p = device.posture or {}
    st, data, _ = _check(p, "security_updates")
    reboot, _, _ = _check(p, "reboot_required")
    if st is None:
        return None
    n = data.get("security_updates") if isinstance(data.get("security_updates"), int) else 0
    pending = data.get("pending_updates") if isinstance(data.get("pending_updates"), int) else n
    crit = (data.get("severities") or {}).get("critical")
    return {"listed": st in ("pass", "fail"), "missing": max(pending, n),
            "security": n, "critical": crit if isinstance(crit, int) else 0, "oldest_security_days": None,
            "reboot_pending": reboot == "fail", "scan_status": "ok" if st != "unknown" else "stale_cache",
            "scanned_at": None, "source": data.get("package_manager") or "linux",
            "cache_age_hours": data.get("cache_age_hours")}


def usb_storage_state(device: Device) -> str | None:
    """blocked | allowed as last reported (posture check usb_storage, agents 1.4.0+ on Windows)."""
    data = ((device.posture or {}).get("usb_storage") or {}).get("data") or {}
    blocked = data.get("blocked")
    return ("blocked" if blocked else "allowed") if isinstance(blocked, bool) else None


def device_state(device: Device) -> str:
    """Lifecycle-ish state for the UI / asset views: wipe_pending > lost > isolated > revoked > active."""
    if device.wipe_status in WIPE_PENDING_STATES:
        return "wipe_pending"
    if device.lost_mode_status in LOST_STATES:
        return "lost"
    if device.isolation_status in ISOLATION_STATES:
        return "isolated"
    return "revoked" if device.status == "revoked" else "active"


def isolation_info(db: Session, device: Device) -> dict[str, Any]:
    """Suspend sign-in state, plus what the agent last reported: live status
    from check-in posture, and pre-flight readiness / crash-recovery outcome
    from the most recent isolate_host command's result_data."""
    rep = ((device.posture or {}).get("isolation") or {}).get("data") or {}
    features = set(filter(None, (device.agent_features or "").split(",")))
    last = db.scalar(select(DeviceCommand).where(DeviceCommand.device_id == device.id,
                                                 DeviceCommand.type == "isolate_host")
                     .order_by(DeviceCommand.created_at.desc()).limit(1))
    readiness = (last.result_data or {}) if last is not None else {}
    recovery_outcome = rep.get("recovery_outcome")
    reported_active = rep.get("active")
    if reported_active is None:
        reported_active = rep.get("isolated")  # fallback for older agents
    return {"supported": "host_isolation" in features,
            "status": device.isolation_status, "since": device.isolation_since,
            "requested_by": device.isolation_by,
            "reported_isolated": reported_active if isinstance(reported_active, bool) else None,
            "readiness": readiness,
            "recovered_at_boot": rep.get("recovered_at_boot") if isinstance(rep.get("recovered_at_boot"), bool)
                                 else None,
            "recovery_outcome": recovery_outcome if recovery_outcome in ("rolled_back", "completed") else None}


def lost_mode_info(device: Device) -> dict[str, Any]:
    rep = ((device.posture or {}).get("lost_mode") or {}).get("data") or {}
    return {"status": device.lost_mode_status, "message": device.lost_mode_message, "phone": device.lost_mode_phone,
            "since": device.lost_mode_since, "requested_by": device.lost_mode_by,
            "reported_active": rep.get("active") if isinstance(rep.get("active"), bool) else None}


def wipe_info(device: Device) -> dict[str, Any]:
    """Wipe state plus what the agent last reported about wipe readiness (Windows only)."""
    rep = ((device.posture or {}).get("remote_wipe") or {})
    data = rep.get("data") or {}
    supported = device.os_family == "windows"
    return {"supported": supported,
            "unsupported_reason": None if supported else (
                "Remote wipe is Windows only: a full erase of a Mac needs a real Apple MDM "
                "(EraseDevice), which this product does not have."),
            "opted_in": data.get("opt_in") is True, "ready": data.get("ready") is True,
            "readiness": data, "readiness_detail": rep.get("detail") or "",
            "status": device.wipe_status, "status_at": device.wipe_status_at, "command_id": device.wipe_command_id}


def fleet_summary(db: Session) -> dict[str, Any]:
    now = utcnow()
    devices = list(db.scalars(select(Device)))
    active = [d for d in devices if d.status == "active"]
    by_os: dict[str, int] = {}
    by_class = {"workstation": 0, "server": 0, "domain_controller": 0, "unknown": 0}
    virtual = 0
    by_health = {"healthy": 0, "warning": 0, "critical": 0, "unknown": 0}
    issue_counts: dict[str, int] = {}
    conn_counts = {"active": 0, "stale": 0, "inactive": 0, "never": 0}
    enc = {"pass": 0, "known": 0}
    fw = {"pass": 0, "known": 0}
    for d in active:
        sm = summarize(d, now)
        by_os[d.os_family] = by_os.get(d.os_family, 0) + 1
        by_class[d.device_class if d.device_class in by_class else "unknown"] += 1
        virtual += d.is_virtual is True
        by_health[sm["health"]] += 1
        conn_counts[sm["connectivity"]] += 1
        for i in sm["issues"]:
            issue_counts[i["code"]] = issue_counts.get(i["code"], 0) + 1
        for name, acc in (("disk_encryption", enc), ("firewall", fw)):
            st = ((d.posture or {}).get(name) or {}).get("status")
            if st in ("pass", "fail"):
                acc["known"] += 1
                acc["pass"] += st == "pass"

    def pct(acc: dict[str, int]) -> float | None:
        return round(100 * acc["pass"] / acc["known"], 1) if acc["known"] else None

    return {
        "total": len(active), "revoked": len(devices) - len(active), "by_os": by_os, "by_class": by_class,
        "virtual": virtual, "by_health": by_health,
        "missing": sum(1 for d in active if d.missing_since is not None and d.missing_recovered_at is None),
        "connectivity": conn_counts, "issues": issue_counts,
        "encrypted_percent": pct(enc), "firewall_percent": pct(fw),
        "encryption_known": enc["known"], "firewall_known": fw["known"],
    }


# ----------------------------------------------------------------------------- commands
_CTRL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f]")
PHONE_RE = re.compile(r"^[0-9+][0-9 ()./+-]{2,31}$")
LOST_MESSAGE_MAX = 300
# Optional IT support email: added to the message as its last line, because the agent accepts only a
# message and a phone number (so it works on every agent version) and caps the message at 300 characters.
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                      r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
LOST_EMAIL_MAX = 100
LOST_EMAIL_LINE = "IT support email: "


def valid_support_email(v: str) -> bool:
    return len(v) <= LOST_EMAIL_MAX and bool(EMAIL_RE.match(v))


def with_support_email(message: str, email: str | None) -> str:
    return f"{message}\n{LOST_EMAIL_LINE}{email}" if email else message
# Mirrors the agent's incidentIDRe (endpoint-agent/internal/commands/commands.go).
INCIDENT_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


def validate_params(cmd_type: str, params: dict[str, Any]) -> dict[str, Any]:
    """Server-side allowlist of parameters per command type."""
    if cmd_type == "enable_lost_mode":
        msg, phone, email = params.get("message"), params.get("phone"), params.get("email") or ""
        if set(params) - {"email"} != {"message", "phone"} or not isinstance(msg, str) \
                or not isinstance(phone, str) or not isinstance(email, str):
            raise ValueError("params must be {'message': text, 'phone': text, 'email': text (optional)}")
        msg, phone, email = msg.strip().replace("\r\n", "\n"), phone.strip(), email.strip()
        if email and not valid_support_email(email):
            raise ValueError(f"email must be a valid address of at most {LOST_EMAIL_MAX} characters")
        if not msg or _CTRL.search(msg):
            raise ValueError(f"message must be 1-{LOST_MESSAGE_MAX} characters, at most 6 lines, "
                             "no control characters")
        msg = with_support_email(msg, email)
        if len(msg) > LOST_MESSAGE_MAX or msg.count("\n") > 5:
            raise ValueError(f"message must be 1-{LOST_MESSAGE_MAX} characters, at most 6 lines, "
                             "no control characters" + (" (the email line counts too)" if email else ""))
        if not PHONE_RE.match(phone):
            raise ValueError("phone must be 3-32 characters: digits, spaces and + ( ) . / -")
        return {"message": msg, "phone": phone}
    if cmd_type == "update_check_in_interval":
        v = params.get("interval_seconds")
        if set(params) != {"interval_seconds"} or not isinstance(v, int) or isinstance(v, bool) or not (
                MIN_INTERVAL_SECONDS <= v <= MAX_INTERVAL_SECONDS):
            raise ValueError(f"params must be {{'interval_seconds': {MIN_INTERVAL_SECONDS}..{MAX_INTERVAL_SECONDS}}}")
        return {"interval_seconds": v}
    if cmd_type == "isolate_host":
        # incident_id is optional: the agent falls back to the command id as
        # its banner reference when it's absent.
        if not params:
            return {}
        if set(params) != {"incident_id"}:
            raise ValueError("isolate_host params must be {} or {'incident_id': text}")
        incident_id = params["incident_id"]
        if not isinstance(incident_id, str):
            raise ValueError("incident_id must be a string")
        incident_id = incident_id.strip()
        if not incident_id:
            return {}
        if not INCIDENT_ID_RE.match(incident_id):
            raise ValueError("incident_id must be 1-64 characters: letters, digits, '.', '_', ':', '-' only")
        return {"incident_id": incident_id}
    if params:
        raise ValueError(f"{cmd_type} takes no parameters")
    return {}


# The only commands a Linux server agent runs (agent 1.7.0): it reads and reports; no lock, wipe, lost mode,
# scripts, services, USB blocking, remote sessions or OS update install (the agent refuses them too).
LINUX_COMMANDS = frozenset({"recheck_posture", "collect_logs", "restart_agent", "update_check_in_interval",
                            "check_for_update"})


def linux_refusal(device: Device, what: str) -> str | None:
    """Why `what` (a command type or feature name) is not available on this device, None when it is."""
    if device.os_family == "linux" and what not in LINUX_COMMANDS:
        return (f"{what.replace('_', ' ')} is not available on Linux servers: the Linux agent only re-checks posture, "
                "collects its logs, restarts, changes its check-in interval and updates itself")
    return None


# Command types whose outcome changes device state (lost mode, wipe, isolation).
STATEFUL_COMMANDS = ("enable_lost_mode", "disable_lost_mode", "wipe_device", "isolate_host", "restore_host")


def expire_commands(db: Session, device_id: str | None = None) -> None:
    now = utcnow()
    stmt = update(DeviceCommand).where(DeviceCommand.status.in_(("pending", "delivered")),
                                       DeviceCommand.expires_at <= now)
    if device_id:
        stmt = stmt.where(DeviceCommand.device_id == device_id)
    # Stateful commands first, one by one, so the device state follows.
    sq = select(DeviceCommand).where(DeviceCommand.status.in_(("pending", "delivered")),
                                     DeviceCommand.expires_at <= now, DeviceCommand.type.in_(STATEFUL_COMMANDS))
    if device_id:
        sq = sq.where(DeviceCommand.device_id == device_id)
    for c in db.scalars(sq):
        c.status, c.completed_at = "expired", now
        dev = db.get(Device, c.device_id)
        if dev is not None:
            command_finished(dev, c)
    db.flush()
    db.execute(stmt.values(status="expired", completed_at=now).execution_options(synchronize_session=False))


# Queuing one of these ends the device's open remote session (end reason).
REMOTE_SESSION_ENDING = {"enable_lost_mode": "device_lost_mode", "isolate_host": "device_isolated",
                         "wipe_device": "device_wipe"}


def new_command(db: Session, device: Device, cmd_type: str, params: dict[str, Any], reason: str, *,
                requested_by_id: str | None, requested_by_email: str | None, ttl: timedelta | None = None,
                approval_id: str | None = None, approved_by_email: str | None = None) -> DeviceCommand:
    """Queue a validated command (callers audit and commit) and apply its device-state side effects."""
    now = utcnow()
    ttl = ttl or timedelta(hours=config.settings.device_command_ttl_hours)
    cmd = DeviceCommand(device_id=device.id, type=cmd_type, params=params, nonce=secrets.token_hex(16),
                        reason=reason, requested_by_id=requested_by_id, requested_by_email=requested_by_email,
                        created_at=now, expires_at=now + ttl, approval_id=approval_id,
                        approved_by_email=approved_by_email)
    db.add(cmd)
    db.flush()
    if cmd_type in REMOTE_SESSION_ENDING:
        from . import remote_sessions  # (imports this module)

        remote_sessions.end_for_device(db, device, REMOTE_SESSION_ENDING[cmd_type], by_email=requested_by_email)
    if cmd_type == "enable_lost_mode":
        device.lost_mode_status = "enabling"
        device.lost_mode_message, device.lost_mode_phone = params["message"], params["phone"]
        device.lost_mode_since, device.lost_mode_by = now, requested_by_email
    elif cmd_type == "disable_lost_mode":
        device.lost_mode_status = "disabling"
    elif cmd_type == "wipe_device":
        device.wipe_status, device.wipe_status_at, device.wipe_command_id = "queued", now, cmd.id
    elif cmd_type == "isolate_host":
        device.isolation_status = "isolating"
        device.isolation_since, device.isolation_by = now, requested_by_email
    elif cmd_type == "restore_host":
        device.isolation_status = "restoring"
    return cmd


def command_finished(device: Device, cmd: DeviceCommand) -> None:
    """Update lost-mode / wipe state from a final command status."""
    now = utcnow()
    ok = cmd.status == "succeeded"
    if cmd.type == "enable_lost_mode" and device.lost_mode_status == "enabling":
        device.lost_mode_status = "active" if ok else None
    elif cmd.type == "disable_lost_mode" and device.lost_mode_status == "disabling":
        if ok:
            device.lost_mode_status = device.lost_mode_message = device.lost_mode_phone = None
            device.lost_mode_since = device.lost_mode_by = None
        else:
            device.lost_mode_status = "active"
    elif cmd.type == "wipe_device" and device.wipe_command_id == cmd.id:
        device.wipe_status = {"succeeded": "started", "cancelled": None}.get(
            cmd.status, "expired" if cmd.status == "expired" else "failed")
        if cmd.status == "expired" and cmd.acknowledged_at is not None:
            # Acknowledged but never reported back: the device is most likely wiping.
            device.wipe_status = "acknowledged"
        device.wipe_status_at = now
    elif cmd.type == "isolate_host" and device.isolation_status == "isolating":
        if ok:
            device.isolation_status = "isolated"
        else:
            device.isolation_status = device.isolation_since = device.isolation_by = None
    elif cmd.type == "restore_host" and device.isolation_status == "restoring":
        if ok:
            device.isolation_status = device.isolation_since = device.isolation_by = None
        else:
            device.isolation_status = "isolated"


def deliver_pending(db: Session, device: Device, only_types: set[str] | None = None) -> list[DeviceCommand]:
    """Hand pending commands to the agent exactly once (pending -> delivered).
    `only_types` limits delivery to those command types (others stay pending)."""
    expire_commands(db, device.id)
    now = utcnow()
    stmt = select(DeviceCommand).where(DeviceCommand.device_id == device.id, DeviceCommand.status == "pending")
    if only_types is not None:
        stmt = stmt.where(DeviceCommand.type.in_(only_types))
    cmds = list(db.scalars(stmt.order_by(DeviceCommand.created_at).limit(20)))
    delivered = []
    for c in cmds:
        res = db.execute(update(DeviceCommand).where(DeviceCommand.id == c.id, DeviceCommand.status == "pending")
                         .values(status="delivered", delivered_at=now).execution_options(synchronize_session=False))
        if res.rowcount == 1:
            c.status, c.delivered_at = "delivered", now
            delivered.append(c)
    return delivered


def pending_count(db: Session, device_id: str) -> int:
    return db.scalar(select(func.count()).select_from(DeviceCommand).where(
        DeviceCommand.device_id == device_id, DeviceCommand.status == "pending")) or 0


def clamp_interval(v: int) -> int:
    return max(MIN_INTERVAL_SECONDS, min(MAX_INTERVAL_SECONDS, v))

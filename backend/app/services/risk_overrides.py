"""Accept a risk, or rate a finding differently, until a date (docs/RISK_OVERRIDES.md).

Never open-ended: every override has an `until` date, in the future and at most a year away. While active, an
accepted finding / vulnerability has status "accepted" (not counted as open, no alerts) and a changed severity
replaces the scanner's everywhere, with the original kept in `original_severity`. The scanners and the matcher
re-apply the active overrides on every pass (app/engine/overrides.py), so they never undo one. A periodic job
(`RiskOverrideWorker`) ends the overrides whose date passed: the finding reopens with its original severity, the
event is audit-logged and the person who set it gets an email; a week before, a reminder. All functions work in
the session's organisation (callers commit)."""
from __future__ import annotations

import html
import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import config, mailer, tenancy
from ..auth import audit
from ..engine import overrides as ovr
from ..locks import LeaderLock
from ..models import Device, ExternalFinding, RiskOverride, User, Vulnerability, utcnow

log = logging.getLogger(__name__)

MAX_DAYS = 365
REMINDER_DAYS = 7
ENDING_DAYS = 14  # "Ending in 14 days" on the Settings page
VULN_SEVERITIES = ("critical", "high", "medium", "low")
EXTERNAL_SEVERITIES = ovr.SEVERITIES


class OverrideError(Exception):
    """A request the module refuses; `status` is the HTTP status to answer with."""

    def __init__(self, message: str, status: int = 422):
        super().__init__(message)
        self.status = status


def _ref(f: ExternalFinding) -> str:
    return f"EXT-{f.seq:04d}"


def check_until(until: date, today: date | None = None) -> None:
    today = today or utcnow().date()
    if until <= today:
        raise OverrideError("the end date must be in the future")
    if until > today + timedelta(days=MAX_DAYS):
        raise OverrideError(f"the end date can be at most {MAX_DAYS} days ahead")


def _validate(area: str, kind: str, new_severity: str | None, scope: str, reason: str, until: date) -> str:
    if kind not in ("accept", "severity"):
        raise OverrideError("kind must be accept or severity")
    if scope not in ("this", "all"):
        raise OverrideError("scope must be this or all")
    reason = (reason or "").strip()
    if not reason:
        raise OverrideError("a reason is required")
    if len(reason) > 1000:
        raise OverrideError("the reason can be at most 1000 characters")
    if kind == "severity":
        allowed = EXTERNAL_SEVERITIES if area == ovr.EXTERNAL else VULN_SEVERITIES
        if new_severity not in allowed:
            raise OverrideError(f"new_severity must be one of {', '.join(allowed)}")
    elif new_severity:
        raise OverrideError("new_severity is only for kind severity")
    check_until(until)
    return reason


# ----------------------------------------------------------------------------- create
def create_external(db: Session, f: ExternalFinding, *, kind: str, reason: str, until: date,
                    new_severity: str | None = None, scope: str = "this", actor: User, ip: str | None) -> RiskOverride:
    reason = _validate(ovr.EXTERNAL, kind, new_severity, scope, reason, until)
    if f.status == "resolved":
        raise OverrideError("a resolved finding needs no override", 409)
    if f.override_id and db.scalar(select(RiskOverride.id).where(RiskOverride.id == f.override_id,
                                                                 RiskOverride.ended_at.is_(None))):
        raise OverrideError("this finding already has an active override: extend it or end it first", 409)
    ov = RiskOverride(area=ovr.EXTERNAL, kind=kind, new_severity=new_severity if kind == "severity" else None,
                      from_severity=f.severity, scope=scope, external_finding_id=f.id, title=f.title[:255],
                      check_key=ovr.check_key(f.key) if scope == "all" else None,
                      scope_label="All hosts" if scope == "all" else f"{f.host}" + (f" · port {f.port}" if f.port else ""),
                      reason=reason, created_by=actor.email, until=until)
    db.add(ov)
    db.flush()
    rows = [f] if scope == "this" else [x for x in db.scalars(select(ExternalFinding).where(
        ExternalFinding.status != "resolved")) if ovr.check_key(x.key) == ov.check_key and not x.override_id]
    for x in rows:
        x.original_severity = None
        ovr.apply(x, ov)
    audit(db, "risk_override_created", actor=actor, target=f"external_finding:{_ref(f)}", ip=ip, override_id=ov.id,
          area=ovr.EXTERNAL, kind=kind, scope=scope, new_severity=ov.new_severity, from_severity=f.severity,
          until=until.isoformat(), reason=reason[:500], findings=len(rows))
    return ov


def _vuln_where(db: Session, v: Vulnerability) -> str:
    if v.asset is not None:
        return v.asset.name
    if v.device_id:
        d = db.get(Device, v.device_id)
        return d.hostname if d is not None else v.device_id
    if v.network_device_id:
        from ..network.models import NetworkDevice

        nd = db.get(NetworkDevice, v.network_device_id)
        return (nd.sys_name or nd.hostname or nd.ip) if nd is not None else v.network_device_id
    return ""


def create_vulnerability(db: Session, v: Vulnerability, *, kind: str, reason: str, until: date,
                         new_severity: str | None = None, scope: str = "this", actor: User, ip: str | None
                         ) -> RiskOverride:
    reason = _validate(ovr.VULNERABILITY, kind, new_severity, scope, reason, until)
    if v.status == "resolved":
        raise OverrideError("a resolved vulnerability needs no override", 409)
    if v.override_id and db.scalar(select(RiskOverride.id).where(RiskOverride.id == v.override_id,
                                                                 RiskOverride.ended_at.is_(None))):
        raise OverrideError("this vulnerability already has an active override: extend it or end it first", 409)
    ov = RiskOverride(area=ovr.VULNERABILITY, kind=kind, new_severity=new_severity if kind == "severity" else None,
                      from_severity=v.severity, scope=scope, vulnerability_id=v.id if scope == "this" else None,
                      cve_id=v.cve_id if scope == "all" else None, title=f"{v.cve_id} in {v.package}"[:255],
                      scope_label="Everywhere in your organisation" if scope == "all" else _vuln_where(db, v),
                      reason=reason, created_by=actor.email, until=until)
    db.add(ov)
    db.flush()
    rows = [v] if scope == "this" else list(db.scalars(select(Vulnerability).where(
        Vulnerability.cve_id == v.cve_id, Vulnerability.status == "open", Vulnerability.override_id.is_(None))))
    for x in rows:
        x.original_severity = None
        ovr.apply(x, ov)
    _rescore(db, rows)
    audit(db, "risk_override_created", actor=actor, target=f"vulnerability:{v.cve_id}", ip=ip, override_id=ov.id,
          area=ovr.VULNERABILITY, kind=kind, scope=scope, new_severity=ov.new_severity, from_severity=v.severity,
          until=until.isoformat(), reason=reason[:500], vulnerabilities=len(rows), where=ov.scope_label)
    return ov


def _rescore(db: Session, rows: list[Vulnerability]) -> None:
    """Risk score and priority after the severity (or status) changed: a severity set by the team scores as chosen."""
    from ..vulnmatch import matcher
    from .ingest import rescore_vulnerabilities

    db.flush()
    for v in rows:
        if v.asset_id is None:
            matcher.score(v, None)
    if any(v.asset_id for v in rows):
        rescore_vulnerabilities(db)


# ----------------------------------------------------------------------------- extend / end
def active(ov: RiskOverride) -> bool:
    return ov.ended_at is None


def extend(db: Session, ov: RiskOverride, until: date, actor: User, ip: str | None) -> RiskOverride:
    if not active(ov):
        raise OverrideError("this override has ended: create a new one", 409)
    check_until(until)
    old = ov.until
    ov.until, ov.reminder_sent_at = until, None
    audit(db, "risk_override_extended", actor=actor, target=_target(ov), ip=ip, override_id=ov.id,
          area=ov.area, was=old.isoformat(), until=until.isoformat())
    return ov


def _target(ov: RiskOverride) -> str:
    return f"risk_override:{ov.id}"


def end(db: Session, ov: RiskOverride, actor: User | None, ip: str | None, reason: str = "ended",
        now: datetime | None = None) -> RiskOverride:
    """End an override (by a person, or `reason="expired"` by the job): every row it covers goes back to its
    original severity, and an accepted one reopens."""
    if not active(ov):
        raise OverrideError("this override has already ended", 409)
    now = now or utcnow()
    ov.ended_at, ov.ended_by, ov.end_reason = now, actor.email if actor else None, reason
    note = f"Reopened: the {'acceptance' if ov.kind == 'accept' else 'override'} ended on {now:%Y-%m-%d}."
    reopened: list[Any] = []
    if ov.area == ovr.EXTERNAL:
        rows: list[Any] = list(db.scalars(select(ExternalFinding).where(ExternalFinding.override_id == ov.id)))
    else:
        rows = list(db.scalars(select(Vulnerability).where(Vulnerability.override_id == ov.id)))
    for row in rows:
        row.override_id = None
        if row.original_severity:
            row.severity, row.original_severity = row.original_severity, None
        if ov.kind == "accept" and row.status == "accepted":
            row.status = "open"
            row.resolved_at = None
            if ov.area == ovr.EXTERNAL:
                row.status_note, row.status_by = note, actor.email if actor else None
            reopened.append(row)
    if ov.area == ovr.VULNERABILITY:
        _rescore(db, rows)
    db.flush()
    _alert_reopened(db, reopened)
    audit(db, "risk_override_expired" if reason == "expired" else "risk_override_ended", actor=actor,
          actor_email=None if actor else "system", target=_target(ov), ip=ip, override_id=ov.id, area=ov.area,
          kind=ov.kind, title=ov.title, rows=len(rows))
    return ov


def _alert_reopened(db: Session, rows: list[Any]) -> None:
    """A reopened finding is alerted like a new one (accepted ones sent none)."""
    from ..notifications import builtin, external_source

    for row in rows:
        if isinstance(row, ExternalFinding):
            if row.severity in ("critical", "high"):
                external_source.finding_created(db, row)
        else:
            builtin.vulnerability_found(db, row)


# ----------------------------------------------------------------------------- listing
def days_left(ov: RiskOverride, today: date | None = None) -> int:
    return (ov.until - (today or utcnow().date())).days


def override_out(ov: RiskOverride, today: date | None = None) -> dict[str, Any]:
    left = days_left(ov, today)
    return {"id": ov.id, "area": ov.area, "kind": ov.kind, "new_severity": ov.new_severity,
            "from_severity": ov.from_severity, "scope": ov.scope, "title": ov.title, "where": ov.scope_label,
            "reason": ov.reason, "created_by": ov.created_by, "created_at": ov.created_at,
            "until": ov.until.isoformat(), "days_left": left,
            "ending_soon": active(ov) and left <= ENDING_DAYS, "ended_at": ov.ended_at, "ended_by": ov.ended_by,
            "end_reason": ov.end_reason, "finding_id": ov.external_finding_id,
            "vulnerability_id": ov.vulnerability_id, "cve_id": ov.cve_id}


def listing(db: Session, view: str, area: str | None, today: date | None = None) -> dict[str, Any]:
    today = today or utcnow().date()
    q = select(RiskOverride)
    if area:
        q = q.where(RiskOverride.area == area)
    rows = list(db.scalars(q.order_by(RiskOverride.until, RiskOverride.created_at)))
    soon = today + timedelta(days=ENDING_DAYS)
    live = [o for o in rows if o.ended_at is None]
    ended = sorted((o for o in rows if o.ended_at is not None), key=lambda o: o.ended_at, reverse=True)
    ending = [o for o in live if o.until <= soon]
    shown = {"active": live, "ending": ending, "ended": ended}[view]
    return {"counts": {"active": len(live), "ending": len(ending), "ended": len(ended)},
            "items": [override_out(o, today) for o in shown]}


def for_row(db: Session, override_id: str | None) -> dict[str, Any] | None:
    ov = db.get(RiskOverride, override_id) if override_id else None
    return override_out(ov) if ov is not None else None


# ----------------------------------------------------------------------------- emails
def _link() -> str:
    base = (config.settings.public_base_url or "").rstrip("/")
    return f"{base}/settings/risk-overrides" if base else ""


def _what(ov: RiskOverride) -> str:
    return "Accepted risk" if ov.kind == "accept" else f"Severity change ({ov.from_severity} to {ov.new_severity})"


def _send(ov: RiskOverride, subject: str, lines: list[str]) -> bool:
    link = _link()
    text = "\n\n".join(lines + ([f"Open the list: {link}"] if link else []) + [config.settings.brand_name])
    body = "".join(f"<p style=\"margin:0 0 12px\">{html.escape(x)}</p>" for x in lines)
    if link:
        body += f"<p style=\"margin:0 0 12px\"><a href=\"{html.escape(link)}\">Open the list</a></p>"
    res = mailer.send(ov.created_by, subject, text, f"<div style=\"font-family:Arial,sans-serif\">{body}</div>")
    if not res.sent:
        log.info("risk override email to %s not sent: %s", ov.created_by.split("@")[-1], res.error)
    return res.sent


def send_expired(ov: RiskOverride) -> bool:
    return _send(ov, f"Ended: {ov.title}"[:150], [
        f"{_what(ov)} on {ov.title} ({ov.scope_label}) ended on {ov.until:%d %b %Y}.",
        "The finding is open again with its original severity." if ov.kind == "accept"
        else f"Its severity is {ov.from_severity} again.",
        f"Reason you gave: {ov.reason}"])


def send_reminder(ov: RiskOverride) -> bool:
    return _send(ov, f"Ends on {ov.until:%d %b %Y}: {ov.title}"[:150], [
        f"{_what(ov)} on {ov.title} ({ov.scope_label}) ends on {ov.until:%d %b %Y}.",
        "On that date the finding reopens by itself. If you still need it, extend the date before then.",
        f"Reason you gave: {ov.reason}"])


# ----------------------------------------------------------------------------- the periodic job
@dataclass
class OverrideTick:
    leader: bool
    expired: dict[str, int] = field(default_factory=dict)  # organisation id -> overrides ended
    reminded: dict[str, int] = field(default_factory=dict)


def run_due(db: Session, now: datetime) -> tuple[int, int]:
    """End the overrides whose date came and send the one-week reminders; returns (ended, reminded)."""
    today = now.date()
    ended = reminded = 0
    for ov in list(db.scalars(select(RiskOverride).where(RiskOverride.ended_at.is_(None)))):
        if ov.until <= today:
            end(db, ov, None, None, "expired", now)
            db.commit()
            send_expired(ov)
            ended += 1
        elif ov.reminder_sent_at is None and (ov.until - today).days <= REMINDER_DAYS:
            # Set less than a week ahead: there was no earlier moment to remind.
            if (ov.until - ov.created_at.date()).days > REMINDER_DAYS:
                send_reminder(ov)
                reminded += 1
            ov.reminder_sent_at = now
            db.commit()
    db.commit()
    return ended, reminded


class RiskOverrideWorker:
    """Leader-elected like the other periodic jobs; `tick()` takes `now` so tests can drive it."""

    LOCK_NAME = "risk-overrides"

    def __init__(self, tick_seconds: float = 3600.0, clock: Callable[[], datetime] = utcnow):
        self.tick_seconds = tick_seconds
        self.clock = clock
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._leader = LeaderLock(self.LOCK_NAME)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="risk-overrides", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=15)
        if not (self._thread and self._thread.is_alive()):
            self._leader.release()

    def tick(self, now: datetime | None = None) -> OverrideTick:
        leader = self._leader.held() if self._leader.acquired else self._leader.try_acquire()
        if not leader:
            return OverrideTick(False)
        now = now or self.clock()
        result = OverrideTick(True)
        for org_id, db in tenancy.for_each_active_org():
            try:
                ended, reminded = run_due(db, now)
                if ended:
                    result.expired[org_id] = ended
                if reminded:
                    result.reminded[org_id] = reminded
            except Exception:
                db.rollback()
                log.exception("risk overrides of organisation %s failed", org_id)
        return result

    def _run(self) -> None:
        while True:
            try:
                self.tick()
            except Exception:
                log.exception("risk override tick failed")
            if self._stop.wait(self.tick_seconds):
                return

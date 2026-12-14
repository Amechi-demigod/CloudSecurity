"""/api/external/*: the Attack surface & pre-ASV module (viewers read; analysts act on findings and start scans;
admins manage targets, consent, scope and schedule) and /api/platform/external/* (platform owners: IP approvals and
dispute reviews). Everything under /api/external requires the `external` product module."""
from __future__ import annotations

from datetime import date
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, StringConstraints
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import modules, tenancy
from ..auth import client_ip, require_admin, require_analyst, require_platform_admin, require_viewer
from ..db import get_db
from ..models import (
    ExternalDispute,
    ExternalFinding,
    ExternalHost,
    ExternalReport,
    ExternalScan,
    ExternalTarget,
    Organization,
    User,
    utcnow,
)
from ..services import risk_overrides
from ..sorting import sort_rows
from . import changes, report, rules, service
from .service import ExternalError

Id = Annotated[str, Path(pattern=r"^[A-Za-z0-9_-]{1,32}$")]
Text = Annotated[str, StringConstraints(strip_whitespace=True, max_length=4000)]

router = APIRouter(prefix="/api/external", tags=["external"],
                   dependencies=[Depends(require_viewer), Depends(modules.require_module(modules.EXTERNAL))])
platform_router = APIRouter(prefix="/api/platform/external", tags=["external-platform"],
                            dependencies=[Depends(require_platform_admin)])


def _guard(fn):
    """Run a service call, answering ExternalError with its HTTP status."""
    try:
        return fn()
    except ExternalError as e:
        raise HTTPException(e.status, str(e)) from None


def _target(db: Session, tid: str) -> ExternalTarget:
    t = db.get(ExternalTarget, tid)
    if t is None:
        raise HTTPException(404, "target not found")
    return t


def _finding(db: Session, fid: str) -> ExternalFinding:
    f = db.get(ExternalFinding, fid)
    if f is None:
        raise HTTPException(404, "finding not found")
    return f


class TargetIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    value: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255)]
    scan_on_verify: bool = False


class ConsentIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool
    consent: bool = False


class WindowIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    start_hour: int | None = None
    end_hour: int | None = None


class ScanProfileIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scan_profile: Literal["quick", "standard", "deep"]


class ScanOnVerifyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool


class AttestIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    attestation: Text


class ScopeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: Text
    confirm: bool = False


class ScheduleIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool | None = None
    interval_hours: float | None = None


class OverrideIn(BaseModel):
    """Accept the risk, or change the severity, until a date (docs/RISK_OVERRIDES.md)."""
    model_config = ConfigDict(extra="forbid")
    kind: Literal["accept", "severity"]
    new_severity: Literal["critical", "high", "medium", "low", "info"] | None = None
    scope: Literal["this", "all"] = "this"
    reason: Text
    until: date


class DisputeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["false_positive", "compensating_control"]
    reason: Text


class DecisionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    approve: bool
    note: Text


# ----------------------------------------------------------------------------- overview, scope, schedule
@router.get("/overview")
def get_overview(db: Session = Depends(get_db)):
    return service.overview(db)


@router.put("/scope", dependencies=[Depends(require_admin)])
def put_scope(body: ScopeIn, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    _guard(lambda: service.set_scope(db, body.text, body.confirm, admin, client_ip(request)))
    db.commit()
    return service.overview(db)["scope"]


@router.put("/schedule", dependencies=[Depends(require_admin)])
def put_schedule(body: ScheduleIn, request: Request, admin: User = Depends(require_admin),
                 db: Session = Depends(get_db)):
    _guard(lambda: service.set_schedule(db, body.enabled, body.interval_hours, admin, client_ip(request)))
    db.commit()
    return service.overview(db)["schedule"]


# ----------------------------------------------------------------------------- targets
@router.get("/targets")
def get_targets(db: Session = Depends(get_db)):
    return [service.target_out(t) for t in service.list_targets(db)]


@router.post("/targets", status_code=201)
def post_target(body: TargetIn, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    t = _guard(lambda: service.add_target(db, body.value, admin, client_ip(request), body.scan_on_verify))
    db.commit()
    return service.target_out(t)


@router.delete("/targets/{tid}", status_code=204)
def delete_target(tid: Id, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    service.remove_target(db, _target(db, tid), admin, client_ip(request))
    db.commit()


@router.post("/targets/{tid}/verify")
def post_verify(tid: Id, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    t = _target(db, tid)
    res = service.verify_target(db, t, admin, client_ip(request))
    db.commit()
    return {**res, "target": service.target_out(t)}


@router.post("/targets/{tid}/check-again")
def post_check_again(tid: Id, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Restart the 48-hour automatic checking of a domain and check it now."""
    t = _target(db, tid)
    res = _guard(lambda: service.check_again(db, t, admin, client_ip(request)))
    db.commit()
    return {**res, "target": service.target_out(t)}


@router.put("/targets/{tid}/scan-on-verify")
def put_scan_on_verify(tid: Id, body: ScanOnVerifyIn, request: Request, admin: User = Depends(require_admin),
                       db: Session = Depends(get_db)):
    t = _target(db, tid)
    t.scan_on_verify = body.enabled
    db.commit()
    return service.target_out(t)


@router.post("/targets/{tid}/request-approval")
def post_request_approval(tid: Id, body: AttestIn, request: Request, admin: User = Depends(require_admin),
                          db: Session = Depends(get_db)):
    t = _target(db, tid)
    _guard(lambda: service.request_approval(db, t, body.attestation, admin, client_ip(request)))
    db.commit()
    return service.target_out(t)


@router.put("/targets/{tid}/default-passwords")
def put_default_passwords(tid: Id, body: ConsentIn, request: Request, admin: User = Depends(require_admin),
                          db: Session = Depends(get_db)):
    t = _target(db, tid)
    _guard(lambda: service.set_default_passwords(db, t, body.enabled, body.consent, admin, client_ip(request)))
    db.commit()
    return service.target_out(t)


@router.put("/targets/{tid}/window")
def put_window(tid: Id, body: WindowIn, request: Request, admin: User = Depends(require_admin),
               db: Session = Depends(get_db)):
    t = _target(db, tid)
    _guard(lambda: service.set_window(db, t, body.start_hour, body.end_hour, admin, client_ip(request)))
    db.commit()
    return service.target_out(t)


@router.put("/targets/{tid}/scan-profile")
def put_scan_profile(tid: Id, body: ScanProfileIn, request: Request, admin: User = Depends(require_admin),
                     db: Session = Depends(get_db)):
    t = _target(db, tid)
    _guard(lambda: service.set_scan_profile(db, t, body.scan_profile, admin, client_ip(request)))
    db.commit()
    return service.target_out(t)


# ----------------------------------------------------------------------------- scans and hosts
@router.get("/scans")
def get_scans(db: Session = Depends(get_db)):
    rows = list(db.scalars(select(ExternalScan).order_by(ExternalScan.started_at.desc()).limit(50)))
    summary = changes.scan_summaries(db, rows)
    return [{**service.scan_out(s), **summary[s.id]} for s in rows]


def _scan(db: Session, sid: str) -> ExternalScan:
    s = db.get(ExternalScan, sid)
    if s is None:
        raise HTTPException(404, "scan not found")
    return s


@router.get("/scans/{sid}/changes")
def get_scan_changes(sid: Id, db: Session = Depends(get_db)):
    """What changed in this scan compared with the one before it."""
    return changes.scan_changes(db, _scan(db, sid))


@router.get("/scans/{sid}/changes.pdf")
def get_scan_changes_pdf(sid: Id, db: Session = Depends(get_db)):
    s = _scan(db, sid)
    org = db.get(Organization, tenancy.require_org(db))
    pdf = report.render_changes(changes.scan_changes(db, s), org_name=org.name if org else "", generated_at=utcnow())
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="scan-changes-{s.started_at:%Y%m%d}.pdf"'})


@router.post("/scans", status_code=202)
def post_scan(request: Request, analyst: User = Depends(require_analyst), db: Session = Depends(get_db)):
    """Scan now (verified targets only; the scan runs in the background)."""
    scan = _guard(lambda: service.create_scan(db, "manual", analyst, client_ip(request)))
    service.launch(db, scan)
    return service.scan_out(scan)


@router.post("/targets/{tid}/scan", status_code=202)
def post_target_scan(tid: Id, request: Request, analyst: User = Depends(require_analyst),
                     db: Session = Depends(get_db)):
    """Scan one target (a domain with its subdomains, an IP or a range); the same rules and limits as Scan now.
    Only the hosts of this target are scanned and only their findings can be resolved."""
    t = _target(db, tid)
    scan = _guard(lambda: service.create_scan(db, "target", analyst, client_ip(request), only_target=t.id))
    service.launch(db, scan, only_target=t.id)
    return service.scan_out(scan)


@router.get("/hosts")
def get_hosts(db: Session = Depends(get_db)):
    counts: dict[str, int] = {}
    for f in db.scalars(select(ExternalFinding).where(ExternalFinding.status != "resolved")):
        counts[f.host] = counts.get(f.host, 0) + 1
    rows = db.scalars(select(ExternalHost).where(ExternalHost.active.is_(True)).order_by(ExternalHost.host))
    return [service.host_out(h, counts) for h in rows]


# ----------------------------------------------------------------------------- findings
_STATUS_ORDER = {"open": 0, "disputed": 1, "accepted": 2, "resolved": 3}


def _pre_asv(f: dict) -> int | None:
    """Pass / Exception / Fail / Automatic fail as 0..3 (resolved findings have none: they sort last)."""
    if f["status"] == "resolved":
        return None
    return 0 if not f["fails"] else (3 if f["auto_fail"] else 2) if not f["exempt"] else 1


FINDING_SORT = {
    "ref": lambda f: f["ref"], "severity": lambda f: 4 - service.SEVERITY_ORDER.get(f["severity"], 5),
    "title": lambda f: f["title"], "host": lambda f: f["host"], "cvss": lambda f: f["cvss"] or None,
    "pre_asv": _pre_asv, "status": lambda f: _STATUS_ORDER.get(f["status"], 9),
    "fix_by": lambda f: f["fix_due"], "first_seen": lambda f: f["first_seen"],
}


PRE_ASV_VALUES = {"fail", "pass", "exception"}
GROUP_SORT = {
    "severity": lambda g: 4 - service.SEVERITY_ORDER.get(g["severity"], 5), "title": lambda g: g["title"],
    "affected": lambda g: g["affected"], "hosts": lambda g: g["hosts"], "cvss": lambda g: g["cvss"] or None,
    "pre_asv": lambda g: g["pre_asv_rank"], "fix_by": lambda g: g["fix_due"],
}


def _pre_asv_name(rank: int | None) -> str | None:
    return None if rank is None else ("pass", "exception", "fail", "fail")[rank]


def _target_hosts(db: Session, target: str) -> set[str]:
    """Hosts that belong to a target: the hosts discovered under it, plus the target's own value and (for a domain)
    its subdomains."""
    t = db.get(ExternalTarget, target)
    if t is None:
        raise HTTPException(404, "target not found")
    hosts = set(db.scalars(select(ExternalHost.host).where(ExternalHost.target_id == t.id)))
    hosts.add(t.value)
    if t.kind == "domain":
        hosts |= {h for h in db.scalars(select(ExternalFinding.host).distinct()) if h.endswith("." + t.value)}
    return hosts


def _filtered(db: Session, status: str | None, severity: str | None, host: str | None, pre_asv: str | None,
              target: str | None, text: str | None) -> list[dict]:
    """Findings (as list rows) matching the filters, in the default order. The same for the list and the groups."""
    if pre_asv and pre_asv not in PRE_ASV_VALUES:
        raise HTTPException(422, f"pre_asv must be one of {', '.join(sorted(PRE_ASV_VALUES))}")
    q = select(ExternalFinding)
    if status:
        q = q.where(ExternalFinding.status == status)
    if severity:
        q = q.where(ExternalFinding.severity == severity)
    if host:
        q = q.where(ExternalFinding.host == host)
    if target:
        q = q.where(ExternalFinding.host.in_(_target_hosts(db, target)))
    rows = sorted(db.scalars(q), key=lambda f: (f.status == "resolved", service.SEVERITY_ORDER.get(f.severity, 9),
                                                -f.cvss, f.host))
    exempt = service.exempt_ids(db)
    now = utcnow()
    services = {(h.host, p.get("port")): p.get("service") for h in db.scalars(select(ExternalHost))
                for p in h.ports or [] if isinstance(p, dict)}
    out = [{**service.finding_out(f, now=now), "exempt": f.id in exempt, "service": services.get((f.host, f.port))}
           for f in rows]
    if pre_asv:  # resolved findings have no pre-ASV state
        out = [f for f in out if _pre_asv_name(_pre_asv(f)) == pre_asv]
    needle = (text or "").strip().casefold()
    if needle:
        out = [f for f in out if needle in " ".join(
            str(x) for x in (f["title"], f["ref"], f["check_id"], f["host"], f["port"] or "")).casefold()]
    return out


@router.get("/findings")
def get_findings(status: str | None = None, severity: str | None = None, host: str | None = None,
                 pre_asv: str | None = Query(None, description="fail|pass|exception"),
                 target: str | None = Query(None, pattern=r"^[A-Za-z0-9_-]{1,32}$", description="target id"),
                 q: str | None = Query(None, max_length=200, description="title, ref, check, host or port"),
                 sort: str | None = Query(None, description="ref|severity|title|host|cvss|pre_asv|status|first_seen|fix_by"),
                 dir: str = Query("asc", pattern="^(asc|desc)$"), db: Session = Depends(get_db)):
    out = _filtered(db, status, severity, host, pre_asv, target, q)
    return sort_rows(out, FINDING_SORT, sort, dir)[:2000]  # the whole result, then the cap


@router.get("/findings/grouped")
def get_findings_grouped(status: str | None = None, severity: str | None = None, host: str | None = None,
                         pre_asv: str | None = Query(None, description="fail|pass|exception"),
                         target: str | None = Query(None, pattern=r"^[A-Za-z0-9_-]{1,32}$", description="target id"),
                         q: str | None = Query(None, max_length=200),
                         sort: str | None = Query(None, description="severity|title|affected|hosts|cvss|pre_asv|fix_by"),
                         dir: str = Query("asc", pattern="^(asc|desc)$"), db: Session = Depends(get_db)):
    """One row per check over the whole filtered result, each with its affected findings."""
    groups: dict[str, dict] = {}
    for f in _filtered(db, status, severity, host, pre_asv, target, q):  # worst findings first
        rank = _pre_asv(f)
        g = groups.get(f["check_id"])
        if g is None:
            g = groups[f["check_id"]] = {
                "check_id": f["check_id"], "title": f["title"], "severity": f["severity"], "cvss": f["cvss"] or 0.0,
                "affected": 0, "hosts": 0, "pre_asv_rank": None, "pre_asv": None, "fix_due": None,
                "overdue_days": None, "days_left": None, "first_seen": f["first_seen"], "last_seen": f["last_seen"],
                "status_counts": {"open": 0, "disputed": 0, "accepted": 0, "resolved": 0}, "findings": []}
        g["affected"] += 1
        g["status_counts"][f["status"]] = g["status_counts"].get(f["status"], 0) + 1
        g["cvss"] = max(g["cvss"], f["cvss"] or 0.0)
        g["first_seen"], g["last_seen"] = min(g["first_seen"], f["first_seen"]), max(g["last_seen"], f["last_seen"])
        if rank is not None and (g["pre_asv_rank"] is None or rank > g["pre_asv_rank"]):
            g["pre_asv_rank"] = rank
        if f["fix_due"] and (g["fix_due"] is None or f["fix_due"] < g["fix_due"]):
            g["fix_due"], g["days_left"] = f["fix_due"], f["days_left"]
        if f["overdue_days"]:
            g["overdue_days"] = max(g["overdue_days"] or 0, f["overdue_days"])
        g["findings"].append({k: f[k] for k in ("id", "ref", "host", "port", "status", "severity", "cvss", "fails",
                                                "auto_fail", "exempt", "fix_due", "overdue_days", "days_left")}
                            | {"pre_asv": _pre_asv_name(rank)})
    out = list(groups.values())
    for g in out:
        g["hosts"] = len({x["host"] for x in g["findings"]})
        g["pre_asv"] = _pre_asv_name(g["pre_asv_rank"])
        g["auto_fail"] = g["pre_asv_rank"] == 3
    out.sort(key=lambda g: (service.SEVERITY_ORDER.get(g["severity"], 9), -g["affected"], g["check_id"]))
    return sort_rows(out, GROUP_SORT, sort, dir)


def _detail(db: Session, f: ExternalFinding) -> dict:
    disputes = list(db.scalars(select(ExternalDispute).where(ExternalDispute.finding_id == f.id)
                               .order_by(ExternalDispute.submitted_at.desc())))
    return {**service.finding_out(f, full=True, disputes=disputes),
            "override": risk_overrides.for_row(db, f.override_id)}


@router.get("/findings/{fid}")
def get_finding(fid: Id, db: Session = Depends(get_db)):
    return _detail(db, _finding(db, fid))


@router.post("/findings/{fid}/accept-risk")
def post_accept_risk(fid: Id, body: OverrideIn, request: Request, analyst: User = Depends(require_analyst),
                     db: Session = Depends(get_db)):
    """Accept the risk or change the severity, until a date ("Handle this finding")."""
    f = _finding(db, fid)
    _guard(lambda: service.accept_risk(db, f, body.model_dump(), analyst, client_ip(request)))
    db.commit()
    return _detail(db, f)


@router.post("/findings/{fid}/reopen")
def post_reopen(fid: Id, request: Request, analyst: User = Depends(require_analyst), db: Session = Depends(get_db)):
    f = _finding(db, fid)
    service.reopen(db, f, analyst, client_ip(request))
    db.commit()
    return _detail(db, f)


@router.post("/findings/{fid}/dispute", status_code=201)
def post_dispute(fid: Id, body: DisputeIn, request: Request, analyst: User = Depends(require_analyst),
                 db: Session = Depends(get_db)):
    f = _finding(db, fid)
    _guard(lambda: service.submit_dispute(db, f, body.kind, body.reason, analyst, client_ip(request)))
    db.commit()
    return _detail(db, f)


@router.post("/findings/{fid}/retest", status_code=202)
def post_retest(fid: Id, request: Request, analyst: User = Depends(require_analyst), db: Session = Depends(get_db)):
    """Re-test now: scans only this finding's host; the finding resolves if it is no longer seen."""
    f = _finding(db, fid)
    scan = _guard(lambda: service.create_scan(db, "retest", analyst, client_ip(request), only_host=f.host))
    service.launch(db, scan, only_host=f.host)
    return service.scan_out(scan)


@router.get("/findings/{fid}/pdf")
def get_finding_pdf(fid: Id, db: Session = Depends(get_db)):
    f = _finding(db, fid)
    org = db.get(Organization, tenancy.require_org(db))
    pdf = report.render_finding(_detail(db, f), org_name=org.name if org else "", generated_at=utcnow())
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{service.finding_ref(f)}.pdf"'})


# ----------------------------------------------------------------------------- reports
@router.get("/reports")
def get_reports(db: Session = Depends(get_db)):
    rows = db.scalars(select(ExternalReport).order_by(ExternalReport.generated_at.desc()).limit(100))
    return [{"id": r.id, "scan_id": r.scan_id, "generated_at": r.generated_at, "generated_by": r.generated_by,
             "result": r.result, "result_label": rules.label(r.result)} for r in rows]


@router.get("/report/preview")
def get_report_preview(db: Session = Depends(get_db)):
    return service.report_data(db)


@router.post("/reports", status_code=201)
def post_report(request: Request, analyst: User = Depends(require_analyst), db: Session = Depends(get_db)):
    r = _guard(lambda: service.generate_report(db, analyst, client_ip(request)))
    db.commit()
    return {"id": r.id, "generated_at": r.generated_at, "result": r.result, "result_label": rules.label(r.result)}


def _report(db: Session, rid: str) -> ExternalReport:
    r = db.get(ExternalReport, rid)
    if r is None:
        raise HTTPException(404, "report not found")
    return r


@router.get("/reports/{rid}")
def get_report(rid: Id, db: Session = Depends(get_db)):
    return _report(db, rid).data


@router.get("/reports/{rid}/pdf")
def get_report_pdf(rid: Id, db: Session = Depends(get_db)):
    r = _report(db, rid)
    return Response(report.render_report(r.data), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="pre-asv-{r.generated_at:%Y%m%d}.pdf"'})


# ----------------------------------------------------------------------------- platform owners
def _org_names(db: Session) -> dict[str, str]:
    return {o.id: o.name for o in db.scalars(select(Organization))}


@platform_router.get("/approvals")
def platform_approvals(status: str = "requested", db: Session = Depends(get_db)):
    names = _org_names(db)
    rows = db.scalars(select(ExternalTarget).where(ExternalTarget.approval_status == status)
                      .order_by(ExternalTarget.attested_at))
    return [{**service.target_out(t), "organization_id": t.organization_id,
             "organization": names.get(t.organization_id, "")} for t in rows]


@platform_router.post("/approvals/{tid}/decide")
def platform_decide_approval(tid: Id, body: DecisionIn, request: Request,
                             admin: User = Depends(require_platform_admin), db: Session = Depends(get_db)):
    t = db.get(ExternalTarget, tid)
    if t is None:
        raise HTTPException(404, "target not found")
    _guard(lambda: service.decide_approval(db, t, body.approve, body.note, admin, client_ip(request)))
    db.commit()
    return service.target_out(t)


@platform_router.get("/disputes")
def platform_disputes(status: str = "pending", db: Session = Depends(get_db)):
    names = _org_names(db)
    out = []
    for d in db.scalars(select(ExternalDispute).where(ExternalDispute.status == status)
                        .order_by(ExternalDispute.submitted_at)):
        f = db.get(ExternalFinding, d.finding_id)
        row = service.dispute_out(d, f)
        row["organization"] = names.get(d.organization_id, "")
        if f is not None:
            row["evidence"] = f.evidence
            row["fail_reason"] = rules.fail_reason(f)
        out.append(row)
    return out


@platform_router.post("/disputes/{did}/decide")
def platform_decide_dispute(did: Id, body: DecisionIn, request: Request,
                            admin: User = Depends(require_platform_admin), db: Session = Depends(get_db)):
    d = db.get(ExternalDispute, did)
    if d is None:
        raise HTTPException(404, "dispute not found")
    _guard(lambda: service.decide_dispute(db, d, body.approve, body.note, admin, client_ip(request)))
    db.commit()
    return service.dispute_out(d, db.get(ExternalFinding, d.finding_id))


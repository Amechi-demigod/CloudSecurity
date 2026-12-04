"""Vulnerabilities with runtime context: cloud / sensor assets and endpoint devices."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import date, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from pydantic import BaseModel, ConfigDict, StringConstraints
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from .. import config
from ..auth import audit, client_ip, require_analyst
from ..db import get_db
from ..engine.risk import noise_reduction
from ..models import Device, User, Vulnerability, VulnFeedStatus, VulnMatchState, utcnow
from ..multi import matches, multi
from ..schemas import VulnerabilityOut
from ..services import risk_overrides
from ..sorting import sort_rows
from ..vulnmatch import worker as vuln_worker
from ..vulnmatch.confidence import CONFIDENCES
from ..vulnmatch.mapping import RULES
from ..vulnmatch.state import ASSET, DEVICE

router = APIRouter(prefix="/api/vulnerabilities", tags=["vulnerabilities"])

SEV_ORDER = ("critical", "high", "medium", "low", "info")
FEEDS = (
    ("nvd", "NVD CVE API (CPE matching of endpoint software)", "services.nvd.nist.gov"),
    ("osv", "OSV.dev (Linux packages reported by the runtime sensor)", "api.osv.dev"),
    ("kev", "CISA Known Exploited Vulnerabilities", "www.cisa.gov"),
    ("epss", "FIRST EPSS exploit prediction", "api.first.org"),
    ("msrc", "Microsoft Security Update Guide (Windows update / KB for each CVE)", "api.msrc.microsoft.com"),
)


def z(dt) -> str | None:
    """Naive-UTC datetime -> ISO 8601 with Z (for plain dict responses)."""
    return dt.isoformat() + "Z" if dt is not None else None


def device_names(db: Session, ids) -> dict[str, str]:
    ids = {i for i in ids if i}
    if not ids:
        return {}
    return {i: h for i, h in db.execute(select(Device.id, Device.hostname).where(Device.id.in_(ids)))}


def network_names(db: Session, ids) -> dict[str, str]:
    from ..network.models import NetworkDevice

    ids = {i for i in ids if i}
    if not ids:
        return {}
    return {i: (s or h or ip) for i, s, h, ip in db.execute(select(NetworkDevice.id, NetworkDevice.sys_name,
                                                                    NetworkDevice.hostname, NetworkDevice.ip)
                                                            .where(NetworkDevice.id.in_(ids)))}


def vuln_out(v: Vulnerability, names: dict[str, str] | None = None) -> VulnerabilityOut:
    o = VulnerabilityOut.model_validate(v)
    if v.network_device_id:
        o.network_device_name = (names or {}).get(v.network_device_id)
        o.asset_type = "network_device"
    if v.asset is not None:
        o.asset_name, o.asset_type = v.asset.name, v.asset.type
    if v.device_id:
        o.device_name = (names or {}).get(v.device_id)
        o.asset_type = "device"
    return o


CHANGED_DAYS = {"new_7": 7, "new_30": 30, "fixed_7": 7, "fixed_30": 30}


VULN_STATUSES = ("open", "resolved", "accepted", "all")
VULN_SOURCES = ("simulated", "nvd", "osv", "eol", "external")


def _filtered(stmt, *, status, scope: str | None, in_use, internet_exposed, priority, severity, asset_id,
              device_id, cve_id, kev, package, source, network_device_id=None, confidence=None, changed=None):
    if changed and changed.startswith("fixed"):  # "Fixed in the last N days" means resolved ones
        cutoff = utcnow() - timedelta(days=CHANGED_DAYS[changed])
        stmt = stmt.where(Vulnerability.status == "resolved", Vulnerability.resolved_at >= cutoff)
    elif (statuses := multi(status, VULN_STATUSES, "status") or ["open"]) and "all" not in statuses:
        stmt = stmt.where(matches(Vulnerability.status, statuses))
    if changed and changed.startswith("new"):
        stmt = stmt.where(Vulnerability.first_seen >= utcnow() - timedelta(days=CHANGED_DAYS[changed]))
    if confidence:
        stmt = stmt.where(Vulnerability.confidence == confidence)
    if scope == "device":
        stmt = stmt.where(Vulnerability.device_id.is_not(None))
    elif scope == "asset":
        stmt = stmt.where(Vulnerability.asset_id.is_not(None))
    elif scope == "network":
        stmt = stmt.where(Vulnerability.network_device_id.is_not(None))
    if in_use is not None:
        stmt = stmt.where(Vulnerability.in_use.is_(in_use))
    if internet_exposed is not None:
        stmt = stmt.where(Vulnerability.internet_exposed.is_(internet_exposed))
    if priorities := multi(priority):
        stmt = stmt.where(matches(Vulnerability.priority, priorities))
    if severities := multi(severity):
        stmt = stmt.where(matches(Vulnerability.severity, severities))
    if asset_id:
        stmt = stmt.where(Vulnerability.asset_id == asset_id)
    if device_id:
        stmt = stmt.where(Vulnerability.device_id == device_id)
    if network_device_id:
        stmt = stmt.where(Vulnerability.network_device_id == network_device_id)
    if cve_id:
        stmt = stmt.where(Vulnerability.cve_id == cve_id)
    if kev is not None:
        stmt = stmt.where(Vulnerability.kev.is_(True)) if kev else stmt.where(
            or_(Vulnerability.kev.is_(False), Vulnerability.kev.is_(None)))
    if package:
        stmt = stmt.where(func.lower(Vulnerability.package).like(f"%{package.lower()}%"))
    if sources := multi(source, VULN_SOURCES, "source"):
        stmt = stmt.where(matches(Vulnerability.source, sources))
    return stmt


class Filters:
    def __init__(self, status: list[str] = Query(["open"], description="open|resolved|accepted|all, one or several"),
                 scope: str | None = Query(None, pattern="^(asset|device|network)$",
                                           description="asset (cloud / sensor hosts), device (laptops) or network device"),
                 in_use: bool | None = None, internet_exposed: bool | None = None,
                 priority: list[str] | None = Query(None, description="One or several priorities"),
                 severity: list[str] | None = Query(None, description="One or several severities"),
                 asset_id: str | None = None, device_id: str | None = None,
                 cve_id: str | None = None, kev: bool | None = None, network_device_id: str | None = None,
                 package: str | None = Query(None, max_length=128, description="software / package name contains"),
                 source: list[str] | None = Query(None, description="simulated|nvd|osv|eol|external, one or several"),
                 confidence: str | None = Query(None, pattern="^(confirmed|banner|inferred)$",
                                                description="how sure the match is"),
                 changed: str | None = Query(None, pattern="^(new_7|new_30|fixed_7|fixed_30)$",
                                             description="new or fixed in the last 7 / 30 days")):
        self.kw = dict(status=status, scope=scope, in_use=in_use, internet_exposed=internet_exposed,
                       priority=priority, severity=severity, asset_id=asset_id, device_id=device_id, cve_id=cve_id,
                       kev=kev, package=package, source=source, network_device_id=network_device_id,
                       confidence=confidence, changed=changed)


# ORDER BY expressions picked by key (user input never reaches SQL). Text is compared case-insensitively.
_SEV_RANK_SQL = case({"critical": 4, "high": 3, "medium": 2, "low": 1}, value=Vulnerability.severity, else_=0)
_PRIORITY_RANK_SQL = case({"critical": 4, "high": 3, "medium": 2, "low": 1}, value=Vulnerability.priority, else_=0)
VULN_SORT = {
    "risk": Vulnerability.risk_score, "cvss": Vulnerability.cvss, "epss": Vulnerability.epss,
    "recent": Vulnerability.first_seen, "severity": _SEV_RANK_SQL, "priority": _PRIORITY_RANK_SQL,
    "cve": func.lower(Vulnerability.cve_id),
    "software": func.lower(Vulnerability.package), "fixed": func.lower(Vulnerability.fixed_version),
    "affected": func.lower(func.coalesce(Vulnerability.asset_id, Vulnerability.device_id,
                                         Vulnerability.network_device_id)),
}
_DESC_FIRST = {"risk", "cvss", "epss", "recent", "severity", "priority"}


@router.get("", response_model=list[VulnerabilityOut])
def list_vulns(db: Session = Depends(get_db), f: Filters = Depends(),
               sort: str = Query("risk", pattern="^(risk|cvss|epss|recent|severity|priority|cve|software|fixed|affected)$"),
               dir: str | None = Query(None, pattern="^(asc|desc)$"), limit: int = Query(500, le=5000)):
    stmt = _filtered(select(Vulnerability), **f.kw)
    col = VULN_SORT[sort]
    desc = (dir or ("desc" if sort in _DESC_FIRST else "asc")) == "desc"
    order = (col.desc() if desc else col.asc()).nulls_last()
    vulns = list(db.scalars(stmt.order_by(order, Vulnerability.cvss.desc(), Vulnerability.id).limit(limit)))
    names = {**device_names(db, (v.device_id for v in vulns)), **network_names(db, (v.network_device_id for v in vulns))}
    return [vuln_out(v, names) for v in vulns]


def _sev_n(g: dict) -> int:
    return 4 - SEV_ORDER.index(g["severity"]) if g["severity"] in SEV_ORDER else 0


def _affected(g: dict) -> int:
    return g["device_count"] + g["asset_count"] + g["network_device_count"]


CVE_SORT = {"cve": lambda g: g["cve_id"], "title": lambda g: g["title"], "severity": _sev_n,
            "software": lambda g: ", ".join(g["packages"]),
            "cvss": lambda g: g["cvss"], "epss": lambda g: g["epss"], "affected": _affected,
            "fixed": lambda g: ", ".join(g["fixed_versions"]), "risk": lambda g: g["max_risk"]}
SOFTWARE_SORT = {"software": lambda g: g["package"], "severity": _sev_n, "cves": lambda g: g["cve_count"],
                 "kev": lambda g: g["kev_count"], "affected": _affected,
                 "versions": lambda g: ", ".join(g["versions"]), "fixed": lambda g: ", ".join(g["fixed_versions"]),
                 "risk": lambda g: g["max_risk"]}


def _sev_max(sevs) -> str:
    sevs = list(sevs)
    return min(sevs, key=lambda s: SEV_ORDER.index(s) if s in SEV_ORDER else 9) if sevs else "info"


@router.get("/summary")
def vuln_summary(db: Session = Depends(get_db), f: Filters = Depends()):
    """Counts of the current filter by confidence (the confidence filter itself is left out, so the counts of
    the other labels stay visible while one is selected)."""
    kw = {**f.kw, "confidence": None}
    rows = db.execute(_filtered(select(Vulnerability.confidence, func.count()), **kw)
                      .group_by(Vulnerability.confidence)).all()
    by = {c: 0 for c in CONFIDENCES}
    for c, n in rows:
        by[c] = by.get(c, 0) + n
    return {"total": sum(by.values()), "by_confidence": by}


@router.get("/by-cve")
def vulns_by_cve(db: Session = Depends(get_db), f: Filters = Depends(), limit: int = Query(500, le=5000),
                 sort: str | None = Query(None, description="cve|title|software|severity|cvss|epss|affected|fixed|risk"),
                 dir: str = Query("asc", pattern="^(asc|desc)$")):
    """Fleet view: one row per CVE with the devices / assets it affects."""
    vulns = list(db.scalars(_filtered(select(Vulnerability), **f.kw)))
    names = device_names(db, (v.device_id for v in vulns))
    nnames = network_names(db, (v.network_device_id for v in vulns))
    groups: dict[str, list[Vulnerability]] = defaultdict(list)
    for v in vulns:
        groups[v.cve_id].append(v)
    out = []
    for cve, vs in groups.items():
        out.append({
            "cve_id": cve, "title": max((v.title for v in vs), key=len), "cvss": max(v.cvss for v in vs),
            "severity": _sev_max(v.severity for v in vs), "kev": any(v.kev for v in vs),
            "epss": max((v.epss for v in vs if v.epss is not None), default=None),
            "max_risk": max(v.risk_score for v in vs),
            "packages": sorted({v.package for v in vs}),
            "fixed_versions": sorted({v.fixed_version for v in vs if v.fixed_version}),
            "devices": sorted({names.get(v.device_id, v.device_id) for v in vs if v.device_id}),
            "assets": sorted({v.asset.name for v in vs if v.asset is not None}),
            "device_count": len({v.device_id for v in vs if v.device_id}),
            "asset_count": len({v.asset_id for v in vs if v.asset_id}),
            "network_devices": sorted({nnames.get(v.network_device_id, v.network_device_id) for v in vs if v.network_device_id}),
            "network_device_count": len({v.network_device_id for v in vs if v.network_device_id}),
            "sources": sorted({v.source for v in vs}),
        })
    out.sort(key=lambda g: (not g["kev"], SEV_ORDER.index(g["severity"]) if g["severity"] in SEV_ORDER else 9,
                            -(g["device_count"] + g["asset_count"] + g["network_device_count"]), -g["cvss"]))
    return sort_rows(out, CVE_SORT, sort, dir)[:limit]


@router.get("/by-software")
def vulns_by_software(db: Session = Depends(get_db), f: Filters = Depends(), limit: int = Query(500, le=5000),
                      sort: str | None = Query(None, description="software|severity|cves|kev|affected|versions|fixed"),
                      dir: str = Query("asc", pattern="^(asc|desc)$")):
    """Fleet view: one row per software / package (what to update first)."""
    vulns = list(db.scalars(_filtered(select(Vulnerability), **f.kw)))
    groups: dict[str, list[Vulnerability]] = defaultdict(list)
    for v in vulns:
        groups[v.package].append(v)
    out = []
    for pkg, vs in groups.items():
        out.append({
            "package": pkg, "cve_count": len({v.cve_id for v in vs}),
            "kev_count": len({v.cve_id for v in vs if v.kev}),
            "severity": _sev_max(v.severity for v in vs),
            "by_severity": dict(Counter(v.severity for v in vs)),
            "versions": sorted({v.version for v in vs})[:50],
            "fixed_versions": sorted({v.fixed_version for v in vs if v.fixed_version})[-5:],
            "device_count": len({v.device_id for v in vs if v.device_id}),
            "asset_count": len({v.asset_id for v in vs if v.asset_id}),
            "network_device_count": len({v.network_device_id for v in vs if v.network_device_id}),
            "max_risk": max(v.risk_score for v in vs),
        })
    out.sort(key=lambda g: (-g["kev_count"], SEV_ORDER.index(g["severity"]) if g["severity"] in SEV_ORDER else 9,
                            -g["cve_count"]))
    return sort_rows(out, SOFTWARE_SORT, sort, dir)[:limit]


@router.get("/stats")
def vuln_stats(db: Session = Depends(get_db)):
    vulns = list(db.scalars(select(Vulnerability).where(Vulnerability.status == "open")))
    # Noise reduction is about runtime context, which only workloads (assets) have.
    workload = [v for v in vulns if v.asset_id]
    nr = noise_reduction(v.in_use for v in workload)
    crit_cvss = [v for v in workload if v.severity == "critical"]
    devices = [v for v in vulns if v.device_id]
    return {
        "noise_reduction": nr,
        "by_severity": {s: sum(1 for v in vulns if v.severity == s) for s in ("critical", "high", "medium", "low")},
        "by_priority": {s: sum(1 for v in vulns if v.priority == s) for s in ("critical", "high", "medium", "low")},
        "critical_cvss_total": len(crit_cvss),
        "critical_cvss_in_use": sum(1 for v in crit_cvss if v.in_use),
        "in_use_and_exposed": sum(1 for v in workload if v.in_use and v.internet_exposed),
        "exploitable_in_use": sum(1 for v in workload if v.in_use and v.exploit_available),
        "total": len(vulns),
        "assets": {"open": len(workload), "affected": len({v.asset_id for v in workload})},
        "devices": {"open": len(devices), "affected": len({v.device_id for v in devices})},
        "network_devices": {"open": sum(1 for v in vulns if v.network_device_id),
                            "affected": len({v.network_device_id for v in vulns if v.network_device_id})},
        "kev": {"open": sum(1 for v in vulns if v.kev), "cves": len({v.cve_id for v in vulns if v.kev})},
    }


@router.get("/status")
def vuln_status(db: Session = Depends(get_db)):
    """Data sources, feed freshness / errors and matching coverage ("not checked")."""
    s = config.settings
    feeds = {f.feed: f for f in db.scalars(select(VulnFeedStatus))}
    states = list(db.scalars(select(VulnMatchState)))
    not_checked: Counter = Counter()
    reasons: dict[str, str] = {}
    for st in states:
        if st.target_type != DEVICE:
            continue
        for item in st.not_checked or []:
            not_checked[item.get("name", "?")] += 1
            reasons.setdefault(item.get("name", "?"), item.get("reason", ""))

    def counts(tt: str) -> dict:
        sts = [x for x in states if x.target_type == tt]
        return {"total": len(sts), "matched": sum(1 for x in sts if x.matched_at is not None),
                "pending": sum(1 for x in sts if x.requested_at is not None),
                "errors": sum(1 for x in sts if x.error),
                "last_matched_at": z(max((x.matched_at for x in sts if x.matched_at), default=None))}

    return {
        "enabled": s.vuln_matching_enabled,
        "worker_running": vuln_worker.get_worker() is not None,
        "nvd_api_key_configured": bool(s.nvd_api_key),
        "rematch_interval_hours": s.vuln_rematch_interval_hours,
        "feeds": [{"feed": k, "label": label, "host": host,
                   "last_success_at": z(feeds[k].last_success_at) if k in feeds else None,
                   "last_attempt_at": z(feeds[k].last_attempt_at) if k in feeds else None,
                   "last_error": feeds[k].last_error if k in feeds else None,
                   "items": feeds[k].items if k in feeds else None} for k, label, host in FEEDS],
        "devices": counts(DEVICE), "assets": counts(ASSET),
        "software_checked": sum(len(st.checked or []) for st in states if st.target_type == DEVICE),
        "software_not_checked": sum(not_checked.values()),
        "not_checked_top": [{"name": n, "devices": c, "reason": reasons.get(n, "")}
                            for n, c in not_checked.most_common(50)],
        "mapping_rules": len(RULES),
    }



class OverrideIn(BaseModel):
    """Accept the risk, or change the severity, until a date (docs/RISK_OVERRIDES.md)."""
    model_config = ConfigDict(extra="forbid")
    kind: Literal["accept", "severity"]
    new_severity: Literal["critical", "high", "medium", "low"] | None = None
    scope: Literal["this", "all"] = "this"
    reason: Annotated[str, StringConstraints(strip_whitespace=True, max_length=1000)]
    until: date


@router.post("/{vid}/override", status_code=201)
def override_vulnerability(vid: Annotated[str, Path(pattern=r"^[A-Za-z0-9_-]{1,32}$")], body: OverrideIn,
                           request: Request, user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    """"Handle this finding": accept the risk or change the severity of one vulnerability (this device only) or of
    the CVE everywhere in the organisation, until a date."""
    v = db.get(Vulnerability, vid)
    if v is None:
        raise HTTPException(404, "vulnerability not found")
    try:
        ov = risk_overrides.create_vulnerability(db, v, actor=user, ip=client_ip(request), **body.model_dump())
    except risk_overrides.OverrideError as e:
        raise HTTPException(e.status, str(e)) from None
    db.commit()
    return risk_overrides.override_out(ov)


@router.post("/rematch", status_code=202)
def rematch(request: Request, user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    """Queue every device and asset for matching now (the background worker runs it)."""
    if not config.settings.vuln_matching_enabled:
        raise HTTPException(409, "vulnerability matching is disabled (VULN_MATCHING_ENABLED=false)")
    now = utcnow()
    n = 0
    for st in db.scalars(select(VulnMatchState)):
        st.requested_at = now.replace(year=now.year - 1)  # past the debounce window
        n += 1
    audit(db, "vulnerability_rematch", actor=user, ip=client_ip(request), targets=n)
    db.commit()
    w = vuln_worker.get_worker()
    if w is not None:
        w.wake()
    return {"queued": n, "worker_running": w is not None}

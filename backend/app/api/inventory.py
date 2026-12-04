"""Inventory, posture findings and rule catalog endpoints."""
from __future__ import annotations

from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .. import config, modules
from ..auth import RateLimiter, audit, client_ip, current_user, require_analyst
from ..compliance import finding_report
from ..db import get_db
from ..engine import posture
from ..engine.detection import DETECTION_RULES
from ..models import NON_CLOUD_SOURCES, Alert, Asset, Finding, Relationship, User, Vulnerability, get_asset, utcnow
from ..multi import matches, multi
from ..notifications import builtin as notify
from ..schemas import (
    AlertOut,
    AssetOut,
    AssetRef,
    AssetSummary,
    FindingDetailOut,
    FindingOut,
    FindingUpdate,
    RelationshipOut,
    VulnerabilityOut,
)
from ..services import dashboards, exports, finding_detail
from ..sorting import sort_rows

router = APIRouter(prefix="/api", tags=["inventory"])  # Cloud security module (app/main.py)
# Opened from several modules' pages (asset drawer, detection rules): gated per route.
shared_router = APIRouter(prefix="/api", tags=["inventory"])
pdf_limiter = RateLimiter()
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


FINDING_SORT = {
    "severity": lambda f: 4 - SEV_RANK.get(f.severity, 5),  # critical highest
    "title": lambda f: f.title, "resource": lambda f: f.asset.name, "status": lambda f: f.status,
    "first_seen": lambda f: f.first_seen, "last_seen": lambda f: f.last_seen,
}


def finding_out(f: Finding) -> FindingOut:
    o = FindingOut.model_validate(f)
    o.asset_name, o.asset_type = f.asset.name, f.asset.type
    return o


def _tag_matches(tags: dict | None, wanted: list[str]) -> bool:
    """True if the asset has one of the wanted tags: "key=value" (exact) or "key" (any value)."""
    for w in wanted:
        k, sep, v = w.partition("=")
        if k in (tags or {}) and (not sep or str((tags or {})[k]) == v):
            return True
    return False


def _asset_rows(db: Session, *, type, provider, source, subscription_id, region, internet_exposed, q,
                removed, tag=None, privileged=None) -> list[AssetSummary]:
    """Filters take one value or several (comma-separated / repeated): the asset matches any of them."""
    stmt = select(Asset).where(Asset.removed_at.is_not(None) if removed else Asset.removed_at.is_(None),
                               Asset.source.not_in(NON_CLOUD_SOURCES))
    for col, vals in ((Asset.type, multi(type)), (Asset.provider, multi(provider)), (Asset.source, multi(source)),
                      (Asset.subscription_id, multi(subscription_id)), (Asset.region, multi(region))):
        if vals:
            stmt = stmt.where(matches(col, vals))
    if internet_exposed is not None:
        stmt = stmt.where(Asset.internet_exposed.is_(internet_exposed))
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(func.lower(Asset.name).like(like), Asset.id.like(like)))
    assets = list(db.scalars(stmt.order_by(Asset.type, Asset.name)))
    if wanted_tags := multi(tag):
        assets = [a for a in assets if _tag_matches(a.tags, wanted_tags)]
    if privileged is not None:  # identities with admin rights (the dashboard's "Privileged identities")
        assets = [a for a in assets if dashboards.is_privileged(a) == privileged]

    nf = Counter(a for (a,) in db.execute(select(Finding.asset_id).where(Finding.status == "open")))
    nv: Counter = Counter()
    mr: dict[str, float] = {}
    for aid, score in db.execute(select(Vulnerability.asset_id, Vulnerability.risk_score)
                                 .where(Vulnerability.asset_id.is_not(None), Vulnerability.status == "open")):
        nv[aid] += 1
        mr[aid] = max(mr.get(aid, 0.0), score)
    na = Counter(a for (a,) in db.execute(select(Alert.asset_id).where(Alert.status != "resolved")))
    out = []
    for a in assets:
        s = AssetSummary.model_validate(a)
        s.open_findings, s.vulnerabilities, s.max_risk, s.open_alerts = nf[a.id], nv[a.id], mr.get(a.id, 0.0), na[a.id]
        out.append(s)
    return out


@router.get("/assets", response_model=list[AssetSummary])
def list_assets(
    db: Session = Depends(get_db),
    type: list[str] | None = Query(None, description="One or several asset types (comma-separated or repeated)"),
    provider: list[str] | None = Query(None, description="One or several clouds"),
    source: list[str] | None = Query(None, description="One or several discovery sources"),
    subscription_id: list[str] | None = Query(None, description="One or several accounts / subscriptions / projects"),
    region: list[str] | None = Query(None, description="One or several regions"),
    internet_exposed: bool | None = None,
    tag: list[str] | None = Query(None, description="key=value (or key): has one of these tags"),
    privileged: bool | None = Query(None, description="true: identities with admin rights only"),
    q: str | None = Query(None, description="Substring match on name / id"),
    removed: bool = Query(False, description="true: the removed tab (cloud resources that no longer exist, "
                                             "kept for history); default: active assets"),
):
    return _asset_rows(db, type=type, provider=provider, source=source, subscription_id=subscription_id,
                       region=region, internet_exposed=internet_exposed, q=q, removed=removed, tag=tag,
                       privileged=privileged)


ASSET_EXPORT_COLUMNS = ["name", "type", "provider", "subscription_id", "subscription_name", "resource_group",
                        "region", "internet_exposed", "sensitive_data", "open_findings", "open_vulnerabilities",
                        "max_vulnerability_risk", "open_alerts", "first_seen", "last_seen", "removed_at",
                        "source", "id"]


@router.get("/assets/export")
def export_assets(
    request: Request,
    format: str = Query("csv", pattern="^(csv|json)$"),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
    type: list[str] | None = Query(None),
    provider: list[str] | None = Query(None),
    source: list[str] | None = Query(None),
    subscription_id: list[str] | None = Query(None),
    region: list[str] | None = Query(None),
    internet_exposed: bool | None = None,
    tag: list[str] | None = Query(None),
    privileged: bool | None = None,
    q: str | None = Query(None, description="Substring match on name / id"),
    removed: bool = False,
):
    """Every cloud resource matching the Cloud resources page filters, as CSV or JSON (all columns)."""
    assets = _asset_rows(db, type=type, provider=provider, source=source, subscription_id=subscription_id,
                         region=region, internet_exposed=internet_exposed, q=q, removed=removed, tag=tag,
                         privileged=privileged)
    exports.check_row_limit(len(assets))
    rows = [{"name": a.name, "type": a.type, "provider": a.provider, "subscription_id": a.subscription_id,
             "subscription_name": a.subscription_name, "resource_group": a.resource_group, "region": a.region,
             "internet_exposed": a.internet_exposed, "sensitive_data": a.sensitive_data,
             "open_findings": a.open_findings, "open_vulnerabilities": a.vulnerabilities,
             "max_vulnerability_risk": a.max_risk, "open_alerts": a.open_alerts,
             "first_seen": exports.iso(a.first_seen), "last_seen": exports.iso(a.last_seen),
             "removed_at": exports.iso(a.removed_at), "source": a.source, "id": a.id} for a in assets]
    audit(db, "export_downloaded", actor=user, ip=client_ip(request), table="cloud_resources", format=format,
          rows=len(rows))
    db.commit()
    return exports.export_response(format, rows, ASSET_EXPORT_COLUMNS, "cloud-resources")


def _tag_facets(db: Session, cloud) -> list[str]:
    """The "key=value" tags in use on active cloud resources (most used first, at most 200)."""
    n: Counter = Counter()
    for (tags,) in db.execute(select(Asset.tags).where(Asset.removed_at.is_(None), cloud)):
        for k, v in (tags or {}).items():
            n[f"{k}={v}"] += 1
    return [t for t, _ in sorted(n.items(), key=lambda x: (-x[1], x[0]))[:200]]


@router.get("/assets/facets")
def asset_facets(db: Session = Depends(get_db)):
    cloud = Asset.source.not_in(NON_CLOUD_SOURCES)

    def distinct(col):
        return sorted(v for (v,) in db.execute(select(col).where(Asset.removed_at.is_(None), cloud).distinct()) if v)

    subs = sorted({(s, n, p) for s, n, p in db.execute(
        select(Asset.subscription_id, Asset.subscription_name, Asset.provider)
        .where(Asset.removed_at.is_(None)).distinct()) if s},
        key=lambda x: (x[2] or "", x[1] or ""))
    return {
        "types": distinct(Asset.type),
        "providers": distinct(Asset.provider),
        "sources": distinct(Asset.source),
        "regions": distinct(Asset.region),
        "tags": _tag_facets(db, cloud),
        # tab counts of the inventory page
        "counts": {"active": db.scalar(select(func.count()).select_from(Asset).where(Asset.removed_at.is_(None), cloud)) or 0,
                   "removed": db.scalar(select(func.count()).select_from(Asset)
                                        .where(Asset.removed_at.is_not(None), cloud)) or 0,
                   "retention_days": config.settings.cloud_removed_retention_days},
        # Azure subscriptions, AWS accounts and GCP projects
        "subscriptions": [{"id": s, "name": n or s, "provider": p} for s, n, p in subs],
    }


@shared_router.get("/assets/detail", dependencies=[Depends(modules.require_module(
    modules.CLOUD, modules.ENDPOINTS, modules.VULNERABILITIES))])
def asset_detail(id: str, db: Session = Depends(get_db)):
    """Asset detail. (`id` is a query param because ARM ids contain slashes.) Opened from the cloud,
    vulnerability and runtime-threat pages; sections of modules the organisation lacks stay empty."""
    a = get_asset(db, id)
    if a is None:
        raise HTTPException(404, "asset not found")
    rels = []
    for r in db.scalars(select(Relationship).where(or_(Relationship.source_id == id, Relationship.target_id == id))):
        other_id, direction = (r.target_id, "out") if r.source_id == id else (r.source_id, "in")
        other = get_asset(db, other_id)
        if other is not None:
            rels.append(RelationshipOut(type=r.type, direction=direction,
                                        asset=AssetRef(id=other.id, name=other.name, type=other.type)))
    findings = sorted(db.scalars(select(Finding).where(Finding.asset_id == id)),
                      key=lambda f: (f.status != "open", SEV_RANK.get(f.severity, 9))) \
        if modules.has_module(db, modules.CLOUD) else []
    vulns = list(db.scalars(select(Vulnerability).where(Vulnerability.asset_id == id)
                            .order_by(Vulnerability.risk_score.desc()))) \
        if modules.has_module(db, modules.VULNERABILITIES) else []
    alerts = list(db.scalars(select(Alert).where(Alert.asset_id == id).order_by(Alert.last_seen.desc()).limit(50))) \
        if modules.has_module(db, modules.ENDPOINTS) else []
    return {
        "asset": AssetOut.model_validate(a),
        "relationships": rels,
        "findings": [finding_out(f) for f in findings],
        "vulnerabilities": [VulnerabilityOut.model_validate(v) for v in vulns],
        "alerts": [AlertOut.model_validate(x) for x in alerts],
    }


@router.get("/findings", response_model=list[FindingOut])
def list_findings(
    db: Session = Depends(get_db),
    severity: list[str] | None = Query(None, description="One or several severities (comma-separated or repeated)"),
    status: list[str] | None = Query(["open"], description="open|resolved|suppressed|all, one or several"),
    rule_id: str | None = None,
    asset_id: str | None = None,
    source: list[str] | None = Query(None, description="One or several sources"),
    provider: list[str] | None = Query(None, description="Cloud of the affected asset: azure|aws|gcp, one or several"),
    subscription_id: list[str] | None = Query(None, description="Azure subscription, AWS account or GCP project, "
                                                               "one or several"),
    compliance: str | None = Query(None, description="Substring of a compliance control, e.g. 'CIS Azure 6'"),
    close_reason: str | None = Query(None, description="Why a resolved finding was closed: resource_removed"),
    category: str | None = Query(None, description="Dashboard category: Network, Storage, Identity, Databases, "
                                                   "Kubernetes, Secrets, Compute or Other"),
    limit: int = Query(500, le=5000),
    sort: str | None = Query(None, description="severity|title|resource|status|first_seen|last_seen"),
    dir: str = Query("asc", pattern="^(asc|desc)$"),
):
    stmt = select(Finding)
    if category:
        if category not in dashboards.CATEGORIES:
            raise HTTPException(422, f"category must be one of {', '.join(dashboards.CATEGORIES)}")
        stmt = stmt.where(dashboards.category_filter(category))
    severity, status, source = multi(severity), multi(status), multi(source)
    provider, subscription_id = multi(provider), multi(subscription_id)
    if severity:
        stmt = stmt.where(matches(Finding.severity, severity))
    if status and "all" not in status:
        stmt = stmt.where(matches(Finding.status, status))
    if close_reason:
        stmt = stmt.where(Finding.close_reason == close_reason)
    if rule_id:
        stmt = stmt.where(Finding.rule_id == rule_id)
    if asset_id:
        stmt = stmt.where(Finding.asset_id == asset_id)
    if source:
        stmt = stmt.where(matches(Finding.source, source))
    if provider or subscription_id:
        stmt = stmt.join(Asset, Finding.asset_id == Asset.id)
        if provider:
            stmt = stmt.where(matches(Asset.provider, provider))
        if subscription_id:
            stmt = stmt.where(matches(Asset.subscription_id, subscription_id))
    rows = list(db.scalars(stmt).unique())
    if compliance:
        rows = [f for f in rows if any(compliance.lower() in c.lower() for c in f.compliance or [])]
    rows.sort(key=lambda f: (SEV_RANK.get(f.severity, 9), f.rule_id, f.asset_id))
    rows = sort_rows(rows, FINDING_SORT, sort, dir)  # the whole result, before the limit
    return [finding_out(f) for f in rows[:limit]]


@router.get("/findings/{finding_id}", response_model=FindingDetailOut)
def get_finding(finding_id: str, db: Session = Depends(get_db)):
    f = db.get(Finding, finding_id)
    if f is None:
        raise HTTPException(404, "finding not found")
    return {**finding_out(f).model_dump(), **finding_detail.detail(db, f)}


@router.get("/findings/{finding_id}/report.pdf")
def finding_report_pdf(finding_id: str, request: Request, user: User = Depends(require_analyst),
                       db: Session = Depends(get_db)):
    """One finding as a PDF (summary, description, impact, evidence, verification, the fix in three formats)."""
    f = db.get(Finding, finding_id)
    if f is None:
        raise HTTPException(404, "finding not found")
    if not pdf_limiter.hit(f"user:{user.id}", 20, 600.0):
        raise HTTPException(429, "too many PDF exports; try again later", headers={"Retry-After": "60"})
    data = finding_report.build_pdf(db, f)
    audit(db, "finding_report_exported", actor=user, target=f.id, ip=client_ip(request), format="pdf",
          rule_id=f.rule_id, size_bytes=len(data))
    db.commit()
    return Response(content=data, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="finding-{f.rule_id}-{f.id[:8]}.pdf"',
        "Cache-Control": "no-store"})


@router.patch("/findings/{finding_id}", response_model=FindingOut)
def update_finding(finding_id: str, body: FindingUpdate, request: Request, user: User = Depends(require_analyst),
                   db: Session = Depends(get_db)):
    f = db.get(Finding, finding_id)
    if f is None:
        raise HTTPException(404, "finding not found")
    if f.status != body.status:
        audit(db, "finding_updated", actor=user, target=f.id, ip=client_ip(request),
              rule_id=f.rule_id, status=[f.status, body.status])
        notify.finding_status_changed(db, f, f.status, body.status, actor=user.email)
    f.status = body.status
    f.resolved_at = utcnow() if body.status == "resolved" else None
    f.close_reason = None
    db.commit()
    return finding_out(f)


@router.get("/rules/posture")
def posture_rules():
    return [{"id": r.id, "title": r.title, "severity": r.severity, "resource_type": r.resource_type,
             "description": r.description, "remediation": r.remediation, "compliance": r.compliance}
            for r in posture.RULES]


@shared_router.get("/rules/detection", dependencies=[Depends(modules.require_module(modules.ENDPOINTS))])
def detection_rules():
    return [{"id": r.id, "title": r.title, "severity": r.severity, "description": r.description,
             "mitre_tactic": r.mitre_tactic, "mitre_technique_id": r.mitre_technique_id,
             "mitre_technique_name": r.mitre_technique_name} for r in DETECTION_RULES]

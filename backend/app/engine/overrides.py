"""Active risk overrides applied to findings (docs/RISK_OVERRIDES.md). Pure helpers: the scanners and matchers call
them after they write a finding, so a re-seen accepted finding stays accepted and a changed severity is not undone.
Creating, extending and ending overrides is in app/services/risk_overrides.py."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import RiskOverride

EXTERNAL, VULNERABILITY = "external", "vulnerability"
SEVERITIES = ("critical", "high", "medium", "low", "info")
# A severity chosen by the team scores as the middle of its CVSS band (CVSS itself is never changed).
SEVERITY_CVSS = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.5, "info": 0.0}


def load_active(db: Session, area: str) -> list[RiskOverride]:
    return list(db.scalars(select(RiskOverride).where(RiskOverride.area == area, RiskOverride.ended_at.is_(None))
                           .order_by(RiskOverride.created_at)))


def effective_cvss(cvss: float, severity: str, original_severity: str | None) -> float:
    """The score input of a vulnerability: its CVSS, or the band of the severity the team chose."""
    return SEVERITY_CVSS.get(severity, cvss) if original_severity else cvss


def check_key(finding_key: str) -> str:
    """"check | detail" of an external finding key ("check | host | port | detail"): the same check on any host."""
    parts = finding_key.split("|", 3)
    return f"{parts[0]}|{parts[3] if len(parts) > 3 else ''}"[:400]


def _pick(candidates: list[RiskOverride]) -> RiskOverride | None:
    return next((o for o in candidates if o.scope == "this"), candidates[0] if candidates else None)


def external_match(ovs: list[RiskOverride], f) -> RiskOverride | None:
    return _pick([o for o in ovs if (o.scope == "this" and o.external_finding_id == f.id)
                  or (o.scope == "all" and o.check_key == check_key(f.key))])


def vulnerability_match(ovs: list[RiskOverride], v) -> RiskOverride | None:
    return _pick([o for o in ovs if (o.scope == "this" and o.vulnerability_id == v.id)
                  or (o.scope == "all" and o.cve_id == v.cve_id)])


def apply(row, ov: RiskOverride) -> None:
    """Put the override on a finding / vulnerability whose severity was just set by the scanner (so
    `original_severity` is empty). Accepted: an open row becomes "accepted"; severity: the new severity replaces it."""
    row.override_id = ov.id
    if ov.kind == "accept":
        if row.status in ("open", "accepted"):
            row.status = "accepted"
            if hasattr(row, "status_note"):
                row.status_note, row.status_by = ov.reason, ov.created_by
    elif ov.new_severity and ov.new_severity != row.severity:
        row.original_severity, row.severity = row.severity, ov.new_severity


def refresh_external(f, ovs: list[RiskOverride]) -> RiskOverride | None:
    """After a scan wrote the finding's fresh fields: drop the stale override marks, then apply the active one."""
    f.original_severity, f.override_id = None, None
    ov = external_match(ovs, f)
    if ov is not None:
        apply(f, ov)
    return ov


def refresh_vulnerability(v, ovs: list[RiskOverride]) -> RiskOverride | None:
    """Same for a vulnerability after the matcher / connector refreshed its fields."""
    v.original_severity, v.override_id = None, None
    ov = vulnerability_match(ovs, v)
    if ov is not None:
        apply(v, ov)
    return ov

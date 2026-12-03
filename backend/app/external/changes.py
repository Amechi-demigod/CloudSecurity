"""What changed in a scan: the findings it found, saw fixed or saw again, and the systems it found for the first
time, compared with the scan before it (GET /api/external/scans/{id}/changes, the "Scan history" tab).

The events are written when a scan is stored (service.persist). Scans from before they existed have none:
`history_available` is false for them."""
from __future__ import annotations

from datetime import date
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import ExternalFinding, ExternalFindingEvent, ExternalScan
from .service import SEVERITY_ORDER, finding_ref, scan_out

HISTORY_FALLBACK_SINCE = date(2026, 12, 3)  # the release that started recording events
KINDS = ("new", "fixed", "reopened")


def scan_summaries(db: Session, scans: list[ExternalScan]) -> dict[str, dict[str, Any]]:
    """{scan id: {"changes": {new, fixed, reopened} or None, "first": bool}} for a list of scans."""
    ids = [s.id for s in scans]
    counts: dict[str, dict[str, int]] = {}
    if ids:
        for sid, kind, n in db.execute(select(ExternalFindingEvent.scan_id, ExternalFindingEvent.kind, func.count())
                                       .where(ExternalFindingEvent.scan_id.in_(ids))
                                       .group_by(ExternalFindingEvent.scan_id, ExternalFindingEvent.kind)):
            counts.setdefault(sid, {})[kind] = n
    first = db.scalar(select(ExternalScan.id).where(ExternalScan.status.in_(("succeeded", "partial")))
                      .order_by(ExternalScan.started_at).limit(1))
    return {s.id: {"changes": ({k: counts.get(s.id, {}).get(k, 0) for k in KINDS} if s.changes_recorded else None),
                   "first": s.id == first} for s in scans}


def previous_scan(db: Session, scan: ExternalScan) -> ExternalScan | None:
    return db.scalar(select(ExternalScan).where(ExternalScan.status.in_(("succeeded", "partial")),
                                                ExternalScan.started_at < scan.started_at)
                     .order_by(ExternalScan.started_at.desc()).limit(1))


def history_since(db: Session) -> date:
    first = db.scalar(select(func.min(ExternalScan.started_at)).where(ExternalScan.changes_recorded.is_(True)))
    return first.date() if first else HISTORY_FALLBACK_SINCE


def _row(f: ExternalFinding) -> dict[str, Any]:
    return {"id": f.id, "ref": finding_ref(f), "severity": f.severity, "title": f.title, "host": f.host,
            "port": f.port}


def scan_changes(db: Session, scan: ExternalScan) -> dict[str, Any]:
    prev = previous_scan(db, scan)
    out: dict[str, Any] = {
        "scan": scan_out(scan),
        "compared_with": {"id": prev.id, "started_at": prev.started_at} if prev is not None else None,
        "history_available": bool(scan.changes_recorded), "history_since": history_since(db).isoformat(),
        "counts": {"new": 0, "fixed": 0, "reopened": 0, "still_open": 0, "new_systems": 0},
        "new": [], "fixed": [], "reopened": [], "new_systems": list(scan.new_host_names or [])}
    if not scan.changes_recorded:
        return out
    by_kind: dict[str, list[ExternalFinding]] = {k: [] for k in KINDS}
    for ev, f in db.execute(select(ExternalFindingEvent, ExternalFinding)
                            .join(ExternalFinding, ExternalFinding.id == ExternalFindingEvent.finding_id)
                            .where(ExternalFindingEvent.scan_id == scan.id)):
        by_kind[ev.kind].append(f)
    touched = {f.id for fs in by_kind.values() for f in fs}
    at = scan.finished_at or scan.started_at
    # Open when the scan ended: seen before it and not resolved by then (and not new / reopened in it).
    still = [f for f in db.scalars(select(ExternalFinding).where(ExternalFinding.first_seen <= at))
             if f.id not in touched and (f.resolved_at is None or f.resolved_at > at)]
    for k in KINDS:
        rows = sorted(by_kind[k], key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.host, f.port or 0))
        out[k] = [_row(f) for f in rows]
        out["counts"][k] = len(rows)
    out["counts"]["still_open"] = len(still)
    out["counts"]["new_systems"] = len(out["new_systems"])
    return out

"""Overview report API (GET /api/reports/overview/pdf), docs/DASHBOARDS.md#overview-pdf.

viewer: anyone who can see the Overview can download it (the same people, the same data, the same organisation: the session's
tenant-scoped database session). Downloads are rate-limited per user and audit-logged. The PDF engine (WeasyPrint) needs system
libraries; when they are missing the answer is 503 with a plain message, as for the Full executive report.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy.orm import Session

from ..auth import RateLimiter, audit, client_ip, require_viewer
from ..db import get_db
from ..models import User, utcnow
from ..services import dashboards
from . import overview, render

router = APIRouter(prefix="/api/reports/overview", tags=["overview-report"], dependencies=[Depends(require_viewer)])
pdf_limiter = RateLimiter()
PDF_LIMIT, PDF_WINDOW = 10, 600.0  # per user

RangeQ = Query(dashboards.DEFAULT_RANGE, pattern="^(7d|30d|90d)$", description="Period: 7d, 30d or 90d (the Overview's range)")
AccountQ = Query(None, max_length=64, pattern=r"^[A-Za-z0-9._:/\-]+$",
                 description="Cloud account scope: Azure subscription, AWS account or GCP project id")


@router.get("/pdf")
def download(request: Request, range: str = RangeQ, account: str | None = AccountQ,  # noqa: A002 - the Overview's own parameter name
             user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    if not pdf_limiter.hit(f"user:{user.id}", PDF_LIMIT, PDF_WINDOW):
        raise HTTPException(429, "too many downloads; try again later", headers={"Retry-After": "60"})
    report = overview.build(db, range, account or None)
    try:
        blob = render.pdf(report)
    except render.PdfUnavailable as e:
        raise HTTPException(503, "The Overview PDF is not available on this server (PDF engine missing)") from e
    audit(db, "overview_report_downloaded", actor=user, ip=client_ip(request), range=range, account=account or None, size_bytes=len(blob))
    db.commit()
    return Response(content=blob, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="overview-report-{utcnow():%Y%m%d}.pdf"', "Cache-Control": "no-store"})

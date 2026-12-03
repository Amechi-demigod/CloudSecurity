"""/api/risk-overrides: accepted risks and severity changes with an end date (docs/RISK_OVERRIDES.md). Viewers read,
analysts extend and end. Creating one is done where the finding is: POST /api/external/findings/{id}/accept-risk and
POST /api/vulnerabilities/{id}/override."""
from __future__ import annotations

from datetime import date
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from ..auth import client_ip, require_analyst, require_viewer
from ..db import get_db
from ..models import RiskOverride, User
from ..services import risk_overrides

router = APIRouter(prefix="/api/risk-overrides", tags=["risk-overrides"], dependencies=[Depends(require_viewer)])
Id = Annotated[str, Path(pattern=r"^[A-Za-z0-9_-]{1,32}$")]


class ExtendIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    until: date


def _get(db: Session, oid: str) -> RiskOverride:
    ov = db.get(RiskOverride, oid)
    if ov is None:
        raise HTTPException(404, "override not found")
    return ov


def _guard(fn):
    try:
        return fn()
    except risk_overrides.OverrideError as e:
        raise HTTPException(e.status, str(e)) from None


@router.get("")
def list_overrides(view: Literal["active", "ending", "ended"] = "active",
                   area: Literal["external", "vulnerability"] | None = Query(None), db: Session = Depends(get_db)):
    """{counts: {active, ending, ended}, items}: `ending` = active ones that end within 14 days."""
    return risk_overrides.listing(db, view, area)


@router.post("/{oid}/extend")
def extend_override(oid: Id, body: ExtendIn, request: Request, user: User = Depends(require_analyst),
                    db: Session = Depends(get_db)):
    ov = _get(db, oid)
    _guard(lambda: risk_overrides.extend(db, ov, body.until, user, client_ip(request)))
    db.commit()
    return risk_overrides.override_out(ov)


@router.post("/{oid}/end")
def end_override(oid: Id, request: Request, user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    """End now: the finding reopens with its original severity."""
    ov = _get(db, oid)
    _guard(lambda: risk_overrides.end(db, ov, user, client_ip(request)))
    db.commit()
    return risk_overrides.override_out(ov)

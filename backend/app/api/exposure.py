"""Cloud exposure view: internet-reachable assets across Azure, AWS and GCP."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..db import get_db
from ..multi import multi
from ..services import exposure

router = APIRouter(prefix="/api/exposure", tags=["exposure"])


def _ports(values: list[str] | None) -> list[int] | None:
    out = []
    for v in multi(values):
        if not v.isdigit() or int(v) > 65535:
            raise HTTPException(422, f"port: {v} is not a port number (0-65535)")
        out.append(int(v))
    return out or None


@router.get("")
def list_exposure(db: Session = Depends(get_db),
                  provider: list[str] | None = Query(None, description="azure | aws | gcp | ... (one or several: "
                                                                      "comma-separated or repeated)"),
                  subscription: list[str] | None = Query(None, description="Subscription / account / project id "
                                                                           "(one or several)"),
                  type: list[str] | None = Query(None, description="Asset type, e.g. vm, web_app, "  # noqa: A002
                                                                   "postgresql_server (one or several)"),
                  port: list[str] | None = Query(None, description="Only assets reachable on one of these ports "
                                                                   "(comma-separated or repeated)"),
                  level: str | None = Query(None, pattern="^(open|restricted)$"),
                  controls: list[str] | None = Query(None, description="private_endpoint | firewall | none: has "
                                                                       "one of these protecting controls"),
                  sensitive: bool | None = Query(None, description="true: holds sensitive data"),
                  attack_path: bool | None = Query(None, description="true: on an attack path"),
                  has_issues: bool | None = Query(None, description="true: has open findings or vulnerabilities")):
    """Every internet-exposed (open) or partially exposed (restricted to public ranges) asset, with how it
    is reached, effective ports, protecting controls, private endpoints, findings, vulnerabilities and
    attack paths."""
    return exposure.exposure_items(db, provider=multi(provider), subscription=multi(subscription), type_=multi(type),
                                   port=_ports(port), level=level,
                                   protected_by=multi(controls, exposure.CONTROL_KINDS, "controls"),
                                   sensitive=sensitive, attack_path=attack_path, has_issues=has_issues)


@router.get("/summary")
def exposure_summary(db: Session = Depends(get_db)):
    """Counts for the dashboard tile."""
    return exposure.exposure_summary(db)

"""Simulated attack-surface history, so the Scan history tab ("What changed") demos without real scans.

`seed(db)` adds, for the session's organisation, one verified demo domain, four systems, three finished scans
(14, 7 and 1 days ago) and the findings they found, fixed and reopened, with the finding events and the new systems each
scan recorded. Scans are marked `started_by = "simulation"`. Nothing here touches a network.

When it runs (never in production):
* at startup, in SIMULATION_MODE with EXTERNAL_DEMO_DATA on (the default), for the default organisation;
* at startup for the organisations named in EXTERNAL_DEMO_ORGS (comma-separated slugs, ids or names), which is how an
  existing demo organisation gets it on its next restart;
* by hand: `python -m app.external.demo --org <slug|id|name>`.
It is idempotent: an organisation that already has demo scans, or has real scans of its own, is left alone (`force`
adds the demo history next to real scans, for a named demo organisation only)."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import (
    ExternalFinding,
    ExternalFindingEvent,
    ExternalHost,
    ExternalScan,
    ExternalTarget,
    utcnow,
)
from . import service
from .checks import Hit

DOMAIN = "demo-shop.example.com"
WHO = "simulation"


def _hit(check_id: str, host: str, port: int | None, *, key: str = "", **extra) -> Hit:
    return Hit(check_id, host, None, port, url=f"https://{host}/" if port else None, evidence={"demo": True},
               extra={"path": key, **extra}, key=key)


# (name, host, port, check id, key detail)
FINDINGS = [
    ("tls10", "www", 443, "tls-tls10", ""),
    ("cookie", "www", 443, "cookie-flags", "/"),
    ("listing", "www", 443, "dir-listing", "/images/"),
    ("telnet", "vpn", 23, "risky-telnet", ""),
    ("scripts", "www", 443, "external-scripts", "/"),
    ("expiring", "api", 443, "tls-cert-expiring", ""),
    ("selfsigned", "staging", 443, "tls-cert-self-signed", ""),
]


def seed(db: Session, *, force: bool = False, now=None) -> bool:
    """Add the demo history to the session's organisation; False when it was left alone."""
    now = now or utcnow()
    if db.scalar(select(ExternalScan.id).where(ExternalScan.started_by == WHO).limit(1)):
        return False
    if not force and db.scalar(select(ExternalScan.id).limit(1)):
        return False
    if db.scalar(select(ExternalTarget.id).where(ExternalTarget.value == DOMAIN)) is None:
        db.add(ExternalTarget(kind="domain", value=DOMAIN, token="demo" * 8, verified_method="platform",
                              verified_at=now - timedelta(days=30), verified_detail="demo data", created_by=WHO))
    names = {k: f"{k}.{DOMAIN}" for k in ("www", "api", "vpn", "staging")}
    t1, t2, t3 = now - timedelta(days=14), now - timedelta(days=7), now - timedelta(days=1)

    def scan(at, trigger, hosts, ports, new_hosts):
        s = ExternalScan(trigger=trigger, status="succeeded", started_at=at, finished_at=at + timedelta(minutes=9),
                         started_by=WHO, hosts=len(hosts), open_ports=ports, new_hosts=len(new_hosts),
                         new_host_names=new_hosts, targets=[DOMAIN], result="fail", message="Demo data",
                         changes_recorded=True)
        db.add(s)
        db.flush()
        return s

    s1 = scan(t1, "scheduled", ["www", "api", "vpn"], 6, [names["www"], names["api"], names["vpn"]])
    s2 = scan(t2, "manual", ["www", "api", "vpn"], 6, [])
    s3 = scan(t3, "scheduled", ["www", "api", "vpn", "staging"], 8, [names["staging"]])

    top = db.scalar(select(func.max(ExternalFinding.seq))) or 0  # numbering continues after existing findings
    st = service.get_settings(db)
    st.next_finding_seq = max(st.next_finding_seq or 1, top + 1)
    rows: dict[str, ExternalFinding] = {}
    for name, h, port, check, key in FINDINGS:
        hit = _hit(check, names[h], port, key=key, **({"product": "", "version": ""} if check == "risky-telnet" else {}))
        fields = service._finding_fields(hit)
        f = ExternalFinding(seq=service._next_seq(db), key=service._key(hit), check_id=check, first_seen=t1,
                            last_seen=t3, status="open", host=names[h], ip=None, port=port, url=hit.url,
                            evidence=hit.evidence, last_scan_id=s3.id, **fields)
        db.add(f)
        rows[name] = f
    db.flush()

    def event(scan_row, name, kind):
        db.add(ExternalFindingEvent(scan_id=scan_row.id, finding_id=rows[name].id, kind=kind,
                                    at=scan_row.started_at + timedelta(minutes=8)))

    for name in ("tls10", "cookie", "listing", "telnet", "scripts"):  # found by the first scan
        event(s1, name, "new")
    rows["expiring"].first_seen = t2  # found by the second, which also saw two of them fixed
    event(s2, "expiring", "new")
    for name in ("cookie", "listing"):
        rows[name].status, rows[name].resolved_at = "resolved", t2 + timedelta(minutes=8)
        rows[name].status_note = "Resolved: no longer seen by the latest scan."
        event(s2, name, "fixed")
    # third: the directory listing is back, a new system with a new finding, and the expiring certificate was renewed
    rows["listing"].status, rows["listing"].resolved_at = "open", None
    rows["listing"].status_note = "Re-opened: seen again by the scan."
    event(s3, "listing", "reopened")
    rows["selfsigned"].first_seen = t3
    event(s3, "selfsigned", "new")
    rows["expiring"].status, rows["expiring"].resolved_at = "resolved", t3 + timedelta(minutes=8)
    rows["expiring"].status_note = "Resolved: no longer seen by the latest scan."
    event(s3, "expiring", "fixed")
    db.flush()

    # open findings at the end of each scan (the TLS 1.0 finding fails a PCI scan throughout)
    s1.findings_open, s2.findings_open, s3.findings_open = 5, 4, 5

    hosts = {"www": [443, 80], "api": [443], "vpn": [23, 443], "staging": [443]}
    for k, ports in hosts.items():
        db.add(ExternalHost(host=names[k], ip=None, ports=[{"port": p, "service": "https" if p == 443 else "http",
                                                           "banner": "", "product": None, "version": None}
                                                          for p in ports], active=True,
                            first_seen=t3 if k == "staging" else t1, last_seen=t3, last_scan_id=s3.id))
    db.flush()
    return True


def seed_at_startup() -> list[str]:
    """Seed the default organisation (SIMULATION_MODE) and the EXTERNAL_DEMO_ORGS; returns the organisation ids seeded."""
    from .. import config
    from .. import db as dbmod
    from ..models import Organization
    from ..tenancy import DEFAULT_ORG_ID

    s = config.settings
    ids: list[str] = []
    named: set[str] = set()
    if s.simulation_mode and s.external_demo_data and not s.is_production:
        ids.append(DEFAULT_ORG_ID)
    with dbmod.get_session(unscoped=True) as g:
        for ref in s.external_demo_orgs:
            org = (g.scalar(select(Organization).where(Organization.id == ref))
                   or g.scalar(select(Organization).where(func.lower(Organization.slug) == ref.lower()))
                   or g.scalar(select(Organization).where(func.lower(Organization.name) == ref.lower())))
            if org is not None and org.id not in ids:
                ids.append(org.id)
            if org is not None:
                named.add(org.id)  # named by the operator as a demo organisation: its own scans may stay
    done = []
    for oid in ids:
        with dbmod.get_session(oid) as db:
            if seed(db, force=oid in named):
                db.commit()
                done.append(oid)
    return done


def main() -> None:  # pragma: no cover - operator helper
    import argparse
    import sys

    from .. import config
    from .. import db as dbmod
    from ..models import Organization

    ap = argparse.ArgumentParser(description="Add the simulated attack-surface history to a demo organisation.")
    ap.add_argument("--org", required=True, help="slug, id or name of the demo organisation")
    ap.add_argument("--force", action="store_true", help="add it next to real scans too")
    a = ap.parse_args()
    if config.settings.is_production and not a.force:
        sys.exit("refusing to seed simulated data in production without --force (name a demo organisation only)")
    dbmod.init_engine(config.settings.database_url)
    with dbmod.get_session(unscoped=True) as g:
        org = (g.scalar(select(Organization).where(Organization.id == a.org))
               or g.scalar(select(Organization).where(func.lower(Organization.slug) == a.org.lower()))
               or g.scalar(select(Organization).where(func.lower(Organization.name) == a.org.lower())))
        if org is None:
            sys.exit(f"no organisation {a.org!r}")
        oid = org.id
    with dbmod.get_session(oid) as db:
        print("seeded" if seed(db, force=a.force) else "left alone (it already has scans)")
        db.commit()


if __name__ == "__main__":  # pragma: no cover
    main()

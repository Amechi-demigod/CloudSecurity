"""Automatic ownership re-checks of unverified domains.

Every minute (the ExternalScheduler's verify thread, same leader lock, no extra process) each unverified domain of an
organisation with the `external` module is checked again, for 48 hours after it was added or after "Check again".
Checks run with bounded concurrency. When a domain becomes verified the person who added it is emailed (when platform
mail is configured) and, if they asked for it, its first scan is queued. Targets whose scan could not start yet (busy
scanner, outside the scan window) are retried on every tick."""
from __future__ import annotations

import html
import logging
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select

from .. import config, mailer, modules, tenancy
from .. import db as dbmod
from ..models import ExternalTarget, OrganizationMembership, User, utcnow
from . import service

log = logging.getLogger(__name__)
WORKERS = 4  # DNS checks running at the same time, across all organisations
BATCH = 80  # at most this many checks per tick (oldest check first)
SLACK = 5.0  # seconds: a tick may run a little early relative to the 60 s spacing


@dataclass
class Job:
    org_id: str
    target_id: str
    value: str
    token: str


def due_targets(db, now: datetime) -> list[ExternalTarget]:
    """Unverified domains still inside their 48-hour window whose last check is at least a minute old."""
    cutoff = now - service.VERIFY_INTERVAL
    rows = db.scalars(select(ExternalTarget).where(
        ExternalTarget.kind == "domain", ExternalTarget.verified_at.is_(None), ExternalTarget.verify_until > now))
    return [t for t in rows if t.last_check_at is None or (cutoff - t.last_check_at).total_seconds() >= -SLACK]


def recipients(db, t: ExternalTarget) -> list[str]:
    """The person who added the target when they still can sign in here, else the organisation's admins."""
    if t.created_by:
        u = db.scalar(select(User).join(OrganizationMembership, OrganizationMembership.user_id == User.id)
                      .where(User.email == t.created_by.lower(), User.is_active.is_(True)))
        if u is not None:
            return [u.email]
    return [e for (e,) in db.execute(select(User.email).join(OrganizationMembership,
                                                            OrganizationMembership.user_id == User.id)
                                     .where(OrganizationMembership.role == "admin", User.is_active.is_(True)))]


def notify_verified(db, t: ExternalTarget) -> int:
    """"<domain> is verified" by email; quietly nothing when mail is not configured. Returns the emails sent."""
    if not mailer.configured():
        return 0
    base = config.settings.public_base_url
    link = f"{base}/attack-surface?tab=targets" if base else ""
    first = ("Your first scan starts now." if t.scan_on_verify
             else "You can scan it any time from Attack surface.")
    lines = [f"{t.value} is verified. Sentrigis found the DNS record and can now scan it, including its subdomains.",
             first]
    text = "\n\n".join(lines + ([f"Open Domains & IPs: {link}"] if link else []) + [config.settings.brand_name])
    body = "".join(f'<p style="margin:0 0 12px">{html.escape(x)}</p>' for x in lines)
    if link:
        body += f'<p style="margin:0 0 12px"><a href="{html.escape(link)}">Open Domains &amp; IPs</a></p>'
    sent = 0
    for to in recipients(db, t):
        res = mailer.send(to, f"{t.value} is verified"[:150], text, f'<div style="font-family:Arial,sans-serif">{body}</div>')
        sent += 1 if res.sent else 0
        if not res.sent:
            log.info("verified email for a domain to %s not sent: %s", to.split("@")[-1], res.error)
    return sent


def _collect(now: datetime) -> list[Job]:
    jobs: list[tuple[datetime, Job]] = []
    for org_id, db in tenancy.for_each_active_org():
        try:
            if not modules.has_module(db, modules.EXTERNAL):
                continue
            for t in due_targets(db, now):
                jobs.append((t.last_check_at or t.created_at, Job(org_id, t.id, t.value, t.token)))
        except Exception:
            log.exception("collecting domain checks of organisation %s failed", org_id)
    jobs.sort(key=lambda x: x[0])
    return [j for _, j in jobs[:BATCH]]


def _apply(job: Job, proof, now: datetime) -> bool:
    """Record one result; True when the domain became verified."""
    with dbmod.get_session(job.org_id) as db:
        t = db.get(ExternalTarget, job.target_id)
        if t is None or t.verified_at:  # removed or verified by hand while the check ran
            return False
        res = service.record_check(db, t, proof, None, None)
        db.commit()
        if not res["verified"]:
            return False
        try:
            notify_verified(db, t)
            service.queue_first_scan(db, t, now)
        except Exception:
            db.rollback()
            log.exception("follow-up of verified domain %s failed", job.value)
        db.commit()
        return True


def _first_scans(now: datetime) -> int:
    """Start the scans that could not start when their target was verified or approved (busy scanner, scan window)."""
    n = 0
    for org_id, db in tenancy.for_each_active_org():
        try:
            if not modules.has_module(db, modules.EXTERNAL):
                continue
            for t in db.scalars(select(ExternalTarget).where(ExternalTarget.scan_on_verify.is_(True),
                                                             ExternalTarget.verified_at.is_not(None))).all():
                if service.queue_first_scan(db, t, now):
                    n += 1
        except Exception:
            db.rollback()
            log.exception("first scans of organisation %s failed", org_id)
    return n


def run_once(now: datetime | None = None, workers: int = WORKERS) -> list[str]:
    """One tick: check the due domains and start pending first scans. Returns the values that became verified."""
    now = now or utcnow()
    jobs = _collect(now)
    verified: list[str] = []
    if jobs:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            proofs = list(pool.map(_safe_check, jobs))
        for job, proof in zip(jobs, proofs, strict=True):
            if proof is None:
                continue
            try:
                if _apply(job, proof, now):
                    verified.append(job.value)
            except Exception:
                log.exception("recording the check of %s failed", job.value)
    _first_scans(now)
    return verified


def _safe_check(job: Job):
    try:
        return service.check_domain_proof(job.value, job.token)
    except Exception:
        log.exception("ownership check of %s failed", job.value)
        return None

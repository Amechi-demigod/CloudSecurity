"""Assembles the Full executive report of the session's organisation.

It reuses the Summary (executive/data.py) for the risk score, its change and the plain headline, adds the themes
(reports/themes.py), what Sentrigis can see, the funnel from all findings to the shortlist, the consolidated fix plan,
the "since the last report" page and the method page. Everything is read through the tenant-scoped session; sections
exist only for the modules the organisation has.
"""
from __future__ import annotations

import math
from collections import Counter
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import modules, tenancy
from ..executive import data as summary_data
from ..models import (
    NON_CLOUD_SOURCES,
    Asset,
    Device,
    ExternalFinding,
    ExternalHost,
    ExternalScan,
    ExternalTarget,
    Finding,
    Organization,
    ReputationDomain,
    ReputationFinding,
    RiskOverride,
    Vulnerability,
    VulnFeedStatus,
    utcnow,
)
from ..network.models import NetworkDevice
from ..services import dashboards, vuln_sla
from ..services import devices as device_svc
from . import base, themes
from .base import SEV_RANK, WHEN_LABEL, WHEN_ORDER, Ctx, Item, plural, short_day

MAX_PLAN_ITEMS = 40  # a plan longer than this stops being a plan; the rest is in the console
ACTIONS_PER_PAGE = 10  # only used to estimate the page count shown in the console
NOT_SEEN_DAYS = 7
CLOUD, ENDPOINTS, VULNS, ASSETS, EXTERNAL = (modules.CLOUD, modules.ENDPOINTS, modules.VULNERABILITIES, modules.ASSETS,
                                            modules.EXTERNAL)

# How each theme is found, in the words of the Method page (one fixed rule per theme, no AI).
RULE_TEXT: dict[str, tuple[str, str]] = {
    "takeover": ("Servers one step from takeover", "An internet-facing server (cloud inventory) with remote login or a database port open to any address, "
                 "plus a flaw on the CISA KEV list or with EPSS above 50%, plus an operating system or runtime past end of support."),
    "exploited": ("Exploited flaws on internet-facing systems", "Open flaws on the CISA KEV list or with EPSS above 50%, on a system reachable from the "
                  "internet, with a fixed version published. Grouped by the update that fixes them."),
    "storage": ("Storage anyone can read", "Cloud posture findings that a storage account, bucket or container allows public read (Azure blob public "
                "access, S3 public bucket, GCS public bucket). Judged by access settings only."),
    "databases": ("Databases reachable from the internet", "Cloud posture findings for a database with a public endpoint or a firewall rule open to "
                  "the internet; a rule allowing every address makes the theme critical."),
    "iam": ("Too many people can change everything; keys never rotate", "Cloud posture findings for full-rights users, roles and identities, "
            "root or console accounts without MFA, and access keys older than 90 days."),
    "eol": ("Software past end of support", "Runtimes and database engines past their end-of-life date, network firmware past vendor support, and "
            "operating systems and runtimes found on computers and servers by the agent (bundled endoflife.date table)."),
    "laptops": ("Laptops a thief could read", "Workstations whose agent reports disk encryption off or no protection running."),
    "tls": ("Old encryption accepted", "Internet-scan findings for TLS 1.0 / 1.1, SSLv3 or weak ciphers, and cloud settings that allow plain HTTP or "
            "TLS below 1.2."),
    "email": ("Email domain can be spoofed", "Monitored domains with no SPF, SPF that allows every sender, or no DMARC or monitor-only DMARC."),
    "tools": ("Tools that open hidden doors", "Installed-software names on computers and servers that match a fixed list of tunnelling, scanning and "
              "remote-control tools. Matching by name only; never a verdict that something is malicious."),
}
THEME_MODULES = {"takeover": (CLOUD, VULNS), "exploited": (VULNS,), "storage": (CLOUD,), "databases": (CLOUD,), "iam": (CLOUD,),
                 "eol": (), "laptops": (ENDPOINTS,), "tls": (), "email": (EXTERNAL,), "tools": (ENDPOINTS,)}
DEFINITIONS = (
    ("Internet-facing", "Has a public address or name, and a network rule allows traffic to it from outside."),
    ("Known exploited", "On the US CISA Known Exploited Vulnerabilities (KEV) list: attackers have used it in real attacks."),
    ("EPSS", "The FIRST.org estimate of the chance a flaw is exploited in the next 30 days. Above 50% counts as very likely."),
    ("Fix-by date", "From a fixed rule: critical {critical} days, high {high}, medium {medium}, low {low}; known exploited flaws "
                    "{kev} days or the date CISA states."),
    ("Owner", "From resource tags (owner, team), resource groups, device groups, or the person an IT asset is assigned to in the console. "
              "\"Unassigned\" means none was found."),
    ("Risk score", "0 to 100, lower is better. Combines open security issues, known software flaws, alerts and the routes an attacker could use."),
)
SEVERITY_WORDS = (
    ("critical", "An attacker on the internet could reach data or take control without a password, or several serious problems meet on the same system."),
    ("high", "A serious weakness an attacker can use, but it needs one more step, such as a password or access to the network."),
    ("medium", "A missing standard setting that auditors check and that makes other attacks easier."),
)


# ----------------------------------------------------------------------------- counts
def _sev_counts(db: Session, on: list[str]) -> dict[str, int]:
    """Open findings of every area the organisation has: all, critical or high, and medium or low."""
    total = serious = 0
    tables = []
    if CLOUD in on:
        tables.append((Finding, Finding.status == "open"))
    if VULNS in on:
        tables.append((Vulnerability, Vulnerability.status == "open"))
    if EXTERNAL in on:
        tables += [(ExternalFinding, ExternalFinding.status == "open"), (ReputationFinding, ReputationFinding.status == "open")]
    for model, cond in tables:
        total += db.scalar(select(func.count()).select_from(model).where(cond)) or 0
        serious += db.scalar(select(func.count()).select_from(model).where(cond, model.severity.in_(("critical", "high")))) or 0
    return {"all": total, "serious": serious, "rest": total - serious}


def _internet_facing_serious(ctx: Ctx) -> int:
    n = 0
    if ctx.has(CLOUD):
        exposed = list(ctx.exposed)
        if exposed:
            n += ctx.db.scalar(select(func.count()).select_from(Finding).where(
                Finding.status == "open", Finding.severity.in_(("critical", "high")), Finding.asset_id.in_(exposed))) or 0
    if ctx.has(VULNS):
        n += ctx.db.scalar(select(func.count()).select_from(Vulnerability).where(
            Vulnerability.status == "open", Vulnerability.severity.in_(("critical", "high")),
            Vulnerability.internet_exposed.is_(True))) or 0
    if ctx.has(EXTERNAL):  # everything the internet scan finds is on an internet-facing system
        n += ctx.db.scalar(select(func.count()).select_from(ExternalFinding).where(
            ExternalFinding.status == "open", ExternalFinding.severity.in_(("critical", "high")))) or 0
    return n


def _movement_totals(ctx: Ctx) -> dict[str, int]:
    """Items fixed and found during the period, from their own timestamps."""
    fixed = new = 0
    s, e = ctx.start, ctx.now
    db = ctx.db
    if ctx.has(CLOUD):
        fixed += db.scalar(select(func.count()).select_from(Finding).where(
            Finding.status == "resolved", Finding.close_reason.is_(None), Finding.resolved_at >= s, Finding.resolved_at < e)) or 0
        new += db.scalar(select(func.count()).select_from(Finding).where(Finding.first_seen >= s, Finding.first_seen < e)) or 0
    if ctx.has(VULNS):
        fixed += db.scalar(select(func.count()).select_from(Vulnerability).where(
            Vulnerability.status == "resolved", Vulnerability.resolved_at >= s, Vulnerability.resolved_at < e)) or 0
        new += db.scalar(select(func.count()).select_from(Vulnerability).where(
            Vulnerability.first_seen >= s, Vulnerability.first_seen < e)) or 0
    if ctx.has(EXTERNAL):
        for m in (ExternalFinding, ReputationFinding):
            fixed += db.scalar(select(func.count()).select_from(m).where(m.status == "resolved", m.resolved_at >= s, m.resolved_at < e)) or 0
            new += db.scalar(select(func.count()).select_from(m).where(m.first_seen >= s, m.first_seen < e)) or 0
    return {"fixed": fixed, "new": new}


# ----------------------------------------------------------------------------- coverage
def _status(covered: int, total: int) -> tuple[str, str]:
    if total <= 0:
        return "none", "Nothing yet"
    if covered >= total:
        return "complete", "Complete"
    return "partial", f"{total - covered} missing"


def _depth(name: str, what: str, covered: int, total: int, label: str, status: tuple[str, str] | None = None) -> dict[str, Any]:
    st = status or _status(covered, total)
    pct = 100 if total <= 0 and st[0] == "complete" else (round(100 * covered / total) if total else 0)
    return {"name": name, "what": what, "covered": covered, "total": total, "label": label, "pct": min(100, pct),
            "status": st[0], "status_text": st[1]}


def _names(items: list[str], n: int = 4) -> str:
    return ", ".join(items[:n]) + (f" and {len(items) - n} more" if len(items) > n else "")


def _coverage(ctx: Ctx, ep: dict[str, Any] | None) -> dict[str, Any]:
    db = ctx.db
    boxes: dict[str, list[dict]] = {"Cloud": [], "Computers and servers": [], "Internet-facing": []}
    depth: list[dict] = []
    blind: list[str] = []
    last_scans: list[dict] = []
    if ctx.has(CLOUD):
        accts = dashboards.accounts(db)
        prov = Counter(a["provider"] for a in accts)
        cloud_assets = db.scalar(select(func.count()).select_from(Asset).where(
            Asset.removed_at.is_(None), Asset.source.not_in(NON_CLOUD_SOURCES))) or 0
        regions = db.scalar(select(func.count(func.distinct(Asset.region))).where(Asset.removed_at.is_(None), Asset.region.is_not(None))) or 0
        boxes["Cloud"] = [{"k": "Azure subscriptions", "v": prov.get("azure", 0)}, {"k": "AWS accounts", "v": prov.get("aws", 0)},
                          {"k": "Google Cloud projects", "v": prov.get("gcp", 0)}, {"k": "Regions in use", "v": regions},
                          {"k": "Cloud resources", "v": f"{cloud_assets:,}"}]
        depth.append(_depth("Cloud settings", "every resource's configuration", len(accts), len(accts),
                            f"{plural(len(accts), 'cloud account')} connected, read-only",
                            ("complete", "Complete") if accts else ("none", "Not connected")))
        last = db.scalar(select(func.max(Asset.last_seen)))  # the same source and time the theme pages cite
        last_scans.append({"name": "Cloud inventory", "when": short_day(last) if last else "never"})
    servers_no_agent: list[str] = []
    blind_ids: list[str] = []
    stale_devices: list[Device] = []
    cloud_assets = 0
    if ctx.has(ENDPOINTS) and ep is not None:
        conn = ep["connectivity"]
        managed = ep["managed"]
        missing = conn["inactive"] + conn["never"]
        reporting = managed - missing
        by_class = ep["by_class"]
        workstations = by_class.get("workstation", 0) + by_class.get("unknown", 0)
        servers = by_class.get("server", 0) + by_class.get("domain_controller", 0)
        boxes["Computers and servers"] = [{"k": "Laptops and desktops", "v": workstations}, {"k": "Servers with the agent", "v": servers}]
        depth.append(_depth("Software flaws on devices", "from the agent's software list", reporting, managed,
                            f"{reporting} of {plural(managed, 'device')} reported in the last {NOT_SEEN_DAYS} days",
                            _status(reporting, managed) if managed else ("none", "No devices")))
        if missing:
            stale_devices = [d for d in db.scalars(select(Device).where(Device.status == "active").order_by(Device.last_seen_at))
                             if device_svc.connectivity(d, ctx.now) in ("inactive", "never")]
            stale = [d.hostname for d in stale_devices]
            blind.append(f"{plural(missing, 'device')} {'has' if missing == 1 else 'have'} not reported for {NOT_SEEN_DAYS} days or more"
                         + (f", including {_names(stale, 3)}" if stale else "") + ".")
        vms = [a for a in ctx.assets.values() if a.type in themes.SERVER_TYPES] if ctx.has(CLOUD) else []
        if vms:
            blind_vms = [a for a in vms if a.id not in ctx.device_by_asset]
            servers_no_agent = [a.name for a in blind_vms]
            blind_ids = [a.id for a in blind_vms]
            boxes["Computers and servers"].append({"k": "Cloud VMs without the agent", "v": len(blind_vms)})
            depth.append(_depth("Cloud VMs", "software and settings inside", len(vms) - len(blind_vms), len(vms),
                                f"{len(vms) - len(blind_vms)} of {len(vms)} have the agent",
                                ("complete", "Complete") if not blind_vms else ("partial", f"{len(blind_vms)} blind")))
            if blind_vms:
                public = [a.name for a in blind_vms if a.id in ctx.exposed]
                blind.append(f"{plural(len(blind_vms), 'cloud VM')} {'has' if len(blind_vms) == 1 else 'have'} no agent, including "
                             f"{_names([a.name for a in blind_vms], 3)}"
                             + (f", which {'has' if len(public) == 1 else 'have'} public addresses ({_names(public, 3)})" if public else "") + ".")
    if ctx.has(ASSETS):
        nd = db.scalar(select(func.count()).select_from(NetworkDevice)) or 0
        if nd:
            answering = db.scalar(select(func.count()).select_from(NetworkDevice).where(NetworkDevice.snmp_version != "")) or 0
            silent = [(n.sys_name or n.hostname or n.ip) for n in db.scalars(select(NetworkDevice).where(NetworkDevice.snmp_version == ""))]
            boxes["Computers and servers"].append({"k": "Network devices", "v": nd})
            depth.append(_depth("Network devices", "SNMP inventory and firmware", answering, nd, f"{answering} of {nd} answer SNMP",
                                ("complete", "Complete") if answering == nd else ("partial", f"{nd - answering} partial")))
            if silent:
                blind.append(f"{plural(len(silent), 'network device')} {'does' if len(silent) == 1 else 'do'} not answer SNMP ({_names(silent, 3)}).")
    if ctx.has(EXTERNAL):
        verified = db.scalar(select(func.count()).select_from(ExternalTarget).where(
            ExternalTarget.kind == "domain", ExternalTarget.verified_at.is_not(None))) or 0
        hosts = db.scalar(select(func.count()).select_from(ExternalHost).where(ExternalHost.active.is_(True))) or 0
        ips = db.scalar(select(func.count(func.distinct(ExternalHost.ip))).where(ExternalHost.active.is_(True), ExternalHost.ip.is_not(None))) or 0
        boxes["Internet-facing"] = [{"k": "Domains monitored", "v": verified}, {"k": "Hosts found by the internet scan", "v": hosts},
                                    {"k": "Public IP addresses", "v": ips}]
        last = db.scalar(select(func.max(ExternalScan.finished_at)))
        depth.append(_depth("Internet scan", "ports, web, TLS, known flaws", hosts, hosts,
                            f"{plural(hosts, 'host')}, last scan {short_day(last)}" if last else "no scan has run yet",
                            ("complete", "Complete") if last else ("none", "Not run")))
        graded = db.scalar(select(func.count()).select_from(ReputationDomain).where(ReputationDomain.grade.is_not(None))) or 0
        depth.append(_depth("Email domain checks", "SPF, DKIM, DMARC, look-alikes", graded, verified, f"{graded} of {verified} domains graded",
                            _status(graded, verified) if verified else ("none", "No domains")))
        last_scans.append({"name": "Internet scan", "when": short_day(last) if last else "never"})
    if ctx.has(ENDPOINTS):
        last_ci = db.scalar(select(func.max(Device.last_checkin_at)))
        last_scans.append({"name": "Agent check-in", "when": short_day(last_ci) if last_ci else "never"})
    boxes = {k: v for k, v in boxes.items() if v}
    return {"boxes": [{"title": k, "rows": v} for k, v in boxes.items()], "depth": depth, "blind": blind, "last_scans": last_scans,
            "servers_no_agent": servers_no_agent, "blind_ids": blind_ids, "stale_devices": [d.id for d in stale_devices], "by_design": "Not checked by design: what people do in email or SaaS apps, and code before it is deployed.",
            "assets_checked": cloud_assets}


# ----------------------------------------------------------------------------- fix plan, changes, method
def _coverage_actions(ctx: Ctx, cov: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    if cov["blind_ids"]:
        n = len(cov["blind_ids"])
        owner = base.owner_summary([Item(ctx.owner_of_asset(ctx.assets[i]), None) for i in cov["blind_ids"] if i in ctx.assets])
        out.append({"when": "this_week", "text": f"Install the Sentrigis agent on {plural(n, 'cloud VM')} we cannot see into.",
                    "effort": "1 day", "owner": owner["name"], "theme": "Cov.", "severity": "medium", "weight": n})
    if cov["stale_devices"]:
        n = len(cov["stale_devices"])
        devs = [d for d in ctx.db.scalars(select(Device).where(Device.id.in_(cov["stale_devices"])))]
        owner = base.owner_summary([Item(ctx.owner_of_device(d), None) for d in devs])
        out.append({"when": "this_week", "text": f"Find the {plural(n, 'device')} not seen for {NOT_SEEN_DAYS}+ days, or mark them retired.",
                    "effort": "1 day", "owner": owner["name"], "theme": "Cov.", "severity": "medium", "weight": n})
    return out


def _fix_plan(themes_: list[dict], cov_actions: list[dict]) -> dict[str, Any]:
    steps = []
    for t in themes_:
        for s in t["plan"]:
            steps.append({"when": s["when"], "text": s["text"], "effort": s["effort"], "owner": s["owner"], "theme": t["id"],
                          "severity": t["severity"], "weight": t["affected"]["count"]})
    steps += cov_actions
    steps.sort(key=lambda s: (WHEN_ORDER.index(s["when"]), SEV_RANK.get(s["severity"], 9), -s["weight"], s["text"]))
    steps = steps[:MAX_PLAN_ITEMS]
    owners = Counter(s["owner"] for s in steps)
    bands = [{"when": w, "label": WHEN_LABEL[w], "count": sum(1 for s in steps if s["when"] == w)} for w in WHEN_ORDER]
    return {"steps": steps, "bands": [b for b in bands if b["count"]],
            "owners": [{"name": n, "count": c} for n, c in sorted(owners.items(), key=lambda kv: (kv[0] == base.UNASSIGNED, -kv[1], kv[0]))]}


def _oldest_open(ctx: Ctx, limit: int = 5) -> list[dict[str, Any]]:
    rows: list[tuple[datetime, str, base.Owner | None]] = []
    db = ctx.db
    serious = ("critical", "high")
    if ctx.has(CLOUD):
        for f in db.scalars(select(Finding).where(Finding.status == "open", Finding.severity.in_(serious)).order_by(Finding.first_seen).limit(limit)):
            rows.append((f.first_seen, f"{base.clip(f.title, 70)} on {f.asset.name}", ctx.owner_of_asset(f.asset)))
    if ctx.has(VULNS):
        for v in db.scalars(select(Vulnerability).where(Vulnerability.status == "open", Vulnerability.severity.in_(serious))
                            .order_by(Vulnerability.first_seen).limit(limit)):
            where = v.asset.name if v.asset else (db.get(Device, v.device_id).hostname if v.device_id and db.get(Device, v.device_id) else "a system")
            owner = ctx.owner_of_asset(v.asset) if v.asset else (ctx.owner_of_device(db.get(Device, v.device_id)) if v.device_id else None)
            rows.append((v.first_seen, f"{v.cve_id} ({v.package}) on {where}", owner))
    if ctx.has(EXTERNAL):
        for f in db.scalars(select(ExternalFinding).where(ExternalFinding.status == "open", ExternalFinding.severity.in_(serious))
                            .order_by(ExternalFinding.first_seen).limit(limit)):
            rows.append((f.first_seen, f"{base.clip(f.title, 70)} on {f.host}", None))
    rows.sort(key=lambda r: r[0])
    return [{"title": t, "days": (ctx.now - d).days, "since": base.day(d),
             "owner": o.name if o else base.UNASSIGNED, "owner_source": o.source if o else None} for d, t, o in rows[:limit]]


def _expired_accepted(ctx: Ctx, limit: int = 5) -> list[dict[str, Any]]:
    rows = ctx.db.scalars(select(RiskOverride).where(RiskOverride.kind == "accept", RiskOverride.end_reason == "expired",
                                                     RiskOverride.ended_at >= ctx.now - timedelta(days=90))
                          .order_by(RiskOverride.until.desc()).limit(limit))
    return [{"title": base.clip(r.title, 70), "scope": base.clip(r.scope_label, 50), "until": f"{r.until.day} {r.until:%b %Y}",
             "by": r.created_by} for r in rows]


def _changes_page(ctx: Ctx, themes_: list[dict], headline: dict, summary: dict) -> dict[str, Any]:
    tot = _movement_totals(ctx)
    score, delta = headline.get("score"), headline.get("delta")
    oldest = _oldest_open(ctx)
    if not ctx.comparison:
        title = "Not enough history yet to compare with the last report"
    else:
        lead = ("More fixed than found" if tot["fixed"] > tot["new"] else "More found than fixed" if tot["new"] > tot["fixed"]
                else "Fixed and found in balance")
        old = max((o["days"] for o in oldest), default=0)
        title = lead + (f", and the oldest critical or high item has been open {old} days" if old >= 30 else "")
    return {
        "title": title, "comparison_available": ctx.comparison, "compared_with": summary["period"]["compared_with"],
        "message": None if ctx.comparison else base.NO_BASELINE,
        "tiles": {"fixed": tot["fixed"], "new": tot["new"], "score": score,
                  "score_before": round(score - delta) if score is not None and delta is not None else None,
                  "overdue": (summary.get("overdue") or {}).get("total")},
        "themes": [{"id": t["id"], "severity": t["severity"], "short": t["short"], "last": t["since_last"]["last"],
                    "now": t["measure"]["count"], "unit": t["measure"]["noun"], "text": t["since_last"]["text"], "tone": t["since_last"]["tone"],
                    "state": t["since_last"]["state"]} for t in themes_],
        "oldest": oldest, "accepted_expired": _expired_accepted(ctx),
    }


def _method(ctx: Ctx, found_keys: set[str], ep_asof: datetime | None) -> dict[str, Any]:
    db = ctx.db
    sources = []
    if ctx.has(CLOUD):
        sources.append(("Cloud accounts (read-only)", "Resources, settings, network rules, roles", db.scalar(select(func.max(Asset.last_seen)))))
    if ctx.has(ENDPOINTS):
        sources.append(("Sentrigis agent", "Software, updates, encryption, protection", ep_asof))
    if ctx.has(EXTERNAL):
        sources.append(("Internet scan", "Open ports, web, TLS, versions", db.scalar(select(func.max(ExternalScan.finished_at)))))
        sources.append(("DNS records", "Email security, look-alike domains", db.scalar(select(func.max(ReputationDomain.last_run_at)))))
    if ctx.has(ASSETS):
        sources.append(("Network discovery", "Device inventory and firmware", db.scalar(select(func.max(NetworkDevice.last_seen)))))
    if ctx.has(VULNS):
        sources.append(("NVD, CISA KEV, FIRST EPSS, OSV", "Flaw details and exploitation",
                        db.scalar(select(func.min(VulnFeedStatus.last_success_at)).where(VulnFeedStatus.feed.in_(("nvd", "osv", "kev", "epss"))))))
    sla = vuln_sla.SLA_DAYS
    defs = [{"term": t, "text": x.format(critical=sla["critical"], high=sla["high"], medium=sla["medium"], low=sla["low"], kev=vuln_sla.KEV_DEFAULT_DAYS)}
            for t, x in DEFINITIONS]
    rules = []
    for key, (name, text) in RULE_TEXT.items():
        needs = THEME_MODULES.get(key, ())
        if all(m in ctx.on for m in needs):
            rules.append({"key": key, "name": name, "text": text, "found": key in found_keys})
    return {
        "severity": [{"level": k, "text": v} for k, v in SEVERITY_WORDS], "definitions": defs, "rules": rules,
        "sources": [{"name": n, "gives": g, "as_of": themes._asof(d)} for n, g, d in sources],
        "limits": ("Sentrigis observes and reports; it did not attack or change any system to produce this report. An item marked open was "
                   "open at the time shown. Assets listed as blind spots were not checked. It does not read the contents of storage, look for "
                   "secrets on disks, validate that a flaw can be exploited or scan for malware. Compliance figures are automated evidence, "
                   "not certification."),
        "how": ("Themes are built by fixed rules from the organisation's own data, the same way every time, without AI and without anyone "
                "editing the results. A finding can count toward more than one theme, so theme counts are not added together."),
    }


# ----------------------------------------------------------------------------- summary page
def _summary_page(themes_: list[dict], headline: dict, summary: dict, plan: dict, funnel: dict, cov: dict, ep: dict | None) -> dict[str, Any]:
    crit = [t for t in themes_ if t["severity"] == "critical"]
    lead = crit[:2] or themes_[:2]
    if lead:
        who = " and ".join(f"{t['affected']['count']} {t['affected']['noun']}" for t in lead)
        single = len(lead) == 1 and lead[0]["affected"]["count"] == 1
        title = f"{who} {'needs' if single else 'need'} action {'this week' if crit else 'soon'}"
    else:
        title = "No theme needs urgent action this period"
    ch = summary["changes"]
    reason = " ".join(ch["improved"][:1] + ch["worse"][:1]) if ch["comparison_available"] else ""
    level = headline.get("level")
    if level and crit:
        reason += (" " if reason else "") + f"The score is rated {level} (lower is better) because of {plural(len(crit), 'critical theme')}: " \
                                              + "; ".join(t["short"].lower() for t in crit[:3]) + "."
    elif level:
        reason += (" " if reason else "") + f"The score is rated {level} (lower is better)."
    tiles: list[dict] = []
    top = [t for t in themes_ if t["key"] != "exploited"][:3]
    short = funnel.get("shortlist")
    pick = top[:1] + ([{"shortlist": True}] if short else []) + top[1:3]
    for p in pick[:3]:
        if p.get("shortlist"):
            tiles.append({"n": f"{short:,}", "label": "flaws that matter now", "sub": f"Out of {funnel['all']:,} findings: known exploited, internet-facing, fix ready",
                          "tone": None})
        else:
            tiles.append({"n": p["affected"]["count"], "label": p["short"], "sub": base.clip(p["summary"], 100),
                          "tone": "bad" if p["severity"] == "critical" else None})
    if ep is not None and ep["managed"]:
        miss = ep["connectivity"]["inactive"] + ep["connectivity"]["never"]
        tiles.append({"n": f"{round(100 * (ep['managed'] - miss) / ep['managed'])}%", "label": "of devices reporting",
                      "sub": f"{miss} of {ep['managed']} not seen for {NOT_SEEN_DAYS}+ days: unknown, not safe" if miss else "Every device reported recently",
                      "tone": None})
    elif cov["assets_checked"]:
        tiles.append({"n": f"{cov['assets_checked']:,}", "label": "cloud resource checked" if cov["assets_checked"] == 1 else "cloud resources checked", "sub": "Read-only, from the connected accounts", "tone": None})
    soon = [s for s in plan["steps"] if s["when"] in ("today", "this_week")][:3]
    week = " · ".join(f"{s['text'].rstrip('.')} ({s['owner']})" for s in soon)
    return {"title": title, "reason": reason, "tiles": tiles[:4],
            "story": [{"id": t["id"], "severity": t["severity"], "title": t["title"], "text": t["summary"]} for t in themes_[:4]],
            "more": max(0, len(themes_) - 4), "this_week": week}


def _estimate_pages(themes_: list[dict], plan: dict) -> tuple[list[dict[str, Any]], int]:
    """Section list with page ranges for the console (the PDF shows exact numbers itself)."""
    plan_pages = max(1, math.ceil(len(plan["steps"]) / ACTIONS_PER_PAGE))
    sev = Counter(t["severity"] for t in themes_)
    secs = [{"title": "Cover", "note": "", "pages": 1},
            {"title": "Executive summary", "note": "risk score, four headline numbers, the story in plain words", "pages": 1},
            {"title": "What Sentrigis can see", "note": "inventory, how deep each area is checked, blind spots", "pages": 1},
            {"title": "Findings at a glance", "note": f"{len(themes_)} theme{'s' if len(themes_) != 1 else ''} by severity, from all findings to the shortlist", "pages": 1}]
    if themes_:
        secs.append({"title": "One page per theme", "note": "", "pages": len(themes_), "severity": dict(sev)})
    secs += [{"title": "Fix plan", "note": "every action across themes, by urgency and owner", "pages": plan_pages},
             {"title": "Since the last report", "note": "what was fixed, what is new, what is getting old", "pages": 1},
             {"title": "Method, sources and limits", "note": "", "pages": 1}]
    at = 1
    for s in secs:
        s["from"], s["to"] = at, at + s["pages"] - 1
        at += s["pages"]
    return secs, at - 1


# ----------------------------------------------------------------------------- entry point
def build(db: Session, period: str = "monthly", now: datetime | None = None) -> dict[str, Any]:
    """The Full report of the session's organisation for `period` (daily|weekly|monthly|quarterly)."""
    now = now or utcnow()
    summary = summary_data.build(db, period, now)  # also writes today's snapshot
    days = summary["period"]["days"]
    w = summary_data._make_window(days, now)
    on = summary["modules"]
    ctx = Ctx(db, now, on, w.start, dashboards.baseline(db, w))
    ep = dashboards.endpoint_stats(db) if ENDPOINTS in on else None
    found = base.run_all(ctx)
    cov = _coverage(ctx, ep)
    counts = _sev_counts(db, on)
    facing = _internet_facing_serious(ctx)
    shortlist = None
    ex = next((t for t in found if t["key"] == "exploited"), None)
    if ex is not None:
        shortlist = int(str(ex["numbers"][0]["value"]).replace(",", ""))
    elif ctx.has(VULNS):
        shortlist = 0
    funnel = {"all": counts["all"], "serious": counts["serious"], "rest": counts["rest"], "internet_facing": facing,
              "not_reachable": max(0, counts["serious"] - facing), "shortlist": shortlist}
    plan = _fix_plan(found, _coverage_actions(ctx, cov))
    org = db.get(Organization, tenancy.require_org(db))
    headline = summary["headline"]
    r: dict[str, Any] = {
        "version": "full", "organization": summary["organization"], "brand": summary["brand"], "generated_at": now, "modules": on,
        "period": summary["period"], "headline": headline,
        "report_id": f"SG-ER-{now:%Y-%m-%d}-{(org.id if org else 'org')[:4].upper()}",
        "data_as_of": f"{now.day} {now:%b %Y, %H:%M} UTC", "prepared_for": "Management and the security team",
        "themes": found, "funnel": funnel, "coverage": cov, "plan": plan,
        "summary_page": _summary_page(found, headline, summary, plan, funnel, cov, ep),
        "changes_page": _changes_page(ctx, found, headline, summary),
        "method": _method(ctx, {t["key"] for t in found}, db.scalar(select(func.max(Device.last_checkin_at)))),
        "overdue": summary.get("overdue"),
    }
    r["sections"], r["pages_estimate"] = _estimate_pages(found, plan)
    r["severity_count"] = dict(Counter(t["severity"] for t in found))
    return r

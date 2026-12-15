"""The compliance report of the session's organisation (docs/COMPLIANCE.md#pdf-report).

Same engine as the Full executive report (reports/render.py, the page shell, fonts, owner and "since the last
report" rules of reports/base.py). Everything is read from what the compliance module already evaluates
(compliance/service.py posture), the daily compliance snapshots, the organisation's risk acceptances and the
fixed fix-by rules (services/vuln_sla.py). Nothing here is AI and nothing is invented: when no earlier snapshot
exists the report says "first report", when an item holds no first-seen date it says it is not dated.

Failed controls are grouped by the theme of the executive report when one of their failed checks maps to it
(storage anyone can read, databases reachable from the internet, ...), otherwise by the framework's own control
family. The Fix plan has one step per failed check (several controls and several frameworks often fail on the same
check) in order of urgency.
"""
from __future__ import annotations

from collections import Counter
from datetime import date, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import modules, tenancy
from ..compliance import catalog, checks, service
from ..compliance.models import ComplianceSnapshot
from ..directory.models import DirectorySource
from ..executive.data import PERIODS
from ..models import Asset, Device, Organization, RiskOverride, ScanRun, VulnFeedStatus, utcnow
from ..services import dashboards, vuln_sla
from . import base, themes
from .base import SEV_RANK, UNASSIGNED, Ctx, Item, clip, day, plural

KIND_LABEL = "Compliance report"
SNAPSHOT_TOLERANCE_DAYS = 2  # same tolerance as the dashboard snapshots
NAMES_SHOWN = 6  # affected systems named per control; the rest is "and N more"
CHECKS_SHOWN = 3  # failed checks explained per control
EVIDENCE_TITLES = 2  # check titles named in a control's evidence row
MAX_PLAN_STEPS = 60
EXCEPTION_DAYS = 90  # expired acceptances are listed for this long after they ended
THEME_ORDER = ("takeover", "exploited", "storage", "databases", "iam", "eol", "laptops", "tls", "email", "tools")

# Which executive-report theme a failed check belongs to (the rule lists live in reports/themes.py).
_THEME_OF_CHECK: dict[str, str] = {
    **{f"cloud:{r}": "storage" for r in themes.PUBLIC_STORAGE_RULES},
    **{f"cloud:{r}": "databases" for r in themes.DB_PUBLIC},
    **{f"cloud:{r}": "iam" for r in (*themes.ADMIN_RULES, *themes.KEY_RULES)},
    **{f"cloud:{r}": "eol" for r in (*themes.EOL_RULES, themes.NET_EOS_RULE)},
    **{f"cloud:{r}": "tls" for r in themes.TLS_CLOUD},
    "vuln:kev": "exploited", "endpoint:disk_encryption": "laptops", "endpoint:antivirus": "laptops",
}
# What one failing unit of a check is called, per kind of check (one unit per kind, never mixed in a sentence).
_UNIT = {"cloud": ("resource", "resources"), "endpoint": ("device", "devices"), "vuln": ("system", "systems"),
         "directory": ("item", "items"), "inventory": ("source", "sources")}
_RESULT_WORD = {"pass": "Pass", "fail": "Failed", "no_data": "No data", "out_of_scope": "Not in this report's scope"}
STATUS_WORD = {"pass": "Passed automatically", "partial": "Passed, also needs a document from you", "fail": "Failed",
               "no_data": "Not tested (no data)", "manual": "Manual evidence only"}
STATUS_TONE = {"pass": "good", "partial": "good", "fail": "bad", "no_data": None, "manual": None}


def theme_of_check(check_id: str) -> str | None:
    return _THEME_OF_CHECK.get(check_id)


# ----------------------------------------------------------------------------- sources and "as of" dates
def _sources(db: Session) -> dict[str, dict[str, Any]]:
    """Where each kind of evidence comes from and when it was last refreshed."""
    cloud = db.scalar(select(func.max(Asset.last_seen)))
    scan = db.scalar(select(func.max(ScanRun.finished_at)).where(ScanRun.status == "succeeded"))
    agent = db.scalar(select(func.max(Device.last_checkin_at)))
    feeds = db.scalar(select(func.min(VulnFeedStatus.last_success_at)).where(VulnFeedStatus.feed.in_(("nvd", "osv", "kev", "epss"))))
    directory = db.scalar(select(func.max(DirectorySource.last_success_at)).where(DirectorySource.enabled.is_(True)))
    return {
        "cloud": {"name": "Cloud inventory (read-only)", "gives": "Cloud resources and the posture rules that failed on them", "as_of": cloud},
        "endpoint": {"name": "Sentrigis agent", "gives": "Settings reported by each computer and server (encryption, firewall, updates)", "as_of": agent},
        "vuln": {"name": "Software flaw data", "gives": "Installed software against NVD, OSV, CISA KEV and EPSS", "as_of": feeds},
        "directory": {"name": "Directory sync", "gives": "Accounts and devices from Active Directory, Entra ID or Google", "as_of": directory},
        "scan": {"name": "Cloud scan log", "gives": "When the cloud accounts were last scanned successfully", "as_of": scan},
    }


def _source_key(check_id: str) -> str:
    kind, _, rest = check_id.partition(":")
    if kind == "inventory":
        return "scan" if rest == "cloud_scan" else "directory"
    return kind


def _when(d: datetime | None) -> str:
    return f"{d.day} {d:%b %Y %H:%M} UTC" if d else "no data yet"


# ----------------------------------------------------------------------------- wording
def why_failed(ch: dict[str, Any]) -> str:
    """One plain sentence for one failed check. Counts of zero are never printed."""
    n, total, kind = int(ch["failing"] or 0), ch["total"], ch["kind"]
    title = clip(ch["title"], 90)
    if kind == "inventory":
        return f"Check \"{title}\" failed: {ch['detail']}." if ch["detail"] else f"Check \"{title}\" failed."
    one, many = _UNIT[kind]
    if kind == "cloud":  # the title names the problem itself: say it was found, not that the check failed
        if total and total >= n > 0:
            return f"Found: \"{title}\" on {n:,} of {total:,} {one if total == 1 else many}."
        return f"Found: \"{title}\" on {plural(n, one, many)}."
    if kind == "vuln":
        return f"Check \"{title}\" failed: {plural(n, 'open vulnerability', 'open vulnerabilities')} found."
    if total and total >= n > 0:
        return f"Check \"{title}\" failed on {n:,} of {total:,} {one if total == 1 else many}."
    return f"Check \"{title}\" failed on {plural(n, one, many)}."


def _sentence_list(parts: list[str]) -> str:
    return " ".join(parts)


def _system_name(kind: str, it: dict[str, Any]) -> str:
    """The name of the affected system: for a software flaw, where it sits rather than the flaw's own name."""
    return (it.get("detail") or it.get("label") or "") if kind == "vuln" else (it.get("label") or "")


# ----------------------------------------------------------------------------- one failed control
def _owner_of(ctx: Ctx, it: dict[str, Any], devices: dict[str, Device]) -> base.Owner | None:
    if it.get("asset_id"):
        o = ctx.owner_of_asset(ctx.assets.get(it["asset_id"]))
        if o:
            return o
    dev_id = it.get("device_id")
    if dev_id:
        dev = devices.get(dev_id)
        if dev is None:
            dev = devices[dev_id] = ctx.db.get(Device, dev_id)
        return ctx.owner_of_device(dev)
    return None


def _due(it: dict[str, Any], now: datetime) -> dict[str, Any] | None:
    since = it.get("since")
    if not isinstance(since, datetime):
        return None
    if it.get("fix_days"):  # a device setting: its own deadline, counted from when Sentrigis first recorded the failure
        days = float(it["fix_days"])
        return vuln_sla.due_after(since, days, f"{days:g} days (device setting)", now=now)
    sev = it.get("severity")
    if sev not in SEV_RANK:
        return None
    return vuln_sla.fix_due(since, sev, kev=bool(it.get("kev")), now=now)


def _fix_by(items: list[dict[str, Any]], now: datetime) -> dict[str, Any]:
    dues = [d for d in (_due(it, now) for it in items) if d]
    if not dues:
        waiting = any(it.get("fix_days") for it in items)
        sub = ("the start of the failure is not recorded yet; the clock starts at the next device check-in" if waiting
               else "no fix-by rule for this check yet")
        return {"date": None, "label": "Not dated", "sub": sub, "overdue_days": None, "tone": None}
    first = min(dues, key=lambda d: d["due_at"])
    od = first["overdue_days"]
    sub = first["basis"] + (f", oldest of {len(dues)}" if len(dues) > 1 else "")
    return {"date": first["due_at"].date().isoformat(), "label": day(first["due_at"]), "sub": sub, "overdue_days": od,
            "tone": "bad" if od else None,
            "state": f"{od} day{'' if od == 1 else 's'} overdue" if od else f"{first['days_left']} day{'' if first['days_left'] == 1 else 's'} left"}


def _movement(failing: list[dict[str, Any]], items: list[dict[str, Any]], start: datetime, has_baseline: bool, listed_all: bool) -> dict[str, Any]:
    """New against the period start, from each item's own first-seen date (needs an earlier snapshot to compare with)."""
    if not has_baseline:
        return {"state": "no_baseline", "text": base.NO_BASELINE, "tone": None, "new": None}
    if any(ch["kind"] in ("endpoint", "inventory") for ch in failing) or any("since" not in it for it in items):
        return {"state": "untracked", "text": "Not tracked for this control yet", "tone": None, "new": None}
    new = sum(1 for it in items if isinstance(it.get("since"), datetime) and it["since"] >= start)
    suffix = "" if listed_all else " (among the first items listed)"
    if new:
        return {"state": "tracked", "text": f"+{new} new{suffix}", "tone": "bad", "new": new}
    return {"state": "tracked", "text": f"none new{suffix}", "tone": None, "new": 0}


def _failed_control(ctx: Ctx, fw: catalog.Framework, group_title: str, c: dict[str, Any], now: datetime, has_baseline: bool,
                    devices: dict[str, Device]) -> dict[str, Any]:
    failing = [ch for ch in c["checks"] if ch["status"] == "fail"]
    items: list[dict[str, Any]] = []
    for ch in failing:
        for it in ch["items"]:
            items.append({**it, "_kind": ch["kind"]})
    names: list[str] = []
    for it in items:
        nm = _system_name(it["_kind"], it)
        if nm and nm not in names:
            names.append(nm)
    biggest = max((int(ch["failing"] or 0) for ch in failing), default=0)
    n = max(len(names), biggest)
    kinds = {ch["kind"] for ch in failing}
    one, many = _UNIT[next(iter(kinds))] if len(kinds) == 1 else ("system", "systems")
    owner = base.owner_summary([Item(_owner_of(ctx, it, devices), it.get("since") if isinstance(it.get("since"), datetime) else None) for it in items])
    sevs = [it["severity"] for it in items if it.get("severity") in SEV_RANK]
    severity = min(sevs, key=lambda s: SEV_RANK[s]) if sevs else None
    shown = names[:NAMES_SHOWN]
    why = _sentence_list([why_failed(ch) for ch in failing[:CHECKS_SHOWN]])
    if len(failing) > CHECKS_SHOWN:
        why += f" {len(failing) - CHECKS_SHOWN} more {'check' if len(failing) - CHECKS_SHOWN == 1 else 'checks'} also failed."
    theme_key = next((theme_of_check(ch["id"]) for ch in failing if theme_of_check(ch["id"])), None)
    all_listed = all(len(ch["items"]) >= int(ch["failing"] or 0) for ch in failing)
    return {
        "framework": fw.short_name, "id": c["id"], "title": clip(c["title"], 120), "family": group_title, "theme": theme_key,
        "why": why, "severity": severity,
        "systems": {"count": n, "unit": one if n == 1 else many, "names": shown, "more": max(0, n - len(shown))},
        "owner": owner, "owner_note": None if all_listed or owner["name"] == UNASSIGNED else "top items",
        "fix_by": _fix_by(items, now), "since_last": _movement(failing, items, ctx.start, has_baseline, all_listed),
        "check_ids": [ch["id"] for ch in failing],
    }


# ----------------------------------------------------------------------------- one framework
def _baseline(db: Session, fw: catalog.Framework, scope: checks.Scope, today: date, days: int) -> ComplianceSnapshot | None:
    ref = today - timedelta(days=days)
    return db.scalar(select(ComplianceSnapshot).where(
        ComplianceSnapshot.framework == fw.id, ComplianceSnapshot.scope == scope.key, ComplianceSnapshot.day <= ref,
        ComplianceSnapshot.day >= ref - timedelta(days=SNAPSHOT_TOLERANCE_DAYS)).order_by(ComplianceSnapshot.day.desc()).limit(1))


def _trend(db: Session, fw: catalog.Framework, scope: checks.Scope, summary: dict[str, Any], today: date, days: int, compare: str) -> dict[str, Any]:
    """Score now against the snapshot one period earlier. Never invents an earlier score."""
    snap = _baseline(db, fw, scope, today, days)
    out: dict[str, Any] = {"state": "first", "score_before": None, "delta": None, "direction": None, "fail_before": None,
                           "text": "First report for this framework: there is no earlier score to compare with.", "since": None}
    if snap is None:
        return out
    before = (snap.summary or {}).get("score")
    if snap.mapping_version != fw.mapping_version:
        return {**out, "state": "mapping_changed", "since": day(datetime.combine(snap.day, datetime.min.time())),
                "text": "The control mapping was updated since the last snapshot, so the earlier score is not comparable."}
    if before is None or summary["score"] is None:
        return {**out, "state": "no_score", "text": "No score could be worked out for one of the two dates.",
                "since": day(datetime.combine(snap.day, datetime.min.time()))}
    delta = round(summary["score"] - before, 1)
    direction = "same" if delta == 0 else ("better" if delta > 0 else "worse")
    when = day(datetime.combine(snap.day, datetime.min.time()))
    if direction == "same":
        text = f"Unchanged from {compare} ({before:g}% on {when})."
    else:
        text = f"{abs(delta):g} points {'better' if direction == 'better' else 'worse'} than {compare} ({before:g}% on {when})."
    return {"state": "compared", "score_before": before, "delta": delta, "direction": direction,
            "fail_before": (snap.summary or {}).get("fail"), "text": text, "since": when}


def _spark(db: Session, fw: catalog.Framework, scope: checks.Scope) -> dict[str, Any] | None:
    """The score over the last 90 days as an SVG polyline (needs two real points)."""
    pts = [p for p in service.trend(db, fw.id, scope, 90) if p["score"] is not None and p["mapping_version"] == fw.mapping_version]
    if len(pts) < 2:
        return None
    w, h = 150.0, 34.0
    lo, hi = min(p["score"] for p in pts), max(p["score"] for p in pts)
    span = max(hi - lo, 5.0)
    line = " ".join(f"{w * i / (len(pts) - 1):.1f},{h - (p['score'] - lo) / span * (h - 4) - 2:.1f}" for i, p in enumerate(pts))
    return {"line": line, "w": int(w), "h": int(h), "from": pts[0]["day"], "to": pts[-1]["day"], "n": len(pts)}


def _result_text(ch: dict[str, Any]) -> str:
    """The result of one check in words that read right: cloud rule titles name the problem ("S3 bucket is publicly accessible"),
    so for them Pass / Fail would read backwards; every other check title is already a positive statement."""
    n, total, cond = int(ch["failing"] or 0), ch["total"], ch["kind"] == "cloud"
    if ch["status"] == "pass":
        word = "Not found" if cond else "Pass"
        return f"{word} ({total:,} checked)" if total else word
    if ch["status"] == "fail":
        of = f" of {total:,}" if total and total >= n and ch["kind"] in ("cloud", "endpoint") else ""
        return f"Found on {n:,}{of}" if cond else f"Failed ({n:,}{of})" if ch["kind"] != "inventory" else "Failed"
    if ch["status"] == "no_data":
        return "No data" + (f": {ch['detail']}" if ch["detail"] else "")
    return "Not in this report's scope"


def _evidence(p: dict[str, Any], src: dict[str, dict[str, Any]], register: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Compact evidence of one framework: a row per control with a result, a one-line list of controls with no data, the manual
    ones by ID. Checks are added to `register`, which the report prints once for all frameworks."""
    rows, untested, manual = [], [], []
    for g in p["groups"]:
        for c in g["controls"]:
            if not c["checks"]:
                manual.append(c["id"])
                continue
            for ch in c["checks"]:
                reg = register.setdefault(ch["id"], {"id": ch["id"], "title": clip(ch["title"], 100), "result": _result_text(ch), "status": ch["status"],
                                                     "source": src[_source_key(ch["id"])]["name"], "used_by": 0})
                reg["used_by"] += 1
            if c["status"] == "no_data":
                untested.append({"id": c["id"], "title": clip(c["title"], 90)})
                continue
            tally = Counter(ch["status"] for ch in c["checks"])
            titles = [clip(ch["title"], 60) for ch in c["checks"][:EVIDENCE_TITLES]]
            rows.append({"id": c["id"], "title": clip(c["title"], 80), "status": c["status"], "status_word": STATUS_WORD[c["status"]],
                         "tone": STATUS_TONE[c["status"]], "coverage": c["coverage"], "checks": len(c["checks"]),
                         "tally": {"fail": tally["fail"], "no_data": tally["no_data"] + tally["out_of_scope"]},
                         "titles": titles, "more": len(c["checks"]) - len(titles)})
    return {"controls": rows, "untested": untested, "manual": manual}


# ----------------------------------------------------------------------------- exceptions
def _exceptions(db: Session, now: datetime) -> dict[str, Any]:
    today = now.date()
    rows = db.scalars(select(RiskOverride).where(
        (RiskOverride.ended_at.is_(None)) | ((RiskOverride.end_reason == "expired") & (RiskOverride.ended_at >= now - timedelta(days=EXCEPTION_DAYS))))
        .order_by(RiskOverride.until))
    out = []
    for r in rows:
        expired = r.ended_at is not None or r.until < today
        if r.ended_at is not None and r.end_reason != "expired":
            continue
        left = (r.until - today).days
        what = "Accepted" if r.kind == "accept" else f"Rated {r.new_severity or 'differently'}" + (f" (was {r.from_severity})" if r.from_severity else "")
        out.append({"title": clip(r.title, 80), "scope": clip(r.scope_label, 60), "what": what, "reason": clip(r.reason, 160), "by": r.created_by,
                    "set_on": day(r.created_at), "until": f"{r.until.day} {r.until:%b %Y}", "expired": expired,
                    "state": "Expired" if expired else (f"{left} day{'' if left == 1 else 's'} left" if left >= 0 else "Expired"),
                    "tone": "bad" if expired else ("warn" if left <= 14 else None)})
    out.sort(key=lambda e: (not e["expired"], e["until"]))
    return {"items": out, "expired": sum(1 for e in out if e["expired"]),
            "note": "Every acceptance has an end date. Acceptances exist for internet-scan findings and software flaws; "
                    "they are not specific to one framework."}


# ----------------------------------------------------------------------------- fix plan
def _bucket(f: dict[str, Any], now: datetime) -> int:
    if f["overdue_days"]:
        return 0
    if f["date"] is None:
        return 3
    left = (date.fromisoformat(f["date"]) - now.date()).days
    return 1 if left <= 14 else 2


BAND_LABEL = ("Overdue", "Due within 14 days", "Due later", "No fix-by date held")


def _plan(state: dict[str, dict[str, Any]], now: datetime) -> dict[str, Any]:
    steps = []
    for cid, st in state.items():
        fb = _fix_by(st["items"], now)
        names = []
        for it in st["items"]:
            nm = _system_name(st["kind"], it)
            if nm and nm not in names:
                names.append(nm)
        n = max(len(names), st["failing"])
        one, many = _UNIT[st["kind"]]
        controls = sorted(st["controls"])
        steps.append({"check_id": cid, "text": f"Fix: {clip(st['title'], 100)}", "systems": f"{n:,} {one if n == 1 else many}",
                      "names": names[:3], "more": max(0, n - 3), "owner": st["owner"], "fix_by": fb, "band": _bucket(fb, now),
                      "controls": [ctl if ctl.startswith(fw) else f"{fw} {ctl}" for fw, ctl in controls[:6]], "controls_more": max(0, len(controls) - 6),
                      "controls_count": len(controls)})
    steps.sort(key=lambda s: (s["band"], -(s["fix_by"]["overdue_days"] or 0), s["fix_by"]["date"] or "9999", -s["controls_count"], s["text"]))
    steps = steps[:MAX_PLAN_STEPS]
    bands = [{"label": BAND_LABEL[b], "band": b, "count": sum(1 for s in steps if s["band"] == b)} for b in range(4)]
    return {"steps": steps, "bands": [b for b in bands if b["count"]]}


# ----------------------------------------------------------------------------- method
DEFINITIONS = (
    ("Passed automatically", "Every automated check mapped to the control passes and the mapping covers the whole control. Only some CIS controls are covered that fully; for the other frameworks the checks cover part of a control, so none counts here."),
    ("Passed, also needs a document from you", "Nothing fails, but the automated checks cover only part of the control, or some checks have no data. The rest needs a policy, record or other evidence from people. It counts as passed in the score."),
    ("Failed", "At least one mapped check fails in the scope of this report."),
    ("Not tested (no data)", "Checks are mapped, but nothing in scope could be evaluated, for example AWS rules in an organisation without an AWS account."),
    ("Manual evidence only", "No automated check is mapped to this control. Sentrigis does not assess it."),
    ("Score", "Controls without failing evidence (passed automatically, plus passed but also needing a document) divided by the controls assessed automatically. Not an audit result."),
    ("Fix-by date", "Set by a fixed rule from the date Sentrigis first saw the problem. Cloud findings and software flaws by severity: critical {critical} days, high {high}, medium {medium}, low {low}; known exploited flaws {kev} days or the date CISA states. Device settings: disk encryption off {disk} days, host firewall off {firewall}, screen lock off {screen}, antivirus signatures out of date {av}. For device settings the clock starts when Sentrigis first recorded the failure, which can be later than when it began. Where several items fail one control, the date shown is the oldest item's. Checks with no rule yet show \"Not dated\"."),
    ("Owner", "From resource tags (owner, team), resource groups, device groups, or the person an IT asset is assigned to. \"Unassigned\" means none was found."),
)


def _method(fws: list[catalog.Framework], src: dict[str, dict[str, Any]], used: set[str], disclaimer: str) -> dict[str, Any]:
    sla = vuln_sla.SLA_DAYS
    dev = {k: f"{vuln_sla.device_fix_days(c):g}" for k, c in (("disk", "disk_encryption_off"), ("firewall", "firewall_off"),
                                                              ("screen", "screen_lock_off"), ("av", "av_signatures_outdated"))}
    defs = [{"term": t, "text": x.format(critical=sla["critical"], high=sla["high"], medium=sla["medium"], low=sla["low"], kev=vuln_sla.KEV_DEFAULT_DAYS, **dev)}
            for t, x in DEFINITIONS]
    return {
        "how": ("Each framework file maps a control to the checks Sentrigis already runs. The report evaluates those checks once, in the scope shown "
                "on the cover, and works out each control's status from them, the same way every time, without AI and without anyone editing the "
                "results. Control titles are short paraphrases written for Sentrigis, not the publisher's text."),
        "definitions": defs,
        "frameworks": [{"name": fw.name, "version": fw.version, "mapping_version": fw.mapping_version, "publisher": fw.publisher, "notice": fw.notice}
                       for fw in fws],
        "limits": ("This report is automated evidence to support an assessment. It is not a certification, an audit opinion or a statement that "
                   "the organisation complies. Controls marked manual are not assessed. Sentrigis observes and reports; it did not attack or change any "
                   "system to produce this report. Evidence is as of the dates shown. " + disclaimer),
    }


# ----------------------------------------------------------------------------- entry point
def _scope_text(db: Session, scope: checks.Scope) -> str:
    if scope.account:
        acc = next((a for a in dashboards.accounts(db) if a["id"] == scope.account), None)
        return f"Cloud account {acc['name']} ({acc['provider'].upper()})" if acc else f"Cloud account {scope.account}"
    if scope.device_group:
        return f"Device group {scope.device_group}"
    return "Whole organisation"


def _group_failed(controls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Themed groups first (in the executive report's order), then the framework's own control families."""
    by_theme: dict[str, list] = {}
    by_family: dict[str, list] = {}
    for c in controls:
        (by_theme.setdefault(c["theme"], []) if c["theme"] else by_family.setdefault(c["family"], [])).append(c)
    out = []
    for key in THEME_ORDER:
        if key in by_theme:
            out.append({"kind": "theme", "key": key, "title": _theme_title(key), "controls": by_theme[key]})
    for fam, cs in by_family.items():
        out.append({"kind": "family", "key": fam, "title": fam, "controls": cs})
    return out


def _theme_title(key: str) -> str:
    from . import build as full_build  # RULE_TEXT holds the one-line plain name of each theme

    return full_build.RULE_TEXT[key][0]


def build(db: Session, framework_ids: list[str], scope: checks.Scope | None = None, *, name: str = "", period: str = "monthly",
          now: datetime | None = None) -> dict[str, Any]:
    """The report of the session's organisation for these frameworks and scope, compared with one `period` earlier."""
    scope = scope or checks.Scope()
    now = now or utcnow()
    days, compare = PERIODS.get(period, PERIODS["monthly"])
    fws = [fw for fid in dict.fromkeys(framework_ids) if (fw := catalog.get(fid)) is not None]
    results = service.evaluate_frameworks(db, fws, scope, now)
    postures = [service.posture(db, fw, scope, results, now) for fw in fws]
    org = db.get(Organization, tenancy.require_org(db))
    on = modules.enabled_modules(org)
    start = now - timedelta(days=days)
    ctx = Ctx(db, now, on, start, None)
    src = _sources(db)
    devices: dict[str, Device] = {}
    plan_state: dict[str, dict[str, Any]] = {}
    out_fw: list[dict[str, Any]] = []
    used: set[str] = set()
    register: dict[str, dict[str, Any]] = {}
    for fw, p in zip(fws, postures, strict=True):
        summary = p["summary"]
        trend = _trend(db, fw, scope, summary, now.date(), days, compare)
        has_base = trend["state"] in ("compared", "no_score")
        failed = []
        for g in p["groups"]:
            for c in g["controls"]:
                if c["status"] == "fail":
                    failed.append(_failed_control(ctx, fw, g["title"], c, now, has_base, devices))
                for ch in c["checks"]:
                    used.add(_source_key(ch["id"]))
                    if c["status"] == "fail" and ch["status"] == "fail":
                        st = plan_state.setdefault(ch["id"], {"title": ch["title"], "kind": ch["kind"], "items": [], "failing": 0, "controls": set(),
                                                              "owners": []})
                        st["failing"] = max(st["failing"], int(ch["failing"] or 0))
                        st["controls"].add((fw.short_name, c["id"]))
                        have = {(i.get("label"), i.get("detail")) for i in st["items"]}
                        for it in ch["items"]:
                            if (it.get("label"), it.get("detail")) not in have:
                                st["items"].append(it)
                                st["owners"].append(Item(_owner_of(ctx, it, devices), it.get("since") if isinstance(it.get("since"), datetime) else None))
        sev_order = {s: i for i, s in enumerate(SEV_RANK)}
        failed.sort(key=lambda c: (sev_order.get(c["severity"], 9), c["fix_by"]["date"] or "9999", c["id"]))
        out_fw.append({
            "id": fw.id, "name": fw.name, "short_name": fw.short_name, "version": fw.version, "mapping_version": fw.mapping_version,
            "publisher": fw.publisher, "summary": summary, "trend": trend, "spark": _spark(db, fw, scope),
            "counts": {"pass": summary["pass"], "partial": summary["partial"], "fail": summary["fail"], "no_data": summary["no_data"],
                       "manual": summary["manual"], "total": summary["total"]},
            "failed": failed, "failed_groups": _group_failed(failed), "evidence": _evidence(p, src, register),
        })
    for st in plan_state.values():
        st["owner"] = base.owner_summary(st["owners"])["name"]
    plan = _plan(plan_state, now)
    short = ", ".join(f["short_name"] for f in out_fw)
    n_failed = sum(len(f["failed"]) for f in out_fw)
    n_overdue = sum(1 for f in out_fw for c in f["failed"] if c["fix_by"]["overdue_days"])
    pills = [{"text": f["short_name"], "cls": "navy"} for f in out_fw]
    pills.append({"text": plural(n_failed, "failed control") if n_failed else "No failed controls", "cls": "red" if n_failed else "navy"})
    if n_overdue:
        pills.append({"text": f"{n_overdue} overdue", "cls": "red"})
    return {
        "template": "compliance.html", "kind_label": KIND_LABEL, "organization": org.name if org else "", "brand": _brand(), "name": name,
        "generated_at": now, "frameworks": out_fw, "framework_names": short, "scope": _scope_text(db, scope), "scope_key": scope.key,
        "period": {"key": period if period in PERIODS else "monthly", "days": days, "compared_with": compare,
                   "label": f"{start:%d %b %Y} to {now:%d %b %Y}"},
        "report_id": f"SG-CR-{now:%Y-%m-%d}-{(org.id if org else 'org')[:4].upper()}",
        "data_as_of": f"{now.day} {now:%b %Y, %H:%M} UTC", "prepared_for": "Management, the security team and auditors",
        "totals": {"failed": sum(len(f["failed"]) for f in out_fw), "overdue": sum(1 for f in out_fw for c in f["failed"] if c["fix_by"]["overdue_days"])},
        "register": sorted(register.values(), key=lambda r: ({"fail": 0, "pass": 1, "no_data": 2}.get(r["status"], 3), r["title"])),
        "sources": [{"name": v["name"], "gives": v["gives"], "as_of": _when(v["as_of"])} for k, v in src.items() if k in used],
        "exceptions": _exceptions(db, now), "plan": plan, "method": _method(fws, src, used, service.DISCLAIMER),
    }


def _brand() -> str:
    from .. import config

    return config.settings.brand_name

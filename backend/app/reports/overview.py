"""The Overview report of the session's organisation (the PDF behind the Overview page's Export button).

Built with the report engine (reports/render.py) from the same data the Overview widgets use: dashboards.overview (cloud
issues, risk score, compliance, trends), dashboards.vulnerabilities, the internet scan overview (external/service.py) and
the organisation's saved Overview layout (services/dashboard_layout.py), so the sections follow the order an admin chose and
only the widgets that are on. Each widget becomes one section: headline numbers, a plain sentence, an inline-SVG chart where it
helps, and the top items with their names, owner and what changed since the start of the period.

"Change" is read from the dashboard snapshots (the same deltas the page shows; none when no earlier snapshot exists) and, per
item, from the item's own first-seen date against the start of the period. Owners follow reports/base.py ("Unassigned" when no
tag, resource group, device group or assigned person exists; internet-scan findings carry no owner data and say so).
Nothing is estimated or invented.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import config, modules, tenancy
from ..models import (
    DashboardLayout,
    Device,
    ExternalFinding,
    Finding,
    Organization,
    Vulnerability,
)
from ..network.models import NetworkDevice
from ..services import dashboard_layout as layout_svc
from ..services import dashboards
from ..services import devices as device_svc
from . import base, svg
from .base import UNASSIGNED, Ctx, Item, cell, clip, plural

KIND_LABEL = "Overview report"
SEVS = ("critical", "high", "medium", "low")
TOP_N = 3  # items listed per widget (the Overview shows the same number)
NAMES = 3  # affected systems named per item
RANGE_WORD = {"7d": "7 days", "30d": "30 days", "90d": "90 days"}
SEV_RANK = {s: i for i, s in enumerate(("critical", "high", "medium", "low", "info"))}


# ----------------------------------------------------------------------------- small wording helpers
def phrase(n: int, one: str, many: str | None = None) -> str:
    """'3 computers', or '' when there are none: zero clauses are never printed."""
    return plural(n, one, many) if n else ""


def join_and(parts: list[str]) -> str:
    parts = [p for p in parts if p]
    if len(parts) <= 1:
        return "".join(parts)
    return ", ".join(parts[:-1]) + " and " + parts[-1]


def names_text(names: list[str], total: int | None = None) -> str:
    total = len(names) if total is None else total
    shown = names[:NAMES]
    more = total - len(shown)
    return ", ".join(shown) + (f" and {more} more" if more > 0 else "")


def change_cell(delta: float | int | None, *, up_is_bad: bool = True, unit: str = "", snap: bool = False) -> dict:
    """A 'since last period' cell from a dashboard delta. None is said, never guessed: either no earlier snapshot exists, or the
    one found does not hold this figure (`snap`)."""
    if delta is None:
        return cell("not in the earlier snapshot" if snap else "no earlier data", tone=None)
    if delta == 0:
        return cell("unchanged")
    sign = "+" if delta > 0 else "-"
    good = (delta < 0) == up_is_bad
    return cell(f"{sign}{abs(delta):g}{unit}", tone="good" if good else "bad", bold=True)


def new_cell(new: int | None) -> dict:
    if new is None:
        return cell("not tracked")
    return cell(f"+{new} new", tone="bad", bold=True) if new else cell("none new")


def sev_cell(sev: str) -> dict:
    return cell(sev.capitalize(), bold=True, tone="bad" if sev == "critical" else None)


def owner_cell(items: list[Item]) -> dict:
    o = base.owner_summary(items)
    return cell(o["name"], f"from {o['source']}" if o["source"] else None)


def _sev_parts(counts: dict[str, int]) -> list[tuple[str, int, str]]:
    return [(s.capitalize(), int(counts.get(s, 0) or 0), svg.SEV_FILL[s]) for s in SEVS]


def _legend(counts: dict[str, int]) -> list[dict]:
    return [{"label": s.capitalize(), "count": int(counts.get(s, 0) or 0), "color": svg.SEV_FILL[s]} for s in SEVS if counts.get(s)]


def tile(value: Any, label: str, tone: str | None = None) -> dict:
    return {"value": f"{value:,}" if isinstance(value, int) else value, "label": label, "tone": tone}


# ----------------------------------------------------------------------------- the data the widgets share
class Data:
    """What the Overview page fetches (one call per source), plus owner lookups. Built once per report."""

    def __init__(self, db: Session, w: dashboards.Window, on: list[str]):
        self.db, self.w, self.on = db, w, on
        self.has = {m: m in on for m in (modules.CLOUD, modules.ENDPOINTS, modules.VULNERABILITIES, modules.EXTERNAL)}
        self.d = dashboards.overview(db, w)
        self.vulns = dashboards.vulnerabilities(db, w) if self.has[modules.VULNERABILITIES] else None
        self.ext = None
        if self.has[modules.EXTERNAL]:
            from ..external import service as ext_service

            self.ext = ext_service.overview(db, w.now)
        self.ctx = Ctx(db, w.now, on, w.start, dashboards.baseline(db, w))
        self._devices: dict[str, Device] = {}

    def chg(self, delta: float | int | None, **kw: Any) -> dict:
        return change_cell(delta, snap=self.ctx.baseline is not None, **kw)

    def base_value(self, *keys: str) -> float | None:
        """A figure from the comparison snapshot (the sum of keys is not taken: all must be numbers), or None."""
        b = self.ctx.baseline or {}
        vals = [b.get(k) for k in keys]
        return vals[0] if len(vals) == 1 and isinstance(vals[0], int | float) else None

    # --- owners
    def owner_of_vuln(self, v: Vulnerability) -> Item:
        if v.asset_id and v.asset_id in self.ctx.assets:
            return Item(self.ctx.owner_of_asset(self.ctx.assets[v.asset_id]), v.first_seen)
        if v.device_id:
            return Item(self.ctx.owner_of_device(self.device(v.device_id)), v.first_seen)
        return Item(None, v.first_seen)  # a network device has no owner data

    def device(self, device_id: str) -> Device | None:
        if device_id not in self._devices:
            self._devices[device_id] = self.db.get(Device, device_id)
        return self._devices[device_id]

    @staticmethod
    def vuln_key(v: Vulnerability) -> str | None:
        """The system a flaw sits on (cloud asset, computer or network device): one key per system, None when it names none."""
        return v.asset_id or v.device_id or v.network_device_id

    def vuln_where(self, v: Vulnerability) -> str:
        if v.asset_id and v.asset_id in self.ctx.assets:
            return self.ctx.assets[v.asset_id].name
        dev = self.device(v.device_id) if v.device_id else None
        if dev:
            return dev.hostname
        if v.network_device_id:
            nd = self.db.get(NetworkDevice, v.network_device_id)
            if nd:
                return nd.sys_name or nd.hostname or nd.ip
            return "a network device"
        return "a system"

    def issue_counts(self) -> dict[str, int]:
        """Open issues by severity across the modules the organisation has (the page's Summary donut)."""
        out = Counter()
        if self.has[modules.CLOUD]:
            for s in SEVS:
                out[s] += int((self.d["kpis"]["open_issues"].get("parts") or {}).get(s, 0))
        if self.vulns:
            for r in self.vulns["by_severity"]:
                if r["severity"] in SEVS:
                    out[r["severity"]] += r["vulns"]
        if self.ext:
            for s in SEVS:
                out[s] += int(self.ext["by_severity"].get(s, 0))
        return {s: out[s] for s in SEVS}


# ----------------------------------------------------------------------------- widgets
Widget = dict[str, Any]


def _w(wid: str, title: str, **kw: Any) -> Widget:
    base_ = {"id": wid, "title": title, "numbers": [], "sentence": "", "chart": None, "legend": [], "columns": [], "widths": [], "rows": [],
             "caption": "", "empty": None, "note": ""}
    base_.update(kw)
    return base_


def summary_widget(x: Data) -> Widget:
    counts = x.issue_counts()
    total, serious = sum(counts.values()), counts["critical"] + counts["high"]
    k = x.d["kpis"]["open_issues"]
    delta = k["delta"] if x.has[modules.CLOUD] else None
    parts = []
    if total:
        parts.append(f"{plural(total, 'open issue')} across the areas your organisation uses" + (f", {serious} of them critical or high" if serious else ""))
    else:
        parts.append("No open issues in the areas your organisation uses")
    numbers = [tile(total, "open issues"), tile(counts["critical"] + counts["high"], "critical or high", "bad" if serious else None)]
    rows = []
    if x.has[modules.CLOUD]:
        a = x.d["assets"]
        if a["with_issues"]:
            parts.append(f"{a['with_issues']:,} of {plural(a['total'], 'cloud asset')} {'has' if a['with_issues'] == 1 else 'have'} at least one open issue")
        numbers.append(tile(a["total"], "cloud assets"))
        rows.append([cell("Cloud assets with an open issue"), cell(f"{a['with_issues']:,} of {a['total']:,}"), x.chg(None)])
    if x.has[modules.ENDPOINTS]:
        e = x.d["endpoints"]
        need = max(e["managed"] - e["healthy"], 0)
        if need:
            parts.append(f"{need:,} of {plural(e['managed'], 'computer and server', 'computers and servers')} need{'s' if need == 1 else ''} attention")
        bm, bh = (x.ctx.baseline or {}).get("devices_managed"), (x.ctx.baseline or {}).get("devices_healthy")
        d_need = need - max(bm - bh, 0) if isinstance(bm, int | float) and isinstance(bh, int | float) else None
        rows.append([cell("Computers and servers that need attention"), cell(f"{need:,} of {e['managed']:,}"), x.chg(d_need)])
    elif x.ext:
        hosts = _active_hosts(x.db)
        bad = sum(1 for h in hosts if h["findings"])
        if bad:
            parts.append(f"{bad:,} of {plural(len(hosts), 'internet-facing system')} {'has' if bad == 1 else 'have'} open issues")
        rows.append([cell("Internet-facing systems with an open issue"), cell(f"{bad:,} of {len(hosts):,}"), x.chg(None)])
    sentence = ". ".join(parts) + "."
    if delta is not None and delta != 0:
        sentence += f" Open cloud issues {'rose' if delta > 0 else 'fell'} by {abs(delta):g} since the start of the period."
    return _w("summary", "Summary", numbers=numbers, sentence=sentence,
              chart=svg.stacked_bar(_sev_parts(counts), label="Open issues by severity") if total else None, legend=_legend(counts),
              columns=["Measure", "Now", "Since last period"], widths=["56%", "22%", "22%"], rows=rows,
              note="Change is shown only where the earlier daily snapshot holds the figure.")


def _active_hosts(db: Session) -> list[dict]:
    from ..models import ExternalHost

    counts: Counter = Counter(f.host for f in db.scalars(select(ExternalFinding).where(ExternalFinding.status != "resolved")))
    return [{"host": h.host, "findings": counts.get(h.host, 0)} for h in db.scalars(select(ExternalHost).where(ExternalHost.active.is_(True)))]


def _sev_widget(wid: str, title: str, counts: dict[str, int], unit: tuple[str, str], top: list[dict], head: str, empty: str, delta: float | int | None = None,
                delta_what: str = "") -> Widget:
    total = sum(counts.get(s, 0) for s in SEVS)
    if not total:
        return _w(wid, title, empty=empty)
    serious = counts.get("critical", 0) + counts.get("high", 0)
    sentence = f"{plural(total, unit[0], unit[1])} {'is' if total == 1 else 'are'} open" + (f", {serious} of them critical or high" if serious else "") + "."
    if delta is not None and delta != 0 and delta_what:
        sentence += f" {delta_what} {'rose' if delta > 0 else 'fell'} by {abs(delta):g} since the start of the period."
    rows = [[sev_cell(t["severity"]), cell(t["title"], t.get("where")), cell(f"{t['count']:,}"), owner_cell(t["owners"]), new_cell(t["new"])] for t in top]
    return _w(wid, title, numbers=[tile(total, f"open {unit[1]}"), tile(serious, "critical or high", "bad" if serious else None)] + (
        [{"value": change_cell(delta)["text"], "label": "change in the period", "tone": change_cell(delta).get("tone")}] if delta is not None else []),
        sentence=sentence, chart=svg.stacked_bar(_sev_parts(counts), label=f"{title}"), legend=_legend(counts),
        caption=f"Top {len(top)} by severity, then by how many are affected" if top else "",
        columns=["Severity", "Issue", head, "Owner", "Since last period"], widths=["11%", "36%", "12%", "21%", "20%"], rows=rows)


def cloud_widget(x: Data) -> Widget:
    k = x.d["kpis"]["open_issues"]
    top = []
    for t in x.d["top_issues"][:TOP_N]:
        fs = list(x.db.scalars(select(Finding).where(Finding.status == "open", Finding.rule_id == t["rule_id"])))
        assets = {f.asset_id: x.ctx.assets.get(f.asset_id) for f in fs}
        names = sorted({a.name for a in assets.values() if a})
        top.append({"severity": t["severity"], "title": clip(t["title"], 90), "count": t["assets"],
                    "where": f"on {names_text(names, t['assets'])}" if names else None,
                    "owners": [Item(x.ctx.owner_of_asset(assets[f.asset_id]), f.first_seen) for f in fs],
                    "new": len({f.asset_id for f in fs if f.first_seen >= x.w.start})})
    return _sev_widget("cloudSev", "Cloud issues by severity", k.get("parts") or {}, ("cloud issue", "cloud issues"), top, "Assets affected",
                       "No open cloud issues.", k["delta"], "Open cloud issues")


def vuln_widget(x: Data) -> Widget:
    v = x.vulns
    counts = {r["severity"]: r["vulns"] for r in v["by_severity"]}
    cves = sorted(v["top_cves"], key=lambda c: (SEV_RANK.get(c["severity"], 9), not c["kev"], -c["assets"]))
    top = []
    for c in cves:
        rows = list(x.db.scalars(select(Vulnerability).where(Vulnerability.status == "open", Vulnerability.cve_id == c["cve_id"])))
        on = [r for r in rows if x.vuln_key(r)]  # the systems are counted from the rows themselves, so count and names agree
        if not on:  # a flaw that names no system is left out rather than listed with 0 systems
            continue
        names = sorted({x.vuln_where(r) for r in on})
        n = len({x.vuln_key(r) for r in on})
        top.append({"severity": c["severity"], "title": f"{clip(c['package'], 40)} ({c['cve_id']})" + (", being exploited" if c["kev"] else ""),
                    "count": n, "where": f"on {names_text(names, n)}", "owners": [x.owner_of_vuln(r) for r in on],
                    "new": sum(1 for r in on if r.first_seen >= x.w.start)})
        if len(top) == TOP_N:
            break
    return _sev_widget("vulnSev", "Vulnerabilities by severity", counts, ("vulnerability", "vulnerabilities"), top, "Systems", "No open vulnerabilities.")


def ext_widget(x: Data) -> Widget:
    by = x.ext["by_severity"]
    rows_db = list(x.db.scalars(select(ExternalFinding).where(ExternalFinding.status == "open", ExternalFinding.severity != "info")))
    groups: dict[tuple[str, str, str], list[ExternalFinding]] = {}
    for f in rows_db:
        groups.setdefault((f.check_id, f.title, f.severity), []).append(f)
    ranked = sorted(groups.items(), key=lambda kv: (SEV_RANK.get(kv[0][2], 9), -len(kv[1]), kv[0][1]))[:TOP_N]
    top = []
    for (_cid, title, sev), fs in ranked:
        hosts = sorted({f.host for f in fs})
        top.append({"severity": sev, "title": clip(title, 90), "count": len(fs), "where": f"on {names_text(hosts)}", "owners": [],
                    "new": sum(1 for f in fs if f.first_seen >= x.w.start)})
    wd = _sev_widget("extSev", "Internet-facing by severity", by, ("internet-facing issue", "internet-facing issues"), top, "Findings",
                     "No open internet-facing issues.")
    if wd["rows"]:
        wd["note"] = "The internet scan holds no owner for a host, so the owner shows as Unassigned."
    return wd


def attention_widget(x: Data) -> Widget:
    items: list[dict] = []
    d = x.d
    if x.ext and x.ext["failing_findings"] > 0:
        n = x.ext["failing_findings"]
        items.append({"sev": "critical", "text": f"{plural(n, 'internet-facing issue')} would fail a pre-ASV scan", "sub": "Systems anyone on the internet can reach",
                      "owner": cell(UNASSIGNED), "change": cell("not tracked")})
    if x.has[modules.CLOUD]:
        crit = int((d["kpis"]["open_issues"].get("parts") or {}).get("critical", 0))
        if crit:
            fs = list(x.db.scalars(select(Finding).where(Finding.status == "open", Finding.severity == "critical")))
            items.append({"sev": "critical", "text": f"{plural(crit, 'critical cloud issue')} to fix", "sub": f"{d['kpis']['open_issues']['value']:,} open in total",
                          "owner": owner_cell([Item(x.ctx.owner_of_asset(x.ctx.assets.get(f.asset_id)), f.first_seen) for f in fs]),
                          "change": new_cell(sum(1 for f in fs if f.first_seen >= x.w.start))})
        paths = d["kpis"]["attack_paths"]
        if paths["value"]:
            items.append({"sev": "high", "text": f"{plural(paths['value'], 'route')} an attacker could take into your systems", "sub": "Confirmed attack paths",
                          "owner": cell("not set"), "change": x.chg(paths["delta"])})
    if x.vulns and (x.vulns["kpis"]["kev"]["value"] or 0) > 0:
        n = x.vulns["kpis"]["kev"]["value"]
        rows = list(x.db.scalars(select(Vulnerability).where(Vulnerability.status == "open", Vulnerability.kev.is_(True))))
        items.append({"sev": "critical", "text": f"{plural(n, 'vulnerability', 'vulnerabilities')} being used by attackers now", "sub": "Update the affected software first",
                      "owner": owner_cell([x.owner_of_vuln(r) for r in rows]), "change": x.chg(x.vulns["kpis"]["kev"]["delta"])})
    if x.has[modules.ENDPOINTS]:
        e = d["endpoints"]
        need = e["managed"] - e["healthy"]
        if need > 0:
            now = x.w.now
            devs = [dv for dv in x.db.scalars(select(Device).where(Device.status == "active"))
                    if any(i["code"] not in dashboards.CONNECTIVITY_ISSUES for i in device_svc.device_issues(dv, now))]
            items.append({"sev": "high", "text": f"{plural(need, 'computer')} need{'s' if need == 1 else ''} attention", "sub": f"of {e['managed']:,} computers and servers",
                          "owner": owner_cell([Item(x.ctx.owner_of_device(dv), None) for dv in devs]), "change": cell("not tracked")})
        if d["kpis"]["runtime_threats"]["value"]:
            r = d["kpis"]["runtime_threats"]
            items.append({"sev": "high", "text": f"{plural(r['value'], 'active threat')} detected on your computers", "sub": "Being looked at now",
                          "owner": cell("not set"), "change": x.chg(r["delta"])})
        if e["outdated"] > 0:
            items.append({"sev": "low", "text": f"{plural(e['outdated'], 'device')} running an out-of-date agent", "sub": "Update the Sentrigis agent",
                          "owner": cell("not set"), "change": cell("not tracked")})
    items.sort(key=lambda i: SEV_RANK[i["sev"]])
    items = items[:5]
    if not items:
        return _w("attention", "Needs your attention", empty="Nothing needs your attention right now.")
    crit = sum(1 for i in items if i["sev"] == "critical")
    sentence = f"{plural(len(items), 'thing')} to do first" + (f", {crit} of them critical" if crit else "") + ". The most severe come first."
    return _w("attention", "Needs your attention", sentence=sentence, columns=["Severity", "What", "Owner", "Since last period"], widths=["11%", "47%", "21%", "21%"],
              rows=[[sev_cell(i["sev"]), cell(i["text"], i["sub"]), i["owner"], i["change"]] for i in items],
              note="Owner is shown where the affected items carry a tag, resource group, device group or assigned person; \"not set\" means this item is a count without a list behind it here.")


def trend_widget(x: Data) -> Widget:
    t = x.d["issue_trend"]
    pts = t["points"][-8:]
    unit = "week" if t["bucket"] == "week" else "day"
    new, fixed = sum(p["new"] for p in pts), sum(p["resolved"] for p in pts)
    if not new and not fixed:
        return _w("trend", "New vs fixed", empty="Nothing was opened or fixed in this period.")
    lead = ("More cloud issues were fixed than found" if fixed > new else "More cloud issues were found than fixed" if new > fixed
            else "As many cloud issues were fixed as found")
    cats = [p["start"][5:] for p in pts]
    return _w("trend", "New vs fixed", numbers=[tile(new, "new", "bad" if new > fixed else None), tile(fixed, "fixed", "good" if fixed >= new else None)],
              sentence=f"{lead} over the last {plural(len(pts), unit)}: " + join_and([phrase(new, "new issue"), f"{fixed:,} fixed" if fixed else ""]) + ".",
              chart=svg.columns([("New", [p["new"] for p in pts], svg.NEUTRAL), ("Fixed", [p["resolved"] for p in pts], svg.ACCENT)], cats, height=125,
                                label=f"New and fixed cloud issues, last {len(pts)} {unit}s"),
              legend=[{"label": "New", "count": new, "color": svg.NEUTRAL}, {"label": "Fixed", "count": fixed, "color": svg.ACCENT}],
              note=f"Each column group is one {unit}, labelled with its first day (month-day).")


def compliance_widget(x: Data) -> Widget:
    fw = x.d["compliance"]
    if not fw:
        return _w("compliance", "Compliance", empty="No frameworks apply yet: connect a cloud account to check its controls.")
    best = min(fw, key=lambda c: c["score"])
    sentence = (f"{plural(len(fw), 'framework')} checked. The lowest score is {best['framework']} at {best['score']:g}%, "
                f"with {best['passing']} of {best['controls']} controls passing.")
    return _w("compliance", "Compliance", sentence=sentence, numbers=[tile(f"{best['score']:g}%", f"lowest score ({best['framework']})")],
              chart=svg.hbars([(c["framework"], round(c["score"])) for c in fw], label="Score per framework, percent"),
              columns=["Framework", "Score", "Controls passing", "Since last period"], widths=["34%", "14%", "30%", "22%"],
              rows=[[cell(c["framework"], bold=True), cell(f"{c['score']:g}%"), cell(f"{c['passing']} of {c['controls']}"),
                     x.chg(c["delta"], up_is_bad=False, unit=" points")] for c in fw],
              note="These are the cloud-rule scores the Overview shows. The compliance report (Compliance page) gives the per-control detail.")


def kpis_widget(x: Data) -> Widget:
    k = x.d["kpis"]
    rows = []
    if x.has[modules.CLOUD]:
        rows += [[cell("Open cloud issues"), cell(f"{k['open_issues']['value']:,}"), x.chg(k["open_issues"]["delta"])],
                 [cell("Critical and high"), cell(f"{k['critical_high']['value']:,}"), x.chg(k["critical_high"]["delta"])]]
    m = k["mttr"]
    rows.append([cell("Average days to fix a cloud issue", f"{m['resolved']:,} fixed in the period" if m["resolved"] else "none fixed in the period"),
                 cell("none fixed" if m["value"] is None else f"{m['value']:g} days"), (x.chg(m["delta"], unit=" days") if m["delta"] is not None else cell("not comparable"))])
    if x.has[modules.CLOUD]:
        rows += [[cell("Internet-exposed assets"), cell(f"{k['exposed_assets']['value']:,}"), x.chg(k["exposed_assets"]["delta"])],
                 [cell("Confirmed attack paths"), cell(f"{k['attack_paths']['value']:,}"), x.chg(k["attack_paths"]["delta"])]]
    if x.has[modules.ENDPOINTS]:
        rows.append([cell("Active threats on computers"), cell(f"{k['runtime_threats']['value']:,}"), x.chg(k["runtime_threats"]["delta"])])
    sla = m["sla_met_pct"]
    if m["resolved"]:
        sentence = (f"{plural(m['resolved'], 'cloud issue')} {'was' if m['resolved'] == 1 else 'were'} fixed in the period"
                    + (f", taking {m['value']:g} days on average" if m["value"] is not None else "") + ".")
    else:
        sentence = "No cloud issue was fixed in the period."
    if sla is not None:
        sentence += f" {sla:g}% met their fix-by target."
    return _w("kpis", "Key numbers", sentence=sentence, columns=["Measure", "Now", "Since last period"], widths=["52%", "22%", "26%"], rows=rows)


def risk_widget(x: Data) -> Widget:
    r = x.d["risk_score"]
    score = round(r["value"])
    fill = {"critical": svg.SEV_FILL["critical"], "high": svg.SEV_FILL["high"], "medium": svg.SEV_FILL["medium"]}.get(r["severity"], svg.SEV_FILL["low"])
    why = (f"Driven by {phrase(r['critical_findings'], 'critical finding')}" + (f" and {phrase(r['critical_paths'], 'critical attack path')}" if r["critical_paths"] else "") + "."
           if r["critical_findings"] else (f"Driven by {phrase(r['critical_paths'], 'critical attack path')}." if r["critical_paths"] else "No critical findings or critical attack paths."))
    d = r["delta"]
    move = ("The earlier snapshot does not hold a risk score." if x.ctx.baseline is not None else "No earlier score to compare with yet.") if d is None else ("Unchanged since the start of the period." if d == 0 else f"{abs(d):g} points {'worse' if d > 0 else 'better'} since the start of the period.")
    return _w("risk", "Overall risk score", numbers=[tile(score, "out of 100, lower is better", "bad" if r["severity"] in ("critical", "high") else None)],
              sentence=f"The risk score is {score} out of 100, rated {r['severity']}. {why} {move}", chart=svg.gauge(score, fill, label=f"Risk score {score} of 100"))


def top_widget(x: Data) -> Widget:
    top = x.d["top_assets"]
    if not top:
        return _w("top", "Riskiest assets", empty="No assets with open findings or vulnerabilities.")
    ids = [a["id"] for a in top]
    new_f = Counter(f.asset_id for f in x.db.scalars(select(Finding).where(Finding.asset_id.in_(ids), Finding.status == "open", Finding.first_seen >= x.w.start)))
    new_v = Counter(v.asset_id for v in x.db.scalars(select(Vulnerability).where(Vulnerability.asset_id.in_(ids), Vulnerability.status == "open",
                                                                              Vulnerability.first_seen >= x.w.start)))
    rows = []
    for a in top:
        asset = x.ctx.assets.get(a["id"])
        why = join_and([phrase(a["critical"], "critical"), phrase(a["high"], "high")] + (["exposed to the internet"] if a["internet_exposed"] else [])
                       + (["holds sensitive data"] if a["sensitive_data"] else [])) or f"{plural(a['findings'] + a['vulnerabilities'], 'open issue')}"
        rows.append([cell(a["name"], why, bold=True), cell(a["type_label"]), cell(a["risk"], bold=True), owner_cell([Item(x.ctx.owner_of_asset(asset), None)]),
                     new_cell(new_f[a["id"]] + new_v[a["id"]])])
    first = top[0]
    return _w("top", "Riskiest assets", sentence=f"{first['name']} has the highest risk, {first['risk']} out of 100. The {len(top)} assets below carry the most risk.",
              columns=["Asset", "Type", "Risk", "Owner", "Since last period"], widths=["32%", "20%", "9%", "21%", "18%"], rows=rows,
              note="\"New\" counts open issues on the asset that were first seen after the period started.")


def age_widget(x: Data) -> Widget:
    ages = x.d["age"]
    total = sum(sum(a[s] for s in SEVS) for a in ages)
    if not total:
        return _w("age", "Open issues by age", empty="No open findings.")
    old = sum(ages[-1][s] for s in SEVS)
    layers = [(s.capitalize(), [a[s] for a in ages], svg.SEV_FILL[s]) for s in reversed(SEVS)]
    counts = {s: sum(a[s] for a in ages) for s in SEVS}
    return _w("age", "Open issues by age", numbers=[tile(total, "open cloud issues"), tile(old, "open over 90 days", "bad" if old else None)],
              sentence=f"{plural(total, 'open cloud issue')}" + (f", {old} of them open for more than 90 days" if old else ", none of them open for more than 90 days") + ".",
              chart=svg.stacked_columns([a["label"] for a in ages], layers, label="Open cloud issues by age and severity"), legend=_legend(counts),
              columns=["Open for", "Critical", "High", "Medium", "Low", "Total"], widths=["22%", "14%", "14%", "16%", "14%", "20%"],
              rows=[[cell(a["label"])] + [cell(a[s]) for s in SEVS] + [cell(sum(a[s] for s in SEVS), bold=True)] for a in ages])


def category_widget(x: Data) -> Widget:
    cats = x.d["categories"]
    if not cats:
        return _w("category", "Cloud issues by type", empty="No open findings.")
    total = sum(c["total"] for c in cats)
    lead = cats[0]
    return _w("category", "Cloud issues by type", sentence=f"Most open cloud issues are about {lead['category'].lower()}: {lead['total']} of {total:,}.",
              chart=svg.hbars([(c["category"], c["total"]) for c in cats], label="Open cloud issues by type"),
              columns=["Type", "Critical", "High", "Medium", "Low", "Total"], widths=["28%", "13%", "13%", "15%", "13%", "18%"],
              rows=[[cell(c["category"], bold=True)] + [cell(c[s]) for s in SEVS] + [cell(c["total"], bold=True)] for c in cats])


BUILDERS: dict[str, Callable[[Data], Widget]] = {
    "summary": summary_widget, "cloudSev": cloud_widget, "vulnSev": vuln_widget, "extSev": ext_widget, "attention": attention_widget,
    "trend": trend_widget, "compliance": compliance_widget, "kpis": kpis_widget, "risk": risk_widget, "top": top_widget, "age": age_widget,
    "category": category_widget,
}
assert set(BUILDERS) == set(layout_svc.WIDGET_IDS)


# ----------------------------------------------------------------------------- entry point
def _method(x: Data, ids: list[str], hidden_titles: list[str]) -> dict[str, Any]:
    d = x.d
    return {
        "how": ("Every number comes from the same data the Overview page reads: cloud findings and assets, the Sentrigis agent, software flaws, the internet "
                "scan and the daily dashboard snapshots. The sections follow the order an administrator chose with Customize on the Overview; widgets "
                "that are switched off, or that need a module your organisation does not have, are left out."),
        "change": ("\"Since last period\" for a total is the difference to the daily snapshot taken one period earlier; where no snapshot that old exists it "
                   "says \"no earlier data\". For an item, \"new\" counts what was first seen after the period started. Nothing is estimated."),
        "owner": ("Owner comes from resource tags (owner, team), resource groups, device groups, or the person an IT asset is assigned to. \"Unassigned\" means none "
                  "was found."),
        "hidden": hidden_titles,
        "limits": ("Sentrigis observes and reports; it did not attack or change any system to produce this report. It shows what the Overview shows, as of the "
                   "time above, and is not an audit or a certification."),
        "sla": {"critical": dashboards.sla_days()["critical"], "high": dashboards.sla_days()["high"]}, "show_kpis": "kpis" in ids,
        "history_since": dashboards.history_since(x.db, x.w), "compare_day": x.w.compare_day.isoformat(),
        "snapshot": bool(x.ctx.baseline), "generated_by": config.settings.brand_name, "has_compliance": bool(d["compliance"]),
    }


def build(db: Session, range_: str = dashboards.DEFAULT_RANGE, account: str | None = None, now: datetime | None = None) -> dict[str, Any]:
    """The Overview report for the session's organisation, `range_` (7d | 30d | 90d), optionally one cloud account."""
    w = dashboards.window(range_, account, now)
    org = db.get(Organization, tenancy.require_org(db))
    on = modules.enabled_modules(org)
    row = db.get(DashboardLayout, tenancy.require_org(db))
    ids = layout_svc.visible_widgets(row.layout if row else None, on)
    x = Data(db, w, on)
    widgets = [BUILDERS[i](x) for i in ids]
    off = [t for i, t, _, _ in layout_svc.WIDGET_DEFS if i not in ids]
    acct = next((a for a in dashboards.accounts(db) if a["id"] == w.account), None) if w.account else None
    scope = "All cloud accounts" if not w.account else (f"{acct['name']} ({acct['provider'].upper()})" if acct else w.account)
    r = x.d["risk_score"]
    counts = x.issue_counts()
    return {
        "template": "overview.html", "kind_label": KIND_LABEL, "organization": org.name if org else "", "brand": config.settings.brand_name,
        "generated_at": w.now, "modules": on, "widgets": widgets, "layout_custom": bool(row), "order": ids,
        "period": {"key": w.range, "days": w.days, "label": f"{(w.now - timedelta(days=w.days)):%d %b %Y} to {w.now:%d %b %Y}",
                   "words": RANGE_WORD.get(w.range, f"{w.days} days")},
        "scope": scope, "report_id": f"SG-OV-{w.now:%Y-%m-%d}-{(org.id if org else 'org')[:4].upper()}",
        "data_as_of": f"{w.now.day} {w.now:%b %Y, %H:%M} UTC", "prepared_for": "Management and the security team",
        "headline": {"score": round(r["value"]) if modules.CLOUD in on else None, "level": r["severity"], "open": sum(counts.values()),
                     "serious": counts["critical"] + counts["high"]},
        "method": _method(x, ids, off),
    }

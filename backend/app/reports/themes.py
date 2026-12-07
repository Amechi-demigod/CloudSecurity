"""The themes of the Full executive report: one function per theme, registered with `@theme` (reports/base.py).

Each rule is fixed and explainable. A theme appears only when the data finds it and only for the modules the
organisation has. To add a theme, write another function here: find the items with a query, fill a `Theme` (title as
a consequence, evidence rows naming real assets, impact, fix plan tagged today / this week / this quarter, "fixed
when", sources with as-of times) and return it, or return None when there is nothing to report.

What these rules never claim: Sentrigis does not read the contents of storage, look for secrets on disks, validate
exploits or scan for malware. Public storage is judged from its access settings; bucket and container names are only
a hint ("names suggest"). Installed tools are "found installed", never "malicious".
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime

from sqlalchemy import func, or_, select

from .. import modules
from ..engine import eol, nsg
from ..models import (
    Asset,
    AssetPackage,
    Device,
    DevicePostureSnapshot,
    DeviceSoftware,
    ExternalFinding,
    Finding,
    Relationship,
    ReputationDomain,
    ReputationFinding,
    Vulnerability,
    VulnFeedStatus,
)
from ..network.models import NetworkDevice
from ..services import devices as device_svc
from ..services import vuln_sla
from .base import SEV_RANK, Ctx, Item, Theme, cell, clip, plural, short_day, theme

CLOUD, ENDPOINTS, VULNS, ASSETS, EXTERNAL = (modules.CLOUD, modules.ENDPOINTS, modules.VULNERABILITIES, modules.ASSETS,
                                            modules.EXTERNAL)
SERVER_TYPES = ("vm", "vmss", "ec2_instance", "gce_instance")
# Remote login and database ports: reachable by anyone, they are the way in (port -> name shown in the report).
REMOTE_PORTS = {22: "SSH", 3389: "RDP", 21: "FTP", 23: "Telnet", 5985: "WinRM", 5986: "WinRM", 445: "SMB",
                1433: "SQL Server", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB",
                1521: "Oracle"}
EPSS_LIKELY = 0.5  # FIRST EPSS above this counts as "very likely to be exploited"
SOURCE_LABEL = {"nvd": "Agent software list", "osv": "Package list (agent or sensor)", "external": "Internet scan",
                "eol": "End-of-support check", "simulated": "Cloud workload scan"}


# ----------------------------------------------------------------------------- shared helpers
def _memo(ctx: Ctx, key: str, fn):
    cache = ctx.__dict__.setdefault("_memo", {})
    if key not in cache:
        cache[key] = fn()
    return cache[key]


def _asof(d: datetime | None) -> str:
    return f"{d.day} {d:%b %H:%M} UTC" if d else "no data yet"


def _src_cloud(ctx: Ctx) -> dict:
    d = _memo(ctx, "cloud_asof", lambda: ctx.db.scalar(select(func.max(Asset.last_seen))))
    return {"name": "Cloud accounts (read-only)", "as_of": _asof(d)}


def _src_agent(ctx: Ctx) -> dict:
    d = _memo(ctx, "agent_asof", lambda: ctx.db.scalar(select(func.max(Device.last_checkin_at))))
    return {"name": "Sentrigis agent", "as_of": _asof(d)}


def _src_feeds(ctx: Ctx) -> dict:
    d = _memo(ctx, "feeds_asof", lambda: ctx.db.scalar(select(func.min(VulnFeedStatus.last_success_at))
                                                        .where(VulnFeedStatus.feed.in_(("kev", "epss")))))
    return {"name": "CISA KEV and FIRST EPSS", "as_of": _asof(d)}


def _src_external(ctx: Ctx) -> dict:
    from ..models import ExternalScan

    d = _memo(ctx, "ext_asof", lambda: ctx.db.scalar(select(func.max(ExternalScan.finished_at))))
    return {"name": "Internet scan", "as_of": _asof(d)}


def _src_dns(ctx: Ctx) -> dict:
    d = _memo(ctx, "dns_asof", lambda: ctx.db.scalar(select(func.max(ReputationDomain.last_run_at))))
    return {"name": "DNS records", "as_of": _asof(d)}


def _provider(a: Asset | None) -> str:
    return {"azure": "Azure", "aws": "AWS", "gcp": "GCP"}.get((a.provider if a else "") or "", (a.provider or "").title() if a else "")


def _where(a: Asset | None) -> str:
    if a is None:
        return ""
    return " · ".join(x for x in (_provider(a), a.resource_group or a.subscription_name or a.region) if x)


def _ports_label(ranges: nsg.PortRanges) -> list[str]:
    """Remote-login and database ports open in `ranges`, as "RDP 3389" (one entry per port)."""
    return [f"{name} {p}" for p, name in REMOTE_PORTS.items() if nsg.contains(ranges, p)]


def _epss(v: Vulnerability) -> str:
    return f"EPSS {round(v.epss * 100)}%" if v.epss is not None else ""


def _flaw_tags(v: Vulnerability) -> str:
    return " · ".join(x for x in ("CISA KEV" if v.kev else "", _epss(v)) if x)


def _exploited(model=Vulnerability):
    return or_(model.kev.is_(True), model.epss > EPSS_LIKELY)


def _vuln_system(ctx: Ctx, v: Vulnerability, devices: dict[str, str], netdevs: dict[str, str]) -> str:
    if v.asset_id and v.asset is not None:
        return v.asset.name
    if v.device_id:
        return devices.get(v.device_id, "a computer")
    if v.network_device_id:
        return netdevs.get(v.network_device_id, "a network device")
    return "unknown system"


def _names(ctx: Ctx, vulns: list[Vulnerability]) -> tuple[dict[str, str], dict[str, str]]:
    dev_ids = {v.device_id for v in vulns if v.device_id}
    net_ids = {v.network_device_id for v in vulns if v.network_device_id}
    devices = {i: h for i, h in ctx.db.execute(select(Device.id, Device.hostname).where(Device.id.in_(list(dev_ids))))} \
        if dev_ids else {}
    netdevs = {i: (n or s or ip) for i, n, s, ip in ctx.db.execute(
        select(NetworkDevice.id, NetworkDevice.hostname, NetworkDevice.sys_name, NetworkDevice.ip)
        .where(NetworkDevice.id.in_(list(net_ids))))} if net_ids else {}
    return devices, netdevs


def _vuln_owner(ctx: Ctx, v: Vulnerability):
    if v.asset_id:
        return ctx.owner_of_asset(v.asset)
    if v.device_id:
        return ctx.owner_of_device(ctx.db.get(Device, v.device_id))
    return None


_SOFTWARE_STACKS = (("php", r"^php\b"), ("node", r"^node\.?js\b"), ("python", r"^python\b"), ("ruby", r"^ruby\b"))


def _software_eol(name: str, version: str) -> dict | None:
    """End-of-support runtime among installed software ("PHP 7.4.33" and the like), else None."""
    n = (name or "").strip().lower()
    for stack, pattern in _SOFTWARE_STACKS:
        if re.search(pattern, n):
            m = re.search(r"\d+(?:\.\d+)?", version or "") or re.search(r"\d+(?:\.\d+)?", n)
            return eol.eol_check(stack, m.group(0)) if m else None
    return None


def _ecosystem_os(ecosystem: str) -> dict | None:
    """OSV ecosystem of a sensor package ("Ubuntu:18.04:LTS") -> end-of-support evidence of that OS."""
    parts = (ecosystem or "").split(":")
    return eol.os_eol_check(f"{parts[0]} {parts[1]}") if len(parts) >= 2 else None


# ----------------------------------------------------------------------------- servers one step from takeover
@theme("takeover", needs=(CLOUD, VULNS))
def servers_takeover(ctx: Ctx) -> Theme | None:
    """Internet-facing server with remote login open to any address + a known-exploited (KEV) or likely-exploited
    (EPSS > 0.5) flaw + an operating system or runtime past end of support. All three on the same server."""
    cand = {i["id"]: i for i in ctx.exposed.values() if i["type"] in SERVER_TYPES and i["level"] == "open"}
    if not cand:
        return None
    remote: dict[str, list[str]] = {}
    for aid, item in cand.items():
        labels = _ports_label(nsg.parse_ports(item["effective_ports"]))
        if labels:
            remote[aid] = labels
    if not remote:
        return None
    dev_of = {aid: d for aid, d in ctx.device_by_asset.items() if aid in remote}
    dev_ids = [d.id for d in dev_of.values()]
    asset_of_dev = {d.id: aid for aid, d in dev_of.items()}
    cond = [Vulnerability.asset_id.in_(list(remote))]
    if dev_ids:
        cond.append(Vulnerability.device_id.in_(dev_ids))
    flaws = list(ctx.db.scalars(select(Vulnerability).where(Vulnerability.status == "open", _exploited(), or_(*cond))))
    by_server: dict[str, list[Vulnerability]] = defaultdict(list)
    for v in flaws:
        aid = v.asset_id if v.asset_id in remote else asset_of_dev.get(v.device_id or "")
        if aid:
            by_server[aid].append(v)
    # end of support: a runtime / engine flagged by the EOL check, the OS of the linked agent, installed runtimes
    unsupported: dict[str, list[str]] = defaultdict(list)
    for aid, label in ctx.db.execute(select(Vulnerability.asset_id, Vulnerability.evidence).where(
            Vulnerability.status == "open", Vulnerability.source == "eol", Vulnerability.asset_id.in_(list(by_server)))):
        unsupported[aid].append(str((label or {}).get("runtime") or "runtime past end of support"))
    for aid, d in dev_of.items():
        if aid not in by_server:
            continue
        ev = eol.os_eol_check(d.os_name, d.os_version)
        if ev:
            unsupported[aid].append(ev["os"])
    if dev_ids:
        for dev_id, name, ver in ctx.db.execute(select(DeviceSoftware.device_id, DeviceSoftware.name, DeviceSoftware.version)
                                                .where(DeviceSoftware.device_id.in_(dev_ids))):
            ev = _software_eol(name, ver)
            if ev and asset_of_dev.get(dev_id) in by_server:
                unsupported[asset_of_dev[dev_id]].append(ev["runtime"])
    for aid, eco in ctx.db.execute(select(AssetPackage.asset_id, AssetPackage.ecosystem).distinct()
                                   .where(AssetPackage.asset_id.in_(list(by_server)))):
        ev = _ecosystem_os(eco)
        if ev:
            unsupported[aid].append(ev["os"])
    hit = [aid for aid in by_server if unsupported.get(aid)]
    if not hit:
        return None
    hit.sort(key=lambda a: (-max((v.epss or 0) + (1 if v.kev else 0) for v in by_server[a]), ctx.assets[a].name if a in ctx.assets else a))
    rows, items, since, kev_n = [], [], [], 0
    for aid in hit:
        a, item = ctx.assets.get(aid), cand[aid]
        worst = max(by_server[aid], key=lambda v: ((1 if v.kev else 0), v.epss or 0, v.cvss or 0))
        kev_n += sum(1 for v in by_server[aid] if v.kev)
        ips = ", ".join(map(str, ((a.properties or {}).get("public_ips") or [])[:2])) if a else ""
        rows.append([cell(item["name"], _where(a), bold=True), cell(ips or "public address", mono=bool(ips)),
                     cell(", ".join(remote[aid][:4]), tone="bad", bold=True),
                     cell(worst.cve_id, f"{worst.package} {worst.version} · {_flaw_tags(worst)}", mono=True),
                     cell(", ".join(dict.fromkeys(unsupported[aid]))[:60])])
        first = max(min(v.first_seen for v in by_server[aid]), a.first_seen if a else ctx.now)
        items.append(Item(ctx.owner_of_asset(a), first))
        since.append(first)
    n = len(hit)
    top = ctx.assets.get(hit[0])
    chain = [{"title": "Internet", "sub": "any address"},
             {"title": (cand[hit[0]]["network_controls"] or ["network rules"])[0], "sub": f"allow {', '.join(remote[hit[0]][:2])} from *"},
             {"title": cand[hit[0]]["name"], "sub": f"{by_server[hit[0]][0].cve_id}, no login needed", "hot": True}]
    reach = []
    if top is not None:
        reach = [ctx.assets[t].name for (t,) in ctx.db.execute(select(Relationship.target_id).where(
            Relationship.source_id == top.id, Relationship.type.in_(("has_access", "connects_to", "uses_identity"))).limit(3))
            if t in ctx.assets]
    if reach:
        chain.append({"title": "What it can reach", "sub": ", ".join(reach), "hot": False})
    ports = sorted({p for aid in hit for p in remote[aid]})
    ctrl = sorted({c for aid in hit for c in cand[aid]["network_controls"]})[:3]
    pkgs = sorted({f"{v.package}" for aid in hit for v in by_server[aid]})[:4]
    return Theme(
        key="takeover", severity="critical",
        title=f"{plural(n, 'internet-facing server is', 'internet-facing servers are')} one step from takeover",
        areas=["Servers", "Network", "Software flaws"], noun="servers" if n != 1 else "server", affected=n,
        lead=(f"{'This server meets' if n == 1 else 'Each of these servers meets'} three conditions at once: <b>remote login is open to the whole internet</b>, "
              "it runs <b>software with a flaw attackers are known to use or very likely to use</b>, and its "
              "<b>operating system or main runtime is past end of support</b>. Any one of these is a finding. Together "
              "they mean an attacker needs no password and no inside help."),
        summary=(f"{'It allows' if n == 1 else 'Each allows'} remote login from anywhere, runs software with a flaw attackers already use, "
                 "and is past end of support. Closing remote access removes most of the risk today."),
        short="Servers one step from takeover",
        columns=["Server", "Public address", "Open to everyone", "Worst exploited flaw", "Unsupported"],
        col_widths=["19%", "14%", "17%", "34%", "16%"], rows=rows, total_rows=n,
        impact=("Whoever controls " + ("this server" if n == 1 else "one of these servers") + " is inside your network. Ransomware groups use "
                "exactly these flaws" + (f"; {kev_n} of the flaws listed {'is' if kev_n == 1 else 'are'} on the CISA list of flaws in active use."
                                         if kev_n else ".")),
        plan=[{"when": "today", "effort": "1 hour",
               "text": f"Remove \"allow from any address\" for {', '.join(ports[:4])} on {', '.join(ctrl) or 'the network rules'}. "
                       "Use a bastion, VPN or a named address list."},
              {"when": "this_week", "effort": "1-2 days",
               "text": f"Install the updates that fix the known-exploited flaws ({', '.join(pkgs)}); take a server off the "
                       "internet if its service is no longer used."},
              {"when": "this_quarter", "effort": "weeks",
               "text": "Replace or upgrade the unsupported systems: " + "; ".join(dict.fromkeys(
                   u for aid in hit for u in unsupported[aid]))[:160] + "."}],
        fixed_when=("no rule allows these ports from any address, the next scan no longer finds the exploited flaws, and "
                    "the unsupported software is replaced. Sentrigis re-checks automatically and the next report shows the result."),
        sources=[_src_cloud(ctx), _src_agent(ctx), _src_feeds(ctx)], found_by=["Cloud settings", "Agent", "Flaw feeds"],
        effort="Hours, then days", chain=chain, chain_caption=f"HOW AN ATTACK WOULD RUN · {cand[hit[0]]['name']}",
        items=items, untracked=False, row_cap=5)


# ----------------------------------------------------------------------------- exploited flaws, the shortlist
@theme("exploited", needs=(VULNS,))
def exploited_flaws(ctx: Ctx) -> Theme | None:
    """KEV or EPSS > 0.5, internet-facing, fix available. Grouped by the update that fixes them."""
    base = [Vulnerability.status == "open", _exploited(), Vulnerability.internet_exposed.is_(True)]
    flaws = list(ctx.db.scalars(select(Vulnerability).where(*base, Vulnerability.fixed_version.is_not(None))
                                .order_by(Vulnerability.first_seen)))
    if not flaws:
        return None
    no_fix = ctx.db.scalar(select(func.count()).select_from(Vulnerability).where(*base, Vulnerability.fixed_version.is_(None))) or 0
    devices, netdevs = _names(ctx, flaws)
    groups: dict[tuple[str, str], list[Vulnerability]] = defaultdict(list)
    for v in flaws:
        groups[(v.package, v.fixed_version or "")].append(v)
    systems = {(v.asset_id or v.device_id or v.network_device_id) for v in flaws}
    overdue = 0
    rows, items = [], []
    ordered = sorted(groups.items(), key=lambda kv: (-sum(1 for v in kv[1] if v.kev), min(
        vuln_sla.fix_due(v.first_seen, v.severity, kev=bool(v.kev), now=ctx.now)["due_at"] for v in kv[1]), kv[0]))
    for n, ((pkg, fixed), vs) in enumerate(ordered, 1):
        dues = [vuln_sla.fix_due(v.first_seen, v.severity, kev=bool(v.kev), now=ctx.now) for v in vs]
        od = [d["overdue_days"] for d in dues if d["overdue_days"]]
        overdue += len(od)
        where = list(dict.fromkeys(_vuln_system(ctx, v, devices, netdevs) for v in vs))
        cves = list(dict.fromkeys(v.cve_id for v in vs))
        best = max(vs, key=lambda v: (1 if v.kev else 0, v.epss or 0))
        due = min(d["due_at"] for d in dues)
        rows.append([cell(n, bold=True),
                     cell(f"{clip(pkg, 40)} to {fixed}", ", ".join(cves[:2]) + (f" +{len(cves) - 2}" if len(cves) > 2 else "")
                          + f" · {_flaw_tags(best)}", bold=True),
                     cell(", ".join(where[:2]) + (f" +{len(where) - 2} more" if len(where) > 2 else "")),
                     cell(len(vs)),
                     cell(f"Overdue {max(od)} d", tone="bad", bold=True) if od else cell(short_day(due))])
    for v in flaws:
        items.append(Item(_vuln_owner(ctx, v), v.first_seen))
    updates = len(groups)
    srcs = Counter(SOURCE_LABEL.get(v.source, v.source) for v in flaws)
    rate = {s: vuln_sla.sla_days(s) for s in ("critical", "high")}
    fixed_n = ctx.db.scalar(select(func.count()).select_from(Vulnerability).where(
        Vulnerability.status == "resolved", _exploited(), Vulnerability.internet_exposed.is_(True),
        Vulnerability.resolved_at >= ctx.start, Vulnerability.resolved_at < ctx.now)) or 0
    return Theme(
        key="exploited", severity="high",
        title=f"{plural(len(flaws), 'flaw')} that attackers already use, on systems the internet can reach",
        areas=["Software flaws", "Servers", "Internet-facing"], noun="systems" if len(systems) != 1 else "system",
        affected=len(systems),
        lead=(f"This theme keeps only the flaws that matter first: on the CISA list of flaws in active use or very likely to "
              f"be exploited (EPSS above 50%), on a system reachable from the internet, with a fix published. "
              f"<b>{plural(updates, 'update')} {'closes' if updates == 1 else 'close'} "
              f"{'it' if len(flaws) == 1 else 'all ' + format(len(flaws), ',')}</b>, so the list below is ordered by update, not by flaw."
              + (f" {plural(no_fix, 'more exploited flaw')} on internet-facing systems "
                 f"{'has' if no_fix == 1 else 'have'} no fix published yet and {'is' if no_fix == 1 else 'are'} not listed here."
                 if no_fix else "")),
        summary=(f"Out of all open findings, {len(flaws):,} {'is' if len(flaws) == 1 else 'are'} on the CISA list of flaws in active use "
                 f"(or very likely to be used), {'sits' if len(flaws) == 1 else 'sit'} on an internet-facing system and "
                 f"{'has' if len(flaws) == 1 else 'have'} a fix available."),
        short="Exploited flaws, internet-facing",
        columns=["", "Update", "Where", "Closes", "Fix by"], col_widths=["4%", "44%", "28%", "9%", "15%"],
        rows=rows, total_rows=updates, rows_caption=f"THE {updates} UPDATE{'S' if updates != 1 else ''}",
        numbers=[{"value": f"{len(flaws):,}", "label": "known exploited, internet-facing, fix ready"},
                 {"value": updates, "label": (f"update closes {'it' if len(flaws) == 1 else 'all ' + format(len(flaws), ',')}" if updates == 1
                                                      else f"updates close all {len(flaws):,}")},
                 {"value": overdue, "label": "past their fix-by date", "tone": "bad" if overdue else None}],
        impact="These are the flaws ransomware and data-theft groups scan the internet for. Many allow code to run with no login.",
        plan=[{"when": "this_week", "effort": "1-3 days",
               "text": f"Install the {plural(updates, 'update')} listed, starting with the ones past their fix-by date "
                       f"(closes {len(flaws):,} exploited flaws)."}],
        fixed_when="the next scan of each system no longer finds these flaws. Sentrigis re-checks automatically.",
        sources=[_src_agent(ctx), _src_external(ctx), _src_feeds(ctx),
                 {"name": f"Fix-by dates from the fixed rule: critical {rate['critical']} days, high {rate['high']}, "
                          f"known exploited {vuln_sla.KEV_DEFAULT_DAYS} (or the CISA date)", "as_of": "today"}],
        found_by=[s for s, _ in srcs.most_common(3)], effort=f"{plural(updates, 'update')}", items=items, fixed=fixed_n, measure=len(flaws), measure_noun="flaws")


# ----------------------------------------------------------------------------- storage anyone can read
PUBLIC_STORAGE_RULES = ("AZ-STG-001", "AWS-S3-001", "GCP-GCS-001")
# A storage name can only hint at what it holds: Sentrigis never opens or reads the files.
NAME_HINTS = (("ID documents", r"passport|id[-_]?scan|kyc|identity|\bbvn\b|\bnin\b|national[-_]?id"),
              ("invoices", r"invoice|billing|receipt"), ("backups", r"backup|bkp|dump|snapshot|archive"),
              ("customer data", r"customer|client|crm"), ("exports", r"export|extract"),
              ("HR files", r"payroll|employee|staff|\bhr[-_]"), ("finance", r"finance|ledger|accounts"))


def _name_hints(name: str) -> list[str]:
    return [label for label, pat in NAME_HINTS if re.search(pat, name.lower())]


@theme("storage", needs=(CLOUD,))
def public_storage(ctx: Ctx) -> Theme | None:
    found = ctx.open_findings(PUBLIC_STORAGE_RULES)
    if not found:
        return None
    rows, items, hinted, marked = [], [], 0, 0
    for f in found:
        a = f.asset
        hints = _name_hints(a.name)
        hinted += bool(hints)
        marked += bool(a.sensitive_data)
        why = {"AZ-STG-001": "blob containers allow anonymous read", "AWS-S3-001": "bucket policy or ACL allows everyone",
               "GCP-GCS-001": "bucket grants access to all users"}.get(f.rule_id, clip(f.title, 50))
        tag = ("marked sensitive in your inventory" if a.sensitive_data else
               (f"names suggest {', '.join(hints[:2])}" if hints else "no hint from the name"))
        rows.append([cell(a.name, _where(a), bold=True), cell(why), cell(tag, tone="warn" if hints or a.sensitive_data else None),
                     cell(short_day(f.first_seen))])
        items.append(Item(ctx.owner_of_asset(a), f.first_seen))
    n = len(found)
    return Theme(
        key="storage", severity="critical",
        title=f"Files in {plural(n, 'storage location')} can be downloaded without a password",
        areas=["Cloud storage", "Data exposure"], noun="storage locations" if n != 1 else "storage location", affected=n,
        lead=(("This storage location answers" if n == 1 else "These storage locations answer") + " anyone on the internet who knows or guesses the "
              "address. Sentrigis judged this from the <b>access settings</b> of each location. It did not open or read any file, so what each one holds is "
              "not known; where the name suggests something, that is only a hint."),
        summary=(f"{plural(n, 'storage location')} {'answers' if n == 1 else 'answer'} anyone on the internet"
                 + (f"; {hinted} {'has a name that suggests' if hinted == 1 else 'have names that suggest'} documents, backups or exports."
                    if hinted else ".")),
        short="Storage anyone can read",
        columns=["Storage location", "Why it is public", "What it may hold", "Open since"], col_widths=["28%", "30%", "28%", "14%"],
        rows=rows, total_rows=n,
        impact=("Anyone who finds the address can download what is stored, with no login and no trace in your own logs. "
                "Customer files, backups and exports are the usual contents of such locations."),
        plan=[{"when": "today", "effort": "1 hour",
               "text": f"Turn off public access on the {plural(n, 'location')} listed, starting with the ones whose names suggest "
                       "personal or financial files. Share files with expiring links instead."},
              {"when": "this_week", "effort": "1 day",
               "text": "Check the access logs of each location for downloads by unknown addresses and decide whether a data-breach "
                       "notice is needed."},
              {"when": "this_quarter", "effort": "days",
               "text": "Block public access at account or subscription level so a new location cannot be made public by mistake."}],
        fixed_when="the access setting no longer allows public reads. Sentrigis re-checks on every cloud scan.",
        sources=[_src_cloud(ctx)], found_by=["Cloud settings"], effort="Hours",
        extra_title="WHAT THIS PAGE DOES NOT SAY",
        extra_text="Sentrigis does not read file contents. A location is listed because its access setting allows the public to "
                   "read it, whatever it holds.",
        items=items, fixed=ctx.fixed_findings(PUBLIC_STORAGE_RULES))


# ----------------------------------------------------------------------------- databases reachable from the internet
DB_ALLOW_ALL = ("AZ-SQL-003", "AZ-PG-001", "AZ-MYSQL-001", "GCP-SQL-001")
DB_PUBLIC = DB_ALLOW_ALL + ("AZ-SQL-001", "AZ-COSMOS-001", "AZ-REDIS-003", "AZ-SQLMI-001", "AWS-RDS-001", "GCP-SQL-002")
DB_TYPES = ("sql_server", "sql_database", "sql_managed_instance", "postgresql_server", "mysql_server", "cosmos_account",
            "redis_cache", "rds_instance", "cloud_sql_instance")


@theme("databases", needs=(CLOUD,))
def databases_open(ctx: Ctx) -> Theme | None:
    found = ctx.open_findings(DB_PUBLIC)
    if not found:
        return None
    by_asset: dict[str, list[Finding]] = defaultdict(list)
    for f in found:
        by_asset[f.asset_id].append(f)
    total = ctx.db.scalar(select(func.count()).select_from(Asset).where(Asset.type.in_(DB_TYPES), Asset.removed_at.is_(None))) or 0
    n = len(by_asset)
    all_open = [aid for aid, fs in by_asset.items() if any(f.rule_id in DB_ALLOW_ALL for f in fs)]
    rows, items = [], []
    for aid, fs in sorted(by_asset.items(), key=lambda kv: (kv[0] not in all_open, ctx.assets[kv[0]].name if kv[0] in ctx.assets else kv[0])):
        a = ctx.assets.get(aid) or fs[0].asset
        allow_all = aid in all_open
        rows.append([cell(a.name, f"{a.type.replace('_', ' ')} · {_where(a)}", bold=True),
                     cell("Every address (0.0.0.0 - 255.255.255.255)" if allow_all else clip(fs[0].title, 60),
                          tone="bad" if allow_all else None, bold=allow_all),
                     cell(short_day(min(f.first_seen for f in fs)))])
        items.append(Item(ctx.owner_of_asset(a), min(f.first_seen for f in fs)))
    sev = "critical" if all_open else "high"
    return Theme(
        key="databases", severity=sev,
        title=f"{n} of {plural(max(total, n), 'database')} {'accepts' if n == 1 else 'accept'} connections from the internet",
        areas=["Databases", "Network"], noun="databases" if n != 1 else "database", affected=n,
        lead=(("This database can be reached" if n == 1 else "These databases can be reached") + " from outside your network. A password, a guessed one or a leaked one, is then the "
              "only barrier."
              + (f" <b>{plural(len(all_open), 'database')} {'accepts' if len(all_open) == 1 else 'accept'} connections from every "
                 "address.</b>" if all_open else "")),
        summary=(f"{n} of {plural(max(total, n), 'database')} {'accepts' if n == 1 else 'accept'} connections from the internet"
                 + ((f", {'it' if n == 1 else str(len(all_open)) + ' of them'} from every address.") if all_open else ". A guessed or leaked password is the only barrier.")),
        short="Databases open to the internet",
        columns=["Database", "How it is open", "Open since"], col_widths=["34%", "50%", "16%"], rows=rows, total_rows=n,
        impact="A database facing the internet is found and tried within hours. Orders, customers and payment records usually sit here.",
        plan=([{"when": "today", "effort": "15 min",
                "text": "Remove the allow-all firewall rule on " + ", ".join(ctx.assets[a].name for a in all_open[:3] if a in ctx.assets)
                        + "."}] if all_open else [])
             + [{"when": "this_week", "effort": "2 days",
                 "text": "Give the other databases private access (private endpoint or VPN) and replace personal address rules "
                         "with it."}],
        fixed_when="no firewall rule or public setting lets the internet reach the database. Sentrigis re-checks on every cloud scan.",
        sources=[_src_cloud(ctx)], found_by=["Cloud settings"], effort="Minutes to days", items=items,
        fixed=ctx.fixed_findings(DB_PUBLIC))


# ----------------------------------------------------------------------------- too many admins, keys that never rotate
ADMIN_RULES = ("AWS-IAM-006", "AWS-IAM-007", "AWS-IAM-001", "AZ-ID-001", "AZ-SUB-001", "GCP-IAM-001", "GCP-IAM-005",
               "GCP-IAM-003", "AWS-IAM-002", "AWS-IAM-004")
KEY_RULES = ("AWS-IAM-005", "GCP-IAM-002")
IAM_PLAIN = {"AWS-IAM-006": "user can change everything", "AWS-IAM-007": "role can change everything",
             "AWS-IAM-001": "root account has no MFA", "AWS-IAM-002": "root account has active keys",
             "AWS-IAM-004": "console user without MFA", "AWS-IAM-005": "access key not rotated in 90 days",
             "AZ-ID-001": "identity is Owner or Contributor of the subscription", "AZ-SUB-001": "too many subscription Owners",
             "GCP-IAM-001": "service account has admin rights", "GCP-IAM-002": "service account key not rotated in 90 days",
             "GCP-IAM-003": "role granted to everyone", "GCP-IAM-005": "too many Owner role holders"}


@theme("iam", needs=(CLOUD,))
def admins_and_keys(ctx: Ctx) -> Theme | None:
    found = ctx.open_findings(ADMIN_RULES + KEY_RULES)
    if not found:
        return None
    # one row per account: the same identity can exist in several subscriptions or projects
    by_asset: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for f in found:
        by_asset[(f.asset.name.lower(), f.asset.provider)].append(f)
    n = len(by_asset)
    admins = {k for k, fs in by_asset.items() if any(f.rule_id in ADMIN_RULES for f in fs)}
    keys = {k for k, fs in by_asset.items() if any(f.rule_id in KEY_RULES for f in fs)}
    if admins and keys:
        title = f"{plural(len(admins | keys), 'account')} can change everything or hold keys that never rotate"
    elif admins:
        title = f"{plural(len(admins), 'account')} can change everything in your cloud"
    else:
        title = f"{plural(len(keys), 'access key')} {'has' if len(keys) == 1 else 'have'} not been rotated in 90 days"
    worst = "critical" if any(f.severity == "critical" for f in found) else "high"
    rows, items = [], []
    order = sorted(by_asset.items(), key=lambda kv: (min(SEV_RANK.get(f.severity, 9) for f in kv[1]), -len(kv[1]), kv[0]))
    for _, fs in order:
        a = fs[0].asset
        scoped = len({f.asset_id for f in fs}) > 1  # several roles or scopes: name where each one applies

        def line(f: Finding, scoped: bool = scoped) -> str:
            text = IAM_PLAIN.get(f.rule_id, clip(f.title, 50))
            scope = f.asset.subscription_name or f.asset.resource_group or f.asset.region
            return f"{text} ({scope})" if scoped and scope else text

        what = "; ".join(dict.fromkeys(line(f) for f in fs))
        first = min(f.first_seen for f in fs)
        rows.append([cell(a.name, f"{a.type.replace('_', ' ')} · {_where(a)}", bold=True), cell(clip(what, 160)), cell(short_day(first))])
        owner = next((o for o in (ctx.owner_of_asset(f.asset) for f in fs) if o), None)
        items.append(Item(owner, first))
    fixed_accounts = {(x.name.lower(), x.provider) for x in ctx.fixed_assets(ADMIN_RULES + KEY_RULES)} - set(by_asset)
    return Theme(
        key="iam", severity=worst, title=title, areas=["Identity", "Access keys"],
        noun="accounts" if n != 1 else "account", affected=n,
        lead=("Powerful accounts and old keys are what attackers look for after the first break-in: one stolen key with full "
              "rights is enough to read, change or delete everything. " + ("It holds" if n == 1 else "Each holds") + " full or very broad rights, or has "
              "keys that have not been replaced in 90 days."),
        summary=f"{plural(n, 'account')} {'holds' if n == 1 else 'hold'} full cloud rights or keys that were never rotated. One stolen key would be enough.",
        short="Admins and old keys",
        columns=["Account or role", "What is wrong", "Open since"], col_widths=["34%", "50%", "16%"], rows=rows, total_rows=n,
        impact="A stolen key with full rights gives an attacker everything the account can reach, and old keys are the ones most likely to have leaked.",
        plan=[{"when": "today", "effort": "30 min",
               "text": "Disable the keys that are no longer used and switch on MFA for every console user and the root account."},
              {"when": "this_week", "effort": "2 days",
               "text": "Replace the keys that are still needed with new ones and remove full-rights roles from accounts that do not need them."},
              {"when": "this_quarter", "effort": "weeks",
               "text": "Give rights through groups with the least access needed and rotate keys on a schedule."}],
        fixed_when="no account holds full rights without a reason, every key is under 90 days old and MFA is on. Sentrigis re-checks on every cloud scan.",
        sources=[_src_cloud(ctx)], found_by=["Cloud settings"], effort="Hours to days", items=items,
        fixed=len(fixed_accounts))


# ----------------------------------------------------------------------------- software past end of support
EOL_RULES = ("AZ-APP-009", "AZ-FN-009", "AZ-PG-007", "AZ-MYSQL-007", "AZ-REDIS-005", "AZ-PG-008", "AZ-MYSQL-008")
NET_EOS_RULE = "NET-FW-001"


@theme("eol", any_of=(CLOUD, VULNS, ENDPOINTS, ASSETS))
def past_end_of_support(ctx: Ctx) -> Theme | None:
    """Cloud runtimes and engines, network firmware, operating systems and runtimes installed on computers and servers."""
    rows: list[tuple[datetime, list[dict]]] = []
    items: list[Item] = []
    seen_assets: set[str] = set()
    sources = []
    if ctx.has(CLOUD):
        for f in ctx.open_findings(EOL_RULES):
            seen_assets.add(f.asset_id)
            ev = f.evidence or {}
            rows.append((f.first_seen, [cell(f.asset.name, _where(f.asset), bold=True),
                                        cell(clip(f.title, 70)), cell(str(ev.get("eol_date") or "")), cell("Cloud settings")]))
            items.append(Item(ctx.owner_of_asset(f.asset), f.first_seen))
        sources.append(_src_cloud(ctx))
    if ctx.has(VULNS):
        for v in ctx.db.scalars(select(Vulnerability).where(Vulnerability.source == "eol", Vulnerability.status == "open")):
            if v.asset_id in seen_assets:
                continue
            seen_assets.add(v.asset_id or "")
            ev = v.evidence or {}
            rows.append((v.first_seen, [cell(v.asset.name if v.asset else "unknown", _where(v.asset), bold=True),
                                        cell(clip(v.title, 70)), cell(str(ev.get("eol_date") or "")), cell("End-of-support check")]))
            items.append(Item(ctx.owner_of_asset(v.asset), v.first_seen))
    if ctx.has(ASSETS):
        for f in ctx.open_findings((NET_EOS_RULE,)):
            ev = f.evidence or {}
            rows.append((f.first_seen, [cell(f.asset.name, "Network device", bold=True),
                                        cell(f"Firmware {ev.get('firmware') or ''} is past vendor support".replace("  ", " ")),
                                        cell(str(ev.get("end_of_support") or "")), cell("Network discovery")]))
            items.append(Item(ctx.owner_of_asset(f.asset), f.first_seen))
    if ctx.has(ENDPOINTS):
        sw: dict[str, list[tuple[str, str]]] = defaultdict(list)
        devs = list(ctx.db.scalars(select(Device).where(Device.status == "active")))
        by_id = {d.id: d for d in devs}
        for dev_id, name, ver in ctx.db.execute(select(DeviceSoftware.device_id, DeviceSoftware.name, DeviceSoftware.version).where(
                or_(*[DeviceSoftware.name.ilike(p) for p in ("php%", "node%", "python%", "ruby%")]))):
            ev = _software_eol(name, ver)
            if ev and dev_id in by_id:
                sw[dev_id].append((ev["runtime"], ev["eol_date"]))
        for d in devs:
            os_ev = eol.os_eol_check(d.os_name, d.os_version)
            for label, when in ([(os_ev["os"], os_ev["eol_date"])] if os_ev else []) + list(dict.fromkeys(sw.get(d.id, []))):
                rows.append((d.enrolled_at, [cell(d.hostname, f"{(d.device_class or 'computer').replace('_', ' ')} · agent", bold=True),
                                             cell(f"{label} is past end of support"), cell(when), cell("Sentrigis agent")]))
                items.append(Item(ctx.owner_of_device(d), d.enrolled_at))
        sources.append(_src_agent(ctx))
    n = len(rows)
    if not n:
        return None
    rows.sort(key=lambda r: (r[1][2]["text"] or "9999", r[1][0]["text"]))
    oses = sum(1 for _, r in rows if r[1]["text"].startswith(("Windows", "Ubuntu", "Debian", "CentOS", "Red Hat", "Amazon")))
    sources.append({"name": "End-of-support dates (endoflife.date, bundled table)", "as_of": "bundled with the release"})
    return Theme(
        key="eol", severity="high", title=f"{plural(n, 'system runs', 'systems run')} software that no longer gets security fixes",
        areas=["Software", "Servers", "Computers"], noun="systems" if n != 1 else "system", affected=n,
        lead=("The vendor no longer publishes security fixes for the operating system, runtime, database engine or firmware "
              "below. Every new flaw found in them stays open, so the risk grows with time even if nothing changes on your side."),
        summary=f"{plural(n, 'system')} run{'s' if n == 1 else ''} software past its end of support: no new security fixes will come.",
        short="End-of-support software",
        columns=["System", "What", "Support ended", "Found by"], col_widths=["26%", "42%", "16%", "16%"],
        rows=[r for _, r in rows], total_rows=n,
        impact="Unsupported software cannot be made safe by updates. Attackers keep a list of these versions and look for them first.",
        plan=[{"when": "this_week", "effort": "days",
               "text": "Decide for each system: upgrade, replace or switch it off. Put the ones facing the internet first."},
              {"when": "this_quarter", "effort": "weeks",
               "text": "Replace or upgrade the listed systems" + (f" ({oses} operating system{'s' if oses != 1 else ''})" if oses else "") + "."}],
        fixed_when="no listed system runs an unsupported version. Sentrigis re-checks on every scan and agent report.",
        sources=sources, found_by=["Cloud settings", "Agent", "Network discovery"], effort="Weeks", items=items, untracked=False,
        fixed=ctx.fixed_findings(EOL_RULES + (NET_EOS_RULE,)) if ctx.has(CLOUD) else None)


# ----------------------------------------------------------------------------- laptops a thief could read
@theme("laptops", needs=(ENDPOINTS,))
def unprotected_laptops(ctx: Ctx) -> Theme | None:
    """Laptops and desktops with disk encryption or protection off (the agent's posture checks)."""
    devs = list(ctx.db.scalars(select(Device).where(Device.status == "active")))
    hit: list[tuple[Device, list[str]]] = []
    for d in devs:
        if (d.device_class or "workstation") != "workstation":
            continue
        codes = [i["code"] for i in device_svc.device_issues(d, ctx.now) if i["code"] in ("disk_encryption_off", "antivirus_off")]
        if codes:
            hit.append((d, codes))
    if not hit:
        return None
    words = {"disk_encryption_off": "disk not encrypted", "antivirus_off": "no protection running"}
    hit.sort(key=lambda x: (-len(x[1]), x[0].hostname.lower()))
    rows, items = [], []
    for d, codes in hit:
        owner = ctx.owner_of_device(d)
        rows.append([cell(d.hostname, f"{d.os_name or d.os_family}".strip(), bold=True),
                     cell(owner.name if owner else "Unassigned"),
                     cell(", ".join(words[c] for c in codes), tone="bad" if len(codes) > 1 else "warn"),
                     cell(short_day(d.last_seen_at) if d.last_seen_at else "never")])
        items.append(Item(owner, d.enrolled_at))
    n = len(hit)
    no_enc = sum(1 for _, c in hit if "disk_encryption_off" in c)
    no_av = sum(1 for _, c in hit if "antivirus_off" in c)
    # since last: the check-in history keeps the issue codes of each device, so last period's count is known
    now_ids = {d.id for d, _ in hit}
    last_ids = _laptops_last(ctx, devs)
    movement = None
    if last_ids is not None:
        new = len(now_ids - last_ids)
        movement = {"new": new, "fixed": len(last_ids - now_ids), "unchanged": len(now_ids & last_ids)}
    return Theme(
        key="laptops", severity="high",
        title=(f"{plural(n, 'laptop or desktop')} {'is' if n == 1 else 'are'} readable by a thief or open to malware" if no_enc and no_av
               else f"{plural(n, 'laptop or desktop', 'laptops or desktops')} a thief could read" if no_enc
               else f"{plural(n, 'laptop or desktop')} {'runs' if n == 1 else 'run'} without protection"),
        areas=["Computers", "Data protection"], noun="computers" if n != 1 else "computer", affected=n,
        lead=" ".join(x for x in (
            f"{plural(no_enc, 'computer')} {'has' if no_enc == 1 else 'have'} <b>disk encryption off</b>: whoever finds a lost or "
            f"stolen one can read everything on it." if no_enc else "",
            f"{plural(no_av, 'computer')} {'has' if no_av == 1 else 'have'} <b>no protection running</b>." if no_av else "",
            "Reported by the Sentrigis agent on each computer.") if x),
        summary=" and ".join(x for x in (
            f"{plural(no_enc, 'computer')} could be read by a thief" if no_enc else "",
            f"{plural(no_av, 'computer')} {'runs' if no_av == 1 else 'run'} without protection" if no_av else "") if x) + ".",
        short="Laptops a thief could read",
        columns=["Computer", "Owner", "Problem", "Last seen"], col_widths=["28%", "24%", "34%", "14%"], rows=rows, total_rows=n,
        impact="A lost laptop with an unencrypted disk is a data breach. A computer without protection is the easiest way into the rest of the network.",
        plan=[{"when": "this_week", "effort": "2 days",
               "text": (lambda parts: parts[0][0].upper() + parts[0][1:] + ("; " + "; ".join(parts[1:]) if len(parts) > 1 else "") + ".")(
                   [p for p in (f"turn on disk encryption on {plural(no_enc, 'computer')}" if no_enc else "",
                                f"switch protection back on for {plural(no_av, 'computer')}" if no_av else "") if p])},
              {"when": "this_quarter", "effort": "days",
               "text": "Enforce encryption and protection from your device management so a new computer cannot go without."}],
        fixed_when="the agent reports disk encryption and protection on for each listed computer.",
        sources=[_src_agent(ctx)], found_by=["Agent"], effort="Days", items=items, movement=movement,
        untracked=movement is None)


def _laptops_last(ctx: Ctx, devs: list[Device]) -> set[str] | None:
    """Devices that had one of the two problems in their last check-in before the period started (None: no history)."""
    sub = (select(DevicePostureSnapshot.device_id, func.max(DevicePostureSnapshot.received_at).label("at"))
           .where(DevicePostureSnapshot.received_at < ctx.start).group_by(DevicePostureSnapshot.device_id).subquery())
    rows = ctx.db.execute(select(DevicePostureSnapshot.device_id, DevicePostureSnapshot.issues).join(
        sub, (DevicePostureSnapshot.device_id == sub.c.device_id) & (DevicePostureSnapshot.received_at == sub.c.at))).all()
    if not rows:
        return None
    return {dev_id for dev_id, issues in rows if {"disk_encryption_off", "antivirus_off"} & set(issues or [])}


# ----------------------------------------------------------------------------- old encryption accepted
TLS_EXTERNAL = ("tls-sslv3", "tls-tls10", "tls-tls11", "tls-weak-rc4", "tls-weak-3des", "tls-weak-export", "tls-weak-null",
                "tls-weak-anonymous-dh")
TLS_CLOUD = ("AZ-STG-002", "AZ-STG-003", "AZ-SQL-005", "AZ-APP-001", "AZ-APP-002", "AZ-FN-001", "AZ-FN-002", "AZ-PG-003",
             "AZ-PG-004", "AZ-MYSQL-003", "AZ-MYSQL-004", "AZ-COSMOS-003", "AZ-REDIS-002", "AZ-SQLMI-002", "AWS-S3-003",
             "GCP-SQL-003")


@theme("tls", any_of=(CLOUD, EXTERNAL))
def old_encryption(ctx: Ctx) -> Theme | None:
    svc: dict[str, dict] = {}
    sources, found_by = [], []
    fixed_names: set[str] = set()

    def add(name: str, sub: str | None, what: str, first, where: str, owner) -> None:
        d = svc.setdefault(name, {"sub": sub, "what": [], "first": first, "where": [], "owner": owner})
        d["what"].append(what)
        d["first"] = min(d["first"], first)
        if where not in d["where"]:
            d["where"].append(where)
        d["owner"] = d["owner"] or owner

    if ctx.has(EXTERNAL):
        for f in ctx.db.scalars(select(ExternalFinding).where(ExternalFinding.status == "open", ExternalFinding.check_id.in_(TLS_EXTERNAL))
                                .order_by(ExternalFinding.first_seen)):
            add(f.host, f.ip or None, clip(f.title, 70), f.first_seen, "Internet scan", None)
        fixed_names |= set(ctx.db.scalars(select(ExternalFinding.host).where(
            ExternalFinding.check_id.in_(TLS_EXTERNAL), ExternalFinding.status == "resolved",
            ExternalFinding.resolved_at >= ctx.start, ExternalFinding.resolved_at < ctx.now)))
        sources.append(_src_external(ctx))
        found_by.append("Internet scan")
    if ctx.has(CLOUD):
        for f in ctx.open_findings(TLS_CLOUD):
            add(f.asset.name, _where(f.asset), clip(f.title, 70), f.first_seen, "Cloud settings", ctx.owner_of_asset(f.asset))
        fixed_names |= {x.name for x in ctx.fixed_assets(TLS_CLOUD)}
        sources.append(_src_cloud(ctx))
        found_by.append("Cloud settings")
    services = len(svc)
    if not services:
        return None
    rows = [[cell(name, d["sub"], bold=True), cell("; ".join(dict.fromkeys(d["what"]))), cell(short_day(d["first"])),
             cell(", ".join(d["where"]))] for name, d in sorted(svc.items())]
    items = [Item(d["owner"], d["first"]) for d in svc.values()]
    fixed = len(fixed_names - set(svc))
    return Theme(
        key="tls", severity="medium", title=f"{plural(services, 'service')} still {'accepts' if services == 1 else 'accept'} old or unencrypted connections",
        areas=["Encryption", "Network"], noun="services" if services != 1 else "service", affected=services,
        lead=(("This service accepts" if services == 1 else "These services accept") + " TLS 1.0 or 1.1, weak ciphers, or plain HTTP, or do not require HTTPS or TLS 1.2. Modern "
              "browsers and auditors reject them, and an attacker on the network path can read or change the traffic."),
        summary=f"{plural(services, 'service')} accept{'s' if services == 1 else ''} old encryption or plain connections.",
        short="Old encryption accepted",
        columns=["Service", "What is accepted", "Open since", "Found by"], col_widths=["30%", "40%", "14%", "16%"],
        rows=rows, total_rows=services,
        impact="A missing standard setting that auditors check and that makes other attacks easier. PCI DSS requires TLS 1.2 or later.",
        plan=[{"when": "this_week", "effort": "1 day", "text": "Require HTTPS and TLS 1.2 or later on each listed service."},
              {"when": "this_quarter", "effort": "days", "text": "Remove the old protocol and cipher settings from templates so new services start safe."}],
        fixed_when="the next scan finds only TLS 1.2 or later on each listed service.",
        sources=sources, found_by=found_by, effort="Hours to days", items=items, fixed=fixed)


# ----------------------------------------------------------------------------- email domain can be spoofed
EMAIL_CHECKS = ("rep.spf_missing", "rep.spf_allow_all", "rep.spf_multiple", "rep.dmarc_missing", "rep.dmarc_policy_none",
                "rep.dmarc_invalid", "rep.dmarc_multiple", "rep.dkim_not_found")
EMAIL_WORDS = {"rep.spf_missing": "no SPF record", "rep.spf_allow_all": "SPF allows every sender", "rep.spf_multiple": "more than one SPF record",
               "rep.dmarc_missing": "no DMARC record", "rep.dmarc_policy_none": "DMARC is monitor-only (p=none)",
               "rep.dmarc_invalid": "DMARC record is invalid", "rep.dmarc_multiple": "more than one DMARC record",
               "rep.dkim_not_found": "no DKIM key found"}


@theme("email", needs=(EXTERNAL,))
def email_spoofing(ctx: Ctx) -> Theme | None:
    found = list(ctx.db.scalars(select(ReputationFinding).where(ReputationFinding.status == "open",
                                                                ReputationFinding.check_id.in_(EMAIL_CHECKS)).order_by(ReputationFinding.first_seen)))
    # the weak checks (DKIM not found on common selectors) alone do not make a domain spoofable
    strong = [f for f in found if f.check_id != "rep.dkim_not_found"]
    if not strong:
        return None
    by_domain: dict[str, list[ReputationFinding]] = defaultdict(list)
    for f in found:
        by_domain[f.domain].append(f)
    for d in list(by_domain):
        if not any(f.check_id != "rep.dkim_not_found" for f in by_domain[d]):
            del by_domain[d]
    total = ctx.db.scalar(select(func.count()).select_from(ReputationDomain)) or 0
    n = len(by_domain)
    rows, items = [], []
    for dom, fs in sorted(by_domain.items()):
        rows.append([cell(dom, bold=True), cell("; ".join(dict.fromkeys(EMAIL_WORDS[f.check_id] for f in fs)), tone="warn"),
                     cell(short_day(min(f.first_seen for f in fs)))])
        items.append(Item(None, min(f.first_seen for f in fs)))
    return Theme(
        key="email", severity="medium",
        title="Anyone can send email that looks like it came from "
              + (f"your domain {next(iter(by_domain))}" if n == 1 else f"{n} of your domains"),
        areas=["Email", "Domains"], noun="domains" if n != 1 else "domain", affected=n,
        lead=(f"{n} of {max(total, n)} monitored domains {'lacks' if n == 1 else 'lack'} the DNS records that tell mail servers which messages are really yours "
              "(SPF, DKIM and DMARC). Criminals use this to send invoices and password-reset mails in your name."),
        summary=f"{n} of {max(total, n)} domains can be used to send fake email in your name.",
        short="Email domain can be spoofed",
        columns=["Domain", "What is missing", "Open since"], col_widths=["28%", "58%", "14%"], rows=rows, total_rows=n,
        impact="Customers and staff receive fake mail that looks genuine, and your real mail is more likely to land in spam.",
        plan=[{"when": "this_week", "effort": "1 hour", "text": "Publish SPF, and set DMARC to quarantine (then reject) on each listed domain, with a report address."},
              {"when": "this_quarter", "effort": "days", "text": "Enable DKIM signing in every service that sends mail for the domain."}],
        fixed_when="each listed domain has SPF and DMARC with a policy of quarantine or reject. Sentrigis re-checks the DNS daily.",
        sources=[_src_dns(ctx)], found_by=["DNS records"], effort="Hours", items=items,
        fixed=len(set(ctx.db.scalars(select(ReputationFinding.domain).where(
            ReputationFinding.check_id.in_(EMAIL_CHECKS), ReputationFinding.status == "resolved",
            ReputationFinding.resolved_at >= ctx.start, ReputationFinding.resolved_at < ctx.now))) - set(by_domain)))


# ----------------------------------------------------------------------------- tools that open hidden doors
# Software names that are found on attacker and tunnelling toolkits. Matching is by installed name only; the report
# says "found installed" and asks someone to confirm it is expected. It is never a verdict that something is malicious.
# (label, regex on the lower-case name, group) group: tunnel | hacking | remote ("remote" counts on servers only)
HIDDEN_DOOR_TOOLS: tuple[tuple[str, str, str], ...] = (
    ("ngrok", r"\bngrok\b", "tunnel"), ("cloudflared tunnel client", r"\bcloudflared\b", "tunnel"),
    ("frp", r"(^|[\s_-])frp[cs]?($|[\s_-])", "tunnel"), ("chisel", r"\bchisel\b", "tunnel"),
    ("Nmap", r"\bnmap\b", "hacking"), ("Masscan", r"\bmasscan\b", "hacking"),
    ("Netcat", r"\b(netcat|ncat)\b|^nc($|[\s_.-])", "hacking"), ("PsExec", r"\bpsexec\b|\bpstools\b", "hacking"),
    ("Mimikatz", r"\bmimikatz\b", "hacking"), ("Cobalt Strike", r"cobalt[\s_-]?strike|\bbeacon\.(exe|dll)\b", "hacking"),
    ("Metasploit", r"\bmetasploit\b", "hacking"),
    ("AnyDesk", r"\banydesk\b", "remote"), ("TeamViewer", r"\bteamviewer\b", "remote"),
)


def hidden_door_tool(name: str, is_server: bool) -> tuple[str, str] | None:
    n = (name or "").lower()
    for label, pattern, group in HIDDEN_DOOR_TOOLS:
        if re.search(pattern, n) and (group != "remote" or is_server):
            return label, group
    return None


@theme("tools", needs=(ENDPOINTS,))
def hidden_door_tools(ctx: Ctx) -> Theme | None:
    devs = {d.id: d for d in ctx.db.scalars(select(Device).where(Device.status == "active"))}
    if not devs:
        return None
    hit: dict[tuple[str, str], tuple[Device, str, str, str]] = {}
    for dev_id, name, ver, installed in ctx.db.execute(select(DeviceSoftware.device_id, DeviceSoftware.name, DeviceSoftware.version,
                                                              DeviceSoftware.install_date)):
        d = devs.get(dev_id)
        if d is None:
            continue
        found = hidden_door_tool(name, (d.device_class or "") in ("server", "domain_controller"))
        if found:
            hit[(d.id, found[0])] = (d, found[0], found[1], f"{name} {ver}".strip() + (f" · installed {installed}" if installed else ""))
    if not hit:
        return None
    ordered = sorted(hit.values(), key=lambda t: (t[2] == "remote", t[0].hostname.lower(), t[1]))
    machines = len({t[0].id for t in ordered})
    owners = {d.id: ctx.owner_of_device(d) for d, *_ in ordered}
    rows = [[cell(d.hostname, (d.device_class or "computer").replace("_", " "), bold=True), cell(label), cell(detail),
             cell(owners[d.id].name if owners[d.id] else "Unassigned")] for d, label, _, detail in ordered]
    items = [Item(ctx.owner_of_device(d), None) for d, *_ in ordered]
    return Theme(
        key="tools", severity="high" if any(t[2] != "remote" for t in ordered) else "medium",
        title=f"Tools that open hidden doors were found installed on {plural(machines, 'computer')}",
        areas=["Computers", "Servers", "Software"], noun="computers" if machines != 1 else "computer", affected=machines,
        lead=("The agent's installed-software list contains tunnelling, scanning or remote-control tools on the machines below. "
              "Many have honest uses, which is why this page says <b>found installed</b> and not more: confirm that each one is "
              "expected and who installed it. Remote-control tools are listed on servers only."),
        summary=f"Tunnelling, scanning or remote-control tools were found installed on {plural(machines, 'computer')}; {'it needs' if machines == 1 else 'each needs'} a quick check.",
        short="Tools that open hidden doors",
        columns=["Computer", "Tool", "Installed software entry", "Owner"], col_widths=["22%", "20%", "40%", "18%"],
        rows=rows, total_rows=len(rows),
        impact="Tunnelling tools let someone reach a machine from outside without going through your firewall; scanning and credential tools help move from one machine to the next.",
        plan=[{"when": "this_week", "effort": "1 day",
               "text": "Ask the owner of each machine to confirm the tool is expected. Remove the ones nobody can explain and check who installed them."},
              {"when": "this_quarter", "effort": "days",
               "text": "Allow only approved software on servers and alert when a new remote-access tool appears."}],
        fixed_when="every listed tool is either removed or confirmed as expected by its owner.",
        sources=[_src_agent(ctx)], found_by=["Agent software list"], effort="Days", items=items, untracked=True,
        extra_title="WHAT THIS PAGE DOES NOT SAY",
        extra_text="Sentrigis matches installed software names only. It does not scan for malware, so a tool listed here is not "
                   "called malicious, and a machine not listed is not declared clean.")

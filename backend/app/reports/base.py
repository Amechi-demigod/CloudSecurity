"""Theme registry, per-report context, owner and "since the last report" logic of the Full executive report.

A theme is one function decorated with `@theme(key, needs=...)`. It receives the `Ctx` (the tenant-scoped session
plus a few cached lookups), applies a fixed rule to find its items and returns a `Theme` or None when the data finds
nothing. Nothing here is AI: the same data gives the same report.

Owner (who should act) comes from, in this order, what the data model holds for an item: a tag such as owner / team
on the cloud resource, its resource group, the device group of a computer, the person an IT asset is assigned to.
When none exists the owner is "Unassigned" (never guessed).

Since the last report: the comparison point is the daily dashboard snapshot one period earlier (the same one the
Summary uses for its trends). Without it the report says so. With it, items first seen after the period start are
"new", the rest "unchanged", and "fixed" is counted from the resolved timestamps where the data keeps them.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import modules
from ..models import Asset, Device, Finding

SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEV_WORD = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}
WHEN_ORDER = ("today", "this_week", "this_quarter")
WHEN_LABEL = {"today": "Today", "this_week": "This week", "this_quarter": "This quarter"}
ROWS_MAX = 8  # evidence rows shown on a theme page; the rest is "N more in the console"
NO_BASELINE = "No earlier report to compare with yet"
OWNER_TAG_KEYS = ("owner", "team", "owner_team", "owner-team", "ownerteam", "owned_by", "owned-by", "ownedby",
                  "business_owner", "business-owner", "department", "dept", "squad")
UNASSIGNED = "Unassigned"


def plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n:,} {one if n == 1 else (many or one + 's')}"


def clip(s: str | None, n: int) -> str:
    s = " ".join((s or "").split())
    return s if len(s) <= n else s[: n - 1].rstrip() + "..."


def day(d: datetime | None) -> str:
    return f"{d.day} {d:%b %Y}" if d else ""


def short_day(d: datetime | None) -> str:
    return f"{d.day} {d:%b}" if d else ""


def cell(text: Any, sub: str | None = None, *, mono: bool = False, tone: str | None = None, bold: bool = False) -> dict:
    """One table cell: text, an optional second line, and how to show it (mono / tone good|bad|warn / bold)."""
    return {"text": "" if text is None else str(text), "sub": sub, "mono": mono, "tone": tone, "bold": bold}


@dataclass(frozen=True)
class Owner:
    name: str
    source: str  # "tag owner" | "resource group" | "device group" | "assigned person"


@dataclass
class Item:
    """One affected thing: who owns it and when Sentrigis first saw the problem on it."""
    owner: Owner | None = None
    first_seen: datetime | None = None


@dataclass
class Theme:
    key: str
    severity: str  # critical | high | medium
    title: str
    areas: list[str]
    noun: str  # "servers": what `affected` counts
    affected: int
    lead: str  # the paragraph under the title
    summary: str  # 1-2 sentences for the executive summary
    short: str  # a short name for tables
    columns: list[str] = field(default_factory=list)
    col_widths: list[str] = field(default_factory=list)
    rows: list[list[dict]] = field(default_factory=list)
    total_rows: int = 0
    rows_caption: str = "EVIDENCE"
    impact: str = ""
    plan: list[dict] = field(default_factory=list)  # {when, text, effort}
    fixed_when: str = ""
    sources: list[dict] = field(default_factory=list)  # {name, as_of}
    found_by: list[str] = field(default_factory=list)
    effort: str = ""
    numbers: list[dict] = field(default_factory=list)  # headline numbers {value, label, tone}
    chain: list[dict] | None = None  # "how an attack would run": [{title, sub, hot}]
    chain_caption: str = ""
    extra_title: str = ""
    extra_text: str = ""
    items: list[Item] = field(default_factory=list)
    fixed: int | None = None  # resolved during the period, None when the data does not keep that
    movement: dict | None = None  # a precomputed {new, fixed, unchanged} (overrides the item timestamps)
    untracked: bool = False  # nothing in the data says when this started
    # What `items` and `fixed` count when that is not `affected` (flaws, findings): shown as "Now" on the changes page.
    measure: int | None = None
    measure_noun: str = ""
    row_cap: int | None = None  # fewer evidence rows when the page also carries a diagram


ThemeFn = Callable[["Ctx"], Theme | None]


@dataclass(frozen=True)
class ThemeRule:
    key: str
    needs: tuple[str, ...]  # every one of these modules
    any_of: tuple[str, ...]  # at least one of these (empty = no condition)
    fn: ThemeFn


REGISTRY: list[ThemeRule] = []


def theme(key: str, needs: tuple[str, ...] = (), any_of: tuple[str, ...] = ()) -> Callable[[ThemeFn], ThemeFn]:
    """Register a theme rule. It runs only for organisations that have every module in `needs` (and one of `any_of`)."""

    def deco(fn: ThemeFn) -> ThemeFn:
        if any(r.key == key for r in REGISTRY):
            raise ValueError(f"duplicate theme {key}")
        REGISTRY.append(ThemeRule(key, needs, any_of, fn))
        return fn

    return deco


class Ctx:
    """What a theme rule reads: the tenant-scoped session, the organisation's modules and the comparison window."""

    def __init__(self, db: Session, now: datetime, on: list[str], start: datetime, baseline: dict | None):
        self.db, self.now, self.on, self.start = db, now, on, start
        self.baseline = baseline
        self._assets: dict[str, Asset] | None = None
        self._exposed: dict[str, dict] | None = None
        self._device_asset: dict[str, Device] | None = None
        self._assignees: dict[str, str] | None = None

    # ------------------------------------------------------------------ modules and comparison
    def has(self, *mods: str) -> bool:
        return all(m in self.on for m in mods)

    @property
    def comparison(self) -> bool:
        return self.baseline is not None

    # ------------------------------------------------------------------ cached lookups
    @property
    def assets(self) -> dict[str, Asset]:
        if self._assets is None:
            self._assets = {a.id: a for a in self.db.scalars(select(Asset).where(Asset.removed_at.is_(None)))}
        return self._assets

    @property
    def exposed(self) -> dict[str, dict]:
        """Internet-reachable cloud assets (services/exposure.py), by asset id."""
        if self._exposed is None:
            from ..services import exposure as exposure_svc

            self._exposed = {i["id"]: i for i in exposure_svc.exposure_items(self.db, with_paths=False)["items"]}
        return self._exposed

    @property
    def device_by_asset(self) -> dict[str, Device]:
        """The agent device that is the same machine as a cloud VM (cloud instance id), by cloud asset id."""
        if self._device_asset is None:
            from ..device_class import cloud_resource

            out: dict[str, Device] = {}
            if self.has(modules.ENDPOINTS):
                for d in self.db.scalars(select(Device).where(Device.status == "active", Device.cloud_provider.is_not(None))):
                    found = cloud_resource(self.db, d)
                    if found:
                        out.setdefault(found["id"], d)
            self._device_asset = out
        return self._device_asset

    def assignee_of_device(self, device_id: str) -> str | None:
        """The person an IT asset linked to this device is assigned to (Assets & identity), if any."""
        if self._assignees is None:
            from ..asset_lifecycle.models import ItAsset

            self._assignees = {}
            for dev_id, name, email in self.db.execute(select(ItAsset.device_id, ItAsset.assignee_name, ItAsset.assignee_email)
                                                       .where(ItAsset.device_id.is_not(None))):
                who = (name or email or "").strip()
                if dev_id and who:
                    self._assignees[dev_id] = who
        return self._assignees.get(device_id)

    # ------------------------------------------------------------------ owners
    def owner_of_asset(self, a: Asset | None) -> Owner | None:
        if a is None:
            return None
        tags = {str(k).strip().lower(): str(v).strip() for k, v in (a.tags or {}).items() if v is not None}
        for k in OWNER_TAG_KEYS:
            if tags.get(k):
                return Owner(clip(tags[k], 40), f"tag {k}")
        if a.resource_group:
            return Owner(clip(a.resource_group, 40), "resource group")
        dev = self.device_by_asset.get(a.id)
        return self.owner_of_device(dev) if dev is not None else None

    def owner_of_device(self, d: Device | None) -> Owner | None:
        if d is None:
            return None
        who = self.assignee_of_device(d.id)
        if who:
            return Owner(clip(who, 40), "assigned person")
        if d.device_group:
            return Owner(clip(d.device_group, 40), "device group")
        return None

    # ------------------------------------------------------------------ counting helpers
    def open_findings(self, rule_ids: Iterable[str]) -> list[Finding]:
        return list(self.db.scalars(select(Finding).where(Finding.status == "open", Finding.rule_id.in_(list(rule_ids)))
                                    .order_by(Finding.first_seen)))

    def fixed_assets(self, rule_ids: Iterable[str]) -> list[Asset]:
        """Resources whose finding of these rules was fixed during the period and has not come back (one per resource,
        the same unit as the affected count)."""
        rules = list(rule_ids)
        open_ids = set(self.db.scalars(select(Finding.asset_id).where(Finding.status == "open", Finding.rule_id.in_(rules))))
        rows = self.db.scalars(select(Finding).where(
            Finding.rule_id.in_(rules), Finding.status == "resolved", Finding.close_reason.is_(None),
            Finding.resolved_at >= self.start, Finding.resolved_at < self.now))
        out: dict[str, Asset] = {}
        for f in rows:
            if f.asset_id not in open_ids:
                out.setdefault(f.asset_id, f.asset)
        return list(out.values())

    def fixed_findings(self, rule_ids: Iterable[str]) -> int:
        return len(self.fixed_assets(rule_ids))


def owner_summary(items: list[Item]) -> dict[str, Any]:
    """Who owns the affected items: the main owner, how it was found and the split ({name: count})."""
    names = Counter((i.owner.name if i.owner else UNASSIGNED) for i in items)
    if not names:
        return {"name": UNASSIGNED, "source": None, "split": {}}
    ranked = sorted(names.items(), key=lambda kv: (kv[0] == UNASSIGNED, -kv[1], kv[0]))
    top = ranked[0][0]
    named = [n for n, _ in ranked if n != UNASSIGNED]
    label = top if len(named) <= 1 else f"{top} +{len(named) - 1} more"
    if top == UNASSIGNED:
        label = UNASSIGNED
    source = next((i.owner.source for i in items if i.owner and i.owner.name == top), None)
    return {"name": label, "source": source, "split": dict(ranked)}


def since_last(ctx: Ctx, t: Theme) -> dict[str, Any]:
    """new / fixed / unchanged against the previous period, or why there is no comparison."""
    if not ctx.comparison:
        return {"state": "no_baseline", "text": NO_BASELINE, "tone": None, "new": None, "fixed": None,
                "unchanged": None, "last": None}
    if t.untracked and t.movement is None:
        return {"state": "untracked", "text": "Not tracked for this theme yet", "tone": None, "new": None,
                "fixed": None, "unchanged": None, "last": None}
    if t.movement is not None:
        new, fixed, unchanged = t.movement["new"], t.movement.get("fixed"), t.movement["unchanged"]
    else:
        new = sum(1 for i in t.items if i.first_seen is not None and i.first_seen >= ctx.start)
        unchanged = max(0, (t.measure if t.measure is not None else t.affected) - new)
        fixed = t.fixed
    parts = []
    if new:
        parts.append(f"+{new} new")
    if fixed:
        parts.append(f"-{fixed} fixed")
    text = ", ".join(parts) if parts else ("unchanged" if fixed is not None else f"{unchanged} unchanged")
    if fixed is None and parts:
        text += " (fixes not tracked)"
    tone = "bad" if new else ("good" if fixed else None)
    return {"state": "tracked", "text": text, "tone": tone, "new": new, "fixed": fixed, "unchanged": unchanged,
            "last": None if fixed is None else unchanged + fixed}


def finish(ctx: Ctx, t: Theme) -> dict[str, Any]:
    """The theme as the plain dict the API, the templates and the tests use (without its position id)."""
    dated = [i.first_seen for i in t.items if i.first_seen is not None]
    oldest = min(dated) if dated else None
    owner = owner_summary(t.items)
    cap = t.row_cap or ROWS_MAX
    return {
        "key": t.key, "severity": t.severity, "title": t.title, "areas": t.areas,
        "affected": {"count": t.affected, "noun": t.noun},
        "measure": {"count": t.measure if t.measure is not None else t.affected, "noun": t.measure_noun or t.noun},
        "found_by": t.found_by, "effort": t.effort,
        "open_since": oldest.date().isoformat() if oldest else None,
        "open_since_label": day(oldest) if oldest else None,
        "open_days": (ctx.now - oldest).days if oldest else None,
        "owner": owner, "since_last": since_last(ctx, t), "lead": t.lead, "summary": t.summary, "short": t.short,
        "evidence": {"caption": t.rows_caption, "columns": t.columns, "widths": t.col_widths, "rows": t.rows[:cap],
                     "total": max(t.total_rows, len(t.rows)), "more": max(0, max(t.total_rows, len(t.rows)) - cap)},
        "numbers": t.numbers, "chain": t.chain, "chain_caption": t.chain_caption, "impact": t.impact,
        "extra": {"title": t.extra_title, "text": t.extra_text} if t.extra_text else None,
        "plan": [{"when": s["when"], "text": s["text"], "effort": s.get("effort", ""), "owner": owner["name"]}
                 for s in t.plan],
        "fixed_when": t.fixed_when, "sources": t.sources,
    }


def run_all(ctx: Ctx) -> list[dict[str, Any]]:
    """Every theme the data finds for this organisation, most severe first, with ids T1, T2, ..."""
    from . import themes as _themes  # noqa: F401 - importing registers the rules

    found: list[tuple[int, int, dict[str, Any]]] = []
    for order, rule in enumerate(REGISTRY):
        if not ctx.has(*rule.needs) or (rule.any_of and not any(m in ctx.on for m in rule.any_of)):
            continue
        t = rule.fn(ctx)
        if t is None or t.affected <= 0:
            continue
        d = finish(ctx, t)
        found.append((SEV_RANK[d["severity"]], order, d))
    found.sort(key=lambda x: x[:2])
    out = []
    for i, (_, _, d) in enumerate(found, 1):
        d["id"] = f"T{i}"
        out.append(d)
    return out

"""The Overview dashboard layout of an organisation: which widgets show, in what order and how wide.

Stored as {"order": [...], "hidden": [...], "widths": {id: 6|12}}:
  * `order`   widget ids in display order (hidden widgets keep their place, so turning one back on restores it);
  * `hidden`  ids switched off;
  * `widths`  12 = full width, 6 = half width.
A widget id the layout does not mention (added to the product later) keeps its default state; ids the
product no longer knows are dropped when reading. The frontend holds the matching defaults and titles.
"""
from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

# Fixed whitelist (keep in sync with frontend/src/components/overview/widgets.ts).
WIDGET_IDS: tuple[str, ...] = ("summary", "cloudSev", "vulnSev", "extSev", "attention", "trend", "compliance",
                               "kpis", "risk", "top", "age", "category")
WIDTHS = (6, 12)

WidgetId = Literal["summary", "cloudSev", "vulnSev", "extSev", "attention", "trend", "compliance",
                   "kpis", "risk", "top", "age", "category"]


class LayoutIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    order: Annotated[list[WidgetId], Field(max_length=len(WIDGET_IDS))] = []
    hidden: Annotated[list[WidgetId], Field(max_length=len(WIDGET_IDS))] = []
    widths: dict[WidgetId, Literal[6, 12]] = {}


def validate(body: LayoutIn) -> dict:
    """Canonical dict, or ValueError (answered 422): no widget twice in `order` or `hidden`."""
    if len(set(body.order)) != len(body.order):
        raise ValueError("order lists a widget twice")
    if len(set(body.hidden)) != len(body.hidden):
        raise ValueError("hidden lists a widget twice")
    return {"order": list(body.order), "hidden": list(body.hidden), "widths": dict(body.widths)}


def clean(stored: dict | None) -> dict | None:
    """A stored layout without ids or widths the product no longer knows."""
    if not isinstance(stored, dict):
        return None
    known = set(WIDGET_IDS)
    def ids(v: object) -> list[str]:
        return [i for i in v if i in known] if isinstance(v, list) else []

    order, hidden = ids(stored.get("order")), ids(stored.get("hidden"))
    w = stored.get("widths")
    widths = {k: v for k, v in w.items() if k in known and v in WIDTHS} if isinstance(w, dict) else {}
    return {"order": list(dict.fromkeys(order)), "hidden": list(dict.fromkeys(hidden)), "widths": widths}


# The widgets as the Overview shows them: (id, title, module it needs or None, on by default). Keep in sync with
# frontend/src/components/overview/widgets.ts (a test compares the two lists).
WIDGET_DEFS: tuple[tuple[str, str, str | None, bool], ...] = (
    ("summary", "Summary", None, True),
    ("cloudSev", "Cloud issues by severity", "cloud", True),
    ("vulnSev", "Vulnerabilities by severity", "vulnerabilities", True),
    ("extSev", "Internet-facing by severity", "external", True),
    ("attention", "Needs your attention", None, True),
    ("trend", "New vs fixed", None, True),
    ("compliance", "Compliance", None, True),
    ("kpis", "Key numbers", None, False),
    ("risk", "Overall risk score", None, False),
    ("top", "Riskiest assets", None, False),
    ("age", "Open issues by age", None, False),
    ("category", "Cloud issues by type", "cloud", False),
)
assert tuple(w[0] for w in WIDGET_DEFS) == WIDGET_IDS


def visible_widgets(stored: dict | None, enabled_modules: list[str]) -> list[str]:
    """The widget ids the Overview shows, in display order, for an organisation with these modules: the saved layout
    (`clean`ed) over the defaults, the same rule as `resolve` in the frontend. Widths do not matter in a PDF."""
    saved = clean(stored)
    on = {w[0]: w[3] for w in WIDGET_DEFS}
    order = [w[0] for w in WIDGET_DEFS]
    if saved:
        mentioned, hidden = saved["order"], set(saved["hidden"])
        for i in mentioned:
            on[i] = i not in hidden
        for i in hidden:
            on[i] = False
        order = mentioned + [i for i in order if i not in mentioned]
    need = {w[0]: w[2] for w in WIDGET_DEFS}
    return [i for i in order if on[i] and (need[i] is None or need[i] in enabled_modules)]

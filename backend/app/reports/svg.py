"""Small inline-SVG charts for the PDF reports, drawn on the server (no JavaScript, no images, no fonts to fetch).

Every function returns `Markup`: all text is escaped here, numbers are formatted here. Colour is never the only carrier of
meaning: each chart has a text label or a legend with the numbers next to it (the templates print them).
"""
from __future__ import annotations

import math
from collections.abc import Sequence

from markupsafe import Markup, escape

SEV_FILL = {"critical": "#a61b1b", "high": "#d9792b", "medium": "#2f5bea", "low": "#9aa3b5", "info": "#c9cfdb"}
INK, MUTED, GRID, ACCENT, NEUTRAL = "#141a26", "#5b6678", "#e3e6ec", "#2f5bea", "#9aa3b5"
FONT = 'font-family="Figtree, DejaVu Sans, sans-serif"'


def _svg(w: float, h: float, body: str, label: str) -> Markup:
    return Markup(f'<svg width="{w:g}" height="{h:g}" viewBox="0 0 {w:g} {h:g}" role="img" aria-label="{escape(label)}">{body}</svg>')  # noqa: S704 - escaped above


def _t(x: float, y: float, text: object, size: float = 8, anchor: str = "start", fill: str = MUTED, weight: int = 400) -> str:
    return f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size:g}" text-anchor="{anchor}" fill="{fill}" font-weight="{weight}" {FONT}>{escape(str(text))}</text>'


def stacked_bar(parts: Sequence[tuple[str, int, str]], width: float = 520, height: float = 16, label: str = "") -> Markup:
    """One horizontal bar split into (name, count, colour) parts, proportional to the counts."""
    total = sum(c for _, c, _ in parts)
    if total <= 0:
        return _svg(width, height, f'<rect x="0" y="0" width="{width:g}" height="{height:g}" rx="3" fill="{GRID}"/>', label or "No items")
    x, out = 0.0, []
    for _, c, fill in parts:
        if c <= 0:
            continue
        w = width * c / total
        out.append(f'<rect x="{x:.1f}" y="0" width="{max(w - 1, 1):.1f}" height="{height:g}" fill="{fill}"/>')
        x += w
    return _svg(width, height, "".join(out), label)


def hbars(rows: Sequence[tuple[str, int]], width: float = 520, label_w: float = 120, bar_h: float = 11, gap: float = 7, fill: str = ACCENT,
          label: str = "") -> Markup:
    """Horizontal bars with the value at the end of each bar."""
    if not rows:
        return _svg(width, 10, "", label or "No data")
    top = max(1, max(v for _, v in rows))
    h = len(rows) * (bar_h + gap)
    out = []
    span = width - label_w - 34
    for i, (name, v) in enumerate(rows):
        y = i * (bar_h + gap)
        w = span * v / top
        out.append(_t(label_w - 6, y + bar_h - 2, name if len(name) <= 22 else name[:21] + "...", 8.5, "end", INK))
        out.append(f'<rect x="{label_w:g}" y="{y:g}" width="{max(w, 1.5 if v else 0):.1f}" height="{bar_h:g}" rx="2" fill="{fill}"/>')
        out.append(_t(label_w + w + 4, y + bar_h - 2, f"{v:,}", 8.5, "start", INK, 700))
    return _svg(width, h, "".join(out), label)


def columns(series: Sequence[tuple[str, Sequence[int], str]], cats: Sequence[str], width: float = 520, height: float = 120, label: str = "") -> Markup:
    """Grouped columns: one group per category, one column per series (name, values, colour). Values printed above the columns."""
    n = len(cats)
    if n == 0:
        return _svg(width, 10, "", label or "No data")
    top = max(1, max((v for _, vals, _ in series for v in vals), default=1))
    left, bottom, head = 6.0, 16.0, 10.0
    plot_h = height - bottom - head
    gw = (width - left) / n
    cw = min(16.0, gw / (len(series) + 1))
    out = [f'<line x1="{left:g}" y1="{height - bottom:g}" x2="{width:g}" y2="{height - bottom:g}" stroke="{GRID}" stroke-width="0.8"/>']
    for i, cat in enumerate(cats):
        gx = left + gw * i + (gw - cw * len(series)) / 2
        for j, (_, vals, fill) in enumerate(series):
            v = vals[i]
            h = plot_h * v / top
            x = gx + j * cw
            out.append(f'<rect x="{x:.1f}" y="{height - bottom - h:.1f}" width="{cw - 1.5:.1f}" height="{h:.1f}" rx="1.5" fill="{fill}"/>')
            if v:
                out.append(_t(x + (cw - 1.5) / 2, height - bottom - h - 2, v, 7, "middle", INK, 700))
        out.append(_t(left + gw * i + gw / 2, height - 4, cat, 7.5, "middle"))
    return _svg(width, height, "".join(out), label)


def stacked_columns(cats: Sequence[str], layers: Sequence[tuple[str, Sequence[int], str]], width: float = 520, height: float = 120,
                    label: str = "") -> Markup:
    """One stacked column per category; layers are (name, values, colour) from the bottom up. Totals printed above."""
    n = len(cats)
    if n == 0:
        return _svg(width, 10, "", label or "No data")
    totals = [sum(vals[i] for _, vals, _ in layers) for i in range(n)]
    top = max(1, max(totals))
    left, bottom, head = 6.0, 16.0, 10.0
    plot_h = height - bottom - head
    gw = (width - left) / n
    cw = min(34.0, gw * 0.6)
    out = [f'<line x1="{left:g}" y1="{height - bottom:g}" x2="{width:g}" y2="{height - bottom:g}" stroke="{GRID}" stroke-width="0.8"/>']
    for i, cat in enumerate(cats):
        x = left + gw * i + (gw - cw) / 2
        y = height - bottom
        for _, vals, fill in layers:
            h = plot_h * vals[i] / top
            if h > 0:
                y -= h
                out.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{cw:.1f}" height="{h:.1f}" fill="{fill}"/>')
        if totals[i]:
            out.append(_t(x + cw / 2, y - 2, f"{totals[i]:,}", 7.5, "middle", INK, 700))
        out.append(_t(left + gw * i + gw / 2, height - 4, cat, 7.5, "middle"))
    return _svg(width, height, "".join(out), label)


def gauge(score: float, fill: str, size: float = 110, label: str = "") -> Markup:
    """A ring showing `score` out of 100 with the number in the middle."""
    r, c = size * 0.38, size / 2
    circ = 2 * math.pi * r
    arc = circ * max(0.0, min(100.0, score)) / 100
    body = (f'<circle cx="{c:g}" cy="{c:g}" r="{r:.1f}" fill="none" stroke="{GRID}" stroke-width="{size * 0.1:.1f}"/>'
            + (f'<circle cx="{c:g}" cy="{c:g}" r="{r:.1f}" fill="none" stroke="{fill}" stroke-width="{size * 0.1:.1f}" '
               f'stroke-dasharray="{arc:.1f} {circ:.1f}" transform="rotate(-90 {c:g} {c:g})"/>' if score > 0 else "")
            + _t(c, c + size * 0.07, round(score), size * 0.28, "middle", INK, 800)
            + _t(c, c + size * 0.2, "out of 100", size * 0.09, "middle"))
    return _svg(size, size, body, label)

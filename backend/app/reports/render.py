"""Report engine: Jinja2 templates -> HTML -> PDF with WeasyPrint.

Used by the Full executive report (report.html), the compliance report (compliance.html) and the Overview report
(overview.html). A report dict names its template in `template` (default: the Full executive report).

`html(report)` builds the HTML (autoescaped: every asset name, title and domain from the data is escaped).
`pdf(report)` turns it into a PDF. WeasyPrint is imported lazily because it needs system libraries (pango); when they
are missing `PdfUnavailable` is raised and the caller answers with a clear message instead of crashing.

The container's root file system is read-only: fontconfig and WeasyPrint caches go to /tmp, and the fonts are
vendored under reports/fonts (Figtree, SIL Open Font License; falls back to DejaVu Sans).
"""
from __future__ import annotations

import logging
import os
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from jinja2 import Environment, FileSystemLoader
from markupsafe import Markup, escape

log = logging.getLogger(__name__)
HERE = Path(__file__).resolve().parent
TEMPLATES = HERE / "templates"
MAX_PAGES = 30  # a hard cap: the row caps keep a real executive report at 12-22 pages
MAX_PAGES_LONG = 100  # compliance reports list evidence for every control of up to five frameworks
MAX_PARALLEL = 2  # simultaneous renders (memory); another request waits up to WAIT_SECONDS
WAIT_SECONDS = 45
_slots = threading.BoundedSemaphore(MAX_PARALLEL)


class PdfUnavailable(RuntimeError):
    """WeasyPrint or one of its system libraries (pango) is not installed, or the server is busy."""


def _boldmark(text: Any) -> Markup:
    """Escape `text`, then allow the two tags the theme wording uses (<b> and </b>)."""
    return Markup(str(escape(text)).replace("&lt;b&gt;", "<b>").replace("&lt;/b&gt;", "</b>"))  # noqa: S704 - escaped first


_env = Environment(loader=FileSystemLoader(str(TEMPLATES)), autoescape=True, trim_blocks=True, lstrip_blocks=True)
_env.filters["boldmark"] = _boldmark


def html(report: dict[str, Any]) -> str:
    css = (TEMPLATES / "report.css").read_text(encoding="utf-8")
    return _env.get_template(report.get("template", "report.html")).render(r=report, css=Markup(css))  # noqa: S704 - our own static stylesheet


def _fetcher(url: str, *args, **kwargs):
    """Only files inside app/reports (fonts) may be loaded while rendering; never the network or other files."""
    from weasyprint import default_url_fetcher

    parsed = urlparse(url)
    if parsed.scheme == "file":
        path = Path(unquote(parsed.path)).resolve()
        if HERE in path.parents:
            return default_url_fetcher(url, *args, **kwargs)
    raise ValueError(f"resource not allowed in a report: {parsed.scheme or 'relative'}")


def pdf(report: dict[str, Any], max_pages: int = MAX_PAGES) -> bytes:
    # fontconfig / Pango write a cache: the container has no writable home, /tmp is its scratch space
    os.environ.setdefault("XDG_CACHE_HOME", "/tmp/.cache")  # noqa: S108 - scratch space of a read-only container
    os.environ.setdefault("HOME", "/tmp")  # noqa: S108
    try:
        from weasyprint import HTML
    except (ImportError, OSError) as e:  # missing pango / cairo shared libraries raise OSError
        raise PdfUnavailable(str(e)) from e
    if not _slots.acquire(timeout=WAIT_SECONDS):
        raise PdfUnavailable("too many reports are being built; try again in a minute")
    started = time.monotonic()
    try:
        doc = HTML(string=html(report), base_url=str(HERE) + "/", url_fetcher=_fetcher).render()
        pages = doc.pages
        if len(pages) > max_pages:
            log.warning("report %s has %d pages; keeping the first %d", report.get("report_id"), len(pages), max_pages)
            doc = doc.copy(pages[:max_pages])
        blob = doc.write_pdf()
        log.info("report %s: %d pages, %d bytes, %.1fs", report.get("report_id"), len(doc.pages), len(blob), time.monotonic() - started)
        return blob
    finally:
        _slots.release()

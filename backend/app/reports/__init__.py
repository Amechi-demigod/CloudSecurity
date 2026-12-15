"""The Full executive report (docs/EXECUTIVE_REPORT.md#full-version).

* `base`    : the theme registry (`@theme`), the per-report context (`Ctx`), owner and "since last report" logic
* `themes`  : one function per theme; each finds its items with a fixed rule (no AI) and returns a plain dict
* `build`   : assembles the whole report (summary, coverage, funnel, themes, fix plan, changes, method)
* `render`  : Jinja2 templates -> HTML -> PDF with WeasyPrint (imported lazily: it needs system libraries)
"""

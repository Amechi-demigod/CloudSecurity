"""The report engine: the Full executive report (docs/EXECUTIVE_REPORT.md#full-version), the compliance PDF and the Overview PDF.

* `base`    : the theme registry (`@theme`), the per-report context (`Ctx`), owner and "since last report" logic
* `themes`  : one function per theme; each finds its items with a fixed rule (no AI) and returns a plain dict
* `build`   : assembles the whole report (summary, coverage, funnel, themes, fix plan, changes, method)
* `compliance` / `overview` : data assembly of the compliance and Overview PDFs (own templates, same engine); `svg` draws their charts
* `render`  : Jinja2 templates -> HTML -> PDF with WeasyPrint (imported lazily: it needs system libraries)
"""

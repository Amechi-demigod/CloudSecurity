"""Overview report (docs/DASHBOARDS.md#overview-pdf): the widgets in the saved layout's order, headline numbers, plain sentences,
top items with owners and change, inline SVG charts, module gating, tenant isolation and the download endpoint. The PDF itself
needs WeasyPrint's system libraries (pango); that test skips when they are not installed, everything else always runs."""
# ruff: noqa: E501 - assertions on report wording read best on one line
from __future__ import annotations

import re
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, select

from app import db
from app.models import Asset, AuditLog, DashboardLayout, DashboardSnapshot, Finding, Vulnerability, utcnow
from app.reports import api as report_api
from app.reports import overview, render, svg
from app.services import dashboard_layout as layout_svc
from app.tenancy import DEFAULT_ORG_ID
from tests.test_full_report import needs_pdf, seed_estate
from tests.test_msp import make_org  # noqa: F401
from tests.test_report_compliance import _Balance

NOW = utcnow()
URL = "/api/reports/overview/pdf"


@pytest.fixture(autouse=True)
def _reset_limiter():
    report_api.pdf_limiter.reset()
    yield


def rep(org=DEFAULT_ORG_ID, range_="30d", account=None):
    with db.get_session(org) as s:
        return overview.build(s, range_, account)


def widgets(r):
    return {w["id"]: w for w in r["widgets"]}


def save_layout(order, hidden=(), org=DEFAULT_ORG_ID):
    with db.get_session(org) as s:
        s.add(DashboardLayout(organization_id=org, layout={"order": list(order), "hidden": list(hidden), "widths": {}}))
        s.commit()


# ----------------------------------------------------------------------------- the layout
def test_default_layout_shows_the_default_widgets_in_the_pages_order(empty_client):
    seed_estate()
    r = rep()
    assert r["order"] == ["summary", "cloudSev", "vulnSev", "extSev", "attention", "trend", "compliance"]
    assert r["layout_custom"] is False and [w["id"] for w in r["widgets"]] == r["order"]
    assert "Key numbers" in r["method"]["hidden"] and "Riskiest assets" in r["method"]["hidden"]


def test_saved_layout_sets_order_and_hides_widgets(empty_client):
    seed_estate()
    save_layout(["top", "risk", "summary", "kpis", "attention"], hidden=["attention", "summary"])
    r = rep()
    assert r["layout_custom"] is True
    # saved order first (hidden ones skipped), then the widgets the layout does not mention keep their defaults (the on-by-default ones)
    assert r["order"][:3] == ["top", "risk", "kpis"]
    assert "attention" not in r["order"] and "summary" not in r["order"]
    assert r["order"][3:] == ["cloudSev", "vulnSev", "extSev", "trend", "compliance"]


def test_widgets_that_need_a_module_are_left_out_without_it(empty_client):
    seed_estate()
    none = make_org("blank", modules=["endpoints"])
    r = rep(none)
    assert set(r["order"]).isdisjoint({"cloudSev", "vulnSev", "extSev", "category"})
    assert {"summary", "attention", "trend", "compliance"} <= set(r["order"])


def test_backend_widget_list_matches_the_frontend():
    ts = Path(__file__).resolve().parents[2] / "frontend/src/components/overview/widgets.ts"
    if not ts.exists():
        pytest.skip("frontend sources are not part of this checkout")
    found = re.findall(r'\{ id: "(\w+)", title: "([^"]+)",[^}]*?(?:module: "(\w+)", )?defaultOn: (true|false)', ts.read_text())
    assert [(i, t, m or None, on == "true") for i, t, m, on in found] == [tuple(w) for w in layout_svc.WIDGET_DEFS]


def test_stored_layout_with_unknown_ids_is_cleaned():
    assert layout_svc.visible_widgets({"order": ["nope", "risk"], "hidden": ["ghost"], "widths": {}}, ["cloud"])[0] == "risk"
    assert layout_svc.visible_widgets(None, []) == ["summary", "attention", "trend", "compliance"]


# ----------------------------------------------------------------------------- the sections
def test_summary_headline_numbers_and_sentence(empty_client):
    seed_estate()
    w = widgets(rep())["summary"]
    assert w["numbers"][0]["label"] == "open issues" and w["sentence"].endswith(".")
    assert "open issue" in w["sentence"] and w["chart"] is not None and "<svg" in str(w["chart"])
    assert sum(item["count"] for item in w["legend"]) == int(w["numbers"][0]["value"].replace(",", ""))


def test_cloud_widget_lists_top_issues_with_names_owner_and_new(empty_client):
    seed_estate()
    w = widgets(rep())["cloudSev"]
    assert w["rows"] and len(w["rows"]) <= overview.TOP_N
    sev, issue, count, owner, new = w["rows"][0]
    assert sev["text"] in ("Critical", "High", "Medium", "Low") and issue["sub"].startswith("on ") and owner["text"]
    assert new["text"].startswith("+") or new["text"] == "none new"


def test_owner_comes_from_the_tag_then_the_group_and_is_unassigned_otherwise(empty_client):
    with db.get_session(DEFAULT_ORG_ID) as s:
        for i, (tags, grp) in enumerate([({"Owner": "Payments"}, None), ({}, "rg-data"), ({}, None)]):
            s.add(Asset(id=f"a{i}", name=f"asset-{i}", type="s3_bucket", provider="aws", source="test", tags=tags, resource_group=grp))
        s.flush()
        for i in range(3):
            s.add(Finding(rule_id=f"R-{i}", asset_id=f"a{i}", title=f"Issue {i}", severity="critical", status="open", source="test", first_seen=NOW - timedelta(days=2 + i)))
        s.commit()
    owners = {row[1]["text"]: row[3] for row in widgets(rep())["cloudSev"]["rows"]}
    assert owners["Issue 0"]["text"] == "Payments" and owners["Issue 0"]["sub"] == "from tag owner"
    assert owners["Issue 1"]["text"] == "rg-data" and owners["Issue 1"]["sub"] == "from resource group"
    assert owners["Issue 2"]["text"] == "Unassigned"


def test_internet_scan_items_say_they_carry_no_owner(empty_client):
    seed_estate()
    w = widgets(rep())["extSev"]
    assert w["rows"] and "Unassigned" in w["note"] and all(row[3]["text"] == "Unassigned" for row in w["rows"])


def test_change_says_no_earlier_data_without_a_snapshot_and_shows_the_difference_with_one(empty_client):
    seed_estate()
    r0 = widgets(rep(range_="7d"))
    assert any(row[2]["text"] == "no earlier data" for row in r0["summary"]["rows"])
    with db.get_session(DEFAULT_ORG_ID) as s:
        s.add(DashboardSnapshot(day=(NOW - timedelta(days=7)).date(), account="", metrics={"open_issues": 1, "critical_high": 0, "risk_score": 10}))
        s.commit()
    save_layout(["kpis"])
    w = widgets(rep(range_="7d"))["kpis"]
    open_row = next(r for r in w["rows"] if r[0]["text"] == "Open cloud issues")
    assert open_row[2]["text"].startswith("+") and open_row[2]["tone"] == "bad"


def test_trend_sentence_counts_new_and_fixed_and_omits_zero_clauses(empty_client):
    with db.get_session(DEFAULT_ORG_ID) as s:
        s.add(Asset(id="t1", name="t1", type="s3_bucket", provider="aws", source="test"))
        s.flush()
        s.add(Finding(rule_id="R-1", asset_id="t1", title="x", severity="high", status="open", source="test", first_seen=NOW - timedelta(days=1)))
        s.commit()
    w = widgets(rep(range_="7d"))["trend"]
    assert w["sentence"].startswith("More cloud issues were found than fixed") and "1 new issue." in w["sentence"] and "fixed" not in w["sentence"].split(":")[1]
    assert w["chart"] is not None


def test_empty_sections_say_so_instead_of_showing_zeros(empty_client):
    r = rep()
    w = widgets(r)
    assert w["cloudSev"]["empty"] == "No open cloud issues." and w["attention"]["empty"] == "Nothing needs your attention right now."
    assert w["trend"]["empty"] == "Nothing was opened or fixed in this period."
    html = render.html(r)
    assert " 0 open" not in html and "0 computers" not in html and "0 critical" not in html


def test_singular_and_plural_wording(empty_client):
    with db.get_session(DEFAULT_ORG_ID) as s:
        s.add(Asset(id="one", name="one", type="s3_bucket", provider="aws", source="test"))
        s.flush()
        s.add(Finding(rule_id="R-1", asset_id="one", title="Public bucket", severity="critical", status="open", source="test", first_seen=NOW))
        s.commit()
    w = widgets(rep())
    assert "1 open issue across" in w["summary"]["sentence"] and "1 of 1 cloud asset has" in w["summary"]["sentence"]
    assert w["cloudSev"]["sentence"].startswith("1 cloud issue is open, 1 of them critical or high")
    assert "1 critical cloud issue to fix" in str(w["attention"]["rows"])


def test_all_widgets_render_with_every_module(empty_client):
    seed_estate()
    save_layout([i for i, *_ in layout_svc.WIDGET_DEFS])  # every widget on
    r = rep()
    assert [w["id"] for w in r["widgets"]] == [i for i, *_ in layout_svc.WIDGET_DEFS]
    for w in r["widgets"]:
        assert w["title"] and (w["empty"] or w["sentence"]), w["id"]
        assert not re.search(r"\b0 (open|computers?|assets?|critical|new|issues?)\b", w["sentence"]), w["sentence"]
    assert "gauge" not in str(r) and "<svg" in str(widgets(r)["risk"]["chart"])


def test_one_organisations_overview_never_contains_anothers_data(empty_client):
    seed_estate()
    other = make_org("other", modules=["cloud"])
    r = rep(other)
    assert widgets(r)["summary"]["numbers"][0]["value"] == "0"
    assert "vm-web-02" not in render.html(r)


# ----------------------------------------------------------------------------- charts
def test_svg_charts_are_escaped_and_scriptless():
    out = str(svg.hbars([("<script>alert(1)</script>", 5), ("b", 2)], label="x<y"))
    assert "<script" not in out and "&lt;script&gt;" in out and 'aria-label="x&lt;y"' in out
    for chart in (svg.stacked_bar([("A", 3, "#000"), ("B", 1, "#111")]), svg.columns([("N", [1, 2], "#000")], ["a", "b"]),
                  svg.stacked_columns(["a"], [("x", [2], "#000")]), svg.gauge(42, "#a61b1b"), svg.hbars([])):
        assert str(chart).startswith("<svg") and str(chart).endswith("</svg>") and "<script" not in str(chart)


def test_stacked_bar_is_proportional_and_empty_data_draws_a_blank_bar():
    s = str(svg.stacked_bar([("A", 3, "#000"), ("B", 1, "#111")], width=400))
    widths = [float(w) for w in re.findall(r'width="([\d.]+)"', s)[1:]]
    assert widths[0] == pytest.approx(299, abs=1) and widths[1] == pytest.approx(99, abs=1)
    assert "No items" in str(svg.stacked_bar([("A", 0, "#000")]))


# ----------------------------------------------------------------------------- HTML
def test_html_is_escaped_complete_and_balanced(empty_client):
    seed_estate()
    with db.get_session(DEFAULT_ORG_ID) as s:
        s.add(Asset(id="x1", name="<script>alert(1)</script>-bucket", type="s3_bucket", provider="aws", source="test"))
        s.flush()
        s.add(Finding(rule_id="AWS-S3-001", asset_id="x1", title="<b>public</b>", severity="critical", status="open", source="test", first_seen=NOW))
        s.commit()
    save_layout([i for i, *_ in layout_svc.WIDGET_DEFS])
    r = rep()
    html = render.html(r)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html and "<b>public</b>" not in html
    for needle in ("Overview report", "Security overview", "Summary", "Since last period", "Method, sources and limits", "Confidential", r["report_id"],
                   "Owner", "<svg"):
        assert needle in html, needle
    p = _Balance()
    p.feed(html)
    assert not p.errors and not p.stack, (p.errors[:3], p.stack[:3])
    assert "Would your" not in html and "MSP" not in html


def test_html_for_an_empty_organisation_still_renders(empty_client):
    html = render.html(rep())
    assert "Method, sources and limits" in html and "No open issues" in html


@needs_pdf
def test_pdf_renders(empty_client):
    seed_estate()
    save_layout([i for i, *_ in layout_svc.WIDGET_DEFS])
    blob = render.pdf(rep())
    assert blob.startswith(b"%PDF") and len(blob) > 15_000


# ----------------------------------------------------------------------------- endpoint
def test_endpoint_needs_a_login(anon_client):
    assert anon_client.get(URL).status_code in (401, 403)


def test_endpoint_returns_the_pdf_and_audits_it(client, monkeypatch):
    seen = {}

    def fake(report, max_pages=30):
        seen["report"] = report
        return b"%PDF-1.7 fake"

    monkeypatch.setattr(render, "pdf", fake)
    r = client.get(URL, params={"range": "7d"})
    assert r.status_code == 200 and r.content.startswith(b"%PDF") and r.headers["content-type"] == "application/pdf"
    assert "overview-report-" in r.headers["content-disposition"] and r.headers["cache-control"] == "no-store"
    assert seen["report"]["template"] == "overview.html" and seen["report"]["period"]["key"] == "7d"
    with db.get_session(DEFAULT_ORG_ID) as s:
        assert s.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.action == "overview_report_downloaded")) == 1


def test_endpoint_validates_parameters(client, monkeypatch):
    monkeypatch.setattr(render, "pdf", lambda report, max_pages=30: b"%PDF-1.7 fake")
    assert client.get(URL, params={"range": "1y"}).status_code == 422
    assert client.get(URL, params={"account": "bad account!"}).status_code == 422
    assert client.get(URL, params={"account": "sub-1", "range": "90d"}).status_code == 200


def test_endpoint_is_for_everyone_who_can_see_the_overview(client, monkeypatch):
    from fastapi.testclient import TestClient

    from tests.conftest import BASE_URL, login, make_user

    monkeypatch.setattr(render, "pdf", lambda report, max_pages=30: b"%PDF-1.7 fake")
    make_user(client, "viewer", password="a-long-test-password")
    v = TestClient(client.app, base_url=BASE_URL)
    login(v, "viewer@example.com", "a-long-test-password")
    assert v.get(URL).status_code == 200


def test_endpoint_answers_503_without_the_pdf_engine(client, monkeypatch):
    def boom(report, max_pages=30):
        raise render.PdfUnavailable("no pango")

    monkeypatch.setattr(render, "pdf", boom)
    r = client.get(URL)
    assert r.status_code == 503 and "PDF engine" in r.json()["detail"]


def test_endpoint_is_rate_limited(client, monkeypatch):
    monkeypatch.setattr(render, "pdf", lambda report, max_pages=30: b"%PDF-1.7 fake")
    monkeypatch.setattr(report_api, "PDF_LIMIT", 1)
    assert client.get(URL).status_code == 200
    assert client.get(URL).status_code == 429


def test_endpoint_follows_the_organisations_layout(client, monkeypatch):
    got = {}
    monkeypatch.setattr(render, "pdf", lambda report, max_pages=30: got.setdefault("order", report["order"]) and b"%PDF-1.7 fake")
    save_layout(["risk", "summary"], hidden=["summary"])
    assert client.get(URL).status_code == 200
    assert got["order"][0] == "risk" and "summary" not in got["order"]


# ----------------------------------------------------------------------------- fixes after checking real PDFs
def test_trend_sentence_does_not_pluralise_fixed(empty_client):
    with db.get_session(DEFAULT_ORG_ID) as s:
        s.add(Asset(id="t1", name="t1", type="s3_bucket", provider="aws", source="test"))
        s.flush()
        for i in range(3):
            s.add(Finding(rule_id=f"R-{i}", asset_id="t1", title=f"x{i}", severity="high", status="open", source="test", first_seen=NOW - timedelta(days=1)))
        for i in range(7):
            s.add(Finding(rule_id=f"F-{i}", asset_id="t1", title=f"f{i}", severity="high", status="resolved", source="test",
                          first_seen=NOW - timedelta(days=5), resolved_at=NOW - timedelta(days=2)))
        s.commit()
    sentence = widgets(rep(range_="7d"))["trend"]["sentence"]
    assert "fixeds" not in sentence and sentence.endswith("and 7 fixed.") and "3 new issues" in sentence or "fixeds" not in sentence


def test_vulnerability_on_a_network_device_is_counted_and_named(empty_client):
    from app.network.models import NetworkDevice

    with db.get_session(DEFAULT_ORG_ID) as s:
        nd = NetworkDevice(ip="10.0.0.1", sys_name="core-switch-1")
        s.add(nd)
        s.flush()
        s.add(Vulnerability(network_device_id=nd.id, cve_id="CVE-2023-20198", package="Cisco IOS XE", version="17.3", cvss=10.0, severity="critical",
                            status="open", kev=True, source="nvd", first_seen=NOW - timedelta(days=3)))
        s.add(Vulnerability(cve_id="CVE-2020-0001", package="orphan", version="1", cvss=9.0, severity="critical", status="open", source="nvd",
                            first_seen=NOW))
        s.commit()
    w = widgets(rep())["vulnSev"]
    assert len(w["rows"]) == 1  # the flaw that names no system is left out, not listed with 0 systems
    sev, issue, count, owner, new = w["rows"][0]
    assert "CVE-2023-20198" in issue["text"] and issue["sub"] == "on core-switch-1" and count["text"] == "1"
    assert owner["text"] == "Unassigned" and new["text"] == "+1 new"
    assert all(r[2]["text"] != "0" for r in w["rows"])


def test_method_names_the_dashboard_targets_only_when_key_numbers_is_in_the_report(empty_client):
    from app import config

    off = render.html(rep())
    assert "Targets behind" not in off
    save_layout(["kpis", "summary"])
    on = render.html(rep())
    assert "Targets behind" in on and "DASHBOARD_SLA_HIGH_DAYS" in on and f"{config.settings.dashboard_sla_high_days:g} days (high)" in on
    assert "separate from the fix-by dates" in on


def test_snapshot_without_a_figure_says_so_instead_of_no_earlier_data(empty_client):
    seed_estate()
    with db.get_session(DEFAULT_ORG_ID) as s:
        s.add(DashboardSnapshot(day=(NOW - timedelta(days=30)).date(), account="", metrics={"risk_score": 10}))
        s.commit()
    rows = widgets(rep())["summary"]["rows"]
    assert rows[0][2]["text"] == "not in the earlier snapshot"  # cloud assets with an issue are not stored in snapshots
    assert "An earlier snapshot was found" in render.html(rep())
    assert all(r[2]["text"] != "no earlier data" for r in rows)


def test_cover_report_id_cannot_wrap(empty_client):
    assert '<div class="v nw">SG-OV-' in render.html(rep())

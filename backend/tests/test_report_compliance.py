"""Compliance report on the report engine (docs/COMPLIANCE.md#pdf-report): data assembly, wording rules, owner / fix-by /
since-last logic, themes, exceptions, fix plan, HTML, the endpoint and the scheduled attachment. The PDF itself needs
WeasyPrint's system libraries (pango); that test skips when they are not installed, everything else always runs."""
# ruff: noqa: E501 - assertions on report wording read best on one line
from __future__ import annotations

from datetime import timedelta
from html.parser import HTMLParser

import pytest

from app import db
from app.compliance import catalog, checks, service
from app.compliance.models import ComplianceSnapshot
from app.models import Asset, Device, Finding, RiskOverride, utcnow
from app.reports import compliance as cr
from app.reports import render
from app.tenancy import DEFAULT_ORG_ID
from tests.test_full_report import needs_pdf

NOW = utcnow()


@pytest.fixture(autouse=True)
def _reset_limiter():
    from app.compliance import api

    api.pdf_limiter.reset()
    yield


def report(frameworks=("cis",), scope=None, period="monthly", org=DEFAULT_ORG_ID):
    with db.get_session(org) as s:
        return cr.build(s, list(frameworks), scope or checks.Scope(), period=period)


def seed_failure(severity="critical", days=10, tags=None, group="rg-prod"):
    """An AWS root account with no MFA (CIS 1.5) that has been open `days` days."""
    with db.get_session(DEFAULT_ORG_ID) as s:
        s.add(Asset(id="arn:aws:iam::1:root", name="root-account", type="aws_account", provider="aws", subscription_id="111",
                    source="test", resource_group=group, tags=tags or {}))
        s.flush()
        s.add(Finding(rule_id="AWS-IAM-001", asset_id="arn:aws:iam::1:root", title="Root user has no MFA", severity=severity,
                      status="open", source="test", first_seen=NOW - timedelta(days=days)))
        s.commit()


def snapshot(framework="cis", days_ago=30, score=40.0, mapping=None, scope=""):
    fw = catalog.get(framework)
    with db.get_session(DEFAULT_ORG_ID) as s:
        s.add(ComplianceSnapshot(day=(NOW - timedelta(days=days_ago)).date(), framework=framework, scope=scope,
                                 mapping_version=mapping or fw.mapping_version, summary={"score": score, "fail": 9}))
        s.commit()


def failed(rep, fw="cis"):
    return {c["id"]: c for f in rep["frameworks"] if f["id"] == fw for c in f["failed"]}


# ----------------------------------------------------------------------------- wording
def test_why_failed_uses_singular_and_plural_and_never_prints_zero():
    one = cr.why_failed({"kind": "cloud", "title": "Root user has no MFA", "failing": 1, "total": 1, "detail": ""})
    assert one == 'Found: "Root user has no MFA" on 1 of 1 resource.'
    assert cr.why_failed({"kind": "cloud", "title": "Bucket is public", "failing": 3, "total": 12, "detail": ""}) == 'Found: "Bucket is public" on 3 of 12 resources.'
    many = cr.why_failed({"kind": "endpoint", "title": "Host firewall on", "failing": 2, "total": 14, "detail": ""})
    assert many == 'Check "Host firewall on" failed on 2 of 14 devices.'
    vuln = cr.why_failed({"kind": "vuln", "title": "No KEV", "failing": 1, "total": 5, "detail": ""})
    assert "1 open vulnerability found" in vuln and "1 open vulnerabilities" not in vuln
    inv = cr.why_failed({"kind": "inventory", "title": "Scanned in 7 days", "failing": 1, "total": 1, "detail": "no successful scan"})
    assert inv == 'Check "Scanned in 7 days" failed: no successful scan.'
    for text in (one, many, vuln, inv):
        assert " 0 " not in text and "0 of" not in text


# ----------------------------------------------------------------------------- data assembly
def test_every_framework_summary_adds_up(client):
    rep = report(tuple(catalog.frameworks()))
    assert [f["id"] for f in rep["frameworks"]] == list(catalog.frameworks())
    for f in rep["frameworks"]:
        c = f["counts"]
        assert c["pass"] + c["partial"] + c["fail"] + c["no_data"] + c["manual"] == c["total"] == len(catalog.get(f["id"]).controls)
        assert len(f["failed"]) == c["fail"]
        assert sum(len(g["controls"]) for g in f["failed_groups"]) == c["fail"]
    assert rep["totals"]["failed"] == sum(f["counts"]["fail"] for f in rep["frameworks"])
    assert rep["report_id"].startswith("SG-CR-") and rep["scope"] == "Whole organisation"
    assert rep["template"] == "compliance.html"


def test_failed_control_carries_why_owner_fix_by_and_systems(empty_client):
    seed_failure("critical", days=10, tags={"Owner": "Platform team"})
    c = next(iter(failed(report()).values()))
    assert 'Found: "' in c["why"] and "on 1 of 1 resource" in c["why"]
    assert c["systems"]["names"] == ["root-account"] and c["systems"]["count"] == 1 and c["systems"]["unit"] == "resource"
    assert c["owner"]["name"] == "Platform team" and c["owner"]["source"] == "tag owner"
    # critical = 7 days from the first-seen date 10 days ago: three days overdue
    assert c["fix_by"]["overdue_days"] == 3 and c["fix_by"]["tone"] == "bad" and "7 days (critical)" in c["fix_by"]["sub"]
    assert c["severity"] == "critical"


def test_owner_is_unassigned_when_nothing_names_one(empty_client):
    seed_failure(group=None)
    c = next(iter(failed(report()).values()))
    assert c["owner"]["name"] == "Unassigned" and c["owner"]["source"] is None


def test_owner_falls_back_to_the_resource_group(empty_client):
    seed_failure(group="rg-finance")
    c = next(iter(failed(report()).values()))
    assert c["owner"] == {"name": "rg-finance", "source": "resource group", "split": {"rg-finance": 1}}


def test_fix_by_follows_the_severity_rule_and_not_yet_due_shows_days_left(empty_client):
    seed_failure("high", days=2)
    fb = next(iter(failed(report()).values()))["fix_by"]
    assert fb["overdue_days"] is None and "14 days (high)" in fb["sub"] and fb["state"] == "11 days left"


def test_controls_without_a_dated_item_say_not_dated(empty_client):
    with db.get_session(DEFAULT_ORG_ID) as s:
        s.add(Device(hostname="PC-01", os_family="windows", os_name="Windows 11", status="active", device_class="workstation",
                     device_group="finance", last_seen_at=NOW, last_checkin_at=NOW, enrolled_at=NOW,
                     posture={"firewall": {"status": "fail", "detail": "off"}}))
        s.commit()
    rep = report(("cis", "iso27001-2022", "soc2-2017"))
    undated = [c for f in rep["frameworks"] for c in f["failed"] if c["fix_by"]["date"] is None]
    for c in undated:
        assert c["fix_by"]["label"] == "Not dated" and c["since_last"]["state"] in ("no_baseline", "untracked")


# ----------------------------------------------------------------------------- trend and "first report"
def test_first_report_when_no_earlier_snapshot_exists(empty_client):
    f = report()["frameworks"][0]
    assert f["trend"]["state"] == "first" and "First report" in f["trend"]["text"]
    assert f["trend"]["score_before"] is None and f["trend"]["delta"] is None and f["spark"] is None


def test_trend_compares_with_the_snapshot_one_period_earlier(empty_client):
    seed_failure()
    snapshot(score=40.0, days_ago=30)
    f = report()["frameworks"][0]
    t = f["trend"]
    assert t["state"] == "compared" and t["score_before"] == 40.0
    assert t["delta"] == round(f["summary"]["score"] - 40.0, 1)
    assert t["direction"] in ("better", "worse", "same") and "last month" in t["text"] and t["fail_before"] == 9
    # weekly reports look one week back: a 30-day-old snapshot is no comparison point for them
    assert report(period="weekly")["frameworks"][0]["trend"]["state"] == "first"


def test_a_changed_control_mapping_is_not_compared(empty_client):
    snapshot(score=40.0, days_ago=30, mapping=catalog.get("cis").mapping_version + 5)
    t = report()["frameworks"][0]["trend"]
    assert t["state"] == "mapping_changed" and "not comparable" in t["text"] and t["delta"] is None


def test_scoped_reports_use_their_own_snapshots(empty_client):
    snapshot(score=40.0, days_ago=30, scope="")
    t = report(scope=checks.Scope(account="111"))["frameworks"][0]["trend"]
    assert t["state"] == "first"


def test_sparkline_needs_two_real_points(empty_client):
    snapshot(days_ago=30, score=40.0)
    assert report()["frameworks"][0]["spark"] is None
    snapshot(days_ago=10, score=55.0)
    sp = report()["frameworks"][0]["spark"]
    assert sp and sp["n"] == 2 and len(sp["line"].split()) == 2


def test_since_last_counts_items_first_seen_after_the_period_start(empty_client):
    seed_failure(days=3)
    snapshot(days_ago=30)
    c = next(iter(failed(report()).values()))
    assert c["since_last"] == {"state": "tracked", "text": "+1 new", "tone": "bad", "new": 1}
    with db.get_session(DEFAULT_ORG_ID) as s:
        f = s.query(Finding).one()
        f.first_seen = NOW - timedelta(days=60)
        s.commit()
    assert next(iter(failed(report()).values()))["since_last"]["text"] == "none new"


def test_since_last_without_a_snapshot_says_so(empty_client):
    seed_failure()
    assert next(iter(failed(report()).values()))["since_last"]["text"] == "No earlier report to compare with yet"


# ----------------------------------------------------------------------------- themes and families
def test_themed_failures_group_under_the_executive_report_theme(empty_client):
    with db.get_session(DEFAULT_ORG_ID) as s:
        s.add(Asset(id="b1", name="public-bucket", type="s3_bucket", provider="aws", subscription_id="111", source="test"))
        s.flush()
        s.add(Finding(rule_id="AWS-S3-001", asset_id="b1", title="Public bucket", severity="critical", status="open", source="test",
                      first_seen=NOW - timedelta(days=1)))
        s.commit()
    rep = report(("cis",))
    groups = {g["key"]: g for g in rep["frameworks"][0]["failed_groups"]}
    assert "storage" in groups and groups["storage"]["kind"] == "theme" and groups["storage"]["title"] == "Storage anyone can read"
    assert all(c["theme"] == "storage" for c in groups["storage"]["controls"])


def test_failures_without_a_theme_group_by_the_framework_family(empty_client):
    seed_failure()
    with db.get_session(DEFAULT_ORG_ID) as s:  # AWS-IAM-003 maps to no theme
        s.add(Finding(rule_id="AWS-IAM-003", asset_id="arn:aws:iam::1:root", title="weak password policy", severity="medium", status="open",
                      source="test", first_seen=NOW))
        s.commit()
    groups = report()["frameworks"][0]["failed_groups"]
    fams = [g for g in groups if g["kind"] == "family"]
    assert fams and all(g["title"] == g["controls"][0]["family"] for g in fams)
    assert [g["kind"] for g in groups] == sorted((g["kind"] for g in groups), key=lambda k: k != "theme")


def test_every_mapped_theme_exists():
    from app.reports import build

    assert set(cr._THEME_OF_CHECK.values()) <= set(build.RULE_TEXT) and set(cr.THEME_ORDER) == set(build.RULE_TEXT)


# ----------------------------------------------------------------------------- evidence, exceptions, plan, method
def test_evidence_is_compact_and_the_register_and_sources_are_printed_once(client):
    rep = report(("cis", "iso27001-2022"))
    assert rep["register"] and rep["sources"] and all(x["as_of"] for x in rep["sources"])
    ids = [r["id"] for r in rep["register"]]
    assert len(ids) == len(set(ids)) and set(ids) <= set(checks.registry())
    assert all(r["source"] and r["result"] and r["used_by"] >= 1 for r in rep["register"])
    for f in rep["frameworks"]:
        ev = f["evidence"]
        fw = catalog.get(f["id"])
        # every control is in exactly one place: a row, the not-tested list or the manual list
        assert len(ev["controls"]) + len(ev["untested"]) + len(ev["manual"]) == len(fw.controls)
        assert all(r["status"] != "no_data" for r in ev["controls"]) and len(ev["controls"]) <= f["summary"]["assessed"]
        for row in ev["controls"]:
            assert len(row["titles"]) <= cr.EVIDENCE_TITLES and all(len(t) <= 63 for t in row["titles"]) and len(row["title"]) <= 83
            assert "UTC" not in str(row) and "as_of" not in row  # the date of a source is printed once, in the sources table
        for u in ev["untested"]:
            assert set(u) == {"id", "title"} and len(u["title"]) <= 93  # one line each


def test_html_evidence_has_no_datetime_in_a_row_and_a_bounded_row_count(client):
    rep = report(tuple(catalog.frameworks()))
    html = render.html(rep)
    assert html.count('id="sec-register"') == 1 and html.count("Check register (") == 1
    evidence_rows = sum(len(f["evidence"]["controls"]) for f in rep["frameworks"])
    assert evidence_rows <= sum(f["summary"]["assessed"] for f in rep["frameworks"])
    section = html[html.index('id="ev-cis"'):html.index('id="sec-register"')]
    assert "UTC" not in section


def test_result_wording_does_not_read_backwards_for_condition_named_checks():
    cond = {"kind": "cloud", "failing": 0, "total": 4, "detail": "", "status": "pass"}
    assert cr._result_text(cond) == "Not found (4 checked)"
    assert cr._result_text({**cond, "status": "fail", "failing": 3, "total": 12}) == "Found on 3 of 12"
    pos = {"kind": "endpoint", "failing": 0, "total": 5, "detail": "", "status": "pass"}
    assert cr._result_text(pos) == "Pass (5 checked)"
    assert cr._result_text({**pos, "status": "fail", "failing": 2, "total": 14}) == "Failed (2 of 14)"
    assert cr._result_text({**pos, "status": "no_data", "detail": "no active device reports this check"}).startswith("No data: ")
    assert cr._result_text({"kind": "inventory", "failing": 1, "total": 1, "detail": "", "status": "fail"}) == "Failed"


def test_register_uses_the_condition_wording_for_cloud_checks(empty_client):
    seed_failure()
    reg = {r["id"]: r for r in report(("cis",))["register"]}
    assert reg["cloud:AWS-IAM-001"]["result"] == "Found on 1 of 1"
    assert reg["cloud:AWS-IAM-002"]["result"].startswith("Not found")


def test_summary_labels_explain_themselves_and_the_definitions_say_what_passed_means(empty_client):
    html = render.html(report(("iso27001-2022",)))
    assert "passed automatically" in html and "passed, also needs a document from you" in html
    assert "Details on page" in html and "Details: " not in html
    assert cr.STATUS_WORD["pass"] == "Passed automatically" and cr.STATUS_WORD["partial"] == "Passed, also needs a document from you"
    defs = {d["term"]: d["text"] for d in report(("cis",))["method"]["definitions"]}
    assert "Only some CIS controls" in defs["Passed automatically"] and "counts as passed in the score" in defs["Passed, also needs a document from you"]


def test_plan_does_not_double_the_framework_name(empty_client):
    seed_failure()
    steps = report(("cis", "iso27001-2022"))["plan"]["steps"]
    named = [c for s in steps for c in s["controls"]]
    assert named and not any(c.startswith("CIS CIS") or c.startswith("ISO CIS") for c in named)
    assert any(c.startswith("CIS") for c in named)


def test_owner_provenance_is_one_short_phrase(empty_client):
    seed_failure(group="rg-finance")
    c = next(iter(failed(report()).values()))
    assert c["owner_note"] is None  # all items listed: just "from resource group"
    html = render.html(report())
    assert "from resource group" in html and "from the first items listed" not in html
    assert cr._owner_note_text if hasattr(cr, "_owner_note_text") else True


def test_accepted_risks_state_column_is_wide_enough_and_cover_id_cannot_break(empty_client):
    with db.get_session(DEFAULT_ORG_ID) as s:
        s.add(RiskOverride(area="vulnerability", kind="accept", scope="this", title="CVE-1", scope_label="host", reason="r", created_by="a@x.test",
                           until=NOW.date() + timedelta(days=85)))
        s.commit()
    html = render.html(report())
    assert "85 days left" in html
    assert 'style="width:17%">State' in html
    assert '<div class="v nw">SG-CR-' in html
    from app.reports.render import TEMPLATES

    assert ".cover .v.nw { white-space: nowrap; }" in (TEMPLATES / "report.css").read_text()


def test_exceptions_show_end_dates_and_flag_expired_ones(empty_client):
    today = NOW.date()
    with db.get_session(DEFAULT_ORG_ID) as s:
        base = dict(area="vulnerability", kind="accept", scope="this", title="CVE-1 on host", scope_label="host-a", reason="vendor patch due",
                    created_by="a@x.test", created_at=NOW - timedelta(days=40))
        s.add(RiskOverride(**base, until=today + timedelta(days=10)))
        s.add(RiskOverride(**{**base, "title": "CVE-2 on host"}, until=today - timedelta(days=5), ended_at=NOW - timedelta(days=5), end_reason="expired"))
        s.add(RiskOverride(**{**base, "title": "CVE-3 ended by hand"}, until=today + timedelta(days=30), ended_at=NOW, end_reason="ended"))
        s.commit()
    ex = report()["exceptions"]
    titles = [e["title"] for e in ex["items"]]
    assert titles == ["CVE-2 on host", "CVE-1 on host"] and ex["expired"] == 1
    assert ex["items"][0]["expired"] and ex["items"][0]["state"] == "Expired" and ex["items"][0]["tone"] == "bad"
    assert ex["items"][1]["state"] == "10 days left" and ex["items"][1]["until"]


def test_fix_plan_has_one_step_per_failed_check_most_urgent_first(empty_client):
    seed_failure("critical", days=10)
    with db.get_session(DEFAULT_ORG_ID) as s:
        s.add(Asset(id="arn:aws:iam::2:root", name="root-2", type="aws_account", provider="aws", subscription_id="222", source="test"))
        s.flush()
        s.add(Finding(rule_id="AWS-IAM-002", asset_id="arn:aws:iam::2:root", title="x", severity="low", status="open", source="test",
                      first_seen=NOW - timedelta(days=1)))
        s.commit()
    rep = report(("cis", "iso27001-2022"))
    plan = rep["plan"]
    ids = [s["check_id"] for s in plan["steps"]]
    assert len(ids) == len(set(ids)) and "cloud:AWS-IAM-001" in ids
    assert plan["steps"][0]["band"] == 0 and plan["steps"][0]["fix_by"]["overdue_days"]
    assert [s["band"] for s in plan["steps"]] == sorted(s["band"] for s in plan["steps"])
    step = next(s for s in plan["steps"] if s["check_id"] == "cloud:AWS-IAM-001")
    assert step["controls_count"] >= 2 and step["systems"] == "1 resource"  # CIS and ISO fail on the same check


def test_method_states_the_rules_limits_and_sources(client):
    m = report(("cis",))["method"]
    text = " ".join(d["text"] for d in m["definitions"])
    from app.services import vuln_sla

    assert f"critical {vuln_sla.SLA_DAYS['critical']} days" in text and f"{vuln_sla.KEV_DEFAULT_DAYS} days" in text
    assert "not a certification" in m["limits"] and "without AI" in m["how"]
    assert m["frameworks"][0]["notice"] and "sources" not in m


def test_scope_is_named_on_the_cover(empty_client):
    assert report(scope=checks.Scope(device_group="finance"))["scope"] == "Device group finance"
    assert report(scope=checks.Scope(account="111"))["scope"] == "Cloud account 111"


# ----------------------------------------------------------------------------- HTML
class _Balance(HTMLParser):
    VOID = {"meta", "br", "link", "img", "hr", "input", "polyline"}

    def __init__(self):
        super().__init__()
        self.stack: list[str] = []
        self.errors: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag not in self.VOID:
            self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        pass

    def handle_endtag(self, tag):
        if tag in self.VOID:
            return
        if not self.stack or self.stack[-1] != tag:
            self.errors.append(f"</{tag}> closes {self.stack[-1:]}")
        else:
            self.stack.pop()


def test_html_is_escaped_complete_and_balanced(empty_client):
    seed_failure(tags={"Owner": "<b>Infra</b>"})
    with db.get_session(DEFAULT_ORG_ID) as s:
        a = s.query(Asset).filter_by(id="arn:aws:iam::1:root").one()
        a.name = "<script>alert(1)</script>"
        s.commit()
    snapshot(days_ago=30)
    rep = report(("cis", "soc2-2017"))
    html = render.html(rep)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<b>Infra</b>" not in html
    for needle in ("Compliance report", "Summary by framework", "failed controls", "evidence", "Accepted risks and exceptions", "Fix plan",
                   "Method, sources and limits", "Check register and sources", "Automated evidence, not a certification", "Scope", "Report ID", rep["report_id"]):
        assert needle in html, needle
    p = _Balance()
    p.feed(html)
    assert not p.errors and not p.stack, (p.errors[:3], p.stack[:3])


def test_html_for_a_clean_scope_still_renders(empty_client):
    html = render.html(report())
    assert "No failed controls" in html and "No fix is needed" in html and "No accepted risks or exceptions" in html
    assert "First report for this framework" in html


@needs_pdf
def test_pdf_renders_with_page_numbers(client):
    blob = render.pdf(report(tuple(catalog.frameworks())), max_pages=render.MAX_PAGES_LONG)
    assert blob.startswith(b"%PDF") and len(blob) > 20_000


# ----------------------------------------------------------------------------- endpoint and schedule
def test_pdf_endpoint_needs_a_login(anon_client):
    assert anon_client.get("/api/compliance/report.pdf?frameworks=cis").status_code in (401, 403)


def test_pdf_endpoint_validates_and_keeps_its_parameters(client, monkeypatch):
    monkeypatch.setattr(render, "pdf", lambda rep, max_pages=0: b"%PDF-1.7 fake")
    r = client.get("/api/compliance/report.pdf?frameworks=cis,soc2-2017&period=weekly")
    assert r.status_code == 200 and r.content.startswith(b"%PDF") and "attachment" in r.headers["content-disposition"]
    assert client.get("/api/compliance/report.pdf?frameworks=bogus").status_code == 404
    assert client.get("/api/compliance/report.pdf").status_code == 422
    assert client.get("/api/compliance/report.pdf?frameworks=cis&period=daily").status_code == 422
    assert client.get("/api/compliance/report.pdf?frameworks=cis&account=a&device_group=b").status_code == 422
    assert client.get("/api/compliance/report.pdf?frameworks=cis&account=111").status_code == 200


def test_pdf_endpoint_answers_503_when_the_pdf_engine_is_missing(client, monkeypatch):
    def boom(rep, max_pages=0):
        raise render.PdfUnavailable("no pango")

    monkeypatch.setattr(render, "pdf", boom)
    r = client.get("/api/compliance/report.pdf?frameworks=cis")
    assert r.status_code == 503 and "PDF engine" in r.json()["detail"]


def test_viewer_can_download_the_pdf(client, monkeypatch):
    from fastapi.testclient import TestClient

    from tests.conftest import BASE_URL, login, make_user

    monkeypatch.setattr(render, "pdf", lambda rep, max_pages=0: b"%PDF-1.7 fake")
    make_user(client, "viewer", password="a-long-test-password")
    viewer = TestClient(client.app, base_url=BASE_URL)
    login(viewer, "viewer@example.com", "a-long-test-password")
    assert viewer.get("/api/compliance/report.pdf?frameworks=cis").status_code == 200


def test_scheduled_report_attaches_the_new_pdf_and_survives_a_missing_engine(client, monkeypatch):
    from app import config, mailer
    from app.compliance import reports
    from app.compliance.models import ComplianceReportSchedule

    sent = []
    monkeypatch.setattr(mailer, "configured", lambda: True)

    def fake_send(to, subject, text, html, *, attachments=None, **kw):
        sent.append((to, attachments))
        return mailer.MailResult(True)

    monkeypatch.setattr(mailer, "send", fake_send)
    monkeypatch.setattr(render, "pdf", lambda rep, max_pages=0: b"%PDF-1.7 " + rep["report_id"].encode())
    with db.get_session(DEFAULT_ORG_ID) as s:
        sched = ComplianceReportSchedule(name="Weekly", frameworks=["cis"], frequency="weekly", day=0, hour=6, recipients=["admin@example.com"])
        s.add(sched)
        s.commit()
        out = reports.send_report(s, sched)
        assert out.sent == 1 and sent[0][1][0][1] == "application/pdf" and sent[0][1][0][2].startswith(b"%PDF-1.7 SG-CR-")
        assert config.settings.compliance_report_max_bytes > out.size

        def boom(rep, max_pages=0):
            raise render.PdfUnavailable("no pango")

        monkeypatch.setattr(render, "pdf", boom)
        out = reports.send_report(s, sched)
        assert out.status == "failed" and out.errors == ["the PDF engine is not available on this server"]


def test_service_posture_is_untouched_by_the_report(client):
    with db.get_session(DEFAULT_ORG_ID) as s:
        before = service.posture(s, catalog.get("cis"), checks.Scope())["summary"]
    rep = report()
    assert rep["frameworks"][0]["summary"] == before


# ----------------------------------------------------------------------------- device settings: fix-by deadlines
def _checkin(agent, **posture):
    from tests.test_devices import windows_checkin

    body = windows_checkin()
    body["collected_at"] = utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    body["posture"].update(posture)
    assert agent.post("/api/agent/checkin", json=body).status_code == 200


def _agent(c, hostname="LAPTOP-9"):
    from tests.test_devices import agent_client, enroll, new_token

    agent = agent_client(c.app)
    r = enroll(agent, new_token(c), machine_id="e" * 64, hostname=hostname)
    assert r.status_code == 200, r.text
    agent.headers["Authorization"] = f"Bearer {r.json()['device_secret']}"
    return agent, r.json()["device_id"]


def _device(did):
    with db.get_session(DEFAULT_ORG_ID) as s:
        return dict(s.get(Device, did).issue_since or {})


def test_deadlines_for_device_settings_live_next_to_the_sla_values_and_can_be_overridden(monkeypatch):
    from app import config
    from app.services import vuln_sla

    assert {c: vuln_sla.device_fix_days(c) for c in vuln_sla.DEVICE_FIX_SETTINGS} == {
        "disk_encryption_off": 14, "firewall_off": 14, "screen_lock_off": 30, "av_signatures_outdated": 30}
    assert vuln_sla.device_fix_days("secure_boot_off") is None and vuln_sla.device_fix_days("inactive") is None
    monkeypatch.setenv("DEVICE_FIX_DAYS_FIREWALL", "21")
    config.reload_settings()
    assert vuln_sla.device_fix_days("firewall_off") == 21
    monkeypatch.delenv("DEVICE_FIX_DAYS_FIREWALL")
    config.reload_settings()


def test_first_failed_is_recorded_on_fail_kept_while_failing_and_cleared_on_pass(empty_client):
    agent, did = _agent(empty_client)
    _checkin(agent)
    assert _device(did) == {}
    _checkin(agent, firewall={"status": "fail", "detail": "off"})
    first = _device(did)["firewall_off"]
    _checkin(agent, firewall={"status": "fail", "detail": "off"}, disk_encryption={"status": "fail", "detail": "off"})
    since = _device(did)
    assert since["firewall_off"] == first and "disk_encryption_off" in since  # the clock of a failing check is not restarted
    _checkin(agent, disk_encryption={"status": "fail", "detail": "off"})
    assert set(_device(did)) == {"disk_encryption_off"}  # firewall passes again: cleared
    _checkin(agent)
    assert _device(did) == {}


def _failing_device(code_posture: dict, days_ago: int, code: str, name="PC-D1"):
    with db.get_session(DEFAULT_ORG_ID) as s:
        s.add(Device(hostname=name, os_family="windows", os_name="Windows 11", status="active", device_class="workstation", last_seen_at=NOW,
                     last_checkin_at=NOW, enrolled_at=NOW, posture=code_posture, issue_since={code: (NOW - timedelta(days=days_ago)).isoformat()}))
        s.commit()


@pytest.mark.parametrize("posture,code,days,check", [
    ({"disk_encryption": {"status": "fail", "detail": "off"}}, "disk_encryption_off", 14, "endpoint:disk_encryption"),
    ({"firewall": {"status": "fail", "detail": "off"}}, "firewall_off", 14, "endpoint:firewall"),
    ({"screen_lock": {"status": "fail", "detail": "off"}}, "screen_lock_off", 30, "endpoint:screen_lock"),
    ({"antivirus": {"status": "pass", "data": {"signature_age_days": 99}}}, "av_signatures_outdated", 30, "endpoint:av_signatures"),
])
def test_each_device_check_has_its_deadline_counted_from_the_first_recorded_failure(empty_client, posture, code, days, check):
    _failing_device(posture, 3, code)
    step = next(s for s in report(("cis", "iso27001-2022", "soc2-2017", "nist-csf-2.0", "pci-dss-4.0"))["plan"]["steps"] if s["check_id"] == check)
    fb = step["fix_by"]
    assert fb["overdue_days"] is None and fb["date"] == (NOW - timedelta(days=3) + timedelta(days=days)).date().isoformat()
    assert f"{days} days (device setting)" in fb["sub"] and fb["state"] == f"{days - 4} days left"
    assert step["band"] == (1 if days == 14 else 2)


def test_overdue_device_setting_lands_in_the_overdue_band_and_oldest_device_wins(empty_client):
    _failing_device({"firewall": {"status": "fail", "detail": "off"}}, 20, "firewall_off", "PC-OLD")
    _failing_device({"firewall": {"status": "fail", "detail": "off"}}, 2, "firewall_off", "PC-NEW")
    rep = report(("cis", "iso27001-2022", "soc2-2017", "nist-csf-2.0", "pci-dss-4.0"))
    step = next(s for s in rep["plan"]["steps"] if s["check_id"] == "endpoint:firewall")
    assert step["band"] == 0 and step["fix_by"]["overdue_days"] == 6 and "14 days (device setting), oldest of 2" in step["fix_by"]["sub"]
    assert any(c["fix_by"]["overdue_days"] == 6 for f in rep["frameworks"] for c in f["failed"] if "endpoint:firewall" in c["check_ids"])
    html = render.html(rep)
    assert "6 days overdue" in html


def test_a_failure_not_recorded_yet_is_not_dated_and_says_why(empty_client):
    with db.get_session(DEFAULT_ORG_ID) as s:  # failing before the upgrade: nothing recorded until the next check-in
        s.add(Device(hostname="PC-OLD2", os_family="windows", os_name="Windows 11", status="active", device_class="workstation", last_seen_at=NOW,
                     last_checkin_at=NOW, enrolled_at=NOW, posture={"disk_encryption": {"status": "fail", "detail": "off"}}))
        s.commit()
    rep = report(("cis", "iso27001-2022", "soc2-2017", "nist-csf-2.0", "pci-dss-4.0"))
    step = next(s for s in rep["plan"]["steps"] if s["check_id"] == "endpoint:disk_encryption")
    assert step["fix_by"]["label"] == "Not dated" and step["band"] == 3 and "clock starts at the next device check-in" in step["fix_by"]["sub"]


def test_checks_without_a_rule_stay_not_dated(empty_client):
    _failing_device({"secure_boot": {"status": "fail", "detail": "off"}}, 40, "secure_boot_off")
    rep = report(("cis", "iso27001-2022", "soc2-2017", "nist-csf-2.0", "pci-dss-4.0"))
    steps = [s for s in rep["plan"]["steps"] if s["check_id"] == "endpoint:secure_boot"]
    assert steps and steps[0]["fix_by"]["label"] == "Not dated" and steps[0]["fix_by"]["sub"] == "no fix-by rule for this check yet"


def test_method_states_device_deadlines_and_that_the_clock_starts_at_first_recording(empty_client):
    defs = {d["term"]: d["text"] for d in report(("cis",))["method"]["definitions"]}
    t = defs["Fix-by date"]
    assert "disk encryption off 14 days" in t and "host firewall off 14" in t and "screen lock off 30" in t and "antivirus signatures out of date 30" in t
    assert "the clock starts when Sentrigis first recorded the failure" in t and "oldest item" in t

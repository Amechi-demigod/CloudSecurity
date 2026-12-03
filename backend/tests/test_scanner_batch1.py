"""Scanner improvements batch 1: vulnerability confidence, "what changed" for scans and vulnerabilities, accepted
risks / severity changes with an end date, scan profile and window per external target. No test sends traffic to a
real host: scans run against servers on 127.0.0.1 (see test_external.py) and feeds are faked (see vuln_fakes.py)."""
from __future__ import annotations

import asyncio
import datetime as dt

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect, select, text

from app import db, mailer
from app.engine import overrides as ovr
from app.external import changes, engine, report, service
from app.models import (
    ExternalFinding,
    ExternalFindingEvent,
    ExternalScan,
    ExternalTarget,
    RiskOverride,
    Vulnerability,
    utcnow,
)
from app.services import risk_overrides
from app.vulnmatch import confidence
from tests.conftest import BASE_URL, login, make_user
from tests.test_database import TEST_DATABASE_URL  # noqa: F401
from tests.test_external import (  # noqa: F401 (fixtures)
    _audit,
    _run_scan,
    _seed_findings,
    _setup_org_target,
    fast_net,
    http_server,
    local_ok,
    vulnerable_site,
)
from tests.test_vuln_matching import SOFTWARE, admin, checkin_body, fake, new_device, run, vulns  # noqa: F401


def in_days(n: int) -> str:
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


@pytest.fixture()
def mails(monkeypatch):
    sent: list[tuple[str, str, str]] = []

    def fake_send(to, subject, text_, html_, **kw):
        sent.append((to, subject, text_))
        return mailer.MailResult(True)

    monkeypatch.setattr(mailer, "send", fake_send)
    return sent


# ----------------------------------------------------------------------------- feature 1: confidence
def test_confidence_mapping():
    assert confidence.from_version("130.0.6723.70") == confidence.CONFIRMED
    for unknown in ("", "  ", "unknown", "*", None):
        assert confidence.from_version(unknown) == confidence.INFERRED
    assert confidence.for_source("external", "2.4.1") == confidence.BANNER
    assert confidence.for_source("nvd", "1.0") == confidence.CONFIRMED
    mix = [confidence.demo_mix(f"asset-{i}|CVE-2024-{i}") for i in range(400)]
    assert set(mix) == set(confidence.CONFIDENCES)
    assert 0.45 < mix.count("confirmed") / len(mix) < 0.75 and mix.count("inferred") < mix.count("banner")
    assert confidence.demo_mix("a|b") == confidence.demo_mix("a|b")  # stable between runs


def test_matcher_marks_agent_inventory_as_confirmed_and_api_filters(admin, fake):
    _, dev = new_device(admin)
    run()
    found = vulns(dev)
    assert found and {v.confidence for v in found.values()} == {"confirmed"}
    with db.get_session("default") as s:  # one of each, to see the filter and the summary
        rows = list(s.scalars(select(Vulnerability).where(Vulnerability.device_id == dev)))
        rows[0].confidence, rows[1].confidence = "banner", "inferred"
        s.commit()
    api = admin.get("/api/vulnerabilities", params={"device_id": dev}).json()
    assert {v["confidence"] for v in api} == {"confirmed", "banner", "inferred"}
    only = admin.get("/api/vulnerabilities", params={"device_id": dev, "confidence": "banner"}).json()
    assert [v["confidence"] for v in only] == ["banner"]
    assert admin.get("/api/vulnerabilities", params={"confidence": "sure"}).status_code == 422
    summary = admin.get("/api/vulnerabilities/summary", params={"device_id": dev}).json()
    assert summary == {"total": 3, "by_confidence": {"confirmed": 1, "banner": 1, "inferred": 1}}
    # the summary ignores the confidence filter itself, so the other labels stay visible
    again = admin.get("/api/vulnerabilities/summary", params={"device_id": dev, "confidence": "banner"}).json()
    assert again == summary


def test_simulated_environment_has_a_realistic_mix(client):
    api = client.get("/api/vulnerabilities", params={"status": "all", "limit": 2000}).json()
    assert {v["confidence"] for v in api} == {"confirmed", "banner", "inferred"}


def test_changed_filter(admin, fake):
    _, dev = new_device(admin)
    run()
    now = utcnow()
    with db.get_session("default") as s:
        rows = list(s.scalars(select(Vulnerability).where(Vulnerability.device_id == dev)))
        rows[0].first_seen = now - dt.timedelta(days=20)            # older than 7 days, newer than 30
        rows[1].status, rows[1].resolved_at = "resolved", now - dt.timedelta(days=3)
        rows[2].status, rows[2].resolved_at = "resolved", now - dt.timedelta(days=45)
        ids = [r.id for r in rows]
        s.commit()

    def got(**p):
        return {v["id"] for v in admin.get("/api/vulnerabilities", params={"device_id": dev, **p}).json()}

    assert got(changed="new_7") == set()  # the open one is 20 days old; the others are resolved
    assert got(changed="new_30") == {ids[0]}
    assert got(changed="fixed_7") == {ids[1]}            # "Fixed" implies resolved, whatever the status filter
    assert got(changed="fixed_30") == {ids[1]}
    assert got(status="resolved", changed="fixed_30") == {ids[1]}
    assert admin.get("/api/vulnerabilities", params={"changed": "yesterday"}).status_code == 422


# ----------------------------------------------------------------------------- feature 2: what changed in a scan
def test_scan_changes_events_counts_and_pdf(http_server, local_ok, client):
    site = vulnerable_site()
    srv = http_server(site)
    _setup_org_target()
    first = _run_scan(srv.port)
    with db.get_session("default") as s:
        events = list(s.scalars(select(ExternalFindingEvent).where(ExternalFindingEvent.scan_id == first.id)))
        n_findings = len(list(s.scalars(select(ExternalFinding))))
        git = s.scalar(select(ExternalFinding).where(ExternalFinding.check_id == "file-exposed"))
        git_id = git.id
    assert {e.kind for e in events} == {"new"} and len(events) == n_findings
    c1 = client.get(f"/api/external/scans/{first.id}/changes").json()
    assert c1["history_available"] and c1["compared_with"] is None
    assert c1["counts"]["new"] == n_findings and c1["counts"]["fixed"] == 0 and c1["counts"]["still_open"] == 0
    assert c1["counts"]["new_systems"] == 1 and c1["new_systems"] == ["127.0.0.1"]
    assert c1["new"][0]["severity"] in ("critical", "high") and {"id", "title", "host", "port"} <= set(c1["new"][0])

    site.pop("/.git/HEAD")  # fixed
    second = _run_scan(srv.port)
    c2 = client.get(f"/api/external/scans/{second.id}/changes").json()
    assert c2["compared_with"]["id"] == first.id
    assert [r["id"] for r in c2["fixed"]] == [git_id] and c2["counts"]["new"] == 0
    assert c2["counts"]["still_open"] == n_findings - 1 and c2["counts"]["new_systems"] == 0

    site["/.git/HEAD"] = (200, {}, b"ref: refs/heads/main\n")  # back again
    third = _run_scan(srv.port)
    c3 = client.get(f"/api/external/scans/{third.id}/changes").json()
    assert [r["id"] for r in c3["reopened"]] == [git_id] and c3["counts"]["still_open"] == n_findings - 1

    listing = {s["id"]: s for s in client.get("/api/external/scans").json()}
    assert listing[first.id]["first"] is True and listing[second.id]["first"] is False
    assert listing[second.id]["changes"] == {"new": 0, "fixed": 1, "reopened": 0}
    assert listing[third.id]["changes"] == {"new": 0, "fixed": 0, "reopened": 1}

    r = client.get(f"/api/external/scans/{third.id}/changes.pdf")
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf" and r.content.startswith(b"%PDF")
    assert client.get("/api/external/scans/nope/changes").status_code == 404


def test_scans_from_before_the_events_have_no_history(client):
    _seed_findings()
    with db.get_session("default") as s:
        sid = s.scalar(select(ExternalScan.id))
    c = client.get(f"/api/external/scans/{sid}/changes").json()
    assert c["history_available"] is False and c["new"] == [] and c["counts"]["new"] == 0
    assert c["history_since"] == changes.HISTORY_FALLBACK_SINCE.isoformat()
    assert client.get("/api/external/scans").json()[0]["changes"] is None
    pdf = client.get(f"/api/external/scans/{sid}/changes.pdf")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    # pure render with no comparison scan
    c["scan"]["started_at"] = utcnow()  # the JSON form has text dates; the renderer takes the service's datetimes
    assert report.render_changes(c, org_name="Acme", generated_at=utcnow()).startswith(b"%PDF")


# ----------------------------------------------------------------------------- feature 3: overrides, external
def _finding(check_id: str) -> str:
    with db.get_session("default") as s:
        return s.scalar(select(ExternalFinding.id).where(ExternalFinding.check_id == check_id))


def test_override_validation(client):
    _seed_findings()
    fid = _finding("verbose-error")
    url = f"/api/external/findings/{fid}/accept-risk"
    ok = {"kind": "accept", "reason": "legacy clients", "until": in_days(30)}
    assert client.post(url, json={**ok, "until": in_days(0)}).status_code == 422          # not in the future
    assert client.post(url, json={**ok, "until": in_days(-3)}).status_code == 422
    assert client.post(url, json={**ok, "until": in_days(366)}).status_code == 422        # more than a year
    assert client.post(url, json={k: v for k, v in ok.items() if k != "until"}).status_code == 422  # never open-ended
    assert client.post(url, json={**ok, "until": None}).status_code == 422
    assert client.post(url, json={**ok, "no_end_date": True}).status_code == 422
    assert client.post(url, json={**ok, "reason": "   "}).status_code == 422
    assert client.post(url, json={**ok, "reason": "x" * 1001}).status_code == 422
    assert client.post(url, json={**ok, "kind": "severity"}).status_code == 422           # needs new_severity
    assert client.post(url, json={**ok, "new_severity": "low"}).status_code == 422        # only for kind severity
    assert client.post(url, json={**ok, "scope": "everyone"}).status_code == 422
    assert client.get(f"/api/external/findings/{fid}").json()["status"] == "open"
    r = client.post(url, json={**ok, "until": in_days(365)})
    assert r.status_code == 200 and r.json()["status"] == "accepted" and r.json()["override"]["until"] == in_days(365)
    assert client.post(url, json=ok).status_code == 409  # one active override per finding


def test_accepted_finding_stays_accepted_when_the_scan_sees_it_again(http_server, local_ok, client):
    site = vulnerable_site()
    srv = http_server(site)
    _setup_org_target()
    _run_scan(srv.port)
    fid = _finding("dir-listing")
    r = client.post(f"/api/external/findings/{fid}/accept-risk",
                    json={"kind": "accept", "reason": "public image folder", "until": in_days(30)})
    assert r.status_code == 200 and r.json()["status"] == "accepted" and r.json()["status_note"] == "public image folder"
    before = client.get("/api/external/overview").json()["open_findings"]
    _run_scan(srv.port)  # seen again: not undone
    f = client.get(f"/api/external/findings/{fid}").json()
    assert f["status"] == "accepted" and f["override"]["kind"] == "accept"
    assert "risk_override_created" in {a.action for a in _audit()}
    # fixed while accepted: it resolves (the acceptance has nothing left to cover); back again: accepted, no alert
    site["/images/"] = (404, {}, b"")
    _run_scan(srv.port)
    assert client.get(f"/api/external/findings/{fid}").json()["status"] == "resolved"
    site["/images/"] = vulnerable_site()["/images/"]
    _run_scan(srv.port)
    assert client.get(f"/api/external/findings/{fid}").json()["status"] == "accepted"
    assert before >= 1


def test_severity_override_scope_all_survives_scans_and_ends(http_server, local_ok, client, mails):
    site = vulnerable_site()
    srv = http_server(site)
    _setup_org_target()
    _run_scan(srv.port)
    fid = _finding("dir-listing")
    original = client.get(f"/api/external/findings/{fid}").json()["severity"]
    r = client.post(f"/api/external/findings/{fid}/accept-risk", json={
        "kind": "severity", "new_severity": "info", "scope": "all", "reason": "firewall limits access",
        "until": in_days(45)})
    assert r.status_code == 200
    f = r.json()
    assert f["severity"] == "info" and f["original_severity"] == original and f["status"] == "open"
    assert f["override"]["from_severity"] == original and f["override"]["new_severity"] == "info"
    _run_scan(srv.port)  # the scanner reports the original severity again: the override is re-applied
    f = client.get(f"/api/external/findings/{fid}").json()
    assert f["severity"] == "info" and f["original_severity"] == original
    assert client.get("/api/external/findings", params={"severity": "info"}).json()[0]["id"] == fid
    # end now: back to the original severity
    oid = f["override"]["id"]
    ended = client.post(f"/api/risk-overrides/{oid}/end").json()
    assert ended["ended_at"] and ended["end_reason"] == "ended"
    f = client.get(f"/api/external/findings/{fid}").json()
    assert f["severity"] == original and f["original_severity"] is None and f["override"] is None
    assert client.post(f"/api/risk-overrides/{oid}/end").status_code == 409
    assert "risk_override_ended" in {a.action for a in _audit()}


def test_override_expiry_reopens_emails_the_creator_and_reminds_a_week_before(http_server, local_ok, client, mails):
    srv = http_server(vulnerable_site())
    _setup_org_target()
    _run_scan(srv.port)
    fid = _finding("dir-listing")
    r = client.post(f"/api/external/findings/{fid}/accept-risk",
                    json={"kind": "accept", "reason": "public image folder", "until": in_days(40)})
    oid = r.json()["override"]["id"]
    now = utcnow()

    def tick(days: int):
        with db.get_session("default") as s:
            out = risk_overrides.run_due(s, now + dt.timedelta(days=days))
            s.commit()
            return out

    assert tick(10) == (0, 0) and mails == []
    assert tick(34) == (0, 1)          # 6 days before the end: the reminder, once
    assert mails[0][0] == "admin@example.com" and "public image folder" in mails[0][2]
    assert tick(35) == (0, 0) and len(mails) == 1
    # extending moves the date, audits it and re-arms the reminder
    new_until = in_days(60)
    assert client.post(f"/api/risk-overrides/{oid}/extend", json={"until": in_days(0)}).status_code == 422
    assert client.post(f"/api/risk-overrides/{oid}/extend", json={"until": in_days(400)}).status_code == 422
    assert client.post(f"/api/risk-overrides/{oid}/extend", json={"until": new_until}).json()["until"] == new_until
    assert "risk_override_extended" in {a.action for a in _audit()}
    assert tick(36) == (0, 0)
    # the date passes: the finding reopens by itself, an audit entry, an email to the person who accepted it
    assert tick(61) == (1, 0)
    f = client.get(f"/api/external/findings/{fid}").json()
    assert f["status"] == "open" and f["override"] is None and "ended on" in f["status_note"]
    assert len(mails) == 2 and mails[1][0] == "admin@example.com" and "ended" in mails[1][1].lower()
    audit = [a for a in _audit() if a.action == "risk_override_expired"]
    assert len(audit) == 1 and audit[0].actor_email == "system"
    ended = client.get("/api/risk-overrides", params={"view": "ended"}).json()
    assert ended["items"][0]["end_reason"] == "expired"
    assert tick(62) == (0, 0)  # nothing more to do


def test_risk_overrides_list_views_roles_and_reopen(http_server, local_ok, client):
    srv = http_server(vulnerable_site())
    _setup_org_target()
    _run_scan(srv.port)
    fid, other = _finding("dir-listing"), _finding("cookie-flags")
    a = client.post(f"/api/external/findings/{fid}/accept-risk",
                    json={"kind": "accept", "reason": "ok for now", "until": in_days(10)}).json()["override"]
    b = client.post(f"/api/external/findings/{other}/accept-risk",
                    json={"kind": "accept", "reason": "later", "until": in_days(120)}).json()["override"]
    act = client.get("/api/risk-overrides").json()
    assert act["counts"] == {"active": 2, "ending": 1, "ended": 0} and {i["id"] for i in act["items"]} == {a["id"], b["id"]}
    assert [i["id"] for i in client.get("/api/risk-overrides", params={"view": "ending"}).json()["items"]] == [a["id"]]
    assert act["items"][0]["ending_soon"] is True and act["items"][0]["days_left"] == 10
    assert client.get("/api/risk-overrides", params={"area": "vulnerability"}).json()["counts"]["active"] == 0
    assert client.get("/api/risk-overrides", params={"view": "forever"}).status_code == 422
    # viewers read, only analysts change
    make_user(client, "viewer")
    v = TestClient(client.app, base_url=BASE_URL)
    login(v, "viewer@example.com", "a-long-test-password")
    assert v.get("/api/risk-overrides").status_code == 200
    assert v.post(f"/api/risk-overrides/{a['id']}/end").status_code == 403
    assert v.post(f"/api/risk-overrides/{a['id']}/extend", json={"until": in_days(20)}).status_code == 403
    assert v.post(f"/api/external/findings/{fid}/accept-risk",
                  json={"kind": "accept", "reason": "x", "until": in_days(5)}).status_code == 403
    # the existing "reopen" ends an acceptance
    r = client.post(f"/api/external/findings/{fid}/reopen")
    assert r.status_code == 200 and r.json()["status"] == "open" and r.json()["override"] is None
    assert client.get("/api/risk-overrides").json()["counts"] == {"active": 1, "ending": 0, "ended": 1}


def test_report_lists_an_accepted_risk_as_an_exception(http_server, local_ok, client):
    srv = http_server(vulnerable_site())
    _setup_org_target()
    _run_scan(srv.port)
    fid = _finding("eol-software")
    client.post(f"/api/external/findings/{fid}/accept-risk",
                json={"kind": "accept", "reason": "vendor patched, banner is old", "until": in_days(30)})
    data = client.get("/api/external/report/preview").json()
    ex = [v for v in data["exceptions"] if v["override"]]
    assert [v["override"]["reason"] for v in ex] == ["vendor patched, banner is old"]
    assert data["result"] == "fail"  # accepting a risk does not waive an ASV failure
    assert report.render_report(data).startswith(b"%PDF")


# ----------------------------------------------------------------------------- feature 3: overrides, vulnerabilities
def test_vulnerability_accept_survives_rematch_and_expires(admin, fake, mails):
    agent, dev = new_device(admin)
    run()
    v = vulns(dev)["CVE-2024-10487"]
    url = f"/api/vulnerabilities/{v.id}/override"
    assert admin.post(url, json={"kind": "accept", "reason": "", "until": in_days(30)}).status_code == 422
    assert admin.post(url, json={"kind": "accept", "reason": "patch window", "until": in_days(0)}).status_code == 422
    r = admin.post(url, json={"kind": "accept", "reason": "patch window", "until": in_days(30)})
    assert r.status_code == 201 and r.json()["where"] == "LAPTOP-001" and r.json()["area"] == "vulnerability"
    assert "CVE-2024-10487" not in vulns(dev)                       # not counted as open
    assert "CVE-2024-10487" in vulns(dev, status="accepted")
    open_api = admin.get("/api/vulnerabilities", params={"device_id": dev}).json()
    assert "CVE-2024-10487" not in {x["cve_id"] for x in open_api}
    assert admin.get("/api/vulnerabilities/stats").json()["total"] == len(open_api)
    events_before = _events()
    # a new match pass (inventory changed) does not undo it and sends no alert for it
    assert agent.post("/api/agent/checkin", json=checkin_body(SOFTWARE, os_build="22631.4170")).status_code == 200
    run()
    assert "CVE-2024-10487" in vulns(dev, status="accepted") and "CVE-2024-10487" not in vulns(dev)
    assert _events() == events_before
    with db.get_session("default") as s:
        rows = list(s.scalars(select(Vulnerability).where(Vulnerability.cve_id == "CVE-2024-10487")))
        assert len(rows) == 1
        out = risk_overrides.run_due(s, utcnow() + dt.timedelta(days=31))
        s.commit()
    assert out == (1, 0)
    assert "CVE-2024-10487" in vulns(dev) and not vulns(dev, status="accepted")
    assert mails and "CVE-2024-10487" in mails[-1][1]


def test_vulnerability_severity_override_everywhere_changes_priority_and_survives(admin, fake):
    agent, dev = new_device(admin)
    run()
    before = vulns(dev)["CVE-2024-10487"]
    assert before.severity == "critical"
    old_risk = before.risk_score
    r = admin.post(f"/api/vulnerabilities/{before.id}/override", json={
        "kind": "severity", "new_severity": "low", "scope": "all", "reason": "not reachable", "until": in_days(90)})
    assert r.status_code == 201 and r.json()["where"] == "Everywhere in your organisation"
    row = vulns(dev)["CVE-2024-10487"]
    assert row.severity == "low" and row.original_severity == "critical" and row.risk_score < old_risk
    assert row.cvss == before.cvss  # the CVSS itself is never changed
    api = {x["cve_id"]: x for x in admin.get("/api/vulnerabilities", params={"device_id": dev}).json()}
    assert api["CVE-2024-10487"]["severity"] == "low" and api["CVE-2024-10487"]["original_severity"] == "critical"
    assert admin.get("/api/vulnerabilities/stats").json()["by_severity"]["low"] >= 1
    assert admin.post(f"/api/vulnerabilities/{before.id}/override", json={
        "kind": "accept", "reason": "again", "until": in_days(5)}).status_code == 409
    assert agent.post("/api/agent/checkin", json=checkin_body(SOFTWARE, os_build="22631.4171")).status_code == 200
    run()
    again = vulns(dev)["CVE-2024-10487"]
    assert again.severity == "low" and again.original_severity == "critical"
    oid = admin.get("/api/risk-overrides").json()["items"][0]["id"]
    assert admin.post(f"/api/risk-overrides/{oid}/end").status_code == 200
    back = vulns(dev)["CVE-2024-10487"]
    assert back.severity == "critical" and back.original_severity is None and back.risk_score == pytest.approx(old_risk)


def _events() -> int:
    from app.notifications.models import NotificationEvent

    with db.get_session("default") as s:
        return len(list(s.scalars(select(NotificationEvent))))


# ----------------------------------------------------------------------------- feature 4: scan profile and window
def test_scan_profile_api(client):
    _setup_org_target()
    t = client.get("/api/external/targets").json()[0]
    assert t["scan_profile"] == "standard"
    r = client.put(f"/api/external/targets/{t['id']}/scan-profile", json={"scan_profile": "quick"})
    assert r.status_code == 200 and r.json()["scan_profile"] == "quick"
    r = client.put(f"/api/external/targets/{t['id']}/scan-profile", json={"scan_profile": "deep"})
    assert r.status_code == 422 and "Deep scans are coming soon" in r.text
    assert client.put(f"/api/external/targets/{t['id']}/scan-profile", json={"scan_profile": "x"}).status_code == 422
    assert client.get("/api/external/targets").json()[0]["scan_profile"] == "quick"
    assert "external_target_scan_profile_updated" in {a.action for a in _audit()}
    assert client.get("/api/external/overview").json()["limits"]["max_targets"] >= 1


def test_quick_profile_scans_only_the_twenty_common_ports(http_server, local_ok, client):
    from app.external import ports

    assert len(ports.QUICK_PORTS) == 20 and set(ports.QUICK_PORTS) <= set(ports.TOP_PORTS)
    assert len(ports.TOP_PORTS) == 115
    srv = http_server(vulnerable_site())
    standard = engine.Plan(ip_targets=[engine.IpTargetIn("t", "127.0.0.1", approved=True)], ports=(srv.port,))
    out = asyncio.run(engine.run(standard, net=fast_net()))
    assert out.hosts[0].ports[0]["port"] == srv.port
    quick = engine.Plan(ip_targets=[engine.IpTargetIn("t", "127.0.0.1", approved=True, profile="quick")],
                        ports=(srv.port,))
    out = asyncio.run(engine.run(quick, net=fast_net()))
    assert out.hosts[0].ports == [] and out.hosts[0].profile == "quick"  # the test port is not one of the 20
    # a profile is taken from the target when the plan is built
    _setup_org_target(scan_profile="quick")
    with db.get_session("default") as s:
        plan, _ = service.build_plan(s, utcnow())
        assert [t.profile for t in plan.ip_targets] == ["quick"]


def test_scan_window_applies_to_scheduled_scans_only(client):
    _setup_org_target(window_start_hour=1, window_end_hour=5)
    noon = utcnow().replace(hour=12, minute=0, second=0, microsecond=0)
    with db.get_session("default") as s:
        _, skipped = service.build_plan(s, noon, respect_window=True)
        assert skipped and "scan window" in skipped[0]["reason"]
        plan, skipped = service.build_plan(s, noon, respect_window=False)
        assert not skipped and len(plan.ip_targets) == 1
        # "Scan now" (manual) is not held back by the window; a scheduled scan is
        assert service.create_scan(s, "manual", None, now=noon).trigger == "manual"
        with pytest.raises(service.ExternalError):
            service.create_scan(s, "scheduled", None, now=noon)
    t = client.get("/api/external/targets").json()[0]
    r = client.put(f"/api/external/targets/{t['id']}/window", json={"start_hour": 22, "end_hour": 4})
    assert r.status_code == 200 and (r.json()["window_start_hour"], r.json()["window_end_hour"]) == (22, 4)
    r = client.put(f"/api/external/targets/{t['id']}/window", json={"start_hour": None, "end_hour": None})
    assert r.json()["window_start_hour"] is None


# ----------------------------------------------------------------------------- migration 0044
def test_migration_backfills_confidence_and_gives_accepted_findings_an_end_date(tmp_path):
    from tests.test_database import IS_POSTGRES

    if IS_POSTGRES:
        pytest.skip("uses a SQLite file")
    eng = db.create_db_engine(f"sqlite:///{tmp_path / 'm.db'}")
    try:
        db.run_migrations(eng, "0043_delivery_via_sentrigis")
        with eng.connect() as conn:
            conn.exec_driver_sql("PRAGMA foreign_keys=OFF")  # the vulnerabilities point at an asset that is not there
            org = conn.execute(text("SELECT id FROM organizations LIMIT 1")).scalar()
            conn.execute(text(
                "INSERT INTO external_findings (id, organization_id, seq, key, check_id, title, severity, cvss, host, "
                "auto_fail, dos_only, status, status_note, status_by, first_seen, last_seen, detail, evidence) VALUES "
                "('f1', :o, 1, 'k1', 'tls-tls10', 'TLS 1.0 on 443', 'medium', 5.9, 'a.example.com', 0, 0, 'accepted', "
                "'legacy clients', 'amy@example.com', '2026-11-01', '2026-11-30', '{}', '{}'), "
                "('f2', :o, 2, 'k2', 'tls-tls11', 'TLS 1.1', 'medium', 5.9, 'a.example.com', 0, 0, 'accepted', NULL, "
                "NULL, '2026-11-01', '2026-11-30', '{}', '{}'), "
                "('f3', :o, 3, 'k3', 'dir-listing', 'Dir', 'low', 3.0, 'a.example.com', 0, 0, 'open', NULL, NULL, "
                "'2026-11-01', '2026-11-30', '{}', '{}')"), {"o": org})
            for i, (src, ver) in enumerate([("nvd", "1.2.3"), ("external", "2.4.1"), ("osv", "")]):
                conn.execute(text(
                    "INSERT INTO vulnerabilities (id, organization_id, asset_id, cve_id, package, version, title, cvss, "
                    "severity, exploit_available, in_use, internet_exposed, sensitive_data_access, risk_score, priority, "
                    "status, source, first_seen) VALUES (:i, :o, 'x', :c, 'p', :v, 't', 5, 'medium', 0, 0, 0, 0, 1, 'low', "
                    "'open', :s, '2026-11-01')"), {"i": f"v{i}", "o": org, "c": f"CVE-1-{i}", "v": ver, "s": src})
            conn.commit()
        db.run_migrations(eng)
        today = utcnow().date()
        with eng.connect() as conn:
            conf = dict(conn.execute(text("SELECT id, confidence FROM vulnerabilities")).fetchall())
            assert conf == {"v0": "confirmed", "v1": "banner", "v2": "inferred"}
            rows = {r.external_finding_id: r for r in conn.execute(text("SELECT * FROM risk_overrides")).fetchall()}
            assert set(rows) == {"f1", "f2"}  # only the accepted findings
            assert rows["f1"].reason == "legacy clients" and rows["f1"].created_by == "amy@example.com"
            assert rows["f2"].reason == "Accepted before end dates were required"
            for r in rows.values():
                assert str(r.until) == (today + dt.timedelta(days=90)).isoformat()
                assert r.kind == "accept" and r.area == "external" and r.scope == "this" and r.ended_at is None
            linked = dict(conn.execute(text("SELECT id, override_id FROM external_findings")).fetchall())
            assert linked["f1"] == rows["f1"].id and linked["f3"] is None
        assert "external_finding_events" in inspect(eng).get_table_names()
    finally:
        eng.dispose()


def test_active_overrides_helpers_pick_this_before_all():
    a = RiskOverride(id="a", scope="all", check_key="x|y", area="external", kind="accept")
    b = RiskOverride(id="b", scope="this", external_finding_id="f1", area="external", kind="severity")
    f = ExternalFinding(id="f1", key="x|host|443|y")
    assert ovr.check_key("x|host|443|y") == "x|y" and ovr.check_key("tls-tls10|h|443|") == "tls-tls10|"
    assert ovr.external_match([a, b], f).id == "b"
    assert ovr.external_match([a], f).id == "a" and ovr.external_match([a], ExternalFinding(id="z", key="q|h|1|y")) is None
    assert ovr.effective_cvss(9.8, "low", "critical") == 2.5 and ovr.effective_cvss(9.8, "critical", None) == 9.8
    t = ExternalTarget(kind="ip", value="8.8.8.8", token="x")
    assert t.scan_profile in (None, "standard")


# ----------------------------------------------------------------------------- demo history
def test_demo_scan_history_has_events_and_a_working_pdf(client):
    from app.external import demo

    with db.get_session("default") as s:
        assert demo.seed(s) is True
        s.commit()
    with db.get_session("default") as s:
        assert demo.seed(s) is False  # idempotent
    scans = client.get("/api/external/scans").json()
    assert [x["changes"] for x in scans] == [  # newest first
        {"new": 1, "fixed": 1, "reopened": 1}, {"new": 1, "fixed": 2, "reopened": 0}, {"new": 5, "fixed": 0, "reopened": 0}]
    assert scans[-1]["first"] is True
    latest = client.get(f"/api/external/scans/{scans[0]['id']}/changes").json()
    assert latest["history_available"] and latest["counts"]["new_systems"] == 1 and latest["counts"]["reopened"] == 1
    assert latest["compared_with"]["id"] == scans[1]["id"]
    for sc in scans:
        r = client.get(f"/api/external/scans/{sc['id']}/changes.pdf")
        assert r.status_code == 200 and r.content.startswith(b"%PDF") and len(r.content) > 1500
    assert demo.seed_at_startup() == []  # off in the tests (EXTERNAL_DEMO_DATA=false), nothing named


def test_named_demo_org_gets_the_history_next_to_its_existing_scans(client, monkeypatch):
    from app import config
    from app.external import demo

    _seed_findings()  # an organisation that already has a (pre-events) scan
    with db.get_session("default") as s:
        assert demo.seed(s) is False  # not without being named
    monkeypatch.setenv("EXTERNAL_DEMO_ORGS", "default")
    config.reload_settings()
    try:
        assert demo.seed_at_startup() == ["default"]
        assert demo.seed_at_startup() == []  # once
    finally:
        monkeypatch.delenv("EXTERNAL_DEMO_ORGS")
        config.reload_settings()
    scans = client.get("/api/external/scans").json()
    assert len(scans) == 4 and sum(1 for x in scans if x["changes"]) == 3

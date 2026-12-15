"""The add-domain flow: automatic re-checks of unverified domains, the verified email, the first scan on verify,
the DNS provider map and the wrong-name diagnosis. DNS, HTTP and mail are mocked: nothing leaves the machine."""
from __future__ import annotations

import datetime as dt
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import db, mailer
from app.external import autocheck, dnsclient, dnsproviders, guard, service
from app.external.scheduler import ExternalScheduler
from app.models import ExternalScan, ExternalTarget, utcnow
from tests.conftest import BASE_URL, login, make_user
from tests.test_external import _async, add_domain

DOM = "example-holdings.com"
TOK = "abcd" + "0" * 28
WANT = f"sentrigis-verification={TOK}"


# ----------------------------------------------------------------------------- fakes
def fake_dns(monkeypatch, records: dict[str, list[str]] | None, ns=("ns1.example.net",)):
    """TXT records by name (None = every lookup fails); NS hostnames `ns`. Public resolvers answer the same."""
    def query(name, rt, timeout=3.0):
        if rt == "NS":
            return list(ns)
        return list((records or {}).get(name, []))

    def query_server(srv, name, rt, timeout=3.0, recurse=True):
        return None if records is None else list(records.get(name, []))

    monkeypatch.setattr(dnsclient, "query", query)
    monkeypatch.setattr(dnsclient, "query_server", query_server)
    monkeypatch.setattr(service, "_http_proof", lambda d, t: _async(False))
    monkeypatch.setattr(guard, "resolve_public_sync", lambda host: ["8.8.4.4"])  # no nameserver lookup leaves the machine


def make_target(**kw) -> str:
    with db.get_session("default") as s:
        t = ExternalTarget(kind="domain", value=kw.pop("value", DOM), token=TOK, **kw)
        s.add(t)
        s.commit()
        return t.id


def get(tid) -> SimpleNamespace:
    """The target's columns as a plain object. The session is closed here: a session left open keeps its transaction
    (and its table locks on PostgreSQL) until the garbage collector finds it, and the next test's
    DROP SCHEMA would then wait for it for ever."""
    with db.get_session("default") as s:
        t = s.get(ExternalTarget, tid)
        return SimpleNamespace(**{c.key: getattr(t, c.key) for c in ExternalTarget.__table__.columns})


# ----------------------------------------------------------------------------- provider map
@pytest.mark.parametrize("hosts,name", [
    (["ada.ns.cloudflare.com", "bob.ns.cloudflare.com."], "Cloudflare"),
    (["ns-123.awsdns-45.org", "ns-9.awsdns-01.co.uk"], "AWS Route 53"),
    (["ns01.domaincontrol.com"], "GoDaddy"),
    (["dns1.registrar-servers.com"], "Namecheap"),
    (["ns-cloud-a1.googledomains.com"], "Google Cloud DNS"),
    (["ns1-01.azure-dns.com", "ns2-01.azure-dns.net"], "Azure DNS"),
    (["dns1.easydns.com"], "easyDNS"),
    (["ns1.digitalocean.com"], "DigitalOcean"),
    (["helium.ns.hetzner.de", "hydrogen.ns.hetzner.com"], "Hetzner"),
    (["dns100.ovh.net"], "OVH"),
    (["ns-1-a.gandi.net"], "Gandi"),
    (["ns1.whogohost.com"], "Whogohost"),
])
def test_ns_provider_map(hosts, name):
    if name == "Hetzner" and "hetzner.de" in hosts[0]:
        hosts = ["ns1.first-ns.de"]
    assert dnsproviders.provider_for(hosts) == name


def test_unknown_ns_hosts_name_no_provider():
    assert dnsproviders.provider_for(["ns1.example.net", "evilcloudflare.com"]) is None
    assert dnsproviders.provider_for([]) is None


# ----------------------------------------------------------------------------- diagnosis
def test_reasons_and_provider(monkeypatch):
    fake_dns(monkeypatch, {f"_sentrigis.{DOM}": [WANT]}, ns=("a.ns.cloudflare.com",))
    p = service.check_domain_proof(DOM, TOK)
    assert p[0] == "dns" and p.reason == "ok" and p.provider == "Cloudflare"
    fake_dns(monkeypatch, {f"_sentrigis.{DOM}": ["sentrigis-verification=ffee" + "1" * 28]})
    p = service.check_domain_proof(DOM, TOK)
    assert p[0] is None and p.reason == "wrong_code" and "ffee" in p[1] and "ffee" + "1" * 28 not in p[1]
    assert p.provider is None
    fake_dns(monkeypatch, {DOM: ["v=spf1 -all"]})
    assert service.check_domain_proof(DOM, TOK).reason == "not_found"
    fake_dns(monkeypatch, None)
    assert service.check_domain_proof(DOM, TOK).reason == "no_answer"


def test_wrong_name_is_detected(monkeypatch):
    fake_dns(monkeypatch, {f"_sentrigis.{DOM}.{DOM}": [WANT]})
    p = service.check_domain_proof(DOM, TOK)
    assert p[0] is None and p.reason == "wrong_name"
    assert f"_sentrigis.{DOM}.{DOM}" in p[1] and "enter only _sentrigis as the name" in p[1]
    assert len(service._brief(p[1])) == len(p[1])  # fits the stored column whole
    # the right name wins when both exist
    fake_dns(monkeypatch, {f"_sentrigis.{DOM}.{DOM}": [WANT], f"_sentrigis.{DOM}": [WANT]})
    assert service.check_domain_proof(DOM, TOK).reason == "ok"


# ----------------------------------------------------------------------------- the API
def test_target_response_has_checking_state_and_provider(client, monkeypatch):
    t = add_domain(client, DOM)
    assert t["check_state"] == "checking" and t["scan_on_verify"] is False and t["dns_provider"] is None
    assert t["next_check_at"] and t["verify_until"]
    fake_dns(monkeypatch, {}, ns=("ns-1.awsdns-2.org",))
    r = client.post(f"/api/external/targets/{t['id']}/verify").json()
    assert not r["verified"] and r["reason"] == "not_found"
    tt = r["target"]
    assert tt["dns_provider"] == "AWS Route 53" and tt["last_check_reason"] == "not_found"
    assert tt["last_check_error"] and tt["check_state"] == "checking"
    assert tt["proof"]["txt_name"] == f"_sentrigis.{DOM}"


def test_add_with_scan_on_verify_and_toggle(client):
    r = client.post("/api/external/targets", json={"value": DOM, "scan_on_verify": True})
    assert r.status_code == 201 and r.json()["scan_on_verify"] is True
    r = client.put(f"/api/external/targets/{r.json()['id']}/scan-on-verify", json={"enabled": False})
    assert r.status_code == 200 and r.json()["scan_on_verify"] is False


def test_check_again_restarts_the_window_and_checks(client, monkeypatch):
    tid = make_target(verify_until=utcnow() - dt.timedelta(hours=1))
    assert client.get("/api/external/targets").json()[0]["check_state"] == "stopped"
    fake_dns(monkeypatch, {})
    r = client.post(f"/api/external/targets/{tid}/check-again")
    assert r.status_code == 200 and r.json()["target"]["check_state"] == "checking"
    until = dt.datetime.fromisoformat(r.json()["target"]["verify_until"])
    assert dt.timedelta(hours=47, minutes=55) < until - utcnow() <= dt.timedelta(hours=48)
    fake_dns(monkeypatch, {f"_sentrigis.{DOM}": [WANT]})
    r = client.post(f"/api/external/targets/{tid}/check-again")
    assert r.status_code == 200 and r.json()["verified"] is True and r.json()["target"]["check_state"] == "verified"
    r = client.post(f"/api/external/targets/{tid}/check-again")
    assert r.status_code == 409  # a verified domain has nothing to check


def test_admin_only_actions(client):
    tid = make_target()
    make_user(client, "viewer")
    make_user(client, "analyst")
    for who in ("viewer", "analyst"):
        c = TestClient(client.app, base_url=BASE_URL)
        login(c, f"{who}@example.com", "a-long-test-password")
        assert c.get("/api/external/targets").status_code == 200
        assert c.post("/api/external/targets", json={"value": "x.example.org"}).status_code == 403
        assert c.post(f"/api/external/targets/{tid}/check-again").status_code == 403
        assert c.post(f"/api/external/targets/{tid}/verify").status_code == 403
        assert c.put(f"/api/external/targets/{tid}/scan-on-verify", json={"enabled": True}).status_code == 403


# ----------------------------------------------------------------------------- the background job
def test_job_checks_only_unverified_domains_inside_the_window(client, monkeypatch):
    now = utcnow()
    inside = make_target(value="in.example.org", verify_until=now + dt.timedelta(hours=1))
    expired = make_target(value="old.example.org", verify_until=now - dt.timedelta(minutes=1))
    never = make_target(value="never.example.org")  # no window: before the feature, never re-checked
    done = make_target(value="done.example.org", verify_until=now + dt.timedelta(hours=1), verified_at=now,
                       verified_method="dns")
    with db.get_session("default") as s:
        s.add(ExternalTarget(kind="ip", value="8.8.4.4", token="t" * 8, verify_until=now + dt.timedelta(hours=1)))
        s.commit()
    asked: list[str] = []
    monkeypatch.setattr(service, "check_domain_proof",
                        lambda d, t: asked.append(d) or service.Proof(None, "No Sentrigis verification record "
                                                                      "was found.", "not_found", "Cloudflare"))
    assert autocheck.run_once(now) == []
    assert asked == ["in.example.org"]
    t = get(inside)
    assert t.last_check_at is not None and t.last_check_reason == "not_found" and t.dns_provider == "Cloudflare"
    assert t.last_check_error.startswith("No Sentrigis verification record")
    assert get(expired).last_check_at is None and get(never).last_check_at is None
    assert get(done).last_check_at is None
    # not due again within the minute, due after it
    asked.clear()
    autocheck.run_once(now + dt.timedelta(seconds=20))
    assert asked == []
    autocheck.run_once(now + dt.timedelta(seconds=61))
    assert asked == ["in.example.org"]


def test_job_stops_after_48_hours_and_check_again_resets_it(client, monkeypatch):
    start = utcnow()
    with db.get_session("default") as s:
        admin = s.scalar(select(service.User))
        t = service.add_target(s, DOM, admin, None)
        s.commit()
        tid = t.id
        assert t.verify_until - start <= service.VERIFY_WINDOW + dt.timedelta(seconds=5)
    asked: list[str] = []
    monkeypatch.setattr(service, "check_domain_proof",
                        lambda d, tok: asked.append(d) or service.Proof(None, "nope", "not_found"))
    autocheck.run_once(start + dt.timedelta(hours=47, minutes=59))
    assert len(asked) == 1
    after = start + dt.timedelta(hours=48, minutes=2)
    autocheck.run_once(after)
    assert len(asked) == 1  # stopped
    with db.get_session("default") as s:
        t = s.get(ExternalTarget, tid)
        assert service.check_state(t, after) == "stopped"
        assert service.target_out(t, after)["next_check_at"] is None
        service.check_again(s, t, s.scalar(select(service.User)), None)
        s.commit()
        assert service.check_state(t) == "checking"
    assert len(asked) == 2  # check again checks at once
    autocheck.run_once(utcnow() + dt.timedelta(hours=47))
    assert len(asked) == 3  # and the window is 48 h again


def test_job_respects_the_module_gate(client, monkeypatch):
    from app.models import Organization
    from app.modules import ALL_MODULES

    make_target(verify_until=utcnow() + dt.timedelta(hours=1))
    with db.get_session("default") as s:
        s.get(Organization, "default").modules = [m for m in ALL_MODULES if m != "external"]
        s.commit()
    asked: list[str] = []
    monkeypatch.setattr(service, "check_domain_proof", lambda d, t: asked.append(d))
    autocheck.run_once()
    assert asked == []


def test_scheduler_verify_tick_uses_the_leader(client, monkeypatch):
    make_target(verify_until=utcnow() + dt.timedelta(hours=1))
    fake_dns(monkeypatch, {f"_sentrigis.{DOM}": [WANT]})
    sched = ExternalScheduler(startup_delay_seconds=0)
    try:
        assert sched.tick_verify() == [DOM]
        assert sched.tick_verify() == []
    finally:
        sched._leader.release()


# ----------------------------------------------------------------------------- email and first scan
def _mail(monkeypatch, configured=True):
    sent: list[tuple] = []
    monkeypatch.setattr(mailer, "configured", lambda: configured)
    monkeypatch.setattr(mailer, "send", lambda to, subject, text, html, **kw: sent.append((to, subject, text))
                        or mailer.MailResult(True))
    return sent


def test_email_to_the_person_who_added_it_when_verified(client, monkeypatch):
    sent = _mail(monkeypatch)
    tid = make_target(created_by="admin@example.com", verify_until=utcnow() + dt.timedelta(hours=1))
    fake_dns(monkeypatch, {f"_sentrigis.{DOM}": [WANT]})
    assert autocheck.run_once() == [DOM]
    assert len(sent) == 1 and sent[0][0] == "admin@example.com" and sent[0][1] == f"{DOM} is verified"
    assert get(tid).verified_at is not None
    autocheck.run_once()
    assert len(sent) == 1  # once


def test_email_goes_to_admins_when_the_adder_is_gone_and_is_skipped_without_mail(client, monkeypatch):
    sent = _mail(monkeypatch)
    make_target(created_by="gone@example.com", verify_until=utcnow() + dt.timedelta(hours=1))
    fake_dns(monkeypatch, {f"_sentrigis.{DOM}": [WANT]})
    autocheck.run_once()
    assert [s[0] for s in sent] == ["admin@example.com"]
    # no mail server: quietly nothing, and the domain is still verified
    sent2 = _mail(monkeypatch, configured=False)
    tid = make_target(value="b.example.org", created_by="admin@example.com",
                      verify_until=utcnow() + dt.timedelta(hours=1))
    fake_dns(monkeypatch, {"_sentrigis.b.example.org": [WANT]})
    assert autocheck.run_once() == ["b.example.org"] and sent2 == [] and get(tid).verified_at


def test_scan_on_verify_queues_exactly_one_scan(client, monkeypatch):
    _mail(monkeypatch, configured=False)
    launched: list[tuple] = []
    monkeypatch.setattr(service, "LAUNCHER", lambda *a: launched.append(a))
    tid = make_target(scan_on_verify=True, verify_until=utcnow() + dt.timedelta(hours=1))
    other = make_target(value="plain.example.org", verify_until=utcnow() + dt.timedelta(hours=1))
    fake_dns(monkeypatch, {f"_sentrigis.{DOM}": [WANT], "_sentrigis.plain.example.org": [WANT]})
    assert sorted(autocheck.run_once()) == [DOM, "plain.example.org"]
    assert len(launched) == 1 and launched[0][-1] == tid
    with db.get_session("default") as s:
        scans = list(s.scalars(select(ExternalScan)))
        assert len(scans) == 1 and scans[0].trigger == "target" and scans[0].targets == [DOM]
        assert s.get(ExternalTarget, tid).scan_on_verify is False
        assert s.get(ExternalTarget, other).scan_on_verify is False
    autocheck.run_once(utcnow() + dt.timedelta(minutes=5))
    assert len(launched) == 1


def test_scan_on_verify_waits_for_the_window_and_the_running_lock(client, monkeypatch):
    _mail(monkeypatch, configured=False)
    launched: list[tuple] = []
    monkeypatch.setattr(service, "LAUNCHER", lambda *a: launched.append(a))
    now = dt.datetime(2026, 12, 14, 12, 0)
    tid = make_target(scan_on_verify=True, verify_until=now + dt.timedelta(hours=1), window_start_hour=22,
                      window_end_hour=5)
    fake_dns(monkeypatch, {f"_sentrigis.{DOM}": [WANT]})
    assert autocheck.run_once(now) == [DOM]
    assert launched == [] and get(tid).scan_on_verify is True  # outside the window: kept for later
    with db.get_session("default") as s:
        s.add(ExternalScan(status="running", started_at=utcnow()))
        s.commit()
    autocheck.run_once(now.replace(hour=23))
    assert launched == [] and get(tid).scan_on_verify is True  # a scan is running: kept for later
    with db.get_session("default") as s:
        s.query(ExternalScan).update({"status": "succeeded"})
        s.commit()
    autocheck.run_once(now.replace(hour=23, minute=5))
    assert len(launched) == 1 and get(tid).scan_on_verify is False


def test_scan_on_verify_for_an_ip_waits_for_approval(client, monkeypatch):
    launched: list[tuple] = []
    monkeypatch.setattr(service, "LAUNCHER", lambda *a: launched.append(a))
    with db.get_session("default") as s:
        t = ExternalTarget(kind="ip", value="8.8.4.4", token="t" * 8, scan_on_verify=True,
                           approval_status="requested")
        s.add(t)
        s.commit()
        tid = t.id
    autocheck.run_once()
    assert launched == []
    with db.get_session("default") as s:
        t = s.get(ExternalTarget, tid)
        t.approval_status, t.verified_method, t.verified_at = "approved", "platform", utcnow()
        s.commit()
    autocheck.run_once()
    assert len(launched) == 1

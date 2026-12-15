"""Full executive report (docs/EXECUTIVE_REPORT.md#full-version): the theme engine, owner and "since last" logic,
module gating, tenant isolation, the report data, the HTML, the API, schedules and delivery. The PDF itself needs
WeasyPrint's system libraries (pango); those tests skip when they are not installed, everything else always runs."""
from __future__ import annotations

from datetime import date, timedelta

import pytest
from sqlalchemy import select

from app import config, db, mailer
from app.engine import eol
from app.executive import data, delivery
from app.executive.models import ExecReportRecipient, ExecReportSubscription
from app.models import (
    Asset,
    AuditLog,
    DashboardSnapshot,
    Device,
    DeviceSoftware,
    ExternalFinding,
    Finding,
    Relationship,
    ReputationDomain,
    ReputationFinding,
    RiskOverride,
    Vulnerability,
    get_asset,
    utcnow,
)
from app.modules import ASSETS, CLOUD, ENDPOINTS, EXTERNAL, VULNERABILITIES
from app.reports import base, build, render, themes
from app.tenancy import DEFAULT_ORG_ID
from tests.conftest import make_user
from tests.test_msp import make_member, make_org  # noqa: F401
from tests.test_tenancy import ACME_ADMIN, ACME_PASSWORD, create_org, org_client

BASE = "/api/reports/executive"
NOW = utcnow()


def weasyprint_ready() -> bool:
    try:
        import weasyprint  # noqa: F401
    except Exception:  # noqa: BLE001 - missing pango / cairo on this machine
        return False
    return True


needs_pdf = pytest.mark.skipif(not weasyprint_ready(), reason="WeasyPrint system libraries (pango) are not installed")


@pytest.fixture(autouse=True)
def _reset_report_limiters():
    from app.executive import api

    api.send_limiter.reset()
    api.pdf_limiter.reset()
    yield


def ago(days: int):
    return NOW - timedelta(days=days)


def seed_estate(org: str = DEFAULT_ORG_ID, tag: str = "") -> None:
    """A small estate in which every theme finds something. `tag` keeps two organisations' names apart."""
    with db.get_session(org) as s:
        def asset(id_: str, name: str, type_: str, **kw):
            a = Asset(id=f"{id_}{tag}", name=f"{name}{tag}", type=type_, source="test", **kw)
            s.add(a)
            return a

        vm = asset("vm-web-02", "vm-web-02", "vm", provider="azure", resource_group="prod-web", region="westeurope",
                   internet_exposed=True, first_seen=ago(60), tags={"Owner": "Infrastructure"},
                   properties={"public_ips": ["198.51.100.24"], "effective_ports": ["3389", "80"],
                               "exposure_methods": [{"kind": "public_ip", "detail": "public IP", "ports": ["3389", "80"],
                                                     "level": "open", "partial": []}],
                               "network_controls": ["NSG nsg-prod-web"], "vm_id": f"vm-guid-1{tag}"})
        asset("kv-prod", "kv-prod", "key_vault", provider="azure")
        asset("bucket-ids", "id-scans-2024", "s3_bucket", provider="aws", subscription_id="111", region="eu-west-1",
              properties={"public_endpoint": "open"}, internet_exposed=True)
        db_ = asset("db-orders", "db-orders-prod", "sql_server", provider="azure", resource_group="rg-data")
        asset("db-two", "db-reports", "sql_server", provider="azure", resource_group="rg-data")
        asset("user-ci", "ci-deploy", "iam_user", provider="aws", subscription_id="111")
        asset("fw-edge", "edge-fw", "network_device", provider="network", resource_group="net")
        s.flush()
        s.add(Relationship(source_id=vm.id, target_id=db_.id, type="connects_to"))
        s.add(Finding(rule_id="AWS-S3-001", asset_id=f"bucket-ids{tag}", title="S3 bucket is publicly accessible",
                      severity="critical", first_seen=ago(64), source="test"))
        s.add(Finding(rule_id="AZ-SQL-003", asset_id=f"db-orders{tag}", title="SQL server firewall allows all IPs",
                      severity="critical", first_seen=ago(20), source="test"))
        s.add(Finding(rule_id="AZ-SQL-001", asset_id=f"db-two{tag}", title="SQL server allows public network access",
                      severity="medium", first_seen=ago(5), source="test"))
        s.add(Finding(rule_id="AWS-IAM-005", asset_id=f"user-ci{tag}", title="IAM access key not rotated in 90 days",
                      severity="medium", first_seen=ago(100), source="test"))
        s.add(Finding(rule_id="AWS-IAM-006", asset_id=f"user-ci{tag}", title="IAM user has full administrative privileges",
                      severity="high", first_seen=ago(100), source="test"))
        s.add(Finding(rule_id="AZ-STG-002", asset_id=f"kv-prod{tag}", title="Storage account does not require HTTPS",
                      severity="medium", first_seen=ago(9), source="test"))
        s.add(Finding(rule_id="AZ-APP-009", asset_id=f"kv-prod{tag}", title="Web app runs an end-of-life runtime",
                      severity="high", first_seen=ago(30), source="test", evidence={"eol_date": "2022-11-28"}))
        # a finding that was fixed during the period (storage), so "fixed" is counted
        s.add(Finding(rule_id="AWS-S3-001", asset_id=f"kv-prod{tag}", title="S3 bucket is publicly accessible",
                      severity="critical", status="resolved", first_seen=ago(50), resolved_at=ago(3), source="test"))
        # known-exploited, internet-facing, fix available (two CVEs fixed by the same update) + one without a fix
        for cve, kev, epss in (("CVE-2024-4577", True, 0.94), ("CVE-2024-1111", False, 0.7)):
            s.add(Vulnerability(asset_id=vm.id, cve_id=cve, package="php", version="7.4.33", fixed_version="8.2.20", cvss=9.8,
                                severity="critical", kev=kev, epss=epss, internet_exposed=True, first_seen=ago(45), source="nvd"))
        s.add(Vulnerability(asset_id=vm.id, cve_id="CVE-2023-0001", package="openssl", version="1", fixed_version=None, cvss=9.8,
                            severity="critical", kev=True, internet_exposed=True, first_seen=ago(10), source="nvd"))
        s.add(Vulnerability(asset_id=vm.id, cve_id="EOL-PHP-7.4", package="PHP", version="7.4", cvss=7.5, severity="high",
                            source="eol", match_key="eol:php", first_seen=ago(60), evidence={"runtime": "PHP 7.4", "eol_date": "2022-11-28"}))
        s.add(Vulnerability(asset_id=vm.id, cve_id="CVE-2020-0002", package="x", version="1", fixed_version="2", cvss=5.0,
                            severity="medium", status="resolved", kev=True, internet_exposed=True, first_seen=ago(80),
                            resolved_at=ago(4), source="nvd"))
        # endpoints
        d = Device(hostname="LAPTOP-FIN-01", os_family="windows", os_name="Windows 10 Pro", status="active", device_class="workstation",
                   device_group="Finance", last_seen_at=NOW, last_checkin_at=NOW, enrolled_at=ago(200),
                   posture={"disk_encryption": {"status": "fail", "detail": "BitLocker off"},
                            "antivirus": {"status": "fail", "detail": "off"}})
        srv = Device(hostname="srv-build-01", os_family="windows", os_name="Windows Server 2012 R2 Standard", status="active",
                     device_class="server", last_seen_at=NOW, last_checkin_at=NOW, enrolled_at=ago(300),
                     cloud_provider="azure", cloud_instance_id=f"vm-guid-1{tag}", posture={})
        old = Device(hostname="LAPTOP-OLD-09", os_family="windows", os_name="Windows 11", status="active", device_class="workstation",
                     last_seen_at=ago(20), last_checkin_at=ago(20), enrolled_at=ago(400), posture={})
        s.add_all([d, srv, old])
        s.flush()
        s.add(DeviceSoftware(device_id=srv.id, name="ngrok", version="3.1"))
        s.add(DeviceSoftware(device_id=srv.id, name="AnyDesk", version="8"))
        s.add(DeviceSoftware(device_id=d.id, name="AnyDesk", version="8"))  # remote-control tools count on servers only
        s.add(DeviceSoftware(device_id=srv.id, name="PHP", version="7.4.33"))
        # internet scan and email
        s.add(ExternalFinding(seq=1, key=f"k1{tag}", check_id="tls-tls10", title="TLS 1.0 accepted", severity="medium",
                              host=f"www{tag}.example.test", port=443, status="open", first_seen=ago(12)))
        s.add(ReputationDomain(domain=f"example{tag}.test", score=40, grade="D", counts={}))
        s.add(ReputationDomain(domain=f"safe{tag}.test", score=95, grade="A", counts={}))
        s.add(ReputationFinding(seq=1, key=f"r1{tag}", check_id="rep.dmarc_missing", category="email", domain=f"example{tag}.test",
                                title="No DMARC record", severity="high", first_seen=ago(15)))
        s.add(ReputationFinding(seq=2, key=f"r2{tag}", check_id="rep.spf_missing", category="email", domain=f"example{tag}.test",
                                title="No SPF record", severity="high", first_seen=ago(15)))
        s.add(RiskOverride(area="vulnerability", kind="accept", scope="this", title="Old kernel", scope_label="srv-build-01",
                           reason="ok", created_by="admin@example.com", until=date.today() - timedelta(days=3), ended_at=ago(3),
                           end_reason="expired"))
        s.commit()


def snapshot_ago(days: int, org: str = DEFAULT_ORG_ID) -> None:
    with db.get_session(org) as s:
        s.add(DashboardSnapshot(day=(NOW - timedelta(days=days)).date(), account="", metrics={"risk_score": 70, "open_critical": 5}))
        s.commit()


def full(org: str = DEFAULT_ORG_ID, period: str = "monthly") -> dict:
    with db.get_session(org) as s:
        return build.build(s, period)


def by_key(rep: dict) -> dict:
    return {t["key"]: t for t in rep["themes"]}


# ----------------------------------------------------------------------------- the registry
def test_every_theme_has_a_rule_text_and_a_unique_key():
    keys = [r.key for r in base.REGISTRY]
    assert len(keys) == len(set(keys)) == len(build.RULE_TEXT)
    assert set(keys) == set(build.RULE_TEXT) == set(build.THEME_MODULES)


# ----------------------------------------------------------------------------- themes, one by one
@pytest.fixture()
def estate(empty_client):
    seed_estate()
    snapshot_ago(30)
    return full()


def test_all_themes_found_most_severe_first(estate):
    t = by_key(estate)
    assert set(t) == {"takeover", "exploited", "storage", "databases", "iam", "eol", "laptops", "tls", "email", "tools"}
    sev = [x["severity"] for x in estate["themes"]]
    assert sev == sorted(sev, key=lambda s: base.SEV_RANK[s])
    assert [x["id"] for x in estate["themes"]] == [f"T{i}" for i in range(1, len(sev) + 1)]


def test_takeover_needs_login_ports_exploited_flaw_and_end_of_support_on_one_server(estate):
    t = by_key(estate)["takeover"]
    assert t["severity"] == "critical" and t["affected"]["count"] == 1
    row = t["evidence"]["rows"][0]
    assert row[0]["text"] == "vm-web-02"
    assert "RDP 3389" in row[2]["text"] and row[3]["text"] == "CVE-2024-4577" and "CISA KEV" in row[3]["sub"]
    assert "Windows Server 2012 R2" in row[4]["text"] and "PHP 7.4" in row[4]["text"]
    assert t["chain"][-1]["title"] == "db-orders-prod" or any(n["title"] == "What it can reach" for n in t["chain"])
    assert {s["when"] for s in t["plan"]} == {"today", "this_week", "this_quarter"}
    assert "Would your" not in str(t)


def test_takeover_not_raised_when_one_condition_is_missing(empty_client):
    seed_estate()
    with db.get_session(DEFAULT_ORG_ID) as s:
        for v in s.scalars(select(Vulnerability).where(Vulnerability.source == "eol")):
            s.delete(v)
        for sw in s.scalars(select(DeviceSoftware)):
            s.delete(sw)
        for d in s.scalars(select(Device)):
            d.os_name = "Windows Server 2022"
        s.commit()
    assert "takeover" not in by_key(full())
    with db.get_session(DEFAULT_ORG_ID) as s:  # restore the unsupported OS but close remote login
        for d in s.scalars(select(Device).where(Device.hostname == "srv-build-01")):
            d.os_name = "Windows Server 2012 R2"
        a = get_asset(s, "vm-web-02")
        a.properties = {**a.properties, "effective_ports": ["80"]}
        s.commit()
    assert "takeover" not in by_key(full())


def test_exploited_shortlist_groups_by_update_and_counts_overdue(estate):
    t = by_key(estate)["exploited"]
    assert [n["value"] for n in t["numbers"]] == ["2", 1, 2]
    row = t["evidence"]["rows"][0]
    assert "php to 8.2.20" in row[1]["text"] and "CVE-2024-4577" in row[1]["sub"] and row[3]["text"] == "2"
    assert row[4]["tone"] == "bad"  # first seen 45 days ago, KEV: 14 days to fix
    assert "no fix published yet" in t["lead"]  # the openssl flaw without a fixed version
    assert estate["funnel"]["shortlist"] == 2


def test_storage_is_judged_by_settings_and_names_only_hint(estate):
    t = by_key(estate)["storage"]
    assert t["affected"] == {"count": 1, "noun": "storage location"} and t["severity"] == "critical"
    row = t["evidence"]["rows"][0]
    assert row[0]["text"] == "id-scans-2024" and "names suggest ID documents" in row[2]["text"]
    text = (t["lead"] + t["extra"]["text"]).lower()
    assert "did not open or read any file" in text and "does not read file contents" in text


def test_databases_call_out_allow_all_and_count_against_all_databases(estate):
    t = by_key(estate)["databases"]
    assert t["title"] == "2 of 2 databases accept connections from the internet" and t["severity"] == "critical"
    assert "Every address" in t["evidence"]["rows"][0][1]["text"]
    assert "Remove the allow-all firewall rule on db-orders-prod" in t["plan"][0]["text"]


def test_iam_groups_by_account(estate):
    t = by_key(estate)["iam"]
    assert t["affected"]["count"] == 1 and "ci-deploy" in t["evidence"]["rows"][0][0]["text"]
    assert "full administrative" in t["evidence"]["rows"][0][1]["text"] or "change everything" in t["evidence"]["rows"][0][1]["text"]


def test_end_of_support_covers_runtimes_and_agent_os(estate):
    t = by_key(estate)["eol"]
    what = " ".join(r[1]["text"] for r in t["evidence"]["rows"])
    assert "Windows Server 2012 R2 is past end of support" in what and "Windows 10 is past end of support" in what
    assert "PHP 7.4" in what and "Web app runs an end-of-life runtime" in what
    assert "Windows 11" not in what


def test_laptops_theme_names_owner_from_device_group(estate):
    t = by_key(estate)["laptops"]
    assert t["affected"]["count"] == 1
    row = t["evidence"]["rows"][0]
    assert row[0]["text"] == "LAPTOP-FIN-01" and row[1]["text"] == "Finance"
    assert "disk not encrypted" in row[2]["text"] and "no protection running" in row[2]["text"]
    assert t["owner"]["name"] == "Finance" and t["owner"]["source"] == "device group"


def test_old_encryption_mixes_internet_scan_and_cloud_settings(estate):
    t = by_key(estate)["tls"]
    assert t["affected"]["count"] == 2 and t["severity"] == "medium"


def test_email_theme_lists_the_domain_and_what_is_missing(estate):
    t = by_key(estate)["email"]
    assert t["affected"]["count"] == 1 and "1 of 2 monitored domains" in t["lead"]
    assert "no DMARC record" in t["evidence"]["rows"][0][1]["text"] and "no SPF record" in t["evidence"]["rows"][0][1]["text"]


def test_tools_found_installed_remote_tools_on_servers_only(estate):
    t = by_key(estate)["tools"]
    rows = t["evidence"]["rows"]
    assert {r[0]["text"] for r in rows} == {"srv-build-01"}
    assert {r[1]["text"] for r in rows} == {"ngrok", "AnyDesk"}
    assert "malicious" not in t["lead"].replace("never", "")  # wording is "found installed"
    assert "found installed" in t["lead"] and "does not scan for malware" in t["extra"]["text"]
    assert t["since_last"]["state"] == "untracked"


def test_hidden_door_tool_matching():
    assert themes.hidden_door_tool("Nmap 7.94", False) == ("Nmap", "hacking")
    assert themes.hidden_door_tool("nc", False)[0] == "Netcat"
    assert themes.hidden_door_tool("frpc", False)[0] == "frp"
    assert themes.hidden_door_tool("AnyDesk", False) is None and themes.hidden_door_tool("AnyDesk", True)[0] == "AnyDesk"
    assert themes.hidden_door_tool("Cobalt Strike 4", False)[0] == "Cobalt Strike"
    assert themes.hidden_door_tool("Visual Studio Code", True) is None


def test_os_end_of_support_table():
    assert eol.os_eol_check("Ubuntu 18.04.6 LTS")["os"] == "Ubuntu 18.04"
    assert eol.os_eol_check("Microsoft Windows Server 2012 R2 Standard")["os"] == "Windows Server 2012 R2"
    assert eol.os_eol_check("Ubuntu 24.04") is None and eol.os_eol_check("Windows Server 2022") is None
    assert eol.os_eol_check("Windows 10", today=date(2024, 1, 1)) is None


# ----------------------------------------------------------------------------- owner and since-last logic
def test_owner_from_tag_then_resource_group_then_unassigned(empty_client):
    seed_estate()
    with db.get_session(DEFAULT_ORG_ID) as s:
        ctx = base.Ctx(s, NOW, [CLOUD], NOW, None)
        assert ctx.owner_of_asset(get_asset(s, "vm-web-02")) == base.Owner("Infrastructure", "tag owner")  # tag key is case-insensitive
        assert ctx.owner_of_asset(get_asset(s, "db-orders")) == base.Owner("rg-data", "resource group")
        assert ctx.owner_of_asset(get_asset(s, "bucket-ids")) is None
    assert base.owner_summary([])["name"] == "Unassigned"
    mixed = base.owner_summary([base.Item(base.Owner("A", "tag owner")), base.Item(None), base.Item(base.Owner("B", "x"))])
    assert mixed["name"] == "A +1 more" and mixed["split"] == {"A": 1, "B": 1, "Unassigned": 1}


def test_owner_is_the_assigned_person_when_an_it_asset_has_one(empty_client):
    from app.asset_lifecycle.models import ItAsset

    seed_estate()
    with db.get_session(DEFAULT_ORG_ID) as s:
        dev = s.scalar(select(Device).where(Device.hostname == "LAPTOP-FIN-01"))
        s.add(ItAsset(asset_tag="A-1", device_id=dev.id, assignee_name="J. Okafor", status="assigned"))
        s.commit()
    assert by_key(full())["laptops"]["owner"] == {"name": "J. Okafor", "source": "assigned person", "split": {"J. Okafor": 1}}


def test_since_last_says_so_when_there_is_no_comparison_point(empty_client):
    seed_estate()
    rep = full()
    assert not rep["changes_page"]["comparison_available"]
    for t in rep["themes"]:
        assert t["since_last"]["text"] == "No earlier report to compare with yet"
        assert t["since_last"]["new"] is None and t["since_last"]["last"] is None
    assert rep["changes_page"]["message"] == "No earlier report to compare with yet"


def test_since_last_counts_new_fixed_and_unchanged_against_the_snapshot(empty_client):
    seed_estate()
    snapshot_ago(30)
    rep = full()
    st = by_key(rep)["storage"]["since_last"]
    assert st == {"state": "tracked", "text": "-1 fixed", "tone": "good", "new": 0, "fixed": 1, "unchanged": 1, "last": 2}
    ex = by_key(rep)["exploited"]  # counted in flaws (2 open and old, 1 fixed 4 days ago), not in systems (1)
    assert (ex["since_last"]["new"], ex["since_last"]["unchanged"], ex["since_last"]["fixed"], ex["since_last"]["last"]) == (0, 2, 1, 3)
    assert ex["measure"] == {"count": 2, "noun": "flaws"} and ex["affected"]["count"] == 1
    dbs = by_key(rep)["databases"]["since_last"]  # both findings are younger than the 30-day period
    assert (dbs["new"], dbs["unchanged"], dbs["text"]) == (2, 0, "+2 new")
    assert rep["changes_page"]["comparison_available"] and rep["changes_page"]["tiles"]["fixed"] == 2
    assert rep["changes_page"]["tiles"]["score_before"] is not None
    assert rep["changes_page"]["accepted_expired"][0]["scope"] == "srv-build-01"
    assert rep["changes_page"]["oldest"][0]["days"] >= 99


def test_since_last_untracked_and_laptop_history(empty_client):
    seed_estate()
    snapshot_ago(30)
    from app.models import DevicePostureSnapshot

    with db.get_session(DEFAULT_ORG_ID) as s:
        dev = s.scalar(select(Device).where(Device.hostname == "LAPTOP-FIN-01"))
        gone = Device(hostname="LAPTOP-GONE", os_family="windows", status="active", device_class="workstation", posture={},
                      enrolled_at=ago(300), last_seen_at=NOW)
        s.add(gone)
        s.flush()
        s.add(DevicePostureSnapshot(device_id=dev.id, received_at=ago(40), issues=["disk_encryption_off"]))
        s.add(DevicePostureSnapshot(device_id=gone.id, received_at=ago(40), issues=["antivirus_off"]))
        s.commit()
    sl = by_key(full())["laptops"]["since_last"]
    assert (sl["new"], sl["fixed"], sl["unchanged"], sl["last"]) == (0, 1, 1, 2)


# ----------------------------------------------------------------------------- module gating, isolation
def test_themes_only_for_modules_the_org_has(client):
    cid = make_org("cloudonly", modules=[CLOUD])
    seed_estate(cid)
    keys = set(by_key(full(cid)))
    assert keys == {"storage", "databases", "iam", "eol", "tls"}
    for gated in ("takeover", "exploited", "laptops", "tools", "email"):
        assert gated not in keys
    ep = make_org("epnly", modules=[ENDPOINTS])
    seed_estate(ep)
    assert set(by_key(full(ep))) == {"laptops", "tools", "eol"}
    ext = make_org("extonly", modules=[EXTERNAL])
    seed_estate(ext)
    assert set(by_key(full(ext))) == {"email", "tls"}
    vul = make_org("vulnonly", modules=[VULNERABILITIES])
    seed_estate(vul)
    assert set(by_key(full(vul))) == {"exploited", "eol"}
    none = make_org("nothing", modules=[])
    assert full(none)["themes"] == []
    assets = make_org("assetsonly", modules=[ASSETS])
    assert full(assets)["themes"] == []


def test_one_organisations_report_never_contains_anothers_data(empty_client):
    other = create_org("acme", ACME_ADMIN, ACME_PASSWORD, name="Acme Ltd")
    seed_estate(DEFAULT_ORG_ID, tag="-mine")
    seed_estate(other, tag="-acme")
    snapshot_ago(30)
    snapshot_ago(30, other)
    mine, theirs = full(DEFAULT_ORG_ID), full(other)
    blob_mine, blob_theirs = str(mine["themes"]) + str(mine["coverage"]), str(theirs["themes"]) + str(theirs["coverage"])
    assert "-mine" in blob_mine and "-acme" not in blob_mine
    assert "-acme" in blob_theirs and "-mine" not in blob_theirs
    assert theirs["organization"] == "Acme Ltd"
    assert mine["funnel"]["all"] == theirs["funnel"]["all"] > 0  # each sees only its own copy, not the sum


# ----------------------------------------------------------------------------- report data
def test_report_pages_and_numbers(estate):
    f = estate["funnel"]
    assert f["all"] >= f["serious"] >= f["internet_facing"] >= 0 and f["shortlist"] == 2
    assert estate["version"] == "full" and estate["report_id"].startswith("SG-ER-")
    assert estate["headline"]["score"] is not None
    plan = estate["plan"]
    assert [b["when"] for b in plan["bands"]] == ["today", "this_week", "this_quarter"]
    order = [(base.WHEN_ORDER.index(s["when"]), base.SEV_RANK[s["severity"]]) for s in plan["steps"]]
    assert order == sorted(order)
    assert sum(o["count"] for o in plan["owners"]) == len(plan["steps"])
    cov = estate["coverage"]
    assert any("cloud VM" in b for b in cov["blind"]) or cov["servers_no_agent"] == []
    assert any("not reported" in b for b in cov["blind"])
    assert estate["pages_estimate"] == sum(s["pages"] for s in estate["sections"])
    assert 12 <= estate["pages_estimate"] <= 22
    names = [m["name"] for m in estate["method"]["rules"]]
    assert "Servers one step from takeover" in names
    assert estate["summary_page"]["tiles"] and estate["summary_page"]["story"]
    assert "would your" not in str(estate).lower() and "waf" not in str(estate).lower()


def test_blind_spot_names_the_cloud_vm_without_agent(empty_client):
    seed_estate()
    with db.get_session(DEFAULT_ORG_ID) as s:
        s.add(Asset(id="vm-batch-03", name="vm-batch-03", type="vm", provider="azure", source="test", internet_exposed=True,
                    properties={"public_ips": ["203.0.113.9"], "effective_ports": ["443"], "exposure_methods": [
                        {"kind": "public_ip", "detail": "ip", "ports": ["443"], "level": "open", "partial": []}]}))
        s.commit()
    cov = full()["coverage"]
    assert "vm-batch-03" in " ".join(cov["blind"]) and "public addresses" in " ".join(cov["blind"])
    assert "vm-batch-03" in cov["servers_no_agent"] and "vm-web-02" not in cov["servers_no_agent"]


def test_theme_rows_are_capped_with_more_in_the_console(empty_client):
    with db.get_session(DEFAULT_ORG_ID) as s:
        for i in range(20):
            s.add(Asset(id=f"b{i}", name=f"bucket-{i:02d}", type="s3_bucket", provider="aws", source="test"))
        s.flush()
        for i in range(20):
            s.add(Finding(rule_id="AWS-S3-001", asset_id=f"b{i}", title="public", severity="critical", source="test"))
        s.commit()
    t = by_key(full())["storage"]
    assert t["affected"]["count"] == 20 and len(t["evidence"]["rows"]) == base.ROWS_MAX
    assert t["evidence"]["more"] == 20 - base.ROWS_MAX


# ----------------------------------------------------------------------------- HTML and PDF
def test_html_is_escaped_and_complete(empty_client):
    seed_estate()
    with db.get_session(DEFAULT_ORG_ID) as s:
        s.add(Asset(id="x1", name="<script>alert(1)</script>-bucket", type="s3_bucket", provider="aws", source="test"))
        s.flush()
        s.add(Finding(rule_id="AWS-S3-001", asset_id="x1", title="public", severity="critical", source="test"))
        s.commit()
    rep = full()
    html = render.html(rep)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    for needle in ("Executive report · Full version", "Security position", "What Sentrigis can see", "Findings at a glance", "Fix plan",
                   "Since the last report", "Method, sources and limits", "Confidential", "vm-web-02", "Owner", "Since last"):
        assert needle in html, needle
    assert html.count('class="page theme-page"') == len(rep["themes"])
    assert "MSP" not in html and "Would your" not in html


def test_html_for_an_empty_organisation_still_renders(client):
    none = make_org("blank", modules=[])
    html = render.html(full(none))
    assert "No theme needs urgent action" in html and "Method, sources and limits" in html


def test_html_tags_are_balanced(empty_client):
    """The template mixes loops and tables: every element opened must be closed (WeasyPrint is forgiving, so check here)."""
    from html.parser import HTMLParser

    seed_estate()
    snapshot_ago(30)

    class Balance(HTMLParser):
        VOID = {"meta", "br", "link", "img", "hr", "input"}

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

    p = Balance()
    p.feed(render.html(full()))
    assert not p.errors and not p.stack, (p.errors[:3], p.stack[:3])


@needs_pdf
def test_pdf_renders_with_page_numbers(empty_client):
    from weasyprint import HTML

    seed_estate()
    snapshot_ago(30)
    rep = full()
    blob = render.pdf(rep)
    assert blob.startswith(b"%PDF") and 20_000 < len(blob) < config.settings.compliance_report_max_bytes
    pages = len(HTML(string=render.html(rep), base_url=str(render.HERE) + "/").render().pages)
    assert len(rep["themes"]) + 6 <= pages <= render.MAX_PAGES


# ----------------------------------------------------------------------------- API
def test_api_summary_is_unchanged_and_full_is_the_new_version(empty_client):
    seed_estate()
    snapshot_ago(30)
    summ = empty_client.get(BASE, params={"period": "monthly"}).json()
    assert "themes" not in summ and "top_risks" in summ
    assert empty_client.get(BASE, params={"period": "monthly", "version": "summary"}).json().keys() == summ.keys()
    f = empty_client.get(BASE, params={"period": "monthly", "version": "full"})
    assert f.status_code == 200 and f.json()["version"] == "full" and f.json()["themes"]
    assert empty_client.get(BASE, params={"version": "huge"}).status_code == 422


def test_full_report_viewable_by_any_console_user_and_download_is_audited(empty_client, monkeypatch):
    seed_estate()
    monkeypatch.setattr(render, "pdf", lambda rep: b"%PDF-1.7 fake")
    make_user(empty_client, "viewer")
    make_user(empty_client, "analyst")
    for role in ("viewer", "analyst"):
        c = org_client(empty_client.app, f"{role}@example.com", "a-long-test-password")
        assert c.get(BASE, params={"version": "full"}).status_code == 200
        r = c.get(f"{BASE}/pdf", params={"version": "full"})
        assert r.status_code == 200 and r.content.startswith(b"%PDF")
        assert "executive-report-full-" in r.headers["content-disposition"]
    anon = empty_client.__class__(empty_client.app, base_url="https://testserver")
    assert anon.get(BASE, params={"version": "full"}).status_code == 401
    assert anon.get(f"{BASE}/pdf", params={"version": "full"}).status_code == 401
    with db.get_session(DEFAULT_ORG_ID) as s:
        rows = list(s.scalars(select(AuditLog).where(AuditLog.action == "exec_report_downloaded")))
    assert {r.detail.get("version") for r in rows} == {"full"} and len(rows) == 2


def test_summary_download_still_uses_the_existing_writer(empty_client):
    r = empty_client.get(f"{BASE}/pdf", params={"period": "weekly"})
    assert r.status_code == 200 and r.content.startswith(b"%PDF") and "executive-report-2" in r.headers["content-disposition"]
    with db.get_session(DEFAULT_ORG_ID) as s:
        row = s.scalar(select(AuditLog).where(AuditLog.action == "exec_report_downloaded"))
    assert row.detail["version"] == "summary"


def test_pdf_download_rate_limited_for_full(empty_client, monkeypatch):
    from app.executive import api

    monkeypatch.setattr(render, "pdf", lambda rep: b"%PDF-1.7 fake")
    api.pdf_limiter.reset()
    codes = [empty_client.get(f"{BASE}/pdf", params={"version": "full"}).status_code for _ in range(api.PDF_LIMIT + 1)]
    assert codes[:-1] == [200] * api.PDF_LIMIT and codes[-1] == 429
    api.pdf_limiter.reset()


def test_pdf_unavailable_gives_a_clear_503_not_a_crash(empty_client, monkeypatch):
    def boom(rep):
        raise render.PdfUnavailable("no pango")

    monkeypatch.setattr(render, "pdf", boom)
    r = empty_client.get(f"{BASE}/pdf", params={"version": "full"})
    assert r.status_code == 503 and "not available" in r.json()["detail"]


# ----------------------------------------------------------------------------- schedules and delivery
def make_sub(c, **kw) -> dict:
    r = c.post(f"{BASE}/subscriptions", json={"name": "Security team", "frequency": "weekly", "day": 0, **kw})
    assert r.status_code == 201, r.text
    return r.json()


def test_subscription_version_defaults_to_summary_and_admin_can_choose(empty_client):
    s = make_sub(empty_client)
    assert s["version"] == "summary"
    s2 = make_sub(empty_client, name="Board", version="full")
    assert s2["version"] == "full"
    r = empty_client.patch(f"{BASE}/subscriptions/{s['id']}", json={"version": "full"})
    assert r.status_code == 200 and r.json()["version"] == "full"
    assert empty_client.patch(f"{BASE}/subscriptions/{s['id']}", json={"version": "huge"}).status_code == 422
    assert empty_client.patch(f"{BASE}/subscriptions/{s['id']}", json={"version": None}).status_code == 422
    listed = empty_client.get(f"{BASE}/subscriptions").json()["items"]
    assert {i["version"] for i in listed} == {"full"}


def test_version_change_does_not_move_the_next_run(empty_client):
    s = make_sub(empty_client)
    after = empty_client.patch(f"{BASE}/subscriptions/{s['id']}", json={"version": "full"}).json()
    assert after["next_run_at"] == s["next_run_at"]


def test_viewer_cannot_set_the_version(empty_client):
    s = make_sub(empty_client)
    make_user(empty_client, "viewer")
    c = org_client(empty_client.app, "viewer@example.com", "a-long-test-password")
    assert c.patch(f"{BASE}/subscriptions/{s['id']}", json={"version": "full"}).status_code == 403


class Outbox:
    def __init__(self, monkeypatch):
        self.sent = []
        monkeypatch.setattr(mailer, "configured", lambda: True)

        def send(to, subject, text, html=None, attachments=None, **kw):
            self.sent.append({"to": to, "subject": subject, "text": text, "attachments": attachments or []})
            return mailer.MailResult(True)

        monkeypatch.setattr(mailer, "send", send)


def test_scheduled_send_attaches_the_chosen_version_for_every_recipient(empty_client, monkeypatch):
    seed_estate()
    out = Outbox(monkeypatch)
    calls = []
    monkeypatch.setattr(render, "pdf", lambda rep: calls.append(rep["version"]) or b"%PDF-1.7 full-report")
    s = make_sub(empty_client, version="full")
    for n, e in (("CEO", "ceo@example.test"), ("CFO", "cfo@example.test")):
        assert empty_client.post(f"{BASE}/subscriptions/{s['id']}/recipients",
                                 json={"kind": "external", "name": n, "email": e}).status_code == 201
    r = empty_client.post(f"{BASE}/subscriptions/{s['id']}/send")
    assert r.status_code == 200 and r.json()["status"] == "sent" and r.json()["sent"] == 2
    assert calls == ["full"]  # built once, attached for both
    assert [a["attachments"][0][0] for a in out.sent] == [f"executive-report-full-{utcnow():%Y%m%d}.pdf"] * 2
    assert all(a["attachments"][0][2] == b"%PDF-1.7 full-report" for a in out.sent)
    with db.get_session(DEFAULT_ORG_ID) as sess:
        row = sess.scalar(select(AuditLog).where(AuditLog.action == "exec_report_sent"))
    assert row.detail["version"] == "full"


def test_scheduled_summary_send_is_unchanged(empty_client, monkeypatch):
    out = Outbox(monkeypatch)
    s = make_sub(empty_client)
    empty_client.post(f"{BASE}/subscriptions/{s['id']}/recipients", json={"kind": "external", "name": "CEO", "email": "ceo@example.test"})
    r = empty_client.post(f"{BASE}/subscriptions/{s['id']}/send")
    assert r.json()["status"] == "sent"
    assert out.sent[0]["attachments"][0][0].startswith("executive-report-2") and out.sent[0]["attachments"][0][2].startswith(b"%PDF")


def test_full_report_over_the_size_limit_is_not_sent(empty_client, monkeypatch):
    seed_estate()
    out = Outbox(monkeypatch)
    monkeypatch.setattr(render, "pdf", lambda rep: b"%PDF" + b"0" * (config.settings.compliance_report_max_bytes + 1))
    s = make_sub(empty_client, version="full")
    empty_client.post(f"{BASE}/subscriptions/{s['id']}/recipients", json={"kind": "external", "name": "CEO", "email": "ceo@example.test"})
    r = empty_client.post(f"{BASE}/subscriptions/{s['id']}/send").json()
    assert r["status"] == "failed" and "size limit" in " ".join(r["errors"]) and not out.sent


def test_pdf_engine_missing_fails_the_send_with_a_clear_error(empty_client, monkeypatch):
    out = Outbox(monkeypatch)

    def boom(rep):
        raise render.PdfUnavailable("no pango")

    monkeypatch.setattr(render, "pdf", boom)
    s = make_sub(empty_client, version="full")
    empty_client.post(f"{BASE}/subscriptions/{s['id']}/recipients", json={"kind": "external", "name": "CEO", "email": "ceo@example.test"})
    r = empty_client.post(f"{BASE}/subscriptions/{s['id']}/send").json()
    assert r["status"] == "failed" and not out.sent and "PDF" in " ".join(r["errors"])
    with db.get_session(DEFAULT_ORG_ID) as sess:
        sub = sess.get(ExecReportSubscription, s["id"])
        assert sub.last_status == "failed" and sub.version == "full"
        assert sess.scalar(select(ExecReportRecipient)) is not None
    assert delivery.MAX_RECIPIENTS >= 25
    assert data  # the Summary module stays importable on its own


# ----------------------------------------------------------------------------- wording and units (review fixes)
def test_cloud_last_run_uses_the_inventory_time_the_theme_pages_cite(estate):
    last = {x["name"]: x["when"] for x in estate["coverage"]["last_scans"]}
    assert last["Cloud inventory"] != "never"


def test_one_account_in_two_subscriptions_is_one_row_with_both_scopes(empty_client):
    with db.get_session(DEFAULT_ORG_ID) as s:
        for i, sub in enumerate(("Prod", "Shared")):
            s.add(Asset(id=f"id-auto-{i}", name="id-prod-automation", type="identity", provider="azure", subscription_name=sub, source="test"))
        s.flush()
        for i, days in enumerate((50, 90)):
            s.add(Finding(rule_id="AZ-ID-001", asset_id=f"id-auto-{i}", title="Owner/Contributor", severity="high", first_seen=ago(days),
                          source="test"))
        s.commit()
    t = by_key(full())["iam"]
    assert t["affected"]["count"] == 1 and len(t["evidence"]["rows"]) == 1
    row = t["evidence"]["rows"][0]
    assert "(Prod)" in row[1]["text"] and "(Shared)" in row[1]["text"]
    assert t["open_days"] >= 90


def test_no_zero_clauses_for_laptops(empty_client):
    import re

    with db.get_session(DEFAULT_ORG_ID) as s:
        s.add(Device(hostname="LT-1", os_family="windows", status="active", device_class="workstation", last_seen_at=NOW, enrolled_at=ago(5),
                     posture={"disk_encryption": {"status": "fail", "detail": "off"}}))
        s.commit()
    t = by_key(full())["laptops"]
    text = " ".join([t["title"], t["lead"], t["summary"]] + [p["text"] for p in t["plan"]])
    assert not re.search(r"\b0 computers?\b", text) and "malware" not in t["title"]
    assert t["title"] == "1 laptop or desktop a thief could read" and t["plan"][0]["text"] == "Turn on disk encryption on 1 computer."
    with db.get_session(DEFAULT_ORG_ID) as s:
        d = s.scalar(select(Device))
        d.posture = {"antivirus": {"status": "fail", "detail": "off"}}
        s.commit()
    t = by_key(full())["laptops"]
    assert "thief" not in (t["title"] + t["lead"] + t["summary"]) and t["plan"][0]["text"] == "Switch protection back on for 1 computer."


def test_old_encryption_counts_services_everywhere(empty_client):
    with db.get_session(DEFAULT_ORG_ID) as s:
        for i, chk in enumerate(("tls-tls10", "tls-tls11", "tls-sslv3")):
            s.add(ExternalFinding(seq=i + 1, key=f"k{i}", check_id=chk, title=chk, severity="medium", host="www.example.test", port=443,
                                  status="open", first_seen=ago(5)))
        s.add(ExternalFinding(seq=9, key="k9", check_id="tls-tls10", title="x", severity="medium", host="old.example.test", status="resolved",
                              first_seen=ago(60), resolved_at=ago(2)))
        s.commit()
    snapshot_ago(30)
    rep = full()
    t = by_key(rep)["tls"]
    assert t["affected"]["count"] == 1 and len(t["evidence"]["rows"]) == 1 and t["measure"]["count"] == 1
    sl = t["since_last"]
    assert (sl["new"], sl["fixed"], sl["last"]) == (1, 1, 1)
    row = next(x for x in rep["changes_page"]["themes"] if x["short"] == "Old encryption accepted")
    assert row["now"] == 1 and row["unit"] == "service"
    assert t["title"].startswith("1 service still accepts")


def test_singular_agreement_in_titles(empty_client):
    with db.get_session(DEFAULT_ORG_ID) as s:
        for i in range(6):
            s.add(Asset(id=f"d{i}", name=f"db-{i}", type="sql_server", provider="azure", source="test"))
        s.flush()
        s.add(Finding(rule_id="AZ-SQL-001", asset_id="d0", title="public", severity="medium", source="test"))
        s.commit()
    t = by_key(full())["databases"]
    assert t["title"] == "1 of 6 databases accepts connections from the internet"
    assert t["lead"].startswith("This database can be reached") and " accepts connections from the internet" in t["summary"]

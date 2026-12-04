"""List filters take several values (comma-separated and / or repeated) and match any of them; one value still
behaves as before."""
from __future__ import annotations

import pytest
from fastapi import HTTPException

from app.multi import multi
from tests.conftest import AUTH, login, reset_database  # noqa: F401


def test_multi_splits_trims_and_dedupes():
    assert multi(None) == []
    assert multi("a") == ["a"]
    assert multi(["a,b", " b ", "c", ""]) == ["a", "b", "c"]
    assert multi([""]) == []
    assert multi(["x", "y"], allowed=("x", "y", "z")) == ["x", "y"]
    with pytest.raises(HTTPException) as e:
        multi(["x,nope"], allowed=("x",), name="status")
    assert e.value.status_code == 422


def _two_values(rows, key):
    seen = sorted({r[key] for r in rows if r.get(key)})
    assert len(seen) >= 2, f"the demo data needs two {key} values"
    return seen[0], seen[1]


def _pair(rows, key):
    """Two values of the column; the demo data may have just one (the second then matches nothing)."""
    seen = sorted({r[key] for r in rows if r.get(key)})
    return seen[0], (seen[1] if len(seen) > 1 else "none-such")


def test_findings_severity_status_provider_accept_several(client):
    allf = client.get("/api/findings", params={"status": "all", "limit": 5000}).json()
    a, b = _two_values(allf, "severity")
    one = client.get("/api/findings", params={"status": "all", "severity": a, "limit": 5000}).json()
    two = client.get("/api/findings", params={"status": "all", "severity": b, "limit": 5000}).json()
    both_csv = client.get("/api/findings", params={"status": "all", "severity": f"{a},{b}", "limit": 5000}).json()
    both_rep = client.get("/api/findings", params=[("status", "all"), ("severity", a), ("severity", b), ("limit", 5000)]).json()
    assert {f["severity"] for f in both_csv} == {a, b}
    assert sorted(f["id"] for f in both_csv) == sorted(f["id"] for f in one + two) == sorted(f["id"] for f in both_rep)
    # status: several, and the default (open only) is unchanged
    open_n = len(client.get("/api/findings", params={"limit": 5000}).json())
    assert open_n == len(client.get("/api/findings", params={"status": "open", "limit": 5000}).json())
    both_status = client.get("/api/findings", params={"status": "open,resolved", "limit": 5000}).json()
    assert {f["status"] for f in both_status} <= {"open", "resolved"} and len(both_status) >= open_n
    # provider on the affected asset
    az = client.get("/api/findings", params={"status": "all", "provider": "azure", "limit": 5000}).json()
    az_aws = client.get("/api/findings", params={"status": "all", "provider": "azure,aws", "limit": 5000}).json()
    assert len(az_aws) >= len(az)


def test_assets_type_provider_source_accept_several_and_tags(client):
    allr = client.get("/api/assets").json()
    a, b = _two_values(allr, "type")
    n = lambda **p: {x["id"] for x in client.get("/api/assets", params=p).json()}  # noqa: E731
    assert n(type=f"{a},{b}") == n(type=a) | n(type=b)
    assert n(type=[a, b]) == n(type=a) | n(type=b)
    assert n(type=f"{a},{b}") and n(type=a) != n(type=f"{a},{b}")
    p1, p2 = _pair(allr, "provider")
    assert n(provider=f"{p1},{p2}") == n(provider=p1) | n(provider=p2)
    s1, s2 = _pair(allr, "source")
    assert n(source=f"{s1},{s2}") == n(source=s1) | n(source=s2)
    r1, r2 = _pair(allr, "region")
    assert n(region=f"{r1},{r2}") == n(region=r1) | n(region=r2)
    # the export takes the same filters
    exp = client.get("/api/assets/export", params={"format": "json", "type": f"{a},{b}"})
    assert exp.status_code == 200 and len(exp.json()["items"]) == len(n(type=f"{a},{b}"))
    priv = {x["id"] for x in client.get("/api/assets", params={"privileged": "true"}).json()}
    assert priv <= {x["id"] for x in allr}
    assert priv | {x["id"] for x in client.get("/api/assets", params={"privileged": "false"}).json()} == {x["id"] for x in allr}
    # tags: facets list key=value pairs; filtering by one keeps only assets that carry it
    tags = client.get("/api/assets/facets").json()["tags"]
    if tags:
        got = client.get("/api/assets", params={"tag": tags[0]}).json()
        assert got and len(got) <= len(allr)


def test_vulnerabilities_severity_status_source_accept_several(client):
    base = {"status": "all", "limit": 5000}
    allv = client.get("/api/vulnerabilities", params=base).json()
    a, b = _two_values(allv, "severity")
    got = client.get("/api/vulnerabilities", params={**base, "severity": f"{a},{b}"}).json()
    assert {v["severity"] for v in got} == {a, b}
    assert len(got) == len(client.get("/api/vulnerabilities", params={**base, "severity": a}).json()) + len(
        client.get("/api/vulnerabilities", params={**base, "severity": b}).json())
    # status: default stays "open"; several values; unknown value is rejected
    open_n = len(client.get("/api/vulnerabilities", params={"limit": 5000}).json())
    assert open_n == len(client.get("/api/vulnerabilities", params={"status": "open", "limit": 5000}).json())
    two = client.get("/api/vulnerabilities", params={"status": "open,resolved", "limit": 5000}).json()
    assert {v["status"] for v in two} <= {"open", "resolved"}
    assert client.get("/api/vulnerabilities", params={"status": "bogus"}).status_code == 422
    srcs = client.get("/api/vulnerabilities", params={**base, "source": "simulated,nvd"}).json()
    assert srcs and {v["source"] for v in srcs} <= {"simulated", "nvd"}
    assert client.get("/api/vulnerabilities", params={"source": "nope"}).status_code == 422
    # the by-CVE and summary views share the filter
    assert client.get("/api/vulnerabilities/by-cve", params={**base, "severity": f"{a},{b}"}).status_code == 200
    assert client.get("/api/vulnerabilities/summary", params={"severity": f"{a},{b}"}).status_code == 200


def test_alerts_status_severity_accept_several(client):
    alerts = client.get("/api/alerts", params={"status": "all", "limit": 2000}).json()
    sevs = sorted({a["severity"] for a in alerts})
    assert len(sevs) >= 2
    got = client.get("/api/alerts", params={"status": "all", "severity": ",".join(sevs[:2]), "limit": 2000}).json()
    assert {a["severity"] for a in got} == set(sevs[:2])
    default = client.get("/api/alerts").json()
    assert all(a["status"] != "resolved" for a in default)
    both = client.get("/api/alerts", params={"status": "open,acknowledged"}).json()
    assert {a["status"] for a in both} <= {"open", "acknowledged"}


def test_devices_class_os_health_status_accept_several(client):
    r = client.get("/api/devices", params={"status": "all", "limit": 5000})
    assert r.status_code == 200
    devices = r.json()
    for key in ("os_family", "health", "device_class"):
        assert key in (devices[0] if devices else {key: 1})  # field names used below exist on the summary
    got = client.get("/api/devices", params={"os": "windows,macos,linux", "status": "all", "limit": 5000})
    assert got.status_code == 200 and len(got.json()) == len(devices)
    assert client.get("/api/devices", params={"os": "beos"}).status_code == 422
    assert client.get("/api/devices", params={"device_class": "server,unknown,workstation"}).status_code == 200
    assert client.get("/api/devices", params={"health": "healthy,warning", "status": "active,revoked"}).status_code == 200
    assert client.get("/api/devices/export", params={"format": "json", "os": "windows,linux"}).status_code == 200


def test_exposure_filters_take_several_values_and_the_new_ones(empty_client):
    from app import db
    from app.services.ingest import ingest_collection
    from tests.test_azure_exposure import collect

    client = empty_client
    session = db.get_session("default")
    try:
        ingest_collection(session, collect(), source="azure")
    finally:
        session.close()
    allx = client.get("/api/exposure").json()
    items = allx["items"]
    assert items, "the demo data has exposed assets"
    types = sorted({i["type"] for i in items})
    got = client.get("/api/exposure", params={"type": ",".join(types[:2])}).json()["items"]
    assert {i["type"] for i in got} <= set(types[:2]) and got
    one = {i["id"] for i in client.get("/api/exposure", params={"type": types[0]}).json()["items"]}
    assert one <= {i["id"] for i in got}
    provs = sorted({i["provider"] for i in items if i["provider"]})
    rep = client.get("/api/exposure", params=[("provider", p) for p in provs]).json()["items"]
    assert len(rep) == len(items)
    # sensitive / attack path / issues
    sens = client.get("/api/exposure", params={"sensitive": "true"}).json()["items"]
    assert all(i["sensitive_data"] for i in sens)
    assert len(client.get("/api/exposure", params={"sensitive": "false"}).json()["items"]) == len(items) - len(sens)
    paths = client.get("/api/exposure", params={"attack_path": "true"}).json()["items"]
    assert all(i["attack_paths"] for i in paths)
    issues = client.get("/api/exposure", params={"has_issues": "true"}).json()["items"]
    assert all(i["findings"]["count"] or i["vulnerabilities"]["count"] for i in issues)
    # controls: every item falls into exactly the kinds it reports; the three sets cover the list
    ids = lambda c: {i["id"] for i in client.get("/api/exposure", params={"controls": c}).json()["items"]}  # noqa: E731
    covered = ids("private_endpoint") | ids("firewall") | ids("none")
    assert covered == {i["id"] for i in items}
    assert ids("private_endpoint,none") == ids("private_endpoint") | ids("none")
    none = client.get("/api/exposure", params={"controls": "none"}).json()["items"]
    assert all(not i["network_controls"] and not i["private_endpoints"] for i in none)
    assert client.get("/api/exposure", params={"controls": "bogus"}).status_code == 422
    # ports: one or several (comma-separated or repeated); the union of the single-port lists
    ports = sorted({p for i in items for p in i["effective_ports"] if p.isdigit()}, key=int)[:2]
    assert len(ports) == 2
    by_port = lambda p: {i["id"] for i in client.get("/api/exposure", params={"port": p}).json()["items"]}  # noqa: E731
    assert by_port(",".join(ports)) == by_port(ports[0]) | by_port(ports[1]) != set()
    both = client.get("/api/exposure", params=[("port", ports[0]), ("port", ports[1])]).json()["items"]
    assert {i["id"] for i in both} == by_port(",".join(ports))
    assert client.get("/api/exposure", params={"port": "ssh"}).status_code == 422

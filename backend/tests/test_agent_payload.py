"""Forward compatibility: the server tolerates agents newer than itself (app/agent_payload.py)."""
from __future__ import annotations

import logging

import pytest

from app import agent_payload
from app.agent_payload import AgentPayload
from tests.test_devices import admin, device, queue, windows_checkin  # noqa: F401  (fixtures)
from tests.test_os_updates import FEATURES, report


@pytest.fixture(autouse=True)
def _fresh_log_memory():
    agent_payload._seen.clear()
    yield
    agent_payload._seen.clear()


def newer_checkin() -> dict:
    body = windows_checkin()
    body["brand_new_top_level"] = {"anything": 1}
    body["device"]["brand_new_device_field"] = "SECRET-HOST-VALUE"
    body["device"]["classification"] = {"role": "workstation", "role_source": "windows", "form_factor": "laptop",
                                        "future_flag": True}
    body["device"]["network"][0]["future_nic_field"] = 1
    body["software"][0]["future_sw_field"] = "x"
    body["posture"]["firewall"]["future_check_field"] = 1
    return body


def test_checkin_ignores_unknown_fields_and_stores_known_ones(admin, device, caplog):  # noqa: F811
    agent, device_id = device
    agent.headers["User-Agent"] = "cnapp-agent/9.9.0 (windows; amd64)"
    with caplog.at_level(logging.INFO, logger="app.agent_payload"):
        r = agent.post("/api/agent/checkin", json=newer_checkin())
    assert r.status_code == 200, r.text
    d = admin.get(f"/api/devices/{device_id}").json()
    assert d["hostname"] == "LAPTOP-001" and d["inventory"]["memory_bytes"] == 17179869184
    assert d["software_count"] == 2 and d["posture"]["firewall"]["status"] == "pass"
    assert "future_flag" not in str(d) and "brand_new" not in str(d)
    msgs = [m.getMessage() for m in caplog.records if m.name == "app.agent_payload"]
    assert "agent 9.9.0 sent unknown field device.brand_new_device_field; ignored" in msgs
    assert "agent 9.9.0 sent unknown field brand_new_top_level; ignored" in msgs
    assert "agent 9.9.0 sent unknown field device.classification.future_flag; ignored" in msgs
    assert "agent 9.9.0 sent unknown field software[].future_sw_field; ignored" in msgs
    assert "SECRET-HOST-VALUE" not in caplog.text  # values are never logged


def test_unknown_fields_are_logged_once_per_version(device, caplog):  # noqa: F811
    agent, _ = device
    agent.headers["User-Agent"] = "cnapp-agent/9.9.0 (windows; amd64)"
    def n():
        return len([r for r in caplog.records if r.name == "app.agent_payload"])

    with caplog.at_level(logging.INFO, logger="app.agent_payload"):
        assert agent.post("/api/agent/checkin", json=newer_checkin()).status_code == 200
        first = n()
        assert first >= 4
        assert agent.post("/api/agent/checkin", json=newer_checkin()).status_code == 200
        assert n() == first  # rate limited
        agent.headers["User-Agent"] = "cnapp-agent/9.9.1 (windows; amd64)"
        assert agent.post("/api/agent/checkin", json=newer_checkin()).status_code == 200
        assert n() == first * 2  # a different version is a new key


def test_os_updates_report_ignores_unknown_fields(empty_client):
    from tests.test_devices import agent_client, enroll, new_token

    agent = agent_client(empty_client.app)
    r = enroll(agent, new_token(empty_client))
    agent.headers["Authorization"] = f"Bearer {r.json()['device_secret']}"
    agent.headers["X-CNAPP-Agent-Features"] = FEATURES
    assert agent.post("/api/agent/checkin", json=windows_checkin()).status_code == 200
    body = report(future_top_level=1)
    body["updates"][0]["future_update_field"] = "x"
    assert agent.post("/api/agent/os-updates", json=body).status_code == 204
    view = empty_client.get(f"/api/devices/{r.json()['device_id']}/os-updates").json()
    assert view["report"]["missing_count"] == 3


def test_command_result_ignores_unknown_fields(admin, device):  # noqa: F811
    agent, device_id = device
    cid = queue(admin, device_id, "recheck_posture").json()["id"]
    nonce = agent.get("/api/agent/commands").json()["commands"][0]["nonce"]
    r = agent.post(f"/api/agent/commands/{cid}/result", json={
        "nonce": nonce, "status": "succeeded", "output": "ok", "future_field": {"a": 1}})
    assert r.status_code == 204, r.text
    c = admin.get(f"/api/devices/{device_id}/commands").json()[0]
    assert c["status"] == "succeeded" and c["output"] == "ok"


def test_update_status_ignores_unknown_fields(device):  # noqa: F811
    agent, _ = device
    r = agent.post("/api/agent/updates/status", json={"status": "downloading", "future_field": 1})
    assert r.status_code == 204, r.text


def test_console_apis_still_reject_unknown_fields(admin):  # noqa: F811
    r = admin.post("/api/devices/enrollment-tokens", json={"name": "x", "max_uses": 1, "surprise": 1})
    assert r.status_code == 422 and r.json()["detail"][0]["type"] == "extra_forbidden"


def _all_subclasses(cls):
    for sub in cls.__subclasses__():
        yield sub
        yield from _all_subclasses(sub)


def test_no_agent_schema_forbids_extras(empty_client):
    import app.main  # noqa: F401  (imports every schema module)

    bad = [c.__qualname__ for c in _all_subclasses(AgentPayload) if c.model_config.get("extra") == "forbid"]
    assert not bad, f"agent-facing schemas must not forbid extra fields: {bad}"


def test_agent_facing_routes_use_agent_payload():
    """Every request body model of /api/agent/*, /api/collector/* and the sensor ingest is tolerant."""
    from pydantic import BaseModel

    from app.api import agent, agent_updates, device_scripts, os_updates, runtime
    from app.directory import agent_api as directory_agent_api
    from app.directory import collector_api
    from app.network import api as network_api

    routers = [agent.router, agent_updates.device_router, device_scripts.device_router, directory_agent_api.router,
               collector_api.router, network_api.collector_router, os_updates.agent_router, runtime.ingest_router]
    checked = 0
    for router in routers:
        for route in router.routes:
            body = getattr(route, "body_field", None)
            if body is None:
                continue
            model = body.field_info.annotation
            if isinstance(model, type) and issubclass(model, BaseModel):
                checked += 1
                assert model.model_config.get("extra") != "forbid", (route.path, model)
                if not route.path.startswith("/api/runtime/"):  # sensor models are tolerant by pydantic's default
                    assert issubclass(model, AgentPayload), (route.path, model)
    assert checked >= 8

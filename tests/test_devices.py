from __future__ import annotations

import json
import re
from dataclasses import replace
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from aegis.devices import case_labels, devices
from aegis.llm import spend_key
from aegis.wazuh import WazuhAPIError
from aegis.web import create_app

from .conftest import make_soc

LAB = {"web-01"}
AGENTS = [
    {"id": "000", "name": "wazuh.manager", "status": "active"},
    {"id": "001", "name": "web-01", "status": "active", "os": {"name": "Ubuntu", "version": "24.04"},
     "version": "Wazuh v4.14.11", "lastKeepAlive": datetime.now(UTC).isoformat()},
    {"id": "007", "name": "demo-laptop", "status": "disconnected",
     "os": {"name": "Microsoft Windows 11 Pro", "version": "10.0.26200"}, "version": "Wazuh v4.14.11",
     "lastKeepAlive": (datetime.now(UTC) - timedelta(minutes=7)).isoformat()},
    {"id": "008", "name": "new-one", "status": "never_connected"},
]


def _isolate(status="executed", action="isolate_host", i=1):
    return {"id": i, "action": action, "target": "007", "params": {}, "status": status,
            "executed_at": f"2026-12-25T0{i}"}


def test_real_and_lab_computers_with_their_state():
    rows = {d["name"]: d for d in devices(AGENTS, [_isolate()], LAB, sample=False)}
    assert "wazuh.manager" not in rows
    laptop = rows["demo-laptop"]
    assert (laptop["kind"], laptop["status"], laptop["isolated"]) == ("Real device", "Offline", True)
    assert laptop["last_seen"] == "7 minutes ago" and laptop["version"] == "4.14.11"
    assert "Windows 11" in laptop["system"]
    web = rows["web-01"]
    assert (web["kind"], web["online"], web["isolated"]) == ("Lab computer", True, False)
    assert rows["new-one"]["status"] == "Never connected" and rows["new-one"]["last_seen"] == ""
    released = devices(AGENTS, [_isolate(), _isolate(action="release_host", i=2)], LAB, sample=False)
    assert not any(d["isolated"] for d in released)
    assert not any(d["isolated"] for d in devices(AGENTS, [_isolate(status="failed")], LAB, sample=False))


def test_sample_and_simulated_devices_are_never_called_real():
    assert {d["kind"] for d in devices(AGENTS, [], LAB, sample=True)} == {"Sample data"}
    def alert(name, agent_id):
        return {"agent_name": name, "raw": json.dumps({"agent": {"id": agent_id}})}
    labels = case_labels([alert("demo-laptop", "007"), alert("web-01", "001"), alert("wazuh.manager", "000"),
                          alert("SIM-EFB-iPad-C-FDMO", "000")], LAB, sample=False)
    assert labels == {"demo-laptop": "Real device", "web-01": "Lab computer", "SIM-EFB-iPad-C-FDMO": "Simulated device"}


def _client(settings):
    s = replace(settings, analysts={**settings.analysts, "vera": "pw3"}, viewers={"vera"}, daily_budget_usd=10)
    soc, _ = make_soc(s, lambda req: None)
    return TestClient(create_app(s, soc)), soc


def test_devices_page_in_demo_mode_for_every_login(settings):
    c, soc = _client(settings)
    assert c.get("/devices").status_code == 401
    for auth in (("alice", "pw"), ("vera", "pw3")):
        page = c.get("/devices", auth=auth).text
        assert "web-01" in page and "Sample data" in page and "US$0.00 of the US$10.00 daily cap" in page
    body = page[page.index("<main>"):page.index("</main>")]
    assert not re.search(r"<(form|button)", body)              # nothing on the page changes anything
    assert "80%" not in page
    soc.store.set_kv(spend_key(), "8.10")
    assert "Over 80% of the cap" in c.get("/devices", auth=("vera", "pw3")).text
    soc.store.set_kv(spend_key(), "10.20")
    assert "The cap is reached" in c.get("/devices", auth=("vera", "pw3")).text


def test_devices_page_when_wazuh_is_down(settings, monkeypatch):
    c, soc = _client(settings)

    def down():
        raise WazuhAPIError("no route")
    monkeypatch.setattr(soc.wazuh, "list_agents", down)
    r = c.get("/devices", auth=("alice", "pw"))
    assert r.status_code == 200 and "not answering" in r.text

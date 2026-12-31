"""Undo in the console, and the release of real computers before a lab reset. Nothing here may skip approval."""

from __future__ import annotations

import re
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from aegis import cli
from aegis.reset import ResetBlocked, release_before_reset
from aegis.response import ApprovalRequired, ResponseExecutor, in_force
from aegis.store import Store
from aegis.wazuh import DemoWazuh
from aegis.web import create_app

from .conftest import make_soc

LAPTOP = {"id": "007", "name": "demo-laptop", "status": "active", "os": {"name": "Microsoft Windows 11 Pro"}}
WEB01 = {"id": "001", "name": "web-01", "status": "active", "os": {"name": "Ubuntu"}}


class LabWazuh:
    """A real-looking Wazuh: the laptop confirms each action in its log, unless told to stay quiet."""

    def __init__(self, confirms: bool = True):
        self.agents = {"007": dict(LAPTOP), "001": dict(WEB01)}
        self.sent: list[tuple[list[str], str, list[str]]] = []
        self.alerts: list[dict] = []
        self.confirms = confirms

    def agent_info(self, agent):
        return self.agents.get(agent)

    def run_active_response(self, ids, command, args, alert):
        self.sent.append((ids, command, args))
        if self.confirms:
            data = alert["data"]
            self.confirm(ids[0], args, data["aegis_case"], data["aegis_action"])
        return {"error": 0}

    def confirm(self, agent, args, case, action, at=None):
        log = f"2026/12/25 14:03:11 aegis-response: {args[0]} {' '.join(args[1:])} ok (case {case}, action {action})"
        self.alerts.append({"agent": agent, "full_log": log, "timestamp": (at or datetime.now(UTC)).isoformat()})

    def search_alerts(self, *, agent, rule_id, **_):
        assert rule_id == "100103"
        return [a for a in self.alerts if a["agent"] == agent]


def _lab(confirms=True):
    store, wazuh = Store(":memory:"), LabWazuh(confirms)
    return store, wazuh, ResponseExecutor(store, wazuh, {"alice"}, retry_waits=())


def _run(store, ex, action, target, params=None):
    cid = store.create_case("t", "high", "alice")
    aid = store.propose_action(cid, action, target, params or {}, "x", "", "high", "agent:response")
    assert ex.decide(aid, "alice", True)["status"] == "executed"
    return aid


def _reset(store, wazuh, ex, who="alice", seconds=0.05):
    return list(release_before_reset(store, wazuh, ex, who, {"web-01"}, seconds, 0.01))


def test_undo_is_a_new_action_that_a_person_still_approves():
    store, wazuh, ex = _lab()
    aid = _run(store, ex, "isolate_host", "007")
    undo_id = ex.propose_undo(aid, "alice")
    undo = store.get_action(undo_id)
    assert (undo["action"], undo["target"], undo["status"]) == ("release_host", "007", "pending")
    assert [s[2] for s in wazuh.sent] == [["isolate"]]         # nothing ran yet
    assert ex.propose_undo(aid, "alice") == undo_id            # pressing Undo twice adds nothing
    with pytest.raises(ApprovalRequired):
        ex.execute(undo_id, "alice")
    ex.decide(undo_id, "alice", True)
    assert wazuh.sent[-1] == (["007"], "!aegis-response.cmd", ["release"])
    assert in_force(store.list_actions()) == {}
    with pytest.raises(ValueError, match="nothing left to undo"):
        ex.propose_undo(aid, "alice")


def test_undo_needs_a_configured_analyst_and_an_executed_action():
    store, _, ex = _lab()
    aid = _run(store, ex, "block_ip", "203.0.113.45", {"agent_ids": ["001", "007"]})
    for who in ("agent:response", "mallory", ""):
        with pytest.raises(ApprovalRequired):
            ex.propose_undo(aid, who)
    pending = store.propose_action(1, "isolate_host", "007", {}, "x", "", "high", "agent:response")
    with pytest.raises(ValueError):
        ex.propose_undo(pending, "alice")
    undo = store.get_action(ex.propose_undo(aid, "alice"))
    assert undo["action"] == "unblock_ip" and undo["params"] == {"agent_ids": ["001", "007"]}


def test_undo_button_in_the_console(settings):
    s = replace(settings, analysts={**settings.analysts, "vera": "pw3"}, viewers={"vera"})
    soc, _ = make_soc(s, lambda req: None)
    aid = _run(soc.store, soc.executor, "isolate_host", "002")
    c = TestClient(create_app(s, soc))
    button = f'action="/actions/{aid}/undo"'
    for page in ("/cases/1", "/cases/1?view=analyst", "/approvals"):
        assert button in c.get(page, auth=("alice", "pw")).text
        assert button not in c.get(page, auth=("vera", "pw3")).text
    assert c.post(f"/actions/{aid}/undo", auth=("vera", "pw3")).status_code == 403
    assert c.post(f"/actions/{aid}/undo", auth=("alice", "pw"),
                  headers={"origin": "https://evil.example"}).status_code == 403
    r = c.post(f"/actions/{aid}/undo", auth=("alice", "pw"), data={"next_url": "/cases/1"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/cases/1"
    assert len(soc.wazuh.ar_log) == 1                          # only the isolation; the undo waits
    page = c.get("/cases/1", auth=("alice", "pw")).text
    assert button not in page and "The undo is waiting for approval" in page and "Approve and run" in page
    undo_id = soc.store.list_actions(status="pending")[0]["id"]
    c.post(f"/actions/{undo_id}/decide", auth=("alice", "pw"), data={"decision": "approve"})
    assert soc.wazuh.ar_log[-1]["arguments"] == ["release"]
    assert not re.search(r"/actions/\d+/undo", c.get("/cases/1", auth=("alice", "pw")).text)
    assert c.post(f"/actions/{aid}/undo", auth=("alice", "pw")).status_code == 409


def test_reset_releases_an_isolated_laptop_in_the_name_of_the_person():
    store, wazuh, ex = _lab()
    _run(store, ex, "isolate_host", "007")
    _run(store, ex, "disable_account", "demo", {"agent_ids": ["007"]})
    out = _reset(store, wazuh, ex)
    assert [s[2] for s in wazuh.sent[2:]] == [["release"], ["enable-user", "demo"]]
    assert any("demo-laptop" in line and "alice" in line for line in out)
    undo = [a for a in store.list_actions() if a["action"] == "release_host"][0]
    assert undo["decided_by"] == undo["proposed_by"] == "alice" and undo["status"] == "executed"
    assert _reset(store, wazuh, ex) == []                      # nothing left, so a reset may go on
    assert len(wazuh.sent) == 4


def test_reset_leaves_the_labs_own_test_computer_to_the_reset_script():
    store, wazuh, ex = _lab()
    _run(store, ex, "isolate_host", "001")
    wazuh.agents["001"]["status"] = "disconnected"
    assert _reset(store, wazuh, ex) == []
    del wazuh.agents["001"]                                    # an update gives web-01 a new id
    assert _reset(store, wazuh, ex) == []


def test_reset_stops_while_an_isolated_laptop_is_offline_or_gone():
    store, wazuh, ex = _lab()
    _run(store, ex, "isolate_host", "007")
    wazuh.agents["007"]["status"] = "disconnected"
    with pytest.raises(ResetBlocked, match="demo-laptop.*nothing was cleared"):
        _reset(store, wazuh, ex)
    del wazuh.agents["007"]                                    # removed from Wazuh, but still isolated
    with pytest.raises(ResetBlocked, match="demo-laptop"):
        _reset(store, wazuh, ex)
    assert len(wazuh.sent) == 1 and store.list_actions(status="pending") == []


def test_reset_stops_until_the_laptop_confirms():
    store, wazuh, ex = _lab(confirms=False)
    aid = _run(store, ex, "isolate_host", "007")
    # The same action number from before an earlier reset is not a confirmation.
    wazuh.confirm("007", ["release"], 1, aid + 1, at=datetime.now(UTC) - timedelta(minutes=5))
    with pytest.raises(ResetBlocked, match="did not confirm"):
        _reset(store, wazuh, ex)
    assert store.get_action(aid + 1)["status"] == "failed"
    wazuh.confirms = True
    assert "confirmed" in _reset(store, wazuh, ex)[-1]         # the next reset tries again


def test_reset_cannot_be_approved_by_an_agent_or_a_stranger():
    store, wazuh, ex = _lab()
    _run(store, ex, "isolate_host", "007")
    for who in ("agent:response", "mallory"):
        with pytest.raises(ApprovalRequired):
            _reset(store, wazuh, ex, who=who)
    assert len(wazuh.sent) == 1


def test_lab_release_command_is_for_lab_admins(tmp_path, monkeypatch):
    for k, v in {"AEGIS_DB": str(tmp_path / "a.db"), "AEGIS_ANALYSTS": "alice:pw,bob:pw2", "AEGIS_DEMO": "1",
                 "AEGIS_LAB_ADMINS": "alice"}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr("aegis.wazuh.make_wazuh", lambda s: DemoWazuh(alerts=[]))
    env = str(tmp_path / "none.env")
    cli.main(["--env", env, "lab-release", "--by", "alice"])
    with pytest.raises(SystemExit, match="may not reset"):
        cli.main(["--env", env, "lab-release", "--by", "bob"])

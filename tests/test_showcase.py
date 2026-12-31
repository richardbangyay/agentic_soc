from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from aegis.showcase import Showcase, build_db
from aegis.store import Store
from aegis.web import create_app


def _settings(settings, tmp_path, runs=0):
    return replace(settings, showcase=True, showcase_dir=str(tmp_path / "sc"), showcase_agent_runs_per_day=runs,
                   db_path=str(tmp_path / "unused.db"))


def test_seed_builds_with_recent_timestamps(tmp_path):
    path = tmp_path / "x.db"
    build_db(path)
    store = Store(str(path))
    cases = store.list_cases()
    assert len(cases) >= 3
    assert store.list_actions(status="pending")
    newest = max(datetime.fromisoformat(c["updated_at"]) for c in cases)
    assert datetime.now(UTC) - newest < timedelta(hours=2)


def test_each_prospect_gets_a_private_copy_and_can_reset(settings, tmp_path):
    s = _settings(settings, tmp_path)
    c = TestClient(create_app(s))
    page = c.get("/", auth=("alice", "pw"))
    assert page.status_code == 200 and "Welcome to the AegisIQ demo" in page.text
    assert "AegisIQ home" in page.text and "image/svg+xml" in page.text  # logo and favicon
    aid = c.get("/api/actions?status=pending", auth=("alice", "pw")).json()[0]["id"]
    r = c.post(f"/actions/{aid}/decide", data={"decision": "approve"}, auth=("alice", "pw"), follow_redirects=False)
    assert r.status_code == 303
    alice = {a["id"]: a for a in c.get("/api/actions", auth=("alice", "pw")).json()}
    bob = {a["id"]: a for a in c.get("/api/actions", auth=("bob", "pw2")).json()}
    assert alice[aid]["status"] == "executed" and "simulated" in alice[aid]["result"]
    assert bob[aid]["status"] == "pending"
    c.post("/showcase/reset", auth=("alice", "pw"))
    alice = {a["id"]: a for a in c.get("/api/actions", auth=("alice", "pw")).json()}
    assert alice[aid]["status"] == "pending"


def test_agents_are_off_by_default(settings, tmp_path):
    c = TestClient(create_app(_settings(settings, tmp_path)))
    cid = c.get("/api/cases", auth=("alice", "pw")).json()[0]["id"]
    for path, data in [(f"/cases/{cid}/investigate", {"question": "x"}), (f"/cases/{cid}/respond", {}),
                       ("/hunts", {"hypothesis": "x"}), ("/detections", {"request_text": "x"}),
                       ("/reports", {"days": 7})]:
        r = c.post(path, data=data, auth=("alice", "pw"), follow_redirects=False)
        assert r.status_code == 429, path
        assert "paused" in r.text


def test_daily_agent_allowance_is_site_wide(settings, tmp_path):
    sc = Showcase(_settings(settings, tmp_path, runs=2))
    assert [sc.take_agent_run() for _ in range(3)] == [True, True, False]


def test_showcase_never_talks_to_wazuh(settings, tmp_path):
    sc = Showcase(replace(_settings(settings, tmp_path), demo=False))
    soc = sc.soc_for("alice")
    assert soc.executor.simulated


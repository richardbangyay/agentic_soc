from __future__ import annotations

from dataclasses import replace

from fastapi.testclient import TestClient

from aegis.web import create_app

from .conftest import make_soc


def _client(settings, tmp_path, cooldown=10):
    s = replace(settings, lab_control_dir=str(tmp_path / "ctl"), lab_admins={"alice"},
                lab_attack_cooldown_minutes=cooldown)
    soc, _ = make_soc(s, lambda req: None)
    return TestClient(create_app(s, soc)), tmp_path / "ctl", soc


def test_lab_page_only_when_enabled(settings, tmp_path):
    soc, _ = make_soc(settings, lambda req: None)
    c = TestClient(create_app(settings, soc))
    assert c.get("/lab", auth=("alice", "pw")).status_code == 404
    assert "Lab controls" not in c.get("/", auth=("alice", "pw")).text


def test_anyone_can_attack_only_admins_reset(settings, tmp_path):
    c, ctl, soc = _client(settings, tmp_path)
    assert "Lab controls" in c.get("/", auth=("bob", "pw2")).text
    page = c.get("/lab", auth=("bob", "pw2")).text
    assert "Run attack" in page and "Reset lab" not in page
    r = c.post("/lab/reset", auth=("bob", "pw2"), follow_redirects=False)
    assert r.status_code == 303 and "administrators" in r.headers["location"].replace("%20", " ")
    assert not (ctl / "reset.request").exists()
    assert c.post("/lab/attack", auth=("bob", "pw2"), follow_redirects=False).status_code == 303
    assert (ctl / "attack.request").exists()
    assert any(r["actor"] == "bob" and r["event"] == "lab.attack" for r in soc.store.audit_log())


def test_one_action_at_a_time_and_attack_cooldown(settings, tmp_path):
    c, ctl, _ = _client(settings, tmp_path)
    c.post("/lab/attack", auth=("alice", "pw"))
    r = c.post("/lab/reset", auth=("alice", "pw"), follow_redirects=False)
    assert "still running" in r.headers["location"].replace("%20", " ")
    (ctl / "attack.request").unlink()                      # the runner picked it up
    r = c.post("/lab/attack", auth=("alice", "pw"), follow_redirects=False)
    assert "minutes ago" in r.headers["location"].replace("%20", " ")
    assert c.post("/lab/reset", auth=("alice", "pw"), follow_redirects=False).status_code == 303
    assert (ctl / "reset.request").exists()


def test_unknown_action_and_cross_site_blocked(settings, tmp_path):
    c, ctl, _ = _client(settings, tmp_path, cooldown=0)
    r = c.post("/lab/rm-rf", auth=("alice", "pw"), follow_redirects=False)
    assert "unknown" in r.headers["location"]
    r = c.post("/lab/attack", auth=("alice", "pw"), headers={"origin": "https://evil.example"})
    assert r.status_code == 403 and not (ctl / "attack.request").exists()


def test_anyone_can_run_the_ipad_scenario_with_its_own_cooldown(settings, tmp_path):
    c, ctl, _ = _client(settings, tmp_path)
    page = c.get("/lab", auth=("bob", "pw2")).text
    assert "Run iPad scenario" in page and "simulated" in page
    assert c.post("/lab/attack", auth=("bob", "pw2"), follow_redirects=False).status_code == 303
    (ctl / "attack.request").unlink()                      # the runner picked it up
    r = c.post("/lab/ipad", auth=("bob", "pw2"), follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/lab"   # the attack's cooldown doesn't block it
    assert (ctl / "ipad.request").exists()
    (ctl / "ipad.request").unlink()
    r = c.post("/lab/ipad", auth=("bob", "pw2"), follow_redirects=False)
    assert "iPad scenario ran" in r.headers["location"].replace("%20", " ")

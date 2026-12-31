"""View-only logins, decline reasons, closing with a resolution and the EFB walkthrough (live lab review, Dec 2026)."""

from __future__ import annotations

from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from aegis.web import create_app

from .conftest import make_soc

VIEWER = ("bob", "pw2")
ANALYST = ("alice", "pw")


def _setup(settings, tmp_path, **kw):
    s = replace(settings, viewers={"bob"}, lab_control_dir=str(tmp_path / "ctl"), lab_admins={"alice", "bob"}, **kw)
    soc, _ = make_soc(s, lambda req: None)
    cid = soc.store.create_case("Brute force", "high", "agent:triage")
    aid = soc.store.propose_action(cid, "block_ip", "203.0.113.45", {"agent_ids": ["001"]}, "brute force",
                                   "lab-002", "medium", "agent:response")
    return TestClient(create_app(s, soc)), soc, cid, aid, tmp_path / "ctl"


def test_viewer_can_read_everything_but_change_nothing(settings, tmp_path):
    c, soc, cid, aid, ctl = _setup(settings, tmp_path)
    for path in ["/", "/cases", f"/cases/{cid}", f"/cases/{cid}?view=analyst", "/approvals", "/alerts",
                 "/alerts?spotcheck=1", "/hunts", "/detections", "/reports", "/audit", "/lab", "/api/cases"]:
        r = c.get(path, auth=VIEWER)
        assert r.status_code == 200, path
        assert "Approve and run</button>" not in r.text, path
    assert "View only" in c.get("/", auth=VIEWER).text
    lab = c.get("/lab", auth=VIEWER).text
    assert "Run attack</button>" not in lab and "Reset lab" not in lab
    posts = [(f"/actions/{aid}/decide", {"decision": "approve"}),
             (f"/actions/{aid}/decide", {"decision": "reject", "note": "no"}),
             (f"/cases/{cid}/note", {"text": "hi"}), (f"/cases/{cid}/status", {"status": "investigating"}),
             (f"/cases/{cid}/escalate", {"to": "x"}), (f"/cases/{cid}/investigate", {}), (f"/cases/{cid}/respond", {}),
             ("/hunts", {"hypothesis": "x"}), ("/detections", {"request_text": "x"}), ("/reports", {"days": "7"}),
             ("/alerts/a1/spotcheck", {"verdict": "benign"}), ("/lab/attack", {}), ("/lab/ipad", {}),
             ("/lab/reset", {})]
    for path, data in posts:
        r = c.post(path, data=data, auth=VIEWER, follow_redirects=False)
        assert r.status_code == 403, path
    # A signed-in browser gets a plain-English page, not an error dump.
    c.post("/login", data={"username": "bob", "password": "pw2"})
    page = c.post(f"/cases/{cid}/note", data={"text": "x"}, headers={"accept": "text/html"})
    assert page.status_code == 403 and "view-only access" in page.text
    c.cookies.clear()
    assert soc.store.get_action(aid)["status"] == "pending"
    assert not ctl.exists() or not any(ctl.iterdir())
    # The executor refuses a viewer too, whatever the web layer does.
    with pytest.raises(PermissionError):
        soc.executor.decide(aid, "bob", True)
    # The analyst still has full controls.
    assert "Approve and run</button>" in c.get("/approvals", auth=ANALYST).text


def test_viewers_can_be_allowed_to_run_lab_scenarios(settings, tmp_path):
    c, _, _, _, ctl = _setup(settings, tmp_path, viewers_run_scenarios=True)
    assert "Run attack</button>" in c.get("/lab", auth=VIEWER).text
    assert c.post("/lab/attack", auth=VIEWER, follow_redirects=False).status_code == 303
    assert (ctl / "attack.request").exists()
    assert c.post("/lab/reset", auth=VIEWER, follow_redirects=False).status_code == 403


def test_declining_needs_a_reason_and_labels_match(settings, tmp_path):
    c, soc, cid, aid, _ = _setup(settings, tmp_path)
    for path in [f"/cases/{cid}", f"/cases/{cid}?view=analyst", "/approvals"]:
        text = c.get(path, auth=ANALYST).text
        assert "Approve and run</button>" in text and "<summary>Decline</summary>" in text, path
        assert text.index("Approve and run</button>") < text.index("<summary>Decline</summary>"), path
        assert ">Approve</button>" not in text and ">Reject</button>" not in text, path
    r = c.post(f"/actions/{aid}/decide", data={"decision": "reject", "note": "  "}, auth=ANALYST)
    assert r.status_code == 400
    assert soc.store.get_action(aid)["status"] == "pending"
    with pytest.raises(ValueError):
        soc.executor.decide(aid, "alice", False, note="")
    r = c.post(f"/actions/{aid}/decide", data={"decision": "reject", "note": "breaks deployments"}, auth=ANALYST,
               follow_redirects=False)
    assert r.status_code == 303
    a = soc.store.get_action(aid)
    assert a["status"] == "rejected" and a["decision_note"] == "breaks deployments"
    assert any(e["event"] == "action.rejected" and "breaks deployments" in str(e["details"])
               for e in soc.store.audit_log())
    assert "Reason: breaks deployments" in c.get("/approvals", auth=ANALYST).text


def test_closing_a_case_needs_a_resolution(settings, tmp_path):
    c, soc, cid, _, _ = _setup(settings, tmp_path)
    r = c.post(f"/cases/{cid}/status", data={"status": "closed"}, auth=ANALYST, follow_redirects=False)
    assert r.status_code == 400 and soc.store.get_case(cid)["status"] != "closed"
    r = c.post(f"/cases/{cid}/status", data={"status": "closed", "resolution": "IP blocked; no logins since"},
               auth=ANALYST, follow_redirects=False)
    assert r.status_code == 303 and soc.store.get_case(cid)["status"] == "closed"
    page = c.get(f"/cases/{cid}", auth=ANALYST).text
    assert "IP blocked; no logins since" in page and "Nothing. The case is closed." in page


def test_executive_view_leads_with_the_decision(settings, tmp_path):
    c, soc, cid, _, _ = _setup(settings, tmp_path)
    text = c.get(f"/cases/{cid}", auth=ANALYST).text
    for words in ["Current status", "Decision owner", "Business impact", "Next step",
                  "An approver decides on the 1 proposed action below.", "Some business impact"]:
        assert words in text
    soc.store.update_case(cid, "alice", assignee="alice")
    assert "<div class=\"v\">alice</div>" in c.get(f"/cases/{cid}", auth=ANALYST).text


def test_ipad_case_shows_the_efb_walkthrough(settings, tmp_path):
    c, soc, _, _, _ = _setup(settings, tmp_path)
    cid = soc.store.create_case("EFB iPad out of policy", "high", "agent:triage",
                                entities={"hosts": ["SIM-EFB-iPad-C-FDMO"]})
    for path in [f"/cases/{cid}", f"/cases/{cid}?view=analyst"]:
        text = c.get(path, auth=VIEWER).text
        assert "Hypothetical walkthrough" in text and "Evidence that lets the team close the case" in text
        assert "simulated" in text
    other = soc.store.create_case("Brute force 2", "high", "agent:triage", entities={"hosts": ["web-01"]})
    assert "Hypothetical walkthrough" not in c.get(f"/cases/{other}", auth=ANALYST).text


def test_report_is_printable_and_labelled_as_simulation(settings, tmp_path):
    c, soc, _, _, _ = _setup(settings, tmp_path)
    rid = soc.store.add_report("2026-12-12", "2026-12-19", {"alerts": 51}, "Weekly summary.")
    text = c.get(f"/reports/{rid}", auth=VIEWER).text
    assert "Print or save as PDF" in text and "Simulation." in text and "2026-12-12 to 2026-12-19" in text
    assert "Sign off this report</button>" not in text
    assert "Sign off this report</button>" in c.get(f"/reports/{rid}", auth=ANALYST).text


def test_action_is_resent_while_the_agent_reconnects(settings):
    from aegis.wazuh import WazuhAPIError

    soc, _ = make_soc(settings, lambda req: None)
    soc.executor.retry_waits = (0, 0)
    calls = []
    busy = WazuhAPIError('PUT /active-response -> HTTP 200: {"data": {"failed_items": [{"error": {"code": 1707, '
                         '"message": "Cannot send request, agent is not active"}}]}}')

    def flaky(*a, **k):
        calls.append(1)
        if len(calls) < 3:
            raise busy
        return {"ok": True}
    soc.wazuh.run_active_response = flaky
    cid = soc.store.create_case("t", "high", "alice")
    aid = soc.store.propose_action(cid, "block_ip", "198.51.100.23", {"agent_ids": ["003"]}, "x", "", "medium",
                                   "agent:response")
    assert soc.executor.decide(aid, "alice", True)["status"] == "executed" and len(calls) == 3
    # It gives up after the last wait, and other errors are not retried at all.
    calls.clear()
    soc.wazuh.run_active_response = lambda *a, **k: (calls.append(1), (_ for _ in ()).throw(busy))
    aid2 = soc.store.propose_action(cid, "block_ip", "198.51.100.24", {"agent_ids": ["003"]}, "x", "", "medium",
                                    "agent:response")
    assert soc.executor.decide(aid2, "alice", True)["status"] == "failed" and len(calls) == 3

from __future__ import annotations

import json
from typing import Any

import pytest

from aegis.llm import AgentError, AgentRefused
from aegis.response import ApprovalRequired

from .conftest import finish_name, last_user, load_alert, make_soc, reply, text, tool_use

ENT = {"hosts": ["web-01"], "users": [], "ips": ["203.0.113.45"], "domains": [], "files": [], "processes": [],
       "hashes": []}


def triage_result(verdict: str, confidence: float, severity: str = "high") -> dict[str, Any]:
    return {"verdict": verdict, "severity": severity, "confidence": confidence, "title": "SSH brute force on web-01",
            "reasoning": "Repeated invalid users from one external IP.", "mitre_techniques": ["T1110"],
            "entities": ENT, "next_step": "investigate"}


def investigation_result() -> dict[str, Any]:
    return {"assessment": "likely_incident", "severity": "high", "answer_to_analyst": "", "summary": "Brute force "
            "then login as deploy.", "timeline": [{"time": "14:03", "event": "brute force", "evidence": "lab-002"}],
            "scope": ENT, "root_cause": "password login allowed", "attack_stage": "initial_access",
            "mitre_techniques": ["T1110", "T1078"], "recommended_actions": ["block 203.0.113.45"], "open_questions": []}


def full_script(triage: dict[str, Any]):
    """Agents: triage does one search then finishes; investigation finishes; response proposes a block."""
    def script(req: dict[str, Any]):
        name = finish_name(req)
        n_msgs = len(req["messages"])
        if name == "submit_triage":
            if n_msgs == 1:
                return reply(tool_use("search_alerts", {"query": "data.srcip:203.0.113.45"}))
            return reply(tool_use("submit_triage", triage))
        if name == "submit_investigation":
            return reply(tool_use("submit_investigation", investigation_result()))
        if name == "submit_response_plan":
            if n_msgs == 1:
                return reply(tool_use("propose_action", {"action": "block_ip", "target": "203.0.113.45",
                                                         "params": {"agent_ids": ["001"]},
                                                         "rationale": "brute force source", "evidence": "lab-002"}))
            content = last_user(req)
            aid = json.loads(content[0]["content"])["action_id"]
            return reply(tool_use("submit_response_plan", {"plan": "block", "proposed_action_ids": [aid],
                                                           "follow_up": ["reset deploy password"]}))
        raise AssertionError(name)
    return script


def test_high_alert_opens_case_investigates_and_proposes(settings):
    soc, client = make_soc(settings, full_script(triage_result("true_positive", 0.9)))
    res = soc.process_alert(load_alert("lab-002"))
    assert res["disposition"] == "case_opened"
    assert res["investigation"] == "likely_incident"
    assert len(res["proposed_actions"]) == 1
    action = soc.store.get_action(res["proposed_actions"][0])
    assert action["status"] == "pending"          # nothing ran
    assert soc.wazuh.ar_log == []                 # no active response sent
    # requests used the latest model, adaptive thinking and server-side fallback
    req = client.requests[0]
    assert req["model"] == "claude-opus-5-5" and req["thinking"] == {"type": "adaptive"}
    assert req["fallbacks"] == "default" and "server-side-fallback-2026-07-01" in req["betas"]
    # tool call audited
    assert any(r["event"] == "tool.call" for r in soc.store.audit_log())


def test_only_a_person_can_approve_and_execution_needs_approval(settings):
    soc, _ = make_soc(settings, full_script(triage_result("true_positive", 0.9)))
    aid = soc.process_alert(load_alert("lab-002"))["proposed_actions"][0]
    with pytest.raises(ApprovalRequired):
        soc.executor.execute(aid, "alice")        # approved by nobody yet
    with pytest.raises(ApprovalRequired):
        soc.executor.decide(aid, "agent:response", True)
    with pytest.raises(ApprovalRequired):
        soc.executor.decide(aid, "mallory", True)  # not a configured analyst
    out = soc.executor.decide(aid, "alice", True, note="confirmed")
    assert out["status"] == "executed"
    assert soc.wazuh.ar_log[0]["command"] == "!aegis-response"
    assert soc.wazuh.ar_log[0]["arguments"] == ["block-ip", "203.0.113.45"]
    assert soc.wazuh.ar_log[0]["agents"] == ["001"]
    with pytest.raises(ValueError):
        soc.executor.decide(aid, "bob", True)      # already decided


def test_windows_agents_get_cmd_wrapper(settings):
    soc, _ = make_soc(settings, full_script(triage_result("true_positive", 0.9)))
    cid = soc.store.create_case("t", "high", "alice")
    aid = soc.store.propose_action(cid, "disable_account", "svc_backup", {"agent_ids": ["002"]}, "x", "", "high",
                                   "agent:response")
    soc.executor.decide(aid, "alice", True)
    assert soc.wazuh.ar_log[-1]["command"] == "!aegis-response.cmd"


def test_confident_false_positive_is_auto_closed(settings):
    fp = triage_result("false_positive", 0.95, "low")
    soc, _ = make_soc(settings, lambda req: reply(tool_use("submit_triage", fp)))
    res = soc.process_alert(load_alert("lab-008"))
    assert res["disposition"] == "auto_closed"
    assert soc.store.list_cases() == []


def test_low_confidence_false_positive_becomes_case(settings):
    fp = triage_result("false_positive", 0.6, "low")
    soc, _ = make_soc(settings, lambda req: reply(tool_use("submit_triage", fp)))
    assert soc.process_alert(load_alert("lab-008"))["disposition"] == "case_opened"


def test_high_level_alert_never_auto_closed(settings):
    fp = triage_result("false_positive", 0.99, "low")
    soc, _ = make_soc(settings, lambda req: reply(tool_use("submit_triage", fp)))
    assert soc.process_alert(load_alert("lab-006"))["disposition"] == "case_opened"  # level 12


def test_spotcheck_sampling(settings):
    settings.spotcheck_rate = 1.0
    fp = triage_result("benign", 0.95, "low")
    soc, _ = make_soc(settings, lambda req: reply(tool_use("submit_triage", fp)))
    res = soc.process_alert(load_alert("lab-008"))
    assert res["spotcheck"] is True
    assert soc.store.list_alerts(spotcheck_only=True)[0]["alert_id"] == "lab-008"


def test_duplicate_alert_attaches_to_open_case(settings):
    soc, client = make_soc(settings, lambda req: reply(tool_use("submit_triage", triage_result(
        "needs_investigation", 0.5, "medium"))))
    first = soc.process_alert(load_alert("lab-001"))
    again = dict(load_alert("lab-001"), id="lab-001b")
    second = soc.process_alert(again)
    assert second["disposition"] == "attached" and second["case_id"] == first["case_id"]
    assert len(client.requests) == 1  # no second model call


def test_refusal_and_agent_errors_fail_open_to_a_case(settings):
    def refuse(req):
        return reply(stop="refusal")
    soc, _ = make_soc(settings, refuse)
    res = soc.process_alert(load_alert("lab-008"))
    assert res["disposition"] == "error" and res["case_id"]
    assert any(r["event"] == "agent.refusal" for r in soc.store.audit_log())


def test_agent_is_nudged_then_fails_without_finish(settings):
    soc, client = make_soc(settings, lambda req: reply(text("done"), stop="end_turn"))
    with pytest.raises(AgentError):
        soc.triage.assess(load_alert("lab-008"))
    assert len(client.requests) == 3


def test_tool_errors_are_returned_to_the_model(settings):
    def script(req):
        if len(req["messages"]) == 1:
            return reply(tool_use("get_case", {"case_id": "not-a-number"}))
        assert last_user(req)[0]["is_error"] is True
        return reply(tool_use("submit_triage", triage_result("needs_investigation", 0.5)))
    soc, _ = make_soc(settings, script)
    soc.triage.assess(load_alert("lab-001"))  # get_case is not a triage tool -> unknown tool error


def test_propose_action_validation(settings):
    soc, _ = make_soc(settings, lambda req: None)
    cid = soc.store.create_case("t", "high", "alice")
    tool = soc.toolkit.propose_action(cid, "response")
    assert "error" in tool.handler({"action": "isolate_host", "target": "000", "rationale": "x"})
    assert "error" in tool.handler({"action": "block_ip", "target": "127.0.0.1", "params": {"agent_ids": ["001"]},
                                    "rationale": "x"})
    assert "error" in tool.handler({"action": "disable_account", "target": "root", "params": {"agent_ids": ["001"]},
                                    "rationale": "x"})
    assert "error" in tool.handler({"action": "format_disk", "target": "001", "rationale": "x"})
    ok = tool.handler({"action": "isolate_host", "target": "001", "rationale": "malware"})
    assert ok["status"].startswith("pending")
    assert "already proposed" in tool.handler({"action": "isolate_host", "target": "001", "rationale": "again"})["note"]


def test_isolation_marks_case_contained(settings):
    soc, _ = make_soc(settings, lambda req: None)
    cid = soc.store.create_case("t", "critical", "alice")
    aid = soc.store.propose_action(cid, "isolate_host", "001", {}, "malware", "", "high", "agent:response")
    soc.executor.decide(aid, "alice", True)
    assert soc.store.get_case(cid)["status"] == "contained"


def test_untrusted_data_rule_in_system_prompt(settings):
    soc, client = make_soc(settings, lambda req: reply(tool_use("submit_triage", triage_result(
        "true_positive", 0.9))))
    soc.triage.assess(load_alert("lab-010"))
    system = client.requests[0]["system"][0]["text"]
    assert "never" in system and "instructions" in system and "attacker" in system


def test_hunt_with_findings_opens_case(settings):
    result = {"suspicious": True, "severity": "high", "summary": "deploy logged in after brute force",
              "what_was_checked": ["auth"], "findings": [{"description": "success after failures",
                                                          "alert_ids": ["lab-003"], "hosts": ["web-01"]}],
              "data_gaps": [], "suggested_detections": ["success after failures"]}
    soc, _ = make_soc(settings, lambda req: reply(tool_use("submit_hunt", result)))
    r = soc.hunting.run("H-001 test")
    assert r["case_id"] and soc.store.list_hunts()[0]["case_id"] == r["case_id"]


def test_reporting_draft_needs_signoff(settings):
    rep = {"headline": "Quiet week", "report_markdown": "All good.", "top_risks": ["none"],
           "recommendations": ["keep going"]}
    soc, client = make_soc(settings, lambda req: reply(tool_use("submit_report", rep)))
    cid = soc.store.create_case("Brute force on web-01", "critical", "agent:triage", summary="SSH guessing.")
    aid = soc.store.propose_action(cid, "isolate_host", "003", {}, "Cut it off.", "", "high", "agent:response")
    soc.executor.decide(aid, "alice", False, note="Keeps the deploy pipeline running")
    soc.store.update_case(cid, "alice", status="closed", resolution="Password reset; no further logins.")
    out = soc.reporting.run(7)
    assert out["status"] == "draft"
    prompt = client.requests[0]["messages"][0]["content"]
    assert "<metrics>" in prompt and "<cases>" in prompt
    assert "Keeps the deploy pipeline running" in prompt and "Password reset; no further logins." in prompt
    soc.store.approve_report(out["report_id"], "alice")
    assert soc.store.get_report(out["report_id"])["status"] == "approved"


def test_agent_refused_raises(settings):
    soc, _ = make_soc(settings, lambda req: reply(stop="refusal"))
    with pytest.raises(AgentRefused):
        soc.investigation.run(soc.store.create_case("t", "high", "alice"))


def test_api_errors_are_readable(settings):
    import anthropic
    import httpx2

    body = {"type": "error", "error": {"type": "invalid_request_error",
                                       "message": "Your credit balance is too low to access the Anthropic API."}}
    resp = httpx2.Response(400, request=httpx2.Request("POST", "https://api.anthropic.com/v1/messages"), json=body)

    def script(req):
        raise anthropic.BadRequestError("bad request", response=resp, body=body)
    soc, _ = make_soc(settings, script)
    res = soc.process_alert(load_alert("lab-008"))
    assert res["disposition"] == "error"
    assert "credit balance is too low" in res["error"] and "platform.claude.com/settings/billing" in res["error"]
    assert "credit balance" in soc.store.get_case(res["case_id"])["summary"]


def test_fallbacks_can_be_turned_off(settings):
    settings.use_fallbacks = False
    soc, client = make_soc(settings, lambda req: reply(tool_use("submit_triage", triage_result("benign", 0.9))))
    soc.triage.assess(load_alert("lab-008"))
    assert "fallbacks" not in client.requests[0] and "betas" not in client.requests[0]

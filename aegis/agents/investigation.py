"""Investigation agent: builds the timeline, queries related events and writes a case summary.

Autonomy: guided by an analyst. It runs automatically on high and critical cases, and an analyst
can run it again with a question ("did the attacker reach any other host?"). It writes findings to
the case but never closes a case; the analyst decides.
"""

from __future__ import annotations

from typing import Any

from ..llm import AgentRunner, Tool
from ..store import Store
from ..tools import Toolkit
from .common import ENTITIES_SCHEMA, SEVERITIES, SOC_CONTEXT

SYSTEM = f"""{SOC_CONTEXT}

You are the investigation agent. You get a case that triage opened. Build the full picture:
1. Read the case and its alerts.
2. Pivot on every entity (host, user, IP, file, process, hash) across the last 7 days of alerts.
3. Check other hosts for the same indicators to find the scope.
4. Check threat intelligence and asset context, including known vulnerabilities on affected hosts.
5. Order what happened into a timeline and place it in the attack lifecycle.
Record important evidence on the case timeline as you go. Be explicit about gaps in the data.
If an analyst asked a question, answer it directly first."""

FINISH = Tool(
    "submit_investigation",
    "Record the investigation result.",
    {
        "type": "object",
        "properties": {
            "assessment": {"type": "string", "enum": ["confirmed_incident", "likely_incident", "inconclusive",
                                                      "benign"]},
            "severity": {"type": "string", "enum": SEVERITIES},
            "answer_to_analyst": {"type": "string", "description": "empty if no question was asked"},
            "summary": {"type": "string", "description": "executive summary, 3-6 sentences"},
            "timeline": {"type": "array", "items": {
                "type": "object",
                "properties": {"time": {"type": "string"}, "event": {"type": "string"},
                               "evidence": {"type": "string"}},
                "required": ["time", "event", "evidence"], "additionalProperties": False}},
            "scope": ENTITIES_SCHEMA,
            "root_cause": {"type": "string"},
            "attack_stage": {"type": "string", "enum": ["reconnaissance", "initial_access", "execution",
                                                        "persistence", "privilege_escalation", "defense_evasion",
                                                        "credential_access", "discovery", "lateral_movement",
                                                        "collection", "command_and_control", "exfiltration",
                                                        "impact", "none", "unknown"]},
            "mitre_techniques": {"type": "array", "items": {"type": "string"}},
            "recommended_actions": {"type": "array", "items": {"type": "string"}},
            "open_questions": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["assessment", "severity", "answer_to_analyst", "summary", "timeline", "scope", "root_cause",
                     "attack_stage", "mitre_techniques", "recommended_actions", "open_questions"],
        "additionalProperties": False,
    },
    strict=True,
)


class InvestigationAgent:
    def __init__(self, store: Store, runner: AgentRunner, toolkit: Toolkit):
        self.store = store
        self.runner = runner
        self.tk = toolkit

    def run(self, case_id: int, question: str = "", analyst: str | None = None) -> dict[str, Any]:
        case = self.store.get_case(case_id)
        if not case:
            raise ValueError(f"no case {case_id}")
        if question:
            self.store.add_timeline(case_id, analyst or "analyst", "note", {"question_for_agent": question})
        self.store.update_case(case_id, "agent:investigation",
                               status="investigating" if case["status"] == "open" else None)
        tools = [*self.tk.read_tools(), self.tk.get_case(), self.tk.add_note(case_id, "investigation")]
        prompt = f"Investigate case {case_id}: {case['title']}."
        if question:
            prompt += f"\n\nThe analyst asks: {question}"
        r = self.runner.run("investigation", system=SYSTEM, prompt=prompt, tools=tools, finish=FINISH,
                            effort="high", max_turns=30, case_id=case_id)
        self.store.add_timeline(case_id, "agent:investigation", "agent", r)
        self.store.update_case(case_id, "agent:investigation", summary=r["summary"], severity=r["severity"],
                               mitre=sorted(set(case["mitre"]) | set(r["mitre_techniques"])), entities=r["scope"])
        return r

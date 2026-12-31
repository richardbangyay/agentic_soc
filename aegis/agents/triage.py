"""Triage agent: scores each Wazuh alert, adds context, and closes clear false positives.

Autonomy: runs on its own. The decision to auto-close is made by policy in code, not by the
model: only false-positive or benign verdicts, at or above the confidence threshold, on alerts
below the never-auto-close level. A sample of auto-closed alerts goes to analysts for spot checks.

Two more policies in code: a case is never rated below what the Wazuh rule level implies (the
model may raise severity, not lower it), and alerts on a host that already has an open case from the
last AEGIS_CORRELATION_MINUTES join that case, so one attack chain becomes one case.
"""

from __future__ import annotations

import random
from typing import Any

from ..config import Settings
from ..llm import AgentRunner, Tool
from ..store import Store
from ..tools import Toolkit
from .common import ENTITIES_SCHEMA, SEVERITIES, SOC_CONTEXT, clamp01, compact_alert, severity_from_level

SYSTEM = f"""{SOC_CONTEXT}

You are the triage agent. For one Wazuh alert, decide whether it is a real threat. Work quickly:
look for related alerts on the same host, user or IP in the last 24 hours, check the reputation of
external IPs, domains and hashes, check asset context, and check earlier verdicts for the same rule.
Use at most about six tool calls.

Verdicts:
- true_positive: malicious or policy-violating activity is likely.
- needs_investigation: suspicious and you cannot rule it out.
- benign: real activity that is expected and harmless (an admin doing admin work).
- false_positive: the rule fired on something that does not match its intent.

Confidence is your probability (0 to 1) that the verdict is right. Only give high confidence to
benign or false_positive when the evidence clearly supports it; when in doubt, choose
needs_investigation. A wrong auto-close is far worse than an extra case."""

FINISH = Tool(
    "submit_triage",
    "Record the triage verdict for the alert.",
    {
        "type": "object",
        "properties": {
            "verdict": {"type": "string", "enum": ["true_positive", "needs_investigation", "benign",
                                                   "false_positive"]},
            "severity": {"type": "string", "enum": SEVERITIES},
            "confidence": {"type": "number", "description": "0 to 1"},
            "title": {"type": "string", "description": "short case title if a case is opened"},
            "reasoning": {"type": "string", "description": "2-5 sentences citing evidence"},
            "mitre_techniques": {"type": "array", "items": {"type": "string"}},
            "entities": ENTITIES_SCHEMA,
            "next_step": {"type": "string", "description": "what an analyst or the investigation agent "
                                                           "should do next"},
        },
        "required": ["verdict", "severity", "confidence", "title", "reasoning", "mitre_techniques", "entities",
                     "next_step"],
        "additionalProperties": False,
    },
    strict=True,
)


CONFIGURATION_CHECK = "configuration_check"
ESCALATE = {"high", "critical"}   # these cases are investigated without waiting for an analyst


class TriageAgent:
    def __init__(self, settings: Settings, store: Store, runner: AgentRunner, toolkit: Toolkit,
                 rng: random.Random | None = None):
        self.s = settings
        self.store = store
        self.runner = runner
        self.tk = toolkit
        self.rng = rng or random.Random()

    def assess(self, alert: dict[str, Any]) -> dict[str, Any]:
        """Run the model only; no side effects beyond the audit log. Used by the evaluator."""
        tools = [*self.tk.read_tools(), self.tk.past_verdicts()]
        prompt = f"Triage this Wazuh alert.\n\n<alert>\n{compact_alert(alert)}\n</alert>"
        return self.runner.run("triage", system=SYSTEM, prompt=prompt, tools=tools, finish=FINISH, effort="low",
                               max_turns=10)

    def handle(self, alert: dict[str, Any]) -> dict[str, Any]:
        self.store.add_alert(alert)
        rule = alert.get("rule", {})
        level = int(rule.get("level", 0))
        agent_name = (alert.get("agent") or {}).get("name", "")

        # A settings scan (Wazuh SCA) reports weak settings, not activity, and one scan can raise hundreds of alerts.
        # Keep them on the Alerts page, but never spend an AI triage on them or let them open or join a case.
        if "sca" in (rule.get("groups") or []) and level < self.s.never_autoclose_level:
            self.store.set_triage(alert["id"], verdict=CONFIGURATION_CHECK, severity=severity_from_level(level),
                                  confidence=None, reasoning="Settings scan finding, recorded without AI triage",
                                  disposition=CONFIGURATION_CHECK, case_id=None, spotcheck=False)
            return {"alert_id": alert["id"], "disposition": CONFIGURATION_CHECK}

        # Storm control: same host + same rule while a case is open -> attach, don't re-triage.
        existing = self.store.find_open_case_for(agent_name, str(rule.get("id", "")))
        if existing:
            self.store.link_alert(alert["id"], existing)
            self.store.add_timeline(existing, "agent:triage", "alert",
                                    {"alert_id": alert["id"], "rule": rule.get("description"), "level": level,
                                     "note": "repeat of an alert already in this case"})
            self.store.set_triage(alert["id"], verdict="duplicate", severity=severity_from_level(level),
                                  confidence=1.0, reasoning=f"Attached to open case {existing}",
                                  disposition="case_opened", case_id=existing, spotcheck=False)
            return {"alert_id": alert["id"], "disposition": "attached", "case_id": existing}

        try:
            r = self.assess(alert)
        except Exception as e:
            # Fail open to a person: an alert the agent could not triage becomes a case.
            case_id = self.store.create_case(f"Untriaged: {rule.get('description', 'alert')}"[:200],
                                             severity_from_level(level), "agent:triage",
                                             summary=f"Triage agent failed: {e}")
            self.store.link_alert(alert["id"], case_id)
            self.store.set_triage(alert["id"], verdict="needs_investigation", severity=severity_from_level(level),
                                  confidence=0.0, reasoning=f"agent error: {e}", disposition="error",
                                  case_id=case_id, spotcheck=False)
            return {"alert_id": alert["id"], "disposition": "error", "case_id": case_id, "error": str(e)}

        verdict = r["verdict"]
        confidence = clamp01(r.get("confidence"))
        model_severity = r["severity"] if r.get("severity") in SEVERITIES else "low"
        # Policy floor: the model may raise severity above what the rule level implies, never lower it.
        severity = max(model_severity, severity_from_level(level), key=SEVERITIES.index)
        can_autoclose = (verdict in {"false_positive", "benign"} and confidence >= self.s.autoclose_confidence
                         and level < self.s.never_autoclose_level)

        if can_autoclose:
            spot = self.rng.random() < self.s.spotcheck_rate
            self.store.set_triage(alert["id"], verdict=verdict, severity=severity, confidence=confidence,
                                  reasoning=r["reasoning"], disposition="auto_closed", case_id=None, spotcheck=spot)
            return {"alert_id": alert["id"], "disposition": "auto_closed", "verdict": verdict,
                    "confidence": confidence, "spotcheck": spot}

        related = self.store.find_recent_case_for_host(agent_name, self.s.correlation_minutes)
        # A serious alert doesn't disappear into a case that was already investigated and found harmless.
        if related and severity in ESCALATE and self.store.last_assessment(related) == "benign":
            related = None
        if related:
            return self._join_case(related, alert, r, verdict, severity, confidence, level)

        case_id = self.store.create_case(r.get("title") or rule.get("description", "Alert")[:200], severity,
                                         "agent:triage", summary=r["reasoning"], entities=r.get("entities"),
                                         mitre=r.get("mitre_techniques"), first_alert_at=alert.get("timestamp"))
        self.store.link_alert(alert["id"], case_id)
        self.store.add_timeline(case_id, "agent:triage", "alert",
                                {"alert_id": alert["id"], "rule": rule.get("description"), "level": level})
        self.store.add_timeline(case_id, "agent:triage", "agent",
                                {"verdict": verdict, "confidence": confidence, "reasoning": r["reasoning"],
                                 "next_step": r.get("next_step")})
        self.store.set_triage(alert["id"], verdict=verdict, severity=severity, confidence=confidence,
                              reasoning=r["reasoning"], disposition="case_opened", case_id=case_id, spotcheck=False)
        return {"alert_id": alert["id"], "disposition": "case_opened", "case_id": case_id, "verdict": verdict,
                "severity": severity, "confidence": confidence}

    def _join_case(self, case_id: int, alert: dict[str, Any], r: dict[str, Any], verdict: str, severity: str,
                   confidence: float, level: int) -> dict[str, Any]:
        """Add a triaged alert to an open case on the same host; raise the case's severity if this is worse."""
        case = self.store.get_case(case_id) or {}
        old = case.get("severity") if case.get("severity") in SEVERITIES else "low"
        new = max(old, severity, key=SEVERITIES.index)
        rule = alert.get("rule", {})
        self.store.link_alert(alert["id"], case_id)
        self.store.add_timeline(case_id, "agent:triage", "alert",
                                {"alert_id": alert["id"], "rule": rule.get("description"), "level": level,
                                 "note": "same host as this case, within the correlation window"})
        self.store.add_timeline(case_id, "agent:triage", "agent",
                                {"verdict": verdict, "confidence": confidence, "reasoning": r["reasoning"],
                                 "next_step": r.get("next_step")})
        if new != old:
            self.store.update_case(case_id, "agent:triage", severity=new)
        self.store.set_triage(alert["id"], verdict=verdict, severity=severity, confidence=confidence,
                              reasoning=r["reasoning"], disposition="case_opened", case_id=case_id, spotcheck=False)
        return {"alert_id": alert["id"], "disposition": "correlated", "case_id": case_id, "verdict": verdict,
                "severity": new, "confidence": confidence, "alert_severity": severity,
                "raised_from": old if new != old else None}

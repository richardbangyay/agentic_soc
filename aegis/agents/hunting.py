"""Threat hunting agent: tests a hypothesis across all endpoints and opens a case if it finds something.

Autonomy: runs on a schedule over the built-in hunt library, or on demand with an analyst's
hypothesis. It only reads data. Findings become cases for people and ideas for new detections.
"""

from __future__ import annotations

from typing import Any

from ..llm import AgentRunner, Tool
from ..store import Store
from ..tools import Toolkit
from .common import SEVERITIES, SOC_CONTEXT

HUNT_LIBRARY: list[dict[str, str]] = [
    {"id": "H-001", "mitre": "T1110", "hypothesis": "A source that failed many logins later logged in "
     "successfully (password spraying or brute force that worked)."},
    {"id": "H-002", "mitre": "T1136,T1098", "hypothesis": "A new local account was created or a user was "
     "added to an admin or sudo group outside a change window."},
    {"id": "H-003", "mitre": "T1053,T1543,T1547", "hypothesis": "New persistence: cron jobs, systemd units, "
     "Windows services, scheduled tasks or Run keys created on endpoints."},
    {"id": "H-004", "mitre": "T1059.001", "hypothesis": "PowerShell with encoded or obfuscated commands, or "
     "download cradles, ran on Windows endpoints."},
    {"id": "H-005", "mitre": "T1070", "hypothesis": "Logs were cleared or audit settings changed on any "
     "endpoint."},
    {"id": "H-006", "mitre": "T1071,T1105", "hypothesis": "Endpoints talked to IPs or domains with bad "
     "reputation."},
    {"id": "H-007", "mitre": "T1204,T1036", "hypothesis": "Binaries ran from temporary or user-writable "
     "folders, or with names that imitate system tools."},
    {"id": "H-008", "mitre": "T1078", "hypothesis": "An account logged in from a host or at a time that is "
     "rare for it (stack logins by user and host and look at the tail)."},
]

SYSTEM = f"""{SOC_CONTEXT}

You are the threat hunting agent. You test one hypothesis across all monitored endpoints using the
alert data. Hunt the way an experienced analyst does: stack values with aggregate_alerts and look
at the rare tail, pivot on anything odd, check reputation, and look at low-level alerts that
triage would ignore. Use long look-back windows (7 days, 10080 minutes) unless told otherwise.

Report honestly: most hunts find nothing, and "no evidence found, and here is what I checked" is
a good result. Also say what data was missing that would make the hunt stronger, and suggest new
detection rules when you see a pattern that should alert automatically."""

FINISH = Tool(
    "submit_hunt",
    "Record the hunt result.",
    {
        "type": "object",
        "properties": {
            "suspicious": {"type": "boolean", "description": "true if a person should look at a finding"},
            "severity": {"type": "string", "enum": SEVERITIES},
            "summary": {"type": "string"},
            "what_was_checked": {"type": "array", "items": {"type": "string"}},
            "findings": {"type": "array", "items": {
                "type": "object",
                "properties": {"description": {"type": "string"},
                               "alert_ids": {"type": "array", "items": {"type": "string"}},
                               "hosts": {"type": "array", "items": {"type": "string"}}},
                "required": ["description", "alert_ids", "hosts"], "additionalProperties": False}},
            "data_gaps": {"type": "array", "items": {"type": "string"}},
            "suggested_detections": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["suspicious", "severity", "summary", "what_was_checked", "findings", "data_gaps",
                     "suggested_detections"],
        "additionalProperties": False,
    },
    strict=True,
)


class HuntingAgent:
    def __init__(self, store: Store, runner: AgentRunner, toolkit: Toolkit):
        self.store = store
        self.runner = runner
        self.tk = toolkit

    def run(self, hypothesis: str, hunt_id: str = "adhoc") -> dict[str, Any]:
        r = self.runner.run("hunting", system=SYSTEM, prompt=f"Hunt {hunt_id}. Hypothesis: {hypothesis}",
                            tools=self.tk.read_tools(), finish=FINISH, effort="high", max_turns=30)
        case_id = None
        if r["suspicious"]:
            case_id = self.store.create_case(f"Hunt {hunt_id}: {r['summary'][:150]}", r["severity"], "agent:hunting",
                                             summary=r["summary"])
            for f in r["findings"]:
                self.store.add_timeline(case_id, "agent:hunting", "evidence", f)
                for aid in f["alert_ids"]:
                    self.store.link_alert(aid, case_id)
        self.store.add_hunt(f"{hunt_id}: {hypothesis}", r["summary"], r, case_id)
        r["case_id"] = case_id
        return r

    def run_library(self) -> list[dict[str, Any]]:
        out = []
        for h in HUNT_LIBRARY:
            try:
                out.append({"hunt": h["id"], **self.run(f"{h['hypothesis']} (MITRE {h['mitre']})", h["id"])})
            except Exception as e:
                out.append({"hunt": h["id"], "error": str(e)})
        return out

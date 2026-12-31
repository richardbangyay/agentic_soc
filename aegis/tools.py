"""Tools the agents can call. All of them read data or write to the case store.

None of them changes anything on an endpoint. Response actions can only be *proposed*
(see propose_action_tool); a person approves them in the approval queue.
"""

from __future__ import annotations

from typing import Any

from .intel import ThreatIntel
from .llm import Tool
from .response import ACTION_CATALOG
from .store import Store
from .wazuh import WazuhLike


def _obj(props: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {"type": "object", "properties": props, "required": required or [], "additionalProperties": False}


class Toolkit:
    def __init__(self, wazuh: WazuhLike, intel: ThreatIntel, store: Store):
        self.w = wazuh
        self.intel = intel
        self.store = store

    # ------------------------------------------------------------ read tools
    def search_alerts(self) -> Tool:
        return Tool(
            "search_alerts",
            "Search Wazuh alerts in the indexer. Combine filters as needed. `query` is OpenSearch query_string "
            "syntax over alert fields, e.g. 'data.srcip:203.0.113.7' or 'rule.groups:authentication_failed'. "
            "Returns newest first.",
            _obj({
                "query": {"type": "string", "description": "query_string query"},
                "agent": {"type": "string", "description": "agent name or id"},
                "rule_id": {"type": "string"},
                "min_level": {"type": "integer", "minimum": 0, "maximum": 16},
                "since_minutes": {"type": "integer", "minimum": 1, "maximum": 43200,
                                  "description": "look-back window, default 1440 (24 h)"},
                "size": {"type": "integer", "minimum": 1, "maximum": 100},
            }),
            lambda i: self.w.search_alerts(query=i.get("query"), agent=i.get("agent"), rule_id=i.get("rule_id"),
                                           min_level=i.get("min_level"), since_minutes=i.get("since_minutes", 1440),
                                           size=i.get("size", 20)),
        )

    def aggregate_alerts(self) -> Tool:
        return Tool(
            "aggregate_alerts",
            "Count alerts by the values of one field (top N), for stacking and outlier hunting. Useful fields: "
            "agent.name, rule.id, rule.description, data.srcip, data.dstuser, data.win.eventdata.image, "
            "syscheck.path, rule.mitre.id.",
            _obj({
                "field": {"type": "string"},
                "query": {"type": "string"},
                "min_level": {"type": "integer", "minimum": 0, "maximum": 16},
                "since_minutes": {"type": "integer", "minimum": 1, "maximum": 43200},
                "size": {"type": "integer", "minimum": 1, "maximum": 50},
            }, ["field"]),
            lambda i: self.w.aggregate_alerts(i["field"], query=i.get("query"),
                                              since_minutes=i.get("since_minutes", 1440),
                                              min_level=i.get("min_level"), size=i.get("size", 10)),
        )

    def get_alert(self) -> Tool:
        return Tool("get_alert", "Fetch one full Wazuh alert by id.", _obj({"alert_id": {"type": "string"}},
                                                                            ["alert_id"]),
                    lambda i: self.w.get_alert(i["alert_id"]) or {"error": "not found"})

    def list_agents(self) -> Tool:
        return Tool("list_agents", "List monitored endpoints (Wazuh agents) with OS, IP and status.", _obj({}),
                    lambda i: self.w.list_agents())

    def agent_info(self) -> Tool:
        return Tool("agent_info", "Asset context for one endpoint: OS, IP, groups, status, listening ports.",
                    _obj({"agent": {"type": "string", "description": "agent name or id"}}, ["agent"]),
                    lambda i: self.w.agent_info(i["agent"]) or {"error": "agent not found"})

    def vulnerabilities(self) -> Tool:
        return Tool("vulnerabilities", "Known vulnerabilities (CVE) detected on endpoints by Wazuh.",
                    _obj({"agent": {"type": "string"},
                          "min_severity": {"type": "string", "enum": ["Low", "Medium", "High", "Critical"]}}),
                    lambda i: self.w.vulnerabilities(i.get("agent"), i.get("min_severity")))

    def intel_lookup(self) -> Tool:
        return Tool("intel_lookup", "Threat intelligence reputation for an IP, domain, URL or file hash.",
                    _obj({"indicator": {"type": "string"}}, ["indicator"]),
                    lambda i: self.intel.lookup(i["indicator"]))

    def past_verdicts(self) -> Tool:
        def handler(i: dict[str, Any]) -> Any:
            rows = self.store.query(
                "SELECT alert_id, agent_name, verdict, confidence, reasoning, analyst_verdict FROM alerts "
                "WHERE rule_id=? AND verdict IS NOT NULL ORDER BY triaged_at DESC LIMIT 10", (str(i["rule_id"]),))
            return rows or {"note": "no earlier verdicts for this rule"}
        return Tool("past_verdicts",
                    "Earlier triage verdicts for the same Wazuh rule, including analyst corrections. Use for "
                    "consistency; analyst_verdict overrides the agent's verdict when they differ.",
                    _obj({"rule_id": {"type": "string"}}, ["rule_id"]), handler)

    def read_tools(self) -> list[Tool]:
        return [self.search_alerts(), self.aggregate_alerts(), self.get_alert(), self.list_agents(),
                self.agent_info(), self.vulnerabilities(), self.intel_lookup()]

    # ------------------------------------------------------------ case tools
    def get_case(self) -> Tool:
        def handler(i: dict[str, Any]) -> Any:
            cid = int(i["case_id"])
            case = self.store.get_case(cid)
            if not case:
                return {"error": "case not found"}
            return {"case": case, "timeline": self.store.timeline(cid)[-40:],
                    "alerts": [{k: a[k] for k in ("alert_id", "rule_id", "rule_level", "agent_name", "description",
                                                  "verdict", "received_at")} for a in self.store.case_alerts(cid)],
                    "actions": self.store.list_actions(case_id=cid)}
        return Tool("get_case", "Read a case: details, timeline, linked alerts and proposed actions.",
                    _obj({"case_id": {"type": "integer"}}, ["case_id"]), handler)

    def add_note(self, case_id: int, agent: str) -> Tool:
        def handler(i: dict[str, Any]) -> Any:
            self.store.add_timeline(case_id, f"agent:{agent}", i.get("kind", "evidence"),
                                    {"text": i["text"], "ts_of_event": i.get("event_time")})
            return {"ok": True}
        return Tool("add_timeline_entry", "Add a finding or evidence item to this case's timeline.",
                    _obj({"text": {"type": "string"}, "event_time": {"type": "string"},
                          "kind": {"type": "string", "enum": ["evidence", "note"]}}, ["text"]), handler)

    def propose_action(self, case_id: int, agent: str) -> Tool:
        def handler(i: dict[str, Any]) -> Any:
            action = i["action"]
            if action not in ACTION_CATALOG:
                return {"error": f"unknown action; choose one of {sorted(ACTION_CATALOG)}"}
            spec = ACTION_CATALOG[action]
            problem = spec.validate(i["target"], i.get("params") or {})
            if problem:
                return {"error": problem}
            dup = [a for a in self.store.list_actions(case_id=case_id)
                   if a["action"] == action and a["target"] == i["target"] and a["status"] in ("pending", "approved")]
            if dup:
                return {"note": f"already proposed as action #{dup[0]['id']} ({dup[0]['status']})"}
            aid = self.store.propose_action(case_id, action, i["target"], i.get("params") or {}, i["rationale"],
                                            i.get("evidence", ""), spec.risk, f"agent:{agent}")
            return {"action_id": aid, "status": "pending approval by an analyst"}
        return Tool(
            "propose_action",
            "Propose a response action for an analyst to approve. Nothing runs until a person approves it. "
            "Actions: " + "; ".join(f"{k}: {v.description}" for k, v in ACTION_CATALOG.items()),
            _obj({
                "action": {"type": "string", "enum": sorted(ACTION_CATALOG)},
                "target": {"type": "string", "description": "agent id for host actions, IP for block_ip, "
                                                            "user name for disable_account"},
                "params": {"type": "object", "description": "extra parameters, e.g. {\"agent_ids\": [\"001\"]} "
                                                            "for block_ip"},
                "rationale": {"type": "string"},
                "evidence": {"type": "string", "description": "alert ids and facts supporting the action"},
            }, ["action", "target", "rationale"]),
            handler,
        )

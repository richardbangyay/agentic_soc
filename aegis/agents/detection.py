"""Detection builder agent: drafts new or tuned Wazuh rules from cases, hunts and threat reports.

Autonomy: drafts only. Drafts are written to detections/drafts/ with test cases; a person reviews
and promotes them into detections/rules/ through a pull request, where CI validates them.
"""

from __future__ import annotations

from typing import Any

from ..detections import RULE_ID_MAX, DetectionRepo, run_cases, slugify, validate_tests, validate_xml
from ..llm import AgentRunner, Tool
from ..store import Store
from ..tools import Toolkit
from ..wazuh import WazuhLike
from .common import SOC_CONTEXT

SYSTEM = f"""{SOC_CONTEXT}

You are the detection engineering agent. You write Wazuh rules (XML) that detect the behaviour you
are given, with as few false positives as possible.

How to write a good Wazuh rule:
- Build on existing rules with <if_sid> or <if_group> so decoders and parent logic are reused.
  Use the logtest tool on a sample log line first: it shows which decoder and rule already fire and
  which fields are decoded, so you know the exact field names to match.
- Use <field name="..." type="pcre2">...</field> on decoded fields rather than <match> on raw text
  when you can.
- For volume-based detection use frequency and timeframe with <same_source_ip/> or <same_user/>.
- Rule ids must be free ids starting at the one given to you, and at most {RULE_ID_MAX}.
- Wrap rules in <group name="aegis,TAG,"> and add <mitre><id>Txxxx</id></mitre> and a clear
  <description>. Choose the level by impact: 3-5 informational, 6-9 suspicious, 10-12 likely
  malicious, 13-15 critical.
- Give test cases: at least one real-looking log line that must fire the rule, and at least one
  similar benign line that must not.
Call validate_rule until it passes before you submit."""


def _finish() -> Tool:
    return Tool(
        "submit_detection",
        "Submit the drafted rule for human review.",
        {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "rule_xml": {"type": "string"},
                "test_cases": {"type": "array", "items": {
                    "type": "object",
                    "properties": {"log": {"type": "string"},
                                   "log_format": {"type": "string"},
                                   "should_fire_rule_id": {"type": "string",
                                                           "description": "rule id that must fire, or empty"},
                                   "must_not_fire_rule_id": {"type": "string",
                                                             "description": "rule id that must not fire, or empty"}},
                    "required": ["log", "log_format", "should_fire_rule_id", "must_not_fire_rule_id"],
                    "additionalProperties": False}},
                "mitre_techniques": {"type": "array", "items": {"type": "string"}},
                "rationale": {"type": "string", "description": "what it detects, why, and expected false "
                                                               "positives"},
            },
            "required": ["name", "rule_xml", "test_cases", "mitre_techniques", "rationale"],
            "additionalProperties": False,
        },
        strict=True,
    )


def _tests_from_cases(cases: list[dict[str, Any]]) -> dict[str, Any]:
    out = []
    for c in cases:
        item: dict[str, Any] = {"log": c["log"], "log_format": c.get("log_format") or "syslog"}
        if c.get("should_fire_rule_id"):
            item["expect_rule_id"] = c["should_fire_rule_id"]
        elif c.get("must_not_fire_rule_id"):
            item["expect_not_rule_id"] = c["must_not_fire_rule_id"]
        out.append(item)
    return {"cases": out}


class DetectionAgent:
    def __init__(self, store: Store, runner: AgentRunner, toolkit: Toolkit, wazuh: WazuhLike, repo: DetectionRepo):
        self.store = store
        self.runner = runner
        self.tk = toolkit
        self.w = wazuh
        self.repo = repo

    def _tools(self) -> list[Tool]:
        existing = self.repo.existing_ids()

        def validate(i: dict[str, Any]) -> Any:
            v = validate_xml(i["rule_xml"], existing).as_dict()
            if i.get("test_cases"):
                v["test_errors"] = validate_tests(_tests_from_cases(i["test_cases"]), v["rule_ids"])
                v["ok"] = v["ok"] and not v["test_errors"]
            return v

        return [
            Tool("logtest", "Run one log line through the Wazuh analysis engine (current ruleset). Shows the "
                 "decoder, decoded fields and the rule that fires.",
                 {"type": "object", "properties": {"log": {"type": "string"},
                                                   "log_format": {"type": "string", "description": "syslog "
                                                                  "(default), json, eventchannel, ..."}},
                  "required": ["log"], "additionalProperties": False},
                 lambda i: self.w.logtest(i["log"], i.get("log_format", "syslog"))),
            Tool("validate_rule", "Check rule XML (and optional test cases) against the repository rules.",
                 {"type": "object", "properties": {"rule_xml": {"type": "string"},
                                                   "test_cases": {"type": "array", "items": {"type": "object"}}},
                  "required": ["rule_xml"], "additionalProperties": False}, validate),
            self.tk.search_alerts(),
            self.tk.get_case(),
        ]

    def draft(self, request: str, source: str = "analyst") -> dict[str, Any]:
        first_id = self.repo.next_free_id()
        prompt = (f"Draft a Wazuh detection for this request. The first free rule id is {first_id}.\n\n"
                  f"<request>\n{request}\n</request>")
        r = self.runner.run("detection", system=SYSTEM, prompt=prompt, tools=self._tools(), finish=_finish(),
                            effort="high", max_turns=24)
        tests = _tests_from_cases(r["test_cases"])
        v = validate_xml(r["rule_xml"], self.repo.existing_ids())
        problems = v.errors + validate_tests(tests, v.rule_ids)
        det_id = self.store.add_detection(r["name"], r["rule_xml"], tests["cases"], r["rationale"],
                                          r["mitre_techniques"], source)
        status = "draft" if not problems else "failed"
        self.store.update_detection(det_id, "agent:detection", status=status,
                                    test_result={"static": v.as_dict(), "test_errors": problems})
        path = self.repo.write_draft(det_id, slugify(r["name"]), r["rule_xml"], tests,
                                     {"name": r["name"], "rationale": r["rationale"], "mitre": r["mitre_techniques"],
                                      "source": source, "static_validation": v.as_dict()})
        return {"detection_id": det_id, "status": status, "problems": problems, "draft_dir": str(path), **r}

    def live_test(self, det_id: int) -> dict[str, Any]:
        """Run a draft's cases on the lab manager's *current* ruleset (after it has been deployed there)."""
        d = self.store.get_detection(det_id)
        if not d:
            raise ValueError(f"no detection {det_id}")
        res = run_cases(self.w, {"cases": d["test_events"]})
        self.store.update_detection(det_id, "system", status="tested" if res["passed"] else "failed",
                                    test_result=res)
        return res

"""Detection-as-code for Wazuh rules.

Layout:
  detections/rules/<id>-<slug>.xml   approved rules, merged into one Wazuh rule file on deploy
  detections/tests/<id>-<slug>.json  test cases for the rule (log lines that must or must not match)
  detections/drafts/<draft-id>/      drafts from the detection builder agent, waiting for review

A person promotes a draft into rules/ and tests/ through a pull request; CI runs `aegis detections
validate` on every change, and `aegis detections test` runs the cases against a lab Wazuh manager.
"""

from __future__ import annotations

import json
import re
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .wazuh import WazuhLike

RULE_ID_MIN, RULE_ID_MAX = 100100, 109999  # inside Wazuh's custom range 100000-120000
DEPLOY_FILENAME = "aegis_rules.xml"
MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


@dataclass
class ValidationResult:
    ok: bool
    rule_ids: list[int] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "rule_ids": self.rule_ids, "errors": self.errors, "warnings": self.warnings}


def parse_rules(xml: str) -> list[ET.Element]:
    # Wazuh rule files can hold several top-level <group> elements, so wrap before parsing.
    root = ET.fromstring(f"<root>{xml}</root>")
    return list(root.iter("rule"))


def validate_xml(xml: str, existing_ids: set[int] | None = None) -> ValidationResult:
    res = ValidationResult(ok=True)
    try:
        rules = parse_rules(xml)
    except ET.ParseError as e:
        return ValidationResult(ok=False, errors=[f"XML does not parse: {e}"])
    if not rules:
        res.errors.append("no <rule> elements found")
    root = ET.fromstring(f"<root>{xml}</root>")
    for g in root:
        if g.tag != "group":
            res.errors.append(f"top-level element must be <group>, found <{g.tag}>")
        elif not g.get("name", "").endswith(","):
            res.warnings.append("group name should end with a comma, e.g. name=\"aegis,\"")
    seen: set[int] = set()
    for r in rules:
        rid_raw = r.get("id", "")
        if not rid_raw.isdigit():
            res.errors.append(f"rule id {rid_raw!r} is not a number")
            continue
        rid = int(rid_raw)
        res.rule_ids.append(rid)
        if not RULE_ID_MIN <= rid <= RULE_ID_MAX:
            res.errors.append(f"rule {rid}: id must be between {RULE_ID_MIN} and {RULE_ID_MAX}")
        if rid in seen or (existing_ids and rid in existing_ids):
            res.errors.append(f"rule {rid}: duplicate id")
        seen.add(rid)
        level = r.get("level", "")
        if not level.isdigit() or not 0 <= int(level) <= 16:
            res.errors.append(f"rule {rid}: level must be 0-16")
        desc = r.find("description")
        if desc is None or not (desc.text or "").strip():
            res.errors.append(f"rule {rid}: missing <description>")
        matchers = {"if_sid", "if_group", "if_matched_sid", "if_matched_group", "match", "regex", "decoded_as",
                    "field", "program_name", "category", "srcip", "user"}
        if not any(r.find(m) is not None for m in matchers):
            res.errors.append(f"rule {rid}: needs at least one condition (if_sid, match, field, ...)")
        for m in r.iter("id"):
            if r.find("mitre") is not None and not MITRE_RE.match((m.text or "").strip()):
                res.errors.append(f"rule {rid}: MITRE id {m.text!r} is not like T1110 or T1059.001")
        if r.find("mitre") is None:
            res.warnings.append(f"rule {rid}: no <mitre> mapping")
    res.ok = not res.errors
    return res


def validate_tests(tests: dict[str, Any], rule_ids: list[int]) -> list[str]:
    errors = []
    cases = tests.get("cases")
    if not isinstance(cases, list) or not cases:
        return ["tests need a non-empty 'cases' list"]
    positives = 0
    for i, c in enumerate(cases):
        if not isinstance(c.get("log"), str) or not c["log"]:
            errors.append(f"case {i}: 'log' must be a non-empty string")
        if "expect_rule_id" in c:
            positives += 1
            if int(c["expect_rule_id"]) not in rule_ids:
                errors.append(f"case {i}: expect_rule_id {c['expect_rule_id']} is not a rule in this file")
        elif "expect_not_rule_id" not in c:
            errors.append(f"case {i}: needs expect_rule_id or expect_not_rule_id")
    if not positives:
        errors.append("at least one case must expect the rule to fire")
    return errors


class DetectionRepo:
    def __init__(self, root: str | Path = "detections"):
        self.root = Path(root)
        self.rules_dir = self.root / "rules"
        self.tests_dir = self.root / "tests"
        self.drafts_dir = self.root / "drafts"

    def rule_files(self) -> list[Path]:
        return sorted(self.rules_dir.glob("*.xml"))

    def existing_ids(self, exclude: Path | None = None) -> set[int]:
        ids: set[int] = set()
        for p in self.rule_files():
            if exclude and p.resolve() == exclude.resolve():
                continue
            try:
                ids.update(int(r.get("id")) for r in parse_rules(p.read_text()) if (r.get("id") or "").isdigit())
            except ET.ParseError:
                pass
        return ids

    def next_free_id(self) -> int:
        ids = self.existing_ids()
        return max([RULE_ID_MIN - 1, *ids]) + 1

    def combined_xml(self, extra: str | None = None) -> str:
        parts = [f"<!-- {p.name} -->\n{p.read_text().strip()}" for p in self.rule_files()]
        if extra:
            parts.append(extra.strip())
        return "<!-- Generated by aegis from detections/rules. Do not edit on the manager. -->\n" + \
            "\n\n".join(parts) + "\n"

    def validate_all(self) -> dict[str, Any]:
        report: dict[str, Any] = {"ok": True, "files": {}}
        all_ids: dict[int, str] = {}
        for p in self.rule_files():
            v = validate_xml(p.read_text())
            errors = list(v.errors)
            for rid in v.rule_ids:
                if rid in all_ids:
                    errors.append(f"rule {rid} also defined in {all_ids[rid]}")
                all_ids[rid] = p.name
            test_path = self.tests_dir / f"{p.stem}.json"
            if not test_path.exists():
                errors.append(f"missing tests file {test_path}")
            else:
                errors += validate_tests(json.loads(test_path.read_text()), v.rule_ids)
            report["files"][p.name] = {"errors": errors, "warnings": v.warnings, "rule_ids": v.rule_ids}
            if errors:
                report["ok"] = False
        return report

    def write_draft(self, draft_id: int, slug: str, rule_xml: str, tests: dict[str, Any], meta: dict[str, Any]
                    ) -> Path:
        d = self.drafts_dir / f"{draft_id:04d}-{slug}"
        d.mkdir(parents=True, exist_ok=True)
        (d / "rule.xml").write_text(rule_xml.strip() + "\n")
        (d / "tests.json").write_text(json.dumps(tests, indent=2) + "\n")
        (d / "meta.json").write_text(json.dumps(meta, indent=2) + "\n")
        return d

    def promote(self, draft_dir: Path) -> tuple[Path, Path]:
        rule_xml = (draft_dir / "rule.xml").read_text()
        v = validate_xml(rule_xml, self.existing_ids())
        if not v.ok:
            raise ValueError(f"draft does not validate: {v.errors}")
        stem = f"{min(v.rule_ids)}-{draft_dir.name.split('-', 1)[-1]}"
        self.rules_dir.mkdir(parents=True, exist_ok=True)
        self.tests_dir.mkdir(parents=True, exist_ok=True)
        rp, tp = self.rules_dir / f"{stem}.xml", self.tests_dir / f"{stem}.json"
        rp.write_text(rule_xml)
        tp.write_text((draft_dir / "tests.json").read_text())
        return rp, tp


def slugify(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:50] or "rule"


def windows_events_testable(wazuh: WazuhLike) -> bool:
    """Wazuh's rule tester reads a Windows event as plain JSON, which the Windows rules ignore. Only the throwaway CI
    server is changed to accept it (.github/workflows/ci.yml): on a real server that change breaks Windows alerts."""
    probe = json.dumps({"win": {"system": {"providerName": "aegis-probe"}}})
    return str((wazuh.logtest(probe).get("rule") or {}).get("id")) == "60000"


def run_cases(wazuh: WazuhLike, tests: dict[str, Any]) -> dict[str, Any]:
    """Run test cases through Wazuh logtest on the currently loaded ruleset."""
    results = []
    for c in tests.get("cases", []):
        out = wazuh.logtest(c["log"], c.get("log_format", "syslog"), c.get("location", "aegis-test"),
                            c.get("before", ()))
        fired = str((out.get("rule") or {}).get("id", ""))
        if "expect_rule_id" in c:
            passed = fired == str(c["expect_rule_id"])
        else:
            passed = fired != str(c["expect_not_rule_id"])
        results.append({"log": c["log"][:200], "fired_rule": fired or None, "passed": passed,
                        "expected": c.get("expect_rule_id") or f"not {c.get('expect_not_rule_id')}"})
    return {"passed": all(r["passed"] for r in results) and bool(results), "cases": results}


def deploy_and_test(wazuh: WazuhLike, repo: DetectionRepo, extra_xml: str | None = None,
                    extra_tests: dict[str, Any] | None = None, wait_seconds: int = 90,
                    require_windows: bool = False) -> dict[str, Any]:
    """Upload the combined rule file (plus an optional candidate) to a LAB manager, restart, run all tests."""
    wazuh.upload_rules(DEPLOY_FILENAME, repo.combined_xml(extra_xml))
    wazuh.restart_manager()
    deadline = time.time() + wait_seconds
    time.sleep(5)
    while True:  # wait for analysisd to come back
        try:
            wazuh.logtest("aegis readiness probe")
            break
        except Exception:
            if time.time() > deadline:
                raise
            time.sleep(3)
    report: dict[str, Any] = {"passed": True, "files": {}}
    for p in repo.rule_files():
        tp = repo.tests_dir / f"{p.stem}.json"
        if tp.exists():
            tests = json.loads(tp.read_text())
            if tests.get("windows_events") and not require_windows and not windows_events_testable(wazuh):
                report["files"][p.name] = {"skipped": "Windows events can only be tested on the CI server"}
                continue
            r = run_cases(wazuh, tests)
            report["files"][p.name] = r
            report["passed"] &= r["passed"]
    if extra_tests:
        r = run_cases(wazuh, extra_tests)
        report["files"]["candidate"] = r
        report["passed"] &= r["passed"]
    return report

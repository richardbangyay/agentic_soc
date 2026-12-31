from __future__ import annotations

import shutil
from pathlib import Path

from aegis.detections import DetectionRepo, validate_tests, validate_xml

from .conftest import ROOT, make_soc, reply, tool_use

GOOD = """<group name="aegis,test,">
  <rule id="100150" level="10">
    <if_sid>5715</if_sid>
    <match>Accepted password for root</match>
    <description>root password login</description>
    <mitre><id>T1078.003</id></mitre>
  </rule>
</group>"""


def test_repo_rules_validate():
    rep = DetectionRepo(ROOT / "detections").validate_all()
    assert rep["ok"], rep


def test_static_checks():
    assert validate_xml(GOOD).ok
    assert not validate_xml(GOOD.replace("100150", "5000")).ok            # outside custom range
    assert not validate_xml(GOOD, existing_ids={100150}).ok               # duplicate
    assert not validate_xml(GOOD.replace("<description>root password login</description>", "")).ok
    assert not validate_xml(GOOD.replace("T1078.003", "lateral")).ok
    assert not validate_xml("<group><rule id=").ok
    assert validate_tests({"cases": [{"log": "x", "expect_not_rule_id": "100150"}]}, [100150])  # needs a positive
    assert not validate_tests({"cases": [{"log": "x", "expect_rule_id": "100150"}]}, [100150])


def test_draft_and_promote(settings, tmp_path: Path):
    shutil.copytree(ROOT / "detections", tmp_path / "detections", dirs_exist_ok=True)
    draft = {"name": "Root password login", "rule_xml": GOOD, "test_cases": [
        {"log": "Dec  6 14:05:02 web-01 sshd[1]: Accepted password for root from 203.0.113.45 port 1 ssh2",
         "log_format": "syslog", "should_fire_rule_id": "100150", "must_not_fire_rule_id": ""},
        {"log": "Dec  6 14:05:02 web-01 sshd[1]: Accepted password for bob from 10.0.0.1 port 1 ssh2",
         "log_format": "syslog", "should_fire_rule_id": "", "must_not_fire_rule_id": "100150"}],
        "mitre_techniques": ["T1078.003"], "rationale": "root should never log in with a password"}

    def script(req):
        if len(req["messages"]) == 1:
            return reply(tool_use("validate_rule", {"rule_xml": GOOD}))
        return reply(tool_use("submit_detection", draft))
    soc, _ = make_soc(settings, script)
    out = soc.detection.draft("detect root password logins")
    assert out["status"] == "draft", out["problems"]
    rp, tp = soc.repo.promote(Path(out["draft_dir"]))
    assert rp.name.startswith("100150-") and tp.exists()
    assert soc.repo.validate_all()["ok"]
    assert soc.repo.next_free_id() == max(soc.repo.existing_ids()) + 1 > 100150

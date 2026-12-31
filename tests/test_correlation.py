from __future__ import annotations

import pytest

from .conftest import load_alert, make_soc
from .test_pipeline import full_script, triage_result


def test_rule_level_sets_a_severity_floor(settings):
    # lab-006 is a level 12 VirusTotal alert: the model says "medium", policy keeps it at "high"
    soc, _ = make_soc(settings, full_script(triage_result("true_positive", 0.9, severity="medium")))
    res = soc.process_alert(load_alert("lab-006"))
    assert res["severity"] == "high"
    assert soc.store.get_case(res["case_id"])["severity"] == "high"
    assert res["investigation"] == "likely_incident"     # high cases go on to investigation


def test_alerts_on_the_same_host_join_one_case_and_raise_it(settings):
    soc, client = make_soc(settings, full_script(triage_result("needs_investigation", 0.6, severity="medium")))
    first = soc.process_alert(load_alert("lab-001"))      # level 5, web-01 -> medium case, not escalated
    assert first["disposition"] == "case_opened" and first["severity"] == "medium"
    assert "investigation" not in first
    second = soc.process_alert(load_alert("lab-004"))     # level 8, web-01 -> joins, stays medium
    assert second["disposition"] == "correlated" and second["case_id"] == first["case_id"]
    assert "investigation" not in second
    third = soc.process_alert(load_alert("lab-006"))      # level 12, web-01 -> joins and raises to high
    assert third["disposition"] == "correlated" and third["case_id"] == first["case_id"]
    assert third["raised_from"] == "medium" and third["severity"] == "high"
    assert third["investigation"] == "likely_incident" and third["proposed_actions"]
    assert len(soc.store.list_cases()) == 1
    assert len(soc.store.case_alerts(first["case_id"])) == 3


def test_other_hosts_and_old_cases_do_not_join(settings):
    from dataclasses import replace
    soc, _ = make_soc(settings, full_script(triage_result("needs_investigation", 0.6, severity="medium")))
    a = soc.process_alert(load_alert("lab-001"))          # web-01
    b = soc.process_alert(load_alert("lab-010"))          # db-01
    assert a["case_id"] != b["case_id"]
    soc2, _ = make_soc(replace(settings, correlation_minutes=0),
                       full_script(triage_result("needs_investigation", 0.6, severity="medium")))
    c = soc2.process_alert(load_alert("lab-001"))
    d = soc2.process_alert(load_alert("lab-004"))
    assert c["case_id"] != d["case_id"]


def settings_scan_alert(n, level=7, agent="web-01"):
    return {"id": f"sca-{n}", "timestamp": f"2026-12-30T21:3{n}:00.000+0000", "agent": {"id": "001", "name": agent},
            "rule": {"id": "19007", "level": level, "groups": ["sca", "gdpr_IV_35.7.d"],
                     "description": f"CIS Microsoft Windows 11 benchmark: check {n}"}}


def test_settings_scan_costs_nothing_and_does_not_take_over_an_attack(settings):
    soc, client = make_soc(settings, full_script(triage_result("true_positive", 0.9, severity="high")))
    for n in range(5):
        assert soc.process_alert(settings_scan_alert(n))["disposition"] == "configuration_check"
    assert client.requests == [] and soc.store.list_cases() == []
    assert {a["disposition"] for a in soc.store.list_alerts()} == {"configuration_check"}   # still on record
    attack = soc.process_alert(load_alert("lab-006"))
    assert attack["disposition"] == "case_opened" and attack["proposed_actions"]
    soc.process_alert(settings_scan_alert(5))
    assert len(soc.store.case_alerts(attack["case_id"])) == 1


def test_a_very_severe_settings_alert_is_still_triaged(settings):
    soc, client = make_soc(settings, full_script(triage_result("needs_investigation", 0.6, severity="medium")))
    assert soc.process_alert(settings_scan_alert(1, level=12))["disposition"] == "case_opened"
    assert client.requests


def _open_high_case(soc, assessment):
    """A high case on web-01 whose investigation (if any) has already ended."""
    case_id = soc.store.create_case("A service is not disabled", "high", "agent:triage")
    first = load_alert("lab-001")
    soc.store.add_alert(first)
    soc.store.link_alert(first["id"], case_id)
    if assessment:
        soc.store.add_timeline(case_id, "agent:investigation", "agent", {"assessment": assessment})
    return case_id


def test_an_attack_gets_its_own_case_when_the_open_one_was_harmless(settings):
    soc, _ = make_soc(settings, full_script(triage_result("true_positive", 0.9, severity="medium")))
    harmless = _open_high_case(soc, "benign")
    assert soc.process_alert(load_alert("lab-004"))["case_id"] == harmless     # medium: joins as before
    res = soc.process_alert(load_alert("lab-006"))                             # level 12
    assert res["disposition"] == "case_opened" and res["case_id"] != harmless
    assert res["investigation"] == "likely_incident" and res["proposed_actions"]


@pytest.mark.parametrize("assessment", [None, "inconclusive"])
def test_a_serious_alert_restarts_an_unfinished_investigation(settings, assessment):
    soc, _ = make_soc(settings, full_script(triage_result("true_positive", 0.9, severity="medium")))
    case_id = _open_high_case(soc, assessment)
    res = soc.process_alert(load_alert("lab-006"))
    assert res["disposition"] == "correlated" and res["case_id"] == case_id and res["raised_from"] is None
    assert res["investigation"] == "likely_incident" and res["proposed_actions"]


def test_a_serious_alert_does_not_repeat_a_finished_investigation(settings):
    soc, _ = make_soc(settings, full_script(triage_result("true_positive", 0.9, severity="medium")))
    _open_high_case(soc, "confirmed_incident")
    assert "investigation" not in soc.process_alert(load_alert("lab-006"))

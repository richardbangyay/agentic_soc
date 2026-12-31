from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime

from fastapi.testclient import TestClient

from aegis import executive
from aegis.web import create_app

from .conftest import make_soc
from .test_showcase import _settings


def test_times_read_naturally():
    assert executive.nicetime("1765152900") == "Dec 8, 00:15 UTC"
    assert executive.nicetime(1765152900123) == "Dec 8, 00:15 UTC"
    assert executive.nicetime("2026-12-08T00:15:07Z") == "Dec 8, 00:15:07 UTC"
    assert executive.nicetime("shortly after") == "shortly after"
    assert executive.ago("2026-12-08T00:00:00+00:00", now=datetime(2026, 12, 8, 3, tzinfo=UTC)) == "3 hours ago"
    assert executive.duration("2026-12-08T00:15:00+00:00", "2026-12-08T00:24:30+00:00") == "9 minutes"


def _case(soc):
    cid = soc.store.create_case("web-01: SSH brute force then backdoor account", "critical", "agent:triage",
                                summary="An attacker guessed a password and added a hidden admin account.",
                                entities={"hosts": ["web-01"], "users": ["deploy", "sysupdate"], "ips": ["172.18.0.9"]})
    soc.store.add_timeline(cid, "agent:investigation", "agent", {
        "summary": "x", "assessment": "confirmed_incident", "attack_stage": "persistence",
        "root_cause": "A weak password on the deploy account.",
        "timeline": [{"time": "1765152900", "event": "Password guessing from 172.18.0.9", "evidence": "a1"}]})
    soc.store.propose_action(cid, "disable_account", "sysupdate", {"agent_ids": ["001"]},
                             "Lock the backdoor account.", "a2", "high", "agent:response")
    return cid


def test_case_opens_in_executive_view_with_analyst_view_kept(settings):
    soc, _ = make_soc(settings, lambda req: None)
    c = TestClient(create_app(settings, soc))
    cid = _case(soc)
    page = c.get(f"/cases/{cid}", auth=("alice", "pw")).text
    assert "Confirmed attack" in page and "Setting up a way back in" in page
    assert "Lock the user account “sysupdate”" in page and "Waiting for a person to approve" in page
    assert "Dec 8, 00:15 UTC" in page and "1765152900" not in page
    assert "Technical details</a>" in page and "<pre>" not in page
    analyst = c.get(f"/cases/{cid}?view=analyst", auth=("alice", "pw")).text
    assert "Entities" in analyst and "Timeline" in analyst and "Executive summary</a>" in analyst


def test_executive_view_can_be_switched_off(settings):
    s = replace(settings, executive_view=False)
    soc, _ = make_soc(s, lambda req: None)
    cid = _case(soc)
    assert "Entities" in TestClient(create_app(s, soc)).get(f"/cases/{cid}", auth=("alice", "pw")).text


def test_every_showcase_case_renders_in_both_views(settings, tmp_path):
    c = TestClient(create_app(_settings(settings, tmp_path)))
    for case in c.get("/api/cases", auth=("alice", "pw")).json():
        for view in ("", "?view=analyst"):
            assert c.get(f"/cases/{case['id']}{view}", auth=("alice", "pw")).status_code == 200


def test_long_text_folds_and_noted_times_parse():
    assert executive.nicetime("2026-12-06T14:02:11 (host syslog; indexed 22:38:35Z)") == "Dec 6, 14:02:11 UTC"
    head, rest = executive.brief("One. Two. Three is long.", 2)
    assert head == "One. Two." and rest == "Three is long."
    assert executive.action_words({"action": "isolate_host", "target": "001"}, ["web-01"]) == \
        "Cut computer web-01 off the network"

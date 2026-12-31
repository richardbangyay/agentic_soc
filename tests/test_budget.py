from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest

from aegis.llm import BudgetExceeded, Tool

from .conftest import make_soc, text


def _reply_with_cost():
    # 5,000 input tokens at $4/M + 1,000 output at $20/M = $0.04 per call
    usage = SimpleNamespace(input_tokens=5000, output_tokens=1000, cache_creation_input_tokens=0,
                            cache_read_input_tokens=0)
    return SimpleNamespace(content=[text("thinking it over")], stop_reason="end_turn", model="claude-opus-5-5",
                           stop_details=None, usage=usage)


FINISH = Tool("finish", "done", {"type": "object"})


def test_daily_budget_stops_agents_and_polling(settings):
    soc, client = make_soc(replace(settings, daily_budget_usd=0.05), lambda req: _reply_with_cost())
    with pytest.raises(BudgetExceeded):
        soc.runner.run("triage", system="x", prompt="y", tools=[], finish=FINISH)
    assert len(client.requests) == 2  # the third call is refused once $0.08 > $0.05
    assert soc.runner.spent_today() == pytest.approx(0.08)
    assert soc.over_budget()
    assert soc.poll_once() == []
    assert any(r["event"] == "agent.error" and "spending cap" in r["details"] for r in soc.store.audit_log())


def test_no_budget_means_no_cap(settings):
    soc, client = make_soc(settings, lambda req: _reply_with_cost())
    with pytest.raises(Exception):  # noqa: B017 - stops for not calling finish, not for budget
        soc.runner.run("triage", system="x", prompt="y", tools=[], finish=FINISH)
    assert len(client.requests) == 3
    assert not soc.over_budget()


def test_alerts_wait_in_wazuh_when_the_budget_runs_out_during_a_poll(settings):
    soc, _ = make_soc(replace(settings, daily_budget_usd=0.05), lambda req: _reply_with_cost())
    alerts = [{"id": f"a{n}", "timestamp": "2026-12-30T21:58:00.000+0000", "agent": {"name": "laptop"},
               "rule": {"id": str(100300 + n), "level": 8, "description": "x"}} for n in range(4)]
    soc.wazuh.alerts = alerts
    soc.store.set_kv("last_alert_ts", "2026-12-30T21:00:00.000+0000")
    assert [r["disposition"] for r in soc.poll_once()] == ["error"]     # the one being triaged goes to a person
    assert len(soc.store.list_cases()) == 1
    assert soc.poll_once() == []
    soc.s.daily_budget_usd = 0                                          # a new day
    assert [r["alert_id"] for r in soc.poll_once()] == ["a1", "a2", "a3"]   # none lost, same second or not

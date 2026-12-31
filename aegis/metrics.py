"""SOC metrics: response times, triage quality, agent health, detection coverage, exposure and compliance."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from statistics import mean, median
from typing import Any

from .detections import DetectionRepo, parse_rules
from .store import OPEN_STATUSES, Store
from .wazuh import WazuhLike

FP_FAMILY = {"false_positive", "benign"}


def _ts(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=UTC)
    except ValueError:
        return None


def _minutes(pairs: list[tuple[str | None, str | None]]) -> dict[str, float | int | None]:
    vals = []
    for a, b in pairs:
        da, db = _ts(a), _ts(b)
        if da and db and db >= da:
            vals.append((db - da).total_seconds() / 60)
    if not vals:
        return {"n": 0, "mean_min": None, "median_min": None}
    return {"n": len(vals), "mean_min": round(mean(vals), 1), "median_min": round(median(vals), 1)}


def period(days: int = 7) -> tuple[str, str]:
    end = datetime.now(UTC)
    return (end - timedelta(days=days)).isoformat(timespec="seconds"), end.isoformat(timespec="seconds")


def compute(store: Store, wazuh: WazuhLike | None, start: str, end: str,
            repo: DetectionRepo | None = None) -> dict[str, Any]:
    m: dict[str, Any] = {"period": {"start": start, "end": end}}

    alerts = store.query("SELECT * FROM alerts WHERE received_at>=? AND received_at<?", (start, end))
    by_disp: dict[str, int] = {}
    for a in alerts:
        by_disp[a["disposition"] or "pending"] = by_disp.get(a["disposition"] or "pending", 0) + 1
    triaged = len(alerts) - by_disp.get("configuration_check", 0)   # settings scan findings get no triage
    checked = [a for a in alerts if a["spotcheck"] and a["analyst_verdict"]]
    agree = [a for a in checked if (a["analyst_verdict"] in FP_FAMILY) == (a["verdict"] in FP_FAMILY)]
    m["triage"] = {
        "alerts": len(alerts),
        "by_disposition": by_disp,
        "auto_close_rate": round(by_disp.get("auto_closed", 0) / triaged, 3) if triaged else None,
        "spot_checks_reviewed": len(checked),
        "spot_check_agreement": round(len(agree) / len(checked), 3) if checked else None,
        "spot_checks_waiting": len([a for a in alerts if a["spotcheck"] and not a["analyst_verdict"]]),
        "time_to_triage": _minutes([(a["received_at"], a["triaged_at"]) for a in alerts]),
    }

    cases = store.query("SELECT * FROM cases WHERE created_at>=? AND created_at<?", (start, end))
    sev: dict[str, int] = {}
    for c in cases:
        sev[c["severity"]] = sev.get(c["severity"], 0) + 1
    contain_pairs = []
    for c in cases:
        first = store.query("SELECT MIN(executed_at) AS t FROM actions WHERE case_id=? AND status='executed'",
                            (c["id"],))
        contain_pairs.append((c["created_at"], first[0]["t"] if first else None))
    m["cases"] = {
        "opened": len(cases),
        "closed": len([c for c in cases if c["status"] == "closed"]),
        "open_now": len(store.list_cases(status=OPEN_STATUSES)),
        "by_severity": sev,
        "time_to_detect": _minutes([(c["first_alert_at"], c["created_at"]) for c in cases]),
        "time_to_contain": _minutes(contain_pairs),
        "time_to_close": _minutes([(c["created_at"], c["closed_at"]) for c in cases]),
    }

    actions = store.query("SELECT * FROM actions WHERE proposed_at>=? AND proposed_at<?", (start, end))
    act_status: dict[str, int] = {}
    for a in actions:
        act_status[a["status"]] = act_status.get(a["status"], 0) + 1
    m["response"] = {
        "actions_proposed": len(actions),
        "by_status": act_status,
        "approval_latency": _minutes([(a["proposed_at"], a["decided_at"]) for a in actions]),
        "pending_now": len(store.list_actions(status="pending")),
    }

    usage = store.query("SELECT agent, COUNT(*) AS calls, SUM(input_tokens) AS input_tokens, "
                        "SUM(output_tokens) AS output_tokens, SUM(tool_calls) AS tool_calls FROM llm_usage "
                        "WHERE ts>=? AND ts<? GROUP BY agent", (start, end))
    problems = store.query("SELECT actor, event, COUNT(*) AS n FROM audit WHERE ts>=? AND ts<? AND event IN "
                           "('agent.refusal','agent.error','tool.error') GROUP BY actor, event", (start, end))
    m["agents"] = {"usage": usage, "problems": problems}

    hunts = store.query("SELECT * FROM hunts WHERE created_at>=? AND created_at<?", (start, end))
    m["hunting"] = {"hunts_run": len(hunts), "with_findings": len([h for h in hunts if h["case_id"]])}

    if repo is not None:
        techniques: set[str] = set()
        n_rules = 0
        for p in repo.rule_files():
            for r in parse_rules(p.read_text()):
                n_rules += 1
                techniques.update((i.text or "").strip() for i in r.iter("id") if (i.text or "").strip())
        drafts = store.query("SELECT status, COUNT(*) AS n FROM detections GROUP BY status")
        m["detection_engineering"] = {"custom_rules": n_rules, "mitre_techniques_covered": sorted(techniques),
                                      "drafts_by_status": {d["status"]: d["n"] for d in drafts}}

    if wazuh is not None:
        try:
            agents = wazuh.list_agents()
            status: dict[str, int] = {}
            for a in agents:
                status[a.get("status", "unknown")] = status.get(a.get("status", "unknown"), 0) + 1
            vulns = wazuh.vulnerabilities(size=500)
            vsev: dict[str, int] = {}
            for v in vulns:
                s = ((v.get("vulnerability") or {}).get("severity")) or "unknown"
                vsev[s] = vsev.get(s, 0) + 1
            m["exposure"] = {"endpoints": len(agents), "endpoints_by_status": status,
                             "vulnerabilities_by_severity": vsev}
            mins = int((_ts(end) - _ts(start)).total_seconds() // 60)  # type: ignore[operator]
            m["compliance"] = {
                fw: wazuh.aggregate_alerts(f"rule.{fw}", since_minutes=mins, size=10)
                for fw in ("pci_dss", "nist_800_53", "gdpr", "hipaa")
            }
            m["mitre_seen"] = wazuh.aggregate_alerts("rule.mitre.id", since_minutes=mins, size=15)
        except Exception as e:  # metrics should still render if Wazuh is down
            m["exposure"] = {"error": str(e)[:300]}
    return json.loads(json.dumps(m, default=str))

"""Plain-English helpers for the executive case view (aegis/templates/case_exec.html).

The executive view is the default case page for non-technical visitors. The original analyst page is kept,
unchanged, at /cases/<id>?view=analyst.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

STATUS_WORDS = {
    "open": "New, waiting for review",
    "investigating": "Being investigated",
    "contained": "Contained",
    "closed": "Closed",
}

ACTION_WORDS = {
    "block_ip": "Block network address {target}",
    "unblock_ip": "Unblock network address {target}",
    "isolate_host": "Cut computer {target} off the network",
    "release_host": "Reconnect computer {target} to the network",
    "disable_account": "Lock the user account “{target}”",
    "enable_account": "Unlock the user account “{target}”",
}

IMPACT_WORDS = {"low": "Low business impact", "medium": "Some business impact", "high": "High business impact"}

STAGE_WORDS = {
    "reconnaissance": "Scouting the target", "initial_access": "Breaking in", "execution": "Running malicious code",
    "persistence": "Setting up a way back in", "privilege_escalation": "Gaining administrator rights",
    "defense_evasion": "Hiding from defences", "credential_access": "Stealing passwords",
    "discovery": "Exploring the network", "lateral_movement": "Spreading to other computers",
    "collection": "Gathering data", "command_and_control": "Taking remote control",
    "exfiltration": "Stealing data", "impact": "Causing damage",
}

ASSESSMENT_WORDS = {
    "confirmed_incident": "Confirmed attack", "likely_incident": "Likely attack",
    "inconclusive": "Not yet clear", "benign": "Harmless activity",
}


LEADING_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?")


def to_datetime(value: Any) -> datetime | None:
    """Parse the time formats the agents and Wazuh produce: ISO 8601 (possibly followed by a note, as in
    '2026-12-06T14:02:11 (host syslog)'), or Unix seconds or milliseconds."""
    if value is None or value == "":
        return None
    s = str(value).strip()
    m = LEADING_ISO.match(s)
    if m:
        s = m.group(0)
    try:
        if s.replace(".", "", 1).isdigit():
            n = float(s)
            return datetime.fromtimestamp(n / 1000 if n > 1e11 else n, UTC)
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except (ValueError, OverflowError, OSError):
        return None


def nicetime(value: Any, seconds: bool = True) -> str:
    """'Dec 8, 00:15 UTC' (with seconds when it's a precise event time and seconds=True), or the original text
    if unparseable. The executive view leaves seconds out; the technical view keeps the raw times."""
    dt = to_datetime(value)
    if dt is None:
        return str(value or "")
    dt = dt.astimezone(UTC)
    return f"{dt:%b} {dt.day}, {dt:%H:%M:%S} UTC" if dt.second and seconds else f"{dt:%b} {dt.day}, {dt:%H:%M} UTC"


def ago(value: Any, now: datetime | None = None) -> str:
    dt = to_datetime(value)
    if dt is None:
        return ""
    secs = int(((now or datetime.now(UTC)) - dt).total_seconds())
    if secs < 90:
        return "just now"
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if secs >= size:
            n = secs // size
            return f"{n} {unit}{'s' if n != 1 else ''} ago"
    return ""


def duration(start: Any, end: Any) -> str:
    a, b = to_datetime(start), to_datetime(end)
    if a is None or b is None or b < a:
        return ""
    secs = int((b - a).total_seconds())
    if secs < 60:
        return f"{secs} seconds"
    if secs < 7200:
        return f"{secs // 60} minutes"
    return f"{secs // 3600} hours"


def brief(text: Any, sentences: int = 2) -> tuple[str, str]:
    """Split text into its first few sentences and the rest, so long agent write-ups can be folded away."""
    t = str(text or "").strip()
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z(])", t)
    if len(parts) <= sentences:
        return t, ""
    return " ".join(parts[:sentences]), " ".join(parts[sentences:])


def action_words(a: dict[str, Any], hosts: list[str] | None = None) -> str:
    target = str(a.get("target", ""))
    if a.get("action") in ("isolate_host", "release_host") and target.isdigit() and len(hosts or []) == 1:
        target = hosts[0]  # type: ignore[index]  # an agent id like "001": show the computer's name instead
    template = ACTION_WORDS.get(a.get("action", ""), "{action} {target}")
    return template.format(target=target, action=str(a.get("action", "")).replace("_", " ").capitalize())


def action_state(a: dict[str, Any]) -> tuple[str, str]:
    """(css class, plain words) for an action's status."""
    status = a.get("status")
    if status == "pending":
        return "wait", "Waiting for a person to approve"
    if status == "rejected":
        return "no", f"Declined by {a.get('decided_by') or 'an analyst'}"
    if status == "executed":
        simulated = '"simulated": true' in str(a.get("result") or "")
        return "ok", f"Approved by {a.get('decided_by')} and {'simulated' if simulated else 'done'}"
    if status == "failed":
        return "no", f"Approved by {a.get('decided_by')}, but it could not be carried out"
    return "wait", f"Approved by {a.get('decided_by')}, starting"


RISK_ORDER = {"low": 0, "medium": 1, "high": 2}
EFB_RULES = range(100200, 100300)  # detections/rules/100200-jamf-ipad-efb.xml


def is_efb(case: dict[str, Any], alerts: list[dict[str, Any]]) -> bool:
    """A case about a Jamf-managed EFB iPad: its alerts come from the EFB rule group, or a host is an EFB iPad."""
    for a in alerts:
        rid = str(a.get("rule_id") or "")
        if rid.isdigit() and int(rid) in EFB_RULES:
            return True
    hosts = (case.get("entities") or {}).get("hosts", []) + [a.get("agent_name") or "" for a in alerts]
    return any("efb" in str(h).lower() for h in hosts)


def next_step(case: dict[str, Any], actions: list[dict[str, Any]], investigated: bool, efb: bool) -> str:
    """The one thing that has to happen next, in plain words."""
    status = case.get("status")
    pending = sum(1 for a in actions if a.get("status") == "pending")
    if status == "closed":
        return "Nothing. The case is closed."
    if pending:
        return f"An approver decides on the {pending} proposed action{'s' if pending != 1 else ''} below."
    if status == "contained" or any(a.get("status") == "executed" for a in actions):
        return "Check that the threat is gone, then close the case and record how that was verified."
    if efb:
        return "The EFB administrator and flight operations follow the walkthrough below."
    if investigated:
        return "An analyst reviews the findings and decides whether a response is needed."
    return "The AI is still investigating. No decision is needed yet."


def story(case: dict[str, Any], timeline: list[dict[str, Any]], alerts: list[dict[str, Any]],
          actions: list[dict[str, Any]]) -> dict[str, Any]:
    """Everything the executive view shows, in plain terms."""
    investigation = next((t["content"] for t in reversed(timeline)
                          if t["actor"] == "agent:investigation" and t["kind"] == "agent"
                          and isinstance(t["content"], dict) and "summary" in t["content"]), None)
    plan = next((t["content"] for t in reversed(timeline)
                 if t["actor"] == "agent:response" and t["kind"] == "agent"
                 and isinstance(t["content"], dict) and "plan" in t["content"]), None)
    if investigation and investigation.get("timeline"):
        steps = [{"time": nicetime(s.get("time"), seconds=False), "event": s.get("event", "")}
                 for s in investigation["timeline"]]
    else:
        steps = [{"time": nicetime(a.get("received_at"), seconds=False), "event": a.get("description", "")}
                 for a in alerts]
    entities = case.get("entities") or {}
    first_alert = alerts[0]["received_at"] if alerts else case.get("created_at")
    first_proposal = min((a["proposed_at"] for a in actions if a.get("proposed_at")), default=None)
    efb = is_efb(case, alerts)
    risks = [a.get("risk") for a in actions if a.get("status") == "pending"] or [a.get("risk") for a in actions]
    top_risk = max(risks, key=lambda r: RISK_ORDER.get(str(r), -1), default=None)
    return {
        "efb": efb,
        "owner": case.get("assignee") or "Not assigned yet: the SOC on-call analyst",
        "next_step": next_step(case, actions, investigation is not None, efb),
        "impact": IMPACT_WORDS.get(str(top_risk), "Not assessed yet") if top_risk else (
            "No response proposed yet" if not efb else "The iPad can't be trusted for flight use until it is fixed"),
        "resolution": case.get("resolution") or "",
        "status": STATUS_WORDS.get(case.get("status", ""), case.get("status", "")),
        "assessment": ASSESSMENT_WORDS.get((investigation or {}).get("assessment", ""), ""),
        "stage": STAGE_WORDS.get((investigation or {}).get("attack_stage", ""), ""),
        "root_cause": (investigation or {}).get("root_cause", ""),
        "plan": (plan or {}).get("plan", ""),
        "follow_up": (plan or {}).get("follow_up", []),
        "steps": steps,
        "hosts": entities.get("hosts", []),
        "users": entities.get("users", []),
        "ips": entities.get("ips", []),
        "alert_count": len(alerts),
        "detected": nicetime(case.get("created_at"), seconds=False),
        "detected_ago": ago(case.get("created_at")),
        "time_to_plan": duration(first_alert, first_proposal),
        "pending": sum(1 for a in actions if a.get("status") == "pending"),
    }

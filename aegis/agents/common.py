"""Shared pieces for the agents."""

from __future__ import annotations

import json
from typing import Any

SEVERITIES = ["low", "medium", "high", "critical"]

ENTITIES_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {k: {"type": "array", "items": {"type": "string"}}
                   for k in ("hosts", "users", "ips", "domains", "files", "processes", "hashes")},
    "required": ["hosts", "users", "ips", "domains", "files", "processes", "hashes"],
    "additionalProperties": False,
}

SOC_CONTEXT = (
    "You work in the Ascend Aegis security operations centre, which monitors customer endpoints and cloud "
    "services with Wazuh. You are one of several AI agents; analysts supervise you. Be precise, cite alert ids, "
    "and say what you are unsure about. Map behaviour to MITRE ATT&CK technique ids when you can. Never invent "
    "data: if a tool returns nothing, say so."
)


def compact_alert(alert: dict[str, Any]) -> str:
    """A readable, size-bounded rendering of a Wazuh alert for prompts."""
    keep = {k: alert.get(k) for k in ("id", "timestamp", "rule", "agent", "data", "syscheck", "location",
                                       "full_log", "decoder") if alert.get(k) is not None}
    text = json.dumps(keep, indent=1, default=str)
    return text[:8000]


def clamp01(x: Any) -> float:
    try:
        return max(0.0, min(1.0, float(x)))
    except (TypeError, ValueError):
        return 0.0


def severity_from_level(level: int) -> str:
    if level >= 13:
        return "critical"
    if level >= 10:
        return "high"
    if level >= 7:
        return "medium"
    return "low"

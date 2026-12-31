"""The Devices page: which computers report to this Wazuh server, and what kind of device each one is."""

from __future__ import annotations

import json
from typing import Any

from .executive import ago
from .response import in_force

MANAGER_ID = "000"


def label(name: str, lab_computers: set[str], sample: bool) -> str:
    """What a device really is, so that a demo never passes off a test computer as a real one."""
    if sample:
        return "Sample data"
    if name.upper().startswith("SIM-"):
        return "Simulated device"
    return "Lab computer" if name in lab_computers else "Real device"


def case_labels(alerts: list[dict[str, Any]], lab_computers: set[str], sample: bool) -> dict[str, str]:
    """Labels for the computers whose alerts are in a case. Other names in a case can be an attacker's, so they get
    none, and neither does the Wazuh server itself."""
    out = {}
    for a in alerts:
        name = a.get("agent_name")
        try:
            agent_id = (json.loads(a.get("raw") or "{}").get("agent") or {}).get("id")
        except (ValueError, AttributeError):
            agent_id = None
        if name and (agent_id != MANAGER_ID or name.upper().startswith("SIM-")):
            out[name] = label(name, lab_computers, sample)
    return out


def devices(agents: list[dict[str, Any]], actions: list[dict[str, Any]], lab_computers: set[str], sample: bool
            ) -> list[dict[str, Any]]:
    isolated = {agent for (action, _, agent) in in_force(actions) if action == "isolate_host"}
    out = []
    for a in agents:
        if a.get("id") == MANAGER_ID:
            continue
        os = a.get("os") or {}
        never = a.get("status") == "never_connected"
        out.append({
            "id": a.get("id"), "name": a.get("name") or "?", "kind": label(a.get("name") or "", lab_computers, sample),
            "system": " ".join(str(x) for x in (os.get("name"), os.get("version")) if x) or "not known yet",
            "online": a.get("status") == "active",
            "status": {"active": "Online", "never_connected": "Never connected", "pending": "Connecting"}.get(
                str(a.get("status")), "Offline"),
            "last_seen": "" if never else ago(a.get("lastKeepAlive")),
            "version": str(a.get("version") or "").removeprefix("Wazuh ").removeprefix("v"),
            "isolated": a.get("id") in isolated,
        })
    return sorted(out, key=lambda d: (d["kind"] != "Real device", d["name"]))

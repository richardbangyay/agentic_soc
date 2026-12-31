"""Response actions and the approval gate.

Agents can only propose actions (status 'pending'). An analyst approves or rejects each one.
`ResponseExecutor.execute` refuses to run anything that a person has not approved, and it is the
only code path that calls Wazuh active response.

All host actions run the `aegis-response` active-response script shipped in
deploy/wazuh/active-response/, which keeps every change in its own firewall chain or account list
so it can be undone with the matching release action.
"""

from __future__ import annotations

import ipaddress
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .store import AGENT_PREFIX, Store
from .wazuh import DemoWazuh, WazuhLike

AR_COMMAND = "!aegis-response"  # '!' tells Wazuh to run the script by file name
AR_COMMAND_WINDOWS = "!aegis-response.cmd"
# Wazuh answers error 1707 ("agent is not active") while an agent reconnects, for example a few seconds after
# isolating it. Such a command never reached the agent, so it is safe to send it again after a short wait.
AGENT_NOT_ACTIVE = '"code": 1707'
AGENT_RETRY_WAITS = (5, 10, 15)  # seconds


def _ip(target: str, params: dict[str, Any]) -> str | None:
    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        return "target must be an IP address"
    if ip.is_loopback or ip.is_unspecified:
        return "refusing to act on a loopback or unspecified address"
    return _agents(target, params)


def _agents(target: str, params: dict[str, Any]) -> str | None:
    ids = params.get("agent_ids")
    if not ids or not isinstance(ids, list) or not all(re.fullmatch(r"\d{3,}", str(x)) for x in ids):
        return "params.agent_ids must list the Wazuh agent ids to run on, e.g. [\"001\"]"
    if "000" in [str(x) for x in ids]:
        return "refusing to run response actions on the Wazuh manager (agent 000)"
    return None


def _host(target: str, params: dict[str, Any]) -> str | None:
    if not re.fullmatch(r"\d{3,}", target):
        return "target must be a Wazuh agent id such as 001"
    if target == "000":
        return "refusing to isolate the Wazuh manager"
    return None


def _user(target: str, params: dict[str, Any]) -> str | None:
    if not re.fullmatch(r"[A-Za-z0-9._\\-]{1,64}", target):
        return "target must be a user name"
    if target.lower() in {"root", "administrator", "system", "wazuh"}:
        return "refusing to disable a built-in system account"
    return _agents(target, params)


@dataclass(frozen=True)
class ActionSpec:
    description: str
    risk: str
    validate: Callable[[str, dict[str, Any]], str | None]
    script_args: Callable[[str, dict[str, Any]], list[str]]
    agents: Callable[[str, dict[str, Any]], list[str]]
    undo: str | None = None


def _param_agents(target: str, params: dict[str, Any]) -> list[str]:
    return [str(x) for x in params["agent_ids"]]


ACTION_CATALOG: dict[str, ActionSpec] = {
    "block_ip": ActionSpec("block inbound and outbound traffic to an IP on the listed endpoints", "medium", _ip,
                           lambda t, p: ["block-ip", t], _param_agents, undo="unblock_ip"),
    "unblock_ip": ActionSpec("remove an earlier IP block", "low", _ip,
                             lambda t, p: ["unblock-ip", t], _param_agents),
    "isolate_host": ActionSpec("cut an endpoint off the network except for the Wazuh manager", "high", _host,
                               lambda t, p: ["isolate"], lambda t, p: [t], undo="release_host"),
    "release_host": ActionSpec("end network isolation of an endpoint", "low", _host,
                               lambda t, p: ["release"], lambda t, p: [t]),
    "disable_account": ActionSpec("lock a local user account on the listed endpoints", "high", _user,
                                  lambda t, p: ["disable-user", t], _param_agents, undo="enable_account"),
    "enable_account": ActionSpec("unlock a local user account locked earlier", "low", _user,
                                 lambda t, p: ["enable-user", t], _param_agents),
}


def in_force(actions: list[dict[str, Any]]) -> dict[tuple[str, str, str], int]:
    """What earlier actions still change on the endpoints: (action, target, agent id) -> id of the action that did it.
    An executed undo takes its pair out again."""
    undoes = {spec.undo: name for name, spec in ACTION_CATALOG.items() if spec.undo}
    out: dict[tuple[str, str, str], int] = {}
    for a in sorted((a for a in actions if a["status"] == "executed"), key=lambda a: (a["executed_at"] or "", a["id"])):
        spec = ACTION_CATALOG.get(a["action"])
        if spec is None:
            continue
        for agent in spec.agents(a["target"], a["params"]):
            if spec.undo:
                out[(a["action"], a["target"], agent)] = a["id"]
            else:
                out.pop((undoes[a["action"]], a["target"], agent), None)
    return out


def undo_state(actions: list[dict[str, Any]]) -> dict[int, str]:
    """Which executed actions can be undone: id -> "ready", or "waiting" when the undo already awaits approval."""
    waiting = {(a["action"], a["target"]) for a in actions if a["status"] == "pending"}
    return {action_id: "waiting" if (ACTION_CATALOG[name].undo, target) in waiting else "ready"
            for (name, target, _), action_id in in_force(actions).items()}


class ApprovalRequired(PermissionError):
    pass


class ResponseExecutor:
    def __init__(self, store: Store, wazuh: WazuhLike, analysts: set[str] | None = None,
                 retry_waits: tuple[float, ...] = AGENT_RETRY_WAITS):
        self.retry_waits = retry_waits
        self.store = store
        self.wazuh = wazuh
        self.analysts = analysts
        # Demo mode has no Wazuh: approved actions are recorded as simulated, never sent anywhere.
        self.simulated = isinstance(wazuh, DemoWazuh)

    def _check_person(self, who: str) -> None:
        if not who or who.startswith(AGENT_PREFIX):
            raise ApprovalRequired("only a person can approve or run response actions")
        if self.analysts is not None and who not in self.analysts:
            raise ApprovalRequired(f"{who} is not a configured analyst")

    def _by_platform(self, agent_ids: list[str]) -> dict[str, list[str]]:
        """Windows endpoints run the .cmd wrapper; everything else runs the Python script."""
        groups: dict[str, list[str]] = {}
        for aid in agent_ids:
            info = self.wazuh.agent_info(aid) or {}
            os_name = str((info.get("os") or {}).get("name", "")) + str((info.get("os") or {}).get("platform", ""))
            cmd = AR_COMMAND_WINDOWS if "windows" in os_name.lower() else AR_COMMAND
            groups.setdefault(cmd, []).append(aid)
        return groups

    def _send(self, ids: list[str], command: str, args: list[str], alert: dict[str, Any]) -> dict[str, Any]:
        """Send the active response, waiting and resending while Wazuh says the agent is reconnecting."""
        for wait in (*self.retry_waits, None):
            try:
                return self.wazuh.run_active_response(ids, command, args, alert)
            except Exception as e:
                if wait is None or AGENT_NOT_ACTIVE not in str(e).replace('\\"', '"'):
                    raise
                time.sleep(wait)
        raise AssertionError("unreachable")

    def decide(self, action_id: int, analyst: str, approve: bool, note: str = "", execute: bool = True
               ) -> dict[str, Any]:
        self._check_person(analyst)
        note = (note or "").strip()
        if not approve and not note:
            raise ValueError("give a reason for declining, so the audit log records why")
        if not self.store.decide_action(action_id, analyst, approve, note):
            raise ValueError(f"action {action_id} is not pending")
        if approve and execute:
            return self.execute(action_id, analyst)
        return {"action_id": action_id, "status": "approved" if approve else "rejected"}

    def propose_undo(self, action_id: int, who: str) -> int:
        """Propose the action that reverses an executed one. Like any other proposal, it waits for a person to
        approve it. Returns the undo that is already waiting, if there is one."""
        self._check_person(who)
        actions = self.store.list_actions()
        a = next((x for x in actions if x["id"] == action_id), None)
        if a is None:
            raise ValueError(f"no action {action_id}")
        agents = [agent for (_, _, agent), i in in_force(actions).items() if i == action_id]
        if not agents:
            raise ValueError(f"action {action_id} has nothing left to undo")
        undo = ACTION_CATALOG[a["action"]].undo
        assert undo is not None
        for x in actions:
            if x["status"] == "pending" and (x["action"], x["target"]) == (undo, a["target"]) \
                    and set(agents) <= set(ACTION_CATALOG[undo].agents(x["target"], x["params"])):
                return int(x["id"])
        params = {**a["params"], "agent_ids": agents} if "agent_ids" in a["params"] else a["params"]
        return self.store.propose_action(a["case_id"], undo, a["target"], params, f"Undo of action {action_id}, "
                                         f"asked for by {who}: {ACTION_CATALOG[undo].description}.", "",
                                         ACTION_CATALOG[undo].risk, who)

    def execute(self, action_id: int, analyst: str) -> dict[str, Any]:
        self._check_person(analyst)
        a = self.store.get_action(action_id)
        if a is None:
            raise ValueError(f"no action {action_id}")
        if a["status"] != "approved" or not a["decided_by"] or a["decided_by"].startswith(AGENT_PREFIX):
            raise ApprovalRequired(f"action {action_id} has status {a['status']}; a person must approve it first")
        spec = ACTION_CATALOG[a["action"]]
        problem = spec.validate(a["target"], a["params"])
        if problem:
            self.store.finish_action(action_id, False, {"error": problem}, analyst)
            return {"action_id": action_id, "status": "failed", "error": problem}
        agents = spec.agents(a["target"], a["params"])
        alert = {"data": {"aegis_case": a["case_id"], "aegis_action": action_id}}
        try:
            # The names stay readable after a computer has been removed from Wazuh.
            result: dict[str, Any] = {"computers": {i: (self.wazuh.agent_info(i) or {}).get("name") for i in agents}}
            for command, ids in self._by_platform(agents).items():
                result[command] = self._send(ids, command, spec.script_args(a["target"], a["params"]), alert)
            self.store.finish_action(action_id, True, result, analyst, simulated=self.simulated)
            if a["action"] == "isolate_host":
                self.store.update_case(a["case_id"], analyst, status="contained")
            return {"action_id": action_id, "status": "executed", "simulated": self.simulated, "result": result}
        except Exception as e:
            self.store.finish_action(action_id, False, {"error": str(e)[:500]}, analyst)
            return {"action_id": action_id, "status": "failed", "error": str(e)[:500]}

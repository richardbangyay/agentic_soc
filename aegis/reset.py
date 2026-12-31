"""Before a lab reset clears the cases: undo what approved actions still change on real computers.

The cases are the only record that a computer is isolated, so the reset may go on only once each such computer has
confirmed its release. The person who asked for the reset approves the undo actions, and they run through
ResponseExecutor like any other action. The lab's own test computers (AEGIS_LAB_COMPUTERS) are left out: the reset
script repairs those itself, even when they are broken.
"""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from .response import ResponseExecutor, in_force
from .store import Store
from .wazuh import WazuhLike

CONFIRMED_RULE = "100103"  # detections/rules/100103-response-confirmed.xml
CONFIRM_SECONDS = 90
STOPPED = "The reset stopped and nothing was cleared."


class ResetBlocked(RuntimeError):
    pass


def _confirmed(wazuh: WazuhLike, agent: str, action_id: int, since: datetime) -> bool:
    """Whether the computer's own response log says that this action worked. Action numbers start again after a reset,
    so confirmations from before `since` don't count."""
    hits = wazuh.search_alerts(agent=agent, rule_id=CONFIRMED_RULE, since_minutes=15, size=50)
    return any(f", action {action_id})" in str(h.get("full_log"))
               and datetime.fromisoformat(h["timestamp"]) >= since for h in hits)


def _name_when_run(action: dict[str, Any], agent: str) -> str | None:
    try:
        return json.loads(action["result"] or "{}").get("computers", {}).get(agent)
    except (ValueError, AttributeError):
        return None


def release_before_reset(store: Store, wazuh: WazuhLike, executor: ResponseExecutor, who: str,
                         lab_computers: set[str], confirm_seconds: float = CONFIRM_SECONDS,
                         poll_seconds: float = 3) -> Iterator[str]:
    """Undo everything still in force on real computers. Yields progress lines, or raises ResetBlocked."""
    actions = {a["id"]: a for a in store.list_actions()}
    todo: dict[int, set[str]] = {}
    names: dict[str, str] = {}
    away: list[str] = []
    for (_, _, agent), action_id in in_force(list(actions.values())).items():
        info = wazuh.agent_info(agent)
        name = (info or {}).get("name") or _name_when_run(actions[action_id], agent)
        # No name: an action from before names were recorded, on a computer that Wazuh no longer knows.
        if name is None or name in lab_computers:
            continue
        names[agent] = name
        if (info or {}).get("status") != "active":
            away.append(f"{name} ({actions[action_id]['action']})")
        todo.setdefault(action_id, set()).add(agent)
    if away:
        raise ResetBlocked(f"Not connected, with approved actions still in force: {', '.join(sorted(set(away)))}. "
                           "Clearing the cases would lose the record of that. Switch the computer on and connect it to "
                           f"the internet, then reset again. {STOPPED}")
    for action_id, agents in sorted(todo.items()):
        undo_id = executor.propose_undo(action_id, who)
        undo = store.get_action(undo_id) or {}
        where = ", ".join(sorted(names[a] for a in agents))
        yield f"{undo['action']} {undo['target']} on {where}, approved by {who} as part of the reset"
        since = datetime.now(UTC)
        result = executor.decide(undo_id, who, True, note="Approved as part of a lab reset")
        if result["status"] != "executed":
            raise ResetBlocked(f"That did not work: {result.get('error')}. {STOPPED}")
        if executor.simulated:
            continue
        deadline = time.monotonic() + confirm_seconds
        waiting = set(agents)
        while waiting := {a for a in waiting if not _confirmed(wazuh, a, undo_id, since)}:
            if time.monotonic() >= deadline:
                missing = ", ".join(sorted(names[a] for a in waiting))
                # Recorded as failed, so the change still counts as in force and the next reset tries again.
                store.finish_action(undo_id, False, {"error": f"no confirmation from {missing}"}, who)
                raise ResetBlocked(f"{missing} did not confirm it within {int(confirm_seconds)} seconds. Try the reset "
                                   f"again, or release that computer by hand first. {STOPPED}")
            time.sleep(poll_seconds)
        yield "  confirmed by the computer"

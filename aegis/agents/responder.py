"""Response agent: proposes containment actions with evidence.

Autonomy: proposes only. Every action lands in the approval queue as 'pending' and runs only
after an analyst approves it (aegis.response.ResponseExecutor).
"""

from __future__ import annotations

from typing import Any

from ..llm import AgentRunner, Tool
from ..store import Store
from ..tools import Toolkit
from .common import SOC_CONTEXT

SYSTEM = f"""{SOC_CONTEXT}

You are the response agent. Read the case and propose the smallest set of containment actions that
stops the threat, using the propose_action tool. An analyst approves or rejects every action;
nothing you propose runs on its own.

Guidance:
- Propose only what the evidence supports, and cite alert ids in the evidence field.
- Prefer narrow actions (block one IP on the affected hosts) over broad ones (isolate a host),
  unless there is evidence of compromise on the host itself (malware, attacker commands, persistence).
- Never propose actions against the Wazuh manager, and say so if it looks involved.
- Business impact matters: isolating a server stops its service. Say what the impact would be.
- If no action is warranted, propose none and explain why."""

FINISH = Tool(
    "submit_response_plan",
    "Record the response plan after proposing actions.",
    {
        "type": "object",
        "properties": {
            "plan": {"type": "string", "description": "what to contain and why, and the business impact"},
            "proposed_action_ids": {"type": "array", "items": {"type": "integer"}},
            "follow_up": {"type": "array", "items": {"type": "string"},
                          "description": "manual steps for people, e.g. reset a password, reimage"},
        },
        "required": ["plan", "proposed_action_ids", "follow_up"],
        "additionalProperties": False,
    },
    strict=True,
)


class ResponseAgent:
    def __init__(self, store: Store, runner: AgentRunner, toolkit: Toolkit):
        self.store = store
        self.runner = runner
        self.tk = toolkit

    def run(self, case_id: int) -> dict[str, Any]:
        case = self.store.get_case(case_id)
        if not case:
            raise ValueError(f"no case {case_id}")
        tools = [self.tk.get_case(), self.tk.search_alerts(), self.tk.list_agents(), self.tk.agent_info(),
                 self.tk.intel_lookup(), self.tk.propose_action(case_id, "response")]
        r = self.runner.run("response", system=SYSTEM, prompt=f"Plan the response for case {case_id}: "
                            f"{case['title']}.", tools=tools, finish=FINISH, effort="high", max_turns=16,
                            case_id=case_id)
        self.store.add_timeline(case_id, "agent:response", "agent", r)
        return r

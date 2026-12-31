"""Lab controls for the hosted live lab: "Run attack", "Run iPad scenario" and "Reset lab" buttons.

The console never runs anything itself. A button writes a request file (`attack.request`, `ipad.request`
or `reset.request`) into AEGIS_LAB_CONTROL_DIR, a folder shared with the lab server. A systemd unit on
the server (deploy/azure/lab-runner.sh) sees the file and runs the fixed, matching lab script.
Only those actions exist, and the lab scripts only touch the lab's own test computer.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

ACTIONS = ("attack", "ipad", "reset")
RUNS = ("attack", "ipad")  # actions anyone may start, each with its own cooldown


class LabControl:
    def __init__(self, control_dir: str, admins: set[str], cooldown_minutes: int = 10):
        self.dir = Path(control_dir)
        self.admins = admins
        self.cooldown = max(0, cooldown_minutes) * 60

    def can(self, user: str, action: str) -> bool:
        # Anyone signed in may start the attack or the simulated iPad scenario (both only touch the lab);
        # only admins may reset the lab.
        return action in RUNS or user in self.admins

    def pending(self) -> list[str]:
        return [a for a in ACTIONS if (self.dir / f"{a}.request").exists()]

    def last_attack_age(self, action: str = "attack") -> float | None:
        p = self.dir / f"last-{action}"
        return time.time() - p.stat().st_mtime if p.exists() else None

    def request(self, user: str, action: str) -> str | None:
        """Queue an action. Returns None on success, or a reason it was refused."""
        if action not in ACTIONS:
            return "unknown action"
        if not self.can(user, action):
            return "Only lab administrators can reset the lab."
        if self.pending():
            return "Another lab action is still running. Try again in a minute."
        age = self.last_attack_age(action)
        if action in RUNS and age is not None and age < self.cooldown:
            what = "An attack" if action == "attack" else "The iPad scenario"
            return f"{what} ran {int(age // 60)} minutes ago. Wait {int((self.cooldown - age) // 60) + 1} more."
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / f"{action}.request").write_text(json.dumps({"by": user, "at": time.time()}))
        if action in RUNS:
            (self.dir / f"last-{action}").write_text(user)
        return None

    def status(self) -> dict[str, Any]:
        out: dict[str, Any] = {"pending": self.pending(), "last_attack_minutes": None, "last_ipad_minutes": None,
                               "log": ""}
        for action in RUNS:
            age = self.last_attack_age(action)
            if age is not None:
                out[f"last_{action}_minutes"] = int(age // 60)
        log = self.dir / "last.log"
        if log.exists():
            out["log"] = log.read_text()[-3000:]
        return out

"""Test helpers: a scripted stand-in for the Anthropic client, and a SOC wired to demo Wazuh."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from aegis.config import Settings
from aegis.intel import ThreatIntel
from aegis.soc import SOC
from aegis.store import Store
from aegis.wazuh import DemoWazuh

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "lab" / "sample_alerts"


def tool_use(name: str, inp: dict[str, Any], i: int = 0) -> SimpleNamespace:
    return SimpleNamespace(type="tool_use", id=f"tu_{name}_{i}", name=name, input=inp)


def text(t: str) -> SimpleNamespace:
    return SimpleNamespace(type="text", text=t)


def reply(*blocks: Any, stop: str = "tool_use") -> SimpleNamespace:
    return SimpleNamespace(content=list(blocks), stop_reason=stop, model="claude-opus-5-5", stop_details=None,
                           usage=SimpleNamespace(input_tokens=100, output_tokens=50))


class ScriptedClient:
    """Mimics client.beta.messages.create. `script` maps agent finish-tool name -> function(request) -> reply."""

    def __init__(self, script: Callable[[dict[str, Any]], SimpleNamespace]):
        self.script = script
        self.requests: list[dict[str, Any]] = []
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))

    def _create(self, **kw: Any) -> SimpleNamespace:
        self.requests.append(kw)
        return self.script(kw)


def finish_name(req: dict[str, Any]) -> str:
    return req["tools"][-1]["name"]


def last_user(req: dict[str, Any]) -> Any:
    return req["messages"][-1]["content"]


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    s = Settings(db_path=":memory:", analysts={"alice": "pw", "bob": "pw2"}, demo=True,
                 detections_dir=str(tmp_path / "detections"), spotcheck_rate=0.0)
    return s


def make_soc(settings: Settings, script: Callable[[dict[str, Any]], SimpleNamespace]) -> tuple[SOC, ScriptedClient]:
    client = ScriptedClient(script)
    wazuh = DemoWazuh(SAMPLES)
    soc = SOC(settings, store=Store(":memory:"), wazuh=wazuh, llm_client=client,
              intel=ThreatIntel(settings, offline=True))
    return soc, client


def load_alert(alert_id: str) -> dict[str, Any]:
    data = json.loads((SAMPLES / "scenario-01.json").read_text())
    return next(a for a in data["alerts"] if a["id"] == alert_id)

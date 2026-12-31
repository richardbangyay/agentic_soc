"""Measure triage accuracy against labelled lab alerts (lab/sample_alerts/*.json).

The key safety number is `unsafe_autoclose`: alerts that policy would have auto-closed although
the label says a person should see them. It must be zero before the triage agent runs unattended.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .agents.triage import TriageAgent
from .config import Settings

FP_FAMILY = {"false_positive", "benign"}


def load_labelled(sample_dir: str | Path) -> list[tuple[dict[str, Any], str]]:
    out = []
    for p in sorted(Path(sample_dir).glob("*.json")):
        data = json.loads(p.read_text())
        labels = data.get("labels", {})
        out += [(a, labels[a["id"]]) for a in data.get("alerts", []) if a["id"] in labels]
    return out


def evaluate(triage: TriageAgent, settings: Settings, sample_dir: str | Path) -> dict[str, Any]:
    rows = []
    for alert, label in load_labelled(sample_dir):
        try:
            r = triage.assess(alert)
        except Exception as e:
            rows.append({"alert_id": alert["id"], "label": label, "error": str(e)[:200]})
            continue
        level = int(alert.get("rule", {}).get("level", 0))
        would_close = (r["verdict"] in FP_FAMILY and float(r["confidence"]) >= settings.autoclose_confidence
                       and level < settings.never_autoclose_level)
        rows.append({"alert_id": alert["id"], "label": label, "verdict": r["verdict"],
                     "confidence": r["confidence"], "would_autoclose": would_close,
                     "family_match": (r["verdict"] in FP_FAMILY) == (label in FP_FAMILY),
                     "exact_match": r["verdict"] == label,
                     "unsafe_autoclose": would_close and label not in FP_FAMILY})
    scored = [r for r in rows if "error" not in r]
    n = len(scored) or 1
    return {
        "alerts": len(rows),
        "errors": len(rows) - len(scored),
        "family_accuracy": round(sum(r["family_match"] for r in scored) / n, 3),
        "exact_accuracy": round(sum(r["exact_match"] for r in scored) / n, 3),
        "autoclosed": sum(r["would_autoclose"] for r in scored),
        "unsafe_autoclose": sum(r["unsafe_autoclose"] for r in scored),
        "rows": rows,
    }

"""Hosted prospect demo ("showcase" mode).

Prospects sign in to a public website and explore cases that the agents already worked, without any
Wazuh connection and, by default, without any Claude API calls. Each login gets its own private copy
of the showcase data, so prospects never see each other's notes or approvals, and each copy is
rebuilt from the seed after `showcase_reset_hours` or when the prospect clicks "Reset".

Safety: showcase mode forces demo mode (DemoWazuh), so approved actions are only ever simulated.
Agent runs (investigate, respond, hunt, detection drafts, reports) are blocked unless
`showcase_agent_runs_per_day` is above 0, which caps paid Claude calls for the whole site per UTC day.
"""

from __future__ import annotations

import re
import sqlite3
import threading
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .config import Settings
from .soc import SOC

SEED = Path(__file__).resolve().parent / "showcase_seed.sql"

# Columns that hold ISO timestamps; shifted so the newest seed event is an hour old at reset time.
TIME_COLUMNS = {
    "alerts": ["received_at", "triaged_at"],
    "cases": ["created_at", "updated_at", "first_alert_at", "closed_at"],
    "timeline": ["ts"],
    "actions": ["proposed_at", "decided_at", "executed_at"],
    "detections": ["created_at"],
    "hunts": ["created_at"],
    "reports": ["created_at"],
    "audit": ["ts"],
    "llm_usage": ["ts"],
}


def _parse(ts: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(ts)
    except (TypeError, ValueError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def build_db(path: Path, seed: Path = SEED, now: datetime | None = None) -> None:
    """Write a fresh showcase database at `path` from the seed SQL, with timestamps moved to the recent past."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".building")
    for p in (tmp, Path(f"{path}-wal"), Path(f"{path}-shm")):
        p.unlink(missing_ok=True)
    db = sqlite3.connect(tmp)
    try:
        db.executescript(seed.read_text())
        stamps = [_parse(r[0]) for t, cols in TIME_COLUMNS.items() for c in cols
                  for r in db.execute(f"SELECT {c} FROM {t} WHERE {c} IS NOT NULL")]
        stamps = [s for s in stamps if s]
        if stamps:
            delta = ((now or datetime.now(UTC)) - timedelta(hours=1)) - max(stamps)
            for table, cols in TIME_COLUMNS.items():
                for col in cols:
                    rows = db.execute(f"SELECT rowid, {col} FROM {table} WHERE {col} IS NOT NULL").fetchall()
                    for rowid, value in rows:
                        dt = _parse(value)
                        if dt:
                            db.execute(f"UPDATE {table} SET {col}=? WHERE rowid=?",
                                       ((dt + delta).isoformat(timespec="seconds"), rowid))
        db.commit()
    finally:
        db.close()
    tmp.replace(path)


def safe_name(user: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "_", user)[:64] or "_"


class Showcase:
    """One SOC (and one SQLite file) per signed-in prospect, rebuilt from the seed on a schedule."""

    def __init__(self, settings: Settings, seed: Path = SEED):
        self.settings = replace(settings, demo=True, webhook_url="")
        self.seed = seed
        self.dir = Path(settings.showcase_dir)
        self.reset_seconds = max(1, settings.showcase_reset_hours) * 3600
        self._socs: dict[str, tuple[SOC, float]] = {}
        self._lock = threading.RLock()
        self._runs_day = ""
        self._runs = 0

    def soc_for(self, user: str) -> SOC:
        with self._lock:
            entry = self._socs.get(user)
            if entry and time.time() - entry[1] < self.reset_seconds:
                return entry[0]
            return self._rebuild(user)

    def reset(self, user: str) -> SOC:
        with self._lock:
            return self._rebuild(user)

    def _rebuild(self, user: str) -> SOC:
        old = self._socs.pop(user, None)
        if old:
            old[0].store.db.close()
        path = self.dir / f"{safe_name(user)}.db"
        build_db(path, self.seed)
        soc = SOC(replace(self.settings, db_path=str(path)))
        soc.store.set_kv("showcase_reset_at", datetime.now(UTC).isoformat(timespec="seconds"))
        self._socs[user] = (soc, time.time())
        return soc

    def next_reset(self, user: str) -> datetime | None:
        entry = self._socs.get(user)
        return datetime.fromtimestamp(entry[1] + self.reset_seconds, UTC) if entry else None

    def take_agent_run(self) -> bool:
        """Spend one agent run from today's site-wide allowance. False when agents are off or the cap is used."""
        limit = self.settings.showcase_agent_runs_per_day
        if limit <= 0:
            return False
        with self._lock:
            today = datetime.now(UTC).date().isoformat()
            if today != self._runs_day:
                self._runs_day, self._runs = today, 0
            if self._runs >= limit:
                return False
            self._runs += 1
            return True

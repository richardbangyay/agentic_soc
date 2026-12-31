"""SQLite store for cases, timelines, the approval queue, detections, reports and the audit log.

One file, no server. Every write that an agent or a person makes is also recorded in the
audit log, so the SOC can show who (or which agent) did what, and when.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    alert_id      TEXT PRIMARY KEY,
    received_at   TEXT NOT NULL,
    rule_id       TEXT,
    rule_level    INTEGER,
    agent_name    TEXT,
    description   TEXT,
    raw           TEXT NOT NULL,
    verdict       TEXT,            -- true_positive | false_positive | benign | needs_investigation
    severity      TEXT,
    confidence    REAL,
    reasoning     TEXT,
    disposition   TEXT,            -- auto_closed | case_opened | configuration_check | error
    case_id       INTEGER,
    spotcheck     INTEGER DEFAULT 0,
    analyst_verdict TEXT,
    triaged_at    TEXT
);
CREATE TABLE IF NOT EXISTS cases (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    title       TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'open',   -- open | investigating | contained | closed
    severity    TEXT NOT NULL DEFAULT 'medium',
    summary     TEXT DEFAULT '',
    mitre       TEXT DEFAULT '[]',
    entities    TEXT DEFAULT '{}',
    assignee    TEXT,
    resolution  TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    first_alert_at TEXT,
    closed_at   TEXT
);
CREATE TABLE IF NOT EXISTS timeline (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id   INTEGER NOT NULL,
    ts        TEXT NOT NULL,
    actor     TEXT NOT NULL,
    kind      TEXT NOT NULL,      -- alert | note | agent | action | status | evidence | escalation
    content   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS actions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id     INTEGER NOT NULL,
    action      TEXT NOT NULL,
    target      TEXT NOT NULL,
    params      TEXT NOT NULL DEFAULT '{}',
    rationale   TEXT NOT NULL,
    evidence    TEXT DEFAULT '',
    risk        TEXT DEFAULT 'medium',
    status      TEXT NOT NULL DEFAULT 'pending', -- pending | approved | rejected | executed | failed
    proposed_by TEXT NOT NULL,
    proposed_at TEXT NOT NULL,
    decided_by  TEXT,
    decided_at  TEXT,
    decision_note TEXT,
    executed_at TEXT,
    result      TEXT
);
CREATE TABLE IF NOT EXISTS detections (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    rule_xml    TEXT NOT NULL,
    test_events TEXT NOT NULL DEFAULT '[]',
    rationale   TEXT DEFAULT '',
    mitre       TEXT DEFAULT '[]',
    source      TEXT DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'draft',  -- draft | tested | failed | approved | rejected
    test_result TEXT,
    created_at  TEXT NOT NULL,
    decided_by  TEXT
);
CREATE TABLE IF NOT EXISTS hunts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    hypothesis  TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'done',
    findings    TEXT DEFAULT '',
    result      TEXT DEFAULT '{}',
    case_id     INTEGER,
    created_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reports (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    period_start TEXT NOT NULL,
    period_end  TEXT NOT NULL,
    metrics     TEXT NOT NULL,
    narrative   TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'draft',  -- draft | approved
    approved_by TEXT,
    created_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      TEXT NOT NULL,
    actor   TEXT NOT NULL,
    event   TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS llm_usage (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        TEXT NOT NULL,
    agent     TEXT NOT NULL,
    model     TEXT NOT NULL,
    input_tokens  INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    stop_reason TEXT,
    tool_calls INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS kv (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_timeline_case ON timeline(case_id);
CREATE INDEX IF NOT EXISTS idx_actions_status ON actions(status);
CREATE INDEX IF NOT EXISTS idx_alerts_received ON alerts(received_at);
"""

OPEN_STATUSES = ("open", "investigating")  # cases nobody has contained or closed yet

AGENT_PREFIX = "agent:"


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _row(r: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(r) if r is not None else None


class Store:
    def __init__(self, path: str = "aegis.db"):
        self.path = path
        self._lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL") if path != ":memory:" else None
        self.db.executescript(SCHEMA)
        self.db.commit()

    # ---------------------------------------------------------------- helpers
    def _exec(self, sql: str, args: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self.db.execute(sql, tuple(args))
            self.db.commit()
            return cur

    def _all(self, sql: str, args: Iterable[Any] = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self.db.execute(sql, tuple(args)).fetchall()]

    def _one(self, sql: str, args: Iterable[Any] = ()) -> dict[str, Any] | None:
        with self._lock:
            return _row(self.db.execute(sql, tuple(args)).fetchone())

    # ------------------------------------------------------------------ audit
    def audit(self, actor: str, event: str, details: dict[str, Any] | None = None) -> None:
        self._exec(
            "INSERT INTO audit(ts, actor, event, details) VALUES (?,?,?,?)",
            (now(), actor, event, json.dumps(details or {}, default=str)[:20000]),
        )

    def audit_log(self, limit: int = 200) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))

    def record_usage(self, agent: str, model: str, input_tokens: int, output_tokens: int,
                     stop_reason: str | None, tool_calls: int) -> None:
        self._exec(
            "INSERT INTO llm_usage(ts, agent, model, input_tokens, output_tokens, stop_reason, tool_calls)"
            " VALUES (?,?,?,?,?,?,?)",
            (now(), agent, model, input_tokens, output_tokens, stop_reason, tool_calls),
        )

    # --------------------------------------------------------------------- kv
    def get_kv(self, key: str, default: str | None = None) -> str | None:
        r = self._one("SELECT value FROM kv WHERE key=?", (key,))
        return r["value"] if r else default

    def set_kv(self, key: str, value: str) -> None:
        self._exec("INSERT INTO kv(key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                   (key, value))

    # ----------------------------------------------------------------- alerts
    def alert_seen(self, alert_id: str) -> bool:
        return self._one("SELECT 1 FROM alerts WHERE alert_id=?", (alert_id,)) is not None

    def add_alert(self, alert: dict[str, Any]) -> None:
        rule = alert.get("rule", {})
        self._exec(
            "INSERT OR IGNORE INTO alerts(alert_id, received_at, rule_id, rule_level, agent_name, description, raw)"
            " VALUES (?,?,?,?,?,?,?)",
            (
                alert["id"], alert.get("timestamp") or now(), str(rule.get("id", "")), int(rule.get("level", 0)),
                (alert.get("agent") or {}).get("name", ""), rule.get("description", ""), json.dumps(alert),
            ),
        )

    def set_triage(self, alert_id: str, *, verdict: str, severity: str, confidence: float | None, reasoning: str,
                   disposition: str, case_id: int | None, spotcheck: bool) -> None:
        self._exec(
            "UPDATE alerts SET verdict=?, severity=?, confidence=?, reasoning=?, disposition=?, case_id=?,"
            " spotcheck=?, triaged_at=? WHERE alert_id=?",
            (verdict, severity, confidence, reasoning, disposition, case_id, int(spotcheck), now(), alert_id),
        )

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM alerts WHERE alert_id=?", (alert_id,))

    def list_alerts(self, limit: int = 200, spotcheck_only: bool = False) -> list[dict[str, Any]]:
        where = "WHERE spotcheck=1 AND analyst_verdict IS NULL" if spotcheck_only else ""
        return self._all(f"SELECT * FROM alerts {where} ORDER BY received_at DESC LIMIT ?", (limit,))

    def record_spotcheck(self, alert_id: str, analyst: str, analyst_verdict: str) -> None:
        self._exec("UPDATE alerts SET analyst_verdict=? WHERE alert_id=?", (analyst_verdict, alert_id))
        self.audit(analyst, "spotcheck", {"alert_id": alert_id, "analyst_verdict": analyst_verdict})

    # ------------------------------------------------------------------ cases
    def create_case(self, title: str, severity: str, actor: str, summary: str = "",
                    entities: dict[str, Any] | None = None, mitre: list[str] | None = None,
                    first_alert_at: str | None = None) -> int:
        ts = now()
        cur = self._exec(
            "INSERT INTO cases(title, severity, summary, entities, mitre, created_at, updated_at, first_alert_at)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (title, severity, summary, json.dumps(entities or {}), json.dumps(mitre or []), ts, ts,
             first_alert_at or ts),
        )
        case_id = int(cur.lastrowid)
        self.add_timeline(case_id, actor, "status", {"status": "open", "title": title})
        self.audit(actor, "case.create", {"case_id": case_id, "title": title, "severity": severity})
        return case_id

    def get_case(self, case_id: int) -> dict[str, Any] | None:
        c = self._one("SELECT * FROM cases WHERE id=?", (case_id,))
        if c:
            c["entities"] = json.loads(c["entities"] or "{}")
            c["mitre"] = json.loads(c["mitre"] or "[]")
        return c

    def list_cases(self, status: str | tuple[str, ...] | None = None, limit: int = 200) -> list[dict[str, Any]]:
        if status:
            wanted = (status,) if isinstance(status, str) else tuple(status)
            marks = ",".join("?" * len(wanted))
            return self._all(f"SELECT * FROM cases WHERE status IN ({marks}) ORDER BY id DESC LIMIT ?",
                             (*wanted, limit))
        return self._all("SELECT * FROM cases ORDER BY id DESC LIMIT ?", (limit,))

    def update_case(self, case_id: int, actor: str, **fields: Any) -> None:
        allowed = {"title", "status", "severity", "summary", "mitre", "entities", "assignee", "resolution"}
        sets, args = [], []
        for k, v in fields.items():
            if k not in allowed or v is None:
                continue
            if k in {"mitre", "entities"}:
                v = json.dumps(v)
            sets.append(f"{k}=?")
            args.append(v)
        if not sets:
            return
        sets.append("updated_at=?")
        args.append(now())
        if fields.get("status") == "closed":
            sets.append("closed_at=?")
            args.append(now())
        args.append(case_id)
        self._exec(f"UPDATE cases SET {', '.join(sets)} WHERE id=?", args)
        if "status" in fields:
            self.add_timeline(case_id, actor, "status", {"status": fields["status"]})
        self.audit(actor, "case.update", {"case_id": case_id, **{k: v for k, v in fields.items() if k != "summary"}})

    def case_alerts(self, case_id: int) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM alerts WHERE case_id=? ORDER BY received_at", (case_id,))

    def link_alert(self, alert_id: str, case_id: int) -> None:
        self._exec("UPDATE alerts SET case_id=? WHERE alert_id=?", (case_id, alert_id))

    def find_open_case_for(self, agent_name: str, rule_id: str) -> int | None:
        """An open case that already holds an alert from the same host and rule (alert de-duplication)."""
        r = self._one(
            "SELECT c.id FROM cases c JOIN alerts a ON a.case_id=c.id WHERE c.status!='closed'"
            " AND a.agent_name=? AND a.rule_id=? ORDER BY c.id DESC LIMIT 1",
            (agent_name, rule_id),
        )
        return int(r["id"]) if r else None

    def find_recent_case_for_host(self, agent_name: str, minutes: int) -> int | None:
        """An open case with an alert from this host, opened in the last `minutes` (attack-chain grouping)."""
        if not agent_name or minutes <= 0:
            return None
        since = (datetime.now(UTC) - timedelta(minutes=minutes)).isoformat(timespec="seconds")
        r = self._one(
            "SELECT c.id FROM cases c JOIN alerts a ON a.case_id=c.id WHERE c.status!='closed'"
            " AND a.agent_name=? AND c.created_at>=? ORDER BY c.id DESC LIMIT 1",
            (agent_name, since),
        )
        return int(r["id"]) if r else None

    def last_assessment(self, case_id: int) -> str | None:
        """What the latest investigation of this case concluded; None if none has finished."""
        r = self._one("SELECT content FROM timeline WHERE case_id=? AND actor='agent:investigation' AND kind='agent'"
                      " ORDER BY id DESC LIMIT 1", (case_id,))
        return json.loads(r["content"]).get("assessment") if r else None

    # --------------------------------------------------------------- timeline
    def add_timeline(self, case_id: int, actor: str, kind: str, content: Any) -> None:
        self._exec(
            "INSERT INTO timeline(case_id, ts, actor, kind, content) VALUES (?,?,?,?,?)",
            (case_id, now(), actor, kind, json.dumps(content, default=str)),
        )
        self._exec("UPDATE cases SET updated_at=? WHERE id=?", (now(), case_id))

    def timeline(self, case_id: int) -> list[dict[str, Any]]:
        rows = self._all("SELECT * FROM timeline WHERE case_id=? ORDER BY id", (case_id,))
        for r in rows:
            r["content"] = json.loads(r["content"])
        return rows

    # ---------------------------------------------------------------- actions
    def propose_action(self, case_id: int, action: str, target: str, params: dict[str, Any], rationale: str,
                       evidence: str, risk: str, proposed_by: str) -> int:
        cur = self._exec(
            "INSERT INTO actions(case_id, action, target, params, rationale, evidence, risk, proposed_by, proposed_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (case_id, action, target, json.dumps(params), rationale, evidence, risk, proposed_by, now()),
        )
        action_id = int(cur.lastrowid)
        self.add_timeline(case_id, proposed_by, "action",
                          {"action_id": action_id, "action": action, "target": target, "status": "pending"})
        self.audit(proposed_by, "action.propose", {"action_id": action_id, "action": action, "target": target})
        return action_id

    def get_action(self, action_id: int) -> dict[str, Any] | None:
        a = self._one("SELECT * FROM actions WHERE id=?", (action_id,))
        if a:
            a["params"] = json.loads(a["params"] or "{}")
        return a

    def list_actions(self, status: str | None = None, case_id: int | None = None) -> list[dict[str, Any]]:
        q, args = "SELECT * FROM actions WHERE 1=1", []
        if status:
            q += " AND status=?"
            args.append(status)
        if case_id is not None:
            q += " AND case_id=?"
            args.append(case_id)
        rows = self._all(q + " ORDER BY id DESC", args)
        for r in rows:
            r["params"] = json.loads(r["params"] or "{}")
        return rows

    def decide_action(self, action_id: int, decided_by: str, approve: bool, note: str = "") -> bool:
        """Move a pending action to approved/rejected. Returns False if it was not pending."""
        status = "approved" if approve else "rejected"
        cur = self._exec(
            "UPDATE actions SET status=?, decided_by=?, decided_at=?, decision_note=? WHERE id=? AND status='pending'",
            (status, decided_by, now(), note, action_id),
        )
        if cur.rowcount != 1:
            return False
        a = self.get_action(action_id)
        assert a is not None
        self.add_timeline(a["case_id"], decided_by, "action", {"action_id": action_id, "status": status, "note": note})
        self.audit(decided_by, f"action.{status}", {"action_id": action_id, "note": note})
        return True

    def finish_action(self, action_id: int, ok: bool, result: Any, actor: str, simulated: bool = False) -> None:
        status = "executed" if ok else "failed"
        if simulated:
            result = {"simulated": True, "note": "demo mode: nothing ran on an endpoint", "would_send": result}
        self._exec("UPDATE actions SET status=?, executed_at=?, result=? WHERE id=?",
                   (status, now(), json.dumps(result, default=str), action_id))
        a = self.get_action(action_id)
        assert a is not None
        label = f"{status} (simulated)" if simulated else status
        self.add_timeline(a["case_id"], actor, "action", {"action_id": action_id, "status": label, "result": result})
        self.audit(actor, f"action.{status}" + (" (simulated)" if simulated else ""),
                   {"action_id": action_id, "result": result})

    # ------------------------------------------------------------- detections
    def add_detection(self, name: str, rule_xml: str, test_events: list[dict[str, Any]], rationale: str,
                      mitre: list[str], source: str) -> int:
        cur = self._exec(
            "INSERT INTO detections(name, rule_xml, test_events, rationale, mitre, source, created_at)"
            " VALUES (?,?,?,?,?,?,?)",
            (name, rule_xml, json.dumps(test_events), rationale, json.dumps(mitre), source, now()),
        )
        self.audit("agent:detection", "detection.draft", {"detection_id": cur.lastrowid, "name": name})
        return int(cur.lastrowid)

    def update_detection(self, det_id: int, actor: str, **fields: Any) -> None:
        allowed = {"status", "test_result", "decided_by", "rule_xml"}
        sets = [f"{k}=?" for k in fields if k in allowed]
        args = [json.dumps(v) if k == "test_result" else v for k, v in fields.items() if k in allowed]
        if sets:
            self._exec(f"UPDATE detections SET {', '.join(sets)} WHERE id=?", [*args, det_id])
            self.audit(actor, "detection.update", {"detection_id": det_id, **{k: fields[k] for k in fields
                                                                              if k != "rule_xml"}})

    def get_detection(self, det_id: int) -> dict[str, Any] | None:
        d = self._one("SELECT * FROM detections WHERE id=?", (det_id,))
        if d:
            d["test_events"] = json.loads(d["test_events"])
            d["mitre"] = json.loads(d["mitre"])
            d["test_result"] = json.loads(d["test_result"]) if d["test_result"] else None
        return d

    def list_detections(self) -> list[dict[str, Any]]:
        return self._all("SELECT id, name, status, source, created_at, decided_by FROM detections ORDER BY id DESC")

    # ------------------------------------------------------------------ hunts
    def add_hunt(self, hypothesis: str, findings: str, result: dict[str, Any], case_id: int | None) -> int:
        cur = self._exec("INSERT INTO hunts(hypothesis, findings, result, case_id, created_at) VALUES (?,?,?,?,?)",
                         (hypothesis, findings, json.dumps(result), case_id, now()))
        return int(cur.lastrowid)

    def list_hunts(self) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM hunts ORDER BY id DESC")

    # ---------------------------------------------------------------- reports
    def add_report(self, start: str, end: str, metrics: dict[str, Any], narrative: str) -> int:
        cur = self._exec(
            "INSERT INTO reports(period_start, period_end, metrics, narrative, created_at) VALUES (?,?,?,?,?)",
            (start, end, json.dumps(metrics, default=str), narrative, now()),
        )
        return int(cur.lastrowid)

    def get_report(self, report_id: int) -> dict[str, Any] | None:
        r = self._one("SELECT * FROM reports WHERE id=?", (report_id,))
        if r:
            r["metrics"] = json.loads(r["metrics"])
        return r

    def list_reports(self) -> list[dict[str, Any]]:
        return self._all("SELECT id, period_start, period_end, status, approved_by, created_at FROM reports"
                         " ORDER BY id DESC")

    def approve_report(self, report_id: int, analyst: str) -> None:
        self._exec("UPDATE reports SET status='approved', approved_by=? WHERE id=?", (analyst, report_id))
        self.audit(analyst, "report.approve", {"report_id": report_id})

    # ---------------------------------------------------------------- metrics
    def query(self, sql: str, args: Iterable[Any] = ()) -> list[dict[str, Any]]:
        """Read-only query helper used by the metrics module."""
        return self._all(sql, args)

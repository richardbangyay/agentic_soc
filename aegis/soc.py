"""Wires the parts together and runs the alert pipeline.

    Wazuh alert -> triage agent -> (auto-close | case)
    high/critical case -> investigation agent -> response agent proposes actions -> analyst approves
"""

from __future__ import annotations

import logging
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from .agents.detection import DetectionAgent
from .agents.hunting import HuntingAgent
from .agents.investigation import InvestigationAgent
from .agents.reporting import ReportingAgent
from .agents.responder import ResponseAgent
from .agents.triage import ESCALATE, TriageAgent
from .config import Settings
from .detections import DetectionRepo
from .intel import ThreatIntel
from .llm import AgentRunner
from .notify import Notifier
from .response import ResponseExecutor
from .store import Store
from .tools import Toolkit
from .wazuh import WazuhLike, make_wazuh

log = logging.getLogger("aegis")


class SOC:
    def __init__(self, settings: Settings, store: Store | None = None, wazuh: WazuhLike | None = None,
                 llm_client: Any | None = None, intel: ThreatIntel | None = None):
        self.s = settings
        self.store = store or Store(settings.db_path)
        self.wazuh = wazuh or make_wazuh(settings)
        self.intel = intel or ThreatIntel(settings)
        self.repo = DetectionRepo(settings.detections_dir)
        self._llm_client = llm_client
        self._runner: AgentRunner | None = None
        self.toolkit = Toolkit(self.wazuh, self.intel, self.store)
        # View-only logins (AEGIS_VIEWERS) can sign in but never approve, decline or run an action.
        self.executor = ResponseExecutor(self.store, self.wazuh,
                                         set(settings.analysts) - settings.viewers if settings.analysts else None)
        self.notifier = Notifier(settings.webhook_url, self.store)

    @property
    def runner(self) -> AgentRunner:
        # Created lazily so the web console works without Claude credentials.
        if self._runner is None:
            self._runner = AgentRunner(self.s, self.store, self._llm_client)
        return self._runner

    # agents
    @property
    def triage(self) -> TriageAgent:
        return TriageAgent(self.s, self.store, self.runner, self.toolkit)

    @property
    def investigation(self) -> InvestigationAgent:
        return InvestigationAgent(self.store, self.runner, self.toolkit)

    @property
    def response(self) -> ResponseAgent:
        return ResponseAgent(self.store, self.runner, self.toolkit)

    @property
    def hunting(self) -> HuntingAgent:
        return HuntingAgent(self.store, self.runner, self.toolkit)

    @property
    def detection(self) -> DetectionAgent:
        return DetectionAgent(self.store, self.runner, self.toolkit, self.wazuh, self.repo)

    @property
    def reporting(self) -> ReportingAgent:
        return ReportingAgent(self.store, self.runner, self.wazuh, self.repo)

    # pipeline
    def process_alert(self, alert: dict[str, Any]) -> dict[str, Any]:
        if self.store.alert_seen(alert["id"]):
            return {"alert_id": alert["id"], "disposition": "already_seen"}
        result = self.triage.handle(alert)
        # Escalate a new serious case, an open case that this alert just raised to high or critical, or a case that
        # gets another serious alert while no investigation has reached a conclusion (it failed or was inconclusive).
        newly_serious = result.get("disposition") == "case_opened" or (
            result.get("disposition") == "correlated" and (
                result.get("raised_from") not in (None, *ESCALATE)
                or (result.get("alert_severity") in ESCALATE
                    and self.store.last_assessment(result["case_id"]) in (None, "inconclusive"))))
        if newly_serious and result.get("severity") in ESCALATE:
            case_id = result["case_id"]
            self.notifier.send(f"[{result['severity'].upper()}] Case {case_id}: "
                               f"{(self.store.get_case(case_id) or {}).get('title')}", case_id)
            try:
                inv = self.investigation.run(case_id)
                result["investigation"] = inv["assessment"]
                if inv["assessment"] in {"confirmed_incident", "likely_incident"}:
                    plan = self.response.run(case_id)
                    result["proposed_actions"] = plan["proposed_action_ids"]
                    if plan["proposed_action_ids"]:
                        self.notifier.send(f"Case {case_id}: {len(plan['proposed_action_ids'])} response "
                                           f"action(s) waiting for approval", case_id)
            except Exception as e:
                log.exception("escalation pipeline failed for case %s", case_id)
                self.store.add_timeline(case_id, "system", "note", {"error": f"agent pipeline failed: {e}"})
        return result

    def over_budget(self) -> bool:
        return self.s.daily_budget_usd > 0 and self.runner.spent_today() >= self.s.daily_budget_usd

    def poll_once(self) -> list[dict[str, Any]]:
        since = self.store.get_kv("last_alert_ts") or \
            (datetime.now(UTC) - timedelta(hours=1)).isoformat()
        alerts = self.wazuh.new_alerts(since, self.s.min_alert_level)
        out = []
        for a in alerts:
            if self.store.alert_seen(a["id"]):
                continue
            if self.over_budget():
                # Leave the rest in Wazuh; they are picked up once the cap resets at 00:00 UTC.
                log.warning("daily Claude budget of $%.2f used up; not triaging new alerts", self.s.daily_budget_usd)
                break
            out.append(self.process_alert(a))
            ts = a.get("timestamp")
            if ts and ts > (self.store.get_kv("last_alert_ts") or ""):
                self.store.set_kv("last_alert_ts", ts)
        return out

    def run_forever(self) -> None:
        log.info("%s worker started (poll every %ss)", self.s.product_name, self.s.poll_seconds)
        # Schedules survive restarts; the first hunt runs a day after first start, the first report a week.
        for key in ("last_hunt", "last_report"):
            if self.store.get_kv(key) is None:
                self.store.set_kv(key, str(time.time()))
        while True:
            try:
                for r in self.poll_once():
                    log.info("alert %s -> %s", r.get("alert_id"), r.get("disposition"))
                now = time.time()
                # AEGIS_SCHEDULED_AGENTS=0 turns off the daily hunt and weekly report (e.g. on a demo lab).
                if self.s.scheduled_agents and now - float(self.store.get_kv("last_hunt") or now) > 24 * 3600:
                    self.store.set_kv("last_hunt", str(now))
                    self.hunting.run_library()
                if self.s.scheduled_agents and now - float(self.store.get_kv("last_report") or now) > 7 * 24 * 3600:
                    self.store.set_kv("last_report", str(now))
                    self.reporting.run()
            except Exception:
                log.exception("worker loop error")
            time.sleep(self.s.poll_seconds)

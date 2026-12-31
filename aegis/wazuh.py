"""Clients for Wazuh: the server (manager) REST API and the indexer (OpenSearch) that stores alerts.

`WazuhClient` talks to a real Wazuh 4.14 deployment. `DemoWazuh` serves the bundled sample alerts
from lab/sample_alerts so the whole service can be tried without a Wazuh stack.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

import httpx

from .config import Settings
from .jamf import device_view

ALERTS_INDEX = "wazuh-alerts-4.x-*"
VULN_INDEX = "wazuh-states-vulnerabilities-*"

# Fields returned to agents. Keeps tool results small and readable.
ALERT_FIELDS = [
    "timestamp", "id", "rule.id", "rule.level", "rule.description", "rule.groups", "rule.mitre",
    "rule.pci_dss", "rule.nist_800_53", "rule.gdpr", "rule.hipaa", "agent.id", "agent.name", "agent.ip",
    "data", "syscheck", "full_log", "location", "decoder.name",
]


class WazuhAPIError(RuntimeError):
    pass


class WazuhLike(Protocol):
    def search_alerts(self, *, query: str | None = None, agent: str | None = None, rule_id: str | None = None,
                      min_level: int | None = None, since_minutes: int | None = 1440, field_equals:
                      dict[str, str] | None = None, size: int = 20) -> list[dict[str, Any]]: ...
    def aggregate_alerts(self, field: str, *, query: str | None = None, since_minutes: int = 1440,
                         min_level: int | None = None, size: int = 10) -> list[dict[str, Any]]: ...
    def get_alert(self, alert_id: str) -> dict[str, Any] | None: ...
    def new_alerts(self, since_iso: str, min_level: int, size: int = 200) -> list[dict[str, Any]]: ...
    def list_agents(self) -> list[dict[str, Any]]: ...
    def agent_info(self, agent: str) -> dict[str, Any] | None: ...
    def vulnerabilities(self, agent: str | None = None, min_severity: str | None = None,
                        size: int = 50) -> list[dict[str, Any]]: ...
    def logtest(self, event: str, log_format: str = "syslog", location: str = "aegis-test",
                before: Sequence[str] = ()) -> dict[str, Any]: ...
    def upload_rules(self, filename: str, xml: str) -> dict[str, Any]: ...
    def restart_manager(self) -> dict[str, Any]: ...
    def run_active_response(self, agent_ids: list[str], command: str, arguments: list[str],
                            alert: dict[str, Any]) -> dict[str, Any]: ...
    def ingest_events(self, events: list[str]) -> dict[str, Any]: ...


def _flatten_hit(hit: dict[str, Any]) -> dict[str, Any]:
    src = dict(hit.get("_source", {}))
    src.setdefault("id", hit.get("_id"))
    src["_index_id"] = hit.get("_id")
    return device_view(src)


def _time_range(minutes: int | None) -> list[dict[str, Any]]:
    if not minutes:
        return []
    return [{"range": {"timestamp": {"gte": f"now-{int(minutes)}m"}}}]


class WazuhClient:
    """Wazuh 4.14 server API (port 55000) and indexer (port 9200)."""

    def __init__(self, settings: Settings):
        self.s = settings
        self._token: str | None = None
        self._token_at = 0.0
        self.api = httpx.Client(base_url=settings.wazuh_api_url, verify=settings.verify_tls, timeout=30)
        self.idx = httpx.Client(base_url=settings.indexer_url, verify=settings.verify_tls, timeout=30,
                                auth=(settings.indexer_user, settings.indexer_password))

    # ------------------------------------------------------------- server API
    def _auth(self) -> str:
        # Wazuh API tokens last 900 s by default; refresh a little early.
        if self._token and time.time() - self._token_at < 800:
            return self._token
        r = self.api.post("/security/user/authenticate", auth=(self.s.wazuh_api_user, self.s.wazuh_api_password))
        if r.status_code != 200:
            raise WazuhAPIError(f"Wazuh API login failed: HTTP {r.status_code} {r.text[:200]}")
        self._token = r.json()["data"]["token"]
        self._token_at = time.time()
        return self._token

    def _api(self, method: str, path: str, **kw: Any) -> dict[str, Any]:
        headers = kw.pop("headers", {}) | {"Authorization": f"Bearer {self._auth()}"}
        r = self.api.request(method, path, headers=headers, **kw)
        if r.status_code == 401:  # token expired early
            self._token = None
            headers["Authorization"] = f"Bearer {self._auth()}"
            r = self.api.request(method, path, headers=headers, **kw)
        try:
            body = r.json()
        except ValueError:
            body = {"raw": r.text}
        if r.status_code >= 400 or body.get("error", 0) not in (0, None):
            raise WazuhAPIError(f"{method} {path} -> HTTP {r.status_code}: {json.dumps(body)[:500]}")
        return body

    def list_agents(self) -> list[dict[str, Any]]:
        body = self._api("GET", "/agents", params={
            "limit": 500, "select": "id,name,ip,status,os.name,os.version,version,group,lastKeepAlive"})
        return body["data"]["affected_items"]

    def agent_info(self, agent: str) -> dict[str, Any] | None:
        params = {"agents_list": agent} if re.fullmatch(r"\d{3,}", agent) else {"name": agent}
        items = self._api("GET", "/agents", params=params)["data"]["affected_items"]
        if not items:
            return None
        info = items[0]
        try:
            pkgs = self._api("GET", f"/syscollector/{info['id']}/os")["data"]["affected_items"]
            info["os_inventory"] = pkgs[0] if pkgs else None
            ports = self._api("GET", f"/syscollector/{info['id']}/ports", params={"limit": 50})
            info["listening_ports"] = [
                {"port": p.get("local", {}).get("port"), "process": p.get("process"), "protocol": p.get("protocol")}
                for p in ports["data"]["affected_items"] if p.get("state") in (None, "listening")
            ]
        except WazuhAPIError:
            pass  # manager agent (000) or syscollector disabled
        return info

    def logtest(self, event: str, log_format: str = "syslog", location: str = "aegis-test",
                before: Sequence[str] = ()) -> dict[str, Any]:
        """Which rule fires for this event. `before`: earlier events in the same test, for rules that count."""
        token = None
        data: dict[str, Any] = {}
        for e in (*before, event):
            request = {"event": e, "log_format": log_format, "location": location}
            data = self._api("PUT", "/logtest", json={**request, "token": token} if token else request).get("data", {})
            token = data.get("token") or token
        # End the logtest session so they don't pile up on the manager.
        if token:
            try:
                self._api("DELETE", f"/logtest/sessions/{token}")
            except WazuhAPIError:
                pass
        out = data.get("output", {})
        return {"rule": out.get("rule"), "decoder": out.get("decoder"), "messages": data.get("messages", [])}

    def upload_rules(self, filename: str, xml: str) -> dict[str, Any]:
        return self._api("PUT", f"/rules/files/{filename}", params={"overwrite": "true"},
                         content=xml.encode(), headers={"Content-Type": "application/octet-stream"})

    def restart_manager(self) -> dict[str, Any]:
        check = self._api("GET", "/manager/configuration/validation")
        items = check["data"].get("affected_items", [])
        if any(i.get("status") != "OK" for i in items):
            raise WazuhAPIError(f"Manager configuration is invalid, not restarting: {items}")
        return self._api("PUT", "/manager/restart")

    def run_active_response(self, agent_ids: list[str], command: str, arguments: list[str],
                            alert: dict[str, Any]) -> dict[str, Any]:
        """Run an active response script on agents. `command` is the script name prefixed with '!'."""
        return self._api("PUT", "/active-response", params={"agents_list": ",".join(agent_ids)},
                         json={"command": command, "arguments": arguments, "alert": alert})

    def ingest_events(self, events: list[str]) -> dict[str, Any]:
        """Send raw events (e.g. Jamf iPad events as JSON strings) to analysisd through POST /events.
        Wazuh takes at most 100 events per request and 30 requests a minute."""
        result: dict[str, Any] = {"total_affected_items": 0}
        for i in range(0, len(events), 100):
            body = self._api("POST", "/events", json={"events": events[i:i + 100]})
            result["total_affected_items"] += body.get("data", {}).get("total_affected_items", 0)
        return result

    # ---------------------------------------------------------------- indexer
    def _search(self, index: str, body: dict[str, Any]) -> dict[str, Any]:
        r = self.idx.post(f"/{index}/_search", json=body)
        if r.status_code == 404:
            return {"hits": {"hits": []}, "aggregations": {}}
        if r.status_code >= 400:
            raise WazuhAPIError(f"Indexer search failed: HTTP {r.status_code} {r.text[:300]}")
        return r.json()

    def _alert_query(self, query: str | None, agent: str | None, rule_id: str | None, min_level: int | None,
                     since_minutes: int | None, field_equals: dict[str, str] | None) -> dict[str, Any]:
        must: list[dict[str, Any]] = _time_range(since_minutes)
        if query:
            must.append({"query_string": {"query": query, "default_operator": "AND"}})
        if agent:
            must.append({"bool": {"should": [{"term": {"agent.name": agent}}, {"term": {"agent.id": agent}}]}})
        if rule_id:
            must.append({"term": {"rule.id": str(rule_id)}})
        if min_level:
            must.append({"range": {"rule.level": {"gte": int(min_level)}}})
        for k, v in (field_equals or {}).items():
            must.append({"term": {k: v}})
        return {"bool": {"must": must}} if must else {"match_all": {}}

    def search_alerts(self, *, query: str | None = None, agent: str | None = None, rule_id: str | None = None,
                      min_level: int | None = None, since_minutes: int | None = 1440,
                      field_equals: dict[str, str] | None = None, size: int = 20) -> list[dict[str, Any]]:
        body = {
            "size": max(1, min(size, 200)),
            "sort": [{"timestamp": {"order": "desc"}}],
            "_source": ALERT_FIELDS,
            "query": self._alert_query(query, agent, rule_id, min_level, since_minutes, field_equals),
        }
        return [_flatten_hit(h) for h in self._search(ALERTS_INDEX, body)["hits"]["hits"]]

    def aggregate_alerts(self, field: str, *, query: str | None = None, since_minutes: int = 1440,
                         min_level: int | None = None, size: int = 10) -> list[dict[str, Any]]:
        body = {
            "size": 0,
            "query": self._alert_query(query, None, None, min_level, since_minutes, None),
            "aggs": {"top": {"terms": {"field": field, "size": max(1, min(size, 100))}}},
        }
        aggs = self._search(ALERTS_INDEX, body).get("aggregations", {})
        return [{"value": b["key"], "count": b["doc_count"]} for b in aggs.get("top", {}).get("buckets", [])]

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        body = {"size": 1, "query": {"bool": {"should": [{"ids": {"values": [alert_id]}},
                                                         {"term": {"id": alert_id}}]}}}
        hits = self._search(ALERTS_INDEX, body)["hits"]["hits"]
        return _flatten_hit(hits[0]) if hits else None

    def new_alerts(self, since_iso: str, min_level: int, size: int = 200) -> list[dict[str, Any]]:
        body = {
            "size": size,
            "sort": [{"timestamp": {"order": "asc"}}],
            "query": {"bool": {"must": [
                {"range": {"timestamp": {"gte": since_iso}}},
                {"range": {"rule.level": {"gte": min_level}}},
            ]}},
        }
        return [_flatten_hit(h) for h in self._search(ALERTS_INDEX, body)["hits"]["hits"]]

    def vulnerabilities(self, agent: str | None = None, min_severity: str | None = None,
                        size: int = 50) -> list[dict[str, Any]]:
        must: list[dict[str, Any]] = []
        if agent:
            must.append({"bool": {"should": [{"term": {"agent.name": agent}}, {"term": {"agent.id": agent}}]}})
        if min_severity:
            levels = ["Low", "Medium", "High", "Critical"]
            wanted = levels[levels.index(min_severity.capitalize()):] if min_severity.capitalize() in levels else []
            if wanted:
                must.append({"terms": {"vulnerability.severity": wanted}})
        body = {"size": size, "query": {"bool": {"must": must}} if must else {"match_all": {}},
                "_source": ["agent.id", "agent.name", "package.name", "package.version", "vulnerability.id",
                            "vulnerability.severity", "vulnerability.score.base", "vulnerability.description"]}
        return [h["_source"] for h in self._search(VULN_INDEX, body)["hits"]["hits"]]


# --------------------------------------------------------------------------- demo
class DemoWazuh:
    """In-memory stand-in for Wazuh, loaded from lab/sample_alerts/*.json. Used by demo mode and tests."""

    def __init__(self, sample_dir: str | Path | None = None, alerts: list[dict[str, Any]] | None = None):
        self.alerts: list[dict[str, Any]] = list(alerts or [])
        if sample_dir and not alerts:
            for p in sorted(Path(sample_dir).glob("*.json")):
                data = json.loads(p.read_text())
                for a in data.get("alerts", []):
                    self.alerts.append(a)
        # Shift sample timestamps so they look recent.
        base = datetime.now(UTC) - timedelta(minutes=len(self.alerts) * 2 + 5)
        for i, a in enumerate(self.alerts):
            a.setdefault("timestamp", (base + timedelta(minutes=2 * i)).isoformat())
        self.rules_files: dict[str, str] = {}
        self.ar_log: list[dict[str, Any]] = []
        self.agents = self._derive_agents()
        self.ingested: list[str] = []  # events sent with ingest_events (e.g. simulated Jamf iPad events)

    def _derive_agents(self) -> list[dict[str, Any]]:
        seen: dict[str, dict[str, Any]] = {}
        for a in self.alerts:
            ag = a.get("agent") or {}
            if ag.get("id") and ag["id"] not in seen:
                seen[ag["id"]] = {"id": ag["id"], "name": ag.get("name"), "ip": ag.get("ip"), "status": "active",
                                  "os": {"name": ag.get("os", "Ubuntu" if ag["id"] != "002" else "Windows")}}
        return list(seen.values())

    @staticmethod
    def _get(d: dict[str, Any], dotted: str) -> Any:
        cur: Any = d
        for part in dotted.split("."):
            if not isinstance(cur, dict):
                return None
            cur = cur.get(part)
        return cur

    def _match(self, a: dict[str, Any], query: str | None, agent: str | None, rule_id: str | None,
               min_level: int | None, field_equals: dict[str, str] | None) -> bool:
        if agent and agent not in ((a.get("agent") or {}).get("name"), (a.get("agent") or {}).get("id")):
            return False
        if rule_id and str(self._get(a, "rule.id")) != str(rule_id):
            return False
        if min_level and int(self._get(a, "rule.level") or 0) < int(min_level):
            return False
        for k, v in (field_equals or {}).items():
            if str(self._get(a, k)) != str(v):
                return False
        if query:
            blob = json.dumps(a).lower()
            terms = [t.split(":", 1)[-1].strip('"*').lower() for t in re.split(r"\s+AND\s+|\s+", query) if t]
            if not all(t in blob for t in terms if t not in {"and", "or"}):
                return False
        return True

    def search_alerts(self, *, query: str | None = None, agent: str | None = None, rule_id: str | None = None,
                      min_level: int | None = None, since_minutes: int | None = 1440,
                      field_equals: dict[str, str] | None = None, size: int = 20) -> list[dict[str, Any]]:
        hits = [a for a in self.alerts if self._match(a, query, agent, rule_id, min_level, field_equals)]
        return list(reversed(hits))[:size]

    def aggregate_alerts(self, field: str, *, query: str | None = None, since_minutes: int = 1440,
                         min_level: int | None = None, size: int = 10) -> list[dict[str, Any]]:
        counts: dict[str, int] = {}
        for a in self.alerts:
            if self._match(a, query, None, None, min_level, None):
                v = self._get(a, field)
                if v is not None:
                    counts[str(v)] = counts.get(str(v), 0) + 1
        return [{"value": k, "count": c} for k, c in sorted(counts.items(), key=lambda x: -x[1])[:size]]

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        return next((a for a in self.alerts if a.get("id") == alert_id), None)

    def new_alerts(self, since_iso: str, min_level: int, size: int = 200) -> list[dict[str, Any]]:
        return [a for a in self.alerts
                if a["timestamp"] >= since_iso and int(self._get(a, "rule.level") or 0) >= min_level][:size]

    def list_agents(self) -> list[dict[str, Any]]:
        return self.agents

    def agent_info(self, agent: str) -> dict[str, Any] | None:
        return next((a for a in self.agents if agent in (a["id"], a["name"])), None)

    def vulnerabilities(self, agent: str | None = None, min_severity: str | None = None,
                        size: int = 50) -> list[dict[str, Any]]:
        return []

    def logtest(self, event: str, log_format: str = "syslog", location: str = "aegis-test",
                before: Sequence[str] = ()) -> dict[str, Any]:
        return {"rule": None, "decoder": None, "messages": ["demo mode: logtest needs a real Wazuh manager"]}

    def upload_rules(self, filename: str, xml: str) -> dict[str, Any]:
        self.rules_files[filename] = xml
        return {"error": 0}

    def restart_manager(self) -> dict[str, Any]:
        return {"error": 0}

    def run_active_response(self, agent_ids: list[str], command: str, arguments: list[str],
                            alert: dict[str, Any]) -> dict[str, Any]:
        entry = {"agents": agent_ids, "command": command, "arguments": arguments, "alert": alert}
        self.ar_log.append(entry)
        return {"error": 0, "data": {"total_affected_items": len(agent_ids)}, "demo": True}

    def ingest_events(self, events: list[str]) -> dict[str, Any]:
        self.ingested.extend(events)
        return {"total_affected_items": len(events), "demo": True}


def make_wazuh(settings: Settings) -> WazuhLike:
    if settings.demo:
        return DemoWazuh(Path(__file__).resolve().parent.parent / "lab" / "sample_alerts")
    return WazuhClient(settings)

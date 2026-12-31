"""Threat intelligence lookups for IPs, domains, URLs and file hashes.

Sources, all optional:
- abuse.ch Feodo Tracker IP blocklist and URLhaus host list (free, no key), cached locally for 6 hours.
- VirusTotal v3 (VIRUSTOTAL_API_KEY).
- AbuseIPDB v2 (ABUSEIPDB_API_KEY).
"""

from __future__ import annotations

import ipaddress
import re
import time
from pathlib import Path
from typing import Any

import httpx

from .config import Settings

FEEDS = {
    "feodo_ip": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    "urlhaus_host": "https://urlhaus.abuse.ch/downloads/hostfile/",
}
CACHE_SECONDS = 6 * 3600


def classify(indicator: str) -> str:
    v = indicator.strip()
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", v):
        return "hash"
    if v.startswith(("http://", "https://")):
        return "url"
    if re.fullmatch(r"(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}", v):
        return "domain"
    return "unknown"


class ThreatIntel:
    def __init__(self, settings: Settings, cache_dir: str | Path = ".aegis-cache", offline: bool = False):
        self.s = settings
        self.cache_dir = Path(cache_dir)
        self.offline = offline or settings.demo
        self.http = httpx.Client(timeout=15)
        self._feeds: dict[str, set[str]] = {}

    def _feed(self, name: str) -> set[str]:
        if name in self._feeds:
            return self._feeds[name]
        path = self.cache_dir / f"{name}.txt"
        text = ""
        if path.exists() and time.time() - path.stat().st_mtime < CACHE_SECONDS:
            text = path.read_text()
        elif not self.offline:
            try:
                r = self.http.get(FEEDS[name])
                r.raise_for_status()
                text = r.text
                self.cache_dir.mkdir(exist_ok=True)
                path.write_text(text)
            except httpx.HTTPError:
                text = path.read_text() if path.exists() else ""
        entries: set[str] = set()
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            # hostfile lines look like "127.0.0.1\tevil.example"
            entries.add(line.split()[-1].lower())
        self._feeds[name] = entries
        return entries

    def lookup(self, indicator: str) -> dict[str, Any]:
        kind = classify(indicator)
        out: dict[str, Any] = {"indicator": indicator, "type": kind, "sources": {}}
        if kind == "ip":
            ip = ipaddress.ip_address(indicator)
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                out["note"] = "private or local address: no external reputation"
                out["verdict"] = "internal"
                return out
            out["sources"]["feodo_tracker"] = indicator in self._feed("feodo_ip")
        if kind in {"domain", "url"}:
            host = re.sub(r"^https?://", "", indicator).split("/")[0].lower()
            out["sources"]["urlhaus"] = host in self._feed("urlhaus_host")
        if self.s.virustotal_api_key and not self.offline and kind in {"ip", "domain", "hash", "url"}:
            out["sources"]["virustotal"] = self._virustotal(indicator, kind)
        if self.s.abuseipdb_api_key and not self.offline and kind == "ip":
            out["sources"]["abuseipdb"] = self._abuseipdb(indicator)
        out["verdict"] = self._verdict(out["sources"])
        return out

    def _virustotal(self, indicator: str, kind: str) -> dict[str, Any]:
        import base64

        path = {"ip": f"ip_addresses/{indicator}", "domain": f"domains/{indicator}", "hash": f"files/{indicator}",
                "url": "urls/" + base64.urlsafe_b64encode(indicator.encode()).decode().strip("=")}[kind]
        try:
            r = self.http.get(f"https://www.virustotal.com/api/v3/{path}",
                              headers={"x-apikey": self.s.virustotal_api_key})
            if r.status_code == 404:
                return {"found": False}
            r.raise_for_status()
            stats = r.json()["data"]["attributes"].get("last_analysis_stats", {})
            return {"found": True, "malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0)}
        except (httpx.HTTPError, KeyError) as e:
            return {"error": str(e)[:200]}

    def _abuseipdb(self, ip: str) -> dict[str, Any]:
        try:
            r = self.http.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90},
                              headers={"Key": self.s.abuseipdb_api_key, "Accept": "application/json"})
            r.raise_for_status()
            d = r.json()["data"]
            return {"abuse_confidence": d.get("abuseConfidenceScore"), "reports": d.get("totalReports"),
                    "country": d.get("countryCode"), "isp": d.get("isp")}
        except (httpx.HTTPError, KeyError) as e:
            return {"error": str(e)[:200]}

    @staticmethod
    def _verdict(sources: dict[str, Any]) -> str:
        if sources.get("feodo_tracker") or sources.get("urlhaus"):
            return "malicious"
        vt = sources.get("virustotal") or {}
        if vt.get("malicious", 0) >= 3:
            return "malicious"
        if vt.get("malicious", 0) or vt.get("suspicious", 0):
            return "suspicious"
        ab = sources.get("abuseipdb") or {}
        if (ab.get("abuse_confidence") or 0) >= 75:
            return "malicious"
        if (ab.get("abuse_confidence") or 0) >= 25:
            return "suspicious"
        return "unknown"

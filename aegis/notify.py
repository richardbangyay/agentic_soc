"""SOC notifications to a Slack or Microsoft Teams incoming webhook (both accept {"text": ...})."""

from __future__ import annotations

import httpx

from .store import Store


class Notifier:
    def __init__(self, webhook_url: str, store: Store, base_url: str = "http://localhost:8080"):
        self.url = webhook_url
        self.store = store
        self.base_url = base_url.rstrip("/")

    def send(self, text: str, case_id: int | None = None) -> bool:
        if case_id:
            text = f"{text}\n{self.base_url}/cases/{case_id}"
        self.store.audit("system", "notify", {"case_id": case_id, "text": text[:500], "sent": bool(self.url)})
        if not self.url:
            return False
        try:
            httpx.post(self.url, json={"text": text}, timeout=10).raise_for_status()
            return True
        except httpx.HTTPError as e:
            self.store.audit("system", "notify.error", {"error": str(e)[:300]})
            return False

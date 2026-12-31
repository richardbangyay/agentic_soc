"""Jamf Pro iPad events into Wazuh, for EFB (electronic flight bag) iPads such as ForeFlight fleets.

Three parts:

* A real Jamf Pro server posts its webhooks (MobileDeviceEnrolled, MobileDeviceUnEnrolled,
  MobileDeviceInventoryCompleted, ...) to the console at POST /integrations/jamf/webhook.
* `aegis jamf-simulate` (the "Run iPad scenario" button on the lab's Lab controls page) builds the same
  Jamf-shaped webhooks for a made-up EFB iPad and marks every event `simulated: true`.
* `JamfAPI`: after an inventory or enrollment webhook, a read-only Jamf Pro API client reads that one iPad's
  security state (passcode, jailbreak, iPadOS version, Lost Mode, whether the EFB app is installed).

Webhooks are turned into flat JSON events by `to_wazuh_events` and sent to the Wazuh server API (POST /events),
so the real Wazuh rules in detections/rules/100200-jamf-ipad-efb.xml decide what becomes an alert. From there
the normal AegisIQ pipeline (triage, investigation, response proposals) takes over.

An iPad is not a Wazuh agent. Wazuh records these events against the manager (agent 000), so `device_view`
shows the iPad's name as the host instead, and the response executor already refuses to act on agent 000.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any

import httpx

# Jamf Pro webhook names for mobile devices (developer.jamf.com/jamf-pro/docs/webhooks-1). Jamf's own sample
# spells the unenroll event "MobileDeviceUnEnrolled", so names are compared without case.
MOBILE_EVENTS = {"mobiledevicecheckin", "mobiledevicecommandcompleted", "mobiledeviceenrolled",
                 "mobiledeviceinventorycompleted", "mobiledevicepushsent", "mobiledeviceunenrolled",
                 "smartgroupmobiledevicemembershipchange"}

FINDING_TEXT = {
    "unenrolled": "The iPad left Jamf management (its MDM profile was removed or it was unmanaged), so its "
                  "EFB settings and restrictions no longer apply.",
    "jailbroken": "Jamf reports the iPad as jailbroken. iPadOS protections can no longer be trusted.",
    "no_passcode": "The iPad has no passcode, so anyone holding it can open the EFB and its data.",
    "os_outdated": "The iPad runs an iPadOS version below the fleet's EFB baseline.",
    "efb_app_missing": "The EFB app is no longer installed on the iPad.",
    "lost_mode": "The iPad was put in Lost Mode.",
}

NOTE = ("This event is about an iPad managed by Jamf Pro, not a Wazuh agent. Wazuh lists it under the Wazuh "
        "manager (agent 000) only because the manager received it; never propose actions against agent 000. "
        "Containment for an iPad is done by people in Jamf (Lost Mode, re-enroll, wipe) and in flight operations "
        "(take the iPad out of EFB use).")


def _version_tuple(v: str | None) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:3]) or (0,)


def findings(event_name: str, posture: dict[str, Any] | None, min_os: str, efb_app_id: str) -> list[str]:
    """What is wrong with the iPad, from the webhook name and (when known) its inventory posture."""
    out: list[str] = []
    if event_name.lower() == "mobiledeviceunenrolled":
        out.append("unenrolled")
    p = posture or {}
    if p.get("jailbreak_detected") is True:
        out.append("jailbroken")
    if p.get("passcode_present") is False:
        out.append("no_passcode")
    if p.get("os_version") and _version_tuple(p["os_version"]) < _version_tuple(min_os):
        out.append("os_outdated")
    if "apps" in p and efb_app_id and efb_app_id not in (p.get("apps") or []):
        out.append("efb_app_missing")
    if p.get("lost_mode") is True:
        out.append("lost_mode")
    return out


def to_wazuh_events(payload: dict[str, Any], *, posture: dict[str, Any] | None = None, simulated: bool = False,
                    min_os: str = "18.0", efb_app_id: str = "") -> list[str]:
    """Turn one Jamf Pro webhook into Wazuh events (JSON strings): one per finding, or one plain event."""
    hook = payload.get("webhook") or {}
    ev = payload.get("event") or {}
    name = str(hook.get("webhookEvent") or "")
    if name.lower() not in MOBILE_EVENTS:
        return []
    device = {
        "name": str(ev.get("deviceName") or ev.get("serialNumber") or "unknown iPad")[:80],
        "serial": ev.get("serialNumber"), "model": ev.get("modelDisplay") or ev.get("model"),
        "os_version": (posture or {}).get("os_version") or ev.get("osVersion"), "username": ev.get("username"),
        "ip": ev.get("ipAddress"), "udid": ev.get("udid"), "jamf_id": ev.get("jssID"),
    }
    base: dict[str, Any] = {
        "integration": "jamf", "simulated": simulated,
        "source": "AegisIQ iPad simulator (not a real device)" if simulated else "Jamf Pro webhook",
        "jamf": {"event": name, "webhook_id": hook.get("id"), "event_time_ms": hook.get("eventTimestamp"),
                 "device": device, "efb_app_id": efb_app_id or None},
        "note": NOTE,
    }
    if posture:
        base["jamf"]["posture"] = {k: v for k, v in posture.items() if k != "apps"}
    out = []
    for f in findings(name, posture, min_os, efb_app_id) or ["none"]:
        e = json.loads(json.dumps(base))
        e["jamf"]["finding"] = f
        if f in FINDING_TEXT:
            e["jamf"]["detail"] = FINDING_TEXT[f]
        out.append(json.dumps(e, separators=(",", ":")))
    return out


def device_view(alert: dict[str, Any]) -> dict[str, Any]:
    """Show a Jamf alert under the iPad's name rather than the Wazuh manager that received it."""
    data = alert.get("data") or {}
    if data.get("integration") != "jamf":
        return alert
    device = (data.get("jamf") or {}).get("device") or {}
    agent = dict(alert.get("agent") or {})
    agent["received_by"] = agent.get("name")
    agent["name"] = device.get("name") or agent.get("name")
    if device.get("ip"):
        agent["ip"] = device["ip"]
    alert["agent"] = agent
    return alert


# --------------------------------------------------------------------------- Jamf Pro API (read-only)
# Webhooks say what happened, not the iPad's security state. After an inventory or enrollment webhook, AegisIQ
# reads that one device from the Jamf Pro API with a client that the customer limits to "Read Mobile Devices".
POSTURE_EVENTS = {"mobiledeviceinventorycompleted", "mobiledeviceenrolled"}


class JamfAPIError(RuntimeError):
    pass


class JamfAPI:
    """Read-only Jamf Pro API client using an API client (OAuth client credentials).

    Only two calls exist: POST /api/oauth/token and GET /api/v2/mobile-devices/{id}/detail. Nothing here can
    change a device or a Jamf setting, and the customer's API role should allow only "Read Mobile Devices".
    """

    def __init__(self, base_url: str, client_id: str, client_secret: str, *, verify: bool | str = True,
                 timeout: float = 15, transport: httpx.BaseTransport | None = None):
        if not base_url.startswith("https://"):
            raise ValueError("the Jamf Pro URL must start with https://")
        self.client_id = client_id
        self.client_secret = client_secret
        self.http = httpx.Client(base_url=base_url.rstrip("/"), verify=verify, timeout=timeout, transport=transport)
        self._token: str | None = None
        self._token_until = 0.0

    def _auth(self) -> str:
        if self._token and time.time() < self._token_until:
            return self._token
        r = self.http.post("/api/oauth/token", data={"client_id": self.client_id, "client_secret": self.client_secret,
                                                     "grant_type": "client_credentials"})
        if r.status_code != 200:
            raise JamfAPIError(f"Jamf sign-in failed: HTTP {r.status_code}. Check the API client id and secret, "
                               "and that the client is enabled.")
        body = r.json()
        self._token = body["access_token"]
        self._token_until = time.time() + max(30, int(body.get("expires_in", 300)) - 30)
        return self._token

    def device_detail(self, device_id: str | int) -> dict[str, Any]:
        if not re.fullmatch(r"\d{1,12}", str(device_id)):
            raise JamfAPIError(f"not a Jamf mobile device id: {device_id!r}")
        r = self.http.get(f"/api/v2/mobile-devices/{device_id}/detail",
                          headers={"Authorization": f"Bearer {self._auth()}", "Accept": "application/json"})
        if r.status_code == 401:
            self._token = None
            r = self.http.get(f"/api/v2/mobile-devices/{device_id}/detail",
                              headers={"Authorization": f"Bearer {self._auth()}", "Accept": "application/json"})
        if r.status_code == 403:
            raise JamfAPIError("Jamf refused: the API role needs the 'Read Mobile Devices' privilege.")
        if r.status_code != 200:
            raise JamfAPIError(f"Jamf device {device_id}: HTTP {r.status_code}")
        return r.json()

    def posture(self, device_id: str | int) -> dict[str, Any]:
        return posture_from_detail(self.device_detail(device_id))


def make_jamf_api(settings: Any) -> JamfAPI | None:
    """The read-only Jamf client, or None when AEGIS_JAMF_URL / _CLIENT_ID / _CLIENT_SECRET are not all set."""
    if not (settings.jamf_url and settings.jamf_client_id and settings.jamf_client_secret):
        return None
    return JamfAPI(settings.jamf_url, settings.jamf_client_id, settings.jamf_client_secret)


def _first(*values: Any) -> Any:
    return next((v for v in values if v is not None), None)


def posture_from_detail(d: dict[str, Any]) -> dict[str, Any]:
    """Reduce a Jamf mobile device record to the few facts the EFB checks need.

    Handles both shapes Jamf uses: v2 detail (`ios.security`, `ios.applications`) and the sectioned inventory
    (`general`, `security`, `applications`). Only app bundle ids are kept, and only long enough to check for
    the EFB app; the app list itself is never forwarded to Wazuh.
    """
    ios = d.get("ios") or {}
    general = d.get("general") or {}
    sec = ios.get("security") or d.get("security") or {}
    apps = ios.get("applications") if "applications" in ios else d.get("applications")
    out: dict[str, Any] = {
        "os_version": _first(d.get("osVersion"), general.get("osVersion")),
        "passcode_present": sec.get("passcodePresent"),
        "jailbreak_detected": _jailbreak(sec.get("jailBreakDetected")),
        "lost_mode": sec.get("lostModeEnabled"),
        "supervised": _first(ios.get("supervised"), general.get("supervised")),
        "managed": _first(d.get("managed"), general.get("managed")),
    }
    if isinstance(apps, list):
        out["apps"] = [a.get("identifier") or a.get("bundleId") for a in apps if isinstance(a, dict)]
    return {k: v for k, v in out.items() if v is not None}


def _jailbreak(value: Any) -> bool | None:
    # Jamf reports a boolean in some versions and a string ("Jailbroken", "Not Jailbroken", "Unknown") in others.
    if isinstance(value, bool) or value is None:
        return value
    v = str(value).strip().lower()
    if v in {"true", "jailbroken", "yes"}:
        return True
    if v in {"false", "not jailbroken", "no"}:
        return False
    return None


def new_findings(store: Any, udid: str, events: list[str], complete: bool) -> list[str]:
    """Keep only findings that are new for this iPad since the last report, so a problem Jamf re-reports on
    every inventory raises one alert, not one a day. Unenroll always passes through.

    `complete` means the events came from a full posture check: then a finding that is no longer reported has
    cleared and is forgotten (so it alerts again if it comes back). Otherwise known findings are kept."""
    key = f"jamf_findings:{udid}"
    before = set(json.loads(store.get_kv(key) or "[]"))
    now: set[str] = set()
    keep: list[str] = []
    for e in events:
        f = json.loads(e)["jamf"]["finding"]
        if f != "none":
            now.add(f)
        if f == "unenrolled" or f not in before:
            keep.append(e)
    remembered = now if complete else before | now
    store.set_kv(key, json.dumps(sorted(remembered - {"unenrolled"})))
    return keep


def allowed(ev: dict[str, Any], allowlist: set[str]) -> bool:
    """Jamf webhooks fire for every iPad in the customer's Jamf. With an allowlist (serial numbers or UDIDs),
    only those iPads are processed; anything else is dropped before it is looked up, stored or forwarded."""
    if not allowlist:
        return True
    ids = {str(ev.get(k) or "").strip().upper() for k in ("serialNumber", "udid")}
    return bool(ids & {a.upper() for a in allowlist})


def handle_webhook(payload: dict[str, Any], *, wazuh: Any, store: Any, api: JamfAPI | None, min_os: str,
                   efb_app_id: str, allowlist: set[str] | None = None) -> dict[str, Any]:
    """Everything the console does with one Jamf webhook. Returns a summary for the audit log."""
    hook = payload.get("webhook") or {}
    ev = payload.get("event") or {}
    name = str(hook.get("webhookEvent") or "")
    if not allowed(ev, allowlist or set()):
        return {"event": name, "forwarded": 0, "dropped": "device not on the allowlist"}
    posture, error = None, None
    if api is not None and name.lower() in POSTURE_EVENTS and ev.get("jssID") is not None:
        try:
            posture = api.posture(ev["jssID"])
        except (JamfAPIError, httpx.HTTPError, ValueError, KeyError) as e:
            error = str(e)[:300]  # still forward the webhook itself
    events = to_wazuh_events(payload, posture=posture, min_os=min_os, efb_app_id=efb_app_id)
    udid = str(ev.get("udid") or ev.get("serialNumber") or ev.get("jssID") or "")
    if udid and events:
        events = new_findings(store, udid, events, complete=posture is not None)
    if events:
        wazuh.ingest_events(events)
    return {"event": name, "forwarded": len(events), "posture_checked": posture is not None,
            **({"jamf_api_error": error} if error else {})}


# --------------------------------------------------------------------------- simulator
SIM_DEVICE = {
    "deviceName": "SIM-EFB-iPad-C-FDMO", "serialNumber": "SIMF0RDEM0001", "model": "iPad14,10",
    "modelDisplay": "iPad Air 13-inch (M2)", "product": "iPad", "udid": "00000000-SIMULATED-EFB-0000000000001",
    "osVersion": "18.6", "osBuild": "22G86", "username": "first.officer.demo", "ipAddress": "10.20.30.41",
    "jssID": 9001, "wifiMacAddress": "02:00:00:00:00:01", "bluetoothMacAddress": None, "imei": None,
    "icciID": None, "room": "Demo Air EFB fleet", "userDirectoryID": "-1", "version": "18.6",
    "managementId": "00000000-0000-0000-0000-00000000sim1", "mdmCommand": None, "mdmCommandUUID": None,
}


def _hook(name: str, n: int, device: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"webhook": {"id": 900 + n, "name": f"AegisIQ simulated {name}", "webhookEvent": name,
                        "eventTimestamp": int(time.time() * 1000)},
            "event": {**device, **extra}}


def scenario(efb_app_id: str, device_name: str | None = None) -> list[tuple[dict[str, Any], dict[str, Any] | None]]:
    """A ForeFlight-style EFB iPad that drifts out of compliance and is then pulled out of management.

    Returns (webhook payload, posture) pairs in order. Posture stands in for what Jamf's inventory API reports.
    """
    d = dict(SIM_DEVICE)
    if device_name:
        d["deviceName"] = device_name
    healthy = {"os_version": "18.6", "passcode_present": True, "jailbreak_detected": False, "lost_mode": False,
               "supervised": True, "apps": [efb_app_id]}
    old_os = {**healthy, "os_version": "17.4"}
    return [
        (_hook("MobileDeviceEnrolled", 1, d), healthy),
        (_hook("MobileDeviceInventoryCompleted", 2, d, osVersion="17.4"), old_os),
        (_hook("MobileDeviceInventoryCompleted", 3, d, osVersion="17.4"), {**old_os, "apps": []}),
        (_hook("MobileDeviceInventoryCompleted", 4, d, osVersion="17.4"), {**old_os, "apps": [],
                                                                           "passcode_present": False}),
        (_hook("MobileDeviceInventoryCompleted", 5, d, osVersion="17.4"), {**old_os, "apps": [],
                                                                           "jailbreak_detected": True}),
        (_hook("MobileDeviceUnEnrolled", 6, d, osVersion="17.4"), None),
    ]


def simulate(wazuh: Any, *, efb_app_id: str, min_os: str, device_name: str | None = None) -> list[str]:
    """Send the simulated scenario to Wazuh, deduplicating repeated findings. Returns the findings sent."""
    sent: list[str] = []
    seen: set[str] = set()
    for payload, posture in scenario(efb_app_id, device_name):
        events = []
        for e in to_wazuh_events(payload, posture=posture, simulated=True, min_os=min_os, efb_app_id=efb_app_id):
            f = json.loads(e)["jamf"]["finding"]
            if f in seen and f != "none":
                continue  # Jamf re-reports an open problem on every inventory; send it once
            seen.add(f)
            events.append(e)
            sent.append(f)
        if events:
            wazuh.ingest_events(events)
            time.sleep(1)  # keep events in order in Wazuh
    return sent

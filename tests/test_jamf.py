from __future__ import annotations

import json
from dataclasses import replace

import httpx
import pytest
from fastapi.testclient import TestClient

from aegis.jamf import (
    JamfAPI,
    JamfAPIError,
    device_view,
    handle_webhook,
    posture_from_detail,
    scenario,
    simulate,
    to_wazuh_events,
)
from aegis.store import Store
from aegis.wazuh import DemoWazuh
from aegis.web import create_app

from .conftest import make_soc

APP = "com.foreflight.ForeFlightMobile"


def _hook(name: str, **event: object) -> dict:
    return {"webhook": {"id": 1, "name": "t", "webhookEvent": name, "eventTimestamp": 1765478400000},
            "event": {"deviceName": "EFB-07", "serialNumber": "F9XYZ", "osVersion": "18.6", **event}}


def test_unenroll_and_posture_findings():
    out = [json.loads(e) for e in to_wazuh_events(_hook("MobileDeviceUnEnrolled"), efb_app_id=APP)]
    assert [e["jamf"]["finding"] for e in out] == ["unenrolled"]
    assert out[0]["integration"] == "jamf" and out[0]["simulated"] is False
    posture = {"os_version": "17.4", "passcode_present": False, "jailbreak_detected": True, "apps": []}
    found = {json.loads(e)["jamf"]["finding"] for e in to_wazuh_events(
        _hook("MobileDeviceInventoryCompleted"), posture=posture, min_os="18.0", efb_app_id=APP)}
    assert found == {"jailbroken", "no_passcode", "os_outdated", "efb_app_missing"}


def test_healthy_or_unknown_events():
    healthy = {"os_version": "18.6", "passcode_present": True, "jailbreak_detected": False, "apps": [APP]}
    out = to_wazuh_events(_hook("MobileDeviceEnrolled"), posture=healthy, efb_app_id=APP)
    assert [json.loads(e)["jamf"]["finding"] for e in out] == ["none"]
    assert to_wazuh_events(_hook("ComputerCheckIn")) == []
    assert to_wazuh_events({}) == []


def test_device_view_shows_the_ipad_not_the_manager():
    alert = {"agent": {"id": "000", "name": "wazuh.manager"},
             "data": {"integration": "jamf", "jamf": {"device": {"name": "EFB-07", "ip": "10.0.0.7"}}}}
    a = device_view(alert)["agent"]
    assert a == {"id": "000", "name": "EFB-07", "received_by": "wazuh.manager", "ip": "10.0.0.7"}
    other = {"agent": {"id": "001", "name": "web-01"}, "data": {"srcip": "1.2.3.4"}}
    assert device_view(other)["agent"]["name"] == "web-01"


def test_simulation_is_labelled_and_sends_each_finding_once(monkeypatch):
    monkeypatch.setattr("aegis.jamf.time.sleep", lambda s: None)
    wz = DemoWazuh(alerts=[])
    sent = simulate(wz, efb_app_id=APP, min_os="18.0")
    assert sent == ["none", "os_outdated", "efb_app_missing", "no_passcode", "jailbroken", "unenrolled"]
    events = [json.loads(e) for e in wz.ingested]
    assert len(events) == 6
    assert all(e["simulated"] is True and "simulator" in e["source"] for e in events)
    assert all(e["jamf"]["device"]["name"].startswith("SIM-") for e in events)
    assert len(scenario(APP)) == 6


def _webhook_client(settings, secret="s3cret"):
    s = replace(settings, jamf_webhook_secret=secret)
    soc, _ = make_soc(s, lambda req: None)
    return TestClient(create_app(s, soc)), soc


def test_webhook_off_without_secret(settings):
    c, _ = _webhook_client(settings, secret="")
    assert c.post("/integrations/jamf/webhook", json=_hook("MobileDeviceUnEnrolled")).status_code == 404


def test_webhook_needs_the_secret(settings):
    c, soc = _webhook_client(settings)
    url = "/integrations/jamf/webhook"
    assert c.post(url, json=_hook("MobileDeviceUnEnrolled")).status_code == 401
    assert c.post(url, json=_hook("MobileDeviceUnEnrolled"), auth=("jamf", "wrong")).status_code == 401
    # An analyst login is not the webhook secret.
    assert c.post(url, json=_hook("MobileDeviceUnEnrolled"), auth=("alice", "pw")).status_code == 401
    assert soc.wazuh.ingested == []


def test_webhook_forwards_to_wazuh(settings):
    c, soc = _webhook_client(settings)
    url = "/integrations/jamf/webhook"
    r = c.post(url, json=_hook("MobileDeviceUnEnrolled"), auth=("jamf", "s3cret"))
    assert r.status_code == 202 and r.json() == {"forwarded": 1}
    r = c.post(url, json=_hook("MobileDeviceEnrolled"), headers={"X-AegisIQ-Token": "s3cret"})
    assert r.status_code == 202
    found = [json.loads(e)["jamf"]["finding"] for e in soc.wazuh.ingested]
    assert found == ["unenrolled", "none"]
    assert c.post(url, content=b"not json", auth=("jamf", "s3cret")).status_code == 400
    assert any(row["event"] == "jamf.webhook" for row in soc.store.audit_log())


# ------------------------------------------------------------------ read-only Jamf Pro API
DETAIL = {"id": "7", "name": "EFB-07", "osVersion": "17.4", "managed": True, "udid": "U-7",
          "ios": {"supervised": True,
                  "security": {"passcodePresent": False, "jailBreakDetected": "Not Jailbroken",
                               "lostModeEnabled": False},
                  "applications": [{"identifier": "com.example.mail", "name": "Mail"}]}}


class FakeJamf:
    """A stand-in Jamf Pro server that records every request."""

    def __init__(self, detail=DETAIL, token_status=200, detail_status=200):
        self.detail, self.token_status, self.detail_status = detail, token_status, detail_status
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path == "/api/oauth/token":
            if self.token_status != 200:
                return httpx.Response(self.token_status)
            return httpx.Response(200, json={"access_token": "tok", "token_type": "Bearer", "expires_in": 1199})
        assert request.headers["authorization"] == "Bearer tok"
        return httpx.Response(self.detail_status, json=self.detail)

    def api(self) -> JamfAPI:
        return JamfAPI("https://acme.jamfcloud.com", "cid", "csecret", transport=httpx.MockTransport(self))


def test_api_signs_in_once_and_reads_only():
    fake = FakeJamf()
    api = fake.api()
    p = api.posture(7)
    api.posture(7)
    assert p == {"os_version": "17.4", "passcode_present": False, "jailbreak_detected": False, "lost_mode": False,
                 "supervised": True, "managed": True, "apps": ["com.example.mail"]}
    paths = [(r.method, r.url.path) for r in fake.requests]
    assert paths == [("POST", "/api/oauth/token"), ("GET", "/api/v2/mobile-devices/7/detail"),
                     ("GET", "/api/v2/mobile-devices/7/detail")]   # token reused
    assert b"grant_type=client_credentials" in fake.requests[0].content
    assert all(m in {"GET", "POST"} for m, _ in paths)


def test_api_refuses_bad_input_and_explains_errors():
    with pytest.raises(ValueError):
        JamfAPI("http://acme.jamfcloud.com", "a", "b")
    with pytest.raises(JamfAPIError, match="not a Jamf mobile device id"):
        FakeJamf().api().device_detail("7/../../users")
    with pytest.raises(JamfAPIError, match="sign-in failed"):
        FakeJamf(token_status=401).api().posture(7)
    with pytest.raises(JamfAPIError, match="Read Mobile Devices"):
        FakeJamf(detail_status=403).api().posture(7)


def test_posture_from_sectioned_inventory_shape():
    p = posture_from_detail({"general": {"osVersion": "18.6", "supervised": True},
                             "security": {"passcodePresent": True, "jailBreakDetected": "Jailbroken"},
                             "applications": [{"bundleId": APP}]})
    assert p["jailbreak_detected"] is True and p["apps"] == [APP] and p["os_version"] == "18.6"


def test_inventory_webhook_checks_posture_and_alerts_once_per_problem():
    fake, wz, store = FakeJamf(), DemoWazuh(alerts=[]), Store(":memory:")
    hook = _hook("MobileDeviceInventoryCompleted", jssID=7, udid="U-7")
    kw = dict(wazuh=wz, store=store, api=fake.api(), min_os="18.0", efb_app_id=APP)
    r = handle_webhook(hook, **kw)
    assert r["posture_checked"] and r["forwarded"] == 3
    found = [json.loads(e)["jamf"]["finding"] for e in wz.ingested]
    assert found == ["no_passcode", "os_outdated", "efb_app_missing"]
    assert all("apps" not in json.loads(e)["jamf"].get("posture", {}) for e in wz.ingested)  # app list stays home
    # Next day's inventory reports the same problems: nothing new is sent.
    assert handle_webhook(hook, **kw)["forwarded"] == 0
    # The passcode is fixed, then removed again: it alerts again.
    fake.detail = {**DETAIL, "ios": {**DETAIL["ios"], "security": {"passcodePresent": True}}}
    handle_webhook(hook, **kw)
    fake.detail = DETAIL
    wz.ingested.clear()
    handle_webhook(hook, **kw)
    assert [json.loads(e)["jamf"]["finding"] for e in wz.ingested] == ["no_passcode"]


def test_webhook_still_forwarded_when_jamf_api_fails():
    wz, store = DemoWazuh(alerts=[]), Store(":memory:")
    store.set_kv("jamf_findings:U-7", json.dumps(["no_passcode"]))
    r = handle_webhook(_hook("MobileDeviceInventoryCompleted", jssID=7, udid="U-7"), wazuh=wz, store=store,
                       api=FakeJamf(detail_status=500).api(), min_os="18.0", efb_app_id=APP)
    assert r["posture_checked"] is False and "HTTP 500" in r["jamf_api_error"] and r["forwarded"] == 1
    assert json.loads(store.get_kv("jamf_findings:U-7")) == ["no_passcode"]   # not forgotten on a failed check
    handle_webhook(_hook("MobileDeviceUnEnrolled", udid="U-7"), wazuh=wz, store=store, api=None,
                   min_os="18.0", efb_app_id=APP)
    handle_webhook(_hook("MobileDeviceUnEnrolled", udid="U-7"), wazuh=wz, store=store, api=None,
                   min_os="18.0", efb_app_id=APP)
    assert [json.loads(e)["jamf"]["finding"] for e in wz.ingested].count("unenrolled") == 2


def test_allowlist_drops_other_ipads_before_any_lookup():
    fake, wz, store = FakeJamf(), DemoWazuh(alerts=[]), Store(":memory:")
    kw = dict(wazuh=wz, store=store, api=fake.api(), min_os="18.0", efb_app_id=APP, allowlist={"f9xyz"})
    other = _hook("MobileDeviceInventoryCompleted", serialNumber="OTHER1", udid="U-9", jssID=9)
    r = handle_webhook(other, **kw)
    assert r["forwarded"] == 0 and "allowlist" in r["dropped"]
    assert fake.requests == [] and wz.ingested == [] and store.get_kv("jamf_findings:U-9") is None
    assert handle_webhook(_hook("MobileDeviceInventoryCompleted", jssID=7, udid="U-7"), **kw)["forwarded"] == 3

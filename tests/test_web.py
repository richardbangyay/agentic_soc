from __future__ import annotations

from fastapi.testclient import TestClient

from aegis.web import create_app

from .conftest import make_soc


def test_console_auth_and_approval_flow(settings):
    soc, _ = make_soc(settings, lambda req: None)
    cid = soc.store.create_case("Brute force", "high", "agent:triage")
    aid = soc.store.propose_action(cid, "block_ip", "203.0.113.45", {"agent_ids": ["001"]}, "brute force",
                                   "lab-002", "medium", "agent:response")
    app = create_app(settings, soc)
    c = TestClient(app)
    assert c.get("/").status_code == 401
    assert c.get("/", auth=("alice", "wrong")).status_code == 401
    for path in ["/", "/cases", f"/cases/{cid}", "/approvals", "/alerts", "/alerts?spotcheck=1", "/hunts",
                 "/detections", "/reports", "/audit", "/api/cases", "/api/actions"]:
        r = c.get(path, auth=("alice", "pw"))
        assert r.status_code == 200, path
    assert "Approve and run" in c.get("/approvals", auth=("alice", "pw")).text
    # cross-site post is blocked
    r = c.post(f"/actions/{aid}/decide", data={"decision": "approve"}, auth=("alice", "pw"),
               headers={"origin": "https://evil.example"}, follow_redirects=False)
    assert r.status_code == 403
    r = c.post(f"/actions/{aid}/decide", data={"decision": "approve", "note": "ok"}, auth=("alice", "pw"),
               follow_redirects=False)
    assert r.status_code == 303
    a = soc.store.get_action(aid)
    assert a["status"] == "executed" and a["decided_by"] == "alice"
    # decision is in the audit log under the analyst's name
    assert any(r["actor"] == "alice" and r["event"] == "action.approved" for r in soc.store.audit_log())


def test_demo_mode_simulates_and_labels_clearly(settings):
    soc, _ = make_soc(settings, lambda req: None)
    cid = soc.store.create_case("Brute force", "high", "agent:triage")
    aid = soc.store.propose_action(cid, "block_ip", "198.51.100.23", {"agent_ids": ["003"]}, "x", "", "medium",
                                   "agent:response")
    c = TestClient(create_app(settings, soc))
    assert "Demo mode" in c.get("/", auth=("alice", "pw")).text
    c.post(f"/actions/{aid}/decide", data={"decision": "approve"}, auth=("alice", "pw"))
    page = c.get(f"/cases/{cid}?view=analyst", auth=("alice", "pw")).text
    assert "Approved by alice, then <b>simulated</b>" in page
    assert "Approved by alice and simulated" in c.get(f"/cases/{cid}", auth=("alice", "pw")).text
    assert any(r["event"] == "action.executed (simulated)" for r in soc.store.audit_log())


def test_failed_execution_is_not_blamed_on_analyst(settings):
    soc, _ = make_soc(settings, lambda req: None)

    def boom(*a, **k):
        raise ConnectionRefusedError("[Errno 61] Connection refused")
    soc.wazuh.run_active_response = boom
    cid = soc.store.create_case("t", "high", "alice")
    aid = soc.store.propose_action(cid, "block_ip", "198.51.100.23", {"agent_ids": ["003"]}, "x", "", "medium",
                                   "agent:response")
    soc.executor.decide(aid, "alice", True)
    page = TestClient(create_app(settings, soc)).get("/approvals", auth=("alice", "pw")).text
    assert "Approved by alice, but" in page and "execution failed" in page and "failed by" not in page


def test_overview_boxes_link_to_their_pages(settings):
    soc, _ = make_soc(settings, lambda req: None)
    page = TestClient(create_app(settings, soc)).get("/", auth=("alice", "pw")).text
    for href in ('href="/alerts"', 'href="/alerts?spotcheck=1"', 'href="/cases"', 'href="/approvals"',
                 'href="/detections"'):
        assert f'class="card link" {href}' in page


def test_browser_sign_in_and_sign_out(settings):
    soc, _ = make_soc(settings, lambda req: None)
    c = TestClient(create_app(settings, soc))
    html = {"accept": "text/html"}
    # a browser without a session goes to the sign-in form, never a Basic prompt (that can't be signed out of)
    r = c.get("/cases?status=open", headers=html, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login?next=/cases%3Fstatus%3Dopen"
    assert "www-authenticate" not in r.headers
    # Basic credentials cached by a browser no longer sign it in
    assert c.get("/", headers=html, auth=("alice", "pw"), follow_redirects=False).status_code == 303
    assert c.post("/login", data={"username": "alice", "password": "nope"}, headers=html).status_code == 401
    r = c.post("/login", data={"username": "alice", "password": "pw", "next": "/cases?status=open"},
               headers=html, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/cases?status=open"
    assert "httponly" in r.headers["set-cookie"].lower()
    page = c.get("/", headers=html)
    assert page.status_code == 200 and "Sign out" in page.text and "alice" in page.text
    # sign out ends the session
    r = c.post("/signout", headers=html, follow_redirects=False)
    assert r.headers["location"] == "/login?signed_out=1"
    assert c.get("/", headers=html, follow_redirects=False).status_code == 303
    assert "signed out" in c.get("/login?signed_out=1", headers=html).text
    # a forged or tampered cookie is refused, and next= can't send people to another site
    c.cookies.set("aegisiq_session", "YWxpY2V8OTk5OTk5OTk5OQ==.bad")
    assert c.get("/", headers=html, follow_redirects=False).status_code == 303
    r = c.post("/login", data={"username": "bob", "password": "pw2", "next": "//evil.example"},
               headers=html, follow_redirects=False)
    assert r.headers["location"] == "/"


def test_idle_browser_session_ends_on_the_server(settings, monkeypatch):
    import aegis.web as web

    soc, _ = make_soc(settings, lambda req: None)
    c = TestClient(create_app(settings, soc))
    html = {"accept": "text/html"}
    clock = [1_800_000_000.0]
    # move only the server's clock (the test client's cookie jar would drop a Max-Age=300 cookie on its own)
    monkeypatch.setattr(web, "time", type("Clock", (), {"time": staticmethod(lambda: clock[0])}))
    c.post("/login", data={"username": "alice", "password": "pw"}, headers=html, follow_redirects=False)
    page = c.get("/", headers=html)
    assert page.status_code == 200 and "Stay signed in" in page.text
    assert "max-age=300" in page.headers["set-cookie"].lower()

    # checking how long is left does not count as activity
    clock[0] += 200
    assert c.get("/session/status").json() == {"signed_in": True, "seconds_left": 100, "idle_seconds": 300}
    clock[0] += 99
    assert c.get("/session/status").json()["seconds_left"] == 1

    # any real request (here a page) restarts the idle clock, and so does Stay signed in
    assert c.get("/cases", headers=html, follow_redirects=False).status_code == 200
    clock[0] += 299
    assert c.post("/session/keepalive").json()["seconds_left"] == 300
    clock[0] += 299
    assert c.get("/", headers=html, follow_redirects=False).status_code == 200

    # 5 minutes with nothing: the server refuses the cookie, even if the browser still sends it
    cookie = c.cookies.get("aegisiq_session")
    clock[0] += 300
    r = c.get("/cases?status=open", headers=html, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login?next=/cases%3Fstatus%3Dopen&timed_out=1"
    c.cookies.set("aegisiq_session", cookie)
    assert c.post("/session/keepalive").status_code == 401
    assert c.get("/session/status").json()["reason"] == "idle"
    assert "signed out after 5 minutes without activity" in c.get("/login?timed_out=1", headers=html).text
    # the JSON API with Basic auth is not a browser session and is not affected
    assert c.get("/api/cases", auth=("alice", "pw")).status_code == 200


def test_signed_out_cookie_cannot_be_reused(settings):
    soc, _ = make_soc(settings, lambda req: None)
    c = TestClient(create_app(settings, soc))
    html = {"accept": "text/html"}
    c.post("/login", data={"username": "alice", "password": "pw"}, headers=html, follow_redirects=False)
    cookie = c.cookies.get("aegisiq_session")
    c.post("/signout", headers=html, follow_redirects=False)
    c.cookies.set("aegisiq_session", cookie)
    assert c.get("/", headers=html, follow_redirects=False).status_code == 303


def test_idle_timeout_can_be_switched_off(settings):
    from dataclasses import replace

    settings = replace(settings, idle_minutes=0)
    soc, _ = make_soc(settings, lambda req: None)
    c = TestClient(create_app(settings, soc))
    html = {"accept": "text/html"}
    c.post("/login", data={"username": "alice", "password": "pw"}, headers=html, follow_redirects=False)
    assert "Stay signed in" not in c.get("/", headers=html).text


def test_security_headers_and_script_nonce(settings):
    import re

    soc, _ = make_soc(settings, lambda req: None)
    c = TestClient(create_app(settings, soc))
    html = {"accept": "text/html"}
    login = c.get("/login", headers=html)
    for name, value in [("x-frame-options", "DENY"), ("x-content-type-options", "nosniff"),
                        ("referrer-policy", "strict-origin-when-cross-origin"), ("cache-control", "no-store")]:
        assert login.headers[name] == value, name
    csp = login.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp and "unsafe-inline" not in csp.split("style-src")[0]
    assert "strict-transport-security" not in login.headers  # plain http (local runs): no HSTS

    # the console's one inline script (idle warning) carries this response's nonce, so the CSP lets it run
    c.post("/login", data={"username": "alice", "password": "pw"}, headers=html, follow_redirects=False)
    page = c.get("/", headers={**html, "x-forwarded-proto": "https"})
    nonce = re.search(r"'nonce-([^']+)'", page.headers["content-security-policy"]).group(1)
    assert f'<script nonce="{nonce}">' in page.text and page.text.count("<script") == 1
    assert page.headers["strict-transport-security"] == "max-age=31536000; includeSubDomains"
    assert "upgrade-insecure-requests" in page.headers["content-security-policy"]
    assert nonce not in c.get("/", headers=html).headers["content-security-policy"]  # a new nonce every time
    # API answers get the headers too; the API docs page keeps working with its CDN assets
    assert c.get("/api/cases", auth=("alice", "pw")).headers["x-content-type-options"] == "nosniff"
    assert "cdn.jsdelivr.net" in c.get("/api/docs").headers["content-security-policy"]

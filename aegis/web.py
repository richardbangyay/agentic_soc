"""Analyst web console and JSON API (FastAPI).

Sign-in checks AEGIS_ANALYSTS. Browsers use the /login form and a signed session cookie, so the Sign out button
really signs them out. A browser session also ends after AEGIS_IDLE_MINUTES (default 5) without activity: the
server refuses the cookie once that much time has passed since its last request, whatever the browser does, and
the page warns a minute before. Scripts and the JSON API may still use HTTP Basic. Put it behind TLS (a reverse proxy)
outside the lab, and replace both with the customer's SSO before production.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

import httpx
from fastapi import BackgroundTasks, Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from starlette.status import HTTP_303_SEE_OTHER

from . import executive
from .agents.hunting import HUNT_LIBRARY
from .config import Settings
from .devices import case_labels, devices
from .jamf import handle_webhook, make_jamf_api
from .lab import RUNS as LAB_RUNS
from .lab import LabControl
from .metrics import compute, period
from .response import undo_state
from .showcase import Showcase
from .soc import SOC
from .store import OPEN_STATUSES
from .wazuh import WazuhAPIError

TEMPLATES = Path(__file__).resolve().parent / "templates"
SESSION_COOKIE = "aegisiq_session"
SESSION_HOURS = 12  # longest a browser session can last, even when it is in use the whole time
IDLE_WARNING_SECONDS = 60  # the page warns this long before an idle sign-out
# FastAPI's API docs page loads Swagger UI from a CDN with inline scripts, so it gets its own, looser policy.
API_DOCS_PATH = "/api/docs"
API_DOCS_CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "img-src 'self' data: https://fastapi.tiangolo.com; "
                "connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")


class SignInRequired(Exception):
    """A browser asked for a page without a valid session: send it to the sign-in form."""

    def __init__(self, next_url: str, timed_out: bool = False) -> None:
        self.next_url = next_url
        self.timed_out = timed_out


class ViewOnly(Exception):
    """A view-only login (AEGIS_VIEWERS) tried to change something."""


def _is_browser(request: Request) -> bool:
    return "text/html" in request.headers.get("accept", "")


def _safe_next(url: str | None) -> str:
    return url if url and url.startswith("/") and not url.startswith("//") else "/"


def create_app(settings: Settings, soc: SOC | None = None) -> FastAPI:
    showcase = Showcase(settings) if settings.showcase else None
    lab = (LabControl(settings.lab_control_dir, settings.lab_admins, settings.lab_attack_cooldown_minutes)
           if settings.lab_control_dir else None)
    single = None if showcase else (soc or SOC(settings))
    jamf_api = make_jamf_api(settings)

    def S(user: str) -> SOC:  # noqa: N802 - the SOC for this analyst (one per prospect in showcase mode)
        return showcase.soc_for(user) if showcase else single  # type: ignore[return-value]

    app = FastAPI(title=settings.product_name, docs_url="/api/docs", redoc_url=None)
    templates = Jinja2Templates(directory=str(TEMPLATES))
    templates.env.globals["product"] = settings.product_name
    templates.env.filters["pretty"] = lambda v: json.dumps(v, indent=2, default=str) if not isinstance(v, str) else v
    security = HTTPBasic(auto_error=False)
    # The session key changes whenever a login or password changes, which also signs everyone out.
    session_key = hashlib.sha256(
        ("aegisiq-session\n" + json.dumps(sorted(settings.analysts.items()))).encode()).digest()

    def password_ok(username: str, password: str) -> bool:
        expected = settings.analysts.get(username)
        return expected is not None and hmac.compare_digest(password.encode(), expected.encode())

    idle_seconds = max(0, settings.idle_minutes) * 60
    # Sessions ended with Sign out, kept until they would have expired anyway, so a copied cookie can't be reused.
    signed_out: dict[str, float] = {}
    signed_out_lock = threading.Lock()

    def make_session(username: str, sid: str | None = None, issued: int | None = None) -> str:
        """Token = user | session id | issued at | last activity, signed. The server checks both times."""
        now = int(time.time())
        raw = f"{username}|{sid or secrets.token_urlsafe(12)}|{issued or now}|{now}"
        body = base64.urlsafe_b64encode(raw.encode()).decode()
        sig = hmac.new(session_key, body.encode(), hashlib.sha256).hexdigest()
        return f"{body}.{sig}"

    def read_session(token: str | None) -> tuple[dict[str, Any] | None, str]:
        """The session in a cookie, or None and why: "none", "invalid", "idle" or "expired"."""
        if not token or "." not in token:
            return None, "none"
        body, sig = token.rsplit(".", 1)
        if not hmac.compare_digest(sig, hmac.new(session_key, body.encode(), hashlib.sha256).hexdigest()):
            return None, "invalid"
        try:
            username, sid, issued, last = base64.urlsafe_b64decode(body.encode()).decode().rsplit("|", 3)
            issued_at, last_seen = int(issued), int(last)
        except (ValueError, UnicodeDecodeError):
            return None, "invalid"
        now = time.time()
        if username not in settings.analysts or sid in signed_out:
            return None, "invalid"
        if now - issued_at >= SESSION_HOURS * 3600:
            return None, "expired"
        if idle_seconds and now - last_seen >= idle_seconds:
            return None, "idle"
        return {"user": username, "sid": sid, "issued": issued_at, "last": last_seen}, "ok"

    def session_user(token: str | None) -> str | None:
        sess, _ = read_session(token)
        return sess["user"] if sess else None

    def set_session_cookie(request: Request, resp: Response, token: str) -> None:
        https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
        resp.set_cookie(SESSION_COOKIE, token, max_age=idle_seconds or SESSION_HOURS * 3600, httponly=True,
                        secure=https, samesite="lax", path="/")

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> Response:
        """Standard browser protections on every response. Scripts run only from this site or with this
        request's nonce (base.html's inline script carries it), the console can't be framed (clickjacking),
        and over HTTPS the browser is told to never use plain http for this site again (HSTS)."""
        nonce = secrets.token_urlsafe(16)
        request.state.csp_nonce = nonce
        response = await call_next(request)
        https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
        if request.url.path.startswith(API_DOCS_PATH):
            csp = API_DOCS_CSP
        else:
            csp = (f"default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; "
                   "img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; "
                   "base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
            if https:
                csp += "; upgrade-insecure-requests"
        h = response.headers
        h.setdefault("Content-Security-Policy", csp)
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if https:
            h.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if h.get("content-type", "").startswith("text/html"):
            h.setdefault("Cache-Control", "no-store")  # signed-in pages are not kept in shared or back caches
        return response

    @app.middleware("http")
    async def slide_session(request: Request, call_next: Any) -> Response:
        # Any signed-in request counts as activity, except the page's own "how long is left?" check, so the
        # idle clock restarts. The cookie is reissued with the new time; the old one stops working on its own.
        response = await call_next(request)
        sess = getattr(request.state, "session", None)
        if sess and not getattr(request.state, "passive", False) and "set-cookie" not in response.headers:
            set_session_cookie(request, response, make_session(sess["user"], sess["sid"], sess["issued"]))
        return response

    def analyst(request: Request, creds: HTTPBasicCredentials | None = Depends(security)) -> str:
        sess, why = read_session(request.cookies.get(SESSION_COOKIE))
        if sess:
            request.state.session = sess
            return sess["user"]
        if _is_browser(request):
            # Browsers never get a Basic prompt (it can't be signed out of); they get the sign-in form.
            raise SignInRequired(request.url.path + (f"?{request.url.query}" if request.url.query else ""),
                                 timed_out=why == "idle")
        if creds is None or not password_ok(creds.username, creds.password):
            raise HTTPException(401, "invalid credentials", headers={"WWW-Authenticate": "Basic"})
        return creds.username

    def editor(user: str = Depends(analyst)) -> str:
        """Like analyst, for requests that change something: view-only logins are refused here, on the server,
        whatever the page showed them."""
        if user in settings.viewers:
            raise ViewOnly()
        return user

    @app.exception_handler(ViewOnly)
    def view_only(request: Request, exc: ViewOnly) -> Response:
        message = ("Your login has view-only access. You can open every page, case and report, but you can't "
                   "approve or decline actions, change cases or start agents and lab scenarios.")
        if not _is_browser(request):
            return JSONResponse({"detail": "view-only access"}, status_code=403)
        user = session_user(request.cookies.get(SESSION_COOKIE)) or ""
        return page(request, "notice.html", user, status_code=403, title="View-only access", message=message)

    @app.exception_handler(SignInRequired)
    def to_signin(request: Request, exc: SignInRequired) -> RedirectResponse:
        target = "/" if request.method != "GET" else exc.next_url
        query = [f"next={quote(target)}"] if target != "/" else []
        if exc.timed_out:
            query.append("timed_out=1")
        resp = RedirectResponse("/login" + (f"?{'&'.join(query)}" if query else ""), status_code=HTTP_303_SEE_OTHER)
        resp.delete_cookie(SESSION_COOKIE, path="/")
        return resp

    def same_origin(request: Request) -> None:
        # Session cookies and Basic auth are sent automatically by browsers, so block cross-site form posts.
        src = request.headers.get("origin") or request.headers.get("referer")
        if src and urlparse(src).netloc != request.headers.get("host"):
            raise HTTPException(403, "cross-site request blocked")

    def page(request: Request, name: str, user: str, status_code: int = 200, **ctx: Any) -> HTMLResponse:
        s = S(user)
        every_action = s.store.list_actions()
        pending = sum(a["status"] == "pending" for a in every_action)
        return templates.TemplateResponse(request, name, {
            "user": user, "pending": pending, "undo": undo_state(every_action),
            "demo": s.executor.simulated, "showcase": showcase is not None,
            "idle_seconds": idle_seconds if getattr(request.state, "session", None) else 0,
            "idle_warning_seconds": IDLE_WARNING_SECONDS,
            "banner": settings.banner, "lab": lab is not None, "readonly": user in settings.viewers,
            "next_reset": showcase.next_reset(user) if showcase else None, **ctx}, status_code=status_code)

    def agents_off(request: Request, user: str) -> HTMLResponse | None:
        """In showcase mode, spend one run of the daily agent allowance, or explain why agents are off."""
        if showcase is None or showcase.take_agent_run():
            return None
        return page(request, "notice.html", user, status_code=429, title="Live AI agent runs are paused",
                    message=f"This demo shows cases the {settings.product_name} agents already worked. Running "
                            "the agents again uses paid AI time, so it is switched off on this site (or today's "
                            "allowance is used up). Ask Ascend Aegis for a live session to see the agents work in "
                            "real time.")

    def back(url: str) -> RedirectResponse:
        return RedirectResponse(url, status_code=303)

    def background(soc: SOC, fn: Any, *a: Any, **kw: Any) -> None:
        try:
            fn(*a, **kw)
        except Exception as e:  # recorded so the analyst sees it on the case
            soc.store.audit("system", "background.error", {"task": getattr(fn, "__qualname__", str(fn)),
                                                            "error": str(e)[:500]})
            case_id = kw.get("case_id") or (a[0] if a and isinstance(a[0], int) else None)
            if case_id:
                soc.store.add_timeline(case_id, "system", "note", {"error": str(e)[:500]})

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        # Also read the case database, so uptime checks catch a console that runs but can't show cases.
        if single is not None:
            try:
                single.store.list_cases(limit=1)
            except Exception as e:
                raise HTTPException(503, f"case database unavailable: {type(e).__name__}") from e
        return {"status": "ok"}

    # ------------------------------------------------------------- sign in and out
    def login_page(request: Request, next_url: str, error: str = "", signed_out: bool = False,
                   timed_out: bool = False, status_code: int = 200) -> HTMLResponse:
        resp = templates.TemplateResponse(request, "login.html", {
            "next": next_url, "error": error, "signed_out": signed_out, "timed_out": timed_out,
            "idle_minutes": settings.idle_minutes, "banner": settings.banner,
            "showcase": showcase is not None}, status_code=status_code)
        if SESSION_COOKIE in request.cookies:
            resp.delete_cookie(SESSION_COOKIE, path="/")  # whatever is left is no longer valid
        return resp

    @app.get("/login", response_class=HTMLResponse)
    def login_form(request: Request, next: str = "/", signed_out: int = 0,  # noqa: A002
                   timed_out: int = 0) -> Response:
        if session_user(request.cookies.get(SESSION_COOKIE)):
            return back(_safe_next(next))
        return login_page(request, _safe_next(next), signed_out=bool(signed_out),
                          timed_out=bool(timed_out) and idle_seconds > 0)

    @app.post("/login", dependencies=[Depends(same_origin)])
    def login(request: Request, username: str = Form(...), password: str = Form(...),
              next: str = Form("/")) -> Response:  # noqa: A002
        username = username.strip()
        if not password_ok(username, password):
            return login_page(request, _safe_next(next), error="That username and password don't match.",
                              status_code=401)
        resp = back(_safe_next(next))
        set_session_cookie(request, resp, make_session(username))
        return resp

    @app.post("/signout", dependencies=[Depends(same_origin)])
    def signout(request: Request) -> RedirectResponse:
        sess, _ = read_session(request.cookies.get(SESSION_COOKIE))
        if sess:
            now = time.time()
            with signed_out_lock:
                for sid in [k for k, until in signed_out.items() if until < now]:
                    del signed_out[sid]
                signed_out[sess["sid"]] = sess["issued"] + SESSION_HOURS * 3600
        resp = back("/login?signed_out=1")
        resp.delete_cookie(SESSION_COOKIE, path="/")
        return resp

    def session_left(request: Request) -> JSONResponse:
        sess, why = read_session(request.cookies.get(SESSION_COOKIE))
        if not sess:
            return JSONResponse({"signed_in": False, "reason": why}, status_code=401)
        left = (sess["last"] + idle_seconds - time.time()) if idle_seconds else SESSION_HOURS * 3600
        left = min(left, sess["issued"] + SESSION_HOURS * 3600 - time.time())
        return JSONResponse({"signed_in": True, "seconds_left": max(0, int(left)), "idle_seconds": idle_seconds})

    @app.get("/session/status")
    def session_status(request: Request) -> JSONResponse:
        """How long this browser session has left. Checking does not count as activity."""
        request.state.passive = True
        return session_left(request)

    @app.post("/session/keepalive", dependencies=[Depends(same_origin)])
    def session_keepalive(request: Request) -> JSONResponse:
        """The person is using the page (or pressed Stay signed in): restart the idle clock."""
        sess, _ = read_session(request.cookies.get(SESSION_COOKIE))
        if not sess:
            return session_left(request)
        token = make_session(sess["user"], sess["sid"], sess["issued"])
        resp = JSONResponse({"signed_in": True, "seconds_left": idle_seconds or SESSION_HOURS * 3600,
                             "idle_seconds": idle_seconds})
        set_session_cookie(request, resp, token)
        return resp

    # ------------------------------------------------------------- pages
    @app.get("/", response_class=HTMLResponse)
    def dashboard(request: Request, user: str = Depends(analyst)) -> HTMLResponse:
        start, end = period(7)
        m = compute(S(user).store, None, start, end, S(user).repo)
        return page(request, "dashboard.html", user, m=m, cases=S(user).store.list_cases(limit=10),
                    actions=S(user).store.list_actions(status="pending"))

    @app.get("/devices", response_class=HTMLResponse)
    def devices_page(request: Request, user: str = Depends(analyst)) -> HTMLResponse:
        s, problem, agents = S(user), "", []
        try:
            agents = s.wazuh.list_agents()
        except (WazuhAPIError, httpx.HTTPError):
            problem = "The Wazuh server is not answering, so the list can't be shown right now. Try again in a minute."
        return page(request, "devices.html", user, problem=problem, spent=s.runner.spent_today(),
                    budget=settings.daily_budget_usd, devices=devices(
                        agents, s.store.list_actions(), settings.lab_computers, s.executor.simulated))

    @app.get("/cases", response_class=HTMLResponse)
    def cases(request: Request, status: str | None = None, user: str = Depends(analyst)) -> HTMLResponse:
        # "open" means not yet dealt with: new cases and cases the agents are still investigating.
        wanted = OPEN_STATUSES if status == "open" else status
        return page(request, "cases.html", user, cases=S(user).store.list_cases(status=wanted), status=status)

    @app.get("/cases/{case_id}", response_class=HTMLResponse)
    def case(request: Request, case_id: int, view: str = "", user: str = Depends(analyst)) -> HTMLResponse:
        c = S(user).store.get_case(case_id)
        if not c:
            raise HTTPException(404)
        timeline, alerts = S(user).store.timeline(case_id), S(user).store.case_alerts(case_id)
        actions = S(user).store.list_actions(case_id=case_id)
        kinds = case_labels(alerts, settings.lab_computers, S(user).executor.simulated)
        if view == "analyst" or not settings.executive_view:  # the original, technical case page
            return page(request, "case.html", user, c=c, timeline=timeline, alerts=alerts, actions=actions,
                        efb=executive.is_efb(c, alerts), kinds=kinds)
        return page(request, "case_exec.html", user, c=c, actions=actions, kinds=kinds,
                    x=executive.story(c, timeline, alerts, actions), state=executive.action_state,
                    words=executive.action_words, impact=executive.IMPACT_WORDS, brief=executive.brief)

    @app.post("/cases/{case_id}/note", dependencies=[Depends(same_origin)])
    def note(case_id: int, text: str = Form(...), user: str = Depends(editor)) -> RedirectResponse:
        S(user).store.add_timeline(case_id, user, "note", {"text": text})
        return back(f"/cases/{case_id}")

    @app.post("/cases/{case_id}/status", dependencies=[Depends(same_origin)])
    def set_status(case_id: int, status: str = Form(...), resolution: str = Form(""), assignee: str = Form(""),
                   user: str = Depends(editor)) -> RedirectResponse:
        if status not in {"open", "investigating", "contained", "closed"}:
            raise HTTPException(400, "bad status")
        if status == "closed" and not (resolution.strip() or (S(user).store.get_case(case_id) or {}).get("resolution")):
            raise HTTPException(400, "closing a case needs a resolution: what was done and how it was verified")
        S(user).store.update_case(case_id, user, status=status, resolution=resolution or None,
                              assignee=assignee or None)
        return back(f"/cases/{case_id}")

    @app.post("/cases/{case_id}/escalate", dependencies=[Depends(same_origin)])
    def escalate(case_id: int, to: str = Form(...), message: str = Form(""),
                 user: str = Depends(editor)) -> RedirectResponse:
        c = S(user).store.get_case(case_id) or {}
        S(user).store.add_timeline(case_id, user, "escalation", {"to": to, "message": message})
        S(user).notifier.send(f"Escalation of case {case_id} ({c.get('title')}) to {to} by {user}: {message}", case_id)
        return back(f"/cases/{case_id}")

    @app.post("/cases/{case_id}/investigate", dependencies=[Depends(same_origin)])
    def investigate(request: Request, case_id: int, tasks: BackgroundTasks, question: str = Form(""),
                    user: str = Depends(editor)) -> Response:
        if blocked := agents_off(request, user):
            return blocked
        S(user).store.add_timeline(case_id, user, "note", {"text": "Investigation agent started", "question": question})
        tasks.add_task(background, S(user), S(user).investigation.run, case_id, question, user)
        return back(f"/cases/{case_id}")

    @app.post("/cases/{case_id}/respond", dependencies=[Depends(same_origin)])
    def respond(request: Request, case_id: int, tasks: BackgroundTasks, user: str = Depends(editor)) -> Response:
        if blocked := agents_off(request, user):
            return blocked
        S(user).store.add_timeline(case_id, user, "note", {"text": "Response agent started"})
        tasks.add_task(background, S(user), S(user).response.run, case_id)
        return back(f"/cases/{case_id}")

    @app.get("/approvals", response_class=HTMLResponse)
    def approvals(request: Request, user: str = Depends(analyst)) -> HTMLResponse:
        return page(request, "approvals.html", user, actions=S(user).store.list_actions(status="pending"),
                    recent=[a for a in S(user).store.list_actions() if a["status"] != "pending"][:30])

    @app.post("/actions/{action_id}/decide", dependencies=[Depends(same_origin)])
    def decide(request: Request, action_id: int, decision: str = Form(...), note: str = Form(""),
               next_url: str = Form("/approvals"), user: str = Depends(editor)) -> Response:
        if decision not in {"approve", "reject"}:
            raise HTTPException(400)
        if decision == "reject" and not note.strip():
            return page(request, "notice.html", user, status_code=400, title="Give a reason to decline",
                        message="Declining needs a short reason, so the audit log shows why the action was "
                                "turned down. Go back and type one in the reason box.")
        try:
            S(user).executor.decide(action_id, user, approve=decision == "approve", note=note)
        except ValueError as e:
            raise HTTPException(409, str(e)) from e
        return back(next_url if next_url.startswith("/") else "/approvals")

    @app.post("/actions/{action_id}/undo", dependencies=[Depends(same_origin)])
    def undo(action_id: int, next_url: str = Form("/approvals"), user: str = Depends(editor)) -> Response:
        try:
            S(user).executor.propose_undo(action_id, user)
        except ValueError as e:
            raise HTTPException(409, str(e)) from e
        return back(next_url if next_url.startswith("/") else "/approvals")

    @app.get("/alerts", response_class=HTMLResponse)
    def alerts(request: Request, spotcheck: int = 0, user: str = Depends(analyst)) -> HTMLResponse:
        return page(request, "alerts.html", user, alerts=S(user).store.list_alerts(spotcheck_only=bool(spotcheck)),
                    spotcheck=spotcheck)

    @app.post("/alerts/{alert_id}/spotcheck", dependencies=[Depends(same_origin)])
    def spotcheck(alert_id: str, verdict: str = Form(...), user: str = Depends(editor)) -> RedirectResponse:
        S(user).store.record_spotcheck(alert_id, user, verdict)
        if verdict in {"true_positive", "needs_investigation"}:
            a = S(user).store.get_alert(alert_id) or {}
            cid = S(user).store.create_case(f"Reopened by spot check: {a.get('description')}",
                                        a.get("severity") or "medium", user,
                                        summary=f"Analyst disagreed with auto-close. Agent said: {a.get('reasoning')}")
            S(user).store.link_alert(alert_id, cid)
            return back(f"/cases/{cid}")
        return back("/alerts?spotcheck=1")

    @app.get("/hunts", response_class=HTMLResponse)
    def hunts(request: Request, user: str = Depends(analyst)) -> HTMLResponse:
        return page(request, "hunts.html", user, hunts=S(user).store.list_hunts(), library=HUNT_LIBRARY)

    @app.post("/hunts", dependencies=[Depends(same_origin)])
    def run_hunt(request: Request, tasks: BackgroundTasks, hypothesis: str = Form(...),
                 user: str = Depends(editor)) -> Response:
        if blocked := agents_off(request, user):
            return blocked
        S(user).store.audit(user, "hunt.start", {"hypothesis": hypothesis})
        tasks.add_task(background, S(user), S(user).hunting.run, hypothesis)
        return back("/hunts")

    @app.get("/detections", response_class=HTMLResponse)
    def detections(request: Request, user: str = Depends(analyst)) -> HTMLResponse:
        return page(request, "detections.html", user, detections=S(user).store.list_detections(),
                    rules=[p.name for p in S(user).repo.rule_files()])

    @app.get("/detections/{det_id}", response_class=HTMLResponse)
    def detection(request: Request, det_id: int, user: str = Depends(analyst)) -> HTMLResponse:
        d = S(user).store.get_detection(det_id)
        if not d:
            raise HTTPException(404)
        return page(request, "detection.html", user, d=d)

    @app.post("/detections", dependencies=[Depends(same_origin)])
    def draft_detection(request: Request, tasks: BackgroundTasks, request_text: str = Form(...),
                        user: str = Depends(editor)) -> Response:
        if blocked := agents_off(request, user):
            return blocked
        tasks.add_task(background, S(user), S(user).detection.draft, request_text, f"analyst:{user}")
        return back("/detections")

    @app.get("/reports", response_class=HTMLResponse)
    def reports(request: Request, user: str = Depends(analyst)) -> HTMLResponse:
        return page(request, "reports.html", user, reports=S(user).store.list_reports())

    @app.post("/reports", dependencies=[Depends(same_origin)])
    def new_report(request: Request, tasks: BackgroundTasks, days: int = Form(7),
                   user: str = Depends(editor)) -> Response:
        if blocked := agents_off(request, user):
            return blocked
        tasks.add_task(background, S(user), S(user).reporting.run, days, "Your organization")
        return back("/reports")

    @app.get("/reports/{report_id}", response_class=HTMLResponse)
    def report(request: Request, report_id: int, user: str = Depends(analyst)) -> HTMLResponse:
        r = S(user).store.get_report(report_id)
        if not r:
            raise HTTPException(404)
        return page(request, "report.html", user, r=r)

    @app.post("/reports/{report_id}/approve", dependencies=[Depends(same_origin)])
    def approve_report(report_id: int, user: str = Depends(editor)) -> RedirectResponse:
        S(user).store.approve_report(report_id, user)
        return back(f"/reports/{report_id}")

    @app.post("/showcase/reset", dependencies=[Depends(same_origin)])
    def showcase_reset(user: str = Depends(editor)) -> RedirectResponse:
        if showcase is None:
            raise HTTPException(404)
        showcase.reset(user)
        return back("/")

    @app.get("/lab", response_class=HTMLResponse)
    def lab_page(request: Request, message: str = "", user: str = Depends(analyst)) -> HTMLResponse:
        if lab is None:
            raise HTTPException(404)
        viewer = user in settings.viewers
        return page(request, "lab.html", user, status=lab.status(), is_admin=lab.can(user, "reset") and not viewer,
                    can_run=not viewer or settings.viewers_run_scenarios,
                    message=message[:300], version=settings.build_version)

    @app.post("/lab/{action}", dependencies=[Depends(same_origin)])
    def lab_action(action: str, user: str = Depends(analyst)) -> RedirectResponse:
        if lab is None:
            raise HTTPException(404)
        if user in settings.viewers and not (settings.viewers_run_scenarios and action in LAB_RUNS):
            raise ViewOnly()
        refused = lab.request(user, action)
        S(user).store.audit(user, f"lab.{action}", {"refused": refused} if refused else {})
        if refused:

            return back(f"/lab?message={quote(refused)}")
        return back("/lab")

    @app.get("/audit", response_class=HTMLResponse)
    def audit(request: Request, user: str = Depends(analyst)) -> HTMLResponse:
        return page(request, "audit.html", user, rows=S(user).store.audit_log(300))

    # ----------------------------------------------------------- Jamf Pro webhooks
    @app.post("/integrations/jamf/webhook")
    async def jamf_webhook(request: Request) -> JSONResponse:
        """Jamf Pro posts iPad webhooks here (JSON). Off unless AEGIS_JAMF_WEBHOOK_SECRET is set. Jamf sends the
        secret as the Basic authentication password (any user name) or in an X-AegisIQ-Token header."""
        secret = settings.jamf_webhook_secret
        if not secret or single is None:
            raise HTTPException(404)
        given = request.headers.get("x-aegisiq-token", "")
        auth = request.headers.get("authorization", "")
        if not given and auth.lower().startswith("basic "):
            try:
                given = base64.b64decode(auth[6:]).decode().partition(":")[2]
            except (ValueError, UnicodeDecodeError):
                given = ""
        if not hmac.compare_digest(given.encode(), secret.encode()):
            raise HTTPException(401, "invalid webhook secret", headers={"WWW-Authenticate": "Basic"})
        raw = await request.body()
        if len(raw) > 64 * 1024:
            raise HTTPException(413, "webhook too large")
        try:
            payload = json.loads(raw)
        except ValueError as e:
            raise HTTPException(400, "expected a JSON webhook (set Jamf's content type to JSON)") from e
        if not isinstance(payload, dict):
            raise HTTPException(400, "expected a JSON object")
        # The Jamf API and Wazuh calls block, so run them off the event loop.
        result = await run_in_threadpool(handle_webhook, payload, wazuh=single.wazuh, store=single.store,
                                         api=jamf_api, min_os=settings.efb_min_ipados, efb_app_id=settings.efb_app_id,
                                         allowlist=settings.jamf_device_allowlist)
        single.store.audit("jamf", "jamf.webhook", result)
        return JSONResponse({"forwarded": result["forwarded"]}, status_code=202)

    # --------------------------------------------------------------- JSON API
    @app.get("/api/cases")
    def api_cases(user: str = Depends(analyst)) -> JSONResponse:
        return JSONResponse(S(user).store.list_cases())

    @app.get("/api/cases/{case_id}")
    def api_case(case_id: int, user: str = Depends(analyst)) -> JSONResponse:
        return JSONResponse({"case": S(user).store.get_case(case_id), "timeline": S(user).store.timeline(case_id),
                             "actions": S(user).store.list_actions(case_id=case_id)})

    @app.get("/api/actions")
    def api_actions(status: str | None = None, user: str = Depends(analyst)) -> JSONResponse:
        return JSONResponse(S(user).store.list_actions(status=status))

    @app.get("/api/metrics")
    def api_metrics(days: int = 7, user: str = Depends(analyst)) -> JSONResponse:
        start, end = period(days)
        return JSONResponse(compute(S(user).store, S(user).wazuh, start, end, S(user).repo))

    return app

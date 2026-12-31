"""Command line interface: `aegis <command>`. Run `aegis -h` for the list."""

from __future__ import annotations

import argparse
import getpass
import hmac
import json
import logging
import sys
from pathlib import Path
from typing import Any

from .config import Settings

SAMPLES = Path(__file__).resolve().parent.parent / "lab" / "sample_alerts"


def _print(obj: Any) -> None:
    print(json.dumps(obj, indent=2, default=str))


def _analyst(settings: Settings, name: str) -> str:
    """Confirm an analyst's identity before a decision is recorded under their name."""
    if name not in settings.analysts:
        sys.exit(f"{name} is not listed in AEGIS_ANALYSTS")
    pw = getpass.getpass(f"Password for {name}: ")
    if not hmac.compare_digest(pw, settings.analysts[name]):
        sys.exit("wrong password")
    return name


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="aegis", description="AegisIQ agentic SOC")
    p.add_argument("--env", default=".env", help="path to .env file")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the analyst web console")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    sub.add_parser("worker", help="poll Wazuh for alerts forever and run the agent pipeline")
    sub.add_parser("poll", help="poll Wazuh once")
    d = sub.add_parser("demo", help="run the bundled lab scenario through the pipeline (no Wazuh needed)")
    d.add_argument("--file", default=None)

    c = sub.add_parser("cases", help="list cases or show one")
    c.add_argument("case_id", nargs="?", type=int)
    i = sub.add_parser("investigate", help="run the investigation agent on a case")
    i.add_argument("case_id", type=int)
    i.add_argument("--question", default="")
    r = sub.add_parser("respond", help="run the response agent on a case (proposes actions only)")
    r.add_argument("case_id", type=int)
    sub.add_parser("actions", help="list pending response actions")
    for name in ("approve", "reject"):
        a = sub.add_parser(name, help=f"{name} a pending response action")
        a.add_argument("action_id", type=int)
        a.add_argument("--as", dest="analyst", required=True)
        a.add_argument("--note", default="")

    h = sub.add_parser("hunt", help="run a threat hunt")
    g = h.add_mutually_exclusive_group(required=True)
    g.add_argument("--hypothesis")
    g.add_argument("--library", action="store_true", help="run every hunt in the library")
    g.add_argument("--list", action="store_true", help="list the hunt library")

    det = sub.add_parser("detections", help="detection-as-code")
    dsub = det.add_subparsers(dest="dcmd", required=True)
    dsub.add_parser("validate", help="static checks on detections/rules and tests (used by CI)")
    dd = dsub.add_parser("draft", help="ask the detection agent to draft a rule")
    dd.add_argument("request")
    dp = dsub.add_parser("promote", help="move a reviewed draft into detections/rules")
    dp.add_argument("draft_dir")
    dt = dsub.add_parser("deploy-test", help="upload rules to the LAB manager, restart it, and run all tests")
    dt.add_argument("--require-windows", action="store_true", help="fail if the Windows rules can't be tested (CI)")

    rep = sub.add_parser("report", help="draft the weekly report")
    rep.add_argument("--days", type=int, default=7)
    rep.add_argument("--customer", default="Your organization")
    ra = sub.add_parser("report-approve", help="sign off a report draft")
    ra.add_argument("report_id", type=int)
    ra.add_argument("--as", dest="analyst", required=True)
    m = sub.add_parser("metrics", help="print SOC metrics")
    m.add_argument("--days", type=int, default=7)
    sub.add_parser("eval", help="measure triage accuracy on the labelled lab alerts")
    sub.add_parser("check", help="check that Claude API access works, step by step")
    lr = sub.add_parser("lab-release", help="undo approved actions on real computers before a lab reset")
    lr.add_argument("--by", required=True, help="the lab administrator who asked for the reset")
    js = sub.add_parser("jamf-simulate", help="send a SIMULATED Jamf-managed EFB iPad scenario into Wazuh")
    js.add_argument("--device", default=None, help="device name (default SIM-EFB-iPad-C-FDMO)")
    jc = sub.add_parser("jamf-check", help="test the read-only Jamf Pro API client (AEGIS_JAMF_* settings)")
    jc.add_argument("--device-id", default=None, help="Jamf mobile device id to read (shows only its posture)")

    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    settings = Settings.from_env(args.env)

    if args.cmd == "detections" and args.dcmd in {"validate", "promote"}:
        from .detections import DetectionRepo

        repo = DetectionRepo(settings.detections_dir)
        if args.dcmd == "validate":
            rep_ = repo.validate_all()
            _print(rep_)
            sys.exit(0 if rep_["ok"] else 1)
        rp, tp = repo.promote(Path(args.draft_dir))
        print(f"Wrote {rp} and {tp}. Commit them on a branch and open a pull request for review.")
        return

    if args.cmd == "check":
        from .check import run_check

        sys.exit(0 if run_check(settings) else 1)

    if args.cmd == "lab-release":
        from .reset import ResetBlocked, release_before_reset
        from .response import ResponseExecutor
        from .store import Store
        from .wazuh import make_wazuh

        if args.by not in settings.lab_admins or args.by in settings.viewers:
            sys.exit(f"{args.by} may not reset this lab (AEGIS_LAB_ADMINS).")
        store, wazuh = Store(settings.db_path), make_wazuh(settings)
        try:
            for line in release_before_reset(store, wazuh, ResponseExecutor(store, wazuh, set(settings.analysts)),
                                             args.by, settings.lab_computers):
                print(line)
        except ResetBlocked as e:
            sys.exit(str(e))
        return

    if args.cmd == "jamf-simulate":
        from .jamf import simulate
        from .wazuh import make_wazuh

        sent = simulate(make_wazuh(settings), efb_app_id=settings.efb_app_id, min_os=settings.efb_min_ipados,
                        device_name=args.device)
        print("Sent simulated Jamf events for one EFB iPad (marked simulated, not a real device):")
        for f in sent:
            print(f"  - {f}")
        print(f"Wazuh turns them into alerts; {settings.product_name} picks them up on its next poll (about a minute).")
        return

    if args.cmd == "jamf-check":
        from .jamf import JamfAPIError, make_jamf_api

        api = make_jamf_api(settings)
        if api is None:
            sys.exit("Set AEGIS_JAMF_URL, AEGIS_JAMF_CLIENT_ID and AEGIS_JAMF_CLIENT_SECRET first.")
        try:
            api._auth()
            print(f"Signed in to {settings.jamf_url} with the API client.")
            if args.device_id:
                p_ = api.posture(args.device_id)
                p_["efb_app_installed"] = settings.efb_app_id in p_.pop("apps", []) if "apps" in p_ else None
                _print(p_)
        except JamfAPIError as e:
            sys.exit(str(e))
        return

    if args.cmd == "serve":
        import uvicorn

        from .web import create_app

        uvicorn.run(create_app(settings), host=args.host, port=args.port)
        return

    from .soc import SOC

    if args.cmd == "demo":
        settings.demo = True
    soc = SOC(settings)

    if args.cmd == "worker":
        soc.run_forever()
    elif args.cmd == "poll":
        _print(soc.poll_once())
    elif args.cmd == "demo":
        path = Path(args.file) if args.file else SAMPLES / "scenario-01.json"
        alerts = json.loads(path.read_text())["alerts"]
        for alert in alerts:
            if int(alert["rule"]["level"]) < settings.min_alert_level:
                continue
            res = soc.process_alert(alert)
            print(f"{alert['id']} level {alert['rule']['level']:>2} {alert['rule']['description'][:60]:<60} -> "
                  f"{res.get('disposition')} {res.get('verdict', '')} case={res.get('case_id', '-')}")
            if res.get("disposition") == "error":
                print(f"\n  {res.get('error')}\n")
                if "Claude API error" in str(res.get("error")):
                    sys.exit("Stopping the demo: the agents can't reach Claude. Fix the error above, then run "
                             "`aegis check` to confirm, and `rm aegis.db && aegis demo` to start again.")
        print("\nOpen the console with `aegis serve` (same AEGIS_DB) to review cases and approve actions.")
    elif args.cmd == "cases":
        if args.case_id:
            _print({"case": soc.store.get_case(args.case_id), "timeline": soc.store.timeline(args.case_id),
                    "actions": soc.store.list_actions(case_id=args.case_id)})
        else:
            for case in soc.store.list_cases():
                print(f"#{case['id']:<4} {case['severity']:<8} {case['status']:<13} {case['title']}")
    elif args.cmd == "investigate":
        _print(soc.investigation.run(args.case_id, args.question))
    elif args.cmd == "respond":
        _print(soc.response.run(args.case_id))
    elif args.cmd == "actions":
        for a in soc.store.list_actions(status="pending"):
            print(f"#{a['id']:<4} case {a['case_id']:<4} {a['risk']:<6} {a['action']} {a['target']} "
                  f"{json.dumps(a['params'])}\n      why: {a['rationale']}")
    elif args.cmd in {"approve", "reject"}:
        who = _analyst(settings, args.analyst)
        _print(soc.executor.decide(args.action_id, who, approve=args.cmd == "approve", note=args.note))
    elif args.cmd == "hunt":
        from .agents.hunting import HUNT_LIBRARY

        if args.list:
            for hunt in HUNT_LIBRARY:
                print(f"{hunt['id']} [{hunt['mitre']}] {hunt['hypothesis']}")
        elif args.library:
            _print(soc.hunting.run_library())
        else:
            _print(soc.hunting.run(args.hypothesis))
    elif args.cmd == "detections":
        if args.dcmd == "draft":
            _print(soc.detection.draft(args.request))
        elif args.dcmd == "deploy-test":
            from .detections import deploy_and_test

            res = deploy_and_test(soc.wazuh, soc.repo, require_windows=args.require_windows)
            _print(res)
            sys.exit(0 if res["passed"] else 1)
    elif args.cmd == "report":
        _print(soc.reporting.run(args.days, args.customer))
    elif args.cmd == "report-approve":
        soc.store.approve_report(args.report_id, _analyst(settings, args.analyst))
        print("approved")
    elif args.cmd == "metrics":
        from .metrics import compute, period

        start, end = period(args.days)
        _print(compute(soc.store, soc.wazuh, start, end, soc.repo))
    elif args.cmd == "eval":
        from .evaluate import evaluate

        settings.demo = True
        _print(evaluate(SOC(settings, store=soc.store).triage, settings, SAMPLES))


if __name__ == "__main__":
    main()

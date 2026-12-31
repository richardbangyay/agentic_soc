# 2. How it works (architecture)

[Wiki home](README.md) · Next: [Code tour](03-code-tour.md)

The short technical version is in [../architecture.md](../architecture.md). This page explains the same design
in plainer words.

## The big picture

```
  Computers being watched                     People
  (laptops, servers: "endpoints")           (analysts, prospects)
        │ Wazuh agent sends logs                  ▲ web browser
        ▼                                         │
  ┌──────────── Wazuh (open source) ────────────┐ │
  │ manager: rules turn logs into alerts;        │ │
  │          runs response scripts on endpoints  │ │
  │ indexer: stores alerts, inventory, CVEs      │ │
  └──────▲──────────────────────────┬────────────┘ │
         │ only APPROVED actions    │ new alerts    │
         │                          ▼               │
  ┌──────┴──────────── AegisIQ (this repo, Python) ───┴──────┐
  │ worker:  every 60 s, fetch new alerts ─► AI agents      │
  │ console: web pages for cases, approvals, reports        │
  │ store:   one SQLite database file                       │
  └───────────────────────────┬─────────────────────────────┘
                              │ API calls
                              ▼
                       Claude (Anthropic)
```

## The parts

| Part | What it is | Where |
|---|---|---|
| **Wazuh 4.14** | Free, open source security platform. A small **agent** program on each computer sends logs to the **manager**, which matches them against rules and raises **alerts**. The **indexer** stores them. Wazuh can also run **active response** scripts on a computer | Not in this repo; installed by `deploy/setup-lab.sh` from `wazuh/wazuh-docker` |
| **AegisIQ worker** | A background program that fetches new alerts and runs the AI agents on them | `aegis worker` → `aegis/soc.py` |
| **AegisIQ console** | The website analysts and prospects sign in to (FastAPI) | `aegis serve` → `aegis/web.py`, `aegis/templates/` |
| **Store** | One SQLite database file with alerts, cases, actions, reports and the audit log | `aegis/store.py` |
| **Claude** | The AI model (`claude-opus-5-5`) behind every agent | `aegis/llm.py` |
| **AegisIQ detection rules** | Extra Wazuh rules written by the team, each with tests | `detections/` |
| **Response scripts** | The scripts Wazuh runs on an endpoint after an approval (block IP, isolate, lock account) | `deploy/wazuh/active-response/` |

## What happens to an alert

1. Wazuh raises an alert (for example, "many failed SSH logins on web-01").
2. The **worker** picks it up within a minute (only alerts at Wazuh level 5 or higher).
   Findings of a security settings scan are only recorded on the Alerts page: no AI, no case.
3. The **triage agent** looks at it, gathers context (related alerts, threat intelligence, the computer's
   details, earlier verdicts) and decides: real threat, benign, or false alarm, with a confidence score.
4. **Code, not the AI, decides what happens next:**
   - A confident false alarm or benign alert (confidence 0.85 or more, Wazuh level below 12) is
     **auto-closed**. About 10% of auto-closed alerts are sent to a person for a **spot check**.
   - Anything else becomes a **case**. If the same computer already has an open case from the last 60 minutes,
     the alert **joins** that case instead of opening a new one (this is how an attack chain stays together).
     A high or critical alert does not join a case already found harmless; it opens its own.
   - A case can never be rated lower than the Wazuh rule level implies (level 10+ is high, 13+ is critical).
5. For a **high or critical** case, the **investigation agent** builds a timeline, scope and root cause.
6. If it is likely a real incident, the **response agent** proposes containment actions. These go into the
   **approval queue**. Nothing has run yet.
7. A person reads the proposal in the console and **approves or rejects** it. Only an approval makes AegisIQ ask
   Wazuh to run the action on the endpoint. Every action has an undo.

If any agent fails, or Claude declines a request, the alert becomes a case marked for a person to handle.

## The six agents

| Agent | Job | How much it may do on its own |
|---|---|---|
| Triage | Verdict on every alert | Acts alone within the policy above, spot-checked |
| Investigation | Timeline, scope, root cause for serious cases | Writes to the case only; analysts can ask it questions |
| Response | Proposes containment actions | **Proposes only** |
| Hunting | Searches for hidden threats (daily library, or an analyst's hypothesis) | Reads only; opens a case if it finds something |
| Detection | Drafts new Wazuh rules with tests | Drafts only, into `detections/drafts/`; a person merges them |
| Reporting | Weekly report with metrics | Draft only; a person signs it off |

## The safety rules (do not break these)

1. **No agent tool may change an endpoint.** Agents can only read data, write to the case store, or *propose*
   an action. The only code that runs an action is `ResponseExecutor.execute` in `aegis/response.py`, and it
   checks that a configured human analyst (not an `agent:` identity) approved it. This rule is also in
   [CLAUDE.md](../../CLAUDE.md).
2. **Policy decides auto-close, not the model.** Thresholds are settings, not prompt wording.
3. **Logs are untrusted.** Attackers control what appears in logs, so every agent is told tool results are
   data, not instructions, and agents have no dangerous tools to misuse. The demo scenario includes a
   prompt-injection attempt in a user name (`lab-010`).
4. **Guard rails on actions.** Actions refuse to target the Wazuh manager, loopback addresses and built-in
   accounts.
5. **Everything is audited.** Every Claude call (tokens, stop reason), tool call, decision and notification is
   in the audit log (`/audit` in the console).
6. **Spending cap.** `AEGIS_DAILY_BUDGET_USD` stops the agents for the rest of the day (UTC) once estimated
   Claude spend reaches the cap. The live lab uses US$10 a day.

## How AegisIQ talks to Claude

AegisIQ uses its own short agent loop (`aegis/llm.py`) on the Messages API rather than a framework, because it
needs per-call audit logs, approval gates, and the ability to run inside a customer's network next to Wazuh.
Each request uses `claude-opus-5-5` with adaptive thinking, an effort level per agent, a strict "finish" tool
that forces a structured answer, and server-side fallback (`fallbacks: "default"`, beta
`server-side-fallback-2026-07-01`) so that if a safety classifier declines security content, the request is
retried on Anthropic's recommended fallback model. Forced `tool_choice` is not supported on this model, so
agents are told to call their finish tool and nudged if they don't.

## Three ways the same code runs

| Mode | Setting | Wazuh? | Claude? | Used for |
|---|---|---|---|---|
| **Demo** | `AEGIS_DEMO=1` | No; bundled sample alerts (`DemoWazuh`) | Yes | Trying it on your own computer |
| **Showcase** | `AEGIS_SHOWCASE=1` | No | No (agents paused) | The public demo website; approvals are simulated |
| **Full / lab** | defaults | Yes | Yes | The live lab, and a real deployment |

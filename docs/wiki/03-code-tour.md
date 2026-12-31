# 3. Code tour

[Wiki home](README.md) · Previous: [How it works](02-architecture.md) · Next: [Run it on your computer](04-run-locally.md)

Everything is Python 3.11 or newer (CI and the Docker image use 3.13). There is no JavaScript build step; the
console is server-rendered HTML templates.

## Top-level folders

```
aegis/            the AegisIQ service (agents, Wazuh client, store, console, CLI)
  agents/         one file per AI agent
  templates/      HTML pages for the console (Jinja2)
detections/       AegisIQ Wazuh rules (rules/), their tests (tests/), and agent drafts (drafts/)
deploy/           everything to install and host it
  wazuh/          Linux response script, and the settings sent to Windows sensors
  lab-endpoint/   the "web-01" test computer image used in the lab
  azure/          scripts for the Azure demo website and the Azure live lab
lab/              sample alerts with expected answers, and the safe attack simulation
docs/             guides; docs/wiki/ is this wiki
tests/            automated tests (no real Claude, no real Wazuh)
```

## The `aegis/` package, file by file

| File | What it does |
|---|---|
| `cli.py` | The `aegis` command and all its sub-commands (`serve`, `worker`, `demo`, `eval`, ...) |
| `config.py` | Reads every setting from environment variables and `.env` into a `Settings` object |
| `soc.py` | The `SOC` class: wires everything together; `process_alert` is the pipeline; `run_forever` is the worker loop, daily hunt and weekly report |
| `llm.py` | `AgentRunner`: the agent loop on the Claude Messages API, tool calls, audit logging, refusals, spending cap |
| `tools.py` | `Toolkit`: the tools agents may call (search alerts, agent info, CVEs, threat intel, read case, add note, `propose_action`) |
| `agents/triage.py` | Triage agent and the auto-close, severity-floor and correlation policy |
| `agents/investigation.py` | Investigation agent |
| `agents/responder.py` | Response agent (proposes actions only) |
| `agents/hunting.py` | Hunting agent and the built-in hunt library (`HUNT_LIBRARY`) |
| `agents/detection.py` | Detection agent that drafts rules into `detections/drafts/` |
| `agents/reporting.py` | Weekly report agent |
| `agents/common.py` | Shared prompt text (`SOC_CONTEXT`), severity mapping, entity schema |
| `response.py` | `ACTION_CATALOG` (block IP, isolate host, lock account and their undos) and `ResponseExecutor`, **the only code that runs actions** |
| `devices.py` | The Devices page: computers, their state, and whether each is a real or a lab computer |
| `reset.py` | Before a lab reset: releases real computers that approved actions still affect, and waits until they confirm |
| `wazuh.py` | `WazuhClient` (real Wazuh API and indexer) and `DemoWazuh` (sample alerts, no server) |
| `jamf.py` | Jamf Pro iPad webhooks into Wazuh events, the read-only Jamf API posture checks, and the simulated EFB iPad scenario ([page 16](16-jamf-ipad-efb.md)) |
| `store.py` | SQLite database: tables, queries, audit log |
| `web.py` | The console (FastAPI): pages, logins, JSON API at `/api/...`, `/healthz`, browser security headers |
| `executive.py` | Plain-English wording for the executive case view |
| `showcase.py` | Showcase mode for the demo website: a private copy of the sample cases per login |
| `showcase_seed.sql` | The sample cases used by showcase mode |
| `lab.py` | Lab controls page (Run attack, Run iPad scenario, Reset lab) for the live lab |
| `detections.py` | Detection-as-code: validate, promote, deploy and test rules |
| `metrics.py` | SOC metrics: response times, triage quality, agent health, exposure, compliance mapping |
| `evaluate.py` | `aegis eval`: triage accuracy on labelled lab alerts |
| `intel.py` | Threat intelligence (abuse.ch free lists; VirusTotal and AbuseIPDB if keys are set) |
| `notify.py` | Slack or Teams webhook messages |
| `check.py` | `aegis check`: step-by-step test of Claude API access |

## Database tables (`aegis/store.py`)

| Table | Holds |
|---|---|
| `alerts` | Every Wazuh alert AegisIQ has seen, with the triage verdict and spot-check result |
| `cases` | Cases: title, status (open, investigating, contained, closed), severity, summary, MITRE, entities, assignee |
| `timeline` | Everything that happened on a case: alerts, notes, agent findings, actions, status changes |
| `actions` | Proposed response actions and their status (pending, approved, rejected, executed, failed), who decided and when |
| `detections` | Detection rule drafts from the detection agent |
| `hunts` | Hunt runs and their findings |
| `reports` | Weekly report drafts and sign-offs |
| `audit` | Audit log of every decision, tool call and notification |
| `llm_usage` | Tokens and stop reason for every Claude call (also used for the spending cap) |
| `kv` | Small key-value settings, for example the last alert time and when the last hunt ran |

There are no migrations. Tables are created with `CREATE TABLE IF NOT EXISTS`, so adding a column to an
existing table needs care (see [Making changes](09-making-changes.md)).

## Console pages

| Address | Page |
|---|---|
| `/` | Overview (dashboard). Its "Last 7 days" boxes link to the matching page: Alerts, Spot checks, Cases, Approvals, Detections |
| `/cases`, `/cases/<id>` | Case list and case page (executive view by default; `?view=analyst` for the technical page) |
| `/approvals` | Approval queue |
| `/alerts` (`?spotcheck=1`) | Alerts and spot checks |
| `/hunts`, `/detections`, `/reports` | Hunts, detection drafts, weekly reports |
| `/audit` | Audit log |
| `/lab` | Lab controls (live lab only) |
| `/healthz` | Health check for uptime monitors |
| `/api/docs` | JSON API documentation |

## Tests

- `pytest -q` runs everything in seconds. Tests never call the real Claude API or a real Wazuh.
- `tests/conftest.py` has `ScriptedClient`, a fake Claude client that returns scripted replies, and fixtures
  that build a `SOC` on `DemoWazuh`.
- One test file per area: `test_pipeline.py` (end-to-end alert flow), `test_correlation.py`, `test_budget.py`,
  `test_detections.py`, `test_web.py`, `test_executive.py`, `test_showcase.py`, `test_lab.py`,
  `test_health.py`, `test_config.py`, `test_jamf.py`.
- CI (`.github/workflows/ci.yml`) runs `ruff check .`, `pytest -q` and `aegis detections validate` on every
  pull request, then loads every detection rule into a throwaway Wazuh manager and runs its tests.

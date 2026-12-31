# AegisIQ: the Ascend Aegis agentic SOC (MVP)

A security operations centre where AI agents do the first pass and people stay in charge. Built by Ascend Aegis.

- **Wazuh 4.14** (open source) collects endpoint and cloud security data, detects threats, and runs response
  actions on endpoints.
- **AegisIQ agents** (Claude Opus 5.5) triage every alert, investigate serious cases, propose containment, hunt
  for threats daily, draft new detection rules, and write the weekly report.
- **Every response action needs a person's approval.** Agents can only propose; analysts approve in the console.

It covers all 10 capabilities of Splunk's *Essential Capabilities of the Agentic SOC* at a basic level: see
[docs/capabilities.md](docs/capabilities.md). Design and safety model: [docs/architecture.md](docs/architecture.md).
Day-to-day use: [docs/runbook.md](docs/runbook.md).

**New to the project? Start with the [developer wiki](docs/wiki/README.md):** what was built, how to run
and deploy it, how to extend it safely, costs, limitations, roadmap and a glossary.

```
Wazuh alert ─► triage agent ─► auto-close (confident false positive, spot-checked)
                         └──► case ─► investigation agent ─► response agent ─► approval queue ─► person approves ─► Wazuh active response
```

## Try it in 2 minutes (no Wazuh needed)

On a Mac, follow [docs/macos.md](docs/macos.md) instead: it covers Homebrew, Docker Desktop memory and other Mac specifics.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
ant auth login            # or: export ANTHROPIC_API_KEY=...
cp .env.example .env     # set AEGIS_DEMO=1 to try without Wazuh
aegis demo                # runs the bundled attack scenario through the agents
aegis serve               # console at http://127.0.0.1:8080 (user "analyst", password from AEGIS_ANALYSTS)
```

`aegis demo` uses `lab/sample_alerts/scenario-01.json`: an SSH brute force that succeeds, a hidden root account,
a malicious script, and some benign and false-positive noise, including a prompt-injection attempt in a user name.

## Put a demo online for prospects

`deploy/azure/deploy-demo.sh acme` publishes a safe, read-mostly demo website on Azure App Service (free size),
with a private login and private copy of the sample cases for each prospect, no Wazuh, no Claude API key, and
simulated approvals. Step-by-step guide: [docs/azure.md](docs/azure.md).

`deploy/azure/deploy-lab.sh create` builds the **live lab** on one Azure server: a real Wazuh server, a test
computer that a safe attack script targets, and the AegisIQ agents and console over HTTPS, with a daily Claude
spending cap and a nightly automatic shutdown. Guide: [docs/azure-lab.md](docs/azure-lab.md).

## Full lab

Needs Docker with Compose v2 and about 8 GB of RAM.

```bash
./deploy/setup-lab.sh                 # Wazuh manager, indexer and dashboard, plus a Linux test endpoint
cp .env.example .env                  # defaults match the lab; change passwords outside the lab
aegis detections deploy-test          # load the AegisIQ rules into Wazuh and run their tests
aegis worker &                        # agents start processing alerts
aegis serve                           # analyst console
./lab/simulate.sh                     # safe attack simulation on the lab endpoint
```

Or run the worker and console in containers: `docker compose -f deploy/aegis-compose.yml up -d --build`.

To monitor other Linux machines, install the Wazuh agent on them and copy `deploy/wazuh/active-response/aegis-response`
into the agent's `active-response/bin` folder.

**The AegisIQ Sensor is in [agentic_sensor](https://github.com/richardbangyay/agentic_sensor).** It is the program for Windows computers: the installer, its Sysmon
settings and the Windows response script. This repository holds the server side that a sensor reports to: the monitoring
settings the server sends it (`deploy/wazuh/windows-agent.conf`), the Windows detection rules, and the approval queue.
Approved actions on a Windows computer call `aegis-response.cmd` there, which the sensor provides. On an Azure lab,
`deploy-lab.sh --lab laptop laptop open` puts the sensor's **Add a device** page online: see
[docs/azure-lab.md](docs/azure-lab.md#connecting-the-laptop).

## Commands

| Command | What it does |
|---|---|
| `aegis worker` | Poll Wazuh, triage alerts, escalate, daily hunts, weekly report |
| `aegis serve` | Analyst console and JSON API (`/api/docs`) |
| `aegis cases [ID]` | List cases or show one |
| `aegis investigate ID [--question ...]` | Run the investigation agent |
| `aegis respond ID` | Ask the response agent for a plan (proposals only) |
| `aegis actions` / `aegis approve ID --as NAME` / `aegis reject ID --as NAME` | Approval queue from the shell |
| `aegis hunt --list` / `--library` / `--hypothesis "..."` | Threat hunting |
| `aegis detections draft "..."` / `promote DIR` / `validate` / `deploy-test` | Detection-as-code |
| `aegis report` / `aegis report-approve ID --as NAME` | Weekly report |
| `aegis metrics` | SOC metrics as JSON |
| `aegis check` | Check Claude sign-in, credit and model access step by step |
| `aegis eval` | Triage accuracy on labelled lab alerts (`unsafe_autoclose` must be 0) |

## Configuration

All settings are environment variables; see [.env.example](.env.example). The important ones:
`AEGIS_ANALYSTS` (who can sign in and approve), `AEGIS_AUTOCLOSE_CONFIDENCE`, `AEGIS_NEVER_AUTOCLOSE_LEVEL`,
`AEGIS_SPOTCHECK_RATE`, `AEGIS_WEBHOOK_URL` (Slack or Teams), and the Wazuh URLs and credentials.

## Layout

```
aegis/            service: agents/, Wazuh client, store, approval gate, console, metrics, CLI
detections/       AegisIQ Wazuh rules and their tests (rules-as-code); drafts/ for agent drafts
deploy/           lab setup, response script for Linux endpoints, lab endpoint image, compose for AegisIQ
lab/              sample alerts with labels, attack simulation
docs/             capability map, architecture, runbook; wiki/ is the developer wiki
tests/            unit tests (scripted model, demo Wazuh)
```

## Status and next steps

MVP for the lab. Before production: TLS and SSO in front of the console, Postgres instead of SQLite for
several customers, Wazuh passwords and certificates rotated, and a review of the triage evaluation on real
alert volume.

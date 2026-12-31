# Architecture

```
 Endpoints (Wazuh agents)        Cloud / M365 (Wazuh modules)
          │                                 │
          ▼                                 ▼
   ┌──────────────────── Wazuh 4.14 ─────────────────────┐
   │ manager: decoders, rules (+ AegisIQ rules), active    │
   │ response, vulnerability detection, FIM, inventory   │
   │ indexer: wazuh-alerts-*, wazuh-states-vulnerabilities│
   └───────────────▲───────────────────────┬─────────────┘
       active      │ (approved actions     │ alerts, inventory, CVEs
       response    │  only)                ▼
   ┌───────────────┴──────── AegisIQ service ─────────────────────────┐
   │ worker: poll alerts ─► triage agent ─► auto-close | case       │
   │         high/critical case ─► investigation ─► response agent  │
   │         daily hunts, weekly report                             │
   │ console (FastAPI): cases, approvals, spot checks, hunts,       │
   │         detections, reports, audit                             │
   │ store (SQLite): alerts, cases, timeline, actions, detections,  │
   │         hunts, reports, audit, LLM usage                       │
   └──────────────┬─────────────────────────────────────────────────┘
                  │ Messages API (claude-opus-5-5, adaptive thinking,
                  ▼ server-side refusal fallback)
               Claude
```

## Agents

| Agent | Effort | Tools | Output | Autonomy |
|---|---|---|---|---|
| Triage | low | search, aggregate, alert, agents, asset, CVEs, intel, earlier verdicts | verdict, severity, confidence, entities, MITRE | Acts alone within policy; spot-checked |
| Investigation | high | the above + case read + timeline write | assessment, timeline, scope, root cause, recommendations | Analyst-guided |
| Response | high | case read, search, agents, intel, `propose_action` | plan + pending actions | Proposes only |
| Hunting | high | read tools | findings, data gaps, detection ideas; case if suspicious | Reads only |
| Detection | high | logtest, rule validation, search, case read | rule XML + test cases in `detections/drafts/` | Drafts only; merged by PR |
| Reporting | medium | none (metrics in prompt) | report draft | Signed off by a person |

## Safety design

- **No agent can act on an endpoint.** Agent tools are read-only or write to the case store. The only code
  path to Wazuh active response is `ResponseExecutor.execute`, which checks the action was approved by a
  configured analyst (not an `agent:` identity).
- **Policy decides auto-close, not the model.** Only `false_positive`/`benign` verdicts at or above
  `AEGIS_AUTOCLOSE_CONFIDENCE`, on alerts below `AEGIS_NEVER_AUTOCLOSE_LEVEL`, are closed; a sample goes to
  spot checks. If an agent fails or the model declines, the alert becomes a case for a person.
- **Policy sets a severity floor and groups attack chains.** A case is never rated below what the Wazuh rule
  level implies (10 and up is high, 13 and up critical); the model can only raise it. An alert on a host with an
  open case from the last `AEGIS_CORRELATION_MINUTES` joins that case, and if it raises the case to high or
  critical, the investigation and response agents run on it then. A high or critical alert never joins a case that
  was investigated and found benign (it opens its own), and it restarts an investigation that failed or was
  inconclusive.
- **Settings scans are not attacks.** Wazuh SCA alerts below `AEGIS_NEVER_AUTOCLOSE_LEVEL` are recorded on the Alerts
  page as `configuration_check`, with no AI triage and no case.
- **Prompt injection.** Logs are attacker-controlled. Every agent's system prompt says tool results are data,
  not instructions, and agents have no dangerous tools to misuse. The lab scenario includes an injection
  attempt (`lab-010`).
- **Guard rails in the action catalog.** Response actions refuse the Wazuh manager, loopback addresses and
  built-in accounts, and every action has an undo.
- **Audit.** Every model call (tokens, stop reason), tool call, decision and notification is logged.

## Why the Messages API with our own loop

The loop needs per-call audit logging, approval gates and to run inside the customer's network next to
Wazuh, which a short hand-written loop (`aegis/llm.py`) gives us. Requests use `claude-opus-5-5` with adaptive
thinking, structured `strict` finish tools, and server-side fallback (`fallbacks: "default"`) so a safety
classifier decline on security content retries on Anthropic's recommended fallback model. If declines are
frequent on legitimate SOC work, apply to Anthropic's Cyber Verification Program.

## Data

SQLite is enough for one customer in the MVP. Move to Postgres when running several customers or more than one
worker. No customer data is in the repository; the lab scenario is synthetic and uses documentation IP ranges.

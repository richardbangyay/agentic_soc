# How the MVP covers the 10 agentic SOC essentials

The 10 capabilities come from Splunk's e-book *10 Essential Capabilities of the Agentic SOC* (2026). Each row
says what the MVP does today, where it lives in the code, and what is left for later phases. "Basic level"
means the capability works end to end on the lab, not that it is production-complete.

| # | Capability | What the MVP does | Where | Later |
|---|---|---|---|---|
| 1 | Full-fidelity visibility across all security data | Wazuh agents on Windows, macOS and Linux send logs, file integrity, inventory and vulnerability data to one Wazuh indexer. Microsoft 365, AWS, Azure and GCP modules can be switched on in Wazuh with no AegisIQ changes. Agents query it all through one search tool. | `aegis/wazuh.py`, `deploy/` | Data pipeline with filtering and cost control; EFB/MDM sources (ForeFlight layer) |
| 2 | Continuous attack surface discovery | Endpoint inventory, listening ports and CVE detection from Wazuh, exposed to agents (`list_agents`, `agent_info`, `vulnerabilities`) and counted in the weekly report (endpoints, status, vulnerabilities by severity). | `aegis/tools.py`, `aegis/metrics.py` | External attack surface scanning, cloud asset discovery, unmanaged device discovery |
| 3 | Detect with context and confidence | Wazuh's MITRE-mapped ruleset plus AegisIQ rules. The triage agent adds context for every alert: related alerts, threat intel (abuse.ch, VirusTotal, AbuseIPDB), asset context, earlier verdicts. It returns a verdict, severity and confidence. | `aegis/agents/triage.py`, `aegis/intel.py` | Risk-based alerting across entities, UEBA baselines |
| 4 | Accelerate the analyst with AI | Claude agents triage, investigate, hunt, draft rules and write reports. Analysts can ask the investigation agent questions on any case. People stay in charge: auto-close only on high-confidence false positives, with spot checks. | `aegis/agents/` | Natural-language search box in the console |
| 5 | Unified investigation experience | One case page: summary, entities, MITRE techniques, timeline of alerts, agent findings, analyst notes, actions and decisions. | `aegis/web.py`, `aegis/templates/case.html` | Graph view of entities, evidence attachments |
| 6 | Detection engineering | Rules as code in `detections/`, each with test cases. The detection agent drafts rules and validates them; CI runs static checks and loads every rule into a real Wazuh manager to run its tests through logtest. A person merges. | `aegis/detections.py`, `aegis/agents/detection.py`, `.github/workflows/ci.yml` | Coverage analysis against ATT&CK, rule performance tuning from spot-check data |
| 7 | Automated response at machine speed, human in the loop | The response agent proposes actions (block IP, isolate host, disable account, and their undo actions). Every action waits in the approval queue; only a configured analyst can approve it, and only then does AegisIQ call Wazuh active response. Scripts are reversible. | `aegis/response.py`, `deploy/wazuh/active-response/` | Pre-approved low-risk playbooks, ticketing integration |
| 8 | Unified TDIR | Detection (Wazuh), triage, investigation, response and reporting run as one pipeline on one case record. | `aegis/soc.py` | |
| 9 | Collaboration across the SOC and the business | Case assignment, notes, escalation to a named person with a Slack or Teams webhook, notifications for new high-severity cases and pending approvals. | `aegis/web.py`, `aegis/notify.py` | Customer portal, two-way chat integration, on-call paging |
| 10 | Measure and optimise outcomes | Weekly metrics: time to detect, contain and close; approval latency; auto-close rate and spot-check agreement; agent errors, refusals and token use; hunts; custom rule coverage; exposure; alert activity mapped to PCI DSS, NIST 800-53, GDPR and HIPAA. The reporting agent writes the narrative and a person signs it off. `aegis eval` measures triage accuracy against labelled lab alerts. | `aegis/metrics.py`, `aegis/agents/reporting.py`, `aegis/evaluate.py` | Trend dashboards, per-customer SLAs, EFB compliance evidence (FAA, Transport Canada, EASA) |

## Additions from the build plan

| Addition | MVP |
|---|---|
| Tiered agent autonomy with an audit trail | Triage runs alone (with spot checks); investigation is analyst-guided; response, detection and reporting need a person's sign-off. Every model call, tool call and human decision is in the audit log (`/audit`). |
| Threat hunting | Hunting agent with an ATT&CK-mapped hunt library that runs daily, plus ad-hoc hypotheses from analysts. Findings open cases. |
| Monitoring the AI agents | Token use, tool calls, refusals and errors per agent in the weekly metrics; spot-check agreement measures triage quality; `aegis eval` gates changes to prompts or models. |

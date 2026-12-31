# 14. Glossary

[Wiki home](README.md) · Previous: [Known limitations](11-known-limitations.md)

| Term | Meaning |
|---|---|
| **Active response** | A Wazuh feature that runs a script on a monitored computer, for example to block an address. AegisIQ uses it only after a person approves |
| **AegisIQ** | The product name of this agentic SOC (formerly "Aegis SOC"). The code still uses the short name `aegis` |
| **Agent (AI)** | A Claude-powered program with one job (triage, investigate, respond, hunt, draft rules, report) and a fixed set of tools |
| **AegisIQ Sensor** | What we call the software installed on a demo laptop: the Wazuh agent, Sysmon and our response scripts. Not in this repository |
| **Agent (Wazuh)** | The small Wazuh program installed on each monitored computer. Different from an AI agent |
| **Agentic SOC** | A SOC where AI agents do much of the routine work and people supervise and decide |
| **Alert** | A notice from Wazuh that something matching a rule happened |
| **Analyst** | A person who reviews cases and approves or rejects actions. In AegisIQ, anyone in `AEGIS_ANALYSTS` |
| **API key** | A secret password that lets a program use a service such as Claude. Never share or commit it |
| **App Service** | Azure's service for hosting websites without managing a server. Runs the demo website |
| **Approval queue** | The list of proposed actions waiting for a person (`/approvals`) |
| **ATT&CK (MITRE)** | A public catalogue of attacker techniques, each with an id like T1110 (password guessing) |
| **Audit log** | A record of everything the agents and people did (`/audit`) |
| **Auto-close** | When triage closes an alert on its own because it is confidently harmless |
| **Azure** | Microsoft's cloud, where the demo website and the live lab run |
| **Case** | A security incident being worked on, made from one or more related alerts |
| **CI** | Continuous integration: GitHub runs checks and tests on every pull request |
| **Claude** | Anthropic's AI model. AegisIQ uses Claude Opus 5.5 |
| **Correlation** | Joining related alerts (same computer, within 60 minutes) into one case |
| **CVE** | A public id for a known software vulnerability |
| **Detection rule** | A Wazuh rule that turns certain log lines into an alert. AegisIQ rules have ids 100100 to 109999 |
| **Docker** | Software that runs programs in isolated "containers". The lab runs Wazuh, web-01 and AegisIQ in Docker |
| **EDR** | Endpoint detection and response: deeper security software on each computer (for example SentinelOne) |
| **EFB** | Electronic Flight Bag: the tablet and apps pilots use instead of paper. ForeFlight is one |
| **EICAR** | A harmless test file that antivirus tools treat as a virus. Used in the lab attack |
| **Endpoint** | A computer being monitored (laptop, desktop, server) |
| **Executive view** | The plain-English case page |
| **False positive** | An alert that looks bad but isn't |
| **Hunting** | Searching proactively for threats that no rule caught |
| **Live lab** | The Azure server with real Wazuh and a test computer that can be attacked safely |
| **MDM** | Mobile device management: software that manages company phones and tablets |
| **MDR** | Managed detection and response: a service that watches a company's computers and responds to threats (Huntress, SentinelOne) |
| **MVP** | Minimum viable product: the first working version |
| **Prompt injection** | Text planted (for example in a log) to trick an AI into doing something else |
| **Pull request (PR)** | A proposed change to the code on GitHub, reviewed before it is merged into `main` |
| **Resource group** | An Azure folder for related resources. Deleting it deletes everything in it |
| **Showcase mode** | `AEGIS_SHOWCASE=1`: the safe demo website mode with sample data and no real agents or actions |
| **SIEM** | Security information and event management: a system that collects and searches security logs |
| **SOC** | Security operations centre: the team and tools that watch for and respond to attacks |
| **Spot check** | A person reviewing a random sample of auto-closed alerts to keep triage honest |
| **SQLite** | A simple database stored in one file. AegisIQ uses it today |
| **SSO** | Single sign-on: signing in with a company account (for example Microsoft) instead of a separate password |
| **TDIR** | Threat detection, investigation and response |
| **Triage** | The first look at an alert to decide how serious it is |
| **VM** | Virtual machine: a computer rented in the cloud |
| **Watchdog** | The lab script that checks every 2 minutes that the console works and fixes what it can |
| **Wazuh** | Free, open source security platform that collects logs and raises alerts. AegisIQ's data source |
| **web-01** | The lab's test computer that the safe attack targets |

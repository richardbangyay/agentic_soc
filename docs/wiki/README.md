# AegisIQ developer wiki

Welcome. This wiki explains **what AegisIQ is, how it was built, how to run it, and how to change it safely**.
It is written for a new developer joining the project, and for non-developers who want to understand it.
Read the pages in order the first time; after that, use them as a reference.

> **No passwords or keys live in this wiki, or anywhere in git.** Where a page needs one, it says where to
> find it (for example, "run `deploy-lab.sh logins`").

## Start here

| # | Page | Read it to learn |
|---|---|---|
| 2 | [How it works (architecture)](02-architecture.md) | The parts, how an alert flows through them, and the safety rules |
| 3 | [Code tour](03-code-tour.md) | Which file does what, the database tables, and the tests |
| 4 | [Run it on your computer](04-run-locally.md) | Install, sign in to Claude, run the demo, run the full lab |
| 6 | [Live lab (Azure VM with Wazuh)](06-azure-live-lab.md) | The 24/7 lab with a real Wazuh server and a test computer to attack |
| 7 | [Logins and user management](07-user-management.md) | Who can sign in, and how to add or remove people |
| 8 | [Executive view](08-executive-view.md) | The plain-English case page, its switch, and how to turn it off |
| 9 | [Making changes (developer workflow)](09-making-changes.md) | Branches, tests, `aegis eval`, and recipes for common changes |
| 11 | [Known limitations](11-known-limitations.md) | What the MVP does not do yet, and sharp edges to watch for |
| 14 | [Glossary](14-glossary.md) | Plain-English meanings of the terms used here |
| 16 | [Jamf EFB iPads](16-jamf-ipad-efb.md) | The simulated EFB iPad in the lab, and connecting a real Jamf Pro server |

## The project in five lines

- **AegisIQ** is an *agentic SOC*: a security operations centre where AI agents (Claude) do the first pass on
  security alerts and people stay in charge of anything that changes a computer.
- It is built by **Ascend Aegis**. The product name is **AegisIQ**
  (shield plus intelligence; it was called "Aegis SOC" until 2026-12-08). The code keeps the short internal
  name `aegis`: the Python package, the `aegis` command and the `AEGIS_*` settings did not change.
  The logo (option B, "Agent network") is in `docs/brand/` and in the
  console's top bar (`aegis/templates/_logo.html`).
- **Wazuh** (free, open source) collects security data from computers and raises alerts. **AegisIQ agents**
  triage, investigate, propose a response, hunt for threats, draft detection rules and write reports.
- **Every response action needs a person's approval** in the web console. This is the project's hard rule.
- `deploy/azure/deploy-lab.sh` builds a **live lab** on Microsoft Azure: Wazuh, a test computer and AegisIQ.

## Where the other docs are

This wiki is the map. Some topics already had detailed guides before the wiki existed, and the wiki links to
them instead of copying them:

| Guide | What it covers |
|---|---|
| [../../README.md](../../README.md) | Quick start and the command list |
| [../macos.md](../macos.md) | Step-by-step setup on a Mac, for beginners |
| [../azure.md](../azure.md) | Step-by-step guide for the demo website |
| [../azure-lab.md](../azure-lab.md) | Step-by-step guide for the live lab |
| [../architecture.md](../architecture.md) | Short technical design and safety model |
| [../capabilities.md](../capabilities.md) | How AegisIQ covers Splunk's 10 agentic SOC capabilities |
| [../runbook.md](../runbook.md) | What an analyst does each day and week |
| [../jamf-security-guide.md](../jamf-security-guide.md) | For a customer's security team: connecting their Jamf Pro and test iPads |
| [../../CLAUDE.md](../../CLAUDE.md) | Rules for Claude sessions that work on this code (humans should follow them too) |

## Why the wiki is a folder in the repo

Keeping the wiki as Markdown files in `docs/wiki/`, not in GitHub's "Wiki" tab, means it is
 reviewed in the same pull request as the code it describes, and GitHub shows it nicely when you
click through the folder. **When you change how something works, update the wiki page in the same pull
request.**

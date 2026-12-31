# 4. Run it on your computer

[Wiki home](README.md) · Previous: [Code tour](03-code-tour.md) · Next: [Live lab](06-azure-live-lab.md)

**On a Mac, follow [../macos.md](../macos.md).** It is the beginner, step-by-step version of this page and
covers Homebrew, Docker Desktop memory and other Mac details. This page is the summary.

## What you need

- Python 3.11 or newer, and Git.
- A Claude account with API credit.
  Never put an API key in git, in a chat or in an email.
- For the full lab only: Docker with Compose v2 and about 8 GB of free memory.

## Set up (once)

```bash
git clone https://github.com/richardbangyay/agentic_soc.git
cd agentic_soc
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
ant auth login              # signs in to Claude; or put ANTHROPIC_API_KEY in .env
cp .env.example .env        # your private settings file; git ignores it
aegis check                 # checks Claude sign-in, credit and model access step by step
```

## Quick demo (no Wazuh, about 2 minutes)

Set `AEGIS_DEMO=1` in `.env`, then:

```bash
aegis demo      # runs the bundled attack scenario through the real AI agents
aegis serve     # console at http://127.0.0.1:8080
```

Sign in with a name and password from `AEGIS_ANALYSTS` in your `.env` (format `name:password`, comma
separated). The scenario (`lab/sample_alerts/scenario-01.json`) has an SSH brute force that succeeds, a
hidden root account, a malicious script, some harmless noise, and a prompt-injection attempt. A demo run
costs a few US dollars of Claude usage.

## Full lab (real Wazuh on your computer)

```bash
./deploy/setup-lab.sh                 # Wazuh manager, indexer, dashboard, and the web-01 test computer
aegis detections deploy-test          # load the AegisIQ rules into Wazuh and run their tests
aegis worker &                        # agents start processing alerts
aegis serve                           # console
./lab/simulate.sh                     # safe attack on web-01 only
./lab/simulate.sh cleanup             # undo the attack
```

`.env.example` contains the default Wazuh lab passwords from the upstream Wazuh Docker project. They are
fine on your own computer and must be changed anywhere else.

## Before you push code

```bash
ruff check .
pytest -q
aegis detections validate
aegis eval        # only if you changed prompts, models or triage thresholds; uses Claude credit
```

See [Making changes](09-making-changes.md).

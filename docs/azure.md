# Put the prospect demo online with Microsoft Azure

This guide puts the AegisIQ console on a public website, so a prospect can sign in
and look around. It is written for someone who has not used Azure before. Every command goes in the
**Terminal** app on your Mac.

## What prospects get

- A website address like `https://aegis-demo-abc123.azurewebsites.net`, with its own login for each prospect.
- The cases, investigations and proposed responses that the AegisIQ agents produced from the lab attack
  scenario (an SSH brute force that succeeds, a hidden root account, a malicious script, and some noise).
- They can open cases, add notes, change status, and approve or reject the proposed actions.

## Why it is safe

- **No real response actions.** The site always runs in demo mode with no Wazuh connection, so an approval
  is only *simulated* and labelled that way. Nothing can reach a real computer.
- **No Claude API cost.** The site has no Claude API key. Buttons that would start the AI agents again
  (Investigate, Respond, Hunt, Draft detection, Report) show a "paused" page instead.
- **Prospects can't see each other.** Each login gets its own private copy of the demo data. A copy resets to
  the original every 24 hours, and the prospect can reset it sooner with the **Reset my demo data** button.
- **HTTPS only**, and each login gets a random 14-character password.

## What it costs

| Choice | Cost | Notes |
|---|---|---|
| **F1 (Free)**, the default | $0 | Sleeps after about 20 minutes with no visitors, so the first page after that can take up to a minute to load. Has a daily limit of 60 minutes of CPU time, which is plenty for a few prospects. |
| B1 (Basic) | about US$13 to 15 a month | Always on and faster. Covered by the $200 free-trial credit during the trial. |

Start with F1. You can switch later (see "Change the size" below). Nothing else in this guide costs money.

## One-time setup (about 10 minutes)

1. **Install the Azure command-line tool.** In Terminal, run:

   ```bash
   brew install azure-cli
   ```

2. **Get the latest AegisIQ code.** Run:

   ```bash
   cd ~/agentic_soc
   git checkout main
   git pull
   ```

   (Until the pull request with this guide is merged, use `git fetch origin claude/project-thread-2s73dc`
   and `git checkout claude/project-thread-2s73dc` instead of the last two lines.)

3. **Sign in to Azure.** Run:

   ```bash
   az login
   ```

   A browser window opens. Sign in with the Microsoft account that has your Azure free trial and approve the
   MFA prompt. If Terminal then asks you to pick a subscription, type the number next to **Azure subscription 1**
   (or whatever your free-trial subscription is called) and press Enter.

## Put the demo online (5 to 10 minutes)

Run this, using a short login name for your first prospect:

```bash
./deploy/azure/deploy-demo.sh acme
```

The script shows five steps. When it finishes it prints the website address and the login, for example:

```
Done. Your demo site: https://aegis-demo-abc123.azurewebsites.net
  acme  /  <password>
```

Wait two or three minutes while Azure installs the app, then open the address and sign in. If the page
says "Application Error" or keeps loading, wait another few minutes and try again; the first start is slow.

Send the prospect the address and their login name in one message, and the password in a separate message.

## Everyday tasks

| To do this | Run this |
|---|---|
| Give another prospect a login | `./deploy/azure/deploy-demo.sh acme` |
| Give someone a new password | run the same command with their name again |
| See the address and all logins | `./deploy/azure/deploy-demo.sh --show-logins` |
| Take away a prospect's login | `./deploy/azure/deploy-demo.sh --remove acme` |
| Update the site after code changes | `git pull`, then `./deploy/azure/deploy-demo.sh` |
| Delete everything and stop all charges | `./deploy/azure/deploy-demo.sh --delete` |

The script remembers your site's name in a file called `.azure-demo-app`, so run it from the same folder each time.

### Change the size

To move to the always-on B1 size:

```bash
az appservice plan update -n aegis-demo-plan -g aegis-demo-rg --sku B1
```

To go back to free, use `--sku F1`.

## If something goes wrong

- **"You are not signed in to Azure"**: run `az login` again.
- **The site shows an error after 10 minutes**: show the app's log with
  `az webapp log tail -n $(cat .azure-demo-app) -g aegis-demo-rg`, and send the last lines to Claude.
- **"The subscription is not registered to use namespace Microsoft.Web"**: run
  `az provider register --namespace Microsoft.Web`, wait two minutes, and run the deploy script again.
- **An error saying the F1 size or the region is not available** (free-trial subscriptions often have no
  free-size quota in Canada Central): run the script with another region and resource group, for example
  `AEGIS_LOCATION=canadaeast AEGIS_RG=aegis-demo-east-rg ./deploy/azure/deploy-demo.sh acme`. Later runs
  find the site's resource group on their own.

## How it works (for developers)

`deploy/azure/deploy-demo.sh` creates a resource group `aegis-demo-rg` in Canada Central, a Linux App Service
plan, and a Python 3.12 web app. It sets `AEGIS_SHOWCASE=1` and the logins as app settings, then uploads
`git archive HEAD` as a zip. App Service installs it from `requirements.txt` and starts
`python -m aegis.cli serve` on port 8000.

Showcase mode is in `aegis/showcase.py`. Each login gets a SQLite file under `/home/data/showcase`, built
from `aegis/showcase_seed.sql` with every timestamp moved so the newest event is an hour old. To let
prospects run the agents live, set a Claude API key (`ANTHROPIC_API_KEY`) and
`AEGIS_SHOWCASE_AGENT_RUNS_PER_DAY` above 0. That number caps agent runs for the whole site per day, at
roughly US$0.50 to $2 each. Set a monthly spend limit in the Claude Console first.

The live lab, with a real Wazuh server, a test computer and simulated attacks, is the next phase.

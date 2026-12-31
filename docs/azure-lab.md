# The AegisIQ live lab on Microsoft Azure

The live lab is the "real thing" demo. One Azure server runs:

- a **real Wazuh server**, the security monitoring system;
- a **test computer called web-01** with the Wazuh agent installed, which is the one that gets attacked;
- the **AegisIQ AI agents and console**, on a public HTTPS address with a login for each prospect.

When you run the attack, web-01 gets a password-guessing attack that succeeds, a hidden admin account, a
scheduled task for persistence, and a fake virus file. Within a minute or two, prospects see the alerts
arrive in AegisIQ and watch the AI triage them, open cases, investigate, and propose a response. When someone
approves an action, it runs for real, but only on web-01.

Everything in this guide is typed into the **Terminal** app on your Mac, in your `agentic_soc` folder.

## What it costs

| Item | Cost |
|---|---|
| Server (4 CPUs, 16 GB, `Standard_B4s_v2`, Canada East) | about **US$0.19 an hour while it's on** (about US$4.50 a day, US$140 a month if left on), nothing while it's off |
| Disk (64 GB) and fixed address | about US$10 a month, even while it's off |
| Claude API | about **US$3 per attack demo**. The agents stop for the day at a **US$10 a day cap** |

By default the server **switches itself off every night at 7 PM Toronto time** in case you forget. If you use
it for 10 hours a week, the total is about US$20 to $30 a month, plus Claude.

**To leave it on all the time** (so prospects can use it whenever they like), run
`./deploy/azure/deploy-lab.sh always-on`. To bring the nightly switch-off back, run
`./deploy/azure/deploy-lab.sh nightly-off`.

Before you start, set a monthly spend limit in the Claude Console (Settings, Limits) as a second safety net.

## Before you start (one time)

1. **The Azure tool and sign-in.** If you already set up the demo website, this is done. If not, run:
   `brew install azure-cli`, then `az login`.
2. **A Claude API key for the server.** The lab server can't use your Mac's Claude sign-in, so it needs its
   own key. Go to https://platform.claude.com/settings/keys, click **Create key**, name it
   `aegis-lab`, and copy it. The script asks you to paste it. **Never paste it into a chat or email.**
3. **The latest code:**

   ```bash
   cd ~/agentic_soc
   git pull
   ```

## Create the lab (about 20 minutes, once)

```bash
./deploy/azure/deploy-lab.sh create
```

It shows the costs and asks you to type `YES`, then asks for the Claude API key. Then it works through six
steps. The last one (installing Wazuh) takes the longest. At the end it prints:

```
Done. Your live lab: https://aegis-lab-abc123.canadaeast.cloudapp.azure.com
Sign in with:  admin  /  <password>
```

Keep that password somewhere safe.

## Run a demo

| Step | Command |
|---|---|
| 1. Switch the lab on (about 5 minutes before the meeting) | `./deploy/azure/deploy-lab.sh start` |
| 2. Give the prospect a login (once per prospect) | `./deploy/azure/deploy-lab.sh add acme` |
| 3. Open the address and sign in together | |
| 4. Launch the attack while they watch | `./deploy/azure/deploy-lab.sh attack` |
| 5. Watch the Cases page fill in, and approve or reject actions | |
| 6. Clean up for next time | `./deploy/azure/deploy-lab.sh reset` |
| 7. Switch it off | `./deploy/azure/deploy-lab.sh stop` |

Other commands:

| To do this | Run this |
|---|---|
| See whether it's on, today's Claude spend, and which version of the code is running | `./deploy/azure/deploy-lab.sh status` |
| Show the address and all logins | `./deploy/azure/deploy-lab.sh logins` |
| Take a login away | `./deploy/azure/deploy-lab.sh remove acme` |
| Send your latest code to the lab (rebuilds web-01 and AegisIQ, about 5 minutes) | `git pull`, then `./deploy/azure/deploy-lab.sh update` |
| Send a console-only change (faster, leaves web-01 alone, about 2 minutes) | `git pull`, then `./deploy/azure/deploy-lab.sh refresh` |
| See the Wazuh dashboard itself (private to you) | `./deploy/azure/deploy-lab.sh wazuh`, then open https://localhost:5601 |
| Delete the lab completely (stops all lab charges) | `./deploy/azure/deploy-lab.sh delete` |

## More than one lab

Each lab is a separate server with its own address, logins, Claude cap and Azure resource group. Put `--lab NAME`
in a command to choose one. **Without it, the command goes to the live prospect lab.**

| Lab | How to choose it | Azure resource group |
|---|---|---|
| `prospect`, the live lab at lab.example.com | leave `--lab` out | `aegis-lab-rg` |
| `laptop`, for the Windows laptop proof of concept | `--lab laptop` | `aegis-laptop-rg` |

- Every command first prints which lab it is about to use, and its address.
- `reset`, `update` and `delete` ask you to type the lab's name.
- To see what a command would do without doing it, add `--dry-run`:
  `./deploy/azure/deploy-lab.sh --lab laptop --dry-run update`. It changes nothing and needs no Azure sign-in.
- Your Mac remembers each lab's region and server size (in the `.azure-labs` folder).
- Two labs that are both on need 8 CPUs in the same Azure region. If `create` stops with a message about quota or
  cores, the CPU limit increase isn't approved yet. Run the same command again once it is.

## Connecting the laptop

The laptop lab refuses every computer until you allow the laptop's internet address, and even then the computer
must know the lab's enrollment password.

| To do this | Run this |
|---|---|
| Put the **Add a device** page online and let sensors report from any network (once; replaces the next two) | `./deploy/azure/deploy-lab.sh --lab laptop laptop open` |
| Let the laptop connect (find its address at https://api.ipify.org, on the laptop) | `./deploy/azure/deploy-lab.sh --lab laptop laptop allow 24.48.0.1` |
| Show the enrollment password for the sensor's installer | `./deploy/azure/deploy-lab.sh --lab laptop laptop password` |
| See the allowed address and the enrolled computers | `./deploy/azure/deploy-lab.sh --lab laptop laptop status` |
| Forget a laptop, for example before enrolling it again | `./deploy/azure/deploy-lab.sh --lab laptop laptop remove NAME` |
| Close the access again | `./deploy/azure/deploy-lab.sh --lab laptop laptop deny` |

If the laptop moves to another network, run `laptop allow` with its new address; the old one is closed. These
commands refuse to run on the prospect lab.

After `laptop open`, go to the lab's address with `:8443` at the end, sign in as `admin` with the console password and
click **Add a device**. The page and the program for the laptop are the AegisIQ Sensor, from [agentic_sensor](https://github.com/richardbangyay/agentic_sensor).
The server downloads its newest version each time you run `laptop open`. Some office networks block port 8443.

## Changing the product name

`./deploy/azure/deploy-lab.sh --lab laptop product ExampleIQ` changes the name on the sign-in page, in page titles
and in the text, and replaces the AegisIQ logo with the plain name. `product AegisIQ` changes it back. "by Ascend
Aegis" on the sign-in page stays.

## Running it without your Mac

Once the lab is on, it runs entirely in Azure. Your Mac can be closed.

- **Lab controls page.** Sign in to the lab and click **Lab controls**. Anyone signed in can press
  **Run attack** (at most once every 10 minutes). Only `admin` can press **Reset lab**. The page shows the
  result of the last run.
- **Restarts.** If Azure restarts the server, Wazuh, the test computer and AegisIQ all start again on their own.
- **Scheduled agents are off in the lab** (no daily hunt or weekly report), so Claude is only used when an
  attack or a real alert happens. The US$10 a day cap still applies.
- **From any computer or phone, using the Azure portal** (https://portal.azure.com):
  - Switch on or off: Virtual machines, `aegis-lab`, then **Start** or **Stop**.
  - Run a lab command: Virtual machines, `aegis-lab`, **Operations**, **Run command**, **RunShellScript**,
    type one line, then **Run**. For example:

    | To do this | Type this |
    |---|---|
    | Give someone a login | `bash /opt/aegis/deploy/azure/lab-server.sh add jane.doe` |
    | Take a login away | `bash /opt/aegis/deploy/azure/lab-server.sh remove jane.doe` |
    | Show all logins and passwords | `bash /opt/aegis/deploy/azure/lab-server.sh logins` |
    | See status and today's Claude spend | `bash /opt/aegis/deploy/azure/lab-server.sh status` |

## Keeping it up for visitors

- **Watchdog.** Every 2 minutes the server checks that the console and its case list answer over HTTPS. If
  not, it starts anything that stopped, and after 3 failed checks in a row it restarts the console. It also
  clears old Docker images if the disk gets over 85% full. See what it did with
  `./deploy/azure/deploy-lab.sh health` (or `bash /opt/aegis/deploy/azure/lab-server.sh health` in Run command).
- **Health address** for uptime monitors: `https://<lab address>/healthz` answers `{"status":"ok"}` only when
  the case database can be read.
- **Container logs** are capped at 60 MB per container so they can't fill the disk.
- **Azure credit.** The free trial ends when the credit runs out or expires. To keep the lab on after that,
  upgrade the subscription to pay-as-you-go in the Azure portal (Subscriptions, then Upgrade).

## Safety

- **Real actions only touch the lab.** Approving "isolate host" or "block IP" changes web-01, the test
  computer inside the lab server. `reset` undoes all of it.
- **The Claude key stays on the server**, in a file only the administrator can read. It's never stored in
  Azure settings or in GitHub.
- **Spending is capped** at US$10 a day by default. To change it, create the lab with, for example,
  `AEGIS_DAILY_BUDGET_USD=5 ./deploy/azure/deploy-lab.sh create`.
- **Only your Mac (or the Azure portal) can manage the server.** SSH is open only to your current internet address, and `start`
  updates it if your address changes. The Wazuh dashboard is not public.
- **Prospects can approve actions.** That's part of the demo. Give logins only to people you are demoing to,
  and remove them afterwards.

## If something goes wrong

- **"Operation could not be completed as it results in exceeding approved ... quota"**: your free trial
  doesn't allow that size, region or number of CPUs. Ask Azure for more CPUs, or try another region:
  `AEGIS_LAB_LOCATION=canadacentral ./deploy/azure/deploy-lab.sh create`.
  You may first need `./deploy/azure/deploy-lab.sh delete` to clear the half-made lab.
- **"Permission denied (publickey)" or SSH times out**: run `./deploy/azure/deploy-lab.sh start` again.
  It re-opens SSH for your current internet address.
- **The website doesn't load right after `start`**: Wazuh takes 3 to 5 minutes to wake up. Wait and refresh.
- **No cases appear after the attack**: wait 2 minutes, then run `status`. If the Claude spend is at the cap,
  the agents are paused until 7 PM Toronto time (midnight UTC).
- **Anything else**: copy the last 20 lines from Terminal and send them to Claude.

## How it works (for developers)

`deploy/azure/deploy-lab.sh` (runs on the Mac) creates resource group `aegis-lab-rg` with an Ubuntu 24.04
VM, a static Standard public IP with an Azure DNS name, a network security group (80 and 443 from anywhere,
22 from the operator's IP only), and nightly auto-shutdown. Cloud-init installs Docker. The script copies
`git archive HEAD` to `/opt/aegis`, writes `/opt/aegis/.env` (mode 600) over SSH, and runs
`deploy/azure/lab-server.sh setup`, which:

1. clones `wazuh/wazuh-docker` (single node), binds the Wazuh dashboard to localhost, and runs
   `deploy/setup-lab.sh` (Wazuh manager, indexer and dashboard, plus the web-01 endpoint container);
2. builds AegisIQ, loads the AegisIQ detection rules (`aegis detections deploy-test`), and starts the worker and
   console from `deploy/aegis-compose.yml` with an empty database whose `last_alert_ts` is "now";
3. starts Caddy (`deploy/azure/lab-caddy-compose.yml`) for HTTPS with a Let's Encrypt certificate.

`AEGIS_DAILY_BUDGET_USD` makes `AgentRunner` estimate each response's cost from its token usage (Claude Opus
5.5 list prices, configurable with `AEGIS_PRICE_INPUT_PER_MTOK` and `AEGIS_PRICE_OUTPUT_PER_MTOK`). Once
today's total (UTC) reaches the cap, agent runs fail with `BudgetExceeded` and the worker stops polling, so
new alerts wait in Wazuh until the next day.

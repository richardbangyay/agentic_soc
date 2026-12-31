# 6. Live lab (Azure VM with real Wazuh)

[Wiki home](README.md) · Previous: [Run it on your computer](04-run-locally.md) · Next: [Logins](07-user-management.md)

**Step-by-step guide: [../azure-lab.md](../azure-lab.md).** This page says what the lab is, how it is
built, and how it is kept running.

## What it is

The "real thing" demo. One Azure server runs:

- a **real Wazuh server** (manager, indexer, dashboard) in Docker;
- **web-01**, a test computer (a container with the Wazuh agent) that the attack targets;
- the **AegisIQ worker and console**, behind HTTPS (Caddy with a Let's Encrypt certificate).

Running the attack gives web-01 an SSH password-guessing attack that succeeds, a hidden admin account,
a scheduled task for persistence, and a harmless antivirus test file (EICAR). Within a few minutes visitors
see AegisIQ triage the alerts, open a case, investigate and propose a response. **Approved actions run for
real, but only on web-01**, and `reset` undoes them.

## Where it runs

| Item | Value |
|---|---|
| Address | An Azure DNS name, plus any custom domain added with `deploy-lab.sh domain add` |
| Azure resource group / VM | `aegis-lab-rg` / `aegis-lab` |
| Region and size | Canada East, `Standard_B4s_v2` (4 CPUs, 16 GB). These are now the script's defaults |
| OS | Ubuntu 24.04, Docker installed by cloud-init |
| Code and settings on the server | `/opt/aegis`, settings in `/opt/aegis/.env` (readable by root only; holds the lab's own Claude API key) |
| Uptime | Switches off at 7 PM Toronto time unless `always-on` is set |
| Claude spending cap | US$10 a day (`AEGIS_DAILY_BUDGET_USD`) |
| Scheduled agents | Off (`AEGIS_SCHEDULED_AGENTS=0`): no daily hunt or weekly report, so Claude is only used when alerts arrive |
| Admin login | `admin` (the `AEGIS_LAB_ADMINS` user, the only one who can press Reset) |

The Claude API key for the lab exists only in the operator's `.env` and on the VM. It is never in Azure
settings or git.

## Commands (run on the Mac, in the repo folder)

`./deploy/azure/deploy-lab.sh <command>`:

| Command | What it does |
|---|---|
| `create` | Create the server and install everything (about 20 minutes, once) |
| `start` / `stop` | Switch the server on or off (stopping ends the server charge; disk and address remain). `start` also re-opens SSH for your current internet address |
| `attack` | Run the safe attack simulation against web-01 |
| `ipad` | Send the **simulated** Jamf-managed EFB iPad scenario into Wazuh (see [Jamf EFB iPads](16-jamf-ipad-efb.md)) |
| `jamf` / `jamf-check ID` / `jamf-off` | Connect a customer's real Jamf Pro, test it, disconnect it (see [Jamf EFB iPads](16-jamf-ipad-efb.md); never on the shared prospect lab) |
| `reset` | Undo the attack and approved actions, and clear the cases. Stops if a real computer is still isolated and can't be released; `reset anyway` skips that check |
| `status` | What is running, today's Claude spend, and the code version that is running, copied, and on your Mac |
| `product NAME` | Show the console under another product name (`AEGIS_PRODUCT_NAME`) |
| `health` | The watchdog's recent restarts and disk use |
| `logins` | Show the address and console logins |
| `add NAME` / `remove NAME` | Give someone a login (or a new password) / take it away |
| `update` | Copy your latest committed code to the server and rebuild web-01 and AegisIQ (about 5 minutes) |
| `refresh` | Quicker update for console-only changes: copy the code and rebuild only the AegisIQ console and worker (about 2 minutes), then load the detection rules into Wazuh (Wazuh restarts for about 30 seconds). Cases and web-01 are left as they are |
| `wazuh` | Open a private tunnel to the Wazuh dashboard at https://localhost:5601 |
| `always-on` / `nightly-off` | Turn the nightly 7 PM Toronto shutdown off / back on |
| `delete` | Delete the lab from Azure completely |

**Without the Mac:** in the Azure portal, open the `aegis-lab` VM, then Operations, Run command,
RunShellScript, and run for example `bash /opt/aegis/deploy/azure/lab-server.sh add jane.doe`
(also `remove`, `logins`, `status`, `health`).

**From the console:** the **Lab controls** page has **Run attack** and **Run iPad scenario** (full-access
logins only, each at most once every 10 minutes; view-only logins don't see the buttons, see
[User management](07-user-management.md)) and **Reset lab** (`AEGIS_LAB_ADMINS` only). The iPad is simulated; see
[Jamf EFB iPads](16-jamf-ipad-efb.md).

**Several labs:** `--lab NAME` picks a lab (`aegis-NAME-rg`, VM `aegis-NAME`); without it a command means this
prospect lab. `create` marks the resource group with the tag `aegis-lab=NAME`, and the script refuses a group
without that mark, because the subscription also holds other projects named `aegis-...`. `--dry-run` prints the
Azure and server commands instead of running them. `reset`, `update` and `delete` need the lab's name typed.
Guide: [../azure-lab.md](../azure-lab.md#more-than-one-lab). Tests: `tests/test_deploy_lab.py`.

**Laptop access** (laptop lab only): `laptop open`, `allow IP`, `deny`, `password`, `status`, `remove NAME`. `allow` opens
TCP 1514 and 1515 to that one address, after the server confirms that Wazuh refuses a wrong enrollment password and has
loaded the laptop's monitoring settings. After the same checks, `open` runs the **Add a device** page of [agentic_sensor](https://github.com/richardbangyay/agentic_sensor)
from `/opt/aegis-sensor` (`deploy/azure/lab-sensor-compose.yml`), serves it on port 8443 of the lab's addresses, and opens
TCP 1514 and 8443 to every network; 1515 stays closed. Lab administrators sign in there with their console password.

## How it is built

1. `deploy/azure/deploy-lab.sh` (on the Mac) creates the resource group, VM, a static public IP with an Azure
   DNS name, and a network security group: ports 80 and 443 open to everyone, SSH (22) only from the
   operator's current IP. It copies `git archive HEAD` to `/opt/aegis` and writes `/opt/aegis/.env` over SSH.
2. `deploy/azure/lab-server.sh setup` (on the VM) clones `wazuh/wazuh-docker` v4.14.11 (single node), keeps the
   Wazuh dashboard private on localhost, runs `deploy/setup-lab.sh`, builds AegisIQ, loads the detection rules
   (`aegis detections deploy-test`), starts the worker and console (`deploy/aegis-compose.yml` plus
   `deploy/azure/lab-aegis-compose.yml`), and starts Caddy (`deploy/azure/lab-caddy-compose.yml`).
3. **Lab controls:** the console never runs anything itself. A button writes `attack.request` or
   `reset.request` into `/opt/aegis/lab-requests`. A systemd path unit (`aegis-lab-runner.path` →
   `lab-runner.sh`) sees the file and runs the matching fixed script. See `aegis/lab.py`.
4. **Watchdog:** `aegis-lab-watchdog.timer` runs `lab-watchdog.sh` every 2 minutes. It checks `/healthz` and
   the cases page over HTTPS, starts anything that stopped, restarts the console after 3 failures in a row,
   and clears old Docker images when the disk is over 85% full. It shares a lock with
   `lab-server.sh`, so it leaves the lab alone while a command is changing it. Its messages: `journalctl -t aegis-watchdog`.
5. **Enrollment password:** `deploy/wazuh/enrollment.sh` makes a random password per lab, keeps it in
   `/opt/aegis/.enrollment/authd.pass`, turns on `use_password` in the Wazuh manager, and hands the password to
   web-01 through a read-only mount. A lab made before this gets it on its next `update`, which also restarts the
   Wazuh manager.
6. **Code version:** `deploy-lab.sh` writes the commit, date and branch to `/opt/aegis/.deployed-version`. The image
   build stores it as `AEGIS_BUILD_VERSION`, so `status` and the Lab controls page show what is really running,
   not only what was copied.
7. **After a reboot**, Wazuh, web-01 and AegisIQ all start again on their own.

## Good to know

- **Each attack test costs** about US$2 to $3 of Claude credit.
- `update` rebuilds web-01 too, which needs web-01 to re-register with Wazuh. Wait a minute before an attack.
- Docker container logs are capped at 60 MB each (`/etc/docker/daemon.json`). Docker only applies this to
  containers created after Docker restarts.
- If the daily cap is reached, new alerts wait in Wazuh until midnight UTC (7 PM Toronto in winter).
- The Wazuh dashboard is never public. Use `deploy-lab.sh wazuh` for a private tunnel.

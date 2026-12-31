# Jamf-managed EFB iPads (simulated in the lab)

Airlines and flight departments run **ForeFlight** and other EFB (electronic flight bag) apps on iPads that an
MDM (mobile device management) server such as **Jamf Pro** controls. This page explains how AegisIQ watches
those iPads, what is real in the live lab today, and what is simulated.

## What is real and what is simulated

| Part | Real or simulated |
|---|---|
| The iPad `SIM-EFB-iPad-C-FDMO` and its problems | **Simulated.** No device exists. Every event says `"simulated": true` and `"source": "AegisIQ iPad simulator (not a real device)"` |
| The event format | Real Jamf Pro webhook format (`webhook` + `event` objects, Jamf's event names) |
| Wazuh receiving the events | **Real**: the lab's Wazuh server API (`POST /events`) |
| The detection rules that turn events into alerts | **Real** Wazuh rules, tested on Wazuh 4.14 (`detections/rules/100200-jamf-ipad-efb.xml`) |
| Triage, investigation and the response proposal | **Real** AegisIQ agents on Claude, as for any other alert |
| Receiving webhooks and reading posture from a real Jamf Pro | Built and tested against a stand-in Jamf server (`tests/test_jamf.py`), **not yet tried with a real Jamf** |

Why not a virtual iPad? iPad simulators (Xcode, TestingBot and similar) cannot install an MDM profile, and
cloud "real device" services wipe the iPad after each session, so neither can stay enrolled in Jamf.

## The scenario

**Run iPad scenario** on the console's **Lab controls** page (any full-access login, at most once every 10 minutes),
or `deploy/azure/deploy-lab.sh ipad` from the Mac. In order, the simulated iPad:

| Step | Jamf event | Finding | Wazuh rule | Level |
|---|---|---|---|---|
| 1 | MobileDeviceEnrolled | none (healthy) | 100200 | 3 (below the alert threshold) |
| 2 | MobileDeviceInventoryCompleted | iPadOS 17.4 is below the EFB baseline (18.0) | 100204 | 6 |
| 3 | MobileDeviceInventoryCompleted | EFB app (ForeFlight) removed | 100205 | 8 |
| 4 | MobileDeviceInventoryCompleted | Passcode turned off | 100203 | 8 |
| 5 | MobileDeviceInventoryCompleted | Jailbreak detected | 100202 | 12 |
| 6 | MobileDeviceUnEnrolled | Removed from Jamf management | 100201 | 10 |

The alerts reach AegisIQ within about a minute and become one case for that iPad. It costs about US$2 to $3
of Claude credit, inside the lab's daily cap. Rule 100206 (Lost Mode) exists but is not in the scenario.

## How it works (code)

- `aegis/jamf.py`: turns a Jamf webhook (plus inventory posture, when known) into one Wazuh event per finding,
  and holds the simulated scenario.
- `aegis/wazuh.py`: `ingest_events` sends events to the Wazuh server API. Wazuh accepts at most 100 events per
  request and 30 requests a minute. Wazuh records them under the manager (agent `000`), so `device_view`
  shows the **iPad's name** as the host on cases.
- The response executor already refuses any action on agent `000`, so nothing can be "run" on an iPad. Response
  for an iPad is people's work in Jamf (Lost Mode, re-enroll, wipe) and in flight operations.
- Because no action is proposed for an iPad, iPad cases (EFB rules 100200-100299, or a host name with "EFB")
  show a labelled **hypothetical walkthrough** in both case views: who reviews, which decisions, the device
  checks before it returns to service, and the evidence that closes the case
  (`aegis/templates/_efb_walkthrough.html`, `executive.is_efb`).
- `aegis jamf-simulate` is the command behind the button (`lab-server.sh ipad` runs it in the worker container).
- `lab-server.sh refresh` and `update` now also load `detections/rules` into Wazuh (`load_rules`), which
  restarts the Wazuh manager for about 30 seconds.

## Connecting a real Jamf Pro (customer test)

The customer's security team follows **[../jamf-security-guide.md](../jamf-security-guide.md)**: what they create
in Jamf (a read-only API role and client, three webhooks), exactly what data flows and where, retention, how they
switch it off, the approvals they need, and the test plan. Send them that guide.

**Never connect a real customer iPad to the shared prospect lab.** Everyone with a lab login would see it. Use a
separate lab, or remove the other logins first.

What happens with a real Jamf:

1. A webhook arrives at `/integrations/jamf/webhook` (Basic auth password or `X-AegisIQ-Token` header = the
   webhook secret). If `AEGIS_JAMF_DEVICES` is set, iPads not on that list are dropped right away.
2. For `MobileDeviceEnrolled` and `MobileDeviceInventoryCompleted`, `JamfAPI` signs in with the client
   credentials (`POST /api/oauth/token`) and reads that iPad (`GET /api/v2/mobile-devices/{id}/detail`).
   `posture_from_detail` keeps passcode, jailbreak, iPadOS, Lost Mode, supervised and managed, and only checks
   whether the EFB app is installed. The app list is never forwarded.
3. `new_findings` remembers each iPad's open problems (`jamf_findings:<udid>` in the database), so a problem
   that Jamf re-reports every day raises one alert, not one a day. If the API call fails, the webhook is still
   forwarded and the remembered problems are kept.

### Setting it up on the lab server (from the Mac)

1. Get the Jamf address, API client ID and secret from the customer over their secure channel.
2. Run `./deploy/azure/deploy-lab.sh jamf`. It asks for the address, the client ID, the secret (hidden as you
   paste) and the test iPads' serial numbers. It saves them only in `/opt/aegis/.env` on the server, creates
   the webhook secret, checks the Jamf sign-in, and prints the webhook settings to give the customer's Jamf
   admin over a secure channel.
3. `./deploy/azure/deploy-lab.sh jamf-check 123` reads Jamf device 123 and shows only its posture.
4. `./deploy/azure/deploy-lab.sh jamf-off` disconnects Jamf and deletes all four Jamf settings.

Settings (in `.env`, never in git or this wiki): `AEGIS_JAMF_WEBHOOK_SECRET`, `AEGIS_JAMF_URL`,
`AEGIS_JAMF_CLIENT_ID`, `AEGIS_JAMF_CLIENT_SECRET`, `AEGIS_JAMF_DEVICES` (comma-separated serials or UDIDs),
`AEGIS_EFB_APP_ID` (default `com.foreflight.ForeFlightMobile`, believed to be ForeFlight's App Store bundle id;
confirm it in the customer's Jamf) and `AEGIS_EFB_MIN_IPADOS` (default `18.0`).

Not built yet: automatic deletion of one customer's data. At the end of a test it's done by hand.

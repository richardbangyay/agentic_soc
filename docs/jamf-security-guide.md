# Connecting Jamf Pro to AegisIQ: guide for the customer's security team

**Audience:** the security, IT and Jamf administrators at a customer (for example an airline or EFB provider)
who are asked to connect one or more test iPads to AegisIQ.
**Status:** pilot and test use, December 2026. Read the "Known limits" section before approving.

## 1. Summary

AegisIQ is an AI-assisted security operations service. With this integration it watches iPads that your Jamf
Pro already manages, and it raises an alert when an EFB (electronic flight bag) iPad:

- is removed from Jamf management (MDM profile removed or device unmanaged),
- is reported jailbroken,
- has no passcode,
- runs an iPadOS version below your EFB baseline,
- no longer has the EFB app installed (for example ForeFlight), or
- is put in Lost Mode.

**Nothing is installed on the iPad, and AegisIQ cannot change anything in Jamf or on any device.** Your Jamf
sends AegisIQ short notifications (webhooks). For each one about an allowed test iPad, AegisIQ reads that iPad's
security state with a **read-only** API client that you create and can switch off at any time.

## 2. How the data moves

```
 Your Jamf Pro ──(1) webhook, HTTPS──▶ AegisIQ (Azure, Canada) ──(3) event──▶ Wazuh rules ──▶ alert
       ▲                                     │                                               │
       └────(2) read one iPad, HTTPS─────────┘                         (4) AI analysis (Claude API)
            read-only API client                                                             │
                                                                       analyst console, people decide
```

1. **Webhook (Jamf to AegisIQ).** When an iPad enrolls, unenrolls or finishes an inventory update, Jamf posts
   a small JSON message to `https://<your AegisIQ address>/integrations/jamf/webhook`. It is protected by a
   shared secret that we give your Jamf administrator.
2. **Posture read (AegisIQ to Jamf).** After an enrollment or inventory webhook for an allowed iPad, AegisIQ
   calls exactly two Jamf Pro API endpoints:
   - `POST /api/oauth/token`: exchanges the API client ID and secret for a short-lived token.
   - `GET /api/v2/mobile-devices/{id}/detail`: reads that one iPad's record.
   No other Jamf endpoint is called, and nothing is ever written to Jamf.
3. **Detection.** AegisIQ keeps only the facts listed in section 4, and sends them to its own Wazuh server
   (open-source security platform). Detection rules there decide whether there is a problem.
4. **Analysis.** Alerts are triaged and investigated by AegisIQ's AI agents (Anthropic's Claude API). They can
   only *propose* a response. People act on iPads, in your Jamf and your flight operations.

## 3. What your Jamf administrator sets up (about 30 minutes)

We recommend doing this in a **Jamf test instance, or with one or two dedicated test iPads**.

### Step A: an API role that can only read mobile devices

1. In Jamf Pro: **Settings**, then **System**, then **API roles and clients**, then the **API Roles** tab.
2. Click **New**. Display name: `AegisIQ read-only`.
3. Privileges: add **Read Mobile Devices** only. Nothing else is needed.
4. Save.

### Step B: an API client

1. Same page, **API Clients** tab, then **New**. Display name: `AegisIQ`.
2. API roles: `AegisIQ read-only`.
3. Access token lifetime: the default is fine (AegisIQ renews tokens itself).
4. Enable the client, save, then **Generate client secret**. Jamf shows the secret once.
5. Send us the **Jamf Pro address** (for example `https://yourcompany.jamfcloud.com`), the **client ID** and the
   **client secret** over a secure channel you approve (for example your secure file share or a password
   manager share). **Not by plain email.**

### Step C: three webhooks

We will send you a webhook secret over the same secure channel. Then, in Jamf Pro: **Settings**, **Global**,
**Webhooks**, **New**, and create three webhooks with these settings:

| Field | Value |
|---|---|
| Display name | `AegisIQ - enrolled` / `AegisIQ - unenrolled` / `AegisIQ - inventory` |
| Webhook URL | `https://<your AegisIQ address>/integrations/jamf/webhook` (we confirm the address) |
| Authentication type | **Basic Authentication**: user name `jamf`, password = the webhook secret. Or **Header Authentication** with `{"X-AegisIQ-Token": "<webhook secret>"}` |
| Content type | **JSON** |
| Webhook event | `MobileDeviceEnrolled` / `MobileDeviceUnEnrolled` / `MobileDeviceInventoryCompleted` |

### Step D: tell us the test iPads

Send us the **serial numbers** of the test iPads. Jamf sends webhooks for **every** iPad it manages. AegisIQ
drops events about any other iPad straight away: they are not looked up, stored or analysed.

### Network notes

- AegisIQ receives webhooks on HTTPS (port 443) with a publicly trusted certificate.
- If your Jamf Pro only accepts API calls from known addresses, ask us for the AegisIQ server's fixed public
  IP address.

## 4. What data AegisIQ handles

| Data | Where it comes from | Kept by AegisIQ? |
|---|---|---|
| Device name, serial number, model, UDID, Jamf device ID | Webhook | Yes, to identify the iPad on alerts |
| iPadOS version | Webhook and API | Yes |
| Assigned user name, IP address | Webhook | Yes, shown on alerts. We can be asked to stop keeping these before the test |
| Passcode present, jailbreak detected, Lost Mode, supervised, managed | API | Yes, as true or false |
| Installed apps | API | **No.** Checked only for whether the EFB app is installed. The list itself is discarded and never stored |
| Event name and time | Webhook | Yes |

**Never collected:** anything inside the EFB app (flight plans, charts, documents), messages, photos, location
history, contacts, or other iPads' data (with the serial-number allowlist in place).

## 5. Where the data lives and who can see it

- **Hosting:** Microsoft Azure, Canada East region, on a server operated by Ascend Aegis. All traffic in and out
  uses HTTPS (TLS).
- **Stored in:** the AegisIQ server's Wazuh indexer (alerts) and case database.
- **Credentials:** your API client secret and the webhook secret are stored only in a settings file on that
  server, readable only by its administrator account. They are never put in source code or documentation.
- **AI processing:** alerts, including the fields above, are sent to Anthropic's Claude API for analysis. Under
  Anthropic's commercial terms, API data is not used to train models. Your team can review those terms before
  approving.
- **Who can sign in:** named Ascend Aegis staff and the people you approve. A real customer device is connected
  only to an environment whose sign-ins you have agreed. It is never connected to the shared prospect demo lab.

## 6. Retention, deletion and switching it off

- **During a test,** data is kept for the length of the test.
- **At the end, or whenever you ask,** we delete your iPads' alerts and cases, remove your credentials from
  the server, and confirm in writing. A production service would set retention periods in the contract.
- **You can cut access yourself at any time, without us:**
  1. Disable the `AegisIQ` API client in Jamf (API reads stop immediately).
  2. Disable or delete the three `AegisIQ` webhooks (notifications stop).
- On our side, one command disconnects Jamf and deletes the credentials (`deploy-lab.sh jamf-off`).

## 7. Security controls in the integration

- **Read-only by design:** the code can only call the two endpoints in section 2, and only for device IDs that
  arrive in webhooks from allowed iPads. The device ID must be a number, so it can't be used to reach other
  paths.
- **Least privilege:** the only Jamf privilege needed is Read Mobile Devices.
- **Webhook authentication:** the shared secret is checked in constant time. Requests without it are refused,
  messages over 64 KB are rejected, and the endpoint is switched off entirely until a secret is configured.
- **No automatic actions on iPads:** AegisIQ's rule is that no AI agent may change any device. Response steps
  are proposals for people.
- **Audit trail:** every webhook received is logged with what was done with it (forwarded, dropped by the
  allowlist, or API errors).
- **Failure handling:** if the Jamf API can't be reached, the webhook is still recorded and nothing is
  retried in a loop.

## 8. Approvals your organisation may need

- [ ] Sharing the device data in section 4 with a third party (Ascend Aegis), for a test.
- [ ] Creating a read-only Jamf API client and three webhooks.
- [ ] Data stored in Canada (Azure Canada East).
- [ ] AI processing of alert data by Anthropic (Claude API).
- [ ] Which test iPads (serial numbers), and who on your side may sign in to see the results.
- [ ] Test duration and the deletion date.

## 9. The test, step by step

| # | Your team does | Expected result in AegisIQ |
|---|---|---|
| 1 | Create the API role and client (steps A and B), send us the details | We run `jamf-check` and confirm the sign-in works |
| 2 | Create the webhooks (step C) | - |
| 3 | On the test iPad, run **Update Inventory** in Jamf | No alert if the iPad is compliant. The webhook shows as received in our audit log |
| 4 | Turn off the iPad's passcode, then update inventory | "EFB iPad … has no passcode" alert within a few minutes |
| 5 | Remove the EFB app, then update inventory | "EFB app missing" alert, added to the same case |
| 6 | Remove the MDM profile (or send Unmanage Device) | "Removed from Jamf management" alert, case raised to high |
| 7 | Put things back, then disable the API client and webhooks | Alerts stop. We delete the test data and confirm |

## 10. Known limits

- The integration is new. Field names follow Jamf's published API, and this first test confirms them against
  your Jamf version.
- Jailbreak detection is whatever Jamf reports. For stronger detection, a mobile threat defence product (for
  example SentinelOne Mobile) is planned for the production service.
- A problem alerts once when first seen, and again only if it clears and comes back.
- The AegisIQ server for a pilot is a single server without high availability.

*Questions: contact Ascend Aegis.*

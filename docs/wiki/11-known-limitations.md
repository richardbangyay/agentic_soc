# 11. Known limitations

[Wiki home](README.md) · Previous: [Making changes](09-making-changes.md) · Next: [Glossary](14-glossary.md)

AegisIQ is an **MVP for demos and a lab**. It is not ready to protect a real customer yet. These are the gaps
we know about.

## Security and access

- **Sign-in is a simple username and password** (a sign-in page for browsers, HTTP Basic for scripts), with names and passwords in an environment setting (`AEGIS_ANALYSTS`), stored in
  plain text in `.env` or Azure app settings. There is no SSO, no multi-factor sign-in, no lockout, and no
  password reset other than issuing a new one.
- **No roles.** Everyone who can sign in can approve actions. Production needs viewer, analyst and approver
  roles, and ideally two-person approval for high-risk actions.
- **Wazuh lab passwords and certificates** are the upstream defaults on local labs. They must be rotated for
  any real deployment.
- **TLS:** the live lab has HTTPS through Caddy. AegisIQ talks to Wazuh with TLS checks off
  (`WAZUH_VERIFY_TLS=false`) because the lab uses self-signed certificates.
- **Browser security headers** are sent by the console itself (`security_headers` in `aegis/web.py`), so the
  lab (and any showcase site) gets them: a Content-Security-Policy (scripts only from the site or with a
  per-request nonce; inline `style=` attributes are still allowed), `X-Frame-Options: DENY`, `nosniff`,
  `Referrer-Policy`, `Permissions-Policy`, and HSTS (one year) on HTTPS. Any new inline `<script>` must carry
  `nonce="{{ request.state.csp_nonce }}"` or the browser will block it. `/api/docs` has a looser policy
  because Swagger UI loads from a CDN.

## Scale and reliability

- **SQLite, one worker, one customer.** Fine for the lab. Several customers or workers need Postgres.
- **No database migrations.** See [Making changes](09-making-changes.md#add-a-database-column).
- **No backups** of the lab database or Wazuh data.
- **Single server** for the lab: if the VM fails, the lab is down until someone fixes it. The watchdog restarts
  stopped parts but cannot fix the VM. There are no down-alerts.
- **Docker log cap** on the live lab is only applied after Docker restarts.

## Detection and response

- **Windows isolation uses the Windows firewall.** Someone with administrator rights on the laptop can undo it.
- **The Windows rules have met one real attack run** (2026-12-30): 100300, 100301 and 100302 fired. Isolation on a
  real Windows laptop is still untested.
- **Settings scan findings are only listed on the Alerts page.** Nobody is told when a setting gets worse, for example
  from passed to failed, which can also be a sign of tampering.
- **"Executed" means Wazuh accepted the action.** Only the lab reset waits for the computer to confirm it.
- **The AegisIQ Sensor for Windows is in [agentic_sensor](https://github.com/richardbangyay/agentic_sensor).** Response actions on Windows need its response script.
- **The laptop lab's ports 1514 and 8443 are open to every network** after `laptop open`. Wazuh ignores computers without a
  key, and the page needs a sign-in or a one-time code.
- **Few AegisIQ detection rules** so far: nine for computers (100100 to 100103, 100300 to 100304) and seven for Jamf iPads
  (100200 to 100206); the rest is Wazuh's standard ruleset.
- **Triage accuracy** has only been measured on the labelled lab scenario, not on real alert volume.
- **iPad coverage is simulated in the lab.** The Jamf webhook receiver, read-only Jamf API posture checks and
  EFB iPad rules exist, but they have only been tested against a stand-in Jamf server, not a real Jamf. See
  [Jamf EFB iPads](16-jamf-ipad-efb.md).
- **No EDR and no mobile threat defence yet.**
- **Threat intelligence** uses free abuse.ch lists; VirusTotal and AbuseIPDB only if keys are set.

## AI

- Claude can **decline** security content. AegisIQ retries on the fallback model; if it still declines, a person
  gets the case. Frequent declines on legitimate work should be raised with Anthropic (Cyber Verification
  Program).
- Agents read attacker-controlled logs. They have no dangerous tools, but a prompt injection could still
  produce a misleading summary. Spot checks and human approval are the safety net.
- The spending cap is an **estimate** from token counts and list prices, not the real bill.
- **When the cap is used up, new alerts wait in Wazuh** until 00:00 UTC (7 PM in Toronto in winter), whatever their
  level. Only the alert being triaged at that moment becomes an "Untriaged" case.

## Small rough edges

- With `AEGIS_EXECUTIVE_VIEW=0`, the case page switch still shows an "Executive summary" side that reloads the
  analyst page.
- `AEGIS_PRODUCT_NAME` renames the console, but the iPad detection rules still say "AegisIQ:" in their alert titles,
  and simulated iPad events name the "AegisIQ iPad simulator".
- `docs/azure-lab.md` describes the nightly shutdown as the default.

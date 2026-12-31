# 7. Logins and user management

[Wiki home](README.md) · Previous: [Live lab](06-azure-live-lab.md) · Next: [Executive view](08-executive-view.md)

## How logins work

There are no user accounts in the database. Logins come from one setting, `AEGIS_ANALYSTS`, a comma-separated
list of `name:password` pairs. Everyone who can sign in is an **analyst**: they can read every case and approve
or reject actions.

### Signing in and out

- In a browser, people sign in on the console's own **sign-in page** (`/login`). That sets a signed session
  cookie.
- **Idle sign-out (5 minutes).** A browser session ends after 5 minutes without activity. The server enforces
  it: the cookie records the time of the last request, and the server refuses it once 5 minutes have passed,
  whatever the browser does (the browser also drops the cookie after 5 minutes). One minute before, the page
  shows **"Are you still there?"** with a countdown, **Stay signed in** and **Sign out now**. Clicking, typing,
  scrolling or moving the mouse on a console page counts as activity; leaving a tab open does not. When time
  runs out, the page goes to the sign-in form with "you were signed out after 5 minutes without activity", and
  signing in again returns to the same page. Several open tabs share one clock.
- Even a session in constant use ends after 12 hours.
- Setting: `AEGIS_IDLE_MINUTES` (default `5`; `0` switches idle sign-out off, which we don't do on the lab or
  the demo site). It applies to the live lab, the demo website and local runs alike.
- Tip for demos: the iPad scenario and test attack take about 4 minutes. If you sit and wait, the warning will
  appear; press **Stay signed in**.
- The orange **Sign out** button at the top right, beside the username, ends the session at once and goes back
  to the sign-in page. Use it on shared computers and after demos. A copy of a signed-out cookie is refused too
  (until the console restarts, after which the 5-minute idle limit still applies).
- Changing or removing any login (for example with `deploy-lab.sh add` or `remove`) signs everyone out, because
  the session key is made from the list of logins.
- Scripts and the JSON API (for example `curl -u name:password .../api/cases`) can still use HTTP Basic.
  Browsers can't: the browser's Basic pop-up has no way to sign out.

Generated passwords are 14 random characters without look-alike characters (no I, l, O, 0 or 1), so they are
easy to read out or type.

**Never put a password in this wiki, a commit, an issue or a chat that others can see.** To see the current
passwords, use the `logins` commands below.

## Where each environment keeps its logins

| Environment | Where `AEGIS_ANALYSTS` lives | Add | Remove | Show |
|---|---|---|---|---|
| Your computer | your `.env` file | edit `.env` | edit `.env` | read `.env` |
| Demo website | Azure App Service app setting | `deploy-demo.sh NAME` | `deploy-demo.sh --remove NAME` | `deploy-demo.sh --show-logins` |
| Live lab | `/opt/aegis/.env` on the VM | `deploy-lab.sh add NAME` | `deploy-lab.sh remove NAME` | `deploy-lab.sh logins` |

Running `add` for an existing name gives that person a **new password**. Adding or removing a lab login
restarts the console and worker (a few seconds of downtime). Names may use letters, digits, dot, dash and
underscore.

On the live lab, the same `add`, `remove` and `logins` work from the Azure portal's Run command, for example
`bash /opt/aegis/deploy/azure/lab-server.sh add jane.doe`.

## Special roles

- **View only.** Names in `AEGIS_VIEWERS` can open every page, case, report and the audit log, but can't
  approve or decline actions, change cases, add notes, start agents, hunts, rules or reports, or press any lab
  button. The server refuses those requests (403) whatever the page shows, and `ResponseExecutor` doesn't
  count viewers as analysts. `AEGIS_VIEWERS_RUN_SCENARIOS=1` lets viewers press Run attack and Run iPad
  scenario (off on the lab). Make new prospect logins view-only:
  `deploy/azure/deploy-lab.sh add NAME`, then `deploy/azure/deploy-lab.sh viewonly add NAME`.
  `viewonly remove NAME` gives full access back, `viewonly list` shows them, and `logins` marks them.
- **Lab admin.** Only names in `AEGIS_LAB_ADMINS` can press **Reset lab**.
- **Agents are not analysts.** Agent identities start with `agent:`, and `ResponseExecutor` refuses any
  approval that does not come from a name in `AEGIS_ANALYSTS`.

## Remember

Full-access logins can approve actions on the live lab (actions only touch web-01). Keep prospects view-only,
give logins only to people you are demoing to, and remove them afterwards.

Declining an action needs a written reason, and closing a case needs a resolution (what was done and how it
was verified). Both end up in the audit log.

Real customers will need single sign-on (SSO) and finer roles (executive viewer, customer reviewer, analyst,
approver, administrator, lab operator). See
[Known limitations](11-known-limitations.md).

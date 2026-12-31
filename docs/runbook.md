# Analyst runbook

## Daily

1. **Approvals** (`/approvals`). Read the rationale and evidence, open the case if unsure, then approve or
   reject with a note. Approving runs the action immediately through Wazuh active response.
2. **New cases** (`/cases?status=open`). Assign yourself, read the triage and investigation findings, and ask
   the investigation agent follow-up questions from the case page.
3. **Spot checks** (`/alerts?spotcheck=1`). For each auto-closed alert in the sample, agree or reopen it.
   Reopening creates a case and lowers the agreement metric, which is the signal to tune triage.
4. **Hunts** (`/hunts`). Review overnight hunt results; anything suspicious already has a case.

## Weekly

- Draft the report (`/reports`), check the numbers against the console, edit if needed, sign it off.
- Review detection drafts (`/detections`). Promote good ones with `aegis detections promote <dir>`, commit on a
  branch and open a pull request. CI checks the rule and runs its tests in a real Wazuh manager.
- Run `aegis eval` after any change to prompts, models or thresholds. `unsafe_autoclose` must stay at 0.

## Response actions and how to undo them

| Action | Effect | Undo |
|---|---|---|
| `block_ip` | Drops traffic to and from the IP on the listed endpoints (Linux chain `AEGIS-BLOCK`, Windows rules `AEGIS-BLOCK-*`) | `unblock_ip` |
| `isolate_host` | Drops all traffic except loopback and the Wazuh manager (Linux chain `AEGIS-ISOLATE`; Windows rules `AEGIS-ISOLATE-*` plus default-deny) | `release_host` |
| `disable_account` | Locks and expires a local account and ends its sessions (Windows: disables the local user) | `enable_account` |

**Undo** on a completed action adds the reverse action to the approval queue, and a person approves it. The Windows
script saves the firewall settings before isolating and puts back exactly those. Isolation also closes existing
openings such as Remote Desktop. If a Windows computer can't be reached, release it at the computer, with the sensor's own tool.

A successful action writes a line that Wazuh turns into alert 100103 (level 3), the computer's own confirmation.

Logs of every action on the endpoint: `/var/ossec/logs/active-responses.log` (Linux) and
`C:\Program Files (x86)\ossec-agent\active-response\active-responses.log` (Windows).

## When an agent fails

If an agent errors or the model declines, the alert becomes a case marked "Untriaged" and the error is in the
case timeline and the audit log. Handle it manually. Repeated refusals on normal SOC work should be reported
(see docs/architecture.md).

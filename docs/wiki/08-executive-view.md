# 8. Executive view

[Wiki home](README.md) · Previous: [Logins](07-user-management.md) · Next: [Making changes](09-making-changes.md)

## What it is

Case pages open in a plain-English **executive view** by default, written for executives,
prospects and managers rather than security analysts. It tells the case as a short story: what happened, how
serious it is, what AegisIQ did, and what is waiting for a person's decision, without rule ids or log lines.

The original technical page (the **analyst view**) is unchanged and always available.

A switch at the top right of both views, **Executive summary | Technical details**, moves between them.

Since 2026-12-20 the executive view opens with a **decision box**: current status,
decision owner (the case assignee, or the SOC on-call analyst), business impact (from the riskiest proposed
action) and the next step, plus the resolution once a case is closed. The summary is folded after two
sentences, event times leave out seconds, and the progress strip runs Detected, Triaged, Investigated,
Response planned, Decided by a person, Contained, Verified and closed. Decision buttons say **Approve and
run** (first, the default) and **Decline** on every page, with a line saying what each does; Decline asks for
a reason. iPad (EFB) cases show a hypothetical response walkthrough (`_efb_walkthrough.html`).

## How it works

| Piece | File |
|---|---|
| Which view to show | `aegis/web.py`, route `/cases/{case_id}`: `?view=analyst` or `AEGIS_EXECUTIVE_VIEW=0` gives the analyst page |
| Executive page | `aegis/templates/case_exec.html` |
| Analyst page | `aegis/templates/case.html` |
| The switch | `aegis/templates/_viewswitch.html` |
| Decision buttons, shared by every page | `aegis/templates/_decide.html` |
| Plain-English wording (statuses, action names, impact, next step, "3 hours ago") | `aegis/executive.py` |
| Tests | `tests/test_executive.py` |

The executive view uses only data already in the case. It does not call Claude, so it costs nothing extra.

## Turning it off or going back

- **One page:** add `?view=analyst` to a case address, or click **Technical details**.
- **Whole site:** set `AEGIS_EXECUTIVE_VIEW=0` in that environment's settings and restart the console. Case
  pages then open in the analyst view. The executive view is then off entirely: the switch is still drawn,
  but its **Executive summary** side just reloads the analyst page. (Small known gap; hide the switch in
  `case.html` when the flag is off if this matters.)
- **The code before this feature:** branch `claude/before-executive-view` (commit `cc95a44`) holds the repo
  as it was just before the executive view was added. Use it to compare, not to deploy: it lacks later fixes.

## Changing the wording

Most labels are dictionaries at the top of `aegis/executive.py` (`STATUS_WORDS`, `ACTION_WORDS`,
`IMPACT_WORDS`). Change them there, run `pytest -q tests/test_executive.py`, and check a case page in the
browser. If you add a new response action, add its plain-English wording to `ACTION_WORDS` too.

# 9. Making changes (developer workflow)

[Wiki home](README.md) · Previous: [Executive view](08-executive-view.md) · Next: [Known limitations](11-known-limitations.md)

## The everyday loop

1. **Pull the latest code** and make a branch: `git pull`, then `git checkout -b my-change`.
2. **Change the code.** Keep the [safety rules](02-architecture.md#the-safety-rules-do-not-break-these).
3. **Check it:** `ruff check .` and `pytest -q`. If you touched detection rules, also
   `aegis detections validate`.
4. **If you changed prompts, the model, or triage thresholds**, run `aegis eval`. The number
   `unsafe_autoclose` **must be 0**: it counts alerts the AI would have closed on its own although a person
   should have seen them. `aegis eval` uses Claude credit.
5. **Update the docs**, including the right page of this wiki.
6. **Push and open a pull request** to `main`. CI runs lint, tests, static rule checks, and the rule tests in
   a real Wazuh manager. A person reviews and merges.
7. **Deploy** if needed: the lab with `./deploy/azure/deploy-lab.sh update` (the demo site with
   `./deploy/azure/deploy-demo.sh`). Both deploy only **committed** code (`git archive HEAD`), from the
   branch you have checked out.

Claude sessions that work on this repo follow [CLAUDE.md](../../CLAUDE.md). Their branches are named
`claude/...`.

## Recipes

### Add a setting

1. Add a field to `Settings` in `aegis/config.py` and read it in `Settings.from_env` with a safe default.
2. Add it, with a one-line comment, to `.env.example`.
3. If the hosted environments need it, set it in `deploy/azure/deploy-demo.sh` (app settings) or the lab's
   `.env` written by `deploy/azure/deploy-lab.sh`.

### Add a tool for the agents

1. Add a method to `Toolkit` in `aegis/tools.py` that returns a `Tool(name, description, schema, handler)`.
   Describe it clearly; the model chooses tools from the description.
2. **It must be read-only**, or write only to the case store. A tool must never change an endpoint.
3. Add it to the tool list of the agents that need it (for example `read_tools()` or an agent's `run`).
4. Make `DemoWazuh` in `aegis/wazuh.py` answer it too, so tests and the demo work without Wazuh.
5. Add a test with the scripted client (`tests/conftest.py`).

### Add a response action

1. Add an `ActionSpec` to `ACTION_CATALOG` in `aegis/response.py`: description, risk, a `validate` function
   that refuses dangerous targets, the script arguments, which endpoints it runs on, and its `undo` action.
   Add the undo action too.
2. Implement it in the endpoint script in `deploy/wazuh/active-response/` (`aegis-response`, for Linux), and in the
   AegisIQ Sensor, which is kept outside this repository, for Windows. It must be reversible.
3. Add plain-English wording to `ACTION_WORDS` in `aegis/executive.py`.
4. Add it to the actions table in [../runbook.md](../runbook.md).
5. Test it on the lab's web-01, never on a real computer first.

The action still goes through the approval queue. Do not add any path that runs it without a person.

### Add a detection rule

1. Pick a free id from 100100 to 109999 (look in `detections/rules/`).
2. Add `detections/rules/<id>-<slug>.xml` and `detections/tests/<id>-<slug>.json` with log lines that must and
   must not match. Include MITRE technique ids.
3. Or ask the detection agent: `aegis detections draft "..."`, review the draft in `detections/drafts/`, then
   `aegis detections promote <dir>`.
4. Run `aegis detections validate`, and `aegis detections deploy-test` against a lab Wazuh if you have one.
   CI runs the live test on every pull request.

### Change an agent's prompt or behaviour

Prompts are the `SYSTEM` string at the top of each file in `aegis/agents/`; shared wording is `SOC_CONTEXT` in
`agents/common.py`. Each agent ends by calling a strict "finish" tool whose schema defines its output. If you
change the schema, update whatever reads the result (`soc.py`, `web.py`, templates). Run `pytest -q` and
`aegis eval`.

### Add a database column

There are no migrations: tables are created with `CREATE TABLE IF NOT EXISTS`, which does not change an
existing table. An existing database (the live lab) needs an `ALTER TABLE ... ADD COLUMN` run once at
start-up in `Store.__init__`, guarded so it only runs when the column is missing. The showcase seed
(`aegis/showcase_seed.sql`) may need the column too.

### Add a console page

Add a route in `aegis/web.py` (protect it with `Depends(analyst)`, and POST routes with
`Depends(same_origin)`), a template in `aegis/templates/` that extends `base.html`, and a link in `base.html`.
If the page starts an agent run, call `agents_off(request, user)` first, as the existing routes do, so the
showcase site stays free. Add a test in `tests/test_web.py`.

## Things not to do

- Don't let any agent tool or console route run a response action without an analyst's approval.
- Don't commit `.env`, API keys, passwords or customer data. `.env` is in `.gitignore`.
- Don't run attack tests on a shared lab without asking its owner (they cost Claude credit).
- Don't `reset` a shared lab without asking its owner.

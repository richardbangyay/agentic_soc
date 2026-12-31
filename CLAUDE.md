# Notes for Claude sessions working in this repository

- Python 3.11+, `pip install -e '.[dev]'`, then `ruff check .` and `pytest -q`. Tests use a scripted model
  client (`tests/conftest.py`) and `DemoWazuh`; they never call the Claude API or a real Wazuh.
- Hard rule: no agent tool may change an endpoint. Response actions are proposed into the `actions` table and
  only `aegis/response.py:ResponseExecutor.execute` runs them, after a configured analyst approves. Keep it so.
- Model: `claude-opus-5-5` via `client.beta.messages.create` with adaptive thinking, `output_config.effort`,
  strict finish tools, and `fallbacks: "default"` (beta `server-side-fallback-2026-07-01`). Forced
  `tool_choice` is not supported on this model; agents are told to call their finish tool and are nudged.
- Detection rules: ids 100100-109999, one file per rule group in `detections/rules/` with a matching
  `detections/tests/*.json`. `aegis detections validate` must pass; `deploy-test` runs them in a lab manager.
- After changing prompts, models or triage thresholds, run `aegis eval`; `unsafe_autoclose` must be 0.

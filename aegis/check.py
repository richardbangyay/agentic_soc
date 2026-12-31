"""`aegis check`: find out, step by step, whether this machine can use the Claude API the way the agents do."""

from __future__ import annotations

from typing import Any

import anthropic

from .config import Settings
from .llm import AgentRunner, Tool, api_error_text, hint_for
from .store import Store

PROBE_TOOL = Tool(
    "submit_answer", "Record the answer.",
    {"type": "object", "properties": {"answer": {"type": "string"}}, "required": ["answer"],
     "additionalProperties": False},
    strict=True,
)


def _step(title: str, fn: Any) -> tuple[bool, str]:
    try:
        detail = fn()
        print(f"  OK    {title}{': ' + detail if detail else ''}")
        return True, ""
    except anthropic.APIError as e:
        text = api_error_text(e)
        print(f"  FAIL  {title}\n        {text}")
        hint = hint_for(text)
        if hint:
            print(f"        What to do: {hint}")
        return False, text
    except Exception as e:  # noqa: BLE001 - report anything, this is a diagnostic
        print(f"  FAIL  {title}\n        {type(e).__name__}: {e}")
        return False, str(e)


def run_check(settings: Settings, client: Any | None = None) -> bool:
    print(f"Checking Claude API access for model {settings.model}\n")
    try:
        client = client or anthropic.Anthropic()
    except Exception as e:  # noqa: BLE001
        print(f"  FAIL  No Claude credentials found: {e}\n        What to do: run `ant auth login`, "
              "or set ANTHROPIC_API_KEY.")
        return False

    def basic() -> str:
        r = client.messages.create(model=settings.model, max_tokens=64,
                                   messages=[{"role": "user", "content": "Reply with the single word OK."}])
        return "".join(b.text for b in r.content if getattr(b, "type", "") == "text").strip()[:40]

    ok, _ = _step("1. Sign-in, credit and model access (simple request)", basic)
    if not ok:
        return False

    runner = AgentRunner(settings, Store(":memory:"), client)

    def agent_shape(use_fallbacks: bool) -> Any:
        def call() -> str:
            settings.use_fallbacks = use_fallbacks
            params = runner.request_params(
                system="You are a test. Call submit_answer with answer 'ready'.", tools=[PROBE_TOOL],
                messages=[{"role": "user", "content": "Go."}], effort="low")
            r = client.beta.messages.create(**params)
            return f"stop_reason={r.stop_reason}"
        return call

    want_fallbacks = settings.use_fallbacks
    label = "with refusal fallbacks" if want_fallbacks else "without refusal fallbacks"
    ok, text = _step(f"2. Agent request shape (thinking, effort, strict tools, {label})", agent_shape(want_fallbacks))
    if not ok and want_fallbacks:
        ok2, _ = _step("3. Same request without refusal fallbacks", agent_shape(False))
        if ok2:
            print("\n  The fallback option is what fails for your account. Add AEGIS_FALLBACKS=0 to .env "
                  "and run `aegis check` again.")
        return False
    if ok:
        print("\nAll good. Run `rm -f aegis.db && aegis demo`.")
    return ok

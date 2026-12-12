"""Gemini CLI BeforeTool hook for Cerbere's shared decision bridge.

Reads one Gemini hook JSON object from stdin and emits JSON only on stdout.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class GeminiEvent:
    tool_name: str
    arguments: dict[str, Any]
    event_name: str = "BeforeTool"
    session_id: str | None = None
    event_kind: str = "tool.pre"
    metadata: dict[str, Any] | None = None


def authorize(payload: dict[str, Any]) -> tuple[bool, str]:
    if not isinstance(payload, dict):
        return False, "Invalid Gemini hook payload"
    name = payload.get("tool_name")
    args = payload.get("tool_input", {})
    if not isinstance(name, str) or not name.strip() or not isinstance(args, dict):
        return False, "Gemini BeforeTool payload is missing tool_name/tool_input"
    event = GeminiEvent(
        name.strip(),
        args,
        session_id=payload.get("session_id"),
        metadata={"host_event_name": "BeforeTool"},
    )
    try:
        from agentguard.integrations.decision_bridge import authorize_native_event

        authorize_native_event(
            event, integration_id="gemini-cli", default_agent_id="gemini-cli"
        )
        return True, "Allowed by Cerbere"
    except Exception as exc:
        return (
            False,
            f"Cerbere denied or could not verify this action: {type(exc).__name__}",
        )


def main() -> int:
    try:
        payload = json.load(sys.stdin)
        allowed, reason = authorize(payload)
        print(
            json.dumps(
                {
                    "decision": "allow" if allowed else "deny",
                    "reason": "" if allowed else reason,
                }
            )
        )
        return 0
    except Exception as exc:
        print(
            json.dumps(
                {
                    "decision": "deny",
                    "reason": f"Cerbere hook failed closed: {type(exc).__name__}",
                }
            )
        )
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

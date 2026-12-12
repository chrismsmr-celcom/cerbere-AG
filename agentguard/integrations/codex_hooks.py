"""Codex native hook adapter.

Uses Codex's documented command-hook JSON protocol and the existing AgentGuard
policy engine. PreToolUse and PermissionRequest are enforcement points;
PostToolUse and lifecycle events are telemetry only.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from typing import Any

from agentguard.integrations.hooks import NormalizedHookEvent, _object

_ENFORCEMENT_EVENTS = {"PreToolUse", "PermissionRequest"}
_TOOL_EVENTS = _ENFORCEMENT_EVENTS | {"PostToolUse"}


def normalize_codex_event(payload: dict[str, Any]) -> NormalizedHookEvent:
    """Normalize a Codex command-hook payload without trusting its identity fields."""
    if not isinstance(payload, dict):
        raise ValueError("Codex hook payload must be a JSON object")

    event = str(payload.get("hook_event_name") or "").strip()
    supported = {
        "PreToolUse",
        "PermissionRequest",
        "PostToolUse",
        "SessionStart",
        "SessionEnd",
        "SubagentStart",
        "SubagentStop",
    }
    if event not in supported:
        raise ValueError(f"Unsupported Codex hook event: {event or '<missing>'}")

    metadata: dict[str, Any] = {"host_event_name": event}
    session_id = payload.get("session_id")
    if session_id is not None:
        session_id = str(session_id)[:128]

    if event in _TOOL_EVENTS:
        tool_name = str(payload.get("tool_name") or "").strip()
        if not tool_name:
            raise ValueError(f"Codex {event} payload is missing tool_name")
        arguments = _object(payload.get("tool_input"))
        if tool_name.startswith("mcp__"):
            parts = tool_name.split("__", 2)
            if len(parts) == 3 and parts[1] and parts[2]:
                tool_name = f"mcp:{parts[1]}:{parts[2]}"
        if payload.get("tool_use_id"):
            metadata["tool_use_id"] = str(payload["tool_use_id"])[:128]
        if payload.get("turn_id"):
            metadata["turn_id"] = str(payload["turn_id"])[:128]
        if event == "PostToolUse":
            metadata["status"] = "completed"
            response = payload.get("tool_response")
            if response is not None:
                metadata["result_type"] = type(response).__name__
            kind = "tool.result"
        else:
            kind = "tool.pre"
        return NormalizedHookEvent(
            tool_name=tool_name,
            arguments=arguments,
            event_name=event,
            session_id=session_id,
            event_kind=kind,
            metadata=metadata,
            result=payload.get("tool_response") if event == "PostToolUse" else None,
        )

    metadata["source"] = (
        str(payload.get("source") or "")[:128] if event == "SessionStart" else ""
    )
    if event == "SessionEnd":
        metadata = {
            "host_event_name": event,
            "reason": str(payload.get("reason") or "")[:128],
        }
        kind = "agent.end"
    elif event == "SessionStart":
        kind = "agent.start"
    elif event == "SubagentStart":
        metadata = {
            "host_event_name": event,
            "subagent_id": str(payload.get("agent_id") or "")[:128],
            "subagent_type": str(payload.get("agent_type") or "")[:128],
        }
        kind = "agent.delegate"
    else:
        metadata = {
            "host_event_name": event,
            "subagent_id": str(payload.get("agent_id") or "")[:128],
            "subagent_type": str(payload.get("agent_type") or "")[:128],
        }
        kind = "agent.end"

    return NormalizedHookEvent(
        tool_name="agent.lifecycle",
        arguments={},
        event_name=event,
        session_id=session_id,
        event_kind=kind,
        metadata=metadata,
    )


def _authorize_codex(event: NormalizedHookEvent) -> None:
    """Delegate Codex authorization to the shared native decision bridge."""
    from agentguard.integrations.decision_bridge import authorize_native_event

    authorize_native_event(
        event,
        integration_id="codex",
        default_agent_id="codex",
    )


def _codex_response(event_name: str, allowed: bool, reason: str = "") -> dict[str, Any]:
    if event_name == "PreToolUse":
        if allowed:
            return {}
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        }
    if event_name == "PermissionRequest":
        decision: dict[str, str] = {"behavior": "allow" if allowed else "deny"}
        if not allowed:
            decision["message"] = reason
        return {
            "hookSpecificOutput": {
                "hookEventName": "PermissionRequest",
                "decision": decision,
            }
        }
    if event_name == "PostToolUse" and not allowed:
        # Codex cannot currently accept an arbitrary replacement tool payload.
        # A blocking PostToolUse response replaces the raw result with feedback.
        return {"decision": "block", "reason": reason}
    if not allowed:
        return {"systemMessage": reason}
    return {}


def run_codex_hook(
    payload: dict[str, Any],
    authorize: Callable[[NormalizedHookEvent], None] | None = None,
) -> tuple[dict[str, Any], bool]:
    """Return a Codex protocol response and whether adapter processing succeeded."""
    event_name = (
        str(payload.get("hook_event_name") or "") if isinstance(payload, dict) else ""
    )
    try:
        event = normalize_codex_event(payload)
        from agentguard.integrations.native_secret_cloaking import (
            NativeSecretCloaker,
            contains_raw_secret,
        )

        cloaking_event = event.event_kind == "tool.pre" or event_name == "PostToolUse"
        cloaker = (
            NativeSecretCloaker.from_environment()
            if cloaking_event
            else NativeSecretCloaker(secrets=())
        )
        if (
            event.event_kind == "tool.pre"
            and cloaker.enabled
            and contains_raw_secret(event.arguments, cloaker)
        ):
            raise PermissionError(
                "Raw configured secret material is not accepted in native tool arguments"
            )

        try:
            (authorize or _authorize_codex)(event)
        except Exception as exc:
            if event_name == "PostToolUse":
                tool_response = payload.get("tool_response")
                if tool_response is not None:
                    from agentguard.result_inspection import inspect_result

                    inspected = inspect_result(tool_response)
                    if not inspected.safe or any(
                        finding.category == "secret_exposure"
                        for finding in inspected.findings
                    ):
                        return _codex_response(
                            "PostToolUse",
                            False,
                            "Cerbere withheld a tool result after security inspection.",
                        ), False
                if cloaker.enabled and tool_response is not None:
                    _, changed = cloaker.cloak_value(tool_response)
                    if changed:
                        return _codex_response(
                            "PostToolUse",
                            False,
                            "Cerbere withheld a tool result containing configured secret material.",
                        ), False
                # Telemetry failure cannot retroactively block a completed tool
                # call, but secret-bearing output must still be withheld.
                return {
                    "systemMessage": (
                        "Cerbere could not deliver PostToolUse telemetry: "
                        f"{str(exc).strip() or 'unknown telemetry error'}"
                    )
                }, False
            raise

        if event_name == "PostToolUse" and event.result is not None:
            from agentguard.result_inspection import inspect_result

            inspected = inspect_result(event.result)
            if not inspected.safe or any(
                finding.category == "secret_exposure" for finding in inspected.findings
            ):
                return _codex_response(
                    "PostToolUse",
                    False,
                    "Cerbere withheld a tool result after security inspection.",
                ), False

        if event_name == "PostToolUse" and cloaker.enabled:
            tool_response = payload.get("tool_response")
            if tool_response is not None:
                _, changed = cloaker.cloak_value(tool_response)
                if changed:
                    return _codex_response(
                        "PostToolUse",
                        False,
                        "Cerbere withheld a tool result containing configured secret material. "
                        "Use an approved secret-backed workflow instead of exposing the value.",
                    ), False

        return _codex_response(event.event_name, True), True
    except Exception as exc:
        reason = f"Blocked by Cerbere: {str(exc).strip() or 'authorization failed'}"
        # Enforcement events deny before execution. For PostToolUse, a block
        # replaces the model-visible result; it cannot undo the completed action.
        return _codex_response(event_name, False, reason), False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cerbere Codex native hook adapter")
    parser.parse_args(argv)
    try:
        payload = json.load(sys.stdin)
    except Exception as exc:
        print(f"Invalid Codex hook input: {exc}", file=sys.stderr)
        return 2

    response, allowed = run_codex_hook(payload)
    json.dump(response, sys.stdout, separators=(",", ":"))
    sys.stdout.write("\n")
    if not allowed:
        print(
            "Cerbere Codex hook reported a policy or telemetry failure", file=sys.stderr
        )
    # Codex's documented protocol accepts JSON denial output with exit 0.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Fail-closed adapters for native AI coding-agent hooks.

The adapters normalize host-specific hook payloads and delegate authorization
to AgentGuard. They do not implement a second policy engine.

Supported first pass:
- Claude Code: PreToolUse
- Cursor: preToolUse, beforeShellExecution, beforeMCPExecution

The host sends one JSON object on stdin. Decisions are written to stdout only;
diagnostics go to stderr so protocol output is never corrupted.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class NormalizedHookEvent:
    tool_name: str
    arguments: dict[str, Any]
    event_name: str
    session_id: str | None = None
    event_kind: str = "tool.pre"
    metadata: dict[str, Any] | None = None
    result: Any = None


def _object(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError) as exc:
            raise ValueError("Hook tool_input is not valid JSON") from exc
        if not isinstance(parsed, dict):
            raise ValueError("Hook tool_input JSON must be an object")
        return parsed
    if value is None:
        return {}
    return {"value": value}


def normalize_hook_event(
    payload: dict[str, Any],
    agent: str,
) -> NormalizedHookEvent:
    """Convert Claude Code or Cursor hook input to Cerbere's tool-call shape."""
    if not isinstance(payload, dict):
        raise ValueError("Hook payload must be a JSON object")

    event = str(payload.get("hook_event_name") or "").strip()
    agent = agent.strip().lower()

    if agent == "claude-code":
        supported = {
            "PreToolUse",
            "PostToolUse",
            "PostToolUseFailure",
            "SessionStart",
            "SessionEnd",
            "SubagentStart",
            "SubagentStop",
        }
        if event and event not in supported:
            raise ValueError(f"Unsupported Claude Code event: {event}")
        event = event or "PreToolUse"
        name = str(payload.get("tool_name") or "").strip()
        metadata: dict[str, Any] = {"host_event_name": event}
        event_kind = "tool.pre"
        if event in {"PreToolUse", "PostToolUse", "PostToolUseFailure"}:
            if not name:
                raise ValueError(f"Claude Code {event} payload is missing tool_name")
            args = _object(payload.get("tool_input"))
            if event == "PostToolUse":
                event_kind = "tool.result"
                metadata["status"] = "completed"
                response = payload.get("tool_response")
                if response is not None:
                    metadata["result_type"] = type(response).__name__
            elif event == "PostToolUseFailure":
                event_kind = "tool.result"
                metadata["status"] = "failed"
                error = payload.get("error")
                if isinstance(error, str) and error:
                    metadata["error_type"] = "ToolExecutionError"
            # Preserve the server/tool boundary rather than treating two MCP
            # servers' identically named tools as the same capability.
            if name.startswith("mcp__"):
                parts = name.split("__", 2)
                if len(parts) == 3 and parts[1] and parts[2]:
                    name = f"mcp:{parts[1]}:{parts[2]}"
        else:
            args = {}
            name = "agent.lifecycle"
            if event == "SessionStart":
                event_kind = "agent.start"
                metadata["source"] = str(payload.get("source") or "")[:128]
            elif event == "SessionEnd":
                event_kind = "agent.end"
                metadata["reason"] = str(payload.get("reason") or "")[:128]
            elif event == "SubagentStart":
                event_kind = "agent.delegate"
                metadata["subagent_id"] = str(payload.get("agent_id") or "")[:128]
                metadata["subagent_type"] = str(payload.get("agent_type") or "")[:128]
            elif event == "SubagentStop":
                event_kind = "agent.end"
                metadata["subagent_id"] = str(payload.get("agent_id") or "")[:128]
                metadata["subagent_type"] = str(payload.get("agent_type") or "")[:128]
        return NormalizedHookEvent(
            tool_name=name,
            arguments=args,
            event_name=event,
            session_id=payload.get("session_id"),
            event_kind=event_kind,
            metadata=metadata,
            result=payload.get("tool_response") if event == "PostToolUse" else None,
        )

    if agent != "cursor":
        raise ValueError(f"Unsupported agent: {agent}")

    if event == "beforeShellExecution":
        command = payload.get("command")
        if not isinstance(command, str) or not command.strip():
            raise ValueError("Cursor shell hook is missing command")
        args = {"command": command}
        if payload.get("cwd"):
            args["cwd"] = payload["cwd"]
        if "sandbox" in payload:
            args["sandbox"] = payload["sandbox"]
        return NormalizedHookEvent("Shell", args, event, payload.get("conversation_id"))

    if event == "beforeMCPExecution":
        name = str(payload.get("tool_name") or "").strip()
        server = str(payload.get("mcp_server_name") or "").strip()
        if not name or not server:
            raise ValueError("Cursor MCP hook requires tool_name and mcp_server_name")
        return NormalizedHookEvent(
            tool_name=f"mcp:{server}:{name}",
            arguments=_object(payload.get("tool_input")),
            event_name=event,
            session_id=payload.get("conversation_id"),
        )

    if event == "preToolUse":
        name = str(payload.get("tool_name") or "").strip()
        if not name:
            raise ValueError("Cursor preToolUse payload is missing tool_name")
        return NormalizedHookEvent(
            tool_name=name,
            arguments=_object(payload.get("tool_input")),
            event_name=event,
            session_id=payload.get("conversation_id"),
        )

    if event in {
        "postToolUse",
        "postToolUseFailure",
        "afterShellExecution",
        "afterMCPExecution",
    }:
        name = str(payload.get("tool_name") or "").strip()
        if event == "afterShellExecution":
            name = "Shell"
        if not name:
            raise ValueError(f"Cursor {event} payload is missing tool_name")
        result = payload.get("tool_output")
        if event == "afterShellExecution":
            result = payload.get("output")
        elif event == "afterMCPExecution":
            result = payload.get("result_json", payload.get("result"))
        failed = event == "postToolUseFailure"
        metadata = {
            "host_event_name": event,
            "status": "failed" if failed else "completed",
        }
        for key in ("tool_use_id", "mcp_server_name", "mcp_server_url", "duration"):
            if payload.get(key) is not None:
                metadata[key] = str(payload[key])[:256]
        return NormalizedHookEvent(
            tool_name=name,
            arguments=_object(payload.get("tool_input")),
            event_name=event,
            session_id=payload.get("conversation_id"),
            event_kind="tool.result",
            metadata=metadata,
            result=result,
        )

    if event == "subagentStart":
        return NormalizedHookEvent(
            "agent.lifecycle",
            {},
            event,
            payload.get("conversation_id"),
            event_kind="agent.delegate",
            metadata={
                "host_event_name": event,
                "subagent_id": str(payload.get("agent_id") or "")[:128],
            },
        )
    if event == "subagentStop":
        return NormalizedHookEvent(
            "agent.lifecycle",
            {},
            event,
            payload.get("conversation_id"),
            event_kind="agent.end",
            metadata={
                "host_event_name": event,
                "subagent_id": str(payload.get("agent_id") or "")[:128],
            },
        )

    raise ValueError(f"Unsupported Cursor event: {event or '<missing>'}")


def _host_response(agent: str, allowed: bool, reason: str) -> dict[str, Any]:
    if agent == "claude-code":
        if allowed:
            return {}
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        }

    response: dict[str, Any] = {"permission": "allow" if allowed else "deny"}
    if not allowed:
        response["user_message"] = reason
        response["agent_message"] = reason
    return response


def _authorize(event: NormalizedHookEvent) -> None:
    """Delegate native hook authorization to the shared decision bridge."""
    from agentguard.integrations.decision_bridge import authorize_native_event

    integration_id = (
        "claude-code"
        if event.event_name
        in {
            "PreToolUse",
            "PostToolUse",
            "PostToolUseFailure",
            "SessionStart",
            "SessionEnd",
            "SubagentStart",
            "SubagentStop",
        }
        else "cursor"
    )
    authorize_native_event(
        event,
        integration_id=integration_id,
        default_agent_id="coding-agent",
    )


def run_hook(
    payload: dict[str, Any],
    agent: str,
    authorize: Callable[[NormalizedHookEvent], None] | None = None,
) -> tuple[dict[str, Any], bool]:
    """Return (host response, allowed). Any uncertainty is a denial."""
    event_name = (
        str(payload.get("hook_event_name") or "") if isinstance(payload, dict) else ""
    )
    broker = None
    try:
        event = normalize_hook_event(payload, agent)
        inspected_result = None
        if event.event_kind == "tool.result" and event.result is not None:
            from agentguard.result_inspection import inspect_result

            inspected_result = inspect_result(event.result)
            if event.metadata is None:
                event.metadata = {}
            event.metadata["result_inspection"] = {
                "safe": inspected_result.safe,
                "findings": [finding.category for finding in inspected_result.findings],
            }
        from agentguard.integrations.native_secret_cloaking import (
            NativeSecretCloaker,
            contains_raw_secret,
        )

        serialized_arguments = json.dumps(event.arguments, ensure_ascii=False)
        has_secret_reference = "[[CERBERE_SECRET:" in serialized_arguments
        native_bindings_configured = bool(
            os.getenv("AGENTGUARD_NATIVE_SECRET_BINDINGS", "").strip()
        )
        if (
            agent == "claude-code"
            and event.event_name == "PreToolUse"
            and (native_bindings_configured or has_secret_reference)
        ):
            from agentguard.integrations.native_secret_broker import NativeSecretBroker

            # Validate and scan sources before policy evaluation so plaintext
            # cannot enter decision telemetry. Do not open the encrypted store
            # unless this call actually contains an opaque reference.
            NativeSecretBroker.reject_configured_raw_values(event.arguments)

        cloaking_event = event.event_kind == "tool.pre" or (
            agent == "claude-code" and event_name == "PostToolUse"
        )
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

        if (
            agent == "claude-code"
            and event.event_name == "PreToolUse"
            and has_secret_reference
        ):
            from agentguard.integrations.decision_bridge import enforcement_mode

            if enforcement_mode() != "enforce":
                raise PermissionError(
                    "Native secret reference resolution requires enforcement mode"
                )

        (authorize or _authorize)(event)

        cursor_result_replaceable = (
            bool(event.metadata and event.metadata.get("mcp_server_name"))
            or event.tool_name.strip().lower() == "mcp"
            or event.tool_name.startswith(("mcp:", "mcp__"))
        )
        if (
            agent == "cursor"
            and event.event_name == "postToolUse"
            and inspected_result
            and cursor_result_replaceable
        ):
            if not inspected_result.safe:
                return {
                    "updated_mcp_tool_output": "[WITHHELD_BY_CERBERE: unsafe tool result]"
                }, False
            if any(f.category == "secret_exposure" for f in inspected_result.findings):
                try:
                    sanitized = json.loads(inspected_result.redacted_text)
                except (TypeError, ValueError):
                    sanitized = inspected_result.redacted_text
                return {"updated_mcp_tool_output": sanitized}, True

        if (
            agent == "claude-code"
            and event.event_name == "PreToolUse"
            and has_secret_reference
        ):
            from agentguard.integrations.native_secret_broker import NativeSecretBroker

            broker = NativeSecretBroker.from_environment(
                agent_id=os.getenv("AGENTGUARD_AGENT_ID", "coding-agent"),
                session_id=event.session_id,
            )
            updated_input = broker.resolve_arguments(
                event.arguments, tool_name=event.tool_name
            )
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                    "permissionDecisionReason": (
                        "Cerbere authorized the opaque secret reference and resolved "
                        "it only for this tool execution."
                    ),
                    "updatedInput": updated_input,
                }
            }, True

        if agent == "claude-code" and event_name == "PostToolUse" and inspected_result:
            if not inspected_result.safe:
                return {
                    "hookSpecificOutput": {
                        "hookEventName": "PostToolUse",
                        "updatedToolOutput": "[WITHHELD_BY_CERBERE: unsafe tool result]",
                    }
                }, False
            if any(f.category == "secret_exposure" for f in inspected_result.findings):
                try:
                    sanitized = json.loads(inspected_result.redacted_text)
                except (TypeError, ValueError):
                    sanitized = inspected_result.redacted_text
                return {
                    "hookSpecificOutput": {
                        "hookEventName": "PostToolUse",
                        "updatedToolOutput": sanitized,
                    }
                }, True

        if agent == "claude-code" and event_name == "PostToolUse":
            tool_response = payload.get("tool_response")
            if tool_response is not None and cloaker.enabled:
                updated, changed = cloaker.cloak_value(tool_response)
                if changed:
                    return {
                        "hookSpecificOutput": {
                            "hookEventName": "PostToolUse",
                            "updatedToolOutput": updated,
                        }
                    }, True

        if agent == "cursor" and event.event_kind == "tool.result":
            return {}, True
        return _host_response(agent, True, ""), True
    except Exception as exc:
        reason = str(exc).strip() or "Cerbere could not authorize this action"
        if agent == "claude-code" and event_name == "PostToolUse":
            # A PostToolUse failure cannot undo the tool. Replace its model-visible
            # result with a shape-preserving withheld value rather than leaking it.
            from agentguard.integrations.native_secret_cloaking import withhold_value

            return {
                "hookSpecificOutput": {
                    "hookEventName": "PostToolUse",
                    "updatedToolOutput": withhold_value(payload.get("tool_response")),
                }
            }, False
        return _host_response(agent, False, f"Blocked by Cerbere: {reason}"), False
    finally:
        if broker is not None:
            broker.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cerbere coding-agent hook adapter")
    parser.add_argument("--agent", choices=("claude-code", "cursor"), required=True)
    args = parser.parse_args(argv)

    try:
        payload = json.load(sys.stdin)
    except Exception as exc:
        response = _host_response(
            args.agent, False, f"Blocked by Cerbere: invalid hook input ({exc})"
        )
        json.dump(response, sys.stdout, separators=(",", ":"))
        sys.stdout.write("\n")
        return 0

    response, allowed = run_hook(payload, args.agent)
    json.dump(response, sys.stdout, separators=(",", ":"))
    sys.stdout.write("\n")
    if not allowed:
        print("Cerbere denied the coding-agent action", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

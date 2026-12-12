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
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


def _redact_hook_result(value: Any) -> Any:
    """Redact common PII and credential patterns before native result telemetry."""
    if isinstance(value, dict):
        return {str(key): _redact_hook_result(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_hook_result(item) for item in value]
    if isinstance(value, str):
        value = re.sub(
            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "[REDACTED_EMAIL]", value
        )
        value = re.sub(r"\b(?:\d[ -]*?){13,19}\b", "[REDACTED_NUMBER]", value)
        value = re.sub(
            r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b",
            "[REDACTED_SECRET]",
            value,
        )
        return value
    return value


@dataclass(frozen=True)
class NormalizedHookEvent:
    tool_name: str
    arguments: dict[str, Any]
    event_name: str
    session_id: str | None = None
    event_kind: str = "tool.pre"
    metadata: dict[str, Any] | None = None
    result_output: Any | None = None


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
                    try:
                        raw_result = json.dumps(
                            response, ensure_ascii=False, default=str
                        )
                    except (TypeError, ValueError):
                        raw_result = str(response)
                    safe_result = _redact_hook_result(response)
                    try:
                        metadata["result_preview"] = json.dumps(
                            safe_result, ensure_ascii=False, default=str
                        )[:8192]
                    except (TypeError, ValueError):
                        metadata["result_preview"] = str(safe_result)[:8192]
                    metadata["result_redacted"] = (
                        raw_result != metadata["result_preview"]
                    )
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
                metadata["parent_agent_id"] = os.getenv(
                    "AGENTGUARD_AGENT_ID", "coding-agent"
                )[:128]
                metadata["subagent_id"] = str(payload.get("agent_id") or "")[:128]
                metadata["subagent_type"] = str(payload.get("agent_type") or "")[:128]
            elif event == "SubagentStop":
                event_kind = "agent.end"
                metadata["parent_agent_id"] = os.getenv(
                    "AGENTGUARD_AGENT_ID", "coding-agent"
                )[:128]
                metadata["subagent_id"] = str(payload.get("agent_id") or "")[:128]
                metadata["subagent_type"] = str(payload.get("agent_type") or "")[:128]
        return NormalizedHookEvent(
            tool_name=name,
            arguments=args,
            event_name=event,
            session_id=payload.get("session_id"),
            event_kind=event_kind,
            metadata=metadata,
        )

    if agent != "cursor":
        raise ValueError(f"Unsupported agent: {agent}")

    if event in {"afterShellExecution", "afterMCPExecution", "postToolUse"}:
        # Cursor after* events are observation-only. postToolUse can replace
        # an MCP result, but does not include the originating MCP server.
        if event == "afterShellExecution":
            name = "Shell"
            result = payload.get("output")
            status = "failed" if payload.get("exit_code", 0) else "completed"
        elif event == "afterMCPExecution":
            name = str(payload.get("tool_name") or "").strip()
            server = str(payload.get("mcp_server_name") or "").strip()
            if not name or not server:
                raise ValueError(
                    "Cursor afterMCPExecution requires tool_name and mcp_server_name"
                )
            name = f"mcp:{server}:{name}"
            result = payload.get("result_json", payload.get("result"))
            status = str(payload.get("status") or "completed")[:32]
        else:
            name = str(payload.get("tool_name") or "").strip()
            if not name:
                raise ValueError("Cursor postToolUse payload is missing tool_name")
            result = payload.get("tool_output")
            server = str(payload.get("mcp_server_name") or "").strip()
            if server:
                name = f"mcp:{server}:{name}"
            status = "completed"
        if result is None:
            result = payload.get("error")

        try:
            raw_encoded = json.dumps(result, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            raw_encoded = str(result)
        safe_result = _redact_hook_result(result)
        try:
            encoded = json.dumps(safe_result, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            encoded = str(safe_result)
        metadata = {
            "host_event_name": event,
            "status": status,
            "result_preview": encoded[:8192],
            "result_redacted": raw_encoded != encoded,
            "result_truncated": len(encoded) > 8192,
            "result_type": type(result).__name__,
        }
        return NormalizedHookEvent(
            tool_name=name,
            arguments={},
            event_name=event,
            session_id=payload.get("conversation_id"),
            event_kind="tool.result",
            metadata=metadata,
            result_output=safe_result,
        )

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

        if event.event_kind == "tool.result":
            from agentguard.result_inspection import inspect_result

            preview = str((event.metadata or {}).get("result_preview", ""))
            if event.result_output is not None:
                inspection_input = json.dumps(
                    event.result_output, ensure_ascii=False, default=str
                )
            elif agent == "claude-code" and event.event_name == "PostToolUse":
                inspection_input = json.dumps(
                    payload.get("tool_response"), ensure_ascii=False, default=str
                )
            else:
                inspection_input = preview
            inspected = inspect_result(inspection_input, block_on_injection=True)
            event.metadata["result_preview"] = inspected.redacted_text[:8192]
            event.metadata["inspection_safe"] = inspected.safe
            event.metadata["inspection_findings"] = [
                {"category": finding.category, "confidence": finding.confidence}
                for finding in inspected.findings
            ]
            if agent == "cursor":
                if inspected.safe and inspected.redacted_text != inspection_input:
                    event.result_output = inspected.redacted_text
                    event.metadata["result_redacted"] = True
                result_cloaker = NativeSecretCloaker.from_environment()
                if result_cloaker.enabled:
                    try:
                        full_result = json.dumps(
                            event.result_output, ensure_ascii=False, default=str
                        )
                    except (TypeError, ValueError):
                        full_result = str(event.result_output)
                    cloaked, changed = result_cloaker.cloak_value(full_result)
                    if changed:
                        event.result_output = cloaked
                        event.metadata["result_preview"] = cloaked[:8192]
                        event.metadata["result_redacted"] = True
                        event.metadata["configured_secret_redacted"] = True
                if event.event_name == "postToolUse" and (
                    not inspected.safe
                    or inspected.redacted_text != preview
                    or event.metadata.get("result_redacted", False)
                ):
                    replacement = (
                        "[Blocked by Cerbere: unsafe tool result withheld]"
                        if not inspected.safe
                        else event.metadata["result_preview"]
                    )
                    (authorize or _authorize)(event)
                    return {"updated_mcp_tool_output": replacement}, True

            if (
                agent == "claude-code"
                and event.event_name == "PostToolUse"
                and (not inspected.safe or inspected.redacted_text != preview)
            ):
                from agentguard.integrations.native_secret_cloaking import (
                    withhold_value,
                )

                (authorize or _authorize)(event)
                return {
                    "hookSpecificOutput": {
                        "hookEventName": "PostToolUse",
                        "updatedToolOutput": withhold_value(
                            payload.get("tool_response")
                        ),
                    }
                }, False

        (authorize or _authorize)(event)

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

        return _host_response(agent, True, ""), True
    except Exception as exc:
        reason = str(exc).strip() or "Cerbere could not authorize this action"
        if agent == "cursor" and event_name == "postToolUse":
            # The tool already ran, but Cursor can replace an MCP result before
            # it is reintroduced to the model. Fail closed on inspection errors.
            return {
                "updated_mcp_tool_output": "[Blocked by Cerbere: result inspection failed]"
            }, False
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

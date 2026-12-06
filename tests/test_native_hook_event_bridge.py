import pytest

from agentguard.event_contract import EventKind
from agentguard.integrations.event_bridge import hook_payload_to_event


def test_claude_hook_maps_to_canonical_agent_event():
    event = hook_payload_to_event(
        {
            "hook_event_name": "PreToolUse",
            "session_id": "session-1",
            "tool_name": "Bash",
            "tool_input": {"command": "pwd"},
            "tenant_id": "untrusted-tenant",
            "agent_id": "spoofed-agent",
        },
        "claude-code",
        tenant_id="tenant-1",
        org_id="org-1",
        agent_id="agent-1",
        correlation_id="corr-1",
    )

    assert event.kind is EventKind.TOOL_PRE
    assert event.integration_id == "claude-code"
    assert event.surface == "coding"
    assert event.tool_name == "Bash"
    assert event.arguments == {"command": "pwd"}
    assert event.session_id == "session-1"
    assert event.correlation_id == "corr-1"
    assert event.tenant_id == "tenant-1"
    assert event.agent_id == "agent-1"


def test_cursor_shell_hook_maps_to_canonical_event():
    event = hook_payload_to_event(
        {
            "hook_event_name": "beforeShellExecution",
            "command": "git status",
            "cwd": "/workspace",
        },
        "cursor",
        tenant_id="tenant-1",
        org_id="org-1",
        agent_id="agent-1",
    )

    assert event.kind is EventKind.TOOL_PRE
    assert event.integration_id == "cursor"
    assert event.tool_name == "Shell"
    assert event.arguments == {"command": "git status", "cwd": "/workspace"}
    assert event.correlation_id is None


def test_bridge_requires_trusted_identity():
    with pytest.raises(ValueError, match="Trusted tenant_id"):
        hook_payload_to_event(
            {"tool_name": "Bash", "tool_input": {}},
            "claude-code",
            tenant_id="",
            org_id="org-1",
            agent_id="agent-1",
        )



def test_native_session_is_used_as_default_correlation_id():
    event = hook_payload_to_event(
        {
            "hook_event_name": "PreToolUse",
            "session_id": "claude-session-42",
            "tool_name": "Bash",
            "tool_input": {"command": "pwd"},
        },
        "claude-code",
        tenant_id="tenant-1",
        org_id="org-1",
        agent_id="agent-1",
    )

    assert event.session_id == "claude-session-42"
    assert event.correlation_id == "claude-session-42"

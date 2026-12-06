import pytest

from agentguard.integrations.codex_hooks import normalize_codex_event, run_codex_hook


def test_codex_pre_tool_use_normalizes_bash_command():
    event = normalize_codex_event({
        "hook_event_name": "PreToolUse",
        "session_id": "codex-session",
        "tool_use_id": "call-1",
        "tool_name": "Bash",
        "tool_input": {"command": "rm -rf build"},
    })
    assert event.tool_name == "Bash"
    assert event.arguments == {"command": "rm -rf build"}
    assert event.session_id == "codex-session"
    assert event.metadata["tool_use_id"] == "call-1"


def test_codex_pre_tool_use_normalizes_mcp_namespace():
    event = normalize_codex_event({
        "hook_event_name": "PreToolUse",
        "tool_name": "mcp__github__create_issue",
        "tool_input": {"title": "test"},
    })
    assert event.tool_name == "mcp:github:create_issue"
    assert event.arguments == {"title": "test"}


def test_codex_permission_request_uses_same_tool_contract():
    event = normalize_codex_event({
        "hook_event_name": "PermissionRequest",
        "tool_name": "Bash",
        "tool_input": {"command": "curl https://example.test"},
    })
    assert event.event_kind == "tool.pre"
    assert event.arguments["command"].startswith("curl")


def test_codex_post_tool_use_is_telemetry_only_and_does_not_keep_output():
    event = normalize_codex_event({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "cat secret.txt"},
        "tool_response": "sensitive output",
    })
    assert event.event_kind == "tool.result"
    assert event.metadata["status"] == "completed"
    assert "sensitive output" not in str(event.metadata)
    assert "sensitive output" not in str(event.arguments)


@pytest.mark.parametrize(
    ("hook_event_name", "extra", "expected_kind"),
    [
        ("SessionStart", {"source": "startup"}, "agent.start"),
        ("SessionEnd", {"reason": "other"}, "agent.end"),
        ("SubagentStart", {"agent_id": "child", "agent_type": "worker"}, "agent.delegate"),
        ("SubagentStop", {"agent_id": "child", "agent_type": "worker"}, "agent.end"),
    ],
)
def test_codex_lifecycle_events(hook_event_name, extra, expected_kind):
    event = normalize_codex_event({
        "hook_event_name": hook_event_name,
        "session_id": "parent-session",
        **extra,
    })
    assert event.event_kind == expected_kind
    assert event.session_id == "parent-session"


def test_codex_pre_tool_denial_uses_supported_wire_shape():
    response, allowed = run_codex_hook(
        {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {}},
        authorize=lambda event: (_ for _ in ()).throw(RuntimeError("policy denied")),
    )
    assert not allowed
    assert response["hookSpecificOutput"]["hookEventName"] == "PreToolUse"
    assert response["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_codex_permission_request_denial_uses_supported_wire_shape():
    response, allowed = run_codex_hook(
        {"hook_event_name": "PermissionRequest", "tool_name": "Bash", "tool_input": {}},
        authorize=lambda event: (_ for _ in ()).throw(RuntimeError("policy denied")),
    )
    assert not allowed
    assert response["hookSpecificOutput"]["decision"]["behavior"] == "deny"


def test_codex_permission_request_allow_is_explicit():
    response, allowed = run_codex_hook(
        {"hook_event_name": "PermissionRequest", "tool_name": "Bash", "tool_input": {}},
        authorize=lambda event: None,
    )
    assert allowed
    assert response["hookSpecificOutput"]["decision"]["behavior"] == "allow"


def test_codex_post_tool_failure_does_not_claim_to_undo_execution():
    response, allowed = run_codex_hook(
        {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {}},
        authorize=lambda event: (_ for _ in ()).throw(RuntimeError("collector unavailable")),
    )
    assert not allowed
    assert "systemMessage" in response
    assert "collector unavailable" in response["systemMessage"]


def test_unsupported_codex_event_is_rejected():
    with pytest.raises(ValueError):
        normalize_codex_event({"hook_event_name": "UnknownEvent"})

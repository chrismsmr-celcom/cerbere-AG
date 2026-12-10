import pytest

from agentguard.integrations.codex_hooks import normalize_codex_event, run_codex_hook


def test_codex_pre_tool_use_normalizes_bash_command():
    event = normalize_codex_event(
        {
            "hook_event_name": "PreToolUse",
            "session_id": "codex-session",
            "tool_use_id": "call-1",
            "tool_name": "Bash",
            "tool_input": {"command": "rm -rf build"},
        }
    )
    assert event.tool_name == "Bash"
    assert event.arguments == {"command": "rm -rf build"}
    assert event.session_id == "codex-session"
    assert event.metadata["tool_use_id"] == "call-1"


def test_codex_pre_tool_use_normalizes_mcp_namespace():
    event = normalize_codex_event(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "mcp__github__create_issue",
            "tool_input": {"title": "test"},
        }
    )
    assert event.tool_name == "mcp:github:create_issue"
    assert event.arguments == {"title": "test"}


def test_codex_permission_request_uses_same_tool_contract():
    event = normalize_codex_event(
        {
            "hook_event_name": "PermissionRequest",
            "tool_name": "Bash",
            "tool_input": {"command": "curl https://example.test"},
        }
    )
    assert event.event_kind == "tool.pre"
    assert event.arguments["command"].startswith("curl")


def test_codex_post_tool_use_is_telemetry_only_and_does_not_keep_output():
    event = normalize_codex_event(
        {
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "cat secret.txt"},
            "tool_response": "sensitive output",
        }
    )
    assert event.event_kind == "tool.result"
    assert event.metadata["status"] == "completed"
    assert "sensitive output" not in str(event.metadata)
    assert "sensitive output" not in str(event.arguments)


@pytest.mark.parametrize(
    ("hook_event_name", "extra", "expected_kind"),
    [
        ("SessionStart", {"source": "startup"}, "agent.start"),
        ("SessionEnd", {"reason": "other"}, "agent.end"),
        (
            "SubagentStart",
            {"agent_id": "child", "agent_type": "worker"},
            "agent.delegate",
        ),
        ("SubagentStop", {"agent_id": "child", "agent_type": "worker"}, "agent.end"),
    ],
)
def test_codex_lifecycle_events(hook_event_name, extra, expected_kind):
    event = normalize_codex_event(
        {
            "hook_event_name": hook_event_name,
            "session_id": "parent-session",
            **extra,
        }
    )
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
        authorize=lambda event: (_ for _ in ()).throw(
            RuntimeError("collector unavailable")
        ),
    )
    assert not allowed
    assert "systemMessage" in response
    assert "collector unavailable" in response["systemMessage"]


def test_codex_post_tool_secret_is_withheld_when_telemetry_fails(monkeypatch):
    secret = "synthetic-codex-token-947"
    monkeypatch.setenv("AGENTGUARD_SECRET_ENV_VARS", "CODEX_TEST_SECRET")
    monkeypatch.setenv("CODEX_TEST_SECRET", secret)

    response, allowed = run_codex_hook(
        {
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": {},
            "tool_response": {"stdout": f"result contained {secret}"},
        },
        authorize=lambda event: (_ for _ in ()).throw(
            RuntimeError("collector unavailable")
        ),
    )

    assert not allowed
    assert response["decision"] == "block"
    assert "secret material" in response["reason"]
    assert secret not in str(response)


def test_unsupported_codex_event_is_rejected():
    with pytest.raises(ValueError):
        normalize_codex_event({"hook_event_name": "UnknownEvent"})


def test_codex_authorization_uses_shared_guard_and_host_correlation(monkeypatch):
    import agentguard
    from agentguard.integrations.codex_hooks import _authorize_codex

    captured = {}

    class FakeGuard:
        def __init__(self, **kwargs):
            captured["init"] = kwargs

        def guard_tool_call(self, tool_name, params, func):
            captured["tool_name"] = tool_name
            captured["params"] = params
            func()

    monkeypatch.setenv("AGENTGUARD_API_KEY", "test-key")
    monkeypatch.setenv("AGENTGUARD_COLLECTOR_URL", "http://collector.test")
    monkeypatch.setattr(agentguard, "AgentGuard", FakeGuard)
    event = normalize_codex_event(
        {
            "hook_event_name": "PreToolUse",
            "session_id": "codex-session-42",
            "tool_name": "Bash",
            "tool_input": {"command": "pwd"},
        }
    )

    _authorize_codex(event)

    assert captured["init"]["integration_id"] == "codex"
    assert captured["init"]["correlation_id"] == "codex-session-42"
    assert captured["init"]["fail_open"] is False
    assert captured["tool_name"] == "Bash"


def test_codex_post_tool_authorization_only_emits_telemetry(monkeypatch):
    import agentguard
    from agentguard.integrations.codex_hooks import _authorize_codex

    captured = {}

    class FakeGuard:
        def __init__(self, **kwargs):
            captured["init"] = kwargs

        def _emit_agent_event(self, kind, **kwargs):
            captured["kind"] = kind
            captured.update(kwargs)

        def flush(self):
            captured["flushed"] = True

        def guard_tool_call(self, *args, **kwargs):
            raise AssertionError("PostToolUse must not authorize a second time")

    monkeypatch.setenv("AGENTGUARD_API_KEY", "test-key")
    monkeypatch.setenv("AGENTGUARD_COLLECTOR_URL", "http://collector.test")
    monkeypatch.setattr(agentguard, "AgentGuard", FakeGuard)
    event = normalize_codex_event(
        {
            "hook_event_name": "PostToolUse",
            "session_id": "codex-session-43",
            "tool_name": "Bash",
            "tool_input": {"command": "pwd"},
            "tool_response": "must not be forwarded",
        }
    )

    _authorize_codex(event)

    assert captured["kind"] == "tool.result"
    assert captured["metadata"]["status"] == "completed"
    assert "must not be forwarded" not in str(captured)
    assert captured["flushed"] is True

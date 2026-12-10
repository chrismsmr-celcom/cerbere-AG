"""Native hook Secret Cloaking behavior and fail-closed protocol tests."""

import pytest

from agentguard.integrations.codex_hooks import run_codex_hook
from agentguard.integrations.hooks import run_hook
from agentguard.integrations.native_secret_cloaking import NativeSecretCloaker


def test_native_cloaker_replaces_explicit_environment_secrets_recursively(monkeypatch):
    monkeypatch.setenv("DB_TOKEN", "db-token-value-123")
    monkeypatch.setenv("API_TOKEN", "api-token-value-456")
    monkeypatch.setenv("AGENTGUARD_SECRET_ENV_VARS", "DB_TOKEN,API_TOKEN")

    cloaker = NativeSecretCloaker.from_environment()
    cleaned, changed = cloaker.cloak_value(
        {
            "stdout": "token=db-token-value-123",
            "nested": ["api-token-value-456", {"db-token-value-123": "safe"}],
        }
    )

    assert changed is True
    assert "db-token-value-123" not in str(cleaned)
    assert "api-token-value-456" not in str(cleaned)
    assert cleaned["stdout"].endswith("[[CERBERE_SECRET_REDACTED]]")
    assert "[[CERBERE_SECRET_REDACTED]]" in cleaned["nested"][1]


def test_native_cloaker_rejects_missing_configured_source(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_SECRET_ENV_VARS", "MISSING_SECRET")
    monkeypatch.delenv("MISSING_SECRET", raising=False)

    with pytest.raises(RuntimeError, match="unavailable"):
        NativeSecretCloaker.from_environment()


def test_native_cloaker_rejects_short_configured_secret(monkeypatch):
    monkeypatch.setenv("SHORT_SECRET", "abc")
    monkeypatch.setenv("AGENTGUARD_SECRET_ENV_VARS", "SHORT_SECRET")

    with pytest.raises(ValueError, match="shorter than 4"):
        NativeSecretCloaker.from_environment()


def test_claude_pre_tool_use_denies_raw_configured_secret_before_authorization(
    monkeypatch,
):
    monkeypatch.setenv("DB_TOKEN", "db-token-value-123")
    monkeypatch.setenv("AGENTGUARD_SECRET_ENV_VARS", "DB_TOKEN")
    authorized = []

    response, allowed = run_hook(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "curl -H 'Authorization: db-token-value-123'"},
        },
        "claude-code",
        authorize=lambda event: authorized.append(event),
    )

    assert allowed is False
    assert authorized == []
    assert response["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "db-token-value-123" not in str(response)


def test_claude_post_tool_use_rewrites_model_visible_result(monkeypatch):
    monkeypatch.setenv("DB_TOKEN", "db-token-value-123")
    monkeypatch.setenv("AGENTGUARD_SECRET_ENV_VARS", "DB_TOKEN")

    response, allowed = run_hook(
        {
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "printenv DB_TOKEN"},
            "tool_response": {
                "stdout": "db-token-value-123",
                "stderr": "",
                "interrupted": False,
                "isImage": False,
            },
        },
        "claude-code",
        authorize=lambda event: None,
    )

    assert allowed is True
    assert response["hookSpecificOutput"]["hookEventName"] == "PostToolUse"
    output = response["hookSpecificOutput"]["updatedToolOutput"]
    assert output["stdout"] == "[[CERBERE_SECRET_REDACTED]]"
    assert output["stderr"] == ""
    assert "db-token-value-123" not in str(response)


def test_claude_post_tool_use_withholds_result_if_cloaking_cannot_load(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_SECRET_ENV_VARS", "MISSING_SECRET")
    monkeypatch.delenv("MISSING_SECRET", raising=False)

    response, allowed = run_hook(
        {
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": {},
            "tool_response": {
                "stdout": "potentially sensitive original output",
                "stderr": "",
            },
        },
        "claude-code",
        authorize=lambda event: None,
    )

    assert allowed is False
    output = response["hookSpecificOutput"]["updatedToolOutput"]
    assert "stdout" in output
    assert "potentially sensitive original output" not in output["stdout"]
    assert "withheld" in output["stdout"]


def test_codex_pre_tool_use_denies_raw_configured_secret(monkeypatch):
    monkeypatch.setenv("DB_TOKEN", "db-token-value-123")
    monkeypatch.setenv("AGENTGUARD_SECRET_ENV_VARS", "DB_TOKEN")
    authorized = []

    response, allowed = run_codex_hook(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "curl db-token-value-123"},
        },
        authorize=lambda event: authorized.append(event),
    )

    assert allowed is False
    assert authorized == []
    assert response["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "db-token-value-123" not in str(response)


def test_codex_post_tool_use_blocks_raw_result_instead_of_forwarding_it(monkeypatch):
    monkeypatch.setenv("DB_TOKEN", "db-token-value-123")
    monkeypatch.setenv("AGENTGUARD_SECRET_ENV_VARS", "DB_TOKEN")

    response, allowed = run_codex_hook(
        {
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "printenv DB_TOKEN"},
            "tool_response": "db-token-value-123",
        },
        authorize=lambda event: None,
    )

    assert allowed is False
    assert response["decision"] == "block"
    assert "withheld" in response["reason"]
    assert "db-token-value-123" not in str(response)
    assert "tool_response" not in response


def test_codex_post_tool_use_blocks_result_when_configured_source_is_unavailable(
    monkeypatch,
):
    monkeypatch.setenv("AGENTGUARD_SECRET_ENV_VARS", "MISSING_SECRET")
    monkeypatch.delenv("MISSING_SECRET", raising=False)

    response, allowed = run_codex_hook(
        {
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": {},
            "tool_response": "potentially sensitive original output",
        },
        authorize=lambda event: None,
    )

    assert allowed is False
    assert response["decision"] == "block"
    assert "potentially sensitive original output" not in str(response)

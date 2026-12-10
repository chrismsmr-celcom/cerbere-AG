"""Native hook JIT secret resolution tests."""

import base64
import json
import os

import pytest

cryptography = pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentguard.integrations.hooks import run_hook


@pytest.fixture
def native_secret_environment(tmp_path, monkeypatch):
    encryption_key = os.urandom(32)
    private_key = Ed25519PrivateKey.generate()
    signing_key = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    secret = "native-payment-token-987"
    monkeypatch.setenv("PAYMENT_TOKEN", secret)
    monkeypatch.setenv("AGENTGUARD_SECRET_STORE_PATH", str(tmp_path / "secrets.db"))
    monkeypatch.setenv(
        "AGENTGUARD_SECRET_STORE_KEY_B64", base64.b64encode(encryption_key).decode()
    )
    monkeypatch.setenv(
        "AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64",
        base64.b64encode(signing_key).decode(),
    )
    monkeypatch.setenv("AGENTGUARD_TENANT_ID", "tenant-test")
    monkeypatch.setenv("AGENTGUARD_ORG_ID", "org-test")
    monkeypatch.setenv("AGENTGUARD_AGENT_ID", "coding-agent")
    monkeypatch.setenv(
        "AGENTGUARD_NATIVE_SECRET_BINDINGS",
        json.dumps(
            [
                {
                    "env": "PAYMENT_TOKEN",
                    "tool": "mcp:payments:charge",
                    "argument_path": "auth.token",
                    "ttl_seconds": 300,
                    "max_uses": 1,
                }
            ]
        ),
    )
    return secret, tmp_path / "secrets.db"


def test_claude_hook_resolves_reference_only_after_policy_authorization(
    native_secret_environment,
):
    secret, database = native_secret_environment
    seen = []
    payload = {
        "hook_event_name": "PreToolUse",
        "session_id": "session-123",
        "tool_name": "mcp__payments__charge",
        "tool_input": {
            "auth": {"token": "[[CERBERE_SECRET:replace-with-real-reference]]"},
            "amount": 20,
        },
    }

    # Obtain a real reference through the same broker registration contract.
    from agentguard.integrations.native_secret_broker import NativeSecretBroker

    broker = NativeSecretBroker.from_environment(
        agent_id="coding-agent", session_id="session-123"
    )
    reference = next(iter(broker.references))
    broker.close()
    payload["tool_input"]["auth"]["token"] = reference

    response, allowed = run_hook(
        payload, "claude-code", authorize=lambda event: seen.append(event)
    )

    assert allowed is True
    assert seen[0].arguments["auth"]["token"] == reference
    output = response["hookSpecificOutput"]
    assert output["permissionDecision"] == "allow"
    assert output["updatedInput"]["auth"]["token"] == secret
    assert secret not in json.dumps(seen[0].arguments)
    assert secret.encode() not in database.read_bytes()


def test_raw_secret_is_rejected_before_policy_telemetry(
    native_secret_environment,
):
    secret, _ = native_secret_environment
    authorized = []
    response, allowed = run_hook(
        {
            "hook_event_name": "PreToolUse",
            "session_id": "session-123",
            "tool_name": "mcp__payments__charge",
            "tool_input": {"auth": {"token": secret}},
        },
        "claude-code",
        authorize=lambda event: authorized.append(event),
    )

    assert allowed is False
    assert authorized == []
    assert response["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert secret not in json.dumps(response)


def test_native_reference_cannot_be_used_for_another_tool(
    native_secret_environment,
):
    _, _ = native_secret_environment
    from agentguard.integrations.native_secret_broker import NativeSecretBroker

    broker = NativeSecretBroker.from_environment(
        agent_id="coding-agent", session_id="session-123"
    )
    reference = next(iter(broker.references))
    broker.close()

    response, allowed = run_hook(
        {
            "hook_event_name": "PreToolUse",
            "session_id": "session-123",
            "tool_name": "mcp__payments__refund",
            "tool_input": {"auth": {"token": reference}},
        },
        "claude-code",
        authorize=lambda event: None,
    )

    assert allowed is False
    assert response["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "native-payment-token-987" not in json.dumps(response)


def test_native_reference_is_one_use(native_secret_environment):
    secret, _ = native_secret_environment
    from agentguard.integrations.native_secret_broker import NativeSecretBroker

    broker = NativeSecretBroker.from_environment(
        agent_id="coding-agent", session_id="session-123"
    )
    reference = next(iter(broker.references))
    broker.close()
    payload = {
        "hook_event_name": "PreToolUse",
        "session_id": "session-123",
        "tool_name": "mcp__payments__charge",
        "tool_input": {"auth": {"token": reference}},
    }

    first, first_allowed = run_hook(
        payload, "claude-code", authorize=lambda event: None
    )
    second, second_allowed = run_hook(
        payload, "claude-code", authorize=lambda event: None
    )

    assert first_allowed is True
    assert first["hookSpecificOutput"]["updatedInput"]["auth"]["token"] == secret
    assert second_allowed is False
    assert second["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_reference_cli_lists_only_opaque_reference_and_scope(
    native_secret_environment, capsys
):
    secret, _ = native_secret_environment
    from agentguard.integrations.native_secret_broker import main

    assert main([]) == 0
    output = capsys.readouterr().out
    parsed = json.loads(output)

    assert len(parsed) == 1
    assert parsed[0]["tool"] == "mcp:payments:charge"
    assert parsed[0]["argument_path"] == "auth.token"
    assert parsed[0]["reference"].startswith("[[CERBERE_SECRET:")
    assert secret not in output


def test_native_jit_reference_is_denied_in_observe_mode(
    native_secret_environment, monkeypatch
):
    from agentguard.integrations.native_secret_broker import NativeSecretBroker

    broker = NativeSecretBroker.from_environment(
        agent_id="coding-agent", session_id="session-123"
    )
    reference = next(iter(broker.references))
    broker.close()
    monkeypatch.setenv("AGENTGUARD_ENFORCEMENT_MODE", "observe")
    authorized = []

    response, allowed = run_hook(
        {
            "hook_event_name": "PreToolUse",
            "session_id": "session-123",
            "tool_name": "mcp__payments__charge",
            "tool_input": {"auth": {"token": reference}},
        },
        "claude-code",
        authorize=lambda event: authorized.append(event),
    )

    assert allowed is False
    assert authorized == []
    assert response["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "native-payment-token-987" not in json.dumps(response)


def test_jit_source_is_also_cloaked_from_claude_post_tool_output(
    native_secret_environment,
):
    secret, _ = native_secret_environment
    response, allowed = run_hook(
        {
            "hook_event_name": "PostToolUse",
            "session_id": "session-123",
            "tool_name": "mcp__payments__charge",
            "tool_input": {"amount": 20},
            "tool_response": {"stdout": f"provider echoed {secret}"},
        },
        "claude-code",
        authorize=lambda event: None,
    )

    assert allowed is True
    output = response["hookSpecificOutput"]["updatedToolOutput"]
    assert secret not in json.dumps(output)
    assert "[[CERBERE_SECRET_REDACTED]]" in output["stdout"]

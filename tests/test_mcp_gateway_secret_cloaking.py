"""Multi-upstream Secret Cloaking identity and destination isolation tests."""

import base64
import json
import sys
from pathlib import Path

import pytest

MCP_DIR = Path(__file__).resolve().parents[1] / "mcp"
if str(MCP_DIR) not in sys.path:
    sys.path.insert(0, str(MCP_DIR))

from gateway_config import ConfigError, GatewayConfig, ServerSpec, load_config
from gateway_secret_cloaking import GatewaySecretCloaking


def _config(api_keys=None, servers=None):
    return GatewayConfig(
        agent_id="stdio-agent",
        collector_url="http://localhost:8080",
        budget=5.0,
        transport="stdio",
        host="127.0.0.1",
        port=8081,
        path="/mcp",
        api_keys=api_keys or {},
        servers=servers
        or [
            ServerSpec(
                label="db",
                command=["python", "-c", "pass"],
                allowed_tools=["query"],
                secret_bindings=[
                    {
                        "env": "DATABASE_PASSWORD",
                        "tool": "query",
                        "argument_path": "credentials.password",
                        "ttl_seconds": 300,
                        "max_uses": 2,
                    }
                ],
            )
        ],
    )


def _configure_secret_runtime(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENTGUARD_ENFORCEMENT_MODE", "enforce")
    monkeypatch.setenv(
        "AGENTGUARD_SECRET_STORE_PATH", str(tmp_path / "secrets.sqlite3")
    )
    monkeypatch.setenv(
        "AGENTGUARD_SECRET_STORE_KEY_B64", base64.b64encode(b"K" * 32).decode()
    )
    monkeypatch.setenv(
        "AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64",
        base64.b64encode(b"S" * 32).decode(),
    )
    monkeypatch.setenv("DATABASE_PASSWORD", "multi-upstream-secret-value")


def test_multi_upstream_secret_grant_is_scoped_to_identity_and_server(
    monkeypatch, tmp_path
):
    _configure_secret_runtime(monkeypatch, tmp_path)
    config = _config(
        api_keys={
            "key-a": {
                "agent_id": "agent-a",
                "tenant_id": "tenant-a",
                "org_id": "org-a",
            },
            "key-b": {
                "agent_id": "agent-b",
                "tenant_id": "tenant-b",
                "org_id": "org-b",
            },
        }
    )
    cloaking = GatewaySecretCloaking(config)
    identity_a = config.key_identity("key-a")
    identity_b = config.key_identity("key-b")

    placeholder_a = cloaking.cloak_text(
        identity_a, "db", "credential=multi-upstream-secret-value"
    ).split("=", 1)[1]
    assert placeholder_a.startswith("[[CERBERE_SECRET:")
    assert "multi-upstream-secret-value" not in placeholder_a

    resolved, _ = cloaking.resolve_arguments(
        identity_a,
        "db",
        "query",
        {"credentials": {"password": placeholder_a}},
        "authorized-attempt-a",
    )
    assert resolved == {"credentials": {"password": "multi-upstream-secret-value"}}

    with pytest.raises(PermissionError, match="Unknown secret reference"):
        cloaking.resolve_arguments(
            identity_b,
            "db",
            "query",
            {"credentials": {"password": placeholder_a}},
            "authorized-attempt-b",
        )

    with pytest.raises(PermissionError, match="not bound to this upstream identity"):
        cloaking.resolve_arguments(
            identity_a,
            "github",
            "create_issue",
            {"body": placeholder_a},
            "authorized-attempt-a",
        )

    with pytest.raises(PermissionError, match="Raw registered secret"):
        cloaking.reject_raw_secrets(
            identity_b,
            "github",
            {"body": "multi-upstream-secret-value"},
        )

    cloaking.close()


def test_raw_secret_is_rejected_recursively_even_for_unbound_upstream(
    monkeypatch, tmp_path
):
    _configure_secret_runtime(monkeypatch, tmp_path)
    config = _config()
    cloaking = GatewaySecretCloaking(config)
    identity = config.key_identity(None)

    with pytest.raises(PermissionError, match="Raw registered secret"):
        cloaking.reject_raw_secrets(
            identity,
            "github",
            {"nested": [{"payload": "prefix-multi-upstream-secret-value-suffix"}]},
        )

    cloaking.close()


def test_upstream_environment_does_not_receive_secret_or_signing_material(
    monkeypatch, tmp_path
):
    _configure_secret_runtime(monkeypatch, tmp_path)
    monkeypatch.setenv("KEEP_SAFE_SETTING", "safe")
    monkeypatch.setenv("AGENTGUARD_API_KEY", "gateway-api-key")
    monkeypatch.setenv("AGENTGUARD_ADMIN_SECRET", "gateway-admin-secret")
    monkeypatch.setenv(
        "AGENTGUARD_BUDGET_REDIS_URL", "redis://:budget-password@redis:6379/6"
    )
    monkeypatch.setenv(
        "CERBERE_GATEWAY_CONFIG_JSON", '{"http":{"api_keys":{"agent":"secret"}}}'
    )
    cloaking = GatewaySecretCloaking(_config())

    env = cloaking.upstream_environment()
    assert "DATABASE_PASSWORD" not in env
    assert "AGENTGUARD_SECRET_STORE_KEY_B64" not in env
    assert "AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64" not in env
    assert "AGENTGUARD_MCP_SECRET_BINDINGS" not in env
    assert "AGENTGUARD_API_KEY" not in env
    assert "AGENTGUARD_ADMIN_SECRET" not in env
    assert "AGENTGUARD_BUDGET_REDIS_URL" not in env
    assert "CERBERE_GATEWAY_CONFIG_JSON" not in env
    assert env["KEEP_SAFE_SETTING"] == "safe"

    cloaking.close()


def test_secret_cloaking_refuses_non_enforcement_mode(monkeypatch, tmp_path):
    _configure_secret_runtime(monkeypatch, tmp_path)
    monkeypatch.setenv("AGENTGUARD_ENFORCEMENT_MODE", "observe")

    with pytest.raises(
        ValueError, match="requires AGENTGUARD_ENFORCEMENT_MODE=enforce"
    ):
        GatewaySecretCloaking(_config())


def test_config_rejects_binding_to_non_allowlisted_tool(tmp_path):
    config_path = tmp_path / "gateway.json"
    config_path.write_text(
        json.dumps(
            {
                "servers": [
                    {
                        "label": "db",
                        "command": ["python", "-c", "pass"],
                        "allowed_tools": ["query"],
                        "secret_bindings": [
                            {
                                "env": "DATABASE_PASSWORD",
                                "tool": "admin",
                                "argument_path": "password",
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ConfigError, match="is not allowlisted"):
        load_config(str(config_path))

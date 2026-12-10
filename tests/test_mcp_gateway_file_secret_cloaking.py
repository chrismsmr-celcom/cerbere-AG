"""File-backed Secret Cloaking source, permission and symlink isolation tests."""

import base64
import json
import os
import sys
from pathlib import Path

import pytest

MCP_DIR = Path(__file__).resolve().parents[1] / "mcp"
if str(MCP_DIR) not in sys.path:
    sys.path.insert(0, str(MCP_DIR))

from gateway_config import ConfigError, GatewayConfig, ServerSpec, load_config
from gateway_secret_cloaking import GatewaySecretCloaking
from oci_sandbox import SandboxConfig


def _runtime(monkeypatch, tmp_path):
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


def _config(source_file):
    return GatewayConfig(
        agent_id="file-agent",
        collector_url="http://localhost:8080",
        budget=5.0,
        transport="stdio",
        host="127.0.0.1",
        port=8081,
        path="/mcp",
        servers=[
            ServerSpec(
                label="db",
                command=["python", "-c", "pass"],
                allowed_tools=["query"],
                sandbox=SandboxConfig(
                    runtime="docker",
                    image="example/mcp@sha256:" + "a" * 64,
                    workspace=None,
                ),
                secret_bindings=[
                    {
                        "source_type": "file",
                        "source_id": str(source_file),
                        "tool": "query",
                        "argument_path": "credentials.password",
                        "ttl_seconds": 300,
                        "max_uses": 1,
                    }
                ],
            )
        ],
    )


def test_file_secret_is_cloaked_and_resolved_only_at_bound_argument(
    monkeypatch, tmp_path
):
    _runtime(monkeypatch, tmp_path)
    secret_file = tmp_path / "db-password"
    secret_file.write_text("file-backed-secret\n", encoding="utf-8")
    if os.name == "posix":
        secret_file.chmod(0o600)

    cloaking = GatewaySecretCloaking(_config(secret_file))
    identity = _config(secret_file).key_identity(None)
    visible = cloaking.cloak_text(identity, "db", "password=file-backed-secret")
    placeholder = visible.split("=", 1)[1]

    assert "file-backed-secret" not in visible
    assert placeholder.startswith("[[CERBERE_SECRET:")
    resolved, _ = cloaking.resolve_arguments(
        identity,
        "db",
        "query",
        {"credentials": {"password": placeholder}},
        "authorized-file-attempt",
    )
    assert resolved == {"credentials": {"password": "file-backed-secret"}}
    cloaking.close()


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permission semantics")
def test_file_secret_rejects_group_or_world_readable_source(tmp_path):
    source = tmp_path / "insecure-secret"
    source.write_text("must-not-load", encoding="utf-8")
    source.chmod(0o644)

    with pytest.raises(PermissionError, match="permissions"):
        GatewaySecretCloaking._read_secret_file(str(source))


@pytest.mark.skipif(
    os.name != "posix" or not hasattr(os, "O_NOFOLLOW"),
    reason="O_NOFOLLOW is required for this symlink test",
)
def test_file_secret_rejects_symlink_source(tmp_path):
    target = tmp_path / "target"
    target.write_text("secret", encoding="utf-8")
    target.chmod(0o600)
    link = tmp_path / "secret-link"
    link.symlink_to(target)

    with pytest.raises(ValueError, match="cannot be opened safely"):
        GatewaySecretCloaking._read_secret_file(str(link))


@pytest.mark.skipif(
    os.name != "posix" or not hasattr(os, "O_NOFOLLOW"),
    reason="O_NOFOLLOW is required for this symlink test",
)
def test_file_secret_rejects_symlinked_parent_directory(tmp_path):
    real_directory = tmp_path / "real"
    real_directory.mkdir()
    target = real_directory / "secret"
    target.write_text("secret", encoding="utf-8")
    target.chmod(0o600)
    linked_directory = tmp_path / "linked"
    linked_directory.symlink_to(real_directory, target_is_directory=True)

    with pytest.raises(ValueError, match="cannot be opened safely"):
        GatewaySecretCloaking._read_secret_file(str(linked_directory / "secret"))


def test_file_binding_requires_oci_sandbox_and_stays_outside_workspace(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    secret_file = tmp_path / "outside-secret"
    secret_file.write_text("secret", encoding="utf-8")
    config_path = tmp_path / "gateway.json"
    base = {
        "servers": [
            {
                "label": "db",
                "command": ["python", "-c", "pass"],
                "allowed_tools": ["query"],
                "secret_bindings": [
                    {
                        "file": str(secret_file),
                        "tool": "query",
                        "argument_path": "credentials.password",
                    }
                ],
            }
        ]
    }
    config_path.write_text(json.dumps(base), encoding="utf-8")
    with pytest.raises(ConfigError, match="require an OCI sandbox"):
        load_config(str(config_path))

    base["servers"][0]["sandbox"] = {
        "runtime": "docker",
        "image": "example/mcp@sha256:" + "a" * 64,
        "workspace": str(workspace),
    }
    config_path.write_text(json.dumps(base), encoding="utf-8")
    loaded = load_config(str(config_path))
    assert loaded.servers[0].secret_bindings[0]["source_type"] == "file"

    base["servers"][0]["secret_bindings"][0]["file"] = str(workspace / "inside-secret")
    config_path.write_text(json.dumps(base), encoding="utf-8")
    with pytest.raises(ConfigError, match="outside the sandbox workspace"):
        load_config(str(config_path))

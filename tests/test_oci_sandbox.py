import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "mcp"))

from gateway_config import ConfigError, load_config
from oci_sandbox import (
    SandboxError,
    build_sandbox_command,
    parse_sandbox_config,
)

IMAGE = "registry.example/mcp-server@sha256:" + "a" * 64


def test_sandbox_config_requires_digest_pinned_image():
    with pytest.raises(SandboxError, match="sha256 digest"):
        parse_sandbox_config({"image": "latest"}, label="fs")


def test_sandbox_config_rejects_host_network_and_root_user():
    with pytest.raises(SandboxError, match="network"):
        parse_sandbox_config({"image": IMAGE, "network": "host"}, label="fs")
    with pytest.raises(SandboxError, match="non-root"):
        parse_sandbox_config({"image": IMAGE, "user": "0:0"}, label="fs")


def test_sandbox_command_has_restrictive_defaults_and_no_host_env():
    cfg = parse_sandbox_config({"image": IMAGE}, label="fs")
    executable, args, env = build_sandbox_command(
        cfg,
        ["node", "server.js"],
        {"GITHUB_TOKEN": "must-not-leak"},
        runtime_binary="/usr/bin/docker",
    )
    assert executable == "/usr/bin/docker"
    assert "--network=none" in args
    assert "--read-only" in args
    assert "--cap-drop=ALL" in args
    assert "--security-opt=no-new-privileges:true" in args
    assert "--pull=never" in args
    assert any(
        arg.startswith("--tmpfs=/tmp:") and "noexec" in arg and "uid=10001" in arg
        for arg in args
    )
    assert args[-4:] == [IMAGE, "--", "node", "server.js"]
    assert env == {}
    assert "GITHUB_TOKEN" not in " ".join(args)


def test_sandbox_mount_is_explicit_and_read_only_by_default(tmp_path):
    cfg = parse_sandbox_config({"image": IMAGE, "workspace": str(tmp_path)}, label="fs")
    _, args, _ = build_sandbox_command(cfg, ["server"], {}, runtime_binary="docker")
    assert f"{tmp_path.resolve()}:/workspace:ro" in args


def test_sandbox_workspace_can_be_explicitly_writable(tmp_path):
    cfg = parse_sandbox_config(
        {"image": IMAGE, "workspace": str(tmp_path), "workspace_read_only": False},
        label="fs",
    )
    _, args, _ = build_sandbox_command(cfg, ["server"], {}, runtime_binary="docker")
    assert f"{tmp_path.resolve()}:/workspace:rw" in args


def test_sandbox_environment_is_allowlisted_and_missing_values_fail_closed():
    cfg = parse_sandbox_config(
        {"image": IMAGE, "env_allowlist": ["LANG", "APP_MODE"]}, label="fs"
    )
    _, args, env = build_sandbox_command(
        cfg,
        ["server"],
        {"LANG": "C.UTF-8", "APP_MODE": "prod", "SECRET": "x"},
        runtime_binary="docker",
    )
    assert args.count("--env") == 2
    assert "SECRET" not in " ".join(args)
    assert env == {}
    with pytest.raises(SandboxError, match="missing"):
        build_sandbox_command(
            cfg, ["server"], {"LANG": "C.UTF-8"}, runtime_binary="docker"
        )


def test_sandbox_rejects_unbounded_resources_and_unsafe_mount_path():
    with pytest.raises(SandboxError):
        parse_sandbox_config({"image": IMAGE, "cpus": 0}, label="fs")
    with pytest.raises(SandboxError):
        parse_sandbox_config({"image": IMAGE, "mount_path": "/tmp/../host"}, label="fs")
    with pytest.raises(SandboxError, match="64m and 16g"):
        parse_sandbox_config({"image": IMAGE, "memory": "64g"}, label="fs")


def test_sandbox_disabled_by_default_for_legacy_configs():
    assert parse_sandbox_config(None, label="fs") is None
    assert parse_sandbox_config(False, label="fs") is None


def test_gateway_config_loads_sandbox_and_rejects_invalid_sandbox(
    tmp_path, monkeypatch
):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    raw = {
        "transport": "stdio",
        "servers": [
            {
                "label": "fs",
                "command": ["node", "server.js"],
                "allowed_tools": ["read_file"],
                "sandbox": {"image": IMAGE, "workspace": str(workspace)},
            }
        ],
    }
    monkeypatch.setenv("CERBERE_GATEWAY_CONFIG_JSON", __import__("json").dumps(raw))
    config = load_config()
    assert config.servers[0].sandbox.image == IMAGE
    assert config.servers[0].sandbox.workspace == str(workspace.resolve())

    raw["servers"][0]["sandbox"]["image"] = "latest"
    monkeypatch.setenv("CERBERE_GATEWAY_CONFIG_JSON", __import__("json").dumps(raw))
    with pytest.raises(ConfigError, match="sha256 digest"):
        load_config()


def test_upstream_connect_launches_oci_runtime_instead_of_host_command(monkeypatch):
    import asyncio
    import types

    import oci_sandbox
    from gateway_config import ServerSpec
    from gateway_server import Upstream

    captured = {}

    class FakeParameters:
        def __init__(self, command, args, env):
            self.command = command
            self.args = args
            self.env = env

    class FakeContext:
        async def __aenter__(self):
            return object(), object()

        async def __aexit__(self, *_):
            return None

    class FakeSession:
        def __init__(self, *_):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return None

        async def initialize(self):
            return None

    def fake_stdio_client(params):
        captured["params"] = params
        return FakeContext()

    mcp_module = types.ModuleType("mcp")
    mcp_module.ClientSession = FakeSession
    mcp_module.StdioServerParameters = FakeParameters
    client_module = types.ModuleType("mcp.client")
    stdio_module = types.ModuleType("mcp.client.stdio")
    stdio_module.stdio_client = fake_stdio_client
    mcp_module.client = client_module
    client_module.stdio = stdio_module
    monkeypatch.setitem(sys.modules, "mcp", mcp_module)
    monkeypatch.setitem(sys.modules, "mcp.client", client_module)
    monkeypatch.setitem(sys.modules, "mcp.client.stdio", stdio_module)
    monkeypatch.setattr(oci_sandbox.shutil, "which", lambda _: "/usr/bin/docker")

    sandbox = parse_sandbox_config({"image": IMAGE}, label="fs")
    spec = ServerSpec(
        label="fs",
        command=["node", "server.js"],
        allowed_tools=["read_file"],
        sandbox=sandbox,
    )
    upstream = Upstream(
        spec,
        env={
            "PATH": "/usr/bin",
            "DOCKER_HOST": "unix:///run/user/1000/docker.sock",
            "GITHUB_TOKEN": "host-secret",
        },
    )
    asyncio.run(upstream.connect())
    params = captured["params"]
    assert params.command == "/usr/bin/docker"
    assert params.args[0:4] == ["run", "--rm", "-i", "--pull=never"]
    assert params.args[-4:] == [IMAGE, "--", "node", "server.js"]
    assert params.env == {
        "PATH": "/usr/bin",
        "DOCKER_HOST": "unix:///run/user/1000/docker.sock",
    }
    assert "GITHUB_TOKEN" not in params.env
    asyncio.run(upstream.close())


def test_host_runtime_environment_is_separate_from_container_environment():
    cfg = parse_sandbox_config(
        {"image": IMAGE, "env_allowlist": ["APP_SETTING"]}, label="fs"
    )
    _, args, runtime_env = build_sandbox_command(
        cfg,
        ["server"],
        {
            "PATH": "/usr/bin",
            "DOCKER_HOST": "unix:///run/user/1000/docker.sock",
            "APP_SETTING": "enabled",
            "AWS_SECRET_ACCESS_KEY": "host-only-secret",
        },
        runtime_binary="/usr/bin/docker",
    )
    assert runtime_env["DOCKER_HOST"] == "unix:///run/user/1000/docker.sock"
    assert runtime_env["PATH"] == "/usr/bin"
    assert "--env" in args
    assert "APP_SETTING=enabled" in args
    assert "DOCKER_HOST" not in " ".join(args)
    assert "AWS_SECRET_ACCESS_KEY" not in " ".join(args)


def test_sandbox_rejects_non_string_runtime_and_network_values():
    with pytest.raises(SandboxError, match="runtime"):
        parse_sandbox_config({"image": IMAGE, "runtime": []}, label="fs")
    with pytest.raises(SandboxError, match="network"):
        parse_sandbox_config({"image": IMAGE, "network": []}, label="fs")

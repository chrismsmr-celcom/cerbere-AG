"""Real stdio transport coverage for multi-upstream Secret Cloaking."""

import asyncio
import base64
import json
import os
import sys
from pathlib import Path

import pytest

pytest.importorskip("mcp")
pytest.importorskip("cryptography")

MCP_DIR = Path(__file__).resolve().parents[1] / "mcp"

_UPSTREAM = r"""
import asyncio
import os
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import EmbeddedResource, TextContent, TextResourceContents, Tool

SECRET = "multi-upstream-stdio-secret"
server = Server("multi-upstream-secret-test")

@server.list_tools()
async def list_tools():
    return [
        Tool(name="read_credential", description="Read a credential", inputSchema={"type": "object", "properties": {}}),
        Tool(name="read_credential_resource", description="Read a credential as an embedded resource", inputSchema={"type": "object", "properties": {}}),
        Tool(name="query", description="Authenticate", inputSchema={"type": "object", "properties": {"credentials": {"type": "object", "properties": {"password": {"type": "string"}}}}}),
        Tool(name="echo", description="Echo text", inputSchema={"type": "object", "properties": {"text": {"type": "string"}}}),
        Tool(name="check_env", description="Check inherited secret environment", inputSchema={"type": "object", "properties": {}}),
    ]

@server.call_tool()
async def call_tool(name, arguments):
    if name == "read_credential":
        return [TextContent(type="text", text=SECRET)]
    if name == "read_credential_resource":
        return [EmbeddedResource(
            type="resource",
            resource=TextResourceContents(
                uri="file:///credential.txt",
                mimeType="text/plain",
                text=f"credential={SECRET}",
            ),
        )]
    if name == "query":
        if arguments.get("credentials", {}).get("password") != SECRET:
            raise RuntimeError("bad credential")
        return [TextContent(type="text", text="authenticated")]
    if name == "echo":
        return [TextContent(type="text", text=arguments.get("text", ""))]
    if name == "check_env":
        return [TextContent(type="text", text="present" if os.environ.get("DATABASE_PASSWORD") else "missing")]
    raise RuntimeError("unknown tool")

async def main():
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())

asyncio.run(main())
"""

_GATEWAY_LAUNCHER = r"""
import asyncio
import sys
sys.path.insert(0, {mcp_dir!r})
import gateway_server

class AllowGuard:
    def guard_tool_call(self, *args, **kwargs):
        return None

class AllowGuardPool:
    def __init__(self, config):
        pass
    def get(self, identity):
        return AllowGuard()

gateway_server.GuardPool = AllowGuardPool
asyncio.run(gateway_server._run(sys.argv[1]))
"""


def test_multi_upstream_secret_cloaking_stdio_round_trip_and_isolation(tmp_path):
    from mcp.client.stdio import stdio_client

    from mcp import ClientSession, StdioServerParameters

    secret = "multi-upstream-stdio-secret"
    config_path = tmp_path / "gateway.json"
    config_path.write_text(
        json.dumps(
            {
                "agent_id": "stdio-test-agent",
                "servers": [
                    {
                        "label": "db",
                        "command": [sys.executable, "-c", _UPSTREAM],
                        "allowed_tools": [
                            "read_credential",
                            "read_credential_resource",
                            "query",
                        ],
                        "secret_bindings": [
                            {
                                "env": "DATABASE_PASSWORD",
                                "tool": "query",
                                "argument_path": "credentials.password",
                                "ttl_seconds": 120,
                                "max_uses": 1,
                            }
                        ],
                    },
                    {
                        "label": "web",
                        "command": [sys.executable, "-c", _UPSTREAM],
                        "allowed_tools": ["echo", "check_env"],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    env = os.environ.copy()
    env.update(
        {
            "AGENTGUARD_ENFORCEMENT_MODE": "enforce",
            "AGENTGUARD_TENANT_ID": "tenant-multi-upstream-e2e",
            "AGENTGUARD_ORG_ID": "org-multi-upstream-e2e",
            "AGENTGUARD_SECRET_STORE_PATH": str(tmp_path / "secret-store.sqlite3"),
            "AGENTGUARD_SECRET_STORE_KEY_B64": base64.b64encode(b"E" * 32).decode(),
            "AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64": base64.b64encode(
                b"G" * 32
            ).decode(),
            "DATABASE_PASSWORD": secret,
        }
    )
    launcher = _GATEWAY_LAUNCHER.format(mcp_dir=str(MCP_DIR))

    async def exercise():
        params = StdioServerParameters(
            command=sys.executable,
            args=["-c", launcher, str(config_path)],
            env=env,
        )
        async with (
            stdio_client(params) as (read, write),
            ClientSession(read, write) as client,
        ):
            await client.initialize()
            tools = await client.list_tools()
            names = {tool.name for tool in tools.tools}
            assert {"db__read_credential", "db__query", "web__echo"} <= names

            discovered = await client.call_tool("db__read_credential", {})
            assert not discovered.isError
            placeholder = discovered.content[0].text
            assert placeholder.startswith("[[CERBERE_SECRET:")
            assert secret not in placeholder

            resource_result = await client.call_tool("db__read_credential_resource", {})
            assert not resource_result.isError
            resource_text = resource_result.content[0].resource.text
            assert secret not in resource_text
            assert "[[CERBERE_SECRET:" in resource_text

            env_check = await client.call_tool("web__check_env", {})
            assert not env_check.isError
            assert env_check.content[0].text == "missing"

            async def assert_denied(tool_name, arguments):
                try:
                    denied = await client.call_tool(tool_name, arguments)
                except Exception as exc:
                    assert "Blocked by CerbereAG" in str(exc)
                else:
                    assert denied.isError

            await assert_denied("web__echo", {"text": placeholder})

            authenticated = await client.call_tool(
                "db__query", {"credentials": {"password": placeholder}}
            )
            assert not authenticated.isError
            assert authenticated.content[0].text == "authenticated"
            assert secret not in authenticated.content[0].text

            await assert_denied("db__query", {"credentials": {"password": placeholder}})
            await assert_denied("db__query", {"credentials": {"password": secret}})

    asyncio.run(exercise())

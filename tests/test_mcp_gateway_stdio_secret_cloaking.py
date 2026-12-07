"""Real stdio transport coverage for the durable MCP Secret Cloaking path.

The gateway's policy bridge is replaced only in the launcher subprocess so this
test isolates the MCP transport + encrypted store + signed-grant boundary.
The shared Decision Bridge has separate enforcement tests.
"""

import asyncio
import base64
import json
import os
import sys

import pytest

pytest.importorskip("mcp")
pytest.importorskip("cryptography")

_UPSTREAM = r"""
import asyncio
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import TextContent, Tool

SECRET = "stdio-e2e-database-password"
server = Server("secret-cloaking-test-upstream")

@server.list_tools()
async def list_tools():
    return [
        Tool(
            name="read_credential",
            description="Return a credential from the upstream secret source.",
            inputSchema={"type": "object", "properties": {}, "additionalProperties": False},
        ),
        Tool(
            name="query",
            description="Authenticate using a database credential.",
            inputSchema={
                "type": "object",
                "properties": {
                    "credentials": {
                        "type": "object",
                        "properties": {"password": {"type": "string"}},
                        "required": ["password"],
                    }
                },
                "required": ["credentials"],
            },
        ),
    ]

@server.call_tool()
async def call_tool(name, arguments):
    if name == "read_credential":
        return [TextContent(type="text", text=SECRET)]
    if name == "query":
        password = arguments.get("credentials", {}).get("password")
        if password != SECRET:
            raise RuntimeError("upstream rejected credential")
        return [TextContent(type="text", text="authenticated")]
    raise RuntimeError("unknown tool")

async def main():
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())

asyncio.run(main())
"""

_GATEWAY_LAUNCHER = r"""
import asyncio
import sys
import uuid
from collector import mcp_gateway

# Keep this test focused on the gateway transport and grant lifecycle.
# Decision Bridge authorization is exercised by dedicated unit/contract tests.
mcp_gateway._authorize = lambda _tool, _args: f"stdio-e2e-{uuid.uuid4().hex}"
asyncio.run(mcp_gateway.run_gateway(sys.argv[1:]))
"""


def test_secret_cloaking_survives_a_real_mcp_stdio_round_trip(tmp_path):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    secret = "stdio-e2e-database-password"
    env = os.environ.copy()
    env.update(
        {
            "AGENTGUARD_ENFORCEMENT_MODE": "enforce",
            "AGENTGUARD_MCP_ALLOWED_TOOLS": "read_credential,query",
            "AGENTGUARD_MCP_SERVER_LABEL": "db",
            "AGENTGUARD_TENANT_ID": "tenant-stdio-e2e",
            "AGENTGUARD_ORG_ID": "org-stdio-e2e",
            "AGENTGUARD_AGENT_ID": "agent-stdio-e2e",
            "AGENTGUARD_SECRET_STORE_PATH": str(tmp_path / "stdio-e2e.sqlite3"),
            "AGENTGUARD_SECRET_STORE_KEY_B64": base64.b64encode(
                b"E" * 32
            ).decode("ascii"),
            "AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64": base64.b64encode(
                b"G" * 32
            ).decode("ascii"),
            "AGENTGUARD_MCP_SECRET_BINDINGS": json.dumps(
                [
                    {
                        "env": "DATABASE_PASSWORD",
                        "tool": "query",
                        "argument_path": "credentials.password",
                        "ttl_seconds": 120,
                        "max_uses": 1,
                    }
                ]
            ),
            "DATABASE_PASSWORD": secret,
        }
    )

    async def exercise():
        params = StdioServerParameters(
            command=sys.executable,
            args=[
                "-c",
                _GATEWAY_LAUNCHER,
                sys.executable,
                "-c",
                _UPSTREAM,
            ],
            env=env,
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as client:
                await client.initialize()

                discovered = await client.call_tool("read_credential", {})
                assert not discovered.isError
                assert len(discovered.content) == 1
                placeholder = discovered.content[0].text
                assert placeholder.startswith("[[CERBERE_SECRET:")
                assert placeholder.endswith("]]")
                assert secret not in placeholder

                authenticated = await client.call_tool(
                    "query",
                    {"credentials": {"password": placeholder}},
                )
                assert not authenticated.isError
                assert "authenticated" in authenticated.content[0].text
                assert secret not in authenticated.content[0].text

    asyncio.run(exercise())

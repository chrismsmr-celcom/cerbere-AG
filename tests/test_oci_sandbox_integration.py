"""Real Docker-backed MCP stdio smoke test for the OCI sandbox.

Run with AGENTGUARD_SANDBOX_INTEGRATION=1 after pulling python:3.11-alpine.
"""

import asyncio
import json
import os
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "mcp"))

from gateway_config import ServerSpec
from gateway_server import Upstream
from oci_sandbox import parse_sandbox_config

SERVER_SCRIPT = """
import json
import sys

for line in sys.stdin:
    try:
        message = json.loads(line)
    except Exception:
        continue
    if message.get("method") == "initialize":
        params = message.get("params", {})
        response = {
            "jsonrpc": "2.0",
            "id": message["id"],
            "result": {
                "protocolVersion": params.get("protocolVersion", "2024-11-05"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "cerbere-sandbox-smoke", "version": "1.0"},
            },
        }
        print(json.dumps(response), flush=True)
    elif message.get("method") == "ping" and "id" in message:
        print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": {}}), flush=True)
"""


@pytest.mark.skipif(
    os.getenv("AGENTGUARD_SANDBOX_INTEGRATION") != "1",
    reason="requires Docker and a pre-pulled Python test image",
)
def test_real_docker_sandbox_starts_mcp_stdio_upstream():
    docker = shutil.which("docker")
    if not docker:
        pytest.fail("Docker integration was enabled but docker is not on PATH")

    inspect = subprocess.run(
        [
            docker,
            "image",
            "inspect",
            "python:3.11-alpine",
            "--format",
            "{{json .RepoDigests}}",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    digests = json.loads(inspect.stdout)
    image = next((value for value in digests if "@sha256:" in value), None)
    if not image:
        pytest.fail("The pulled Python test image has no immutable RepoDigest")

    sandbox = parse_sandbox_config(
        {
            "runtime": "docker",
            "image": image,
            "network": "none",
            "memory": "256m",
            "cpus": 1,
            "pids_limit": 64,
        },
        label="smoke",
    )
    spec = ServerSpec(
        label="smoke",
        command=["python", "-B", "-u", "-c", SERVER_SCRIPT],
        allowed_tools=["*"],
        sandbox=sandbox,
    )
    upstream = Upstream(spec, env=os.environ.copy())

    async def exercise():
        await upstream.connect()
        try:
            assert upstream.session is not None
        finally:
            await upstream.close()

    asyncio.run(exercise())

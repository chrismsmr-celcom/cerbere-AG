"""Process-level restart coverage for durable MCP Secret Cloaking bindings."""

import base64
import json
import os
import subprocess
import sys

import pytest

pytest.importorskip("cryptography")

serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")
Ed25519PrivateKey = pytest.importorskip(
    "cryptography.hazmat.primitives.asymmetric.ed25519"
).Ed25519PrivateKey

_CHILD = r"""
import json
import sys

from collector import mcp_gateway as gateway
from agentguard.secret_store import operation_digest

mode = sys.argv[1]
old_grant = sys.argv[2] if len(sys.argv) > 2 else ""
context = gateway._build_secret_cloaking_context()
placeholder, binding = next(iter(context["references"].items()))
stored = binding["stored"]
tool_name = binding["tool_name"]
arguments = {"credentials": {"password": placeholder}}
attempt_id = f"restart-{mode}"

if mode == "first":
    resolved = gateway._resolve_secret_arguments(
        context, "query", arguments, attempt_id
    )[1]
    assert resolved["credentials"]["password"] == "process-restart-secret"
    digest = operation_digest(tool_name, arguments)
    grant = context["signer"].issue(
        reference_id=stored.reference_id,
        secret_version=stored.version,
        tenant_id=context["tenant_id"],
        org_id=context["org_id"],
        agent_id=context["agent_id"],
        session_id=context["session_id"],
        tool_name=tool_name,
        argument_path="credentials.password",
        operation_hash=digest,
        authorization_attempt_id="stale-attempt",
        audience=context["audience"],
    )
    print(json.dumps({"grant": grant, "digest": digest}))
elif mode == "second":
    try:
        context["store"].resolve_with_grant(
            old_grant,
            tenant_id=context["tenant_id"],
            org_id=context["org_id"],
            agent_id=context["agent_id"],
            session_id=context["session_id"],
            tool_name=tool_name,
            argument_path="credentials.password",
            operation_hash=operation_digest(tool_name, arguments),
            authorization_attempt_id="stale-attempt",
        )
    except PermissionError as exc:
        assert "scope mismatch" in str(exc).lower()
    else:
        raise AssertionError("grant from previous gateway process was accepted")

    resolved = gateway._resolve_secret_arguments(
        context, "query", arguments, attempt_id
    )[1]
    assert resolved["credentials"]["password"] == "process-restart-secret"
    print(json.dumps({"status": "second-use-ok"}))
elif mode == "third":
    try:
        gateway._resolve_secret_arguments(context, "query", arguments, attempt_id)
    except PermissionError as exc:
        assert "usage limit exhausted" in str(exc).lower()
        print(json.dumps({"status": "quota-preserved"}))
    else:
        raise AssertionError("quota reset after gateway process restart")
else:
    raise AssertionError("unknown test mode")
"""


def test_gateway_process_restart_preserves_quota_and_session_scope(tmp_path):
    private_key = Ed25519PrivateKey.generate()
    raw_private_key = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    env = os.environ.copy()
    env.update(
        {
            "AGENTGUARD_ENFORCEMENT_MODE": "enforce",
            "AGENTGUARD_MCP_SERVER_LABEL": "db",
            "AGENTGUARD_TENANT_ID": "tenant-process-test",
            "AGENTGUARD_ORG_ID": "org-process-test",
            "AGENTGUARD_AGENT_ID": "agent-process-test",
            "AGENTGUARD_SECRET_STORE_PATH": str(tmp_path / "gateway-secrets.sqlite3"),
            "AGENTGUARD_SECRET_STORE_KEY_B64": base64.b64encode(b"R" * 32).decode(
                "ascii"
            ),
            "AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64": base64.b64encode(
                raw_private_key
            ).decode("ascii"),
            "AGENTGUARD_MCP_SECRET_BINDINGS": json.dumps(
                [
                    {
                        "env": "PROCESS_RESTART_SECRET",
                        "tool": "query",
                        "argument_path": "credentials.password",
                        "max_uses": 2,
                        "ttl_seconds": 300,
                    }
                ]
            ),
            "PROCESS_RESTART_SECRET": "process-restart-secret",
        }
    )

    def run_process(mode, grant=""):
        completed = subprocess.run(
            [sys.executable, "-c", _CHILD, mode, grant],
            cwd=os.getcwd(),
            env=env,
            text=True,
            capture_output=True,
            timeout=20,
            check=False,
        )
        assert completed.returncode == 0, (
            f"gateway subprocess {mode!r} failed: {completed.stderr}"
        )
        return json.loads(completed.stdout.strip().splitlines()[-1])

    first = run_process("first")
    second = run_process("second", first["grant"])
    third = run_process("third")

    assert second["status"] == "second-use-ok"
    assert third["status"] == "quota-preserved"

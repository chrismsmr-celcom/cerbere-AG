"""
Gateway MCP: chaque appel est évalué par le bridge partagé avant forwarding.

Ces tests vérifient le contrat d'adaptation; les tests du bridge couvrent
les décisions AgentGuard et leur comportement fail-closed.
"""

import base64
import importlib
import os
import sys

import pytest

from agentguard import SecurityException
from agentguard.secret_registry import SecretRegistry


def _load_gateway(monkeypatch, allowed_tools="read_file", label="fs"):
    monkeypatch.setenv("AGENTGUARD_MCP_ALLOWED_TOOLS", allowed_tools)
    monkeypatch.setenv("AGENTGUARD_MCP_SERVER_LABEL", label)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if root not in sys.path:
        sys.path.insert(0, root)
    from collector import mcp_gateway

    return importlib.reload(mcp_gateway)


def _set_durable_secret_keys(monkeypatch, tmp_path):
    monkeypatch.setenv(
        "AGENTGUARD_SECRET_STORE_PATH", str(tmp_path / "secret-store.sqlite3")
    )
    monkeypatch.setenv(
        "AGENTGUARD_SECRET_STORE_KEY_B64", base64.b64encode(b"K" * 32).decode("ascii")
    )
    monkeypatch.setenv(
        "AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64",
        base64.b64encode(b"S" * 32).decode("ascii"),
    )


def test_unlisted_tool_is_refused_before_any_forward(monkeypatch):
    mod = _load_gateway(monkeypatch, allowed_tools="read_file")
    from agentguard.integrations import decision_bridge

    def deny_unlisted(event, **kwargs):
        if event.tool_name != "mcp:fs:read_file":
            raise SecurityException("tool not allowlisted")

    monkeypatch.setattr(decision_bridge, "authorize_native_event", deny_unlisted)
    with pytest.raises(SecurityException, match="not allowlisted"):
        mod._authorize("rm_rf", {"path": "/"})


def test_tool_from_another_server_label_is_refused(monkeypatch):
    mod = _load_gateway(monkeypatch, allowed_tools="read_file", label="fs")
    from agentguard.integrations import decision_bridge

    def deny_unlisted(event, **kwargs):
        if event.tool_name != "mcp:fs:read_file":
            raise SecurityException("tool not allowlisted")

    monkeypatch.setattr(decision_bridge, "authorize_native_event", deny_unlisted)
    with pytest.raises(SecurityException, match="not allowlisted"):
        mod._authorize("mcp:github:create_issue", {})


def test_explicit_environment_secret_binding_cloaks_result_and_resolves_at_tool_boundary(
    monkeypatch, tmp_path
):
    mod = _load_gateway(monkeypatch, allowed_tools="query", label="db")
    monkeypatch.setenv("AGENTGUARD_TENANT_ID", "tenant-a")
    monkeypatch.setenv("AGENTGUARD_ORG_ID", "org-a")
    monkeypatch.setenv("AGENTGUARD_AGENT_ID", "agent-a")
    _set_durable_secret_keys(monkeypatch, tmp_path)
    monkeypatch.setenv("DATABASE_PASSWORD", "db-password-test-value")
    monkeypatch.setenv(
        "AGENTGUARD_MCP_SECRET_BINDINGS",
        '[{"env":"DATABASE_PASSWORD","tool":"query",'
        '"argument_path":"credentials.password","max_uses":2}]',
    )

    context = mod._build_secret_cloaking_context()
    placeholder = next(iter(context["references"]))

    assert placeholder.startswith("[[CERBERE_SECRET:")
    assert "db-password-test-value" not in placeholder

    authorizations = []

    def authorize(tool_name, arguments):
        authorizations.append((tool_name, arguments))
        return "attempt-123"

    monkeypatch.setattr(mod, "_authorize", authorize)
    authorized_arguments = {"credentials": {"password": placeholder}}
    attempt_id = mod._authorize("query", authorized_arguments)
    cloaker, forwarded = mod._resolve_secret_arguments(
        context,
        "query",
        authorized_arguments,
        attempt_id,
    )

    assert forwarded == {"credentials": {"password": "db-password-test-value"}}
    assert authorizations == [("query", authorized_arguments)]
    assert cloaker.cloak_text("returned db-password-test-value") == (
        f"returned {placeholder}"
    )


def test_secret_cloaking_requires_trusted_tenant_and_org(monkeypatch):
    mod = _load_gateway(monkeypatch)
    monkeypatch.delenv("AGENTGUARD_TENANT_ID", raising=False)
    monkeypatch.delenv("AGENTGUARD_ORG_ID", raising=False)
    monkeypatch.setenv("DATABASE_PASSWORD", "db-password-test-value")
    monkeypatch.setenv(
        "AGENTGUARD_MCP_SECRET_BINDINGS",
        '[{"env":"DATABASE_PASSWORD","tool":"query",'
        '"argument_path":"credentials.password"}]',
    )

    with pytest.raises(ValueError, match="AGENTGUARD_TENANT_ID"):
        mod._build_secret_cloaking_context()


def test_secret_cloaking_rejects_missing_source_environment_variable(
    monkeypatch, tmp_path
):
    mod = _load_gateway(monkeypatch)
    monkeypatch.setenv("AGENTGUARD_TENANT_ID", "tenant-a")
    monkeypatch.setenv("AGENTGUARD_ORG_ID", "org-a")
    _set_durable_secret_keys(monkeypatch, tmp_path)
    monkeypatch.delenv("MISSING_DATABASE_PASSWORD", raising=False)
    monkeypatch.setenv(
        "AGENTGUARD_MCP_SECRET_BINDINGS",
        '[{"env":"MISSING_DATABASE_PASSWORD","tool":"query",'
        '"argument_path":"credentials.password"}]',
    )

    with pytest.raises(ValueError, match="MISSING_DATABASE_PASSWORD"):
        mod._build_secret_cloaking_context()


def test_bound_secret_is_removed_from_upstream_process_environment(
    monkeypatch, tmp_path
):
    mod = _load_gateway(monkeypatch)
    monkeypatch.setenv("AGENTGUARD_TENANT_ID", "tenant-a")
    monkeypatch.setenv("AGENTGUARD_ORG_ID", "org-a")
    _set_durable_secret_keys(monkeypatch, tmp_path)
    monkeypatch.setenv("DATABASE_PASSWORD", "db-password-test-value")
    monkeypatch.setenv("KEEP_NON_SECRET_SETTING", "safe-value")
    monkeypatch.setenv(
        "AGENTGUARD_MCP_SECRET_BINDINGS",
        '[{"env":"DATABASE_PASSWORD","tool":"query",'
        '"argument_path":"credentials.password"}]',
    )

    context = mod._build_secret_cloaking_context()
    upstream_env = mod._build_upstream_environment(context)

    assert "DATABASE_PASSWORD" not in upstream_env
    assert "AGENTGUARD_MCP_SECRET_BINDINGS" not in upstream_env
    assert "AGENTGUARD_SECRET_STORE_KEY_B64" not in upstream_env
    assert "AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64" not in upstream_env
    assert upstream_env["KEEP_NON_SECRET_SETTING"] == "safe-value"


def test_duplicate_secret_source_binding_is_rejected(monkeypatch, tmp_path):
    mod = _load_gateway(monkeypatch)
    monkeypatch.setenv("AGENTGUARD_TENANT_ID", "tenant-a")
    monkeypatch.setenv("AGENTGUARD_ORG_ID", "org-a")
    _set_durable_secret_keys(monkeypatch, tmp_path)
    monkeypatch.setenv("DATABASE_PASSWORD", "db-password-test-value")
    monkeypatch.setenv(
        "AGENTGUARD_MCP_SECRET_BINDINGS",
        '[{"env":"DATABASE_PASSWORD","tool":"query",'
        '"argument_path":"credentials.password"},'
        '{"env":"DATABASE_PASSWORD","tool":"admin",'
        '"argument_path":"credentials.password"}]',
    )

    with pytest.raises(ValueError, match="one binding"):
        mod._build_secret_cloaking_context()


def test_raw_secret_is_rejected_before_shared_policy_bridge(monkeypatch, tmp_path):
    mod = _load_gateway(monkeypatch, allowed_tools="query", label="db")
    monkeypatch.setenv("AGENTGUARD_TENANT_ID", "tenant-a")
    monkeypatch.setenv("AGENTGUARD_ORG_ID", "org-a")
    _set_durable_secret_keys(monkeypatch, tmp_path)
    monkeypatch.setenv("DATABASE_PASSWORD", "db-password-test-value")
    monkeypatch.setenv(
        "AGENTGUARD_MCP_SECRET_BINDINGS",
        '[{"env":"DATABASE_PASSWORD","tool":"query",'
        '"argument_path":"credentials.password"}]',
    )
    context = mod._build_secret_cloaking_context()
    bridge_calls = []

    def authorize(tool_name, arguments):
        bridge_calls.append((tool_name, arguments))

    monkeypatch.setattr(mod, "_authorize", authorize)

    with pytest.raises(PermissionError, match="Raw registered secret"):
        mod._validate_secret_arguments(
            context,
            "query",
            {"credentials": {"password": "db-password-test-value"}},
        )

    assert bridge_calls == []


def test_authorize_returns_local_attempt_id_and_attaches_it_to_event(monkeypatch):
    mod = _load_gateway(monkeypatch, allowed_tools="query", label="db")
    from agentguard.integrations import decision_bridge

    captured = {}

    def allow(event, **kwargs):
        captured["event"] = event

    monkeypatch.setattr(decision_bridge, "authorize_native_event", allow)
    attempt_id = mod._authorize(
        "query",
        {
            "credentials": {
                "password": "[[CERBERE_SECRET:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA]]"
            }
        },
    )

    assert attempt_id.startswith("mcp-authorization-")
    assert captured["event"].metadata["authorization_attempt_id"] == attempt_id


def test_secret_cloaking_refuses_observe_mode(monkeypatch):
    mod = _load_gateway(monkeypatch)
    monkeypatch.setenv("AGENTGUARD_ENFORCEMENT_MODE", "observe")
    monkeypatch.setenv("AGENTGUARD_TENANT_ID", "tenant-a")
    monkeypatch.setenv("AGENTGUARD_ORG_ID", "org-a")
    monkeypatch.setenv("DATABASE_PASSWORD", "db-password-test-value")
    monkeypatch.setenv(
        "AGENTGUARD_MCP_SECRET_BINDINGS",
        '[{"env":"DATABASE_PASSWORD","tool":"query",'
        '"argument_path":"credentials.password"}]',
    )

    with pytest.raises(
        ValueError, match="requires AGENTGUARD_ENFORCEMENT_MODE=enforce"
    ):
        mod._build_secret_cloaking_context()


def test_mcp_text_content_is_copied_with_registered_secret_cloaked(monkeypatch):
    mod = _load_gateway(monkeypatch, allowed_tools="query", label="db")
    from mcp.types import TextContent

    context = {"registry": SecretRegistry()}
    reference = context["registry"].register(
        "db-password-test-value",
        tenant_id="tenant-a",
        org_id="org-a",
        agent_id="agent-a",
        session_id="session-a",
        source_type="environment",
        source_id="DATABASE_PASSWORD",
        allowed_tools={"mcp:db:query"},
        allowed_argument_paths={"credentials.password"},
    )
    from agentguard.integrations.mcp_secret_cloaking import MCPSecretCloaker

    cloaker = MCPSecretCloaker(
        context["registry"],
        tenant_id="tenant-a",
        org_id="org-a",
        agent_id="agent-a",
        session_id="session-a",
        policy_authorizer=lambda **_: True,
    )
    original = TextContent(type="text", text="connected with db-password-test-value")

    protected = mod._cloak_mcp_content([original], cloaker)

    assert protected[0].text == f"connected with {reference.placeholder}"
    assert original.text == "connected with db-password-test-value"

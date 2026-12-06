"""
Gateway MCP: chaque appel est évalué par le bridge partagé avant forwarding.
Ces tests vérifient le contrat d'adaptation; les tests du bridge couvrent
les décisions AgentGuard et leur comportement fail-closed.
"""
import importlib
import os
import sys

from agentguard import SecurityException


def _load_gateway(monkeypatch, allowed_tools="read_file", label="fs"):
    monkeypatch.setenv("AGENTGUARD_MCP_ALLOWED_TOOLS", allowed_tools)
    monkeypatch.setenv("AGENTGUARD_MCP_SERVER_LABEL", label)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if root not in sys.path:
        sys.path.insert(0, root)
    from collector import mcp_gateway
    return importlib.reload(mcp_gateway)


def test_unlisted_tool_is_refused_before_any_forward(monkeypatch):
    mod = _load_gateway(monkeypatch, allowed_tools="read_file")
    from agentguard.integrations import decision_bridge

    def deny_unlisted(event, **kwargs):
        if event.tool_name != "mcp:fs:read_file":
            raise SecurityException("tool not allowlisted")

    monkeypatch.setattr(decision_bridge, "authorize_native_event", deny_unlisted)
    import pytest
    with pytest.raises(SecurityException, match="not allowlisted"):
        mod._authorize("rm_rf", {"path": "/"})


def test_tool_from_another_server_label_is_refused(monkeypatch):
    mod = _load_gateway(monkeypatch, allowed_tools="read_file", label="fs")
    from agentguard.integrations import decision_bridge

    def deny_unlisted(event, **kwargs):
        if event.tool_name != "mcp:fs:read_file":
            raise SecurityException("tool not allowlisted")

    monkeypatch.setattr(decision_bridge, "authorize_native_event", deny_unlisted)
    import pytest
    with pytest.raises(SecurityException, match="not allowlisted"):
        mod._authorize("mcp:github:create_issue", {})

from __future__ import annotations

from types import SimpleNamespace

import pytest

from collector import mcp_gateway


def test_mcp_allowlist_requires_explicit_configuration() -> None:
    with pytest.raises(ValueError, match="must explicitly list"):
        mcp_gateway._build_allowed_tools("")


def test_mcp_allowlist_prefixes_server_and_tool_names() -> None:
    assert mcp_gateway._build_allowed_tools("read_file, write_file") == [
        "mcp:upstream:read_file",
        "mcp:upstream:write_file",
    ]


def test_mcp_allowlist_wildcard_must_be_exclusive() -> None:
    with pytest.raises(ValueError, match="cannot be combined"):
        mcp_gateway._build_allowed_tools("*,read_file")


def test_mcp_authorization_uses_shared_bridge_and_preserves_gateway_policies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AGENTGUARD_MCP_ALLOWED_TOOLS", "read_file,write_file")
    captured: dict = {}

    def fake_authorize(event, **kwargs) -> None:
        captured["event"] = event
        captured["kwargs"] = kwargs

    from agentguard.integrations import decision_bridge

    monkeypatch.setattr(decision_bridge, "authorize_native_event", fake_authorize)
    mcp_gateway._authorize("read_file", {"path": "/tmp/example.txt"})

    event = captured["event"]
    assert event.event_kind == "tool.pre"
    assert event.event_name == "tools/call"
    assert event.tool_name == "mcp:upstream:read_file"
    assert event.arguments == {"path": "/tmp/example.txt"}
    assert captured["kwargs"]["integration_id"] == "mcp-gateway"
    assert captured["kwargs"]["default_agent_id"] == "mcp-client"
    assert captured["kwargs"]["guard_options"]["policies"] == [
        {
            "type": "tool_whitelist",
            "allowed_tools": [
                "mcp:upstream:read_file",
                "mcp:upstream:write_file",
            ],
        }
    ]
    assert captured["kwargs"]["guard_options"]["block_on_high"] is True


def test_mcp_authorization_propagates_bridge_denial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AGENTGUARD_MCP_ALLOWED_TOOLS", "read_file")

    from agentguard.integrations import decision_bridge

    def deny(*args, **kwargs) -> None:
        raise RuntimeError("policy denied")

    monkeypatch.setattr(decision_bridge, "authorize_native_event", deny)
    with pytest.raises(RuntimeError, match="policy denied"):
        mcp_gateway._authorize("read_file", {"path": "/tmp/secret.txt"})


def test_shared_bridge_passes_adapter_policy_options_to_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agentguard.integrations.decision_bridge import authorize_native_event

    monkeypatch.setenv("AGENTGUARD_API_KEY", "ag-test")
    monkeypatch.setenv("AGENTGUARD_COLLECTOR_URL", "http://collector.test")
    monkeypatch.setenv("AGENTGUARD_ENFORCEMENT_MODE", "enforce")
    captured: dict = {}

    class Guard:
        def guard_tool_call(self, *args, **kwargs) -> None:
            captured["tool"] = args[0]
            captured["params"] = kwargs["params"]

    def factory(**kwargs):
        captured["factory_kwargs"] = kwargs
        return Guard()

    event = SimpleNamespace(
        event_kind="tool.pre",
        event_name="tools/call",
        tool_name="mcp:upstream:read_file",
        arguments={"path": "/tmp/example.txt"},
        session_id=None,
        metadata={},
    )
    options = {
        "policies": [
            {"type": "tool_whitelist", "allowed_tools": ["mcp:upstream:read_file"]}
        ],
        "max_budget": 3.0,
        "block_on_high": True,
    }

    authorize_native_event(
        event,
        integration_id="mcp-gateway",
        default_agent_id="mcp-client",
        guard_factory=factory,
        guard_options=options,
    )

    assert captured["factory_kwargs"]["policies"] == options["policies"]
    assert captured["factory_kwargs"]["max_budget"] == 3.0
    assert captured["factory_kwargs"]["wait_for_approval"] is True
    assert captured["tool"] == "mcp:upstream:read_file"


def test_adapter_options_cannot_override_bridge_enforcement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agentguard.integrations.decision_bridge import authorize_native_event

    monkeypatch.setenv("AGENTGUARD_API_KEY", "ag-test")
    monkeypatch.setenv("AGENTGUARD_COLLECTOR_URL", "http://collector.test")
    monkeypatch.setenv("AGENTGUARD_ENFORCEMENT_MODE", "enforce")

    event = SimpleNamespace(
        event_kind="tool.pre",
        event_name="tools/call",
        tool_name="mcp:upstream:read_file",
        arguments={},
        session_id=None,
        metadata={},
    )
    with pytest.raises(ValueError, match="cannot override"):
        authorize_native_event(
            event,
            integration_id="mcp-gateway",
            default_agent_id="mcp-client",
            guard_factory=lambda **kwargs: object(),
            guard_options={"wait_for_approval": False},
        )

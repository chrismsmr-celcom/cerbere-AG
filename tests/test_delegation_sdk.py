import pytest

from agentguard.exceptions import SecurityException
from agentguard.sdk import AgentGuard


class Response:
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self._payload = payload
    def json(self):
        return self._payload


def test_sdk_verifies_delegated_scope_before_tool_execution(monkeypatch):
    captured = {}
    def post(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return Response(200, {"authorized": True})
    monkeypatch.setattr("agentguard.sdk.requests.post", post)
    guard = AgentGuard(
        collector_url="https://collector.example",
        api_key="agent-api-key",
        delegation_token="signed-delegation",
    )
    guard._verify_delegated_scope("read_file")
    assert captured["url"].endswith("/api/governance/delegations/verify")
    assert captured["json"]["scope"] == "tool.read_file"
    assert captured["json"]["delegation_token"] == "signed-delegation"


def test_sdk_fails_closed_when_delegated_scope_is_denied(monkeypatch):
    monkeypatch.setattr(
        "agentguard.sdk.requests.post",
        lambda *args, **kwargs: Response(403, {"authorized": False}),
    )
    guard = AgentGuard(
        collector_url="https://collector.example",
        api_key="agent-api-key",
        delegation_token="revoked-delegation",
    )
    with pytest.raises(SecurityException, match="does not permit"):
        guard._verify_delegated_scope("delete_database")


def test_sdk_fails_closed_when_delegation_verification_is_unavailable(monkeypatch):
    def unavailable(*args, **kwargs):
        raise TimeoutError("collector timeout")
    monkeypatch.setattr("agentguard.sdk.requests.post", unavailable)
    guard = AgentGuard(
        collector_url="https://collector.example",
        api_key="agent-api-key",
        delegation_token="delegation",
    )
    with pytest.raises(SecurityException, match="could not be verified"):
        guard._verify_delegated_scope("read_file")


def test_sdk_checks_that_agent_is_not_delegated_even_without_a_token(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_DELEGATION_ENFORCEMENT", "true")
    captured = {}
    def post(url, **kwargs):
        captured.update(kwargs)
        return Response(403, {"authorized": False, "error": "Delegated agent must present its signed authority token"})
    monkeypatch.setattr("agentguard.sdk.requests.post", post)
    guard = AgentGuard(
        collector_url="https://collector.example",
        api_key="ag_ten_org_agt_0123456789abcdef0123456789abcdef",
    )
    with pytest.raises(SecurityException, match="does not permit"):
        guard._verify_delegated_scope("delete_database")
    assert captured["json"] == {"scope": "tool.delete_database"}


def test_sdk_root_agent_is_verified_without_a_delegation_token(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_DELEGATION_ENFORCEMENT", "true")
    captured = {}
    def post(url, **kwargs):
        captured.update(kwargs)
        return Response(200, {"authorized": True, "delegated": False})
    monkeypatch.setattr("agentguard.sdk.requests.post", post)
    guard = AgentGuard(
        collector_url="https://collector.example",
        api_key="ag_ten_org_agt_abcdef0123456789abcdef0123456789",
    )
    guard._verify_delegated_scope("read_file")
    assert captured["json"] == {"scope": "tool.read_file"}

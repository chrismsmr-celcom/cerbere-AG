import pytest

from agentguard.models import SecurityException
from agentguard.sdk import AgentGuard


class DummyGuard:
    api_key = "child-api-key"
    collector_url = "https://collector.example"
    collector_timeout = 5.0

    def _headers(self):
        return {"X-API-Key": "child-api-key"}


def test_delegated_sdk_fails_closed_without_grant_id(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_PARENT_AGENT_ID", "parent-agent")
    monkeypatch.delenv("AGENTGUARD_DELEGATION_ID", raising=False)

    class Response:
        status_code = 403

        def raise_for_status(self):
            raise AssertionError("403 is handled as a policy denial")

        def json(self):
            return {"allowed": False}

    monkeypatch.setattr("agentguard.sdk.requests.post", lambda *a, **k: Response())
    with pytest.raises(SecurityException, match="independent-root mode"):
        AgentGuard._verify_delegated_tool_scope(DummyGuard(), "Read")


def test_delegated_sdk_checks_scope_synchronously(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_PARENT_AGENT_ID", "parent-agent")
    monkeypatch.setenv("AGENTGUARD_DELEGATION_ID", "grant-123")
    captured = {}

    class Response:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {"allowed": True}

    def fake_post(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return Response()

    monkeypatch.setattr("agentguard.sdk.requests.post", fake_post)
    AgentGuard._verify_delegated_tool_scope(DummyGuard(), "Read")
    assert captured["url"].endswith("/api/security/delegations/authorize")
    assert captured["json"]["scope"] == "tools.read"
    assert captured["json"]["parent_agent_id"] == "parent-agent"
    assert captured["headers"]["X-API-Key"] == "child-api-key"


def test_delegated_sdk_denies_revoked_scope(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_PARENT_AGENT_ID", "parent-agent")
    monkeypatch.setenv("AGENTGUARD_DELEGATION_ID", "revoked-grant")

    class Response:
        status_code = 403

        def raise_for_status(self):
            raise AssertionError("403 is handled as a policy denial")

        def json(self):
            return {"allowed": False}

    monkeypatch.setattr("agentguard.sdk.requests.post", lambda *a, **k: Response())
    with pytest.raises(SecurityException, match="absent, expired or revoked"):
        AgentGuard._verify_delegated_tool_scope(DummyGuard(), "Shell")


def test_root_sdk_also_checks_server_side_delegation_requirement(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_DELEGATION_ENFORCEMENT", "true")
    monkeypatch.delenv("AGENTGUARD_PARENT_AGENT_ID", raising=False)
    monkeypatch.delenv("AGENTGUARD_DELEGATION_ID", raising=False)
    captured = {}

    class Response:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {"allowed": True, "delegation_required": False}

    def fake_post(url, **kwargs):
        captured.update(kwargs)
        return Response()

    monkeypatch.setattr("agentguard.sdk.requests.post", fake_post)
    AgentGuard._verify_delegated_tool_scope(DummyGuard(), "Read")
    assert captured["json"]["parent_agent_id"] == ""
    assert captured["json"]["delegation_id"] == ""


def test_uncredentialed_local_sdk_mode_does_not_claim_delegated_authority(monkeypatch):
    monkeypatch.delenv("AGENTGUARD_PARENT_AGENT_ID", raising=False)
    monkeypatch.delenv("AGENTGUARD_DELEGATION_ID", raising=False)

    class OfflineGuard(DummyGuard):
        api_key = None

    def unexpected_post(*args, **kwargs):
        raise AssertionError("offline mode must not call the collector")

    monkeypatch.setattr("agentguard.sdk.requests.post", unexpected_post)
    AgentGuard._verify_delegated_tool_scope(OfflineGuard(), "Read")


def test_root_sdk_preserves_legacy_behavior_when_enforcement_is_disabled(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_DELEGATION_ENFORCEMENT", "false")
    monkeypatch.delenv("AGENTGUARD_PARENT_AGENT_ID", raising=False)
    monkeypatch.delenv("AGENTGUARD_DELEGATION_ID", raising=False)

    def unexpected_post(*args, **kwargs):
        raise AssertionError("disabled root enforcement must not call the collector")

    monkeypatch.setattr("agentguard.sdk.requests.post", unexpected_post)
    AgentGuard._verify_delegated_tool_scope(DummyGuard(), "Read")

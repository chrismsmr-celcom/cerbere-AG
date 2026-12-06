from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from agentguard.integrations.decision_bridge import (
    authorize_native_event,
    enforcement_mode,
)


def _event(event_kind: str = "tool.pre") -> SimpleNamespace:
    return SimpleNamespace(
        event_kind=event_kind,
        event_name="PreToolUse" if event_kind == "tool.pre" else "PostToolUse",
        tool_name="Shell",
        arguments={"command": "echo safe"},
        metadata={"host_event_name": "PostToolUse"},
        session_id="session-123",
    )


def _credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTGUARD_API_KEY", "ag-test")
    monkeypatch.setenv("AGENTGUARD_COLLECTOR_URL", "http://collector.test")


def test_enforcement_mode_defaults_to_enforce(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGENTGUARD_ENFORCEMENT_MODE", raising=False)
    assert enforcement_mode() == "enforce"


@pytest.mark.parametrize("mode", ["observe", "enforce"])
def test_enforcement_mode_accepts_supported_values(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    monkeypatch.setenv("AGENTGUARD_ENFORCEMENT_MODE", mode)
    assert enforcement_mode() == mode


def test_invalid_enforcement_mode_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTGUARD_ENFORCEMENT_MODE", "sometimes")
    with pytest.raises(RuntimeError, match="must be 'observe' or 'enforce'"):
        enforcement_mode()


def test_enforce_requires_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTGUARD_ENFORCEMENT_MODE", "enforce")
    monkeypatch.delenv("AGENTGUARD_API_KEY", raising=False)
    monkeypatch.delenv("AGENTGUARD_COLLECTOR_URL", raising=False)

    with pytest.raises(RuntimeError, match="refusing unverified execution"):
        authorize_native_event(
            _event(), integration_id="codex", default_agent_id="codex"
        )


def test_observe_allows_when_credentials_are_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AGENTGUARD_ENFORCEMENT_MODE", "observe")
    monkeypatch.delenv("AGENTGUARD_API_KEY", raising=False)
    monkeypatch.delenv("AGENTGUARD_COLLECTOR_URL", raising=False)

    authorize_native_event(
        _event(), integration_id="codex", default_agent_id="codex"
    )


def test_enforce_propagates_policy_denial(monkeypatch: pytest.MonkeyPatch) -> None:
    _credentials(monkeypatch)
    monkeypatch.setenv("AGENTGUARD_ENFORCEMENT_MODE", "enforce")
    guard = Mock()
    guard.guard_tool_call.side_effect = RuntimeError("policy denied")

    def factory(**kwargs):
        return guard

    with pytest.raises(RuntimeError, match="policy denied"):
        authorize_native_event(
            _event(),
            integration_id="codex",
            default_agent_id="codex",
            guard_factory=factory,
        )
    assert guard.guard_tool_call.call_count == 1


def test_observe_records_policy_failure_without_blocking(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _credentials(monkeypatch)
    monkeypatch.setenv("AGENTGUARD_ENFORCEMENT_MODE", "observe")
    guard = Mock()
    guard.guard_tool_call.side_effect = RuntimeError("would be denied")

    def factory(**kwargs):
        assert kwargs["wait_for_approval"] is False
        return guard

    authorize_native_event(
        _event(),
        integration_id="claude-code",
        default_agent_id="coding-agent",
        guard_factory=factory,
    )


def test_observe_bridge_initialization_failure_does_not_block(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _credentials(monkeypatch)
    monkeypatch.setenv("AGENTGUARD_ENFORCEMENT_MODE", "observe")

    def factory(**kwargs):
        raise RuntimeError("collector unavailable")

    authorize_native_event(
        _event(),
        integration_id="cursor",
        default_agent_id="coding-agent",
        guard_factory=factory,
    )


def test_enforce_bridge_initialization_failure_blocks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _credentials(monkeypatch)
    monkeypatch.setenv("AGENTGUARD_ENFORCEMENT_MODE", "enforce")

    def factory(**kwargs):
        raise RuntimeError("collector unavailable")

    with pytest.raises(RuntimeError, match="collector unavailable"):
        authorize_native_event(
            _event(),
            integration_id="cursor",
            default_agent_id="coding-agent",
            guard_factory=factory,
        )


def test_post_tool_telemetry_failure_never_retroactively_blocks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _credentials(monkeypatch)
    monkeypatch.setenv("AGENTGUARD_ENFORCEMENT_MODE", "enforce")
    guard = Mock()
    guard._emit_agent_event.side_effect = RuntimeError("telemetry unavailable")

    authorize_native_event(
        _event("tool.result"),
        integration_id="codex",
        default_agent_id="codex",
        guard_factory=lambda **kwargs: guard,
    )
    guard.guard_tool_call.assert_not_called()
    guard.flush.assert_not_called()

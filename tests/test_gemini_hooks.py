from agentguard.integrations.gemini_hooks import authorize


def test_gemini_hook_denies_invalid_payload():
    allowed, reason = authorize({"tool_input": {}})
    assert allowed is False
    assert "missing" in reason.lower()


def test_gemini_hook_uses_shared_decision_bridge(monkeypatch):
    calls = []

    def fake_authorize(event, **kwargs):
        calls.append((event, kwargs))

    monkeypatch.setattr(
        "agentguard.integrations.decision_bridge.authorize_native_event",
        fake_authorize,
    )
    allowed, _ = authorize(
        {
            "tool_name": "run_shell_command",
            "tool_input": {"command": "git status"},
            "session_id": "session-1",
        }
    )
    assert allowed is True
    assert calls[0][1]["integration_id"] == "gemini-cli"
    assert calls[0][0].event_kind == "tool.pre"

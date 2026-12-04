import json
from unittest.mock import Mock

from agentguard.byok import DirectBYOKJudge, _parse_verdict
from agentguard.judges import JudgeVerdict


def test_parse_verdict_accepts_structured_attack():
    verdict, reason = _parse_verdict(
        '{"verdict":"ATTACK","reason":"indirect injection"}'
    )
    assert verdict is JudgeVerdict.ATTACK
    assert reason == "indirect injection"


def test_unknown_verdict_is_rejected():
    try:
        _parse_verdict('{"verdict":"MAYBE","reason":"unknown"}')
    except ValueError as exc:
        assert "unsupported verdict" in str(exc)
    else:
        raise AssertionError("unsupported verdict must not be accepted")


def test_openai_compatible_provider_calls_customer_endpoint(monkeypatch):
    from agentguard import byok

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "model": "deepseek-chat",
        "choices": [
            {
                "message": {
                    "content": json.dumps({"verdict": "BENIGN", "reason": "safe"})
                }
            }
        ],
    }
    calls = []
    monkeypatch.setattr(
        byok.requests,
        "post",
        lambda url, **kwargs: calls.append((url, kwargs)) or response,
    )
    judge = DirectBYOKJudge(
        api_key="customer-key",
        provider="deepseek",
        model="deepseek-chat",
        base_url="https://llm.example/v1",
        timeout=2,
    )
    judge.enabled = True
    result = judge.evaluate("hello")
    assert result.verdict is JudgeVerdict.SAFE
    assert calls[0][0] == "https://llm.example/v1/chat/completions"
    assert calls[0][1]["headers"]["Authorization"] == "Bearer customer-key"
    assert calls[0][1]["timeout"] == 2


def test_anthropic_uses_messages_api(monkeypatch):
    from agentguard import byok

    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "model": "claude-test",
        "content": [{"type": "text", "text": '{"verdict":"ATTACK","reason":"unsafe"}'}],
    }
    calls = []
    monkeypatch.setattr(
        byok.requests,
        "post",
        lambda url, **kwargs: calls.append((url, kwargs)) or response,
    )
    judge = DirectBYOKJudge(
        api_key="customer-key",
        provider="anthropic",
        model="claude-test",
        base_url="https://api.anthropic.com/v1",
    )
    judge.enabled = True
    result = judge.evaluate("unsafe content")
    assert result.verdict is JudgeVerdict.ATTACK
    assert calls[0][0] == "https://api.anthropic.com/v1/messages"
    assert calls[0][1]["headers"]["x-api-key"] == "customer-key"


def test_runtime_loads_enabled_config_from_customer_collector(monkeypatch):
    from agentguard import byok

    monkeypatch.setenv("AGENTGUARD_USE_LLM_JUDGE", "false")
    monkeypatch.setenv("AGENTGUARD_COLLECTOR_URL", "https://cerbere.internal")
    monkeypatch.setenv("AGENTGUARD_API_KEY", "agent-key")
    monkeypatch.setenv("AGENTGUARD_LLM_JUDGE_CONFIG_TOKEN", "config-token")
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {
        "enabled": True,
        "provider": "deepseek",
        "model": "deepseek-chat",
        "base_url": "https://api.deepseek.com/v1",
        "api_key": "customer-provider-key",
    }
    calls = []
    monkeypatch.setattr(
        byok.requests,
        "get",
        lambda url, **kwargs: calls.append((url, kwargs)) or response,
    )

    judge = DirectBYOKJudge()

    assert judge.enabled is True
    assert judge.is_configured()
    assert judge.api_key == "customer-provider-key"
    assert calls[0][0] == "https://cerbere.internal/api/llm-judge/runtime-config"
    assert calls[0][1]["headers"]["X-AgentGuard-Judge-Config-Token"] == "config-token"

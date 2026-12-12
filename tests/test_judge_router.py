from agentguard.judges import LLMCascadeJudge


def test_adaptive_router_prefers_lower_latency_and_health():
    judge = LLMCascadeJudge()
    judge._redis = None
    judge.providers = [
        {
            "name": "slow",
            "env_key": "SLOW",
            "base_url": "",
            "model": "",
            "extra_headers": {},
        },
        {
            "name": "fast",
            "env_key": "FAST",
            "base_url": "",
            "model": "",
            "extra_headers": {},
        },
    ]
    judge._provider_stats = {
        "slow": {"attempts": 10.0, "failures": 5.0, "latency_ms": 900.0},
        "fast": {"attempts": 10.0, "failures": 0.0, "latency_ms": 120.0},
    }
    assert [p["name"] for p in judge._ordered_providers()] == ["fast", "slow"]


def test_adaptive_router_preserves_configured_order_without_metrics():
    judge = LLMCascadeJudge()
    judge._redis = None
    judge.providers = [
        {
            "name": "first",
            "env_key": "A",
            "base_url": "",
            "model": "",
            "extra_headers": {},
        },
        {
            "name": "second",
            "env_key": "B",
            "base_url": "",
            "model": "",
            "extra_headers": {},
        },
    ]
    judge._provider_stats = {}
    assert [p["name"] for p in judge._ordered_providers()] == ["first", "second"]


def test_provider_metrics_use_ewma_and_record_failures():
    judge = LLMCascadeJudge()
    judge._redis = None
    judge._provider_stats = {}
    judge._record_provider_result("provider-a", 100.0, True)
    judge._record_provider_result("provider-a", 300.0, False)
    metric = judge._provider_stats["provider-a"]
    assert metric["attempts"] == 2.0
    assert metric["failures"] == 1.0
    assert metric["latency_ms"] == 160.0

"""Redis rate-limit storage must remain shared and fail closed under pressure."""

import os
from pathlib import Path
from uuid import uuid4

import pytest
import yaml
from limits import parse
from limits.errors import StorageError
from limits.storage import RedisStorage
from limits.strategies import FixedWindowRateLimiter


def test_limiter_storage_errors_are_not_swallowed_or_fallbacked(app):
    from redis.exceptions import RedisError

    assert app.config["RATELIMIT_SWALLOW_ERRORS"] is False
    assert app.config["RATELIMIT_IN_MEMORY_FALLBACK_ENABLED"] is False

    with app.test_request_context("/__test_rate_limiter_storage_error"):
        response = app.make_response(
            app.handle_user_exception(StorageError("redis storage failed"))
        )
    assert response.status_code == 503
    assert response.get_json() == {"error": "rate_limit_backend_unavailable"}

    with app.test_request_context("/__test_rate_limiter_redis_error"):
        response = app.make_response(app.handle_user_exception(RedisError("redis OOM")))
    assert response.status_code == 503
    assert response.get_json() == {"error": "rate_limit_backend_unavailable"}


def test_compose_uses_dedicated_persistent_noeviction_redis_for_rate_limits():
    root = Path(__file__).resolve().parents[1]
    compose = yaml.safe_load((root / "docker-compose.yml").read_text(encoding="utf-8"))
    collector = compose["services"]["collector"]
    limiter = compose["services"]["redis-limiter"]
    command = limiter["command"]

    assert collector["environment"]["AGENTGUARD_LIMITER_STORAGE"] == (
        "redis://redis-limiter:6379/0"
    )
    assert collector["environment"]["AGENTGUARD_JUDGE_CACHE_REDIS_URL"] == (
        "redis://redis:6379/0"
    )
    assert "--appendonly yes" in command
    assert "--maxmemory-policy noeviction" in command
    assert "ports" not in limiter
    assert "redis-limiter" in collector["depends_on"]


def test_judge_cache_uses_its_own_redis_url(monkeypatch):
    import redis

    from agentguard import judges

    marker = object()
    captured = {}

    def fake_from_url(url, **kwargs):
        captured["url"] = url
        return marker

    monkeypatch.setenv("AGENTGUARD_LIMITER_STORAGE", "redis://rate-limiter:6379/0")
    monkeypatch.setenv("AGENTGUARD_JUDGE_CACHE_REDIS_URL", "redis://judge-cache:6379/0")
    monkeypatch.setattr(redis, "from_url", fake_from_url)

    assert judges._shared_redis() is marker
    assert captured["url"] == "redis://judge-cache:6379/0"


def test_two_rate_limiter_instances_share_redis_counters():
    redis_url = os.environ.get("AGENTGUARD_TEST_LIMITER_REDIS_URL")
    if not redis_url:
        pytest.skip("AGENTGUARD_TEST_LIMITER_REDIS_URL is not configured")

    first = FixedWindowRateLimiter(RedisStorage(redis_url))
    second = FixedWindowRateLimiter(RedisStorage(redis_url))
    item = parse("2 per minute")
    key = f"cerbere:test:rate-limit:{uuid4().hex}"

    assert first.hit(item, key)
    assert second.hit(item, key)
    assert not first.hit(item, key)


def test_rate_limiter_redis_oom_raises_storage_error_instead_of_eviction():
    redis_url = os.environ.get("AGENTGUARD_TEST_LIMITER_REDIS_URL")
    if not redis_url:
        pytest.skip("AGENTGUARD_TEST_LIMITER_REDIS_URL is not configured")

    import redis

    client = redis.Redis.from_url(redis_url, decode_responses=True)
    original_maxmemory = client.config_get("maxmemory")["maxmemory"]
    original_policy = client.config_get("maxmemory-policy")["maxmemory-policy"]
    key = f"cerbere:test:rate-limit:oom:{uuid4().hex}"
    try:
        client.config_set("maxmemory-policy", "noeviction")
        client.config_set("maxmemory", 1)
        limiter = FixedWindowRateLimiter(RedisStorage(redis_url))
        from redis.exceptions import RedisError

        with pytest.raises((StorageError, RedisError)):
            limiter.hit(parse("1 per minute"), key)
    finally:
        client.config_set("maxmemory", original_maxmemory)
        client.config_set("maxmemory-policy", original_policy)

import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from agentguard.secret_registry import SecretRegistry


def register(registry, value="db-password-test-value", **overrides):
    kwargs = {
        "tenant_id": "tenant-a",
        "org_id": "org-a",
        "agent_id": "agent-a",
        "session_id": "session-a",
        "source_type": "environment",
        "source_id": "DATABASE_PASSWORD",
        "allowed_tools": {"database.query"},
        "allowed_argument_paths": {"credentials.password"},
        "ttl_seconds": 60,
        "max_uses": 1,
    }
    kwargs.update(overrides)
    return registry.register(value, **kwargs)


def resolve(registry, placeholder, **overrides):
    kwargs = {
        "tenant_id": "tenant-a",
        "org_id": "org-a",
        "agent_id": "agent-a",
        "session_id": "session-a",
        "tool_name": "database.query",
        "argument_path": "credentials.password",
        "request_id": "request-1",
        "authorization_attempt_id": "decision-1",
        "policy_authorizer": lambda **metadata: True,
    }
    kwargs.update(overrides)
    return registry.resolve(placeholder, **kwargs)


def test_register_returns_random_reference_and_cloaks_plaintext():
    registry = SecretRegistry()
    secret = "db-password-test-value"
    first = register(registry, secret)
    second = register(SecretRegistry(), secret)

    assert first.placeholder.startswith("[[CERBERE_SECRET:")
    assert first.placeholder != second.placeholder
    assert secret not in first.placeholder
    assert registry.cloak_text(f"password={secret}") == f"password={first.placeholder}"


def test_reference_metadata_and_repr_never_include_plaintext():
    registry = SecretRegistry()
    secret = "db-password-test-value"
    reference = register(registry, secret)

    assert secret not in repr(reference)
    assert secret not in repr(registry._entries[reference.reference_id])


def test_resolution_requires_external_policy_and_returns_secret_only_after_allow():
    registry = SecretRegistry()
    secret = "db-password-test-value"
    reference = register(registry, secret)
    observed = {}

    def authorize(**metadata):
        observed.update(metadata)
        return True

    result = resolve(registry, reference.placeholder, policy_authorizer=authorize)

    assert result == secret
    assert observed["tenant_id"] == "tenant-a"
    assert observed["tool_name"] == "database.query"
    assert observed["argument_path"] == "credentials.password"
    assert secret not in repr(observed)


def test_missing_policy_authorizer_fails_closed():
    registry = SecretRegistry()
    reference = register(registry)

    with pytest.raises(PermissionError, match="requires policy authorization"):
        resolve(registry, reference.placeholder, policy_authorizer=None)


def test_malformed_placeholder_is_rejected():
    registry = SecretRegistry()

    with pytest.raises(PermissionError, match="Invalid secret reference"):
        resolve(registry, "[[CERBERE_SECRET:not-a-reference]]")


def test_policy_denial_and_policy_exception_fail_closed():
    registry = SecretRegistry()
    reference = register(registry)

    with pytest.raises(PermissionError, match="denied by policy"):
        resolve(registry, reference.placeholder, policy_authorizer=lambda **_: False)

    def broken_authorizer(**_):
        raise RuntimeError("policy service unavailable")

    with pytest.raises(PermissionError, match="denied by policy"):
        resolve(registry, reference.placeholder, policy_authorizer=broken_authorizer)


@pytest.mark.parametrize(
    "overrides",
    [
        {"tenant_id": "tenant-b"},
        {"org_id": "org-b"},
        {"agent_id": "agent-b"},
        {"session_id": "session-b"},
        {"tool_name": "database.admin"},
        {"argument_path": "query"},
    ],
)
def test_resolution_rejects_scope_mismatch(overrides):
    registry = SecretRegistry()
    reference = register(registry)

    with pytest.raises(PermissionError):
        resolve(registry, reference.placeholder, **overrides)


def test_reference_is_one_time_by_default():
    registry = SecretRegistry()
    reference = register(registry)

    assert resolve(registry, reference.placeholder) == "db-password-test-value"
    with pytest.raises(PermissionError, match="exhausted"):
        resolve(registry, reference.placeholder)


def test_one_time_reference_cannot_be_resolved_concurrently():
    registry = SecretRegistry()
    reference = register(registry)
    barrier = threading.Barrier(8)

    def attempt(_):
        barrier.wait()
        try:
            return resolve(registry, reference.placeholder)
        except PermissionError:
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(attempt, range(8)))

    assert results.count("db-password-test-value") == 1
    assert results.count(None) == 7


def test_revocation_blocks_resolution_but_keeps_value_cloaked():
    registry = SecretRegistry()
    secret = "db-password-test-value"
    reference = register(registry, secret)

    assert registry.revoke(reference.placeholder)
    assert not registry.revoke(reference.placeholder)
    assert registry.cloak_text(secret) == reference.placeholder
    with pytest.raises(PermissionError, match="revoked"):
        resolve(registry, reference.placeholder)


def test_expired_reference_blocks_resolution_but_stays_cloaked(monkeypatch):
    registry = SecretRegistry()
    clock = {"now": 1000.0}
    monkeypatch.setattr("agentguard.secret_registry.time.time", lambda: clock["now"])
    secret = "db-password-test-value"
    reference = register(registry, secret, ttl_seconds=5)

    clock["now"] = 1006.0
    assert registry.cloak_text(secret) == reference.placeholder
    with pytest.raises(PermissionError, match="expired"):
        resolve(registry, reference.placeholder)


def test_duplicate_value_is_rejected_to_avoid_ambiguous_tokenization():
    registry = SecretRegistry()
    register(registry)

    with pytest.raises(ValueError, match="already registered"):
        register(registry)


def test_invalid_or_broad_registration_is_rejected():
    registry = SecretRegistry()

    with pytest.raises(ValueError):
        register(registry, value="")

    with pytest.raises(ValueError):
        register(registry, allowed_tools=set())

    with pytest.raises(ValueError):
        register(registry, allowed_argument_paths=set())

    with pytest.raises(ValueError):
        register(registry, ttl_seconds=0)

    with pytest.raises(ValueError):
        register(registry, max_uses=0)

    with pytest.raises(ValueError):
        register(registry, ttl_seconds=float("nan"))

    with pytest.raises(ValueError):
        register(registry, ttl_seconds=float("inf"))

    with pytest.raises(ValueError):
        register(registry, max_uses=True)

    with pytest.raises(ValueError):
        register(registry, allowed_tools="database.query")


def test_placeholder_is_not_accepted_as_a_secret_value():
    registry = SecretRegistry()
    reference = register(registry)

    with pytest.raises(ValueError):
        register(registry, value=reference.placeholder)

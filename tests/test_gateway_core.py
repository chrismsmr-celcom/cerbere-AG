"""Tests unitaires de la gateway Cerbere (sans serveur MCP réel).

Couverture :
  - validation de la config (fail-closed)
  - redaction des réponses
  - taint registry : exfiltration bloquée même encodée (base64/hex/URL)

Run from the repo root:
    pip install -e "mcp[dev]"
    pytest tests/test_gateway_core.py -q
"""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "mcp"))

from gateway_config import ConfigError, load_config
from gateway_inspection import ResponseInspector, TaintRegistry

from agentguard.tool_contracts import DataClass, DataOrigin

# ---------------------------------------------------------------- config

MINIMAL = {
    "transport": "stdio",
    "servers": [
        {
            "label": "fs",
            "command": ["npx", "-y", "server-fs", "/tmp"],
            "allowed_tools": ["read_file"],
        }
    ],
}


def _load(raw: dict):
    import os

    os.environ["CERBERE_GATEWAY_CONFIG_JSON"] = json.dumps(raw)
    try:
        return load_config(None)
    finally:
        del os.environ["CERBERE_GATEWAY_CONFIG_JSON"]


def test_minimal_config_loads():
    cfg = _load(MINIMAL)
    assert cfg.transport == "stdio"
    assert len(cfg.servers) == 1
    assert cfg.servers[0].allows("read_file")
    assert not cfg.servers[0].allows("delete_file")


def test_no_servers_fails_closed():
    with pytest.raises(ConfigError):
        _load({"transport": "stdio", "servers": []})


def test_no_allowed_tools_fails_closed():
    raw = json.loads(json.dumps(MINIMAL))
    del raw["servers"][0]["allowed_tools"]
    with pytest.raises(ConfigError):
        _load(raw)


def test_http_requires_api_keys():
    raw = json.loads(json.dumps(MINIMAL))
    raw["transport"] = "http"
    with pytest.raises(ConfigError):
        _load(raw)


def test_key_identity():
    cfg = _load(
        {
            "transport": "http",
            "http": {
                "api_keys": {
                    "ag-key": {
                        "agent_id": "a",
                        "budget": 1.5,
                        "allowed_servers": ["web"],
                    }
                }
            },
            "servers": [
                {
                    "label": "web",
                    "command": ["x"],
                    "allowed_tools": ["*"],
                    "external": True,
                }
            ],
        }
    )
    ident = cfg.key_identity("ag-key")
    assert ident["agent_id"] == "a"
    assert ident["budget"] == 1.5
    assert ident["allowed_servers"] == ["web"]
    with pytest.raises(ConfigError):
        cfg.key_identity("ag-unknown")
    default = cfg.key_identity(None)
    assert default["allowed_servers"] is None


# ----------------------------------------------------------- inspection


def test_redaction_masks_pii_and_registers_taints():
    insp = ResponseInspector(redact_pii=True, redact_secrets=True)
    out, findings = insp.inspect_text(
        "contact me at john.doe@example.com or key sk-abcdefghijklmnop1234567890"
    )
    assert "john.doe@example.com" not in out
    assert "[REDACTED_EMAIL]" in out
    assert "API_KEY" in findings
    assert insp.taints.find_in_arguments({"body": "sk-abcdefghijklmnop1234567890"})


def test_secret_taint_is_registered_when_secret_redaction_is_disabled():
    secret = "sk-" + "abcdefghijklmnop1234567890"
    inspector = ResponseInspector(redact_pii=True, redact_secrets=False)

    output, findings = inspector.inspect_text(
        f"credential={secret}", scope=("tenant-a", "org-a")
    )

    assert output == f"credential={secret}"
    assert "API_KEY" in findings
    assert (
        inspector.taints.find_in_arguments(
            {"body": secret}, scope=("tenant-a", "org-a")
        )
        == secret
    )


def test_sensitive_taint_is_registered_when_pii_redaction_is_disabled():
    card_number = "4111 1111 1111 1111"
    inspector = ResponseInspector(redact_pii=False, redact_secrets=True)

    output, findings = inspector.inspect_text(
        f"payment={card_number}", scope=("tenant-a", "org-a")
    )

    assert output == f"payment={card_number}"
    assert "CREDIT_CARD" in findings
    assert (
        inspector.taints.find_in_arguments(
            {"body": card_number}, scope=("tenant-a", "org-a")
        )
        == card_number
    )


def test_taint_registry_blocks_base64_hex_and_url():
    reg = TaintRegistry()
    secret = "ag-supersecretkey1234567890"
    reg.register(secret)

    import base64
    import binascii
    import urllib.parse

    assert reg.find_in_arguments({"body": secret}) is not None
    assert (
        reg.find_in_arguments({"body": base64.b64encode(secret.encode()).decode()})
        is not None
    )
    assert (
        reg.find_in_arguments({"body": binascii.hexlify(secret.encode()).decode()})
        is not None
    )
    assert (
        reg.find_in_arguments({"url": urllib.parse.quote(secret, safe="")}) is not None
    )
    assert reg.find_in_arguments({"body": "totally harmless"}) is None


def test_short_values_not_tainted():
    reg = TaintRegistry()
    reg.register("short")
    assert reg.find_in_arguments({"body": "short"}) is None


def test_taint_registry_detects_multiple_fragments_in_one_external_call():
    reg = TaintRegistry()
    scope = ("tenant-fragments", "org-a")
    secret = "ag-fragmented-secret-value-1234567890"
    reg.register(secret, scope=scope)

    payload = {"body": secret[:13] + "..." + secret[20:]}
    match = reg.find_in_arguments(payload, scope=scope)

    assert match is not None
    assert match.startswith("fragmented_sensitive_data:")
    assert secret not in match


def test_taint_registry_detects_cumulative_micro_fragments_across_calls(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_TAINT_MICRO_HITS", "4")
    reg = TaintRegistry()
    scope = ("tenant-micro", "org-a")
    secret = "ag-" + "mN8qR2vX5pL9tC4wZ7yH"
    reg.register(secret, scope=scope)

    # Each individual outbound event carries only one character. The
    # cumulative detector must eventually block the sequence.
    matches = [
        reg.find_in_arguments({"chunk": char}, scope=scope) for char in secret[:4]
    ]

    assert all(match is None for match in matches[:-1]), matches
    assert matches[-1] is not None
    assert matches[-1].startswith("fragmented_sensitive_data:")


def test_taint_registry_fragment_tracking_is_isolated_by_scope():
    reg = TaintRegistry()
    secret = "ag-fragmented-secret-value-1234567890"
    scope_a = ("tenant-a", "org-a")
    scope_b = ("tenant-b", "org-a")
    reg.register(secret, scope=scope_a)

    payload = {"body": secret[:13] + "..." + secret[20:]}

    assert reg.find_in_arguments(payload, scope=scope_a) is not None
    assert reg.find_in_arguments(payload, scope=scope_b) is None


def test_http_identity_rejects_missing_and_unknown_api_keys():
    from gateway_server import resolve_http_identity

    cfg = _load(
        {
            "transport": "http",
            "http": {"api_keys": {"known-key": {"agent_id": "agent-a"}}},
            "servers": [{"label": "web", "command": ["x"], "allowed_tools": ["*"]}],
        }
    )
    with pytest.raises(ConfigError):
        resolve_http_identity(cfg, {})
    with pytest.raises(ConfigError):
        resolve_http_identity(cfg, {"x-api-key": "unknown-key"})

    key, identity = resolve_http_identity(cfg, {"x-api-key": "known-key"})
    assert key == "known-key"
    assert identity["agent_id"] == "agent-a"


def test_http_identity_accepts_bearer_header():
    from gateway_server import resolve_http_identity

    cfg = _load(
        {
            "transport": "http",
            "http": {"api_keys": {"known-key": {"agent_id": "agent-a"}}},
            "servers": [{"label": "web", "command": ["x"], "allowed_tools": ["*"]}],
        }
    )
    key, identity = resolve_http_identity(cfg, {"authorization": "Bearer known-key"})
    assert key == "known-key"
    assert identity["agent_id"] == "agent-a"


def test_tool_contracts_load_and_enforce_destination():
    raw = json.loads(json.dumps(MINIMAL))
    raw["tool_contracts"] = [
        {
            "tool_pattern": "fs__write_file",
            "accepts": ["PUBLIC", "INTERNAL"],
            "allowed_destinations": ["fs"],
            "requires_provenance": False,
        }
    ]
    cfg = _load(raw)
    decision = cfg.tool_contracts.authorize(
        "fs__write_file", [], tenant_id="t1", org_id="o1", destination="fs"
    )
    assert decision.allowed
    denied = cfg.tool_contracts.authorize(
        "fs__write_file", [], tenant_id="t1", org_id="o1", destination="web"
    )
    assert not denied.allowed


def test_tool_contract_blocks_observed_secret_provenance():
    raw = json.loads(json.dumps(MINIMAL))
    raw["tool_contracts"] = [
        {
            "tool_pattern": "fs__write_file",
            "accepts": ["PUBLIC", "INTERNAL"],
            "allowed_destinations": ["fs"],
            "requires_provenance": False,
        }
    ]
    cfg = _load(raw)
    inspector = ResponseInspector()
    secret = "sk-proj-abcdefghijklmnopqrstuvwxyz123456"
    inspector.taints.register(secret)
    matches = inspector.taints.matching_values({"content": secret})
    assert matches == [secret]
    origins = [
        DataOrigin(
            data_id="taint:0",
            source_agent_id="agent-a",
            source_tool="previous_mcp_result",
            classification=DataClass.SECRET,
            tenant_id="t1",
            org_id="o1",
        )
    ]
    decision = cfg.tool_contracts.authorize(
        "fs__write_file", origins, tenant_id="t1", org_id="o1", destination="fs"
    )
    assert not decision.allowed
    assert "SECRET" in decision.reason


def test_invalid_tool_contract_config_fails_closed():
    raw = json.loads(json.dumps(MINIMAL))
    raw["tool_contracts"] = [{"tool_pattern": "fs__write_file", "accepts": ["UNKNOWN"]}]
    with pytest.raises(ConfigError):
        _load(raw)


def test_http_identity_preserves_tenant_and_org_scope():
    cfg = _load(
        {
            "transport": "http",
            "http": {
                "api_keys": {
                    "scoped-key": {
                        "agent_id": "agent-a",
                        "tenant_id": "tenant-a",
                        "org_id": "org-a",
                    }
                }
            },
            "servers": [{"label": "web", "command": ["x"], "allowed_tools": ["*"]}],
        }
    )
    identity = cfg.key_identity("scoped-key")
    assert identity["tenant_id"] == "tenant-a"
    assert identity["org_id"] == "org-a"


def test_tool_contract_rejects_cross_tenant_provenance():
    raw = json.loads(json.dumps(MINIMAL))
    raw["tool_contracts"] = [
        {
            "tool_pattern": "fs__write_file",
            "accepts": ["PUBLIC", "INTERNAL"],
            "allowed_destinations": ["fs"],
        }
    ]
    cfg = _load(raw)
    origin = DataOrigin(
        data_id="source-1",
        source_agent_id="agent-a",
        source_tool="read_file",
        classification=DataClass.INTERNAL,
        tenant_id="tenant-other",
        org_id="o1",
    )
    decision = cfg.tool_contracts.authorize(
        "fs__write_file",
        [origin],
        tenant_id="tenant-current",
        org_id="o1",
        destination="fs",
    )
    assert not decision.allowed
    assert "Cross-tenant" in decision.reason


def test_taint_registry_isolated_by_tenant_and_org():
    reg = TaintRegistry()
    secret_a = "sk-tenantAlpha-UniqueValue987654"
    secret_b = "ghp-tenantBeta-DifferentCode123456"
    tenant_a = ("tenant-a", "org-a")
    tenant_b = ("tenant-b", "org-a")
    other_org = ("tenant-a", "org-b")

    reg.register(secret_a, scope=tenant_a)
    reg.register(secret_b, scope=tenant_b)

    assert reg.find_in_arguments({"body": secret_a}, scope=tenant_a) == secret_a
    assert reg.find_in_arguments({"body": secret_a}, scope=tenant_b) is None
    assert reg.find_in_arguments({"body": secret_b}, scope=tenant_a) is None
    assert reg.find_in_arguments({"body": secret_a}, scope=other_org) is None


def test_taint_registry_is_shared_within_org_but_not_across_orgs():
    reg = TaintRegistry()
    secret = "ag-shared-org-secret-123456"
    org_scope = ("tenant-a", "org-a")

    # Agent identity is intentionally not part of the namespace: agents in
    # one organization must retain cross-agent exfiltration protection.
    reg.register(secret, scope=org_scope)

    assert reg.find_in_arguments({"body": secret}, scope=org_scope) == secret
    assert reg.find_in_arguments({"body": secret}, scope=("tenant-a", "org-b")) is None


def test_taint_registry_capacity_fails_closed_per_scope_without_eviction():
    from gateway_inspection import TaintRegistryFullError

    reg = TaintRegistry(max_entries=1)
    first = "ag-" + "first-A9mK4pQ7xR2vN6dL"
    second = "sk-" + "second-B3tY8cW1zH5nP0sF"
    scope_a = ("tenant-a", "org-a")
    scope_b = ("tenant-b", "org-a")

    reg.register(first, scope=scope_a)
    reg.register(first, scope=scope_b)
    with pytest.raises(TaintRegistryFullError):
        reg.register(second, scope=scope_a)

    # Saturation must preserve existing protection instead of evicting a taint.
    assert reg.find_in_arguments({"value": first}, scope=scope_a) == first
    assert reg.find_in_arguments({"value": second}, scope=scope_a) is None
    assert reg.find_in_arguments({"value": first}, scope=scope_b) == first


def test_response_inspection_fails_closed_when_taint_registry_is_full():
    from gateway_inspection import TaintRegistryFullError

    inspector = ResponseInspector()
    inspector.taints = TaintRegistry(max_entries=1)
    inspector.inspect_text(
        "first credential " + "ag-" + "first-secret-value-123456",
        scope=("tenant-a", "org-a"),
    )

    with pytest.raises(TaintRegistryFullError):
        inspector.inspect_text(
            "second credential " + "ag-" + "second-secret-value-123456",
            scope=("tenant-a", "org-a"),
        )


def test_taint_registry_is_thread_safe_under_concurrent_saturation():
    from concurrent.futures import ThreadPoolExecutor

    from gateway_inspection import TaintRegistryFullError

    reg = TaintRegistry(max_entries=20)
    scope = ("tenant-a", "org-a")
    values = ["ag-" + f"concurrent-secret-{index:04d}-abcdef" for index in range(40)]

    def register(value):
        try:
            reg.register(value, scope=scope)
            return True
        except TaintRegistryFullError:
            return False

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(register, values))

    assert sum(outcomes) == 20
    assert len(reg._taints[scope]) == 20


@pytest.mark.parametrize("invalid_limit", [0, -1, True, 1.5, "10"])
def test_taint_registry_rejects_invalid_capacity(invalid_limit):
    with pytest.raises(ValueError):
        TaintRegistry(max_entries=invalid_limit)


def test_response_inspector_registers_taints_in_the_requested_scope():
    inspector = ResponseInspector()
    secret = "sk-proj-" + "scope-secret-123456789"
    redacted, findings = inspector.inspect_text(
        f"credential={secret}", scope=("tenant-a", "org-a")
    )

    assert "API_KEY" in findings
    assert secret not in redacted
    assert (
        inspector.taints.find_in_arguments(
            {"body": secret}, scope=("tenant-a", "org-a")
        )
        == secret
    )
    assert (
        inspector.taints.find_in_arguments(
            {"body": secret}, scope=("tenant-b", "org-a")
        )
        is None
    )


def test_taint_registry_clear_can_be_scoped():
    reg = TaintRegistry()
    secret = "ag-" + "clear-scope-secret-123456"
    scope_a = ("tenant-a", "org-a")
    scope_b = ("tenant-b", "org-a")
    reg.register(secret, scope=scope_a)
    reg.register(secret, scope=scope_b)

    reg.clear(scope=scope_a)

    assert reg.find_in_arguments({"value": secret}, scope=scope_a) is None
    assert reg.find_in_arguments({"value": secret}, scope=scope_b) == secret


def test_taint_registry_duplicate_registration_is_idempotent_at_capacity():
    reg = TaintRegistry(max_entries=1)
    scope = ("tenant-a", "org-a")
    secret = "ag-duplicate-secret-value-123456"

    reg.register(secret, scope=scope)
    # Re-registering the same value must not consume capacity or fail closed.
    reg.register(secret, scope=scope)

    assert reg.find_in_arguments({"value": secret}, scope=scope) == secret


def test_gateway_never_returns_partial_result_when_response_inspection_saturates(
    monkeypatch,
):
    import asyncio
    from types import SimpleNamespace

    from gateway_inspection import TaintRegistry
    from gateway_server import CerbereGateway

    class FakeServer:
        def __init__(self, _name):
            self.handlers = {}

        def list_tools(self):
            return lambda fn: fn

        def call_tool(self):
            def register(fn):
                self.handlers["call_tool"] = fn
                return fn

            return register

    monkeypatch.setattr("mcp.server.Server", FakeServer)
    config = _load(MINIMAL)
    gateway = CerbereGateway(config)
    gateway.inspector.taints = TaintRegistry(max_entries=1)

    class FakeGuard:
        def guard_tool_call(self, *_args, **_kwargs):
            return None

    monkeypatch.setattr(gateway.guards, "get", lambda _identity: FakeGuard())
    monkeypatch.setattr(
        gateway.secret_cloaking, "reject_raw_secrets", lambda *_args: None
    )
    monkeypatch.setattr(
        gateway.secret_cloaking,
        "resolve_arguments",
        lambda _identity, _label, _tool, args, _attempt: (args, None),
    )
    monkeypatch.setattr(
        gateway.secret_cloaking, "cloak_text", lambda _identity, _label, text: text
    )

    upstream_called = False

    async def call_upstream(_tool, _args):
        nonlocal upstream_called
        upstream_called = True
        return SimpleNamespace(
            content=[
                SimpleNamespace(text="credential sk-abcdefghijklmnop1234567890"),
                SimpleNamespace(text="credential sk-zyxwvutsrqponmlkjihgfedcba9876"),
            ],
            isError=False,
        )

    async def close_upstream():
        return None

    gateway.upstreams["fs"] = SimpleNamespace(
        session=SimpleNamespace(call_tool=call_upstream), close=close_upstream
    )
    server = gateway.build_server()

    async def invoke():
        try:
            with pytest.raises(
                RuntimeError,
                match="result inspection failed \\(fail-closed\\)",
            ):
                await server.handlers["call_tool"]("fs__read_file", {})
        finally:
            await gateway.stop()

    asyncio.run(invoke())
    assert upstream_called


# ------------------------------------------------ persistent Redis registry


def test_redis_taint_registry_is_shared_across_instances_and_scopes():
    from cryptography.fernet import Fernet
    from gateway_inspection import TaintRegistry
    from gateway_taint_store import (
        _CLEAR_ALL_SCRIPT,
        _CLEAR_SCOPE_SCRIPT,
        _RECORD_OBSERVATION_SCRIPT,
        _REGISTER_SCRIPT,
        _SNAPSHOT_SCRIPT,
        RedisTaintStore,
    )

    class FakeRedis:
        def __init__(self):
            self.hashes = {}
            self.strings = {}
            self.sets = {}
            self.lists = {}

        def eval(self, script, numkeys, *args):
            if script == _REGISTER_SCRIPT:
                (
                    values_key,
                    revision_key,
                    scopes_key,
                    digest,
                    maximum,
                    encrypted,
                    scope_id,
                ) = args
                values = self.hashes.setdefault(values_key, {})
                if digest in values:
                    return 0
                if len(values) >= int(maximum):
                    return -1
                values[digest] = encrypted
                self.strings[revision_key] = int(self.strings.get(revision_key, 0)) + 1
                self.sets.setdefault(scopes_key, set()).add(scope_id)
                return 1
            if script == _SNAPSHOT_SCRIPT:
                values_key, revision_key, known_version = args
                version = str(self.strings.get(revision_key, 0))
                changed = int(version != known_version)
                values = list(self.hashes.get(values_key, {}).values())
                return [version.encode(), changed, values if changed else []]
            if script == _RECORD_OBSERVATION_SCRIPT:
                (
                    events_key,
                    values_key,
                    revision_key,
                    encrypted,
                    maximum,
                    _ttl,
                    known_version,
                ) = args
                version = str(self.strings.get(revision_key, 0))
                changed = int(version != known_version)
                values = list(self.hashes.get(values_key, {}).values())
                if not values:
                    return [version.encode(), changed, [], []]
                events = self.lists.setdefault(events_key, [])
                events.append(encrypted)
                self.lists[events_key] = events[-int(maximum) :]
                return [
                    version.encode(),
                    changed,
                    values if changed else [],
                    list(self.lists[events_key]),
                ]
            if script == _CLEAR_SCOPE_SCRIPT:
                values_key, revision_key, scopes_key, events_key, scope_id = args
                self.hashes.pop(values_key, None)
                self.lists.pop(events_key, None)
                self.strings[revision_key] = int(self.strings.get(revision_key, 0)) + 1
                self.sets.setdefault(scopes_key, set()).discard(scope_id)
                return 1
            if script == _CLEAR_ALL_SCRIPT:
                scopes_key, prefix = args
                scopes = list(self.sets.get(scopes_key, set()))
                for scope_id in scopes:
                    self.hashes.pop(f"{prefix}:{{{scope_id}}}:values", None)
                    self.lists.pop(f"{prefix}:{{{scope_id}}}:observations", None)
                    key = f"{prefix}:{{{scope_id}}}:revision"
                    self.strings[key] = int(self.strings.get(key, 0)) + 1
                self.sets.pop(scopes_key, None)
                return len(scopes)
            raise AssertionError("Unexpected Redis script")

        def ping(self):
            return True

    key = Fernet.generate_key()
    redis_client = FakeRedis()
    scope = ("tenant-shared", "org-shared")
    secret = "sk-shared-persistent-secret-123456"

    first = TaintRegistry(backend=RedisTaintStore(redis_client, key))
    second = TaintRegistry(backend=RedisTaintStore(redis_client, key))

    first.register(secret, scope=scope)
    assert second.find_in_arguments({"body": secret}, scope=scope) == secret
    assert secret.encode() not in repr(redis_client.hashes).encode()
    assert all("tenant-shared" not in key for key in redis_client.hashes)
    assert (
        second.find_in_arguments({"body": secret}, scope=("tenant-other", "org-shared"))
        is None
    )

    # A newly constructed registry represents a worker/process restart.
    restarted = TaintRegistry(backend=RedisTaintStore(redis_client, key))
    assert restarted.find_in_arguments({"body": secret}, scope=scope) == secret

    first.clear(scope=scope)
    assert restarted.find_in_arguments({"body": secret}, scope=scope) is None


def test_redis_taint_registry_capacity_is_atomic_and_never_evicts():
    from cryptography.fernet import Fernet
    from gateway_inspection import TaintRegistry, TaintRegistryFullError
    from gateway_taint_store import RedisTaintStore

    class MinimalRedis:
        def __init__(self):
            self.values = {}
            self.revision = 0
            self.lists = {}

        def eval(self, script, numkeys, *args):
            from gateway_taint_store import (
                _RECORD_OBSERVATION_SCRIPT,
                _REGISTER_SCRIPT,
                _SNAPSHOT_SCRIPT,
            )

            if script == _REGISTER_SCRIPT:
                (
                    _values_key,
                    _revision_key,
                    _scopes_key,
                    digest,
                    maximum,
                    encrypted,
                    _scope,
                ) = args
                if digest in self.values:
                    return 0
                if len(self.values) >= int(maximum):
                    return -1
                self.values[digest] = encrypted
                self.revision += 1
                return 1
            if script == _SNAPSHOT_SCRIPT:
                _values_key, _revision_key, known_version = args
                version = str(self.revision)
                changed = int(version != known_version)
                values = list(self.values.values())
                return [version.encode(), changed, values if changed else []]
            if script == _RECORD_OBSERVATION_SCRIPT:
                (
                    events_key,
                    _values_key,
                    _revision_key,
                    encrypted,
                    maximum,
                    _ttl,
                    known_version,
                ) = args
                version = str(self.revision)
                changed = int(version != known_version)
                if not self.values:
                    return [version.encode(), changed, [], []]
                events = self.lists.setdefault(events_key, [])
                events.append(encrypted)
                self.lists[events_key] = events[-int(maximum) :]
                values = list(self.values.values()) if changed else []
                return [
                    version.encode(),
                    changed,
                    values,
                    list(self.lists[events_key]),
                ]
            raise AssertionError("Unexpected Redis script")

    backend = RedisTaintStore(MinimalRedis(), Fernet.generate_key(), max_entries=1)
    registry = TaintRegistry(max_entries=1, backend=backend)
    scope = ("tenant-capacity", "org-a")
    first = "ag-first-persistent-secret-123456"
    second = "sk-second-persistent-secret-123456"

    registry.register(first, scope=scope)
    with pytest.raises(TaintRegistryFullError):
        registry.register(second, scope=scope)
    assert registry.find_in_arguments({"value": first}, scope=scope) == first
    assert registry.matching_values({"value": second}, scope=scope) == []


def test_redis_taint_registry_fails_closed_on_backend_errors(monkeypatch):
    from cryptography.fernet import Fernet
    from gateway_inspection import TaintRegistry
    from gateway_taint_store import RedisTaintStore, TaintStoreError

    class BrokenRedis:
        def eval(self, *_args):
            raise OSError("redis unavailable")

    backend = RedisTaintStore(BrokenRedis(), Fernet.generate_key())
    with pytest.raises(TaintStoreError):
        backend.snapshot(("tenant-a", "org-a"))

    monkeypatch.setenv("AGENTGUARD_TAINT_REDIS_URL", "redis://127.0.0.1:6379/5")
    monkeypatch.delenv("AGENTGUARD_TAINT_ENCRYPTION_KEY", raising=False)
    with pytest.raises(RuntimeError, match="Both AGENTGUARD_TAINT_REDIS_URL"):
        TaintRegistry.from_environment()


def test_redis_taint_registry_shares_fragment_history_between_workers(monkeypatch):
    from cryptography.fernet import Fernet
    from gateway_inspection import TaintRegistry
    from gateway_taint_store import (
        _RECORD_OBSERVATION_SCRIPT,
        _REGISTER_SCRIPT,
        _SNAPSHOT_SCRIPT,
        RedisTaintStore,
    )

    class SharedRedis:
        def __init__(self):
            self.hashes = {}
            self.strings = {}
            self.sets = {}
            self.lists = {}

        def eval(self, script, numkeys, *args):
            if script == _REGISTER_SCRIPT:
                (
                    values_key,
                    revision_key,
                    scopes_key,
                    digest,
                    maximum,
                    encrypted,
                    scope_id,
                ) = args
                values = self.hashes.setdefault(values_key, {})
                if digest in values:
                    return 0
                if len(values) >= int(maximum):
                    return -1
                values[digest] = encrypted
                self.strings[revision_key] = int(self.strings.get(revision_key, 0)) + 1
                self.sets.setdefault(scopes_key, set()).add(scope_id)
                return 1
            if script == _SNAPSHOT_SCRIPT:
                values_key, revision_key, known_version = args
                version = str(self.strings.get(revision_key, 0))
                changed = int(version != known_version)
                values = list(self.hashes.get(values_key, {}).values())
                return [version.encode(), changed, values if changed else []]
            if script == _RECORD_OBSERVATION_SCRIPT:
                (
                    events_key,
                    values_key,
                    revision_key,
                    encrypted,
                    maximum,
                    _ttl,
                    known_version,
                ) = args
                version = str(self.strings.get(revision_key, 0))
                changed = int(version != known_version)
                values = list(self.hashes.get(values_key, {}).values())
                if not values:
                    return [version.encode(), changed, [], []]
                events = self.lists.setdefault(events_key, [])
                events.append(encrypted)
                self.lists[events_key] = events[-int(maximum) :]
                return [
                    version.encode(),
                    changed,
                    values if changed else [],
                    list(self.lists[events_key]),
                ]
            raise AssertionError("Unexpected Redis script")

    monkeypatch.setenv("AGENTGUARD_TAINT_MICRO_HITS", "4")
    client = SharedRedis()
    key = Fernet.generate_key()
    scope = ("tenant-fragment-shared", "org-a")
    secret = "ag-" + "mN8qR2vX5pL9tC4wZ7yH"
    first_worker = TaintRegistry(backend=RedisTaintStore(client, key))
    second_worker = TaintRegistry(backend=RedisTaintStore(client, key))
    first_worker.register(secret, scope=scope)

    results = []
    for char in secret[:4]:
        # Alternate workers to prove the observation sequence is not process-local.
        worker = first_worker if len(results) % 2 == 0 else second_worker
        results.append(worker.find_in_arguments({"chunk": char}, scope=scope))

    assert all(result is None for result in results[:-1]), results
    assert results[-1] is not None
    assert results[-1].startswith("fragmented_sensitive_data:")
    assert secret.encode() not in repr(client.hashes).encode()
    assert secret.encode() not in repr(client.lists).encode()


def test_upstream_process_does_not_inherit_taint_backend_credentials(monkeypatch):
    from gateway_secret_cloaking import GatewaySecretCloaking

    monkeypatch.setenv(
        "AGENTGUARD_TAINT_REDIS_URL", "redis://user:password@redis:6379/5"
    )
    monkeypatch.setenv("AGENTGUARD_TAINT_ENCRYPTION_KEY", "fernet-private-key")
    monkeypatch.setenv("AGENTGUARD_API_KEY", "gateway-api-key")
    monkeypatch.setenv("KEEP_FOR_UPSTREAM", "safe-value")

    cloaking = GatewaySecretCloaking(_load(MINIMAL))
    upstream_env = cloaking.upstream_environment()

    assert "AGENTGUARD_TAINT_REDIS_URL" not in upstream_env
    assert "AGENTGUARD_TAINT_ENCRYPTION_KEY" not in upstream_env
    assert "AGENTGUARD_API_KEY" not in upstream_env
    assert upstream_env["KEEP_FOR_UPSTREAM"] == "safe-value"


def test_redis_taint_registry_real_redis_integration(monkeypatch):
    import os
    from uuid import uuid4

    from cryptography.fernet import Fernet
    from gateway_inspection import TaintRegistry, TaintRegistryFullError
    from gateway_taint_store import RedisTaintStore

    redis_url = os.environ.get("AGENTGUARD_TEST_REDIS_URL")
    if not redis_url:
        pytest.skip("AGENTGUARD_TEST_REDIS_URL is not configured")

    import redis

    client_a = redis.Redis.from_url(redis_url, decode_responses=False)
    client_b = redis.Redis.from_url(redis_url, decode_responses=False)
    client_a.ping()
    key = Fernet.generate_key()
    prefix = f"cerbere:test:{uuid4().hex}"
    scope = ("tenant-live-integration", "org-live-integration")
    secret = "ag-live-redis-integration-secret-123456"

    store_a = RedisTaintStore(client_a, key, prefix=prefix, max_entries=1)
    store_b = RedisTaintStore(client_b, key, prefix=prefix, max_entries=1)
    first_worker = TaintRegistry(max_entries=1, backend=store_a)
    second_worker = TaintRegistry(max_entries=1, backend=store_b)

    try:
        first_worker.register(secret, scope=scope)
        assert (
            second_worker.find_in_arguments({"payload": secret}, scope=scope) == secret
        )
        with pytest.raises(TaintRegistryFullError):
            first_worker.register("another-distinct-secret-value-123456", scope=scope)

        monkeypatch.setenv("AGENTGUARD_TAINT_MICRO_HITS", "4")
        fragments = []
        for index, char in enumerate(secret[:4]):
            worker = first_worker if index % 2 == 0 else second_worker
            fragments.append(worker.find_in_arguments({"chunk": char}, scope=scope))
        assert all(result is None for result in fragments[:-1])
        assert fragments[-1].startswith("fragmented_sensitive_data:")

        stored_keys = list(client_a.scan_iter(match=f"{prefix}:*"))
        assert stored_keys
        assert all(
            b"tenant-live-integration" not in key_name for key_name in stored_keys
        )
        stored_values = [client_a.dump(key_name) for key_name in stored_keys]
        assert secret.encode() not in repr(stored_values).encode()

        first_worker.clear(scope=scope)
        assert second_worker.find_in_arguments({"payload": secret}, scope=scope) is None

        first_worker.register(secret, scope=scope)
        first_worker.clear()
        assert second_worker.find_in_arguments({"payload": secret}, scope=scope) is None
    finally:
        store_a.close()
        store_b.close()


# ------------------------------------------------------ opaque MCP content


def test_response_inspector_blocks_image_audio_and_resource_links_by_default():
    from types import SimpleNamespace

    from gateway_inspection import OpaqueContentError

    inspector = ResponseInspector()
    for item in (
        SimpleNamespace(type="image", data="aW1hZ2U=", mimeType="image/png"),
        SimpleNamespace(type="audio", data="YXVkaW8=", mimeType="audio/wav"),
        SimpleNamespace(type="resource_link", uri="file:///private.txt"),
        SimpleNamespace(type="unknown_extension"),
        # A text attribute must not make an unknown or non-text MCP block safe.
        SimpleNamespace(type="unknown_extension", text="uninspected extension payload"),
        SimpleNamespace(type="image", text="image payload disguised as text"),
    ):
        with pytest.raises(OpaqueContentError):
            inspector.inspect_content([item])


def test_response_inspector_warn_mode_reports_opaque_types_without_shared_state():
    from types import SimpleNamespace

    inspector = ResponseInspector(opaque_content_action="warn")
    image = SimpleNamespace(type="image", data="aW1hZ2U=", mimeType="image/png")
    audio = SimpleNamespace(type="audio", data="YXVkaW8=", mimeType="audio/wav")
    unknown_text = SimpleNamespace(
        type="unknown_extension", text="uninspected extension payload"
    )
    disguised_image = SimpleNamespace(type="image", text="image payload")
    output, findings = inspector.inspect_content_with_findings(
        [image, audio, unknown_text, disguised_image]
    )
    assert output == [image, audio, unknown_text, disguised_image]
    assert findings == [
        "OPAQUE_IMAGE:image/png",
        "OPAQUE_AUDIO:audio/wav",
        "OPAQUE_UNKNOWN_EXTENSION",
        "OPAQUE_IMAGE",
    ]


def test_response_inspector_redacts_embedded_text_resource_and_textual_blob():
    import base64
    from types import SimpleNamespace

    inspector = ResponseInspector()
    email = "john.doe@example.com"
    embedded = SimpleNamespace(
        text=f"contact={email}", uri="file:///notes.txt", mimeType="text/plain"
    )
    resource = SimpleNamespace(resource=embedded)
    blob_text = f"owner={email}"
    blob = SimpleNamespace(
        blob=base64.b64encode(blob_text.encode()).decode(),
        mimeType="application/json",
    )
    output, findings = inspector.inspect_content_with_findings([resource, blob])
    assert "[REDACTED_EMAIL]" in output[0].resource.text
    decoded = base64.b64decode(output[1].blob).decode()
    assert "[REDACTED_EMAIL]" in decoded
    assert findings.count("EMAIL") == 2


def test_response_inspector_blocks_binary_resource_blob():
    import base64
    from types import SimpleNamespace

    from gateway_inspection import OpaqueContentError

    binary = SimpleNamespace(
        blob=base64.b64encode(bytes([0, 255, 1])).decode(),
        mimeType="application/octet-stream",
    )
    with pytest.raises(OpaqueContentError):
        ResponseInspector().inspect_content([binary])


def test_response_inspection_config_defaults_to_block_and_validates_warn():
    cfg = _load(MINIMAL)
    assert cfg.opaque_content_action == "block"
    raw = json.loads(json.dumps(MINIMAL))
    raw["response_inspection"] = {"opaque_content_action": "warn"}
    assert _load(raw).opaque_content_action == "warn"
    raw["response_inspection"]["opaque_content_action"] = "ignore"
    with pytest.raises(ConfigError):
        _load(raw)


def test_gateway_blocks_opaque_upstream_result_before_returning_any_content(
    monkeypatch,
):
    import asyncio
    from types import SimpleNamespace

    from gateway_server import CerbereGateway

    class FakeServer:
        def __init__(self, _name):
            self.handlers = {}

        def list_tools(self):
            return lambda fn: fn

        def call_tool(self):
            def register(fn):
                self.handlers["call_tool"] = fn
                return fn

            return register

    monkeypatch.setattr("mcp.server.Server", FakeServer)
    gateway = CerbereGateway(_load(MINIMAL))

    class FakeGuard:
        def guard_tool_call(self, *_args, **_kwargs):
            return None

    monkeypatch.setattr(gateway.guards, "get", lambda _identity: FakeGuard())
    monkeypatch.setattr(
        gateway.secret_cloaking, "reject_raw_secrets", lambda *_args: None
    )
    monkeypatch.setattr(
        gateway.secret_cloaking,
        "resolve_arguments",
        lambda _identity, _label, _tool, args, _attempt: (args, None),
    )
    monkeypatch.setattr(
        gateway.secret_cloaking,
        "cloak_text",
        lambda _identity, _label, text: text,
    )

    async def call_upstream(_tool, _args):
        return SimpleNamespace(
            content=[
                SimpleNamespace(text="safe text"),
                SimpleNamespace(type="image", data="aW1hZ2U=", mimeType="image/png"),
            ],
            isError=False,
        )

    async def close_upstream():
        return None

    gateway.upstreams["fs"] = SimpleNamespace(
        session=SimpleNamespace(call_tool=call_upstream), close=close_upstream
    )
    server = gateway.build_server()

    async def invoke():
        with pytest.raises(RuntimeError, match="result inspection failed"):
            await server.handlers["call_tool"]("fs__read_file", {})
        await gateway.stop()

    asyncio.run(invoke())


def test_gateway_cloaks_registered_secrets_in_embedded_resource_text(monkeypatch):
    import asyncio
    from types import SimpleNamespace

    from gateway_server import CerbereGateway

    class FakeServer:
        def __init__(self, _name):
            self.handlers = {}

        def list_tools(self):
            return lambda fn: fn

        def call_tool(self):
            def register(fn):
                self.handlers["call_tool"] = fn
                return fn

            return register

    monkeypatch.setattr("mcp.server.Server", FakeServer)
    gateway = CerbereGateway(_load(MINIMAL))

    class FakeGuard:
        def guard_tool_call(self, *_args, **_kwargs):
            return None

    monkeypatch.setattr(gateway.guards, "get", lambda _identity: FakeGuard())
    monkeypatch.setattr(
        gateway.secret_cloaking, "reject_raw_secrets", lambda *_args: None
    )
    monkeypatch.setattr(
        gateway.secret_cloaking,
        "resolve_arguments",
        lambda _identity, _label, _tool, args, _attempt: (args, None),
    )
    secret = "operator-registered-secret-value"
    placeholder = "[[CERBERE_SECRET:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA]]"
    monkeypatch.setattr(
        gateway.secret_cloaking,
        "cloak_text",
        lambda _identity, _label, text: text.replace(secret, placeholder),
    )

    embedded = SimpleNamespace(
        text=f"credential={secret}",
        uri="file:///credential.txt",
        mimeType="text/plain",
    )
    resource = SimpleNamespace(type="resource", resource=embedded)

    async def call_upstream(_tool, _args):
        return SimpleNamespace(content=[resource], isError=False)

    async def close_upstream():
        return None

    gateway.upstreams["fs"] = SimpleNamespace(
        session=SimpleNamespace(call_tool=call_upstream), close=close_upstream
    )
    server = gateway.build_server()

    async def invoke():
        output = await server.handlers["call_tool"]("fs__read_file", {})
        assert len(output) == 1
        assert secret not in output[0].resource.text
        assert placeholder in output[0].resource.text
        await gateway.stop()

    asyncio.run(invoke())


def test_gateway_cloaks_registered_secrets_in_textual_resource_blobs(monkeypatch):
    import asyncio
    import base64
    from types import SimpleNamespace

    from gateway_server import CerbereGateway

    class FakeServer:
        def __init__(self, _name):
            self.handlers = {}

        def list_tools(self):
            return lambda fn: fn

        def call_tool(self):
            def register(fn):
                self.handlers["call_tool"] = fn
                return fn

            return register

    monkeypatch.setattr("mcp.server.Server", FakeServer)
    gateway = CerbereGateway(_load(MINIMAL))

    class FakeGuard:
        def guard_tool_call(self, *_args, **_kwargs):
            return None

    monkeypatch.setattr(gateway.guards, "get", lambda _identity: FakeGuard())
    monkeypatch.setattr(
        gateway.secret_cloaking, "reject_raw_secrets", lambda *_args: None
    )
    monkeypatch.setattr(
        gateway.secret_cloaking,
        "resolve_arguments",
        lambda _identity, _label, _tool, args, _attempt: (args, None),
    )
    secret = "operator-registered-secret-value"
    placeholder = "[[CERBERE_SECRET:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB]]"
    monkeypatch.setattr(
        gateway.secret_cloaking,
        "cloak_text",
        lambda _identity, _label, text: text.replace(secret, placeholder),
    )

    embedded = SimpleNamespace(
        blob=base64.b64encode(f'{{"credential":"{secret}"}}'.encode()).decode(),
        uri="file:///credential.json",
        mimeType="application/json",
    )
    resource = SimpleNamespace(type="resource", resource=embedded)

    async def call_upstream(_tool, _args):
        return SimpleNamespace(content=[resource], isError=False)

    async def close_upstream():
        return None

    gateway.upstreams["fs"] = SimpleNamespace(
        session=SimpleNamespace(call_tool=call_upstream), close=close_upstream
    )
    server = gateway.build_server()

    async def invoke():
        output = await server.handlers["call_tool"]("fs__read_file", {})
        decoded = base64.b64decode(output[0].resource.blob).decode()
        assert secret not in decoded
        assert placeholder in decoded
        await gateway.stop()

    asyncio.run(invoke())


def test_gateway_never_echoes_embedded_resource_secret_from_error_result(monkeypatch):
    import asyncio
    from types import SimpleNamespace

    from gateway_server import CerbereGateway

    class FakeServer:
        def __init__(self, _name):
            self.handlers = {}

        def list_tools(self):
            return lambda fn: fn

        def call_tool(self):
            def register(fn):
                self.handlers["call_tool"] = fn
                return fn

            return register

    monkeypatch.setattr("mcp.server.Server", FakeServer)
    gateway = CerbereGateway(_load(MINIMAL))

    class FakeGuard:
        def guard_tool_call(self, *_args, **_kwargs):
            return None

    monkeypatch.setattr(gateway.guards, "get", lambda _identity: FakeGuard())
    monkeypatch.setattr(
        gateway.secret_cloaking, "reject_raw_secrets", lambda *_args: None
    )
    monkeypatch.setattr(
        gateway.secret_cloaking,
        "resolve_arguments",
        lambda _identity, _label, _tool, args, _attempt: (args, None),
    )
    secret = "operator-registered-secret-in-error"
    placeholder = "[[CERBERE_SECRET:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC]]"
    monkeypatch.setattr(
        gateway.secret_cloaking,
        "cloak_text",
        lambda _identity, _label, text: text.replace(secret, placeholder),
    )

    resource = SimpleNamespace(
        text=f"database failure: {secret}",
        uri="file:///error.txt",
        mimeType="text/plain",
    )
    embedded = SimpleNamespace(type="resource", resource=resource)

    async def call_upstream(_tool, _args):
        return SimpleNamespace(content=[embedded], isError=True)

    async def close_upstream():
        return None

    gateway.upstreams["fs"] = SimpleNamespace(
        session=SimpleNamespace(call_tool=call_upstream), close=close_upstream
    )
    server = gateway.build_server()

    async def invoke():
        with pytest.raises(RuntimeError) as exc:
            await server.handlers["call_tool"]("fs__read_file", {})
        assert secret not in str(exc.value)
        await gateway.stop()

    asyncio.run(invoke())

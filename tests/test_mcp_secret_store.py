import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentguard.integrations.mcp_secret_store import MCPSecretStoreCloaker
from agentguard.secret_store import EncryptedSecretStore, GrantSigner


def make_cloaker(tmp_path, *, max_uses=1, authorizer=None):
    private_key = Ed25519PrivateKey.generate()
    signer = GrantSigner(private_key)
    store = EncryptedSecretStore(
        tmp_path / "mcp-secrets.sqlite3",
        encryption_key=b"K" * 32,
        grant_public_key=signer.public_key_bytes,
        audience="mcp-gateway:db",
    )
    stored = store.register(
        "synthetic-mcp-secret-value",
        tenant_id="tenant-a",
        org_id="org-a",
        agent_id="agent-a",
        session_id="session-a",
        source_type="environment",
        source_id="DATABASE_PASSWORD",
        ttl_seconds=300,
        max_uses=max_uses,
    )
    references = {
        stored.placeholder: {
            "stored": stored,
            "tool_name": "mcp:db:query",
            "argument_path": "credentials.password",
        }
    }
    decisions = []

    def check(**metadata):
        decisions.append(metadata)
        return True if authorizer is None else authorizer(**metadata)

    cloaker = MCPSecretStoreCloaker(
        store,
        signer,
        references,
        {"synthetic-mcp-secret-value": stored.placeholder},
        tenant_id="tenant-a",
        org_id="org-a",
        agent_id="agent-a",
        session_id="session-a",
        audience="mcp-gateway:db",
        authorization_check=check,
    )
    return cloaker, stored, decisions, store


def test_durable_cloaker_resolves_only_after_authorized_attempt(tmp_path):
    cloaker, stored, decisions, store = make_cloaker(tmp_path)

    resolved = cloaker.resolve_arguments(
        {"credentials": {"password": stored.placeholder}},
        tool_name="mcp:db:query",
        authorization_attempt_id="authorized-attempt",
    )

    assert resolved == {"credentials": {"password": "synthetic-mcp-secret-value"}}
    assert decisions[0]["authorization_attempt_id"] == "authorized-attempt"
    assert decisions[0]["argument_path"] == "credentials.password"
    store.close()


def test_durable_cloaker_rejects_unapproved_attempt(tmp_path):
    cloaker, stored, _, store = make_cloaker(tmp_path, authorizer=lambda **_: False)

    with pytest.raises(PermissionError, match="successful policy authorization"):
        cloaker.resolve_arguments(
            {"credentials": {"password": stored.placeholder}},
            tool_name="mcp:db:query",
            authorization_attempt_id="unapproved-attempt",
        )
    store.close()


def test_durable_cloaker_rejects_raw_plaintext_before_policy(tmp_path):
    cloaker, _, decisions, store = make_cloaker(tmp_path)

    with pytest.raises(PermissionError, match="Raw registered secret"):
        cloaker.reject_raw_secrets(
            {"query": "use synthetic-mcp-secret-value in the query"}
        )
    assert decisions == []
    store.close()


def test_durable_cloaker_binds_exact_tool_and_argument_path(tmp_path):
    cloaker, stored, _, store = make_cloaker(tmp_path)

    with pytest.raises(PermissionError, match="configured tool or argument path"):
        cloaker.resolve_arguments(
            {"credentials": {"password": stored.placeholder}},
            tool_name="mcp:db:admin",
            authorization_attempt_id="authorized-attempt",
        )
    store.close()


def test_durable_cloaker_preserves_secret_use_limit_across_new_grants(tmp_path):
    cloaker, stored, _, store = make_cloaker(tmp_path, max_uses=1)
    args = {"credentials": {"password": stored.placeholder}}

    assert (
        cloaker.resolve_arguments(
            args,
            tool_name="mcp:db:query",
            authorization_attempt_id="attempt-one",
        )["credentials"]["password"]
        == "synthetic-mcp-secret-value"
    )

    with pytest.raises(PermissionError, match="usage limit exhausted"):
        cloaker.resolve_arguments(
            args,
            tool_name="mcp:db:query",
            authorization_attempt_id="attempt-two",
        )
    store.close()


def test_durable_cloaker_masks_upstream_text(tmp_path):
    cloaker, stored, _, store = make_cloaker(tmp_path)

    assert cloaker.cloak_text("returned synthetic-mcp-secret-value") == (
        f"returned {stored.placeholder}"
    )
    store.close()


def test_durable_cloaker_rejects_multiple_references(tmp_path):
    cloaker, stored, _, store = make_cloaker(tmp_path)
    args = {
        "credentials": {
            "password": stored.placeholder,
            "backup": stored.placeholder,
        }
    }

    with pytest.raises(PermissionError, match="one reference per tool call"):
        cloaker.resolve_arguments(
            args,
            tool_name="mcp:db:query",
            authorization_attempt_id="authorized-attempt",
        )
    store.close()



def test_persistent_binding_keeps_quota_across_store_restart(tmp_path):
    private_key = Ed25519PrivateKey.generate()
    signer = GrantSigner(private_key)
    database = tmp_path / "restart.sqlite3"
    kwargs = dict(
        encryption_key=b"R" * 32,
        grant_public_key=signer.public_key_bytes,
        audience="mcp-gateway:db",
    )
    scope = dict(
        binding_id="stable-binding-id",
        tenant_id="tenant-a",
        org_id="org-a",
        agent_id="agent-a",
        source_type="environment",
        source_id="DATABASE_PASSWORD",
        ttl_seconds=300,
        max_uses=2,
    )
    first_store = EncryptedSecretStore(database, **kwargs)
    first = first_store.register_binding("restart-secret-value", **scope)
    assert first.session_id is None

    def resolve(store, stored, session_id, attempt):
        operation = {"credentials": {"password": stored.placeholder}}
        operation_hash = __import__(
            "agentguard.secret_store", fromlist=["operation_digest"]
        ).operation_digest("mcp:db:query", operation)
        grant = signer.issue(
            reference_id=stored.reference_id,
            secret_version=stored.version,
            tenant_id="tenant-a",
            org_id="org-a",
            agent_id="agent-a",
            session_id=session_id,
            tool_name="mcp:db:query",
            argument_path="credentials.password",
            operation_hash=operation_hash,
            authorization_attempt_id=attempt,
            audience="mcp-gateway:db",
        )
        return store.resolve_with_grant(
            grant,
            tenant_id="tenant-a",
            org_id="org-a",
            agent_id="agent-a",
            session_id=session_id,
            tool_name="mcp:db:query",
            argument_path="credentials.password",
            operation_hash=operation_hash,
            authorization_attempt_id=attempt,
        )

    assert resolve(first_store, first, "gateway-session-one", "attempt-one") == "restart-secret-value"
    first_store.close()

    second_store = EncryptedSecretStore(database, **kwargs)
    second = second_store.register_binding("restart-secret-value", **scope)
    assert second.reference_id == first.reference_id
    assert resolve(second_store, second, "gateway-session-two", "attempt-two") == "restart-secret-value"
    with pytest.raises(PermissionError, match="usage limit exhausted"):
        resolve(second_store, second, "gateway-session-two", "attempt-three")
    second_store.close()


def test_persistent_binding_rejects_revocation_and_rotates_changed_value(tmp_path):
    signer = GrantSigner.generate()
    store = EncryptedSecretStore(
        tmp_path / "bindings.sqlite3",
        encryption_key=b"B" * 32,
        grant_public_key=signer.public_key_bytes,
        audience="mcp-gateway:db",
    )
    scope = dict(
        binding_id="binding-revocation",
        tenant_id="tenant-a",
        org_id="org-a",
        agent_id="agent-a",
        source_type="environment",
        source_id="DATABASE_PASSWORD",
    )
    original = store.register_binding("original-secret-value", **scope)
    rotated = store.register_binding("rotated-secret-value", **scope)
    assert rotated.reference_id != original.reference_id
    with pytest.raises(PermissionError, match="unavailable"):
        store.revoke(rotated.reference_id)
        # Revocation is durable and cannot be undone by a later process start.
    with pytest.raises(PermissionError, match="permanently revoked"):
        store.register_binding("rotated-secret-value", **scope)
    store.close()

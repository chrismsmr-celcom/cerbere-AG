import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.exceptions import InvalidTag

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentguard.secret_store import (
    EncryptedSecretStore,
    GrantSigner,
    operation_digest,
)


def build_store(path, private_key=None, encryption_key=None):
    private_key = private_key or Ed25519PrivateKey.generate()
    encryption_key = encryption_key or b"E" * 32
    signer = GrantSigner(private_key)
    store = EncryptedSecretStore(
        path,
        encryption_key=encryption_key,
        grant_public_key=signer.public_key_bytes,
        audience="mcp:db",
    )
    return store, signer, encryption_key


def register(store, **kwargs):
    return store.register(
        "synthetic-db-password-123",
        tenant_id="tenant-a",
        org_id="org-a",
        agent_id="agent-a",
        session_id="session-a",
        source_type="environment",
        source_id="DATABASE_PASSWORD",
        ttl_seconds=300,
        **kwargs,
    )


def make_grant(signer, secret, arguments=None, ttl_seconds=30):
    arguments = arguments or {"credentials": {"password": secret.placeholder}}
    tool = "mcp:db:query"
    attempt = "attempt-123"
    digest = operation_digest(tool, arguments)
    grant = signer.issue(
        reference_id=secret.reference_id,
        secret_version=secret.version,
        tenant_id="tenant-a",
        org_id="org-a",
        agent_id="agent-a",
        session_id="session-a",
        tool_name=tool,
        argument_path="credentials.password",
        operation_hash=digest,
        authorization_attempt_id=attempt,
        audience="mcp:db",
        ttl_seconds=ttl_seconds,
    )
    return grant, digest, attempt, arguments


def resolve(store, grant, digest, attempt):
    return store.resolve_with_grant(
        grant,
        tenant_id="tenant-a",
        org_id="org-a",
        agent_id="agent-a",
        session_id="session-a",
        tool_name="mcp:db:query",
        argument_path="credentials.password",
        operation_hash=digest,
        authorization_attempt_id=attempt,
    )


def test_secret_is_encrypted_at_rest_and_survives_restart(tmp_path):
    db = tmp_path / "secrets.sqlite3"
    store, signer, key = build_store(db)
    secret = register(store)
    grant, digest, attempt, _ = make_grant(signer, secret)
    store.close()

    raw = db.read_bytes()
    assert b"synthetic-db-password-123" not in raw

    reopened = EncryptedSecretStore(
        db,
        encryption_key=key,
        grant_public_key=signer.public_key_bytes,
        audience="mcp:db",
    )
    assert resolve(reopened, grant, digest, attempt) == "synthetic-db-password-123"
    reopened.close()


def test_signed_grant_is_one_use_and_replay_is_denied(tmp_path):
    store, signer, _ = build_store(tmp_path / "secrets.sqlite3")
    secret = register(store)
    grant, digest, attempt, _ = make_grant(signer, secret)

    assert resolve(store, grant, digest, attempt) == "synthetic-db-password-123"
    with pytest.raises(PermissionError, match="already been consumed"):
        resolve(store, grant, digest, attempt)
    store.close()


def test_grant_nonce_can_only_be_consumed_once_under_concurrency(tmp_path):
    store, signer, _ = build_store(tmp_path / "secrets.sqlite3")
    secret = register(store)
    grant, digest, attempt, _ = make_grant(signer, secret)

    def attempt_resolution(_):
        try:
            return resolve(store, grant, digest, attempt)
        except PermissionError:
            return "denied"

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(attempt_resolution, range(8)))

    assert results.count("synthetic-db-password-123") == 1
    assert results.count("denied") == 7
    store.close()


def test_distinct_grants_cannot_exceed_persistent_use_limit_concurrently(
    tmp_path,
):
    store, signer, _ = build_store(tmp_path / "secrets.sqlite3")
    secret = register(store, max_uses=1)
    grants = [make_grant(signer, secret) for _ in range(8)]

    def attempt_resolution(grant_data):
        grant, digest, attempt, _ = grant_data
        try:
            return resolve(store, grant, digest, attempt)
        except PermissionError:
            return "denied"

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(attempt_resolution, grants))

    assert results.count("synthetic-db-password-123") == 1
    assert results.count("denied") == 7
    store.close()


def test_grant_scope_and_operation_digest_are_bound(tmp_path):
    store, signer, _ = build_store(tmp_path / "secrets.sqlite3")
    secret = register(store)
    grant, digest, attempt, _ = make_grant(signer, secret)

    with pytest.raises(PermissionError, match="scope mismatch"):
        store.resolve_with_grant(
            grant,
            tenant_id="tenant-other",
            org_id="org-a",
            agent_id="agent-a",
            session_id="session-a",
            tool_name="mcp:db:query",
            argument_path="credentials.password",
            operation_hash=digest,
            authorization_attempt_id=attempt,
        )
    with pytest.raises(PermissionError, match="scope mismatch"):
        store.resolve_with_grant(
            grant,
            tenant_id="tenant-a",
            org_id="org-a",
            agent_id="agent-a",
            session_id="session-a",
            tool_name="mcp:db:query",
            argument_path="credentials.password",
            operation_hash="0" * 64,
            authorization_attempt_id=attempt,
        )
    store.close()


def test_grant_tampering_and_wrong_signing_key_are_denied(tmp_path):
    store, signer, _ = build_store(tmp_path / "secrets.sqlite3")
    secret = register(store)
    grant, digest, attempt, _ = make_grant(signer, secret)
    encoded, signature = grant.split(".")
    tampered = encoded[:-1] + ("A" if encoded[-1] != "A" else "B") + "." + signature

    with pytest.raises(PermissionError, match="Invalid resolution grant"):
        resolve(store, tampered, digest, attempt)

    other_signer = GrantSigner(Ed25519PrivateKey.generate())
    other_grant, other_digest, other_attempt, _ = make_grant(other_signer, secret)
    with pytest.raises(PermissionError, match="Invalid resolution grant"):
        resolve(store, other_grant, other_digest, other_attempt)
    store.close()


def test_revoked_secret_cannot_be_resolved(tmp_path):
    store, signer, _ = build_store(tmp_path / "secrets.sqlite3")
    secret = register(store)
    grant, digest, attempt, _ = make_grant(signer, secret)

    assert store.revoke(secret.reference_id) is True
    with pytest.raises(PermissionError, match="unavailable"):
        resolve(store, grant, digest, attempt)
    store.close()


def test_wrong_encryption_key_fails_closed(tmp_path):
    db = tmp_path / "secrets.sqlite3"
    store, signer, _ = build_store(db)
    secret = register(store)
    grant, digest, attempt, _ = make_grant(signer, secret)
    store.close()

    wrong_key_store = EncryptedSecretStore(
        db,
        encryption_key=b"W" * 32,
        grant_public_key=signer.public_key_bytes,
        audience="mcp:db",
    )
    with pytest.raises(InvalidTag):
        resolve(wrong_key_store, grant, digest, attempt)
    wrong_key_store.close()


def test_schema_rejects_unknown_version(tmp_path):
    db = tmp_path / "secrets.sqlite3"
    store, _, _ = build_store(db)
    store.close()
    connection = sqlite3.connect(db)
    connection.execute(
        "UPDATE secret_store_meta SET value='99' WHERE key='schema_version'"
    )
    connection.commit()
    connection.close()

    with pytest.raises(RuntimeError, match="Unsupported Secret Store schema"):
        build_store(db)


def test_expired_grant_is_denied(tmp_path, monkeypatch):
    import agentguard.secret_store as secret_store_module

    store, signer, _ = build_store(tmp_path / "secrets.sqlite3")
    secret = register(store)
    monkeypatch.setattr(secret_store_module.time, "time", lambda: 1000)
    grant, digest, attempt, _ = make_grant(signer, secret, ttl_seconds=1)
    monkeypatch.setattr(secret_store_module.time, "time", lambda: 1002)

    with pytest.raises(PermissionError, match="expired or malformed"):
        resolve(store, grant, digest, attempt)
    store.close()


def test_secret_max_uses_is_enforced_across_distinct_signed_grants(tmp_path):
    store, signer, _ = build_store(tmp_path / "secrets.sqlite3")
    secret = store.register(
        "synthetic-db-password-123",
        tenant_id="tenant-a",
        org_id="org-a",
        agent_id="agent-a",
        session_id="session-a",
        source_type="environment",
        source_id="DATABASE_PASSWORD",
        ttl_seconds=300,
        max_uses=1,
    )
    first_grant, first_digest, first_attempt, _ = make_grant(signer, secret)
    second_grant, second_digest, second_attempt, _ = make_grant(signer, secret)

    assert (
        resolve(store, first_grant, first_digest, first_attempt)
        == "synthetic-db-password-123"
    )
    with pytest.raises(PermissionError, match="usage limit exhausted"):
        resolve(store, second_grant, second_digest, second_attempt)
    store.close()


def test_schema_v1_is_migrated_with_safe_single_use_defaults(tmp_path):
    db = tmp_path / "secrets.sqlite3"
    store, _, _ = build_store(db)
    store.close()
    connection = sqlite3.connect(db)
    connection.execute("ALTER TABLE secret_records DROP COLUMN max_uses")
    connection.execute("ALTER TABLE secret_records DROP COLUMN uses")
    connection.execute(
        "UPDATE secret_store_meta SET value='1' WHERE key='schema_version'"
    )
    connection.commit()
    connection.close()

    migrated, _, _ = build_store(db)
    columns = {
        row[1]
        for row in migrated._db.execute("PRAGMA table_info(secret_records)").fetchall()
    }
    version = migrated._db.execute(
        "SELECT value FROM secret_store_meta WHERE key='schema_version'"
    ).fetchone()[0]
    assert {"max_uses", "uses"} <= columns
    assert version == "3"
    migrated.close()


def test_ciphertext_tampering_fails_closed(tmp_path):
    db = tmp_path / "secrets.sqlite3"
    store, signer, _ = build_store(db)
    secret = register(store)
    grant, digest, attempt, _ = make_grant(signer, secret)
    row = store._db.execute(
        "SELECT ciphertext FROM secret_records WHERE reference_id=?",
        (secret.reference_id,),
    ).fetchone()
    damaged = bytes([row[0][0] ^ 1]) + row[0][1:]
    store._db.execute(
        "UPDATE secret_records SET ciphertext=? WHERE reference_id=?",
        (damaged, secret.reference_id),
    )

    with pytest.raises(InvalidTag):
        resolve(store, grant, digest, attempt)
    store.close()

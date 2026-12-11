"""Security acceptance regressions for secret grants and audit evidence."""

import hashlib
import json

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentguard.audit import AuditEventType, ImmutableAuditLog
from agentguard.secret_store import EncryptedSecretStore, GrantSigner, operation_digest
from scripts.verify_audit_bundle import verify_bundle


@pytest.fixture
def secret_context(tmp_path):
    signer = GrantSigner.generate()
    database = tmp_path / "secret-store.sqlite3"
    store = EncryptedSecretStore(
        database,
        encryption_key=b"Z" * 32,
        grant_public_key=signer.public_key_bytes,
        audience="mcp-gateway:payments",
    )
    secret = "synthetic-acceptance-secret-never-real"
    stored = store.register(
        secret,
        tenant_id="tenant-acceptance",
        org_id="org-acceptance",
        agent_id="agent-acceptance",
        session_id="session-acceptance",
        source_type="environment",
        source_id="PAYMENT_TOKEN",
        ttl_seconds=120,
        max_uses=3,
    )
    arguments = {"auth": {"token": stored.placeholder}}
    tool_name = "mcp:payments:charge"
    operation_hash = operation_digest(tool_name, arguments)

    def issue(**overrides):
        values = {
            "reference_id": stored.reference_id,
            "secret_version": stored.version,
            "tenant_id": "tenant-acceptance",
            "org_id": "org-acceptance",
            "agent_id": "agent-acceptance",
            "session_id": "session-acceptance",
            "tool_name": tool_name,
            "argument_path": "auth.token",
            "operation_hash": operation_hash,
            "authorization_attempt_id": "attempt-acceptance",
            "audience": "mcp-gateway:payments",
            "ttl_seconds": 30,
        }
        values.update(overrides)
        return signer.issue(**values)

    def resolve(grant, **overrides):
        values = {
            "tenant_id": "tenant-acceptance",
            "org_id": "org-acceptance",
            "agent_id": "agent-acceptance",
            "session_id": "session-acceptance",
            "tool_name": tool_name,
            "argument_path": "auth.token",
            "operation_hash": operation_hash,
            "authorization_attempt_id": "attempt-acceptance",
        }
        values.update(overrides)
        return store.resolve_with_grant(grant, **values)

    context = {
        "database": database,
        "secret": secret,
        "store": store,
        "stored": stored,
        "arguments": arguments,
        "operation_hash": operation_hash,
        "issue": issue,
        "resolve": resolve,
    }
    try:
        yield context
    finally:
        store.close()


def test_resolution_grant_is_bound_to_tenant_and_operation(secret_context):
    grant = secret_context["issue"]()
    with pytest.raises(PermissionError, match="scope mismatch"):
        secret_context["resolve"](grant, tenant_id="tenant-other")

    with pytest.raises(PermissionError, match="scope mismatch"):
        secret_context["resolve"](grant, operation_hash="0" * 64)

    assert secret_context["resolve"](grant) == secret_context["secret"]


def test_resolution_grant_nonce_cannot_be_replayed(secret_context):
    grant = secret_context["issue"]()
    assert secret_context["resolve"](grant) == secret_context["secret"]
    with pytest.raises(PermissionError, match="already been consumed"):
        secret_context["resolve"](grant)


def test_resolution_grant_rejects_modified_signature(secret_context):
    grant = secret_context["issue"]()
    encoded, signature = grant.split(".", 1)
    replacement = "A" if signature[0] != "A" else "B"
    tampered = encoded + "." + replacement + signature[1:]
    with pytest.raises(PermissionError, match="Invalid resolution grant"):
        secret_context["resolve"](tampered)


def test_secret_store_file_does_not_contain_registered_plaintext(secret_context):
    database = secret_context["database"]
    secret = secret_context["secret"]
    secret_context["store"]._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    assert secret.encode("utf-8") not in database.read_bytes()


def _append_event(log, index):
    log.log_event(
        AuditEventType.LLM_CALL,
        "org-acceptance",
        "agent-acceptance",
        f"tool:{index}",
        "allowed",
    )


def test_audit_anchor_verifier_accepts_intact_export(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "audit-anchors.jsonl"
    monkeypatch.setenv("AGENTGUARD_AUDIT_ANCHOR_FILE", str(anchor_path))
    log = ImmutableAuditLog(backup_file=str(audit_path), sign_every=0)
    for index in range(4):
        _append_event(log, index)
    anchor = log.publish_anchor()
    assert anchor["independent"] is True
    valid, report = verify_bundle(audit_path, anchor_path)
    assert valid is True
    assert report["entries_checked"] == 4


def test_audit_anchor_verifier_detects_truncation(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "audit-anchors.jsonl"
    monkeypatch.setenv("AGENTGUARD_AUDIT_ANCHOR_FILE", str(anchor_path))
    log = ImmutableAuditLog(backup_file=str(audit_path), sign_every=0)
    for index in range(3):
        _append_event(log, index)
    log.publish_anchor()
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    audit_path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
    valid, report = verify_bundle(audit_path, anchor_path)
    assert valid is False
    assert any(
        item["type"]
        in {
            "anchor_count_mismatch",
            "anchor_head_mismatch",
            "historical_anchor_head_mismatch",
        }
        for item in report["violations"]
    )


def test_audit_anchor_verifier_detects_entry_mutation(tmp_path, monkeypatch):
    audit_path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "audit-anchors.jsonl"
    monkeypatch.setenv("AGENTGUARD_AUDIT_ANCHOR_FILE", str(anchor_path))
    log = ImmutableAuditLog(backup_file=str(audit_path), sign_every=0)
    _append_event(log, "mutation")
    log.publish_anchor()
    entry = json.loads(audit_path.read_text(encoding="utf-8"))
    entry["action"] = "forged"
    audit_path.write_text(json.dumps(entry) + "\n", encoding="utf-8")
    valid, report = verify_bundle(audit_path, anchor_path)
    assert valid is False
    assert any(item["type"] == "hash_mismatch" for item in report["violations"])


def test_verifier_checks_all_historical_anchors(tmp_path):
    audit_path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "audit-anchors.jsonl"
    entries = []
    previous = "GENESIS"
    for index in range(3):
        entry = {
            "event_id": f"event-{index}",
            "timestamp": float(index),
            "event_type": "llm_call",
            "org_id": "org",
            "actor": "agent",
            "resource": f"tool:{index}",
            "action": "allowed",
            "details": {},
            "risk_level": "low",
            "prev_hash": previous,
        }
        canonical = json.dumps(
            entry, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode()
        entry["entry_hash"] = hashlib.sha256(canonical).hexdigest()
        previous = entry["entry_hash"]
        entries.append(entry)

    original_prefix_hash = entries[1]["entry_hash"]
    # Recompute a modified chain and a forged later anchor. The earlier external
    # anchor must still expose the rewritten prefix.
    entries[1]["action"] = "rewritten"
    canonical = {
        key: entries[1][key]
        for key in (
            "event_id",
            "timestamp",
            "event_type",
            "org_id",
            "actor",
            "resource",
            "action",
            "details",
            "risk_level",
            "prev_hash",
        )
    }
    entries[1]["entry_hash"] = hashlib.sha256(
        json.dumps(
            canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode()
    ).hexdigest()
    entries[2]["prev_hash"] = entries[1]["entry_hash"]
    canonical = {
        key: entries[2][key]
        for key in (
            "event_id",
            "timestamp",
            "event_type",
            "org_id",
            "actor",
            "resource",
            "action",
            "details",
            "risk_level",
            "prev_hash",
        )
    }
    entries[2]["entry_hash"] = hashlib.sha256(
        json.dumps(
            canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode()
    ).hexdigest()
    audit_path.write_text("".join(json.dumps(row) + "\n" for row in entries))
    anchors = [
        {"entry_count": 2, "head_hash": original_prefix_hash},
        {"entry_count": 3, "head_hash": entries[2]["entry_hash"]},
    ]
    anchor_path.write_text("".join(json.dumps(row) + "\n" for row in anchors))
    valid, report = verify_bundle(audit_path, anchor_path)
    assert valid is False
    assert any(
        item["type"] == "historical_anchor_head_mismatch"
        for item in report["violations"]
    )


def test_audit_anchor_verifier_checks_ed25519_checkpoint_signature(
    tmp_path, monkeypatch
):
    audit_path = tmp_path / "signed-audit.jsonl"
    anchor_path = tmp_path / "signed-anchors.jsonl"
    public_key_path = tmp_path / "audit-public.pem"
    monkeypatch.setenv("AGENTGUARD_AUDIT_ANCHOR_FILE", str(anchor_path))
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    public_key_path.write_bytes(public_pem)
    log = ImmutableAuditLog(
        backup_file=str(audit_path),
        signing_key_pem=private_pem,
        verifying_key_pem=public_pem.decode("ascii"),
        sign_every=1,
    )
    _append_event(log, "signed")
    log.publish_anchor()
    valid, report = verify_bundle(audit_path, anchor_path, public_key_path)
    assert valid is True
    assert report["signatures_verified"] == 1

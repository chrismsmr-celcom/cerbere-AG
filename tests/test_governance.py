import json
import time

import pytest

from collector.db import get_db, init_db
from collector.governance import (
    authorize_delegation,
    delete_permission_override,
    get_lineage,
    grant_delegation,
    permission_override,
    revoke_tree,
    set_permission_override,
)
from collector.migrations import run_migrations


@pytest.fixture(autouse=True)
def governance_db(temp_db, monkeypatch):
    monkeypatch.setenv("AGENTGUARD_DB_TYPE", "sqlite")
    init_db()
    run_migrations()
    yield


def test_root_and_nested_delegation_are_scoped_and_persistent(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_DELEGABLE_SCOPES", "tool.read,tool.write.*")
    root = grant_delegation(
        tenant_id="tenant_a",
        org_id="org_a",
        parent_agent_id="agent_root",
        child_agent_id="agent_worker",
        scopes=["tool.read", "tool.write.file"],
        ttl_seconds=900,
        actor_id="agent_root",
    )
    assert authorize_delegation(
        root["delegation_id"],
        tenant_id="tenant_a",
        child_agent_id="agent_worker",
        scope="tool.read",
    )
    assert not authorize_delegation(
        root["delegation_id"],
        tenant_id="tenant_a",
        child_agent_id="agent_worker",
        scope="tool.delete",
    )
    child = grant_delegation(
        tenant_id="tenant_a",
        org_id="org_a",
        parent_agent_id="agent_worker",
        child_agent_id="agent_subtask",
        scopes=["tool.read"],
        ttl_seconds=300,
        parent_delegation_id=root["delegation_id"],
        actor_id="agent_worker",
    )
    assert authorize_delegation(
        child["delegation_id"],
        tenant_id="tenant_a",
        child_agent_id="agent_subtask",
        scope="tool.read",
    )
    assert get_lineage("tenant_a", "org_a")["edges"]


def test_child_cannot_escalate_or_outlive_parent(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_DELEGABLE_SCOPES", "tool.read")
    root = grant_delegation(
        tenant_id="tenant_a",
        org_id="org_a",
        parent_agent_id="root",
        child_agent_id="worker",
        scopes=["tool.read"],
        ttl_seconds=60,
        actor_id="root",
    )
    with pytest.raises(PermissionError, match="parent_delegation_id"):
        grant_delegation(
            tenant_id="tenant_a",
            org_id="org_a",
            parent_agent_id="worker",
            child_agent_id="another-child",
            scopes=["tool.read"],
            ttl_seconds=30,
            actor_id="worker",
        )
    with pytest.raises(PermissionError, match="subset"):
        grant_delegation(
            tenant_id="tenant_a",
            org_id="org_a",
            parent_agent_id="worker",
            child_agent_id="child",
            scopes=["tool.write"],
            ttl_seconds=30,
            parent_delegation_id=root["delegation_id"],
            actor_id="worker",
        )
    with pytest.raises(PermissionError, match="outlive"):
        grant_delegation(
            tenant_id="tenant_a",
            org_id="org_a",
            parent_agent_id="worker",
            child_agent_id="child",
            scopes=["tool.read"],
            ttl_seconds=90,
            parent_delegation_id=root["delegation_id"],
            actor_id="worker",
        )


def test_revocation_invalidates_all_descendants(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_DELEGABLE_SCOPES", "tool.read")
    root = grant_delegation(
        tenant_id="tenant_a",
        org_id="org_a",
        parent_agent_id="root",
        child_agent_id="worker",
        scopes=["tool.read"],
        ttl_seconds=900,
        actor_id="root",
    )
    child = grant_delegation(
        tenant_id="tenant_a",
        org_id="org_a",
        parent_agent_id="worker",
        child_agent_id="leaf",
        scopes=["tool.read"],
        ttl_seconds=300,
        parent_delegation_id=root["delegation_id"],
        actor_id="worker",
    )
    revoked = revoke_tree(
        root["delegation_id"], tenant_id="tenant_a", org_id="org_a", actor_id="root"
    )
    assert set(revoked) == {root["delegation_id"], child["delegation_id"]}
    assert not authorize_delegation(
        child["delegation_id"],
        tenant_id="tenant_a",
        child_agent_id="leaf",
        scope="tool.read",
    )


def test_root_delegation_is_disabled_without_operator_scope_allowlist(monkeypatch):
    monkeypatch.delenv("AGENTGUARD_DELEGABLE_SCOPES", raising=False)
    with pytest.raises(PermissionError, match="disabled"):
        grant_delegation(
            tenant_id="tenant_a",
            org_id="org_a",
            parent_agent_id="root",
            child_agent_id="worker",
            scopes=["tool.read"],
            ttl_seconds=300,
            actor_id="root",
        )


def test_rbac_overrides_are_tenant_and_org_scoped():
    saved = set_permission_override(
        tenant_id="tenant_a",
        org_id="org_a",
        role="developer",
        permission="agent:create",
        allowed=False,
        actor_id="admin",
    )
    assert saved["allowed"] is False
    assert (
        permission_override("tenant_a", "org_a", "developer", "agent:create") is False
    )
    assert permission_override("tenant_a", "org_b", "developer", "agent:create") is None


def test_lineage_joins_parent_tool_and_value_free_data_provenance():
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute("""CREATE TABLE IF NOT EXISTS agent_event_envelopes (
            event_id TEXT PRIMARY KEY, tenant_id TEXT, org_id TEXT, agent_id TEXT,
            session_id TEXT, event_kind TEXT, occurred_at REAL, payload TEXT)""")
        payload = {
            "parent_agent_id": "agent_parent",
            "tool_name": "read_file",
            "provenance_records": [
                {
                    "data_id": "data_123",
                    "parent_data_ids": ["data_000"],
                    "classification": "CONFIDENTIAL",
                    "source": "workspace/file.txt",
                    "transformation": "read",
                }
            ],
        }
        cur.execute(
            """INSERT INTO agent_event_envelopes
            (event_id, tenant_id, org_id, agent_id, session_id, event_kind, occurred_at, payload)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                "evt_1",
                "tenant_a",
                "org_a",
                "agent_child",
                "sess_1",
                "tool.result",
                time.time(),
                json.dumps(payload),
            ),
        )
        conn.commit()
    finally:
        conn.close()
    graph = get_lineage("tenant_a", "org_a")
    kinds = {n["kind"] for n in graph["nodes"]}
    assert {"agent", "tool", "data"}.issubset(kinds)
    assert any(e["kind"] == "data_lineage" for e in graph["edges"])


def test_rbac_override_can_be_reset_to_default():
    set_permission_override(
        tenant_id="tenant_a",
        org_id="org_a",
        role="developer",
        permission="agent:create",
        allowed=False,
        actor_id="admin",
    )
    assert (
        permission_override("tenant_a", "org_a", "developer", "agent:create") is False
    )
    assert delete_permission_override(
        tenant_id="tenant_a",
        org_id="org_a",
        role="developer",
        permission="agent:create",
        actor_id="admin",
    )
    assert permission_override("tenant_a", "org_a", "developer", "agent:create") is None

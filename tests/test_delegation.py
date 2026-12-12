import pytest

from agentguard.delegation import DelegationError, DelegationRegistry
from collector.migrations import run_migrations


@pytest.fixture
def registry(tmp_path, monkeypatch):
    from tests.dbmode import configure_db

    configure_db(monkeypatch, tmp_path, "delegations")
    run_migrations(init=True)
    return DelegationRegistry()


def test_delegation_persists_and_authorizes_across_registry_instances(registry):
    root = registry.grant(
        tenant_id="tenant-a",
        parent_agent_id="root",
        child_agent_id="worker",
        scopes={"tools.read", "lineage:write"},
        ttl_seconds=3600,
    )
    other_worker = DelegationRegistry()
    assert other_worker.authorize(
        root.delegation_id,
        tenant_id="tenant-a",
        parent_agent_id="root",
        child_agent_id="worker",
        scope="tools.read",
    )
    assert not other_worker.authorize(
        root.delegation_id,
        tenant_id="tenant-b",
        parent_agent_id="root",
        child_agent_id="worker",
        scope="tools.read",
    )


def test_child_cannot_expand_scope_or_outlive_parent(registry):
    root = registry.grant(
        tenant_id="tenant-a",
        parent_agent_id="root",
        child_agent_id="worker",
        scopes={"tools.read", "delegations:delegate"},
        ttl_seconds=120,
    )
    with pytest.raises(DelegationError, match="scopes exceed"):
        registry.grant(
            tenant_id="tenant-a",
            parent_agent_id="worker",
            child_agent_id="grandchild",
            scopes={"tools.write"},
            ttl_seconds=60,
            parent_delegation_id=root.delegation_id,
        )
    with pytest.raises(DelegationError, match="cannot outlive"):
        registry.grant(
            tenant_id="tenant-a",
            parent_agent_id="worker",
            child_agent_id="grandchild",
            scopes={"tools.read"},
            ttl_seconds=300,
            parent_delegation_id=root.delegation_id,
        )


def test_revocation_cascades_and_invalidates_descendants(registry):
    root = registry.grant(
        tenant_id="tenant-a",
        parent_agent_id="root",
        child_agent_id="worker",
        scopes={"tools.*", "delegations:delegate"},
        ttl_seconds=3600,
    )
    child = registry.grant(
        tenant_id="tenant-a",
        parent_agent_id="worker",
        child_agent_id="grandchild",
        scopes={"tools.read"},
        ttl_seconds=1800,
        parent_delegation_id=root.delegation_id,
    )
    assert registry.authorize(
        child.delegation_id,
        tenant_id="tenant-a",
        parent_agent_id="worker",
        child_agent_id="grandchild",
        scope="tools.read",
    )
    revoked = registry.revoke(root.delegation_id, tenant_id="tenant-a")
    assert set(revoked) == {root.delegation_id, child.delegation_id}
    assert not registry.authorize(
        child.delegation_id,
        tenant_id="tenant-a",
        parent_agent_id="worker",
        child_agent_id="grandchild",
        scope="tools.read",
    )


def test_revocation_is_tenant_scoped(registry):
    item = registry.grant(
        tenant_id="tenant-a",
        parent_agent_id="root",
        child_agent_id="worker",
        scopes={"tools.read"},
        ttl_seconds=3600,
    )
    assert registry.revoke(item.delegation_id, tenant_id="tenant-b") == []
    assert registry.authorize(
        item.delegation_id,
        tenant_id="tenant-a",
        parent_agent_id="root",
        child_agent_id="worker",
        scope="tools.read",
    )


def test_delegated_only_binding_survives_revocation_until_human_promotion(registry):
    item = registry.grant(
        tenant_id="tenant-a",
        org_id="org-a",
        parent_agent_id="root",
        child_agent_id="worker",
        scopes={"tools.read"},
        ttl_seconds=3600,
    )
    assert DelegationRegistry().is_required("tenant-a", "worker")
    registry.revoke(item.delegation_id, tenant_id="tenant-a")
    assert DelegationRegistry().is_required("tenant-a", "worker")
    assert registry.clear_requirement("tenant-a", "org-a", "worker")
    assert not DelegationRegistry().is_required("tenant-a", "worker")


def test_parent_must_have_explicit_delegation_scope(registry):
    root = registry.grant(
        tenant_id="tenant-a",
        parent_agent_id="root",
        child_agent_id="worker",
        scopes={"tools.read"},
        ttl_seconds=3600,
    )
    with pytest.raises(DelegationError, match="authority to create descendants"):
        registry.grant(
            tenant_id="tenant-a",
            parent_agent_id="worker",
            child_agent_id="grandchild",
            scopes={"tools.read"},
            ttl_seconds=120,
            parent_delegation_id=root.delegation_id,
        )


def test_delegation_is_bound_to_issuing_organization(registry):
    item = registry.grant(
        tenant_id="tenant-a",
        org_id="org-a",
        parent_agent_id="root",
        child_agent_id="worker",
        scopes={"tools.read"},
        ttl_seconds=3600,
    )

    stored = registry.get(item.delegation_id)
    assert stored is not None
    assert stored.org_id == "org-a"
    assert not registry.authorize(
        item.delegation_id,
        tenant_id="tenant-a",
        parent_agent_id="root",
        child_agent_id="worker",
        scope="tools.read",
        org_id="org-b",
    )
    assert [x.delegation_id for x in registry.list("tenant-a", org_id="org-a")] == [
        item.delegation_id
    ]
    assert registry.list("tenant-a", org_id="org-b") == []

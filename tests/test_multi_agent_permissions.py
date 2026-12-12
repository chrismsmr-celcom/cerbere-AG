from agentguard.identity import Role, role_has_permission


def test_multi_agent_permissions_follow_least_privilege():
    assert role_has_permission(Role.ADMIN, "delegations:manage")
    assert role_has_permission(Role.ADMIN, "rbac:manage")
    assert role_has_permission(Role.DEVELOPER, "delegations:manage")
    assert role_has_permission(Role.DEVELOPER, "lineage:read")
    assert role_has_permission(Role.AUDITOR, "delegations:read")
    assert role_has_permission(Role.AUDITOR, "lineage:read")
    assert not role_has_permission(Role.AUDITOR, "delegations:manage")
    assert not role_has_permission(Role.VIEWER, "lineage:read")
    assert not role_has_permission(Role.AGENT, "rbac:manage")

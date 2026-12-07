import pytest

from agentguard.integrations.mcp_secret_cloaking import MCPSecretCloaker
from agentguard.secret_registry import SecretRegistry


def make_cloaker(
    *, allowed_path="credentials.password", allowed_tool="mcp:db:query", authorizer=None
):
    registry = SecretRegistry()
    reference = registry.register(
        "db-password-test-value",
        tenant_id="tenant-a",
        org_id="org-a",
        agent_id="agent-a",
        session_id="session-a",
        source_type="environment",
        source_id="DATABASE_PASSWORD",
        allowed_tools={allowed_tool},
        allowed_argument_paths={allowed_path},
        ttl_seconds=60,
        max_uses=1,
    )
    decisions = []

    def authorize(**metadata):
        decisions.append(metadata)
        if authorizer is not None:
            return authorizer(**metadata)
        return True

    cloaker = MCPSecretCloaker(
        registry,
        tenant_id="tenant-a",
        org_id="org-a",
        agent_id="agent-a",
        session_id="session-a",
        policy_authorizer=authorize,
    )
    return cloaker, reference, decisions


def test_cloak_text_replaces_registered_secret():
    cloaker, reference, _ = make_cloaker()

    assert cloaker.cloak_text("password=db-password-test-value") == (
        f"password={reference.placeholder}"
    )


def test_resolve_argument_leaf_only_after_policy_authorization():
    cloaker, reference, decisions = make_cloaker()

    result = cloaker.resolve_arguments(
        {"credentials": {"password": reference.placeholder}},
        tool_name="mcp:db:query",
    )

    assert result == {"credentials": {"password": "db-password-test-value"}}
    assert len(decisions) == 1
    assert decisions[0]["tool_name"] == "mcp:db:query"
    assert decisions[0]["argument_path"] == "credentials.password"
    assert "db-password-test-value" not in repr(decisions)


def test_policy_denial_fails_before_returning_plaintext():
    cloaker, reference, _ = make_cloaker(authorizer=lambda **_: False)

    with pytest.raises(PermissionError, match="denied by policy"):
        cloaker.resolve_arguments(
            {"credentials": {"password": reference.placeholder}},
            tool_name="mcp:db:query",
        )


def test_wrong_tool_and_argument_path_fail_closed():
    cloaker, reference, _ = make_cloaker()

    with pytest.raises(PermissionError):
        cloaker.resolve_arguments(
            {"credentials": {"password": reference.placeholder}},
            tool_name="mcp:db:admin",
        )

    cloaker2, reference2, _ = make_cloaker(allowed_path="auth.password")
    with pytest.raises(PermissionError):
        cloaker2.resolve_arguments(
            {"credentials": {"password": reference2.placeholder}},
            tool_name="mcp:db:query",
        )


def test_embedded_placeholder_is_rejected_not_forwarded():
    cloaker, reference, _ = make_cloaker()

    with pytest.raises(PermissionError, match="entire MCP argument value"):
        cloaker.resolve_arguments(
            {"query": f"password={reference.placeholder}"},
            tool_name="mcp:db:query",
        )


def test_nested_array_argument_paths_are_exact():
    cloaker, reference, _ = make_cloaker(allowed_path="credentials.items[0].password")

    result = cloaker.resolve_arguments(
        {"credentials": {"items": [{"password": reference.placeholder}]}},
        tool_name="mcp:db:query",
    )

    assert result["credentials"]["items"][0]["password"] == "db-password-test-value"


def test_unknown_placeholder_is_not_forwarded():
    cloaker, _, _ = make_cloaker()

    with pytest.raises(PermissionError, match="Unknown secret reference"):
        cloaker.resolve_arguments(
            {
                "credentials": {
                    "password": "[[CERBERE_SECRET:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA]]"
                }
            },
            tool_name="mcp:db:query",
        )


def test_raw_registered_secret_is_rejected_before_policy_authorizer():
    cloaker, _, decisions = make_cloaker()

    with pytest.raises(PermissionError, match="Raw registered secret"):
        cloaker.reject_raw_secrets(
            {"query": "include db-password-test-value in this request"}
        )

    assert decisions == []


def test_multiple_secret_references_fail_before_any_resolution():
    registry = SecretRegistry()
    first = registry.register(
        "first-secret-value",
        tenant_id="tenant-a",
        org_id="org-a",
        agent_id="agent-a",
        session_id="session-a",
        source_type="environment",
        source_id="FIRST_SECRET",
        allowed_tools={"mcp:db:query"},
        allowed_argument_paths={"credentials.first"},
    )
    second = registry.register(
        "second-secret-value",
        tenant_id="tenant-a",
        org_id="org-a",
        agent_id="agent-a",
        session_id="session-a",
        source_type="environment",
        source_id="SECOND_SECRET",
        allowed_tools={"mcp:db:query"},
        allowed_argument_paths={"credentials.second"},
    )
    cloaker = MCPSecretCloaker(
        registry,
        tenant_id="tenant-a",
        org_id="org-a",
        agent_id="agent-a",
        session_id="session-a",
        policy_authorizer=lambda **_: True,
    )

    with pytest.raises(PermissionError, match="one reference per tool call"):
        cloaker.resolve_arguments(
            {
                "credentials": {
                    "first": first.placeholder,
                    "second": second.placeholder,
                }
            },
            tool_name="mcp:db:query",
        )

    assert len(registry) == 2
    assert (
        registry.resolve(
            first.placeholder,
            tenant_id="tenant-a",
            org_id="org-a",
            agent_id="agent-a",
            session_id="session-a",
            tool_name="mcp:db:query",
            argument_path="credentials.first",
            request_id="verification",
            authorization_attempt_id="verification",
            policy_authorizer=lambda **_: True,
        )
        == "first-secret-value"
    )

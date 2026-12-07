"""MCP argument/result boundary helpers for the Secret Cloaking prototype.

This adapter only transforms explicitly registered values. It does not discover
secrets, intercept non-MCP traffic, or protect tools that bypass the gateway.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from uuid import uuid4

from agentguard.secret_registry import SecretRegistry

_PLACEHOLDER_MARKER = "[[CERBERE_SECRET:"
_PLACEHOLDER_PATTERN = re.compile(r"\[\[CERBERE_SECRET:[A-Za-z0-9_-]{32}\]\]")


class MCPSecretCloaker:
    """Cloak known values in MCP text and resolve references in tool arguments."""

    def __init__(
        self,
        registry: SecretRegistry,
        *,
        tenant_id: str,
        org_id: str,
        agent_id: str,
        session_id: str,
        policy_authorizer,
    ) -> None:
        required = {
            "tenant_id": tenant_id,
            "org_id": org_id,
            "agent_id": agent_id,
            "session_id": session_id,
        }
        if not all(
            isinstance(value, str) and value.strip() for value in required.values()
        ):
            raise ValueError(
                "MCP Secret Cloaking requires a complete trusted identity scope"
            )
        if not callable(policy_authorizer):
            raise ValueError("MCP Secret Cloaking requires a policy authorizer")

        self.registry = registry
        self.tenant_id = tenant_id
        self.org_id = org_id
        self.agent_id = agent_id
        self.session_id = session_id
        self.policy_authorizer = policy_authorizer

    def cloak_text(self, text: str) -> str:
        """Replace registered plaintext values before MCP text reaches the model."""
        return self.registry.cloak_text(text)

    def resolve_arguments(
        self,
        arguments: Mapping[str, Any],
        *,
        tool_name: str,
    ) -> dict[str, Any]:
        """Resolve exact placeholder-valued argument leaves after policy approval.

        A placeholder embedded inside a larger string is rejected rather than
        forwarded unresolved. This keeps the first implementation deliberately
        strict and avoids ambiguous partial interpolation.
        """
        if not isinstance(arguments, Mapping):
            raise TypeError("MCP tool arguments must be a mapping")
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise ValueError("A canonical MCP tool name is required")

        request_id = f"mcp-{uuid4().hex}"
        authorization_attempt_id = f"mcp-policy-recheck-{uuid4().hex}"

        def walk(value: Any, path: str) -> Any:
            if isinstance(value, str):
                if _PLACEHOLDER_MARKER not in value:
                    return value
                if not _PLACEHOLDER_PATTERN.fullmatch(value):
                    raise PermissionError(
                        "Secret references must occupy an entire MCP argument value"
                    )
                return self.registry.resolve(
                    value,
                    tenant_id=self.tenant_id,
                    org_id=self.org_id,
                    agent_id=self.agent_id,
                    session_id=self.session_id,
                    tool_name=tool_name,
                    argument_path=path,
                    request_id=request_id,
                    authorization_attempt_id=authorization_attempt_id,
                    policy_authorizer=self.policy_authorizer,
                )
            if isinstance(value, Mapping):
                resolved: dict[str, Any] = {}
                for key, child in value.items():
                    if not isinstance(key, str):
                        raise TypeError("MCP argument object keys must be strings")
                    if _PLACEHOLDER_MARKER in key:
                        raise PermissionError(
                            "Secret references are not allowed in argument keys"
                        )
                    child_path = f"{path}.{key}" if path else key
                    resolved[key] = walk(child, child_path)
                return resolved
            if isinstance(value, list):
                return [
                    walk(child, f"{path}[{index}]") for index, child in enumerate(value)
                ]
            if isinstance(value, tuple):
                return tuple(
                    walk(child, f"{path}[{index}]") for index, child in enumerate(value)
                )
            return value

        return walk(dict(arguments), "")

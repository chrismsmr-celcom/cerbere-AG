"""MCP boundary adapter backed by encrypted persistent Secret Cloaking grants."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any

from agentguard.secret_store import (
    EncryptedSecretStore,
    GrantSigner,
    StoredSecret,
    operation_digest,
)

_PLACEHOLDER = re.compile(r"\[\[CERBERE_SECRET:([A-Za-z0-9_-]{32})\]\]")
_MARKER = "[[CERBERE_SECRET:"


class MCPSecretStoreCloaker:
    """Cloak configured values and resolve one exact argument leaf per approved call."""

    def __init__(
        self,
        store: EncryptedSecretStore,
        signer: GrantSigner,
        references: Mapping[str, Mapping[str, Any]],
        secrets_by_value: Mapping[str, str],
        *,
        tenant_id: str,
        org_id: str,
        agent_id: str,
        session_id: str,
        audience: str,
        authorization_check: Callable[..., bool],
    ) -> None:
        self.store = store
        self.signer = signer
        self.references = dict(references)
        self.secrets_by_value = dict(secrets_by_value)
        self.tenant_id = tenant_id
        self.org_id = org_id
        self.agent_id = agent_id
        self.session_id = session_id
        self.audience = audience
        self.authorization_check = authorization_check

    def cloak_text(self, text: str) -> str:
        if not isinstance(text, str) or not text or not self.secrets_by_value:
            return text
        values = sorted(self.secrets_by_value, key=len, reverse=True)
        pattern = re.compile("|".join(re.escape(value) for value in values))
        return pattern.sub(lambda match: self.secrets_by_value[match.group(0)], text)

    def reject_raw_secrets(self, value: Any) -> None:
        def inspect(item: Any) -> None:
            if isinstance(item, str):
                if self.cloak_text(item) != item:
                    raise PermissionError(
                        "Raw registered secret values are not accepted in MCP arguments"
                    )
            elif isinstance(item, Mapping):
                for key, child in item.items():
                    if isinstance(key, str) and self.cloak_text(key) != key:
                        raise PermissionError(
                            "Raw registered secret values are not accepted in MCP argument keys"
                        )
                    inspect(child)
            elif isinstance(item, (list, tuple)):
                for child in item:
                    inspect(child)

        inspect(value)

    def resolve_arguments(
        self,
        arguments: Mapping[str, Any],
        *,
        tool_name: str,
        authorization_attempt_id: str,
    ) -> dict[str, Any]:
        if not isinstance(arguments, Mapping):
            raise TypeError("MCP tool arguments must be a mapping")
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise ValueError("A canonical MCP tool name is required")
        if (
            not isinstance(authorization_attempt_id, str)
            or not authorization_attempt_id.strip()
        ):
            raise PermissionError("A successful authorization attempt is required")

        self.reject_raw_secrets(arguments)
        references: list[tuple[str, str]] = []

        def collect(value: Any, path: str) -> None:
            if isinstance(value, str):
                if _MARKER in value:
                    match = _PLACEHOLDER.fullmatch(value)
                    if match is None:
                        raise PermissionError(
                            "Secret references must occupy an entire MCP argument value"
                        )
                    references.append((value, path))
            elif isinstance(value, Mapping):
                for key, child in value.items():
                    if not isinstance(key, str):
                        raise TypeError("MCP argument object keys must be strings")
                    if _MARKER in key:
                        raise PermissionError(
                            "Secret references are not allowed in argument keys"
                        )
                    collect(child, f"{path}.{key}" if path else key)
            elif isinstance(value, (list, tuple)):
                for index, child in enumerate(value):
                    collect(child, f"{path}[{index}]")

        collect(arguments, "")
        if len(references) > 1:
            raise PermissionError(
                "MCP Secret Cloaking currently permits one reference per tool call"
            )

        operation_hash = operation_digest(tool_name, dict(arguments))

        def walk(value: Any, path: str) -> Any:
            if isinstance(value, str) and _MARKER in value:
                match = _PLACEHOLDER.fullmatch(value)
                if match is None:
                    raise PermissionError(
                        "Secret references must occupy an entire MCP argument value"
                    )
                binding = self.references.get(value)
                if binding is None:
                    raise PermissionError("Unknown secret reference")
                stored: StoredSecret = binding["stored"]
                if (
                    binding["tool_name"] != tool_name
                    or binding["argument_path"] != path
                ):
                    raise PermissionError(
                        "Secret reference is outside its configured tool or argument path"
                    )
                metadata = {
                    "reference_id": stored.reference_id,
                    "tenant_id": self.tenant_id,
                    "org_id": self.org_id,
                    "agent_id": self.agent_id,
                    "session_id": self.session_id,
                    "tool_name": tool_name,
                    "argument_path": path,
                    "authorization_attempt_id": authorization_attempt_id,
                }
                if not self.authorization_check(**metadata):
                    raise PermissionError(
                        "Secret resolution requires a successful policy authorization"
                    )
                grant = self.signer.issue(
                    reference_id=stored.reference_id,
                    secret_version=stored.version,
                    tenant_id=self.tenant_id,
                    org_id=self.org_id,
                    agent_id=self.agent_id,
                    session_id=self.session_id,
                    tool_name=tool_name,
                    argument_path=path,
                    operation_hash=operation_hash,
                    authorization_attempt_id=authorization_attempt_id,
                    audience=self.audience,
                    ttl_seconds=30,
                )
                return self.store.resolve_with_grant(
                    grant,
                    tenant_id=self.tenant_id,
                    org_id=self.org_id,
                    agent_id=self.agent_id,
                    session_id=self.session_id,
                    tool_name=tool_name,
                    argument_path=path,
                    operation_hash=operation_hash,
                    authorization_attempt_id=authorization_attempt_id,
                )
            if isinstance(value, Mapping):
                return {
                    key: walk(child, f"{path}.{key}" if path else key)
                    for key, child in value.items()
                }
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

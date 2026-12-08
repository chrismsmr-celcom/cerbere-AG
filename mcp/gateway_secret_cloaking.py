"""Identity- and upstream-scoped Secret Cloaking for the multi-upstream MCP gateway."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Any



class GatewaySecretCloaking:
    """Own durable bindings without sharing references across gateway identities."""

    def __init__(self, config: Any) -> None:
        self._contexts: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        self._identity_secrets: dict[tuple[str, str, str], dict[str, str]] = {}
        self._global_secrets: dict[str, str] = {}
        self._store = None
        self._signer = None
        self._cloaker_type = None
        self._audience = "mcp-gateway:multi-upstream"
        self._source_env_names: set[str] = set()

        bindings_exist = any(server.secret_bindings for server in config.servers)
        if not bindings_exist:
            return

        from agentguard.integrations.decision_bridge import enforcement_mode

        if enforcement_mode() != "enforce":
            raise ValueError(
                "Multi-upstream Secret Cloaking requires "
                "AGENTGUARD_ENFORCEMENT_MODE=enforce"
            )

        database_path = os.environ.get("AGENTGUARD_SECRET_STORE_PATH", "").strip()
        encryption_key_raw = os.environ.get(
            "AGENTGUARD_SECRET_STORE_KEY_B64", ""
        ).strip()
        signing_key_raw = os.environ.get(
            "AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64", ""
        ).strip()
        if not database_path or not encryption_key_raw or not signing_key_raw:
            raise ValueError(
                "Multi-upstream Secret Cloaking requires "
                "AGENTGUARD_SECRET_STORE_PATH, AGENTGUARD_SECRET_STORE_KEY_B64 "
                "and AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64"
            )

        try:
            encryption_key = base64.b64decode(encryption_key_raw, validate=True)
            signing_key = base64.b64decode(signing_key_raw, validate=True)
        except (ValueError, base64.binascii.Error):
            raise ValueError("Secret Cloaking keys must be valid base64") from None
        if len(encryption_key) != 32 or len(signing_key) != 32:
            raise ValueError("Secret Cloaking AES and Ed25519 keys must decode to 32 bytes")

        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from agentguard.integrations.mcp_secret_store import MCPSecretStoreCloaker
        from agentguard.secret_store import EncryptedSecretStore, GrantSigner

        self._cloaker_type = MCPSecretStoreCloaker
        self._signer = GrantSigner(Ed25519PrivateKey.from_private_bytes(signing_key))
        self._audience = os.environ.get(
            "AGENTGUARD_SECRET_GRANT_AUDIENCE", self._audience
        ).strip()
        if not self._audience:
            raise ValueError("Secret Cloaking grant audience must not be empty")
        self._store = EncryptedSecretStore(
            database_path,
            encryption_key=encryption_key,
            grant_public_key=self._signer.public_key_bytes,
            audience=self._audience,
        )

        identities = [config.key_identity(None)]
        for api_key in config.api_keys:
            identities.append(config.key_identity(api_key))

        for spec in config.servers:
            if not spec.secret_bindings:
                continue
            for identity in identities:
                allowed_servers = identity.get("allowed_servers")
                if allowed_servers is not None and spec.label not in allowed_servers:
                    continue

                scope_key = self._scope_key(identity, spec.label)
                references: dict[str, dict[str, Any]] = {}
                secrets_by_value: dict[str, str] = {}
                for binding in spec.secret_bindings:
                    env_name = binding["env"]
                    secret_value = os.environ.get(env_name)
                    if not secret_value:
                        raise ValueError(
                            f"Configured secret environment variable is missing: {env_name}"
                        )
                    if secret_value in secrets_by_value:
                        raise ValueError(
                            f"Duplicate plaintext secret binding on upstream '{spec.label}'"
                        )

                    binding_identity = {
                        "tenant_id": identity["tenant_id"],
                        "org_id": identity["org_id"],
                        "agent_id": identity["agent_id"],
                        "server": spec.label,
                        "source_type": "environment",
                        "source_id": env_name,
                        "tool": binding["tool"],
                        "argument_path": binding["argument_path"],
                    }
                    binding_id = hashlib.sha256(
                        json.dumps(
                            binding_identity, sort_keys=True, separators=(",", ":")
                        ).encode("utf-8")
                    ).hexdigest()
                    stored = self._store.register_binding(
                        secret_value,
                        binding_id=binding_id,
                        tenant_id=str(identity["tenant_id"]),
                        org_id=str(identity["org_id"]),
                        agent_id=str(identity["agent_id"]),
                        source_type="environment",
                        source_id=env_name,
                        ttl_seconds=binding.get("ttl_seconds", 300),
                        max_uses=binding.get("max_uses", 1),
                        classification="SECRET",
                    )
                    canonical_tool = f"mcp:{spec.label}:{binding['tool']}"
                    references[stored.placeholder] = {
                        "stored": stored,
                        "tool_name": canonical_tool,
                        "argument_path": binding["argument_path"],
                    }
                    secrets_by_value[secret_value] = stored.placeholder
                    identity_key = (
                        str(identity["tenant_id"]),
                        str(identity["org_id"]),
                        str(identity["agent_id"]),
                    )
                    identity_secrets = self._identity_secrets.setdefault(
                        identity_key, {}
                    )
                    existing_placeholder = identity_secrets.get(secret_value)
                    if existing_placeholder and existing_placeholder != stored.placeholder:
                        raise ValueError(
                            "A plaintext secret cannot have multiple upstream bindings "
                            "for the same agent identity"
                        )
                    identity_secrets[secret_value] = stored.placeholder
                    self._global_secrets.setdefault(secret_value, stored.placeholder)
                    self._source_env_names.add(env_name)

                self._contexts[scope_key] = {
                    "references": references,
                    "secrets_by_value": secrets_by_value,
                }

    @staticmethod
    def _scope_key(identity: dict[str, Any], label: str) -> tuple[str, str, str, str]:
        return (
            str(identity["tenant_id"]),
            str(identity["org_id"]),
            str(identity["agent_id"]),
            label,
        )

    @property
    def active(self) -> bool:
        return self._store is not None

    def upstream_environment(self) -> dict[str, str] | None:
        if not self.active:
            return None
        env = os.environ.copy()
        for name in self._source_env_names:
            env.pop(name, None)
        for name in (
            "AGENTGUARD_MCP_SECRET_BINDINGS",
            "AGENTGUARD_SECRET_STORE_KEY_B64",
            "AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64",
            "AGENTGUARD_SECRET_STORE_PATH",
            "AGENTGUARD_SECRET_GRANT_AUDIENCE",
        ):
            env.pop(name, None)
        return env

    def _context(self, identity: dict[str, Any], label: str):
        return self._contexts.get(self._scope_key(identity, label))

    def reject_raw_secrets(
        self, identity: dict[str, Any], label: str, arguments: dict[str, Any]
    ) -> None:
        self._reject_known_plaintext(arguments, self._global_secrets)
        context = self._context(identity, label)
        if context is None:
            self._reject_unknown_reference(arguments)
            return
        cloaker = self._cloaker_type(
            self._store,
            self._signer,
            context["references"],
            context["secrets_by_value"],
            tenant_id=str(identity["tenant_id"]),
            org_id=str(identity["org_id"]),
            agent_id=str(identity["agent_id"]),
            session_id=None,
            audience=self._audience,
            authorization_check=lambda **_: True,
        )
        cloaker.reject_raw_secrets(arguments)

    def resolve_arguments(
        self,
        identity: dict[str, Any],
        label: str,
        tool: str,
        arguments: dict[str, Any],
        authorization_attempt_id: str,
    ) -> tuple[dict[str, Any], Any | None]:
        context = self._context(identity, label)
        if context is None:
            self._reject_unknown_reference(arguments)
            return arguments, None

        canonical_tool = f"mcp:{label}:{tool}"

        def confirm_authorized_attempt(**metadata: Any) -> bool:
            return metadata.get("authorization_attempt_id") == authorization_attempt_id

        cloaker = MCPSecretStoreCloaker(
            self._store,
            self._signer,
            context["references"],
            context["secrets_by_value"],
            tenant_id=str(identity["tenant_id"]),
            org_id=str(identity["org_id"]),
            agent_id=str(identity["agent_id"]),
            session_id=None,
            audience=self._audience,
            authorization_check=confirm_authorized_attempt,
        )
        return (
            cloaker.resolve_arguments(
                arguments,
                tool_name=canonical_tool,
                authorization_attempt_id=authorization_attempt_id,
            ),
            cloaker,
        )

    def _reject_known_plaintext(
        self, value: Any, secrets_by_value: dict[str, str]
    ) -> None:
        if isinstance(value, str):
            if any(secret and secret in value for secret in secrets_by_value):
                raise PermissionError(
                    "Raw registered secret values are not accepted in MCP arguments"
                )
        elif isinstance(value, dict):
            for key, child in value.items():
                if isinstance(key, str) and any(
                    secret and secret in key for secret in secrets_by_value
                ):
                    raise PermissionError(
                        "Raw registered secret values are not accepted in MCP argument keys"
                    )
                self._reject_known_plaintext(child, secrets_by_value)
        elif isinstance(value, (list, tuple)):
            for child in value:
                self._reject_known_plaintext(child, secrets_by_value)

    def _reject_unknown_reference(self, value: Any) -> None:
        if isinstance(value, str):
            if "[[CERBERE_SECRET:" in value:
                raise PermissionError("Secret reference is not bound to this upstream identity")
        elif isinstance(value, dict):
            for key, child in value.items():
                if isinstance(key, str) and "[[CERBERE_SECRET:" in key:
                    raise PermissionError("Secret references are not allowed in argument keys")
                self._reject_unknown_reference(child)
        elif isinstance(value, (list, tuple)):
            for child in value:
                self._reject_unknown_reference(child)

    def cloak_text(self, identity: dict[str, Any], label: str, value: str) -> str:
        identity_key = (
            str(identity["tenant_id"]),
            str(identity["org_id"]),
            str(identity["agent_id"]),
        )
        secrets_by_value = self._identity_secrets.get(identity_key, {})
        if not secrets_by_value:
            secrets_by_value = self._global_secrets
        if not secrets_by_value:
            return value
        context = self._context(identity, label)
        references = context["references"] if context is not None else {}
        cloaker = MCPSecretStoreCloaker(
            self._store,
            self._signer,
            references,
            secrets_by_value,
            tenant_id=str(identity["tenant_id"]),
            org_id=str(identity["org_id"]),
            agent_id=str(identity["agent_id"]),
            session_id=None,
            audience=self._audience,
            authorization_check=lambda **_: False,
        )
        return cloaker.cloak_text(value)

    def close(self) -> None:
        if self._store is not None:
            self._store.close()
            self._store = None

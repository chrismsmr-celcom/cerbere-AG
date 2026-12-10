"""Just-in-time native hook secret resolution using the shared encrypted store.

The hook authorizes the opaque-reference request first, then resolves one exact
argument leaf for the host tool. This adapter currently targets Claude Code,
whose PreToolUse protocol supports updatedInput.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
from typing import Any

from agentguard.integrations.mcp_secret_store import MCPSecretStoreCloaker
from agentguard.secret_store import EncryptedSecretStore, GrantSigner


class NativeSecretBroker:
    """Resolve configured opaque references after a successful native decision."""

    def __init__(
        self,
        store: EncryptedSecretStore,
        signer: GrantSigner,
        references: dict[str, dict[str, Any]],
        secrets_by_value: dict[str, str],
        *,
        tenant_id: str,
        org_id: str,
        agent_id: str,
        session_id: str,
        audience: str,
    ) -> None:
        self.store = store
        self.signer = signer
        self.references = references
        self.secrets_by_value = secrets_by_value
        self.tenant_id = tenant_id
        self.org_id = org_id
        self.agent_id = agent_id
        self.session_id = session_id
        self.audience = audience

    @classmethod
    def reject_configured_raw_values(cls, arguments: dict[str, Any]) -> None:
        """Reject configured plaintext before policy telemetry, without opening the store."""
        raw = os.getenv("AGENTGUARD_NATIVE_SECRET_BINDINGS", "").strip()
        if not raw:
            return
        try:
            bindings = json.loads(raw)
        except json.JSONDecodeError:
            raise ValueError(
                "AGENTGUARD_NATIVE_SECRET_BINDINGS must be valid JSON"
            ) from None
        if not isinstance(bindings, list) or not bindings or len(bindings) > 128:
            raise ValueError(
                "Native secret bindings must be a non-empty JSON array (max 128)"
            )
        values = []
        for item in bindings:
            if not isinstance(item, dict) or not isinstance(item.get("env"), str):
                raise ValueError(
                    "Each native secret binding requires an environment variable name"
                )
            value = os.environ.get(item["env"])
            if not value or len(value) < 4:
                raise RuntimeError("A configured native secret source is unavailable")
            values.append(value)

        def inspect(value: Any) -> None:
            if isinstance(value, str):
                if any(secret in value for secret in values):
                    raise PermissionError(
                        "Raw configured secret material is not accepted in native tool arguments"
                    )
            elif isinstance(value, dict):
                for key, child in value.items():
                    inspect(key)
                    inspect(child)
            elif isinstance(value, (list, tuple)):
                for child in value:
                    inspect(child)

        inspect(arguments)

    @classmethod
    def from_environment(
        cls, *, agent_id: str, session_id: str | None
    ) -> NativeSecretBroker:
        raw = os.getenv("AGENTGUARD_NATIVE_SECRET_BINDINGS", "").strip()
        if not raw:
            raise RuntimeError("No native secret bindings are configured")
        try:
            bindings = json.loads(raw)
        except json.JSONDecodeError:
            raise ValueError(
                "AGENTGUARD_NATIVE_SECRET_BINDINGS must be valid JSON"
            ) from None
        if not isinstance(bindings, list) or not bindings or len(bindings) > 128:
            raise ValueError(
                "Native secret bindings must be a non-empty JSON array (max 128)"
            )
        required_env = {
            "AGENTGUARD_SECRET_STORE_PATH": os.getenv(
                "AGENTGUARD_SECRET_STORE_PATH", ""
            ).strip(),
            "AGENTGUARD_SECRET_STORE_KEY_B64": os.getenv(
                "AGENTGUARD_SECRET_STORE_KEY_B64", ""
            ).strip(),
            "AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64": os.getenv(
                "AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64", ""
            ).strip(),
            "AGENTGUARD_TENANT_ID": os.getenv("AGENTGUARD_TENANT_ID", "").strip(),
            "AGENTGUARD_ORG_ID": os.getenv("AGENTGUARD_ORG_ID", "").strip(),
        }
        if not all(required_env.values()):
            raise RuntimeError(
                "Native secret resolution requires the encrypted store keys and tenant/org identity"
            )
        try:
            encryption_key = base64.b64decode(
                required_env["AGENTGUARD_SECRET_STORE_KEY_B64"], validate=True
            )
            signing_key = base64.b64decode(
                required_env["AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64"], validate=True
            )
        except (ValueError, base64.binascii.Error):
            raise ValueError(
                "Native Secret Cloaking keys must be valid base64"
            ) from None
        if len(encryption_key) != 32 or len(signing_key) != 32:
            raise ValueError("Native Secret Cloaking keys must decode to 32 bytes")

        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        signer = GrantSigner(Ed25519PrivateKey.from_private_bytes(signing_key))
        audience = os.getenv("AGENTGUARD_SECRET_GRANT_AUDIENCE", "native-hooks").strip()
        if not audience:
            raise ValueError("Native secret grant audience must not be empty")
        store = EncryptedSecretStore(
            required_env["AGENTGUARD_SECRET_STORE_PATH"],
            encryption_key=encryption_key,
            grant_public_key=signer.public_key_bytes,
            audience=audience,
        )
        tenant_id = required_env["AGENTGUARD_TENANT_ID"]
        org_id = required_env["AGENTGUARD_ORG_ID"]
        session = session_id or "native-hook-session"
        references: dict[str, dict[str, Any]] = {}
        secrets_by_value: dict[str, str] = {}
        try:
            for item in bindings:
                if not isinstance(item, dict):
                    raise ValueError("Each native secret binding must be an object")
                env_name = item.get("env")
                tool_name = item.get("tool")
                argument_path = item.get("argument_path")
                if not all(
                    isinstance(value, str) and value.strip()
                    for value in (env_name, tool_name, argument_path)
                ):
                    raise ValueError(
                        "Each native secret binding requires env, tool and argument_path"
                    )
                if tool_name.startswith("mcp__"):
                    parts = tool_name.split("__", 2)
                    if len(parts) == 3 and parts[1] and parts[2]:
                        tool_name = f"mcp:{parts[1]}:{parts[2]}"
                value = os.environ.get(env_name)
                if not value or len(value) < 4:
                    raise RuntimeError(
                        f"Configured native secret source '{env_name}' is unavailable"
                    )
                if value in secrets_by_value:
                    raise ValueError(
                        "Duplicate plaintext values are not allowed in native bindings"
                    )
                identity = {
                    "tenant_id": tenant_id,
                    "org_id": org_id,
                    "agent_id": agent_id,
                    "env": env_name,
                    "tool": tool_name,
                    "argument_path": argument_path,
                }
                binding_id = hashlib.sha256(
                    json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()
                ).hexdigest()
                stored = store.register_binding(
                    value,
                    binding_id=binding_id,
                    tenant_id=tenant_id,
                    org_id=org_id,
                    agent_id=agent_id,
                    source_type="environment",
                    source_id=env_name,
                    ttl_seconds=item.get("ttl_seconds", 300),
                    max_uses=item.get("max_uses", 1),
                    classification="SECRET",
                )
                references[stored.placeholder] = {
                    "stored": stored,
                    "tool_name": tool_name,
                    "argument_path": argument_path,
                }
                secrets_by_value[value] = stored.placeholder
            return cls(
                store,
                signer,
                references,
                secrets_by_value,
                tenant_id=tenant_id,
                org_id=org_id,
                agent_id=agent_id,
                session_id=session,
                audience=audience,
            )
        except Exception:
            store.close()
            raise

    def reject_raw_secrets(self, arguments: dict[str, Any]) -> None:
        cloaker = MCPSecretStoreCloaker(
            self.store,
            self.signer,
            self.references,
            self.secrets_by_value,
            tenant_id=self.tenant_id,
            org_id=self.org_id,
            agent_id=self.agent_id,
            session_id=self.session_id,
            audience=self.audience,
            authorization_check=lambda **_: False,
        )
        cloaker.reject_raw_secrets(arguments)

    def resolve_arguments(
        self, arguments: dict[str, Any], *, tool_name: str
    ) -> dict[str, Any]:
        attempt_id = secrets.token_urlsafe(18)

        def authorization_check(**metadata: Any) -> bool:
            return (
                metadata.get("authorization_attempt_id") == attempt_id
                and metadata.get("tenant_id") == self.tenant_id
                and metadata.get("org_id") == self.org_id
                and metadata.get("agent_id") == self.agent_id
                and metadata.get("session_id") == self.session_id
                and metadata.get("tool_name") == tool_name
            )

        cloaker = MCPSecretStoreCloaker(
            self.store,
            self.signer,
            self.references,
            self.secrets_by_value,
            tenant_id=self.tenant_id,
            org_id=self.org_id,
            agent_id=self.agent_id,
            session_id=self.session_id,
            audience=self.audience,
            authorization_check=authorization_check,
        )
        # This method is called only after the shared policy bridge succeeds.
        return cloaker.resolve_arguments(
            arguments,
            tool_name=tool_name,
            authorization_attempt_id=attempt_id,
        )

    def list_references(self) -> list[dict[str, str]]:
        """Return opaque references and their non-secret execution scopes."""
        return [
            {
                "reference": placeholder,
                "tool": str(binding["tool_name"]),
                "argument_path": str(binding["argument_path"]),
            }
            for placeholder, binding in sorted(
                self.references.items(),
                key=lambda item: (
                    str(item[1]["tool_name"]),
                    str(item[1]["argument_path"]),
                ),
            )
        ]

    def close(self) -> None:
        self.store.close()


def main(argv: list[str] | None = None) -> int:
    """Print configured opaque references without printing secret values."""
    parser = argparse.ArgumentParser(
        description="List opaque Cerbere secret references for configured native hooks"
    )
    parser.add_argument(
        "--agent-id",
        default=os.getenv("AGENTGUARD_AGENT_ID", "coding-agent"),
        help="Agent identity used by the native hook",
    )
    args = parser.parse_args(argv)
    broker = NativeSecretBroker.from_environment(
        agent_id=args.agent_id,
        session_id=None,
    )
    try:
        json.dump(broker.list_references(), sys.stdout, indent=2)
        sys.stdout.write("\\n")
    finally:
        broker.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

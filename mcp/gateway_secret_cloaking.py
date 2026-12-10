"""Identity- and upstream-scoped Secret Cloaking for the multi-upstream MCP gateway."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any


class GatewaySecretCloaking:
    """Own durable bindings without sharing references across gateway identities."""

    def __init__(self, config: Any) -> None:
        self._contexts: dict[tuple[str, str, str, str], dict[str, Any]] = {}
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
            raise ValueError(
                "Secret Cloaking AES and Ed25519 keys must decode to 32 bytes"
            )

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
                    source_type = binding.get("source_type", "environment")
                    source_id = binding.get("source_id", binding.get("env", ""))
                    if source_type == "environment":
                        secret_value = os.environ.get(source_id)
                        if not secret_value:
                            raise ValueError(
                                f"Configured secret environment variable is missing: {source_id}"
                            )
                        self._source_env_names.add(source_id)
                    elif source_type == "file":
                        if spec.sandbox is None:
                            raise ValueError(
                                "File-backed Secret Cloaking requires an OCI-sandboxed upstream"
                            )
                        source_path = Path(
                            os.path.abspath(os.path.expanduser(source_id))
                        )
                        if not source_path.is_absolute():
                            raise ValueError("Secret source file path must be absolute")
                        if spec.sandbox.workspace:
                            workspace = Path(spec.sandbox.workspace).resolve(
                                strict=True
                            )
                            if (
                                source_path == workspace
                                or workspace in source_path.parents
                            ):
                                raise ValueError(
                                    "Secret source file must be outside the sandbox workspace"
                                )
                        secret_value = self._read_secret_file(str(source_path))
                    else:
                        raise ValueError("Unsupported Secret Cloaking source type")
                    if secret_value in secrets_by_value:
                        raise ValueError(
                            f"Duplicate plaintext secret binding on upstream '{spec.label}'"
                        )

                    binding_identity = {
                        "tenant_id": identity["tenant_id"],
                        "org_id": identity["org_id"],
                        "agent_id": identity["agent_id"],
                        "server": spec.label,
                        "source_type": source_type,
                        "source_id": source_id,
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
                        source_type=source_type,
                        source_id=source_id,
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
                    self._global_secrets.setdefault(secret_value, stored.placeholder)

                self._contexts[scope_key] = {
                    "references": references,
                    "secrets_by_value": secrets_by_value,
                }

    @staticmethod
    def _read_secret_file(path: str, *, max_bytes: int = 65536) -> str:
        """Read a bounded UTF-8 secret file without following symlinks.

        File-backed bindings are accepted only for OCI-sandboxed upstreams.
        On POSIX, group/world-readable source files are rejected.
        """
        source = Path(os.path.abspath(os.path.expanduser(path)))
        flags = (
            os.O_RDONLY
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            if (
                os.name == "posix"
                and os.open in os.supports_dir_fd
                and hasattr(os, "O_DIRECTORY")
                and hasattr(os, "O_NOFOLLOW")
            ):
                # Walk each path component relative to an already-open directory.
                # This rejects symlinks in parent directories as well as at the file.
                parts = source.parts
                directory_fd = os.open(
                    source.anchor, flags | os.O_DIRECTORY | os.O_NOFOLLOW
                )
                try:
                    for component in parts[1:-1]:
                        next_fd = os.open(
                            component,
                            flags | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=directory_fd,
                        )
                        os.close(directory_fd)
                        directory_fd = next_fd
                    descriptor = os.open(
                        parts[-1], flags | os.O_NOFOLLOW, dir_fd=directory_fd
                    )
                finally:
                    os.close(directory_fd)
            else:
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                descriptor = os.open(str(source), flags)
        except OSError:
            raise ValueError(
                "Configured Secret Cloaking source file cannot be opened safely"
            ) from None
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode):
                raise ValueError("Secret Cloaking source must be a regular file")
            if os.name == "posix" and metadata.st_mode & 0o077:
                raise PermissionError(
                    "Secret Cloaking source file permissions must not allow group or other access"
                )
            if metadata.st_size > max_bytes:
                raise ValueError("Secret Cloaking source file exceeds the 64 KiB limit")
            chunks = []
            total = 0
            while True:
                chunk = os.read(descriptor, min(8192, max_bytes + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(
                        "Secret Cloaking source file exceeds the 64 KiB limit"
                    )
            try:
                value = b"".join(chunks).decode("utf-8")
            except UnicodeDecodeError:
                raise ValueError(
                    "Secret Cloaking source file must contain UTF-8 text"
                ) from None
            if value.endswith("\n"):
                value = value[:-1]
                value = value.removesuffix("\r")
            if not value:
                raise ValueError("Secret Cloaking source file is empty")
            return value
        finally:
            os.close(descriptor)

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

    def upstream_environment(self) -> dict[str, str]:
        """Return a subprocess environment without gateway credentials.

        Sanitization also applies when Secret Cloaking is disabled: the gateway's
        Redis URL and encryption key must never be inherited by upstream servers.
        """
        env = os.environ.copy()
        for name in self._source_env_names:
            env.pop(name, None)
        for name in tuple(env):
            if (
                name.startswith(
                    (
                        "AGENTGUARD_SECRET_",
                        "AGENTGUARD_MCP_SECRET_",
                        "AGENTGUARD_TAINT_",
                        "AGENTGUARD_BUDGET_",
                    )
                )
                or name.startswith("AGENTGUARD_")
                and any(
                    marker in name
                    for marker in ("_API_KEY", "_TOKEN", "_PASSWORD", "_SECRET")
                )
            ):
                env.pop(name, None)
        for name in ("CERBERE_GATEWAY_CONFIG", "CERBERE_GATEWAY_CONFIG_JSON"):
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
                raise PermissionError(
                    "Secret reference is not bound to this upstream identity"
                )
        elif isinstance(value, dict):
            for key, child in value.items():
                if isinstance(key, str) and "[[CERBERE_SECRET:" in key:
                    raise PermissionError(
                        "Secret references are not allowed in argument keys"
                    )
                self._reject_unknown_reference(child)
        elif isinstance(value, (list, tuple)):
            for child in value:
                self._reject_unknown_reference(child)

    def cloak_text(self, identity: dict[str, Any], label: str, value: str) -> str:
        context = self._context(identity, label)
        secrets_by_value = dict(self._global_secrets)
        if context is not None:
            secrets_by_value.update(context["secrets_by_value"])
        if not secrets_by_value:
            return value
        references = context["references"] if context is not None else {}
        cloaker = self._cloaker_type(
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
        self._contexts.clear()
        self._global_secrets.clear()
        self._source_env_names.clear()
        if self._store is not None:
            self._store.close()
            self._store = None

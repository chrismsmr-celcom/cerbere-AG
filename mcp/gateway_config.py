"""Chargement et validation de la configuration de la gateway.

Format JSON (ou YAML si PyYAML est installé) :

{
  "agent_id": "gateway-default",
  "collector_url": "http://localhost:8080",
  "budget": 5.0,
  "transport": "stdio" | "http",
  "http": {
    "host": "127.0.0.1",
    "port": 8081,
    "path": "/mcp",
    "api_keys": {
      "ag-alice": {"agent_id": "alice-agent", "budget": 3.0},
      "ag-bob":   {"agent_id": "bob-agent", "allowed_servers": ["github"]}
    }
  },
  "response_inspection": {"redact_pii": true, "redact_secrets": true},
  "servers": [
    {
      "label": "fs",
      "command": ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
      "allowed_tools": ["read_file", "list_directory"],
      "budget": 2.0,
      "external": false
    },
    {
      "label": "web",
      "command": ["npx", "-y", "@modelcontextprotocol/server-fetch"],
      "allowed_tools": ["*"],
      "external": true
    }
  ]
}

Fail-closed : une config sans serveur, sans allowlist par serveur, ou
sans api_keys en mode http, est rejetée au démarrage.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from oci_sandbox import SandboxConfig, SandboxError, parse_sandbox_config

from agentguard.tool_contracts import DataClass, ToolContract, ToolContractRegistry


class ConfigError(Exception):
    """Erreur de configuration : la gateway refuse de démarrer."""


@dataclass
class ServerSpec:
    label: str
    command: list[str]
    allowed_tools: list[str]  # ["*"] autorise tout, choix explicite
    budget: float | None = None
    external: bool = False  # si true : taint tracking bloque tout secret en entrée
    secret_bindings: list[dict[str, Any]] = field(default_factory=list)
    sandbox: SandboxConfig | None = None

    @property
    def allow_all(self) -> bool:
        return "*" in self.allowed_tools

    def allows(self, tool: str) -> bool:
        return self.allow_all or tool in self.allowed_tools


@dataclass
class GatewayConfig:
    agent_id: str
    collector_url: str
    budget: float
    transport: str
    host: str
    port: int
    path: str
    api_keys: dict[str, dict[str, Any]] = field(default_factory=dict)
    redact_pii: bool = True
    redact_secrets: bool = True
    opaque_content_action: str = "block"
    servers: list[ServerSpec] = field(default_factory=list)
    workers: int = 4
    tool_contracts: ToolContractRegistry = field(
        default_factory=lambda: ToolContractRegistry(strict=False)
    )

    def server(self, label: str) -> ServerSpec:
        for s in self.servers:
            if s.label == label:
                return s
        raise ConfigError(f"Unknown upstream label: {label}")

    def key_identity(self, api_key: str | None) -> dict[str, Any]:
        """Résout l'identité d'une clé API. En stdio (pas de clé), identité par défaut."""
        if not api_key:
            return {
                "agent_id": self.agent_id,
                "tenant_id": os.environ.get("AGENTGUARD_TENANT_ID", "default"),
                "org_id": os.environ.get("AGENTGUARD_ORG_ID", "default"),
                "budget": self.budget,
                "allowed_servers": None,
            }
        ident = self.api_keys.get(api_key)
        if ident is None:
            raise ConfigError("Unknown API key")
        return {
            "agent_id": ident.get("agent_id", self.agent_id),
            "tenant_id": str(
                ident.get(
                    "tenant_id", os.environ.get("AGENTGUARD_TENANT_ID", "default")
                )
            ),
            "org_id": str(
                ident.get("org_id", os.environ.get("AGENTGUARD_ORG_ID", "default"))
            ),
            "budget": float(ident.get("budget", self.budget)),
            "allowed_servers": ident.get("allowed_servers"),
        }


def _load_raw(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if path.endswith((".yml", ".yaml")):
        try:
            import yaml  # type: ignore
        except ImportError as exc:  # pragma: no cover
            raise ConfigError(
                "PyYAML required for YAML configs: pip install pyyaml"
            ) from exc
        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict):
        raise ConfigError("Config root must be an object")
    return data


def load_config(path: str | None = None) -> GatewayConfig:
    path = path or os.environ.get("CERBERE_GATEWAY_CONFIG", "gateway.json")

    if os.environ.get("CERBERE_GATEWAY_CONFIG_JSON"):
        raw = json.loads(os.environ["CERBERE_GATEWAY_CONFIG_JSON"])
    else:
        if not os.path.exists(path):
            raise ConfigError(
                f"Config file not found: {path}\n"
                "Set CERBERE_GATEWAY_CONFIG or pass --config."
            )
        raw = _load_raw(path)

    # --- serveurs amonts -------------------------------------------------
    servers: list[ServerSpec] = []
    for entry in raw.get("servers", []):
        label = entry.get("label")
        command = entry.get("command")
        allowed = entry.get("allowed_tools")
        if not label or not isinstance(label, str):
            raise ConfigError("Each server needs a 'label'")
        if not command or not isinstance(command, list) or not command:
            raise ConfigError(f"Server '{label}': 'command' must be a non-empty list")
        if any(s.label == label for s in servers):
            raise ConfigError(f"Duplicate server label: {label}")
        if not allowed or not isinstance(allowed, list) or not any(allowed):
            raise ConfigError(
                f"Server '{label}': 'allowed_tools' is required (fail-closed). "
                'Use ["*"] to explicitly allow all tools.'
            )
        if "*" in allowed and len(allowed) > 1:
            raise ConfigError(f"Server '{label}': '*' must be alone in allowed_tools")
        secret_bindings = entry.get("secret_bindings", [])
        if not isinstance(secret_bindings, list):
            raise ConfigError(f"Server '{label}': 'secret_bindings' must be a list")
        validated_bindings = []
        seen_sources = set()
        for binding_index, binding in enumerate(secret_bindings):
            if not isinstance(binding, dict):
                raise ConfigError(
                    f"Server '{label}': secret_bindings[{binding_index}] must be an object"
                )
            env_name = binding.get("env")
            file_path = binding.get("file")
            tool_name = binding.get("tool")
            argument_path = binding.get("argument_path")
            if bool(env_name) == bool(file_path):
                raise ConfigError(
                    f"Server '{label}': each secret binding requires exactly one "
                    "'env' or 'file' source"
                )
            source_type = "environment" if env_name else "file"
            source_id = env_name if env_name else file_path
            if not all(
                isinstance(value, str) and value.strip()
                for value in (source_id, tool_name, argument_path)
            ):
                raise ConfigError(
                    f"Server '{label}': each secret binding requires a non-empty "
                    "source, 'tool' and 'argument_path'"
                )
            if source_type == "file" and (
                not isinstance(file_path, str)
                or not file_path.strip()
                or not Path(file_path).expanduser().is_absolute()
            ):
                raise ConfigError(
                    f"Server '{label}': secret binding file path must be an absolute path"
                )
            source_key = (source_type, source_id)
            if source_key in seen_sources:
                raise ConfigError(
                    f"Server '{label}': each secret source may have one binding"
                )
            seen_sources.add(source_key)
            if not ("*" in allowed or tool_name in allowed):
                raise ConfigError(
                    f"Server '{label}': secret binding tool '{tool_name}' is not allowlisted"
                )
            ttl_seconds = binding.get("ttl_seconds", 300)
            max_uses = binding.get("max_uses", 1)
            if (
                isinstance(ttl_seconds, bool)
                or not isinstance(ttl_seconds, int)
                or not 1 <= ttl_seconds <= 86400
            ):
                raise ConfigError(
                    f"Server '{label}': secret binding ttl_seconds must be 1..86400"
                )
            if (
                isinstance(max_uses, bool)
                or not isinstance(max_uses, int)
                or max_uses < 1
            ):
                raise ConfigError(
                    f"Server '{label}': secret binding max_uses must be a positive integer"
                )
            validated_bindings.append(
                {
                    "source_type": source_type,
                    "source_id": source_id,
                    "tool": tool_name,
                    "argument_path": argument_path,
                    "ttl_seconds": ttl_seconds,
                    "max_uses": max_uses,
                }
            )
        try:
            sandbox_config = parse_sandbox_config(entry.get("sandbox"), label=label)
        except SandboxError as exc:
            raise ConfigError(str(exc)) from exc
        for source in validated_bindings:
            if source["source_type"] == "file":
                if sandbox_config is None:
                    raise ConfigError(
                        f"Server '{label}': file-backed secret bindings require an OCI sandbox"
                    )
                # Normalize without resolving symlinks; the runtime opener rejects
                # a symlink at the final path component with O_NOFOLLOW.
                source_path = Path(
                    os.path.abspath(os.path.expanduser(source["source_id"]))
                )
                if sandbox_config.workspace:
                    workspace = Path(sandbox_config.workspace).resolve(strict=True)
                    if source_path == workspace or workspace in source_path.parents:
                        raise ConfigError(
                            f"Server '{label}': secret source file must be outside the sandbox workspace"
                        )
                source["source_id"] = str(source_path)
        servers.append(
            ServerSpec(
                label=label,
                command=[str(c) for c in command],
                allowed_tools=[str(t) for t in allowed],
                budget=float(entry["budget"])
                if entry.get("budget") is not None
                else None,
                external=bool(entry.get("external", False)),
                secret_bindings=validated_bindings,
                sandbox=sandbox_config,
            )
        )

    if not servers:
        raise ConfigError("No upstream servers defined: nothing to guard")

    # --- transport --------------------------------------------------------
    transport = raw.get("transport", "stdio")
    if transport not in ("stdio", "http"):
        raise ConfigError(f"Unknown transport: {transport}")

    http_cfg = raw.get("http", {}) or {}
    api_keys = {str(k): v for k, v in (http_cfg.get("api_keys") or {}).items()}
    if transport == "http" and not api_keys:
        raise ConfigError(
            "HTTP transport requires 'http.api_keys' "
            "(each key maps to an agent identity, its budget and optional allowed_servers)."
        )

    inspection = raw.get("response_inspection", {}) or {}
    opaque_action = inspection.get("opaque_content_action", "block")
    if opaque_action not in {"block", "warn"}:
        raise ConfigError(
            "response_inspection.opaque_content_action must be 'block' or 'warn'"
        )

    # Contracts are opt-in per tool and enforced before upstream forwarding.
    contract_registry = ToolContractRegistry(strict=False)
    contracts = raw.get("tool_contracts", [])
    if not isinstance(contracts, list):
        raise ConfigError("'tool_contracts' must be a list")
    for index, entry in enumerate(contracts):
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("tool_pattern"), str)
            or not entry.get("tool_pattern").strip()
        ):
            raise ConfigError(f"tool_contracts[{index}] requires a tool_pattern")
        if not isinstance(entry.get("accepts", ["PUBLIC", "INTERNAL"]), list):
            raise ConfigError(f"tool_contracts[{index}].accepts must be a list")
        try:
            accepts = tuple(
                DataClass[str(item).upper()]
                for item in entry.get("accepts", ["PUBLIC", "INTERNAL"])
            )
            emits = DataClass[str(entry.get("emits", "INTERNAL")).upper()]
        except KeyError as exc:
            raise ConfigError(
                f"tool_contracts[{index}] has an unknown data classification"
            ) from exc
        destinations = entry.get("allowed_destinations", [])
        if not isinstance(destinations, list) or any(
            not isinstance(item, str) for item in destinations
        ):
            raise ConfigError(
                f"tool_contracts[{index}].allowed_destinations must be a list of strings"
            )
        contract_registry.register(
            ToolContract(
                tool_pattern=entry["tool_pattern"],
                accepts=accepts,
                emits=emits,
                allowed_destinations=tuple(destinations),
                requires_provenance=bool(entry.get("requires_provenance", False)),
                description=str(entry.get("description", "")),
            )
        )

    return GatewayConfig(
        agent_id=str(raw.get("agent_id", "cerbere_gateway")),
        collector_url=str(
            raw.get(
                "collector_url",
                os.environ.get("AGENTGUARD_COLLECTOR_URL", "http://localhost:8080"),
            )
        ),
        budget=float(raw.get("budget", 5.0)),
        transport=transport,
        host=str(http_cfg.get("host", "127.0.0.1")),
        port=int(http_cfg.get("port", 8081)),
        path=str(http_cfg.get("path", "/mcp")),
        api_keys=api_keys,
        redact_pii=bool(inspection.get("redact_pii", True)),
        redact_secrets=bool(inspection.get("redact_secrets", True)),
        opaque_content_action=opaque_action,
        servers=servers,
        workers=int(raw.get("workers", 4)),
        tool_contracts=contract_registry,
    )

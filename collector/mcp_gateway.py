"""
AgentGuard MCP Gateway — proxy MCP autonome (roadmap "MCP Gateway/Adapter").

Différence avec mcp_example.py :
  - mcp_example.py modifie le CODE de l'agent (wrap de sa ClientSession).
  - mcp_gateway.py NE MODIFIE RIEN côté agent. Il s'agit d'un vrai serveur
    MCP qui se fait passer pour le serveur cible : l'agent s'y connecte
    normalement (stdio), la gateway forward tools/list tel quel, et
    intercepte CHAQUE tools/call via le bridge de décision partagé avant de le transmettre au
    serveur MCP réel en amont (lui-même lancé en subprocess stdio).

Cas d'usage : plusieurs agents/équipes partagent les mêmes serveurs MCP
(filesystem, github, base de données...) et il faut UN point de contrôle
centralisé — cohérent avec le modèle /api/decide déjà en place côté
collector (décisions signées Ed25519, seul un DENY signé fait autorité).

Topologie :

    Agent (Claude Desktop, Claude Code, LangGraph, etc.)
        │  stdio MCP standard — aucune config spéciale côté agent,
        │  juste pointer vers "python mcp_gateway.py" au lieu du
        │  serveur MCP réel dans mcp_config.json / claude_desktop_config.json
        ▼
    AgentGuard MCP Gateway (ce fichier)
        │  tools/list  -> forward tel quel
        │  tools/call  -> shared decision bridge AVANT forward
        ▼
    Serveur MCP réel (subprocess stdio, ex: @modelcontextprotocol/server-filesystem)

Installer : pip install mcp
Lancer    : python mcp_gateway.py -- npx -y @modelcontextprotocol/server-filesystem /tmp
            (tout ce qui suit "--" est la commande du serveur MCP réel à protéger)

GARANTIE D'ENFORCEMENT :
    Un tools/call n'atteint le serveur amont QUE si guard.guard_tool_call()
    est revenu sans exception. Toute exception (blocage, approbation requise,
    collector injoignable, erreur interne) refuse l'appel : fail-closed.
    stdout est réservé au protocole MCP : la gateway n'écrit que sur stderr.

WHITELIST DES OUTILS :
    AGENTGUARD_MCP_ALLOWED_TOOLS : liste d'outils séparés par virgules.
        Ex : AGENTGUARD_MCP_ALLOWED_TOOLS="read_file,write_file,list_directory"
    La valeur "*" autorise tous les outils du serveur amont (équivalent du
    comportement historique), mais elle doit être un CHOIX EXPLICITE : un
    avertissement est loggé au démarrage.
    Si la variable est absente ou vide, la gateway REFUSE DE DÉMARRER
    (fail-closed : mieux vaut un échec de config clair qu'une gateway qui
    bloque tout ou, pire, qui laisserait tout passer par accident de config).
"""

import asyncio
import json
import os
import sys
from typing import Any
from uuid import uuid4

sys.path.insert(0, os.path.dirname(__file__))

from concurrent.futures import ThreadPoolExecutor

_executor = ThreadPoolExecutor(
    max_workers=int(os.environ.get("AGENTGUARD_MCP_WORKERS", "4"))
)
SERVER_LABEL = os.environ.get("AGENTGUARD_MCP_SERVER_LABEL", "upstream")


def _build_allowed_tools(raw: str | None = None) -> list[str]:
    """Build the required MCP tool allowlist without import-time process exits."""
    configured = (
        os.environ.get("AGENTGUARD_MCP_ALLOWED_TOOLS", "") if raw is None else raw
    )
    configured = configured.strip()
    if not configured:
        raise ValueError(
            "AGENTGUARD_MCP_ALLOWED_TOOLS must explicitly list allowed tools "
            "or be set to '*'"
        )
    tools = [tool.strip() for tool in configured.split(",") if tool.strip()]
    if not tools:
        raise ValueError("AGENTGUARD_MCP_ALLOWED_TOOLS is empty or malformed")
    if "*" in tools:
        if len(tools) != 1:
            raise ValueError("'*' cannot be combined with individual MCP tool names")
        sys.stderr.write(
            "[agentguard-mcp-gateway] WARNING: all upstream tools are explicitly allowed; "
            "other AgentGuard policies remain active.\n"
        )
        return [f"mcp:{SERVER_LABEL}:*"]
    return [f"mcp:{SERVER_LABEL}:{tool}" for tool in tools]


def _guard_options() -> dict[str, Any]:
    return {
        "policies": [
            {"type": "tool_whitelist", "allowed_tools": _build_allowed_tools()},
        ],
        "max_budget": float(os.environ.get("AGENTGUARD_MAX_BUDGET", "5.0")),
        "block_on_high": True,
    }


def _build_secret_cloaking_context():
    """Load durable, encrypted environment-secret bindings for this gateway."""
    raw = os.environ.get("AGENTGUARD_MCP_SECRET_BINDINGS", "").strip()
    if not raw:
        return None

    try:
        bindings = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("AGENTGUARD_MCP_SECRET_BINDINGS must be valid JSON") from exc
    if not isinstance(bindings, list) or not bindings:
        raise ValueError(
            "AGENTGUARD_MCP_SECRET_BINDINGS must be a non-empty JSON array"
        )

    from agentguard.integrations.decision_bridge import enforcement_mode

    if enforcement_mode() != "enforce":
        raise ValueError(
            "MCP Secret Cloaking requires AGENTGUARD_ENFORCEMENT_MODE=enforce"
        )

    tenant_id = os.environ.get("AGENTGUARD_TENANT_ID", "").strip()
    org_id = os.environ.get("AGENTGUARD_ORG_ID", "").strip()
    agent_id = os.environ.get("AGENTGUARD_AGENT_ID", "mcp-client").strip()
    if not tenant_id or not org_id or not agent_id:
        raise ValueError(
            "MCP Secret Cloaking requires AGENTGUARD_TENANT_ID, "
            "AGENTGUARD_ORG_ID and a non-empty AGENTGUARD_AGENT_ID"
        )

    database_path = os.environ.get("AGENTGUARD_SECRET_STORE_PATH", "").strip()
    encryption_key_raw = os.environ.get("AGENTGUARD_SECRET_STORE_KEY_B64", "").strip()
    signing_key_raw = os.environ.get(
        "AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64", ""
    ).strip()
    if not database_path or not encryption_key_raw or not signing_key_raw:
        raise ValueError(
            "Durable MCP Secret Cloaking requires "
            "AGENTGUARD_SECRET_STORE_PATH, AGENTGUARD_SECRET_STORE_KEY_B64 "
            "and AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64"
        )

    import atexit
    import base64
    import binascii

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from agentguard.secret_store import EncryptedSecretStore, GrantSigner

    try:
        encryption_key = base64.b64decode(encryption_key_raw, validate=True)
        signing_key = base64.b64decode(signing_key_raw, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("Secret Cloaking keys must be valid base64") from None
    if len(encryption_key) != 32 or len(signing_key) != 32:
        raise ValueError("Secret Cloaking AES and Ed25519 keys must decode to 32 bytes")

    audience = os.environ.get(
        "AGENTGUARD_SECRET_GRANT_AUDIENCE", f"mcp-gateway:{SERVER_LABEL}"
    ).strip()
    signer = GrantSigner(Ed25519PrivateKey.from_private_bytes(signing_key))
    store = EncryptedSecretStore(
        database_path,
        encryption_key=encryption_key,
        grant_public_key=signer.public_key_bytes,
        audience=audience,
    )
    atexit.register(store.close)

    import hashlib

    references = {}
    secrets_by_value = {}
    source_env_names = set()
    for binding in bindings:
        if not isinstance(binding, dict):
            raise ValueError("Each MCP secret binding must be a JSON object")
        env_name = binding.get("env")
        tool = binding.get("tool")
        argument_path = binding.get("argument_path")
        if not all(
            isinstance(value, str) and value.strip()
            for value in (env_name, tool, argument_path)
        ):
            raise ValueError(
                "Each MCP secret binding requires non-empty env, tool and argument_path"
            )
        if env_name in source_env_names:
            raise ValueError(
                f"Each secret environment variable must have one binding: {env_name}"
            )
        source_env_names.add(env_name)
        secret_value = os.environ.get(env_name)
        if not secret_value:
            raise ValueError(
                f"Configured secret environment variable is missing: {env_name}"
            )
        if secret_value in secrets_by_value:
            raise ValueError("The same plaintext secret cannot have multiple bindings")
        binding_identity = json.dumps(
            {
                "tenant_id": tenant_id,
                "org_id": org_id,
                "agent_id": agent_id,
                "server": SERVER_LABEL,
                "source_type": "environment",
                "source_id": env_name,
                "tool": tool,
                "argument_path": argument_path,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        binding_id = hashlib.sha256(binding_identity.encode("utf-8")).hexdigest()
        stored = store.register_binding(
            secret_value,
            binding_id=binding_id,
            tenant_id=tenant_id,
            org_id=org_id,
            agent_id=agent_id,
            source_type="environment",
            source_id=env_name,
            ttl_seconds=binding.get("ttl_seconds", 300),
            max_uses=binding.get("max_uses", 1),
            classification="SECRET",
        )
        references[stored.placeholder] = {
            "stored": stored,
            "tool_name": f"mcp:{SERVER_LABEL}:{tool}",
            "argument_path": argument_path,
        }
        secrets_by_value[secret_value] = stored.placeholder

    return {
        "store": store,
        "signer": signer,
        "audience": audience,
        "references": references,
        "secrets_by_value": secrets_by_value,
        "tenant_id": tenant_id,
        "org_id": org_id,
        "agent_id": agent_id,
        "session_id": _SECRET_SESSION_ID,
        "source_env_names": source_env_names,
    }


def _build_upstream_environment(secret_context):
    """Prevent the upstream MCP process from reading registered source variables."""
    if secret_context is None:
        return None
    upstream_env = os.environ.copy()
    for env_name in secret_context["source_env_names"]:
        upstream_env.pop(env_name, None)
    for key in (
        "AGENTGUARD_MCP_SECRET_BINDINGS",
        "AGENTGUARD_SECRET_STORE_KEY_B64",
        "AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64",
    ):
        upstream_env.pop(key, None)
    return upstream_env


_SECRET_SESSION_ID = uuid4().hex


def _authorize(tool_name: str, arguments: dict) -> str:
    """Authorize an MCP call through the shared native decision bridge."""
    from agentguard.integrations.decision_bridge import authorize_native_event
    from agentguard.integrations.hooks import NormalizedHookEvent

    authorization_attempt_id = f"mcp-authorization-{uuid4().hex}"
    event = NormalizedHookEvent(
        tool_name=f"mcp:{SERVER_LABEL}:{tool_name}",
        arguments=arguments,
        event_name="tools/call",
        session_id=None,
        event_kind="tool.pre",
        metadata={
            "mcp_server": SERVER_LABEL,
            "upstream_tool": tool_name,
            "authorization_attempt_id": authorization_attempt_id,
        },
    )
    authorize_native_event(
        event,
        integration_id="mcp-gateway",
        default_agent_id="mcp-client",
        guard_options=_guard_options(),
    )
    return authorization_attempt_id


def _build_secret_store_cloaker(secret_context, authorization_check):
    from agentguard.integrations.mcp_secret_store import MCPSecretStoreCloaker

    return MCPSecretStoreCloaker(
        secret_context["store"],
        secret_context["signer"],
        secret_context["references"],
        secret_context["secrets_by_value"],
        tenant_id=secret_context["tenant_id"],
        org_id=secret_context["org_id"],
        agent_id=secret_context["agent_id"],
        session_id=secret_context["session_id"],
        audience=secret_context["audience"],
        authorization_check=authorization_check,
    )


def _validate_secret_arguments(secret_context, tool_name: str, arguments: dict):
    """Reject registered plaintext before the shared bridge sees the arguments."""
    cloaker = _build_secret_store_cloaker(
        secret_context, authorization_check=lambda **_metadata: True
    )
    cloaker.reject_raw_secrets(arguments)
    return cloaker


def _resolve_secret_arguments(
    secret_context,
    tool_name: str,
    arguments: dict,
    authorization_attempt_id: str,
):
    """Resolve with a signed one-use grant after the shared bridge allows the call."""

    def confirm_authorized_attempt(**metadata):
        return metadata.get("authorization_attempt_id") == authorization_attempt_id

    cloaker = _build_secret_store_cloaker(
        secret_context, authorization_check=confirm_authorized_attempt
    )
    resolved = cloaker.resolve_arguments(
        arguments,
        tool_name=f"mcp:{SERVER_LABEL}:{tool_name}",
        authorization_attempt_id=authorization_attempt_id,
    )
    return cloaker, resolved


def _cloak_mcp_content(content, cloaker):
    """Return MCP content with registered plaintext removed from text blocks."""
    protected_content = []
    for item in content:
        item_text = getattr(item, "text", None)
        if isinstance(item_text, str):
            masked_text = cloaker.cloak_text(item_text)
            if masked_text != item_text:
                if hasattr(item, "model_copy"):
                    item = item.model_copy(update={"text": masked_text})
                elif hasattr(item, "copy"):
                    item = item.copy(update={"text": masked_text})
                else:
                    raise RuntimeError(
                        "Unsupported MCP text content type for safe cloaking"
                    )
        protected_content.append(item)
    return protected_content


async def run_gateway(upstream_command: list[str]) -> None:
    from mcp.client.stdio import stdio_client
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    from mcp.types import Tool

    from mcp import ClientSession, StdioServerParameters

    secret_context = _build_secret_cloaking_context()
    upstream_params = StdioServerParameters(
        command=upstream_command[0],
        args=upstream_command[1:],
        env=_build_upstream_environment(secret_context),
    )

    gateway = Server(f"agentguard-mcp-gateway::{SERVER_LABEL}")

    async with (
        stdio_client(upstream_params) as (up_read, up_write),
        ClientSession(up_read, up_write) as upstream,
    ):
        await upstream.initialize()

        @gateway.list_tools()
        async def list_tools() -> list[Tool]:
            result = await upstream.list_tools()
            return result.tools

        @gateway.call_tool()
        async def call_tool(name: str, arguments: dict | None) -> list:
            args = arguments or {}
            loop = asyncio.get_running_loop()

            # 1. Reject raw registered values before policy evaluation or telemetry.
            if secret_context is not None:
                try:
                    _validate_secret_arguments(secret_context, name, args)
                except Exception as exc:
                    sys.stderr.write(
                        f"[agentguard-mcp-gateway] BLOCKED {name}: "
                        f"raw secret argument rejected: {type(exc).__name__}\\n"
                    )
                    raise RuntimeError(
                        "Blocked by CerbereAG: raw secret argument rejected"
                    ) from exc

            # 2. Authorize before any upstream forwarding. Fail closed.
            try:
                authorization_attempt_id = await loop.run_in_executor(
                    _executor, _authorize, name, args
                )
            except Exception as exc:
                approval_id = getattr(exc, "approval_id", None)
                suffix = f" (approval_id={approval_id})" if approval_id else ""
                sys.stderr.write(
                    f"[agentguard-mcp-gateway] BLOCKED {name}: authorization failed: {exc}{suffix}\n"
                )
                raise RuntimeError(
                    f"Blocked by CerbereAG: authorization failed (fail-closed){suffix}"
                ) from exc

            # 3. Resolve only exact placeholders, after the first authorization.
            forwarded_args = args
            cloaker = None
            if secret_context is not None:
                try:
                    cloaker, forwarded_args = _resolve_secret_arguments(
                        secret_context,
                        name,
                        args,
                        authorization_attempt_id,
                    )
                except Exception as exc:
                    sys.stderr.write(
                        f"[agentguard-mcp-gateway] BLOCKED {name}: "
                        f"secret resolution failed: {type(exc).__name__}\\n"
                    )
                    raise RuntimeError(
                        "Blocked by CerbereAG: secret resolution failed (fail-closed)"
                    ) from exc

            # 4. Only now does the call reach the upstream MCP server.
            try:
                result = await upstream.call_tool(name, forwarded_args)
            except Exception as exc:
                safe_error = str(exc)
                if cloaker is not None:
                    safe_error = cloaker.cloak_text(safe_error)
                raise RuntimeError(safe_error or "Upstream tool call failed") from None

            if result.isError:
                error_text = " ".join(
                    getattr(item, "text", "") for item in result.content
                ).strip()
                if cloaker is not None:
                    error_text = cloaker.cloak_text(error_text)
                raise RuntimeError(error_text or "Upstream tool error")

            content = list(result.content)
            if cloaker is not None:
                content = _cloak_mcp_content(content, cloaker)

            return content

        # 3. Le transport vers l'agent démarre une fois les handlers en place.
        async with stdio_server() as (read, write):
            await gateway.run(read, write, gateway.create_initialization_options())


def main() -> None:
    argv = sys.argv[1:]

    if "--" not in argv or not argv[argv.index("--") + 1 :]:
        sys.stderr.write(
            "Usage: python mcp_gateway.py -- <commande du serveur MCP amont>\n"
            "Ex   : python mcp_gateway.py -- npx -y "
            "@modelcontextprotocol/server-filesystem /tmp\n"
        )
        sys.exit(2)

    try:
        _guard_options()
    except (TypeError, ValueError) as exc:
        sys.stderr.write(f"[agentguard-mcp-gateway] Invalid configuration: {exc}\\n")
        sys.exit(2)

    upstream_command = argv[argv.index("--") + 1 :]
    asyncio.run(run_gateway(upstream_command))


if __name__ == "__main__":
    main()

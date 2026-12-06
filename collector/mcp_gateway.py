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
import os
import sys
from typing import Any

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


def _authorize(tool_name: str, arguments: dict) -> None:
    """Authorize an MCP call through the shared native decision bridge."""
    from agentguard.integrations.decision_bridge import authorize_native_event
    from agentguard.integrations.hooks import NormalizedHookEvent

    event = NormalizedHookEvent(
        tool_name=f"mcp:{SERVER_LABEL}:{tool_name}",
        arguments=arguments,
        event_name="tools/call",
        session_id=None,
        event_kind="tool.pre",
        metadata={"mcp_server": SERVER_LABEL, "upstream_tool": tool_name},
    )
    authorize_native_event(
        event,
        integration_id="mcp-gateway",
        default_agent_id="mcp-client",
        guard_options=_guard_options(),
    )


async def run_gateway(upstream_command: list[str]) -> None:
    from mcp.client.stdio import stdio_client
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    from mcp.types import Tool

    from mcp import ClientSession, StdioServerParameters

    upstream_params = StdioServerParameters(
        command=upstream_command[0],
        args=upstream_command[1:],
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

            # 1. Autorisation AVANT tout forward. Fail-closed sur toute exception.
            try:
                await loop.run_in_executor(_executor, _authorize, name, args)
            except Exception as exc:
                approval_id = getattr(exc, "approval_id", None)
                suffix = f" (approval_id={approval_id})" if approval_id else ""
                sys.stderr.write(
                    f"[agentguard-mcp-gateway] BLOCKED {name}: authorization failed: {exc}{suffix}\n"
                )
                raise RuntimeError(
                    f"Blocked by CerbereAG: authorization failed (fail-closed){suffix}"
                ) from exc

            # 2. Seulement ici : transmission au serveur MCP réel.
            result = await upstream.call_tool(name, args)

            if result.isError:
                text = " ".join(getattr(c, "text", "") for c in result.content).strip()
                raise RuntimeError(text or "Upstream tool error")

            return list(result.content)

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

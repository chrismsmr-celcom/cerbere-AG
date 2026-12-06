"""Bridge native coding-agent hook payloads into the canonical AgentEvent contract.

Host-specific parsing stays in hooks.py. This module adds trusted tenant and
agent identity at the adapter boundary; untrusted hook payloads cannot supply it.
"""

from __future__ import annotations

from typing import Any

from agentguard.event_contract import AgentEvent, EventKind
from agentguard.integrations.hooks import normalize_hook_event


def hook_payload_to_event(
    payload: dict[str, Any],
    agent: str,
    *,
    tenant_id: str,
    org_id: str,
    agent_id: str,
    correlation_id: str | None = None,
) -> AgentEvent:
    """Normalize a Claude Code/Cursor pre-tool payload as a canonical event.

    Identity values must come from the authenticated integration context,
    never from the hook's stdin payload.
    """
    if not tenant_id or not org_id or not agent_id:
        raise ValueError("Trusted tenant_id, org_id and agent_id are required")

    normalized = normalize_hook_event(payload, agent)
    host = agent.strip().lower()
    return AgentEvent(
        kind=EventKind.TOOL_PRE,
        tenant_id=tenant_id,
        org_id=org_id,
        agent_id=agent_id,
        session_id=normalized.session_id,
        correlation_id=correlation_id or normalized.session_id,
        integration_id=host,
        surface="coding",
        tool_name=normalized.tool_name,
        arguments=normalized.arguments,
        metadata={
            "host_event_name": normalized.event_name,
            "adapter": "native_hook",
        },
    )

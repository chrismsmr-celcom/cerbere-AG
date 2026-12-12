"""Shared authorization bridge for native agent integrations.

All native adapters use this module so policy evaluation, approval handling,
identity configuration, and failure semantics stay consistent.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Callable, Mapping
from typing import Any

logger = logging.getLogger(__name__)

_ENFORCEMENT_MODES = {"observe", "enforce"}
_ENFORCEMENT_EVENTS = {"tool.pre"}


def enforcement_mode() -> str:
    """Return the configured bridge mode; invalid values fail closed."""
    mode = os.getenv("AGENTGUARD_ENFORCEMENT_MODE", "enforce").strip().lower()
    if mode not in _ENFORCEMENT_MODES:
        raise RuntimeError("AGENTGUARD_ENFORCEMENT_MODE must be 'observe' or 'enforce'")
    return mode


def authorize_native_event(
    event: Any,
    *,
    integration_id: str,
    default_agent_id: str,
    guard_factory: Callable[..., Any] | None = None,
    guard_options: Mapping[str, Any] | None = None,
) -> None:
    """Evaluate a normalized native hook event through the shared AgentGuard SDK.

    In enforce mode, pre-tool decisions fail closed. In observe mode, policy
    outcomes and service failures are recorded but never prevent host execution.
    Post-tool and lifecycle events are telemetry only in every mode because the
    host action has already happened or is not an action authorization point.
    """
    mode = enforcement_mode()
    is_pre_tool = getattr(event, "event_kind", None) in _ENFORCEMENT_EVENTS

    api_key = os.getenv("AGENTGUARD_API_KEY", "").strip()
    collector_url = os.getenv("AGENTGUARD_COLLECTOR_URL", "").strip()
    if not api_key or not collector_url:
        message = (
            "AGENTGUARD_API_KEY and AGENTGUARD_COLLECTOR_URL are required "
            "for the native decision bridge"
        )
        if mode == "enforce" and is_pre_tool:
            raise RuntimeError(f"{message}; refusing unverified execution")
        logger.warning("%s; event was not evaluated", message)
        return

    reserved_options = {
        "collector_url",
        "api_key",
        "agent_id",
        "fail_open",
        "wait_for_approval",
        "integration_id",
        "surface",
        "correlation_id",
    }
    if guard_options and reserved_options.intersection(guard_options):
        raise ValueError(
            "guard_options cannot override decision bridge security settings"
        )

    guard_kwargs: dict[str, Any] = dict(guard_options or {})
    guard_kwargs.update(
        {
            "collector_url": collector_url,
            "api_key": api_key,
            "agent_id": os.getenv("AGENTGUARD_AGENT_ID") or default_agent_id,
            "fail_open": False,
            "wait_for_approval": (mode == "enforce"),
            "integration_id": integration_id,
            "surface": "coding",
            "correlation_id": getattr(event, "session_id", None),
        }
    )

    if guard_factory is None:
        from agentguard import AgentGuard

        guard_factory = AgentGuard
    try:
        guard = guard_factory(**guard_kwargs)
    except Exception:
        if mode == "observe" or not is_pre_tool:
            logger.warning(
                "Native decision bridge could not initialize AgentGuard",
                exc_info=True,
                extra={"integration_id": integration_id},
            )
            return
        raise

    if is_pre_tool:
        try:
            # The host owns execution; this no-op lets AgentGuard evaluate and
            # authorize the exact normalized tool call before the host proceeds.
            guard.guard_tool_call(
                event.tool_name,
                params=event.arguments,
                func=lambda *args, **kwargs: None,
            )
        except Exception:
            if mode == "observe":
                logger.warning(
                    "Native action would not pass Cerbere enforcement",
                    exc_info=True,
                    extra={
                        "integration_id": integration_id,
                        "tool_name": event.tool_name,
                        "event_name": getattr(event, "event_name", ""),
                    },
                )
                return
            raise
        return

    # A post-tool or lifecycle failure cannot undo the host's completed action.
    # Never convert telemetry delivery errors into a retroactive denial.
    try:
        from agentguard.lineage import build_provenance_records

        masker = getattr(guard, "_masker", None)
        safe_arguments = (
            masker.mask_payload(event.arguments or {})
            if masker is not None and hasattr(masker, "mask_payload")
            else event.arguments or {}
        )
        safe_result = (
            masker.mask_payload(event.result)
            if masker is not None and hasattr(masker, "mask_payload")
            else getattr(event, "result", None)
        )
        input_records = build_provenance_records(
            safe_arguments,
            source=f"native.tool.input:{event.tool_name}",
            classification=(event.metadata or {}).get("taint_level", "INTERNAL"),
            transformation="observed_input",
        )
        result_records = build_provenance_records(
            safe_result,
            source=f"native.tool.result:{event.tool_name}",
            classification="UNTRUSTED",
            transformation="observed_result",
            parent_data_ids=[record["data_id"] for record in input_records],
        )
        guard._emit_agent_event(
            event.event_kind,
            tool_name=event.tool_name,
            metadata=event.metadata or {},
            provenance_records=input_records + result_records,
        )
        guard.flush()
    except Exception:
        logger.warning(
            "Native hook telemetry delivery failed",
            exc_info=True,
            extra={
                "integration_id": integration_id,
                "event_kind": event.event_kind,
            },
        )

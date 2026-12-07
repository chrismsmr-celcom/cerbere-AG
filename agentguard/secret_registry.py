"""Process-local Secret Cloaking reference registry prototype.

This module is a narrow building block, not a complete Secret Cloaking adapter.
Secrets remain in process memory. The registry is neither encrypted at rest nor
shared across workers or restarts. Every resolution requires an external policy
authorizer; possession of a placeholder is never sufficient authorization.
"""

from __future__ import annotations

import math
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from threading import RLock

_PLACEHOLDER_PREFIX = "[[CERBERE_SECRET:"
_PLACEHOLDER_RE = re.compile(r"\[\[CERBERE_SECRET:([A-Za-z0-9_-]{32})\]\]")


@dataclass(frozen=True)
class SecretReference:
    """Non-sensitive metadata returned when a secret is registered."""

    reference_id: str
    placeholder: str
    tenant_id: str
    org_id: str
    agent_id: str
    session_id: str | None
    source_type: str
    source_id: str
    classification: str
    allowed_tools: frozenset[str]
    allowed_argument_paths: frozenset[str]
    created_at: float
    expires_at: float
    max_uses: int


@dataclass
class _SecretEntry:
    reference: SecretReference
    value: str = field(repr=False)
    revoked_at: float | None = None
    uses: int = 0


PolicyAuthorizer = Callable[..., bool]


class SecretRegistry:
    """In-memory registry with scoped, policy-gated, just-in-time resolution.

    This implementation deliberately supports exact tool and argument-path
    matches only. Persistence, encryption, adapter interception, output
    redaction and distributed consistency are outside its current scope.
    """

    def __init__(self) -> None:
        self._entries: dict[str, _SecretEntry] = {}
        self._lock = RLock()

    @staticmethod
    def _validate_identity(**values: str) -> None:
        if not all(
            isinstance(value, str) and value.strip() for value in values.values()
        ):
            raise ValueError("A complete non-empty secret scope is required")

    @staticmethod
    def _reference_id(value: str) -> str:
        match = _PLACEHOLDER_RE.fullmatch(value)
        if not match:
            raise PermissionError("Invalid secret reference")
        return match.group(1)

    def register(
        self,
        value: str,
        *,
        tenant_id: str,
        org_id: str,
        agent_id: str,
        session_id: str | None,
        source_type: str,
        source_id: str,
        allowed_tools: set[str] | frozenset[str],
        allowed_argument_paths: set[str] | frozenset[str],
        ttl_seconds: float = 300,
        max_uses: int = 1,
        classification: str = "SECRET",
    ) -> SecretReference:
        """Register a value and return its opaque model-facing placeholder."""
        self._validate_identity(
            tenant_id=tenant_id,
            org_id=org_id,
            agent_id=agent_id,
            source_type=source_type,
            source_id=source_id,
        )
        if session_id is not None and (
            not isinstance(session_id, str) or not session_id.strip()
        ):
            raise ValueError("session_id must be non-empty or None")
        if not isinstance(value, str) or not value:
            raise ValueError("Secret value must be a non-empty string")
        if _PLACEHOLDER_RE.fullmatch(value):
            raise ValueError(
                "A secret value cannot use the reserved placeholder format"
            )
        if (
            not isinstance(allowed_tools, (set, frozenset))
            or not allowed_tools
            or not all(
                isinstance(item, str) and item.strip() for item in allowed_tools
            )
        ):
            raise ValueError("At least one exact allowed tool is required")
        if (
            not isinstance(allowed_argument_paths, (set, frozenset))
            or not allowed_argument_paths
            or not all(
                isinstance(item, str) and item.strip()
                for item in allowed_argument_paths
            )
        ):
            raise ValueError("At least one exact allowed argument path is required")
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, (int, float))
            or not math.isfinite(ttl_seconds)
            or ttl_seconds <= 0
            or isinstance(max_uses, bool)
            or not isinstance(max_uses, int)
            or max_uses < 1
        ):
            raise ValueError(
                "A finite positive TTL and positive integer max_uses are required"
            )
        if classification not in {"SECRET", "CONFIDENTIAL"}:
            raise ValueError("Only SECRET or CONFIDENTIAL values can be registered")

        now = time.time()
        reference_id = secrets.token_urlsafe(24)
        placeholder = f"{_PLACEHOLDER_PREFIX}{reference_id}]]"
        reference = SecretReference(
            reference_id=reference_id,
            placeholder=placeholder,
            tenant_id=tenant_id,
            org_id=org_id,
            agent_id=agent_id,
            session_id=session_id,
            source_type=source_type,
            source_id=source_id,
            classification=classification,
            allowed_tools=frozenset(allowed_tools),
            allowed_argument_paths=frozenset(allowed_argument_paths),
            created_at=now,
            expires_at=now + ttl_seconds,
            max_uses=max_uses,
        )

        with self._lock:
            if any(
                entry.value == value and entry.revoked_at is None
                for entry in self._entries.values()
            ):
                raise ValueError("This value is already registered in this process")
            self._entries[reference_id] = _SecretEntry(reference=reference, value=value)
        return reference

    def cloak_text(self, text: str) -> str:
        """Replace registered plaintext values with opaque references.

        Revoked and expired values remain cloaked: revocation must not cause a
        previously protected value to reappear in model-visible content.
        """
        if not isinstance(text, str) or not text:
            return text
        with self._lock:
            replacements = {
                entry.value: entry.reference.placeholder
                for entry in self._entries.values()
            }
        if not replacements:
            return text
        alternatives = sorted(replacements, key=len, reverse=True)
        pattern = re.compile("|".join(re.escape(value) for value in alternatives))
        return pattern.sub(lambda match: replacements[match.group(0)], text)

    def revoke(self, reference: str) -> bool:
        """Revoke a reference without deleting its value from the cloaking map."""
        reference_id = self._reference_id(reference)
        with self._lock:
            entry = self._entries.get(reference_id)
            if entry is None or entry.revoked_at is not None:
                return False
            entry.revoked_at = time.time()
            return True

    def resolve(
        self,
        placeholder: str,
        *,
        tenant_id: str,
        org_id: str,
        agent_id: str,
        session_id: str | None,
        tool_name: str,
        argument_path: str,
        request_id: str,
        policy_decision_id: str,
        policy_authorizer: PolicyAuthorizer,
    ) -> str:
        """Resolve only after exact scope checks and an external policy decision.

        The authorizer receives metadata only; it never receives the plaintext.
        The lock covers authorization and use-count mutation so one-time
        references cannot be resolved concurrently more than once.
        """
        reference_id = self._reference_id(placeholder)
        self._validate_identity(
            tenant_id=tenant_id,
            org_id=org_id,
            agent_id=agent_id,
            tool_name=tool_name,
            argument_path=argument_path,
            request_id=request_id,
            policy_decision_id=policy_decision_id,
        )
        if not callable(policy_authorizer):
            raise PermissionError("Secret resolution requires policy authorization")

        with self._lock:
            entry = self._entries.get(reference_id)
            if entry is None:
                raise PermissionError("Unknown secret reference")
            ref = entry.reference
            now = time.time()
            if (
                entry.revoked_at is not None
                or ref.expires_at <= now
                or entry.uses >= ref.max_uses
                or ref.tenant_id != tenant_id
                or ref.org_id != org_id
                or ref.agent_id != agent_id
                or ref.session_id != session_id
                or tool_name not in ref.allowed_tools
                or argument_path not in ref.allowed_argument_paths
            ):
                raise PermissionError(
                    "Secret reference is expired, revoked, exhausted, or out of scope"
                )

            try:
                allowed = policy_authorizer(
                    reference_id=ref.reference_id,
                    tenant_id=ref.tenant_id,
                    org_id=ref.org_id,
                    agent_id=ref.agent_id,
                    session_id=ref.session_id,
                    tool_name=tool_name,
                    argument_path=argument_path,
                    classification=ref.classification,
                    source_type=ref.source_type,
                    source_id=ref.source_id,
                    request_id=request_id,
                    policy_decision_id=policy_decision_id,
                )
            except Exception:
                raise PermissionError("Secret resolution denied by policy") from None
            if allowed is not True:
                raise PermissionError("Secret resolution denied by policy")

            entry.uses += 1
            return entry.value

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

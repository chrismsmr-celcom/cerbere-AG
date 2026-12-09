"""Inspection des réponses et registre de taints.

Deux rôles :

1. ResponseInspector : nettoie le TEXTE retourné par les serveurs amonts
   avant qu'il n'entre dans le contexte de l'agent (PII et secrets redactés,
   comme mcp_server.py mais appliqué AUTOMATIQUEMENT à chaque résultat).

2. TaintRegistry : mémorise les valeurs sensibles vues dans les résultats
   d'outils internes. Les valeurs restent en mémoire et ne sont jamais envoyées
   au collector. Le registre est partitionné par (tenant_id, org_id) afin
   qu'un client ne puisse ni observer ni déclencher les taints d'un autre.
   Les agents d'une même organisation partagent leur provenance de taint.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import threading
import urllib.parse
from typing import TypeAlias

from agentguard.taint import FlowTracker, TaintLevel

TaintScope: TypeAlias = tuple[str, str] | None


class TaintRegistryFullError(RuntimeError):
    """Raised when a scope reaches capacity; callers must fail closed."""


# Mêmes familles de motifs que mcp_server.py (cohérence du produit).
PII_PATTERNS: dict[str, str] = {
    "EMAIL": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
    "PHONE": r"\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b",
    "CREDIT_CARD": r"\b(?:\d{4}[-\s]?){3}\d{4}\b",
    "SSN": r"\b\d{3}-\d{2}-\d{4}\b",
    "API_KEY": r"\b(?:sk-|pk-|api_|ghp_|ag-)[a-zA-Z0-9_\-]{16,}\b",
}
# Motifs qui marquent une valeur comme TAINT (leak potentiel vers l'extérieur).
SECRET_PATTERNS: list[tuple[str, str]] = [
    ("API_KEY", PII_PATTERNS["API_KEY"]),
    ("CREDIT_CARD", PII_PATTERNS["CREDIT_CARD"]),
    ("SSN", PII_PATTERNS["SSN"]),
]
MIN_TAINT_LENGTH = 12


def _encodings(value: str) -> set[str]:
    """Toutes les formes sous lesquelles une valeur peut se cacher."""
    forms = {value}
    try:
        forms.add(base64.b64encode(value.encode()).decode())
    except Exception:  # pragma: no cover
        pass
    try:
        forms.add(binascii.hexlify(value.encode()).decode())
    except Exception:  # pragma: no cover
        pass
    forms.add(urllib.parse.quote(value, safe=""))
    return {f for f in forms if f}


def _validate_scope(scope: TaintScope) -> TaintScope:
    if scope is None:
        return None
    if (
        not isinstance(scope, tuple)
        or len(scope) != 2
        or not all(isinstance(part, str) and part.strip() for part in scope)
    ):
        raise ValueError("taint scope must be a (tenant_id, org_id) tuple")
    return (scope[0].strip(), scope[1].strip())


class TaintRegistry:
    """Registre mémoire borné, thread-safe et isolé par tenant/organisation.

    La limite max_entries s'applique à chaque scope. À saturation, register()
    lève TaintRegistryFullError : aucune entrée existante n'est évincée. Le
    scope None conserve le comportement historique des appels directs et des
    tests unitaires qui n'ont pas d'identité multi-tenant.
    """

    def __init__(self, max_entries: int = 4096) -> None:
        if (
            isinstance(max_entries, bool)
            or not isinstance(max_entries, int)
            or max_entries < 1
        ):
            raise ValueError("max_entries must be a positive integer")
        self._taints: dict[TaintScope, list[str]] = {}
        # Reuse the SDK's bounded anti-fragmentation engine per tenant/org.
        # The registry lock serializes tracker mutation and scans.
        self._flow_trackers: dict[TaintScope, FlowTracker] = {}
        self._max = max_entries
        self._lock = threading.RLock()

    def register(self, value: str, scope: TaintScope = None) -> None:
        scope = _validate_scope(scope)
        if not isinstance(value, str):
            return
        value = value.strip()
        if len(value) < MIN_TAINT_LENGTH:
            return
        with self._lock:
            entries = self._taints.setdefault(scope, [])
            if value in entries:
                return
            if len(entries) >= self._max:
                raise TaintRegistryFullError(
                    "Taint registry capacity reached for this scope"
                )
            tracker = self._flow_trackers.get(scope)
            if tracker is None:
                tracker = FlowTracker()
                self._flow_trackers[scope] = tracker
            tracker.mark_as_tainted(
                value, level=TaintLevel.SECRET, source="mcp_response"
            )
            entries.append(value)

    @staticmethod
    def _serialize(arguments: dict) -> str:
        try:
            return json.dumps(arguments, ensure_ascii=False, default=str)
        except Exception:
            return str(arguments)

    def matching_values(self, arguments: dict, scope: TaintScope = None) -> list[str]:
        """Return registered sensitive values found in an argument payload."""
        scope = _validate_scope(scope)
        with self._lock:
            taints = tuple(self._taints.get(scope, ()))
        if not taints:
            return []
        blob = self._serialize(arguments)
        return [
            taint for taint in taints if any(form in blob for form in _encodings(taint))
        ]

    def find_in_arguments(
        self, arguments: dict, scope: TaintScope = None
    ) -> str | None:
        """Retourne le premier taint du scope présent dans les arguments."""
        scope = _validate_scope(scope)
        with self._lock:
            taints = tuple(self._taints.get(scope, ()))
            blob = self._serialize(arguments)
            for taint in taints:
                for form in _encodings(taint):
                    if form in blob:
                        return taint

            tracker = self._flow_trackers.get(scope)
            if tracker is None:
                return None
            label = tracker.level_in(
                arguments, external=True, scan_patterns=False
            )
            if label.level >= TaintLevel.CONFIDENTIAL:
                # Do not return or log the sensitive fragment itself.
                return f"fragmented_sensitive_data:{label.source}"
            return None

    def clear(self, scope: TaintScope = None) -> None:
        """Clear one scope, or the complete registry when scope is omitted."""
        scope = _validate_scope(scope)
        with self._lock:
            if scope is None:
                self._taints.clear()
                self._flow_trackers.clear()
            else:
                self._taints.pop(scope, None)
                self._flow_trackers.pop(scope, None)


class ResponseInspector:
    """Redacte les PII/secrets dans les résultats d'outils avant retour à l'agent."""

    def __init__(self, redact_pii: bool = True, redact_secrets: bool = True) -> None:
        self.redact_pii = redact_pii
        self.redact_secrets = redact_secrets
        self.taints = TaintRegistry()

    def inspect_text(
        self, text: str, scope: TaintScope = None
    ) -> tuple[str, list[str]]:
        """Retourne (texte_redacté, types_trouvés) et enregistre les taints."""
        scope = _validate_scope(scope)
        findings: list[str] = []
        redacted = text

        for ptype, pattern in PII_PATTERNS.items():
            is_secret = ptype in {"API_KEY", "CREDIT_CARD", "SSN"}
            matches = re.findall(pattern, redacted)
            if not matches:
                continue
            findings.append(ptype)

            # Detection and provenance tracking are security controls; redaction
            # is only a presentation choice. Disabling either redaction option
            # must never disable registration of the underlying sensitive value.
            if is_secret:
                for match in matches:
                    self.taints.register(match, scope=scope)

            should_redact = (
                self.redact_secrets if ptype == "API_KEY" else self.redact_pii
            )
            if should_redact:
                redacted = re.sub(pattern, f"[REDACTED_{ptype}]", redacted)

        return redacted, findings

    def inspect_content(self, content: list, scope: TaintScope = None) -> list:
        """Applique inspect_text à chaque élément textuel d'un résultat MCP."""
        scope = _validate_scope(scope)
        for item in content:
            item_text = getattr(item, "text", None)
            if isinstance(item_text, str) and item_text:
                redacted, _ = self.inspect_text(item_text, scope=scope)
                try:
                    item.text = redacted
                except Exception:  # pragma: no cover - content figé
                    pass
        return content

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
import os
import re
import threading
import urllib.parse
from typing import TypeAlias

from gateway_taint_store import RedisTaintStore, TaintStoreFullError

from agentguard.taint import FlowTracker, TaintLevel

TaintScope: TypeAlias = tuple[str, str] | None


class OpaqueContentError(RuntimeError):
    """Raised when an MCP response contains content that cannot be inspected."""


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

    def __init__(self, max_entries: int = 4096, backend=None) -> None:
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
        self._backend = backend
        self._versions: dict[TaintScope, int] = {}
        self._lock = threading.RLock()

    @classmethod
    def from_environment(cls) -> TaintRegistry:
        """Build a persistent registry only when explicitly configured.

        A configured backend is mandatory: connection or key errors abort startup
        rather than silently falling back to process-local security state.
        """
        redis_url = os.environ.get("AGENTGUARD_TAINT_REDIS_URL", "").strip()
        encryption_key = os.environ.get("AGENTGUARD_TAINT_ENCRYPTION_KEY", "").strip()
        if not redis_url and not encryption_key:
            return cls()
        if not redis_url or not encryption_key:
            raise RuntimeError(
                "Both AGENTGUARD_TAINT_REDIS_URL and "
                "AGENTGUARD_TAINT_ENCRYPTION_KEY are required"
            )
        try:
            import redis

            max_entries = int(os.environ.get("AGENTGUARD_TAINT_MAX_ENTRIES", "4096"))
            client = redis.Redis.from_url(
                redis_url,
                decode_responses=False,
                socket_connect_timeout=2.0,
                socket_timeout=2.0,
                health_check_interval=30,
            )
            client.ping()
            backend = RedisTaintStore(
                client,
                encryption_key,
                prefix=os.environ.get(
                    "AGENTGUARD_TAINT_REDIS_PREFIX", "cerbere:taint:v1"
                ),
                max_entries=max_entries,
                max_observations=int(
                    os.environ.get("AGENTGUARD_TAINT_MAX_OBSERVATIONS", "64")
                ),
                observation_ttl_seconds=int(
                    os.environ.get("AGENTGUARD_TAINT_OBSERVATION_TTL", "600")
                ),
            )
            return cls(max_entries=max_entries, backend=backend)
        except Exception as exc:
            raise RuntimeError(
                "Persistent taint registry initialization failed"
            ) from exc

    def _refresh_scope(self, scope: TaintScope) -> None:
        if self._backend is None:
            return
        with self._lock:
            known_version = self._versions.get(scope)
        version, values = self._backend.snapshot(scope, known_version)
        if values is None:
            return
        with self._lock:
            current_version = self._versions.get(scope)
            if current_version is not None and current_version >= version:
                return
            self._taints[scope] = values
            self._versions[scope] = version

    def register(self, value: str, scope: TaintScope = None) -> None:
        scope = _validate_scope(scope)
        if not isinstance(value, str):
            return
        value = value.strip()
        if len(value) < MIN_TAINT_LENGTH:
            return
        if self._backend is not None:
            try:
                self._backend.register(scope, value)
                self._refresh_scope(scope)
            except TaintStoreFullError as exc:
                raise TaintRegistryFullError(
                    "Taint registry capacity reached for this scope"
                ) from exc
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
        self._refresh_scope(scope)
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
        blob = self._serialize(arguments)

        if self._backend is not None:
            self._refresh_scope(scope)
            with self._lock:
                taints = tuple(self._taints.get(scope, ()))
                known_version = self._versions.get(scope)
            for taint in taints:
                for form in _encodings(taint):
                    if form in blob:
                        return taint

            # The script compares revisions and appends the observation atomically.
            # If another worker registered a taint after our snapshot, it returns
            # the updated values so this egress decision still checks that secret.
            version, refreshed_taints, events = self._backend.record_observation(
                scope, blob, known_version
            )
            if refreshed_taints is not None:
                with self._lock:
                    current_version = self._versions.get(scope)
                    if current_version is None or version >= current_version:
                        self._taints[scope] = refreshed_taints
                        self._versions[scope] = version
                        taints = tuple(refreshed_taints)
                    else:
                        taints = tuple(self._taints.get(scope, ()))

            for taint in taints:
                for form in _encodings(taint):
                    if form in blob:
                        return taint

            tracker = FlowTracker()
            for taint in taints:
                tracker.mark_as_tainted(
                    taint, level=TaintLevel.SECRET, source="mcp_response"
                )
            for event in events:
                payload = json.loads(event)
                label = tracker.level_in(payload, external=True, scan_patterns=False)
                if label.level >= TaintLevel.CONFIDENTIAL:
                    return f"fragmented_sensitive_data:{label.source}"
            return None

        with self._lock:
            taints = tuple(self._taints.get(scope, ()))
            for taint in taints:
                for form in _encodings(taint):
                    if form in blob:
                        return taint

            tracker = self._flow_trackers.get(scope)
            if tracker is None:
                return None
            label = tracker.level_in(arguments, external=True, scan_patterns=False)
            if label.level >= TaintLevel.CONFIDENTIAL:
                # Do not return or log the sensitive fragment itself.
                return f"fragmented_sensitive_data:{label.source}"
            return None

    def close(self) -> None:
        """Close an optional persistent backend."""
        if self._backend is not None:
            self._backend.close()

    def clear(self, scope: TaintScope = None) -> None:
        """Clear one scope, or the complete registry when scope is omitted."""
        scope = _validate_scope(scope)
        if self._backend is not None:
            self._backend.clear(scope)
        with self._lock:
            if scope is None:
                self._taints.clear()
                self._flow_trackers.clear()
                self._versions.clear()
            else:
                self._taints.pop(scope, None)
                self._flow_trackers.pop(scope, None)
                self._versions.pop(scope, None)


class ResponseInspector:
    """Redacte les PII/secrets dans les résultats d'outils avant retour à l'agent."""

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

    TEXTUAL_MIME_TYPES = {
        "application/json",
        "application/ld+json",
        "application/xml",
        "application/yaml",
        "application/x-yaml",
        "application/javascript",
        "application/x-javascript",
        "application/csv",
        "text/csv",
        "text/xml",
        "text/yaml",
        "text/javascript",
    }

    def __init__(
        self,
        redact_pii: bool = True,
        redact_secrets: bool = True,
        taints: TaintRegistry | None = None,
        opaque_content_action: str = "block",
    ) -> None:
        if opaque_content_action not in {"block", "warn"}:
            raise ValueError("opaque_content_action must be 'block' or 'warn'")
        self.redact_pii = redact_pii
        self.redact_secrets = redact_secrets
        self.taints = taints or TaintRegistry()
        self.opaque_content_action = opaque_content_action

    @staticmethod
    def _replace(item, **updates):
        if hasattr(item, "model_copy"):
            return item.model_copy(update=updates)
        if hasattr(item, "copy"):
            return item.copy(update=updates)
        for key, value in updates.items():
            setattr(item, key, value)
        return item

    @classmethod
    def _is_textual_mime(cls, mime_type: str) -> bool:
        mime = (mime_type or "").split(";", 1)[0].strip().lower()
        return (
            mime.startswith("text/")
            or mime in cls.TEXTUAL_MIME_TYPES
            or mime.endswith(("+json", "+xml"))
        )

    def inspect_content_with_findings(
        self, content: list, scope: TaintScope = None
    ) -> tuple[list, list[str]]:
        """Inspect every MCP content item; opaque items are never silently ignored."""
        scope = _validate_scope(scope)
        inspected = []
        findings: list[str] = []

        def opaque(item, kind: str, mime: str | None = None):
            label = f"OPAQUE_{kind.upper()}"
            if mime:
                label += f":{mime.split(';', 1)[0][:80]}"
            if self.opaque_content_action == "block":
                raise OpaqueContentError(
                    f"Opaque MCP content cannot be inspected ({kind})"
                )
            findings.append(label)

        def inspect_resource(resource):
            resource_type = type(resource).__name__
            text_value = getattr(resource, "text", None)
            if isinstance(text_value, str):
                redacted, found = self.inspect_text(text_value, scope=scope)
                findings.extend(found)
                return self._replace(resource, text=redacted)
            blob = getattr(resource, "blob", None)
            mime = (
                getattr(resource, "mimeType", None)
                or getattr(resource, "mime_type", None)
                or ""
            )
            if isinstance(blob, str) and self._is_textual_mime(mime):
                try:
                    decoded = base64.b64decode(blob, validate=True).decode("utf-8")
                except (ValueError, UnicodeDecodeError, binascii.Error):
                    opaque(resource, "invalid_text_blob", mime)
                    return resource
                redacted, found = self.inspect_text(decoded, scope=scope)
                findings.extend(found)
                return self._replace(
                    resource,
                    blob=base64.b64encode(redacted.encode("utf-8")).decode("ascii"),
                )
            opaque(resource, resource_type, mime)
            return resource

        for item in content:
            item_type = type(item).__name__
            declared_type = getattr(item, "type", None)
            item_text = getattr(item, "text", None)
            embedded = getattr(item, "resource", None)
            mime = getattr(item, "mimeType", None) or getattr(item, "mime_type", None)

            # MCP content blocks are a tagged union. Do not treat an arbitrary
            # extension object as safe merely because it happens to expose a
            # string-valued "text" attribute (or because an image carries one).
            # Older test doubles without a discriminator remain supported;
            # real SDK content blocks always declare their MCP type.
            if declared_type is not None and declared_type not in {"text", "resource"}:
                opaque(item, str(declared_type), mime)
                inspected.append(item)
                continue

            if declared_type == "text" and not isinstance(item_text, str):
                opaque(item, "malformed_text", mime)
                inspected.append(item)
                continue

            if declared_type == "resource" and embedded is None:
                opaque(item, "malformed_resource", mime)
                inspected.append(item)
                continue

            if isinstance(item_text, str):
                redacted, found = self.inspect_text(item_text, scope=scope)
                findings.extend(found)
                inspected.append(self._replace(item, text=redacted))
                continue
            if embedded is not None:
                inspected.append(
                    self._replace(item, resource=inspect_resource(embedded))
                )
                continue
            if hasattr(item, "blob"):
                inspected.append(inspect_resource(item))
                continue
            opaque(item, item_type or "unknown", mime)
            inspected.append(item)

        return inspected, findings

    def inspect_content(self, content: list, scope: TaintScope = None) -> list:
        """Compatibility wrapper; raises when opaque content is configured to block."""
        inspected, _ = self.inspect_content_with_findings(content, scope=scope)
        return inspected

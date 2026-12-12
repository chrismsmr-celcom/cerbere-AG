import hashlib
import inspect
import json
import os
import secrets
import threading
import time
import warnings
import weakref
from collections.abc import Callable
from datetime import datetime, timezone
from functools import wraps
from typing import Any

import requests
import structlog
import tiktoken

from .background import SpanSender, StatusPoller, bg_enabled
from .ids import uuid7

# Protège seulement la création des threads d'E/S ; partagé entre instances,
# jamais tenu pendant un appel réseau.
_BG_LOCK = threading.Lock()
from ._version import __version__
from .masking import SpanMasker
from .models import (
    AgentDisconnectedException,
    AgentStatusStaleException,
    ApprovalRejectedException,
    ApprovalRequiredException,
    GuardSpan,
    RiskLevel,
    RuntimeRiskDecision,
    SecurityCheck,
    SecurityException,
    SpanPayload,
    TrajectoryEvent,
)
from .policy import PolicyEngine
from .runtime import RuntimeRiskEngine, TrajectoryAnalyzer
from .security_engine import SecurityEngine
from .taint import FlowTracker, TaintLevel
from .vault import IncidentVault

logger = structlog.get_logger("agentguard.sdk")

SDK_VERSION = __version__

_ENCODING_CACHE: dict[str, Any] = {}

# Outils dont le résultat est une source NON FIABLE par nature.
_UNTRUSTED_SOURCE_TOOLS = (
    "email",
    "mail",
    "inbox",
    "web",
    "fetch",
    "http_get",
    "browser",
    "scrape",
    "crawl",
    "pdf",
    "document",
    "attachment",
    "message",
    "chat",
    "comment",
    "review",
    "transcript",
    "user_input",
    "search",
)


def _is_untrusted_source(tool_name: str) -> bool:
    name = (tool_name or "").lower()
    return any(tok in name for tok in _UNTRUSTED_SOURCE_TOOLS)


def _get_encoding(model: str):
    """Renvoie l'encodeur tiktoken ou None s'il est indisponible.

    Si le téléchargement des données de tokenisation échoue, l'agent
    protégé ne doit pas planter. Le résultat, même None, est mis en cache.
    """
    if model in _ENCODING_CACHE:
        return _ENCODING_CACHE[model]

    encoding = None

    try:
        encoding = tiktoken.encoding_for_model(model)
    except Exception:
        try:
            encoding = tiktoken.get_encoding("cl100k_base")
        except Exception:
            encoding = None

    _ENCODING_CACHE[model] = encoding
    return encoding


def _count_text_tokens(model: str, text: str) -> int:
    """Compte les tokens, avec un repli approximatif si tiktoken échoue."""
    if not text:
        return 0

    encoding = _get_encoding(model)

    if encoding is not None:
        try:
            return len(encoding.encode(text))
        except Exception:
            pass

    return max(1, len(text) // 4)


class AgentGuard:
    # E/S réseau en arrière-plan (voir background.py)
    _poller = None
    _sender = None
    _applied_status_version = -1
    _incident_sync_at = 0.0

    def __init__(
        self,
        collector_url: str | None = None,
        api_key: str | None = None,
        policies: list[dict[str, Any]] | None = None,
        max_budget: float = 10.0,
        block_on_high: bool = True,
        debug: bool = False,
        use_ml: bool | None = None,
        use_llm_judge: bool | None = None,
        redis_url: str | None = None,
        fail_open: bool = False,
        agent_id: str | None = None,
        wait_for_approval: bool = True,
        notification_webhook: str | None = None,
        approval_timeout: float | None = None,
        approval_poll_interval: float | None = None,
        public_key_pem: str | None = None,
        integration_id: str = "python-sdk",
        surface: str = "python",
        correlation_id: str | None = None,
        delegation_token: str | None = None,
    ):
        self.collector_url = (
            collector_url
            or os.getenv(
                "AGENTGUARD_COLLECTOR_URL",
                "http://localhost:8080",
            )
        ).rstrip("/")

        self.api_key = api_key or os.getenv("AGENTGUARD_API_KEY")
        self.agent_id = agent_id or os.getenv(
            "AGENTGUARD_AGENT_ID",
            "default",
        )
        self.integration_id = str(integration_id)[:128]
        self.surface = str(surface)[:64]
        self.correlation_id = str(correlation_id)[:128] if correlation_id else None
        self.delegation_token = delegation_token or os.getenv(
            "AGENTGUARD_DELEGATION_TOKEN"
        )
        self.delegation_id = os.getenv("AGENTGUARD_DELEGATION_ID")
        self._event_sender: SpanSender | None = None

        self.max_budget = max(0.0, float(max_budget))
        self.block_on_high = block_on_high

        # Le mode est contrôlé par le SaaS, agent par agent.
        # Par défaut, on reste en mode enforce.
        self.shadow_mode = False
        self._runtime_mode_checked_at = 0.0
        self._runtime_mode_ttl = max(
            1.0,
            float(os.getenv("AGENTGUARD_MODE_TTL", "10")),
        )

        self.debug = debug
        self.total_spent = 0.0
        self.trace_id = uuid7()
        self.spans: list[GuardSpan] = []

        self.collector_timeout = max(
            0.5,
            float(os.getenv("AGENTGUARD_COLLECTOR_TIMEOUT", "5.0")),
        )

        self.policy_engine = PolicyEngine(policies or [], redis_url)
        self.security_engine = SecurityEngine()
        # Vérification des décisions signées du collector (Ed25519).
        # Activée dès qu'une clé publique est fournie (argument, AGENTGUARD_PUBLIC_KEY
        # ou AGENTGUARD_PUBLIC_KEY_FILE). Une clé fournie mais invalide fait ÉCHOUER
        # la construction : on ne démarre jamais "protégé" en apparence seulement.
        self._verifier = self._init_verifier(public_key_pem)

        # Gestion de l'approbation.
        env_wait = os.getenv("AGENTGUARD_WAIT_FOR_APPROVAL")

        if env_wait is not None:
            self.wait_for_approval = env_wait.lower() == "true"
        else:
            self.wait_for_approval = wait_for_approval

        self.approval_timeout = float(
            approval_timeout
            if approval_timeout is not None
            else os.getenv("AGENTGUARD_APPROVAL_TIMEOUT", "300")
        )

        self.approval_poll_interval = float(
            approval_poll_interval
            if approval_poll_interval is not None
            else os.getenv(
                "AGENTGUARD_APPROVAL_POLL_INTERVAL",
                "2.0",
            )
        )

        self._approved_cache: dict[str, float] = {}
        self.notification_webhook = notification_webhook

        # Kill switch contrôlé depuis le dashboard.
        self._conn_state = "connected"
        self._conn_checked_at = 0.0

        # Politique de statut périmé (kill switch) : si le collector est injoignable
        # depuis plus de `status_max_age` secondes, l'agent s'arrête (fail-closed)
        # sauf fail_open=True / AGENTGUARD_FAIL_OPEN=true. 0 = vérification désactivée.
        self.fail_open = bool(fail_open) or os.getenv(
            "AGENTGUARD_FAIL_OPEN", ""
        ).strip().lower() in {"1", "true", "yes", "on"}
        try:
            self._status_max_age = max(
                0.0, float(os.getenv("AGENTGUARD_STATUS_MAX_AGE", "300"))
            )
        except ValueError:
            self._status_max_age = 300.0
        self._created_at = time.time()
        self._conn_ok_at = 0.0  # dernière lecture RÉUSSIE (mode synchrone)
        self._status_ttl = max(
            1.0,
            float(os.getenv("AGENTGUARD_STATUS_TTL", "5")),
        )

        self._status_check = (
            bool(self.api_key)
            and os.getenv(
                "AGENTGUARD_STATUS_CHECK",
                "true",
            ).lower()
            == "true"
        )

        self._runtime_enabled = (
            os.getenv(
                "AGENTGUARD_RUNTIME_RISK_ENABLED",
                "true",
            ).lower()
            == "true"
        )

        self._runtime_fail_closed = (
            os.getenv(
                "AGENTGUARD_RUNTIME_FAIL_CLOSED",
                "true",
            ).lower()
            == "true"
        )

        self._trajectory = (
            TrajectoryAnalyzer(max_events=100) if self._runtime_enabled else None
        )

        self._runtime_risk = (
            RuntimeRiskEngine(fail_closed=self._runtime_fail_closed)
            if self._runtime_enabled
            else None
        )

        # Taint tracking.
        self._taint_enabled = (
            os.getenv(
                "AGENTGUARD_TAINT_ENABLED",
                "true",
            ).lower()
            == "true"
        )

        self._flow = FlowTracker(
            session_mode=(
                os.getenv(
                    "AGENTGUARD_TAINT_SESSION_MODE",
                    "false",
                ).lower()
                == "true"
            )
        )

        # Alias public : certains outils/tests générés attendent
        # guard.taint_tracker. C'est le FlowTracker du SDK.
        self.taint_tracker = self._flow

        # Masquage des spans avant envoi au collecteur.
        self._vault: IncidentVault | None = None

        self._masker = SpanMasker(
            mode=os.getenv("AGENTGUARD_MASKING", "redact"),
            vault=None,
        )

        logger.info(
            "agentguard_initialized",
            agent_id=self.agent_id,
            runtime_risk=self._runtime_enabled,
            masking=self._masker.mode,
            shadow_mode=self.shadow_mode,
        )

    # ==========================================================
    # AUTO-INSTRUMENTATION (requests)
    # ==========================================================

    def auto_instrument(self) -> None:
        """Active l'auto-instrumentation de requests (anti-exfiltration).

        Délègue au module ``agentguard.auto_instrument`` : une seule source
        de patch pour tout le process, même avec plusieurs instances
        AgentGuard. Les requêtes vers le collector Cerbere sont exemptées
        (sinon deadlock sur le polling d'approbation).
        """
        if not self._taint_enabled:
            logger.warning(
                "auto_instrument_skipped",
                reason="taint tracking disabled",
            )
            return

        from .auto_instrument import (
            enable_auto_instrumentation,
            set_taint_tracker,
        )

        set_taint_tracker(
            self._flow,
            excluded_urls=(self.collector_url,),
        )
        # Désenregistre le tracker quand cet agent est libéré (pas de fuite mémoire
        # ni de tracker orphelin qui continuerait à bloquer).
        if not getattr(self, "_taint_finalizer", None):
            from .auto_instrument import remove_taint_tracker

            self._taint_finalizer = weakref.finalize(
                self, remove_taint_tracker, self._flow
            )
        enable_auto_instrumentation()

    # ==========================================================
    # DÉCISIONS D'APPROBATION
    # ==========================================================

    @staticmethod
    def _stable_approval_id(
        agent_id: str,
        tool_name: str,
        params: dict[str, Any],
        scope: str = "",
    ) -> str:
        """Crée un identifiant déterministe pour une demande d'approbation.

        ``scope`` (empreinte de la clé API) sépare les organisations : deux orgs
        avec le même agent, outil et arguments n'obtiennent plus le même identifiant.
        """
        body = {
            "agent": agent_id,
            "tool": tool_name,
            "params": params or {},
        }
        if scope:
            body["scope"] = scope
        payload = json.dumps(body, sort_keys=True, default=str)

        digest = hashlib.sha256(payload.encode()).hexdigest()[:16]
        return f"req_{digest}"

    def approval_id_for(self, tool_name: str, params: dict[str, Any]) -> str:
        """Identifiant de la demande d'approbation de CET agent pour cette action.

        Inclut une empreinte de la clé API (séparation des organisations).
        """
        scope = (
            hashlib.sha256(self.api_key.encode()).hexdigest()[:12]
            if self.api_key
            else ""
        )
        return self._stable_approval_id(self.agent_id, tool_name, params, scope=scope)

    def _consume_approval(
        self,
        approval_id: str,
        tool_name: str,
        params: dict[str, Any],
    ) -> None:
        """Consomme l'approbation côté collector ; lève si elle ne peut l'être.

        Un collector sans cette route (404/405, ancienne version) laisse passer avec
        un avertissement : la compatibilité est préservée, mais SANS usage unique.
        """
        from .signing import params_digest

        wire_params = json.loads(json.dumps(params or {}, default=str))
        try:
            response = requests.post(
                f"{self.collector_url}/api/approvals/{approval_id}/consume",
                json={
                    "tool_name": tool_name,
                    "agent_id": self.agent_id,
                    "args_sha256": params_digest(wire_params),
                },
                headers=self._headers(),
                timeout=self.collector_timeout,
            )
        except Exception as exc:
            raise SecurityException(
                "AgentGuard DENY: approval could not be consumed (collector unreachable)"
            ) from exc

        if response.status_code == 200:
            return

        if response.status_code in (404, 405):
            logger.warning(
                "approval_single_use_unsupported",
                note="collector has no /consume route: approval is NOT single-use",
            )
            return

        reason = "refused"
        try:
            reason = str(response.json().get("error", reason))
        except Exception:
            pass
        raise ApprovalRequiredException(
            f"Approval for '{tool_name}' cannot be used ({reason}). "
            f"A new approval is required. (ID: {approval_id})",
            approval_id=approval_id,
            details={"reason": reason},
            timed_out=False,
        )

    @staticmethod
    def _parse_timestamp(value: Any) -> float | None:
        """Convertit un horodatage numérique ou ISO 8601 en epoch."""
        if isinstance(value, bool):
            return None

        if isinstance(value, (int, float)):
            return float(value)

        if isinstance(value, str) and value.strip():
            raw = value.strip()

            try:
                return float(raw)
            except ValueError:
                pass

            try:
                dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))

                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)

                return dt.timestamp()

            except ValueError:
                return None

        return None

    @classmethod
    def _approval_timestamp(
        cls,
        data: dict[str, Any],
    ) -> float | None:
        """Privilégie la date de décision à celle de création."""
        for key in (
            "resolved_at",
            "approved_at",
            "decided_at",
            "created_at",
        ):
            ts = cls._parse_timestamp(data.get(key))

            if ts is not None:
                return ts

        return None

    def _headers(self):
        headers = {
            "Content-Type": "application/json",
            "X-Agent-Id": str(self.agent_id),
            "X-Agent-Sdk": SDK_VERSION,
        }

        if self.api_key:
            headers["X-API-Key"] = self.api_key
        if self.delegation_token:
            headers["X-Agent-Delegation"] = self.delegation_token

        return headers

    def _emit_agent_event(
        self,
        kind: str,
        *,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        result: Any = None,
        metadata: dict[str, Any] | None = None,
        fail_closed: bool = False,
    ) -> bool:
        """Send a surface-neutral event to the authenticated collector boundary."""
        if not self.api_key:
            if fail_closed:
                raise SecurityException(
                    "AgentGuard DENY: API key required for canonical event persistence"
                )
            return False
        payload = {
            "event_id": uuid7(),
            "kind": kind,
            "timestamp": time.time(),
            "session_id": self.trace_id,
            "correlation_id": self.correlation_id,
            "integration_id": self.integration_id,
            "surface": self.surface,
            "tool_name": tool_name,
            "arguments": self._masker.mask_payload(arguments or {}),
            "result": result,
            "metadata": metadata or {},
        }
        # Best-effort telemetry must never add network latency to tool execution.
        # Strict mode is deliberately synchronous: execution cannot proceed until
        # the collector confirms persistence of the pre-execution event.
        if bg_enabled() and not fail_closed:
            return self._get_event_sender().submit(payload)

        try:
            self._post_agent_events([payload])
            return True
        except Exception as exc:
            logger.warning(
                "canonical_agent_event_delivery_failed",
                event_kind=kind,
                tool_name=tool_name,
                error=str(exc),
            )
            if fail_closed:
                raise SecurityException(
                    "AgentGuard DENY: canonical event persistence unavailable"
                ) from exc
            return False

    # ==========================================================
    # MODE D'EXÉCUTION (contrôlé SaaS)
    # ==========================================================

    def _refresh_runtime_mode(self) -> None:
        """Charge le mode d'exécution configuré dans le SaaS."""
        if bg_enabled():
            return self._refresh_mode_fast()
        # Override local : AGENTGUARD_SHADOW_MODE force le mode sans
        # interroger le SaaS (tests, dev hors-ligne). Le fail-safe vers
        # enforce ne s'applique qu'en mode contrôlé par le SaaS.
        env_shadow = os.getenv("AGENTGUARD_SHADOW_MODE")

        if env_shadow is not None:
            self.shadow_mode = env_shadow.strip().lower() == "true"
            return

        now = time.time()

        if now - self._runtime_mode_checked_at < self._runtime_mode_ttl:
            return

        self._runtime_mode_checked_at = now

        # En cas d'échec, ne jamais conserver un Shadow Mode potentiellement
        # obsolète : revenir au mode enforce.
        self.shadow_mode = False

        if not self.api_key:
            return

        try:
            response = requests.get(
                f"{self.collector_url}/api/agent/mode",
                headers=self._headers(),
                timeout=min(2.0, self.collector_timeout),
            )

            response.raise_for_status()

            data = response.json()
            mode = data.get("mode")

            if mode not in {"enforce", "shadow"}:
                logger.warning(
                    "invalid_agent_runtime_mode",
                    agent_id=self.agent_id,
                    mode=mode,
                )
                return

            self.shadow_mode = mode == "shadow"

            logger.info(
                "agent_runtime_mode",
                agent_id=self.agent_id,
                mode=mode,
            )

        except Exception as exc:
            # Fail-safe : en cas d'erreur réseau, on reste en enforce.
            logger.debug(
                "agent_runtime_mode_check_failed",
                agent_id=self.agent_id,
                error=str(exc),
            )

    def _ensure_connected(self):
        """Bloque l'agent s'il a été déconnecté depuis le dashboard."""
        if bg_enabled():
            return self._ensure_connected_fast()
        if not self._status_check:
            return

        now = time.time()

        if now - self._conn_checked_at >= self._status_ttl:
            self._conn_checked_at = now

            try:
                response = requests.get(
                    f"{self.collector_url}/api/agent/status",
                    headers=self._headers(),
                    timeout=min(2.0, self.collector_timeout),
                )

                if response.status_code == 200:
                    body = response.json()
                    self._conn_ok_at = now
                    self._conn_state = body.get(
                        "status",
                        "connected",
                    )
                    self._sync_incident_capture(bool(body.get("incident_open")))

                elif (
                    response.status_code == 403
                    and "agent_disconnected" in response.text
                ):
                    self._conn_ok_at = now
                    self._conn_state = "disconnected"

            except Exception as exc:
                self._conn_checked_at = now + 25
                logger.debug(
                    "agent_status_check_failed",
                    error=str(exc),
                )

        if self._conn_state == "disconnected":
            raise AgentDisconnectedException(
                f"Agent '{self.agent_id}' was disconnected "
                "from the Cerbere dashboard. Reconnect it there to resume."
            )

        self._check_status_fresh(max(self._conn_ok_at, self._created_at))

    def _check_status_fresh(self, last_ok_at: float) -> None:
        """Fail-closed si aucun statut fiable depuis `status_max_age` secondes."""
        if self.fail_open or self._status_max_age <= 0:
            return
        age = time.time() - last_ok_at
        if age > self._status_max_age:
            raise AgentStatusStaleException(
                f"Agent '{self.agent_id}' blocked: kill-switch status could not be "
                f"refreshed for {int(age)}s (max {int(self._status_max_age)}s). "
                "Restore connectivity to the collector, or set fail_open=True."
            )

    # ==========================================================
    # TÉLÉMETRIE
    # ==========================================================

    # ==========================================================
    # E/S EN ARRIÈRE-PLAN (voir background.py)
    # ==========================================================

    def _ensure_poller(self) -> StatusPoller:
        if self._poller is None:
            with _BG_LOCK:
                if self._poller is None:
                    poller = StatusPoller(self)
                    poller.poll_once()  # 1re lecture synchrone : état exact dès le 1er appel
                    poller.start()
                    self._poller = poller
                    # Budget borné UNIQUEMENT à la création du poller : jamais
                    # sur un poller préexistant (ex. remplacé par un test).
                    poller.wait_first(
                        float(os.getenv("AGENTGUARD_COLD_BUDGET_MS", "250")) / 1000
                    )
        return self._poller

    def _get_sender(self) -> SpanSender:
        if self._sender is None:
            with _BG_LOCK:
                if self._sender is None:
                    # La méthode liée est épinglée sur l'instance : elle vit
                    # exactement aussi longtemps que l'agent. Le thread d'envoi
                    # (WeakMethod) s'arrête donc tout seul quand l'agent est
                    # libéré — sans jamais retenir l'agent en vie lui-même.
                    self._post_spans_bound = self._post_spans
                    self._sender = SpanSender(self._post_spans_bound)
        return self._sender

    def _ensure_connected_fast(self):
        """Kill switch : lit l'instantané du thread de statut, aucun appel réseau."""
        if not self._status_check:
            return

        snap = self._ensure_poller().snapshot()

        if snap.status_version != self._applied_status_version:
            self._applied_status_version = snap.status_version
            self._conn_state = snap.conn_state

        self._apply_incident_hint(snap.incident_open)

        if self._conn_state == "disconnected":
            raise AgentDisconnectedException(
                f"Agent '{self.agent_id}' was disconnected "
                "from the Cerbere dashboard. Reconnect it there to resume."
            )

        # Statut périmé : dernière lecture réussie (ou démarrage du poller).
        self._check_status_fresh(snap.status_ok_at or self._created_at)

    def _refresh_mode_fast(self) -> None:
        """Mode shadow/enforce : instantané du thread de statut. Fail-safe : erreur
        ou lecture périmée => enforce."""
        env_shadow = os.getenv("AGENTGUARD_SHADOW_MODE")

        if env_shadow is not None:
            self.shadow_mode = env_shadow.strip().lower() == "true"
            return

        if not self.api_key:
            self.shadow_mode = False
            return

        snap = self._ensure_poller().snapshot()
        max_age = max(3 * self._runtime_mode_ttl, 30.0)
        fresh = (time.time() - snap.mode_ok_at) <= max_age
        self.shadow_mode = bool(snap.shadow and fresh)

    def _apply_incident_hint(self, incident_open: bool | None) -> None:
        """Ouvre/ferme la capture d'incident sur CE thread (le coffre n'est jamais
        touché par un thread d'arrière-plan), au plus une tentative par TTL."""
        if incident_open is None:
            return
        needs_change = (
            incident_open and (self._vault is None or self._vault.expired)
        ) or (not incident_open and self._vault is not None)
        if not needs_change:
            return
        now = time.time()
        if now - self._incident_sync_at < self._status_ttl:
            return
        self._incident_sync_at = now
        self._sync_incident_capture(incident_open)

    def _deliver_span(self, payload: dict) -> None:
        if bg_enabled():
            self._get_sender().submit(payload)
        else:
            self._post_spans([payload])

    def _get_event_sender(self) -> SpanSender:
        if self._event_sender is None:
            with _BG_LOCK:
                if self._event_sender is None:
                    self._post_agent_events_bound = self._post_agent_events
                    self._event_sender = SpanSender(self._post_agent_events_bound)
        return self._event_sender

    def _post_agent_events(self, events: list, session=None) -> None:
        """Persist canonical events off the hot path, preserving FIFO order."""
        post = session.post if session is not None else requests.post
        for event in events:
            response = post(
                f"{self.collector_url}/api/events",
                json=event,
                headers=self._headers(),
                timeout=self.collector_timeout,
            )
            response.raise_for_status()

    def _post_spans(self, payloads: list, session=None) -> None:
        """POST d'un LOT de spans déjà masqués. Compatibilité arrière : un lot
        d'UN span part en objet JSON (l'ancien contrat /span), un lot de
        plusieurs part en LISTE JSON (le collector doit l'accepter). Appelé en
        direct (mode synchrone) ou par le thread d'envoi (avec une session HTTP
        réutilisée). NOTE : `_conn_state` peut être écrit ici depuis le thread
        d'envoi sur un 403 — assignation atomique, sûr sous le GIL."""
        post = session.post if session is not None else requests.post
        body = payloads[0] if len(payloads) == 1 else payloads
        try:
            response = post(
                f"{self.collector_url}/span",
                json=body,
                headers=self._headers(),
                timeout=self.collector_timeout,
            )

            if response.status_code in (401, 403):
                warnings.warn(
                    "Cerbere rejected your API key or agent is disconnected",
                    RuntimeWarning,
                )
                self._conn_state = "disconnected"

            if response.status_code >= 400:
                logger.warning(
                    "collector_rejected_span",
                    status_code=response.status_code,
                    body=response.text[:300],
                    collector_url=self.collector_url,
                )

        except Exception as exc:
            logger.warning(
                "collector_send_failed",
                error=str(exc),
            )

    def close(self, timeout: float = 5.0) -> bool:
        """Fermeture propre de l'E/S en arrière-plan : vide la file de spans,
        arrête le thread d'envoi et le poller. À appeler en fin de vie d'un
        AgentGuard ; sans cela, les threads daemons vivent avec le processus
        (et le thread d'envoi s'arrête de lui-même dès que l'agent est libéré)."""
        if self._poller is not None:
            self._poller.stop()
        ok = True
        if self._sender is not None:
            ok = self._sender.stop(drain=True, timeout=timeout) and ok
        if self._event_sender is not None:
            ok = self._event_sender.stop(drain=True, timeout=timeout) and ok
        return ok

    def flush(self, timeout: float = 5.0) -> bool:
        """Attend l'envoi des spans et événements en attente."""
        deadline = time.monotonic() + timeout
        for sender in (self._sender, self._event_sender):
            if sender is not None:
                remaining = max(0.0, deadline - time.monotonic())
                if not sender.flush(remaining):
                    return False
        return True

    def _send_to_collector(self, span: GuardSpan):
        try:
            payload = SpanPayload(
                trace_id=span.trace_id,
                span_id=span.span_id,
                span_type=span.span_type,
                timestamp=span.timestamp,
                latency_ms=span.latency_ms,
                input_data=span.input_data,
                output_data=span.output_data,
                security_checks=[check.to_model() for check in span.security_checks],
                blocked=span.blocked,
                block_reason=span.block_reason,
                cost_usd=span.cost_usd,
                input_tokens=span.input_tokens,
                output_tokens=span.output_tokens,
                taint_level=span.taint_level,
                risk_score=span.risk_score,
            ).model_dump()

            # Le masquage est appliqué avant tout envoi au collecteur.
            payload = self._masker.mask_span(payload)

            self._deliver_span(payload)

        except Exception as exc:
            logger.warning(
                "collector_send_failed",
                error=str(exc),
            )

        if self._vault is not None and self._vault.pending() > 0:
            self._vault.flush()

    # ==========================================================
    # CAPTURE D'INCIDENT
    # ==========================================================

    def _sync_incident_capture(self, incident_open: bool) -> None:
        """Aligne le SDK sur le serveur : un admin ouvre ou ferme l'incident
        depuis le dashboard, l'agent n'a rien à faire. Désactivable côté agent
        avec AGENTGUARD_INCIDENT_AUTO=false. N'interrompt jamais l'agent."""
        if os.getenv("AGENTGUARD_INCIDENT_AUTO", "true").lower() != "true":
            return
        try:
            if incident_open and (self._vault is None or self._vault.expired):
                self.start_incident_capture()
            elif not incident_open and self._vault is not None:
                self.stop_incident_capture()
        except Exception as exc:
            logger.warning(
                "incident_capture_sync_failed", error_type=type(exc).__name__
            )

    def start_incident_capture(self) -> str:
        """Active la capture scellée d'un incident ouvert par un administrateur."""
        response = requests.get(
            f"{self.collector_url}/v1/incident/active",
            headers=self._headers(),
            timeout=self.collector_timeout,
        )

        if response.status_code == 404:
            raise RuntimeError(
                "Aucun incident ouvert pour cet agent : un admin doit "
                "l'ouvrir depuis le dashboard."
            )

        response.raise_for_status()
        data = response.json()

        self._vault = IncidentVault(
            collector_url=self.collector_url,
            incident_id=data["incident_id"],
            public_key=bytes.fromhex(data["public_key"]),
            expires_at=float(data["expires_at"]),
            headers=self._headers(),
        )

        self._masker.mode = "incident"
        self._masker.vault = self._vault

        logger.info(
            "incident_capture_started",
            incident_id=data["incident_id"],
            expires_at=data["expires_at"],
        )

        return data["incident_id"]

    def stop_incident_capture(self) -> None:
        """Ferme la capture et revient au masquage redact."""
        if self._vault is not None:
            self._vault.close()

        self._vault = None
        self._masker.mode = "redact"
        self._masker.vault = None

        logger.info("incident_capture_stopped")

    # ==========================================================
    # DÉCISION SIGNÉE SERVEUR
    # ==========================================================

    @staticmethod
    def _init_verifier(public_key_pem: str | None):
        """Construit le DecisionVerifier à partir de la clé publique du collector."""
        pem = public_key_pem or os.getenv("AGENTGUARD_PUBLIC_KEY")
        key_file = os.getenv("AGENTGUARD_PUBLIC_KEY_FILE")

        if not pem and key_file:
            with open(key_file, encoding="utf-8") as fh:
                pem = fh.read()

        if not pem or not pem.strip():
            return None

        # Les variables d'environnement contiennent souvent "\\n" littéral.
        pem = pem.replace("\\n", "\n").strip()

        try:
            from .signing import DecisionVerifier

            return DecisionVerifier(pem)
        except ImportError as exc:
            raise ImportError(
                "A public key was provided but the 'cryptography' package is "
                "missing. Install it with: pip install 'cerbere-ag[signing]'"
            ) from exc
        except Exception as exc:
            raise ValueError(
                f"Invalid AGENTGUARD_PUBLIC_KEY (cannot load Ed25519 public key): {exc}"
            ) from exc

    def _request_signed_decision(
        self,
        tool_name: str,
        params: dict[str, Any],
    ) -> dict | None:
        """Demande une décision signée ET la vérifie (signature, expiration, liaison).

        Retourne None si la décision est indisponible OU invalide ; l'appelant
        refuse alors l'action (fail-closed).
        """
        if not self._verifier:
            return None

        nonce = secrets.token_hex(16)

        try:
            # Même représentation que celle reçue par le collector (aller-retour JSON).
            wire_params = json.loads(json.dumps(params or {}, default=str))

            response = requests.post(
                f"{self.collector_url}/api/decide",
                json={
                    "tool_name": tool_name,
                    "params": wire_params,
                    "agent_id": self.agent_id,
                    "nonce": nonce,
                },
                headers=self._headers(),
                timeout=self.collector_timeout,
            )

            if response.status_code == 200:
                signed = response.json()

                if not self._verifier.verify_for(
                    signed,
                    tool_name=tool_name,
                    params=wire_params,
                    nonce=nonce,
                ):
                    logger.warning(
                        "signed_decision_invalid",
                        tool=tool_name,
                        note="bad signature, expired, or bound to another action",
                    )
                    return None

                return signed

        except Exception as exc:
            logger.warning(
                "signed_decision_request_failed",
                error=str(exc),
            )

        return None

    def _record_trajectory_tool(
        self,
        tool_name: str,
        decision: RuntimeRiskDecision,
    ):
        if self._trajectory:
            self._trajectory.record(
                self.agent_id,
                TrajectoryEvent(
                    timestamp=time.time(),
                    event_type="tool_call",
                    tool_name=tool_name,
                    risk_score=decision.risk_score,
                    metadata=decision.metadata,
                ),
            )

    # ==========================================================
    # TAINT TRACKING
    # ==========================================================

    def track_input(
        self,
        value: Any,
        source: str = "user",
        level: str | None = None,
    ) -> Any:
        """Enregistre le taint d'une donnée sans modifier sa valeur."""
        if not self._taint_enabled:
            return value

        try:
            forced = TaintLevel[str(level).upper()] if level else None
        except KeyError:
            raise ValueError(f"Unknown taint level: {level!r}")

        self._flow.track(
            value,
            source=source,
            level=forced,
        )

        return value

    @staticmethod
    def _extract_input(args, kwargs):
        messages = kwargs.get("messages")

        if isinstance(messages, list):
            return "\n".join(
                message.get("content", "")
                for message in messages
                if isinstance(message, dict) and isinstance(message.get("content"), str)
            )

        if args and isinstance(args[0], str):
            return args[0]

        return ""

    @staticmethod
    def _extract_output(result):
        if isinstance(result, str):
            return result

        choices = getattr(result, "choices", None)

        if choices:
            parts = []

            for choice in choices:
                message = getattr(choice, "message", None)
                content = getattr(message, "content", None) if message else None

                if isinstance(content, str):
                    parts.append(content)

            return "\n".join(parts)

        return ""

    def _count_tokens(
        self,
        kwargs,
        result,
    ) -> tuple[int, int]:
        model = str(kwargs.get("model", "gpt-4o"))
        input_text = self._extract_input([], kwargs) or ""
        output_text = self._extract_output(result) or ""

        return (
            _count_text_tokens(model, input_text),
            _count_text_tokens(model, output_text),
        )

    def _estimate_cost(
        self,
        kwargs,
        result,
    ) -> tuple[float, int, int]:
        model = str(kwargs.get("model", "gpt-4o"))
        input_tokens, output_tokens = self._count_tokens(
            kwargs,
            result,
        )

        pricing = {
            "gpt-4o": (2.5e-6, 1.0e-5),
            "gpt-4o-mini": (1.5e-7, 6.0e-7),
            "gpt-3.5-turbo": (5.0e-7, 1.5e-6),
            "deepseek-chat": (1.4e-7, 2.8e-7),
        }

        input_price, output_price = pricing.get(
            model,
            (2.5e-6, 1.0e-5),
        )

        cost = max(
            0.0,
            input_tokens * input_price + output_tokens * output_price,
        )

        return cost, input_tokens, output_tokens

    # ==========================================================
    # GARDE LLM
    # ==========================================================

    def guard_llm_call(self, func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args, **kwargs):
            self._ensure_connected()

            span_id = uuid7()
            start = time.time()
            input_text = self._extract_input(args, kwargs)

            checks = [
                self.policy_engine.check_injection(input_text),
                self.policy_engine.check_pii(input_text),
            ]

            high_risk = [
                check
                for check in checks
                if not check.passed
                and check.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
            ]

            if high_risk and self.block_on_high:
                span = GuardSpan(
                    span_id,
                    self.trace_id,
                    "llm_call",
                    start,
                    (time.time() - start) * 1000,
                    {
                        "prompt": input_text[:500],
                        "model": kwargs.get("model", "unknown"),
                    },
                    {"blocked": True},
                    checks,
                    True,
                    f"HIGH RISK: {[check.check_name for check in high_risk]}",
                )

                self.spans.append(span)
                self._send_to_collector(span)

                raise SecurityException(f"AgentGuard BLOCKED: {span.block_reason}")

            try:
                result = func(*args, **kwargs)

            except Exception as exc:
                span = GuardSpan(
                    span_id,
                    self.trace_id,
                    "llm_call",
                    start,
                    (time.time() - start) * 1000,
                    {"prompt": input_text[:500]},
                    {"error": str(exc)[:1000]},
                    checks,
                )

                self.spans.append(span)
                self._send_to_collector(span)
                raise

            latency = (time.time() - start) * 1000
            cost, input_tokens, output_tokens = self._estimate_cost(
                kwargs,
                result,
            )

            budget_check = self.policy_engine.check_budget(
                cost,
                self.max_budget,
                self.total_spent,
            )

            output_pii = self.policy_engine.check_pii(self._extract_output(result))

            checks.extend([output_pii, budget_check])

            blocking_output = [
                check
                for check in checks
                if not check.passed
                and check.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
            ]

            blocked = bool(blocking_output) and self.block_on_high

            span = GuardSpan(
                span_id,
                self.trace_id,
                "llm_call",
                start,
                latency,
                {
                    "prompt": input_text[:500],
                    "model": kwargs.get("model", "unknown"),
                },
                {"response": self._extract_output(result)[:500]},
                checks,
                blocked,
                (
                    f"Output risk: {[check.check_name for check in blocking_output]}"
                    if blocked
                    else None
                ),
                cost_usd=cost,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
            )

            self.spans.append(span)
            self._send_to_collector(span)

            if blocked:
                raise SecurityException(f"Output blocked: {span.block_reason}")

            self.total_spent += cost
            return result

        return wrapper

    # ==========================================================
    # GARDE OUTILS
    # ==========================================================

    @staticmethod
    def _bind_tool_params(
        func: Callable,
        args: tuple,
        kwargs: dict[str, Any],
    ) -> dict[str, Any]:
        """Associe les arguments positionnels aux noms de paramètres."""
        if not args:
            return dict(kwargs)

        signature = inspect.signature(func)
        bound = signature.bind(*args, **kwargs)
        params: dict[str, Any] = {}

        for name, value in bound.arguments.items():
            kind = signature.parameters[name].kind

            if kind is inspect.Parameter.VAR_KEYWORD:
                params.update(value)

            elif kind in (
                inspect.Parameter.VAR_POSITIONAL,
                inspect.Parameter.POSITIONAL_ONLY,
            ):
                raise TypeError(
                    f"{getattr(func, '__name__', 'tool')}(): "
                    f"the parameter '{name}' cannot be passed by name; "
                    "guarded tools need regular named parameters"
                )

            else:
                params[name] = value

        return params

    def guard_tool_call(
        self,
        tool_name: str | None = None,
        params: dict[str, Any] | None = None,
        func: Callable | None = None,
    ):
        if callable(tool_name):
            actual_func = tool_name
            actual_tool_name = actual_func.__name__

            @wraps(actual_func)
            def wrapper(*args, **kwargs):
                bound_params = self._bind_tool_params(
                    actual_func,
                    args,
                    kwargs,
                )

                return self._execute_guarded_tool(
                    actual_tool_name,
                    bound_params,
                    actual_func,
                )

            return wrapper

        if params is None and func is None and isinstance(tool_name, str):

            def decorator(wrapped: Callable):
                @wraps(wrapped)
                def wrapper(*args, **kwargs):
                    bound_params = self._bind_tool_params(
                        wrapped,
                        args,
                        kwargs,
                    )

                    return self._execute_guarded_tool(
                        tool_name,
                        bound_params,
                        wrapped,
                    )

                return wrapper

            return decorator

        if func is not None and isinstance(tool_name, str):
            return self._execute_guarded_tool(
                tool_name,
                params or {},
                func,
            )

        raise TypeError("Usage invalide de guard_tool_call.")

    @staticmethod
    def _tag_span(
        span: GuardSpan,
        taint_level: str | None,
        decision: RuntimeRiskDecision,
    ) -> None:
        span.taint_level = taint_level
        span.risk_score = decision.risk_score

    def delegate_agent(
        self,
        child_agent_id: str,
        scopes: list[str],
        ttl_seconds: int = 900,
    ) -> dict[str, Any]:
        """Issue a least-privilege delegation and return the child's bootstrap environment."""
        if not self.api_key:
            raise SecurityException(
                "AgentGuard DENY: an authenticated agent API key is required to delegate"
            )
        if not isinstance(child_agent_id, str) or not child_agent_id.strip():
            raise ValueError("child_agent_id is required")
        if not isinstance(scopes, list) or not scopes:
            raise ValueError("At least one delegated scope is required")
        body: dict[str, Any] = {
            "child_agent_id": child_agent_id.strip(),
            "scopes": scopes,
            "ttl_seconds": ttl_seconds,
        }
        if self.delegation_token:
            if not self.delegation_id:
                raise SecurityException(
                    "AgentGuard DENY: AGENTGUARD_DELEGATION_ID is required for nested delegation"
                )
            body["parent_delegation_id"] = self.delegation_id
        try:
            response = requests.post(
                f"{self.collector_url}/api/governance/delegations",
                headers=self._headers(),
                json=body,
                timeout=self.collector_timeout,
            )
            if response.status_code != 201:
                raise SecurityException(
                    "AgentGuard DENY: collector refused delegated authority"
                )
            payload = response.json()
            delegation = payload["delegation"]
            token = payload["delegation_token"]
            return {
                "delegation": delegation,
                "delegation_token": token,
                "child_environment": {
                    "AGENTGUARD_AGENT_ID": child_agent_id.strip(),
                    "AGENTGUARD_DELEGATION_TOKEN": token,
                    "AGENTGUARD_DELEGATION_ID": delegation["delegation_id"],
                },
            }
        except SecurityException:
            raise
        except Exception as exc:
            raise SecurityException(
                "AgentGuard DENY: delegated authority could not be issued"
            ) from exc

    def _verify_delegated_scope(self, tool_name: str) -> None:
        """Verify a child agent's signed, revocable authority before tool execution."""
        if not self.api_key:
            if self.delegation_token:
                raise SecurityException(
                    "AgentGuard DENY: delegation requires an authenticated agent API key"
                )
            return
        if not self.delegation_token:
            from .identity import parse_agent_api_key

            # Legacy organization keys do not cryptographically identify an
            # agent and therefore cannot participate in scoped delegation.
            if not parse_agent_api_key(self.api_key):
                return
        if not self.delegation_token and os.getenv(
            "AGENTGUARD_DELEGATION_ENFORCEMENT", "true"
        ).strip().lower() in {"0", "false", "no", "off"}:
            return
        scope = "tool." + str(tool_name).strip()
        body = {"scope": scope}
        if self.delegation_token:
            body["delegation_token"] = self.delegation_token
        try:
            response = requests.post(
                f"{self.collector_url}/api/governance/delegations/verify",
                headers={"X-API-Key": self.api_key},
                json=body,
                timeout=self.collector_timeout,
            )
            if response.status_code != 200 or not response.json().get("authorized"):
                raise SecurityException(
                    f"AgentGuard DENY: delegated authority does not permit {scope}"
                )
        except SecurityException:
            raise
        except Exception as exc:
            raise SecurityException(
                "AgentGuard DENY: delegated authority could not be verified; refusing execution"
            ) from exc

    def _execute_guarded_tool(
        self,
        tool_name: str,
        params: dict[str, Any],
        func: Callable,
    ):
        self._ensure_connected()
        self._refresh_runtime_mode()
        self._verify_delegated_scope(tool_name)

        span_id = uuid7()
        start = time.time()
        budget_remaining = max(
            0.0,
            self.max_budget - self.total_spent,
        )

        check = self.policy_engine.check_tool_policy(
            tool_name,
            params,
            budget_remaining,
            agent_id=self.agent_id,
        )

        # 1. Évaluation du taint.
        taint_level = None

        if self._taint_enabled:
            taint_label = self._flow.level_in(params)

            if taint_label is not None:
                taint_level = taint_label.level.name

        # 2. Évaluation du risque runtime.
        if self._runtime_enabled:
            traj_score, traj_reasons, traj_meta = self._trajectory.analyze(
                self.agent_id,
                tool_name,
                params,
                taint_level=taint_level,
            )

            runtime_decision = self._runtime_risk.evaluate(
                tool_name,
                params,
                traj_score,
                traj_reasons,
                traj_meta,
                taint_level=taint_level,
            )

        else:
            runtime_decision = RuntimeRiskDecision(
                "ALLOW",
                0.0,
                RiskLevel.LOW,
            )

        runtime_check = SecurityCheck(
            "runtime_risk",
            runtime_decision.allowed,
            runtime_decision.risk_level,
            "; ".join(runtime_decision.reasons[:5]),
        )

        def record_block(reason: str, message: str) -> None:
            span = GuardSpan(
                span_id,
                self.trace_id,
                "tool_call",
                start,
                (time.time() - start) * 1000,
                {
                    "tool": tool_name,
                    "params": params,
                },
                {
                    "blocked": True,
                    "reason": reason,
                },
                [check, runtime_check],
                True,
                message,
            )

            self._tag_span(span, taint_level, runtime_decision)
            self.spans.append(span)
            self._send_to_collector(span)
            self._record_trajectory_tool(
                tool_name,
                runtime_decision,
            )

        # 3. Décision serveur : elle n'est jamais contournée
        # par le Shadow Mode.
        signed_decision = None
        signed_action = None

        if self._verifier:
            signed_decision = self._request_signed_decision(
                tool_name,
                params,
            )

            if signed_decision is None:
                record_block(
                    "signed_decision_unavailable",
                    "[SECURITY] Signed server decision unavailable",
                )

                raise SecurityException(
                    "AgentGuard DENY: server security decision unavailable"
                )

            signed_action = str(signed_decision.get("action", "DENY")).upper()

            if signed_action == "DENY":
                reason = signed_decision.get(
                    "reason",
                    "policy violation",
                )

                record_block(
                    "signed_deny",
                    f"[SECURITY] Signed DENY: {reason}",
                )

                raise SecurityException(f"AgentGuard DENY: {reason}")

            if signed_action not in (
                "ALLOW",
                "REQUIRE_APPROVAL",
            ):
                record_block(
                    "invalid_signed_decision",
                    "[SECURITY] Invalid signed server decision",
                )

                raise SecurityException("AgentGuard DENY: invalid server decision")

        # 4. Toutes les primitives convergent vers le même évaluateur.
        policy_decision = self.security_engine.decide_tool(
            policy_check=check,
            runtime_decision=runtime_decision,
            signed_action=signed_action,
            shadow_mode=self.shadow_mode,
            block_on_high=self.block_on_high,
        )
        requires_approval = policy_decision.requires_approval
        shadow_observation = policy_decision.shadow_observation
        if (
            shadow_observation is not None
            and shadow_observation.get("would_have_action") == "DENY"
        ):
            # Keep legacy span vocabulary stable; the engine itself uses DENY.
            shadow_observation["would_have_action"] = "BLOCK"

        if shadow_observation is not None:
            logger.warning(
                "agentguard_shadow_decision",
                agent_id=self.agent_id,
                tool_name=tool_name,
                **shadow_observation,
            )

        # 5. Application du résultat canonique, hors mode shadow.
        if policy_decision.action == "DENY":
            reason = policy_decision.reason or "security policy denied the action"
            record_block(
                f"{policy_decision.source}_deny",
                f"[{policy_decision.source.upper()} DENY] {reason}",
            )
            raise SecurityException(f"AgentGuard DENY: {reason}")

        # 8. Approbation humaine.
        # Une exigence d'approbation reste obligatoire,
        # y compris en Shadow Mode.
        if requires_approval:
            approval_id = self.approval_id_for(tool_name, params)

            now = time.time()
            cache_ttl = max(
                1.0,
                float(
                    os.getenv(
                        "AGENTGUARD_APPROVAL_CACHE_TTL",
                        "30",
                    )
                ),
            )

            # Une approbation est à USAGE UNIQUE : pas de réutilisation par défaut.
            # AGENTGUARD_APPROVAL_REUSE_TTL=<secondes> réactive l'ancienne fenêtre
            # de réutilisation (déconseillé : elle permet de rejouer une approbation).
            try:
                reuse_ttl = max(
                    0.0, float(os.getenv("AGENTGUARD_APPROVAL_REUSE_TTL", "0"))
                )
            except ValueError:
                reuse_ttl = 0.0

            cached_ts = self._approved_cache.get(approval_id) if reuse_ttl > 0 else None

            if cached_ts is not None and (now - cached_ts) > reuse_ttl:
                self._approved_cache.pop(approval_id, None)
                cached_ts = None

            approved = cached_ts is not None

            if not approved:
                try:
                    response = requests.get(
                        f"{self.collector_url}/api/approvals/{approval_id}",
                        headers=self._headers(),
                        timeout=min(
                            3.0,
                            self.collector_timeout,
                        ),
                    )

                    if response.status_code == 200:
                        approval_data = response.json()
                        status = approval_data.get("status")

                        if status == "rejected":
                            raise ApprovalRejectedException(
                                "Action rejetée par l'administrateur.",
                                approval_id=approval_id,
                                resolved_by=approval_data.get("resolved_by"),
                            )

                        if status == "approved":
                            ts = self._approval_timestamp(approval_data)

                            if (
                                ts is not None
                                and (now - ts) <= cache_ttl
                                and not approval_data.get("consumed")
                            ):
                                approved = True

                except ApprovalRejectedException:
                    raise

                except Exception as exc:
                    logger.warning(
                        "approval_lookup_failed",
                        error=str(exc),
                    )

            if not approved:
                try:
                    response = requests.post(
                        f"{self.collector_url}/api/approvals",
                        json={
                            "approval_id": approval_id,
                            "agent_id": self.agent_id,
                            "tool_name": tool_name,
                            "params": params,
                            "reason": (
                                getattr(check, "details", "")
                                or "; ".join(
                                    getattr(
                                        runtime_decision,
                                        "reasons",
                                        [],
                                    )[:5]
                                )
                            ),
                        },
                        headers=self._headers(),
                        timeout=self.collector_timeout,
                    )

                    response.raise_for_status()

                except Exception as exc:
                    record_block(
                        "approval_request_failed",
                        "[SECURITY] Could not create approval request",
                    )

                    raise SecurityException(
                        "AgentGuard DENY: approval service unavailable"
                    ) from exc

                if self.notification_webhook:
                    try:
                        requests.post(
                            self.notification_webhook,
                            json={
                                "event": "approval_required",
                                "approval_id": approval_id,
                                "tool": tool_name,
                                "agent": self.agent_id,
                            },
                            timeout=2,
                        )

                    except Exception as exc:
                        logger.debug(
                            "approval_webhook_failed",
                            error=str(exc),
                        )

                if not self.wait_for_approval:
                    raise ApprovalRequiredException(
                        f"Approbation requise pour '{tool_name}'. (ID: {approval_id})",
                        approval_id=approval_id,
                        details=check.metadata,
                        timed_out=False,
                    )

                wait_started = time.time()
                elapsed = 0.0
                poll_interval = max(
                    0.25,
                    self.approval_poll_interval,
                )

                while elapsed < self.approval_timeout:
                    sleep_for = min(
                        poll_interval,
                        self.approval_timeout - elapsed,
                    )

                    time.sleep(sleep_for)
                    elapsed += sleep_for

                    try:
                        response = requests.get(
                            f"{self.collector_url}/api/approvals/{approval_id}",
                            headers=self._headers(),
                            timeout=min(
                                3.0,
                                self.collector_timeout,
                            ),
                        )

                        if response.status_code != 200:
                            continue

                        approval_data = response.json()
                        status = approval_data.get("status")

                        if status == "approved":
                            ts = self._approval_timestamp(approval_data)

                            if ts is not None and ts < wait_started - cache_ttl:
                                continue

                            if approval_data.get("consumed"):
                                continue  # déjà utilisée : on attend une nouvelle décision

                            approved = True
                            if reuse_ttl > 0:
                                self._approved_cache[approval_id] = time.time()
                            break

                        if status == "rejected":
                            raise ApprovalRejectedException(
                                "Action rejetée par l'administrateur.",
                                approval_id=approval_id,
                                resolved_by=approval_data.get("resolved_by"),
                            )

                    except ApprovalRejectedException:
                        raise

                    except Exception as exc:
                        logger.debug(
                            "approval_poll_failed",
                            error=str(exc),
                        )

                if not approved:
                    raise ApprovalRequiredException(
                        f"Approbation absente ou expirée après "
                        f"{self.approval_timeout}s. "
                        f"(ID: {approval_id})",
                        approval_id=approval_id,
                        details=check.metadata,
                        timed_out=True,
                    )

        # Approbation à usage unique : la consommer (atomique, côté serveur) juste
        # avant l'exécution. Échec = déjà utilisée ou ne correspond pas à l'action.
        if requires_approval and not (
            reuse_ttl > 0 and self._approved_cache.get(approval_id) is not None
        ):
            self._consume_approval(approval_id, tool_name, params)

        # Canonical pre-execution event. Strict deployments can require persistence.
        self._emit_agent_event(
            "tool.pre",
            tool_name=tool_name,
            arguments=params,
            metadata={
                "decision": policy_decision.action,
                "decision_source": policy_decision.source,
                "risk_score": runtime_decision.risk_score,
                "taint_level": taint_level,
            },
            fail_closed=os.getenv("AGENTGUARD_EVENTS_FAIL_CLOSED", "false").lower()
            == "true",
        )

        # 9. Exécuter l'outil après les contrôles applicables.
        try:
            result = func(**params)

        except Exception as exc:
            output_data = {
                "error": str(exc)[:1000],
            }

            if shadow_observation is not None:
                output_data["cerbere_shadow"] = shadow_observation

            span = GuardSpan(
                span_id,
                self.trace_id,
                "tool_call",
                start,
                (time.time() - start) * 1000,
                {
                    "tool": tool_name,
                    "params": params,
                },
                output_data,
                [check, runtime_check],
            )

            self._tag_span(
                span,
                taint_level,
                runtime_decision,
            )

            self.spans.append(span)
            self._send_to_collector(span)
            self._record_trajectory_tool(
                tool_name,
                runtime_decision,
            )

            raise

        self._emit_agent_event(
            "tool.result",
            tool_name=tool_name,
            arguments={},
            result={
                "sha256": hashlib.sha256(str(result).encode("utf-8")).hexdigest(),
                "length": len(str(result)),
                "type": type(result).__name__,
            },
            metadata={"status": "completed"},
        )

        # 10. Inspect the result before returning it to the agent context.
        inspection = self.security_engine.inspect_tool_result(result)
        if not inspection.safe:
            finding_names = sorted({item.category for item in inspection.findings})
            inspection_check = SecurityCheck(
                "post_tool_inspection",
                False,
                RiskLevel.CRITICAL,
                "; ".join(finding_names) or "Unsafe tool result",
            )
            span = GuardSpan(
                span_id,
                self.trace_id,
                "tool_call",
                start,
                (time.time() - start) * 1000,
                {"tool": tool_name, "params": params},
                {
                    "blocked": True,
                    "reason": "post_tool_prompt_injection",
                    "findings": finding_names,
                    "result": inspection.redacted_text[:500],
                },
                [check, runtime_check, inspection_check],
                True,
                "Post-tool inspection blocked untrusted instructions",
            )
            self._tag_span(span, taint_level, runtime_decision)
            self.spans.append(span)
            self._send_to_collector(span)
            self._record_trajectory_tool(tool_name, runtime_decision)
            raise SecurityException(
                "AgentGuard BLOCK: prompt injection detected in tool result"
            )

        # 11. Track the result for subsequent calls.
        if self._taint_enabled:
            source_level = (
                TaintLevel.UNTRUSTED if _is_untrusted_source(tool_name) else None
            )

            self._flow.track(
                result,
                source=f"tool:{tool_name}",
                level=source_level,
            )

        output_data = {
            "result": str(result)[:500],
        }

        if shadow_observation is not None:
            output_data["cerbere_shadow"] = shadow_observation

        span = GuardSpan(
            span_id,
            self.trace_id,
            "tool_call",
            start,
            (time.time() - start) * 1000,
            {
                "tool": tool_name,
                "params": params,
            },
            output_data,
            [check, runtime_check],
        )

        self._tag_span(
            span,
            taint_level,
            runtime_decision,
        )

        self.spans.append(span)
        self._send_to_collector(span)
        self._record_trajectory_tool(
            tool_name,
            runtime_decision,
        )

        return result

    # ==========================================================
    # RAPPORT
    # ==========================================================

    def get_report(self) -> dict[str, Any]:
        shadow_observations = sum(
            1
            for span in self.spans
            if isinstance(span.output_data, dict)
            and "cerbere_shadow" in span.output_data
        )

        return {
            "trace_id": self.trace_id,
            "total_spans": len(self.spans),
            "blocked_operations": sum(1 for span in self.spans if span.blocked),
            "total_cost_usd": round(
                self.total_spent,
                6,
            ),
            "runtime_risk_enabled": self._runtime_enabled,
            "shadow_mode": self.shadow_mode,
            "shadow_observations": shadow_observations,
            "masking": self._masker.mode,
            "incident_capture_active": (
                self._vault is not None and not self._vault.expired
            ),
        }

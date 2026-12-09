"""
AgentGuard Immutable Audit Log
Log append-only cryptographiquement chaîné pour soutenir la production de preuves d’audit SOC 2 Type II.

Architecture :
  - Chaque entrée contient le hash SHA256 de l'entrée précédente
  - Checkpoints signés Ed25519 : la signature couvre le VRAI état de la
    chaîne (head_hash + compte d'entrées), pas un message cosmétique.
  - Le déclenchement des checkpoints repose sur le compte PERSISTÉ
    (DB/fichier), pas sur un compteur RAM perdu au redémarrage.
  - Ancre externe anti-truncation : publish_anchor() journalise le
    head_hash dans un système append-only indépendant.
  - Détection instantanée de toute modification
  - Stockage Postgres (primary) + JSON Lines (backup)

Garanties :
  - Append-only (pas de UPDATE/DELETE)
  - Integrity : toute modification casse la chaîne
  - Non-repudiation : signatures cryptographiques vérifiées
  - Verifiable : rejouer la chaîne = preuve d'intégrité
"""

import contextlib
import hashlib
import json
import logging
import os
import tempfile
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from agentguard.ids import uuid7

try:
    import psycopg
    import psycopg.rows
    import psycopg.sql

    PSYCOPG_AVAILABLE = True
except ImportError:
    PSYCOPG_AVAILABLE = False

logger = logging.getLogger("agentguard.audit")


class AuditPersistenceError(RuntimeError):
    """Un événement d'audit n'a pu être enregistré de manière cohérente."""


class AuditCheckpointError(RuntimeError):
    """A required audit checkpoint could not be signed; the event is not written."""


class AuditEventType(str, Enum):
    """Types d'événements auditables."""

    # Sécurité
    PROMPT_BLOCKED = "prompt_blocked"
    TOOL_BLOCKED = "tool_blocked"
    TAINT_VIOLATION = "taint_violation"
    BUDGET_EXCEEDED = "budget_exceeded"
    SIGNED_DENY = "signed_deny"
    PII_DETECTED = "pii_detected"
    INJECTION_DETECTED = "injection_detected"

    # Accès
    LOGIN_SUCCESS = "login_success"
    LOGIN_FAILED = "login_failed"
    API_KEY_CREATED = "api_key_created"
    API_KEY_REVOKED = "api_key_revoked"

    # Décisions humaines (HITL) et contrôle des agents
    APPROVAL_GRANTED = "approval_granted"
    APPROVAL_REJECTED = "approval_rejected"
    AGENT_DISCONNECTED = "agent_disconnected"
    AGENT_RECONNECTED = "agent_reconnected"

    # Capture d'incident (preuves scellées)
    INCIDENT_OPENED = "incident_opened"
    INCIDENT_CLOSED = "incident_closed"
    INCIDENT_REVEALED = "incident_revealed"
    INCIDENT_REVEAL_DENIED = "incident_reveal_denied"

    # Système
    POLICY_LOADED = "policy_loaded"
    POLICY_CHANGED = "policy_changed"
    CONFIG_CHANGED = "config_changed"

    # Ancrage de la hash-chain
    AUDIT_CHECKPOINT = "audit_checkpoint"

    # Preuves de conformité : générer un rapport est lui-même auditable
    COMPLIANCE_REPORT_GENERATED = "compliance_report_generated"

    # Opérations
    LLM_CALL = "llm_call"
    TOOL_CALL = "tool_call"
    SPAN_INGESTED = "span_ingested"


@dataclass
class AuditEntry:
    """Une entrée dans l'audit log."""

    event_id: str
    timestamp: float
    event_type: str
    org_id: str
    actor: str  # user_id, agent_id, ou "system"
    resource: str  # ex: "span:abc123", "policy:finance"
    action: str  # ex: "blocked", "allowed", "created"
    details: dict[str, Any]
    risk_level: str = "info"  # info, warning, critical
    prev_hash: str = ""
    entry_hash: str = ""
    signature: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def canonical_json(self, include_hash: bool = False) -> str:
        """JSON canonique pour calcul de hash (stable, trié)."""
        data = {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "org_id": self.org_id,
            "actor": self.actor,
            "resource": self.resource,
            "action": self.action,
            "details": self.details,
            "risk_level": self.risk_level,
            "prev_hash": self.prev_hash,
        }
        if include_hash and self.entry_hash:
            data["entry_hash"] = self.entry_hash
        return json.dumps(data, sort_keys=True, separators=(",", ":"))

    def compute_hash(self) -> str:
        """Calcule le hash SHA256 de l'entrée."""
        return hashlib.sha256(self.canonical_json().encode()).hexdigest()


class ImmutableAuditLog:
    """
    Audit log append-only avec chaînage cryptographique.

    Usage :
        log = ImmutableAuditLog(database_url="postgresql://...", signing_key=...)
        log.log_event(
            event_type=AuditEventType.PROMPT_BLOCKED,
            org_id="org1",
            actor="agent_xyz",
            resource="span:abc123",
            action="blocked",
            details={"reason": "injection detected", "score": 0.95},
            risk_level="critical",
        )

        # Vérification d'intégrité (chaîne + signatures)
        is_valid, report = log.verify_chain()
    """

    # Signe toutes les N entrées persistées (0 = jamais)
    DEFAULT_SIGN_EVERY = 100
    # Limite de taille par entrée (protection anti-DoS)
    MAX_DETAILS_SIZE = 10_000  # caractères
    # Nom de table unifié
    _TABLE = "audit_log"

    def __init__(
        self,
        database_url: str | None = None,
        backup_file: str | None = None,
        signing_key_pem: str | None = None,
        sign_every: int = DEFAULT_SIGN_EVERY,
        verifying_key_pem: str | None = None,
    ):
        self.database_url = database_url
        # Use secure temp file if no backup_file provided and no env var
        if backup_file:
            self.backup_file = backup_file
        else:
            env_backup = os.getenv("AGENTGUARD_AUDIT_BACKUP")
            if env_backup:
                self.backup_file = env_backup
            else:
                # Create secure temp file in system temp directory
                backup_dir = tempfile.gettempdir()
                self.backup_file = os.path.join(backup_dir, "agentguard_audit.jsonl")
                # Ensure temp directory exists with secure permissions
                os.makedirs(backup_dir, mode=0o700, exist_ok=True)
        self.sign_every = sign_every
        self._write_lock = __import__("threading").RLock()

        # État de santé de la persistance
        self.degraded = False
        self.persist_failures = 0
        self.checkpoint_failures = 0
        self.last_error: str | None = None
        mode = os.getenv("AGENTGUARD_AUDIT_ON_FAILURE", "degrade").lower()
        self.on_failure = mode if mode in ("degrade", "block") else "block"

        # Signer (côté collector : clé privée)
        self._signer = None
        if signing_key_pem:
            try:
                from agentguard.signing import DecisionSigner

                self._signer = DecisionSigner(signing_key_pem)
            except Exception as e:
                logger.warning("AuditLog signing unavailable: %s", e)

        # Vérificateur (clé publique)
        self._verifier = None
        verify_pem = verifying_key_pem or os.getenv("AGENTGUARD_SIGNING_PUBLIC_KEY")
        if verify_pem:
            try:
                from agentguard.signing import DecisionVerifier

                self._verifier = DecisionVerifier(verify_pem)
            except Exception as e:
                logger.warning("AuditLog verification unavailable: %s", e)
        elif self._signer is not None:
            try:
                from agentguard.signing import DecisionVerifier

                self._verifier = DecisionVerifier(self._signer.public_key_pem())
            except Exception as e:
                logger.warning("AuditLog self-verification unavailable: %s", e)

        # Initialise le stockage
        self._init_storage()

    def _init_storage(self):
        """Initialise la table Postgres et/ou le fichier backup."""
        if self.database_url:
            if not PSYCOPG_AVAILABLE:
                raise AuditPersistenceError(
                    "PostgreSQL is configured but psycopg is not installed"
                )
            try:
                conn = psycopg.connect(self.database_url)
                conn.autocommit = True
                with conn.cursor() as cur:
                    # Use SQL composition for safe table name usage
                    table_identifier = psycopg.sql.Identifier(self._TABLE)

                    cur.execute(
                        psycopg.sql.SQL("""
                        CREATE TABLE IF NOT EXISTS {table} (
                            event_id TEXT PRIMARY KEY,
                            seq_no BIGSERIAL UNIQUE,
                            timestamp DOUBLE PRECISION NOT NULL,
                            event_type TEXT NOT NULL,
                            org_id TEXT NOT NULL,
                            actor TEXT NOT NULL,
                            resource TEXT NOT NULL,
                            action TEXT NOT NULL,
                            details JSONB,
                            risk_level TEXT DEFAULT 'info',
                            prev_hash TEXT NOT NULL,
                            entry_hash TEXT NOT NULL,
                            signature TEXT,
                            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                        )
                    """).format(table=table_identifier)
                    )

                    cur.execute(
                        psycopg.sql.SQL("""
                        CREATE INDEX IF NOT EXISTS idx_audit_seq
                        ON {table}(seq_no)
                    """).format(table=table_identifier)
                    )

                    cur.execute(
                        psycopg.sql.SQL("""
                        CREATE INDEX IF NOT EXISTS idx_audit_org_time
                        ON {table}(org_id, timestamp DESC)
                    """).format(table=table_identifier)
                    )

                    cur.execute(
                        psycopg.sql.SQL("""
                        CREATE INDEX IF NOT EXISTS idx_audit_type
                        ON {table}(event_type, timestamp DESC)
                    """).format(table=table_identifier)
                    )
                logger.info("AuditLog Postgres storage initialized")
            except Exception as e:
                raise AuditPersistenceError(
                    "PostgreSQL audit storage initialization failed; refusing "
                    "to fall back to a process-local file"
                ) from e
            finally:
                if "conn" in locals() and conn is not None:
                    conn.close()

        # Backup file (toujours actif en parallèle)
        backup_dir = os.path.dirname(self.backup_file)
        if backup_dir and not os.path.exists(backup_dir):
            os.makedirs(backup_dir, mode=0o700, exist_ok=True)

    @contextlib.contextmanager
    def _cross_process_writer_lock(self):
        """Serialize chain-head read, signing and persistence across processes.

        PostgreSQL deployments use a session advisory lock shared by every
        collector replica. File-only deployments use an OS file lock in a
        deterministic temp directory, so independent processes on one host
        cannot fork the JSONL chain.
        """
        if self.database_url and PSYCOPG_AVAILABLE:
            conn = None
            try:
                conn = psycopg.connect(self.database_url)
                with conn.cursor() as cur:
                    cur.execute("SELECT pg_advisory_lock(%s, %s)", (1128616514, 1))
            except Exception as exc:
                if conn is not None:
                    conn.close()
                self.degraded = True
                self.persist_failures += 1
                self.last_error = "writer_lock_failed"
                raise AuditPersistenceError(
                    "could not acquire the distributed audit writer lock"
                ) from exc

            try:
                yield
            finally:
                try:
                    with conn.cursor() as cur:
                        cur.execute(
                            "SELECT pg_advisory_unlock(%s, %s)",
                            (1128616514, 1),
                        )
                except Exception:
                    # Closing the session also releases a session-level lock.
                    logger.exception("Audit writer advisory lock release failed")
                finally:
                    conn.close()
            return

        lock_dir = os.path.join(tempfile.gettempdir(), "cerbere-audit-locks")
        os.makedirs(lock_dir, mode=0o700, exist_ok=True)
        lock_name = (
            hashlib.sha256(
                os.path.abspath(self.backup_file).encode("utf-8")
            ).hexdigest()
            + ".lock"
        )
        lock_path = os.path.join(lock_dir, lock_name)
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        locked = False
        try:
            if os.name == "nt":
                import msvcrt

                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX)
            locked = True
            yield
        finally:
            try:
                if locked:
                    if os.name == "nt":
                        import msvcrt

                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _get_last_hash(self) -> str:
        """Récupère le hash de la dernière entrée (pour chaînage)."""
        if self.database_url and PSYCOPG_AVAILABLE:
            try:
                conn = psycopg.connect(self.database_url)
                with conn.cursor() as cur:
                    table_identifier = psycopg.sql.Identifier(self._TABLE)
                    cur.execute(
                        psycopg.sql.SQL(
                            "SELECT entry_hash FROM {table} ORDER BY seq_no DESC LIMIT 1"
                        ).format(table=table_identifier)
                    )
                    row = cur.fetchone()
                conn.close()
                return row[0] if row else "GENESIS"

            except Exception as e:
                if self.database_url:
                    self.degraded = True
                    self.last_error = "postgres_head_read_failed"
                    raise AuditPersistenceError(
                        "could not read the PostgreSQL audit head"
                    ) from e
                logger.debug("AuditLog _get_last_hash DB failed: %s", e)

        # Fallback fichier
        if os.path.exists(self.backup_file):
            try:
                with open(self.backup_file, "r") as f:
                    lines = f.readlines()
                    if lines:
                        last = json.loads(lines[-1])
                        return last.get("entry_hash", "GENESIS")
            except Exception as e:
                logger.debug("AuditLog _get_last_hash file fallback failed: %s", e)

        return "GENESIS"

    def _get_entry_count(self) -> int:
        """
        Compte d'entrées PERSISTÉ (DB d'abord, fichier ensuite).
        Jamais un compteur RAM : il serait perdu au redémarrage.
        """
        if self.database_url and PSYCOPG_AVAILABLE:
            try:
                conn = psycopg.connect(self.database_url)
                with conn.cursor() as cur:
                    table_identifier = psycopg.sql.Identifier(self._TABLE)
                    cur.execute(
                        psycopg.sql.SQL("SELECT COUNT(*) FROM {table}").format(
                            table=table_identifier
                        )
                    )
                    n = cur.fetchone()[0]
                conn.close()
                return n
            except Exception as e:
                if self.database_url:
                    self.degraded = True
                    self.last_error = "postgres_entry_count_failed"
                    raise AuditPersistenceError(
                        "could not count persisted PostgreSQL audit entries"
                    ) from e
                logger.debug("AuditLog _get_entry_count DB failed: %s", e)
        if os.path.exists(self.backup_file):
            try:
                with open(self.backup_file, "r") as f:
                    return sum(1 for line in f if line.strip())
            except Exception as e:
                logger.debug("AuditLog _get_entry_count file fallback failed: %s", e)
        return 0

    def _sign_checkpoint(self, entry: AuditEntry) -> None:
        """
        Signe l'état RÉEL de la chaîne au moment de cette entrée.
        """
        if not self._signer:
            return
        count = self._get_entry_count()
        signed = self._signer.sign_decision(
            {
                "request_id": entry.event_id,
                "action": "audit_checkpoint",
                "policy_name": f"chain:{entry.entry_hash}",
                "policy_version": count,
                "reason": (
                    f"Audit chain checkpoint at {count} entries, "
                    f"head_hash={entry.entry_hash}"
                ),
            },
            ttl=None,
        )
        entry.signature = json.dumps(signed, sort_keys=True)

    def log_event(
        self,
        event_type: AuditEventType,
        org_id: str,
        actor: str,
        resource: str,
        action: str,
        details: dict[str, Any] | None = None,
        risk_level: str = "info",
    ) -> AuditEntry:
        """
        Log un événement de manière immutable.
        Retourne l'entrée créée.
        """
        # Sanitize details (protection taille)
        details = details or {}
        details_str = json.dumps(details)
        if len(details_str) > self.MAX_DETAILS_SIZE:
            details = {
                "_truncated": True,
                "_original_size": len(details_str),
                "_preview": details_str[:500],
            }

        # The process lock protects threads; the backend lock protects replicas.
        with self._write_lock, self._cross_process_writer_lock():
            prev_hash = self._get_last_hash()

            entry = AuditEntry(
                event_id=uuid7(),
                timestamp=time.time(),
                event_type=(
                    event_type.value
                    if isinstance(event_type, AuditEventType)
                    else str(event_type)
                ),
                org_id=str(org_id),
                actor=str(actor),
                resource=str(resource),
                action=str(action),
                details=details,
                risk_level=risk_level,
                prev_hash=prev_hash,
            )

            entry.entry_hash = entry.compute_hash()

            # A scheduled checkpoint is part of the integrity guarantee.
            # Never persist an unsigned event after a signing failure.
            if (
                self._signer
                and self.sign_every > 0
                and self._get_entry_count() % self.sign_every == 0
            ):
                try:
                    self._sign_checkpoint(entry)
                except Exception as exc:
                    self.checkpoint_failures += 1
                    self.degraded = True
                    self.last_error = "checkpoint_signing_failed"
                    logger.error(
                        "AUDIT_DEGRADED: required checkpoint signing failed; "
                        "event %s was not persisted",
                        entry.event_id,
                    )
                    raise AuditCheckpointError(
                        "required audit checkpoint could not be signed"
                    ) from exc

            self._persist(entry)

        return entry

    def _persist(self, entry: AuditEntry):
        """Persiste l'entrée dans Postgres ET backup file."""
        pg_ok = False
        file_ok = False
        # Postgres
        if self.database_url and PSYCOPG_AVAILABLE:
            conn = None
            try:
                conn = psycopg.connect(self.database_url)
                with conn.cursor() as cur:
                    table_identifier = psycopg.sql.Identifier(self._TABLE)
                    cur.execute(
                        psycopg.sql.SQL("""
                        INSERT INTO {table}
                        (event_id, timestamp, event_type, org_id, actor, resource,
                         action, details, risk_level, prev_hash, entry_hash, signature)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """).format(table=table_identifier),
                        (
                            entry.event_id,
                            entry.timestamp,
                            entry.event_type,
                            entry.org_id,
                            entry.actor,
                            entry.resource,
                            entry.action,
                            json.dumps(entry.details),
                            entry.risk_level,
                            entry.prev_hash,
                            entry.entry_hash,
                            entry.signature,
                        ),
                    )
                conn.commit()
                pg_ok = True
            except Exception as e:
                logger.warning("AuditLog Postgres persist failed: %s", e)
            finally:
                if conn is not None:
                    conn.close()

        # PostgreSQL is the canonical shared chain when configured. If its
        # insert fails, do not append a file-only fork that another replica
        # cannot see.
        if self.database_url and PSYCOPG_AVAILABLE and not pg_ok:
            self.persist_failures += 1
            self.degraded = True
            self.last_error = "postgres_persist_failed"
            raise AuditPersistenceError(
                f"audit event {entry.event_id} could not be committed to PostgreSQL"
            )

        # JSONL remains a secondary backup in PostgreSQL mode and the primary
        # store in file-only mode. The writer lock is still held here.
        try:
            with open(self.backup_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry.to_dict()) + "\n")
            file_ok = True
        except Exception as e:
            logger.warning("AuditLog file backup failed: %s", e)

        if pg_ok or file_ok:
            if self.degraded:
                self.degraded = False
                self.last_error = None
                logger.warning("AUDIT_RECOVERED: persistence is working again")
            return

        self.persist_failures += 1
        if not self.degraded:
            self.degraded = True
        logger.error(
            "AUDIT_DEGRADED: event %s (%s) was NOT persisted anywhere "
            "(failures=%d, on_failure=%s)",
            entry.event_id,
            entry.event_type,
            self.persist_failures,
            self.on_failure,
        )
        self.last_error = "all_persistence_targets_failed"
        if self.on_failure == "block":
            raise AuditPersistenceError(
                f"audit event {entry.event_id} could not be persisted"
            )

    def status(self) -> dict:
        """État de santé exposable (health check / métriques)."""
        return {
            "state": "AUDIT_DEGRADED" if self.degraded else "OK",
            "persist_failures": self.persist_failures,
            "on_failure": self.on_failure,
            "checkpoint_failures": self.checkpoint_failures,
            "last_error": self.last_error,
        }

    def verify_chain(self, limit: int | None = None) -> tuple:
        """
        Vérifie l'intégrité de la chaîne : chaînage, hashs et signatures de checkpoints.

        Attention : avec `limit`, seules les `limit` PREMIÈRES entrées (les plus
        anciennes) sont lues. Pour couvrir toute la chaîne, y compris les entrées
        récentes, utiliser `verify_chain_full()`.

        Retourne (is_valid: bool, report: dict)
        """
        return self._verify_iter(iter(self._load_entries(limit=limit)))

    def verify_chain_full(self) -> tuple:
        """Vérifie TOUTE la chaîne, de la première à la dernière entrée, en flux.

        Ne charge pas la table entière en mémoire (curseur côté serveur par lots).
        Si la lecture s'interrompt en cours de route, l'exception est propagée :
        une vérification incomplète n'est jamais présentée comme valide.
        """
        return self._verify_iter(self._stream_entries())

    def _verify_iter(self, entries) -> tuple:
        report = None
        prev_hash = "GENESIS"

        for i, entry in enumerate(entries):
            if report is None:
                report = {
                    "entries_checked": 0,
                    "first_entry": entry.get("event_id"),
                    "last_entry": entry.get("event_id"),
                    "violations": [],
                    "signatures_verified": 0,
                    "signatures_failed": 0,
                }
            report["entries_checked"] += 1
            report["last_entry"] = entry.get("event_id")

            # Ligne illisible dans le fichier de secours : preuve de corruption.
            if "__unreadable__" in entry:
                report["violations"].append(
                    {"type": "unreadable_entry", "line": entry["__unreadable__"]}
                )
                continue

            # Vérifie chaînage
            if entry.get("prev_hash") != prev_hash:
                report["violations"].append(
                    {
                        "type": "chain_break",
                        "event_id": entry["event_id"],
                        "position": i,
                        "expected_prev": prev_hash,
                        "actual_prev": entry.get("prev_hash"),
                    }
                )

            # Vérifie hash
            reconstructed = AuditEntry(
                event_id=entry["event_id"],
                timestamp=entry["timestamp"],
                event_type=entry["event_type"],
                org_id=entry["org_id"],
                actor=entry["actor"],
                resource=entry["resource"],
                action=entry["action"],
                details=entry.get("details", {}),
                risk_level=entry.get("risk_level", "info"),
                prev_hash=entry.get("prev_hash", ""),
            )
            computed = reconstructed.compute_hash()
            if computed != entry.get("entry_hash"):
                report["violations"].append(
                    {
                        "type": "hash_mismatch",
                        "event_id": entry["event_id"],
                        "position": i,
                        "expected": entry.get("entry_hash"),
                        "computed": computed,
                    }
                )

            # Vérifie la signature de checkpoint
            if entry.get("signature") and self._verifier:
                try:
                    signed_payload = json.loads(entry["signature"])
                except Exception as exc:
                    report["signatures_failed"] += 1
                    report["violations"].append(
                        {
                            "type": "checkpoint_malformed",
                            "event_id": entry["event_id"],
                            "error": str(exc),
                        }
                    )
                    prev_hash = entry.get("entry_hash")
                    continue

                try:
                    if self._verifier.verify(signed_payload, check_expiry=False):
                        signed_head = str(
                            signed_payload.get("policy_name", "")
                        ).removeprefix("chain:")
                        if signed_head and signed_head != entry.get("entry_hash"):
                            report["signatures_failed"] += 1
                            report["violations"].append(
                                {
                                    "type": "checkpoint_head_mismatch",
                                    "event_id": entry["event_id"],
                                    "signed_head": signed_head,
                                    "actual_head": entry.get("entry_hash"),
                                }
                            )
                        else:
                            report["signatures_verified"] += 1
                    else:
                        report["signatures_failed"] += 1
                        report["violations"].append(
                            {
                                "type": "invalid_checkpoint_signature",
                                "event_id": entry["event_id"],
                            }
                        )
                except Exception as exc:
                    report["signatures_failed"] += 1
                    report["violations"].append(
                        {
                            "type": "checkpoint_verify_error",
                            "event_id": entry["event_id"],
                            "error": str(exc),
                        }
                    )

            prev_hash = entry.get("entry_hash")

        if report is None:
            return True, {"status": "empty", "entries_checked": 0}

        is_valid = len(report["violations"]) == 0
        report["status"] = "valid" if is_valid else "tampered"

        return is_valid, report

    def publish_anchor(self) -> dict:
        """
        Ancre externe anti-truncation.
        """
        head = self._get_last_hash()
        count = self._get_entry_count()
        anchor = {
            "head_hash": head,
            "entry_count": count,
            "ts": time.time(),
        }
        logger.warning("AUDIT_ANCHOR %s", json.dumps(anchor, sort_keys=True))

        published = ["log"]
        line = json.dumps(anchor, sort_keys=True)

        # Sink fichier
        anchor_file = os.getenv("AGENTGUARD_AUDIT_ANCHOR_FILE")
        if anchor_file:
            try:
                with open(anchor_file, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
                published.append("file")
            except Exception as e:
                logger.error("AUDIT_ANCHOR file sink failed: %s", e)

        # Sink HTTP
        anchor_url = os.getenv("AGENTGUARD_AUDIT_ANCHOR_URL")
        if anchor_url:
            try:
                import requests

                resp = requests.post(anchor_url, json=anchor, timeout=5)
                if 200 <= resp.status_code < 300:
                    published.append("http")
                else:
                    logger.error("AUDIT_ANCHOR http sink returned %s", resp.status_code)
            except Exception as e:
                logger.error("AUDIT_ANCHOR http sink failed: %s", e)

        anchor["published_to"] = published
        anchor["independent"] = len(published) > 1
        if not anchor["independent"]:
            logger.warning(
                "AUDIT_ANCHOR is only written to the application log: configure "
                "AGENTGUARD_AUDIT_ANCHOR_FILE or AGENTGUARD_AUDIT_ANCHOR_URL "
                "for tamper/truncation evidence independent of the database."
            )
        return anchor

    def _load_entries(self, limit: int | None = None) -> list[dict]:
        """Charge les entrées depuis Postgres ou fichier."""
        entries = []

        if self.database_url and PSYCOPG_AVAILABLE:
            try:
                conn = psycopg.connect(self.database_url)
                with conn.cursor(row_factory=psycopg.rows.dict_row) as cur:
                    table_identifier = psycopg.sql.Identifier(self._TABLE)
                    query = psycopg.sql.SQL(
                        "SELECT * FROM {table} ORDER BY seq_no ASC"
                    ).format(table=table_identifier)
                    if limit:
                        query = psycopg.sql.SQL("{query} LIMIT {limit}").format(
                            query=query, limit=psycopg.sql.Literal(int(limit))
                        )
                    cur.execute(query)
                    entries = [dict(row) for row in cur.fetchall()]
                conn.close()
                return entries
            except Exception as e:
                if self.database_url:
                    self.degraded = True
                    self.last_error = "postgres_load_failed"
                    raise AuditPersistenceError(
                        "could not load the canonical PostgreSQL audit chain"
                    ) from e
                logger.warning("AuditLog Postgres load failed: %s", e)

        # Fallback fichier
        if os.path.exists(self.backup_file):
            try:
                with open(self.backup_file, "r") as f:
                    for line in f:
                        line = line.strip()
                        if line:
                            entries.append(json.loads(line))
                            if limit and len(entries) >= limit:
                                break
            except Exception as e:
                logger.warning("AuditLog file load failed: %s", e)

        return entries

    def _stream_entries(self, batch: int = 5000):
        """Parcourt toutes les entrées dans l'ordre de la chaîne, sans tout charger."""
        if self.database_url and PSYCOPG_AVAILABLE:
            yielded = False
            conn = None
            try:
                conn = psycopg.connect(self.database_url)
                table_identifier = psycopg.sql.Identifier(self._TABLE)
                with conn.cursor(
                    name="audit_stream", row_factory=psycopg.rows.dict_row
                ) as cur:
                    cur.itersize = batch
                    cur.execute(
                        psycopg.sql.SQL(
                            "SELECT * FROM {table} ORDER BY seq_no ASC"
                        ).format(table=table_identifier)
                    )
                    for row in cur:
                        yielded = True
                        yield dict(row)
                return
            except Exception as e:
                if yielded:
                    # En cours de route : ne jamais basculer sur le fichier (mélange de sources).
                    raise
                self.degraded = True
                self.last_error = "postgres_stream_failed"
                raise AuditPersistenceError(
                    "could not stream the canonical PostgreSQL audit chain"
                ) from e
            finally:
                if conn is not None:
                    conn.close()

        if os.path.exists(self.backup_file):
            with open(self.backup_file, "r") as f:
                for line_no, line in enumerate(f, start=1):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        yield json.loads(line)
                    except ValueError:
                        yield {"__unreadable__": line_no}

    def chain_summary(self) -> dict[str, Any]:
        """Tête de la chaîne et dernier checkpoint signé (valeurs non sensibles)."""
        summary: dict[str, Any] = {"head_hash": None, "last_checkpoint": None}
        if self.database_url and PSYCOPG_AVAILABLE:
            conn = None
            try:
                conn = psycopg.connect(self.database_url)
                table_identifier = psycopg.sql.Identifier(self._TABLE)
                with conn.cursor() as cur:
                    cur.execute(
                        psycopg.sql.SQL(
                            "SELECT entry_hash FROM {table} ORDER BY seq_no DESC LIMIT 1"
                        ).format(table=table_identifier)
                    )
                    row = cur.fetchone()
                    summary["head_hash"] = row[0] if row else None
                    # Un checkpoint est une entrée ordinaire qui porte une signature.
                    cur.execute(
                        psycopg.sql.SQL(
                            "SELECT timestamp, entry_hash FROM {table} "
                            "WHERE signature IS NOT NULL ORDER BY seq_no DESC LIMIT 1"
                        ).format(table=table_identifier)
                    )
                    row = cur.fetchone()
                    if row:
                        summary["last_checkpoint"] = {
                            "timestamp": row[0],
                            "entry_hash": row[1],
                        }
                return summary
            except Exception as e:
                self.degraded = True
                self.last_error = "postgres_chain_summary_failed"
                raise AuditPersistenceError(
                    "could not read the canonical PostgreSQL audit summary"
                ) from e
            finally:
                if conn is not None:
                    conn.close()
        for entry in self._stream_entries():
            if "__unreadable__" in entry:
                continue
            summary["head_hash"] = entry.get("entry_hash")
            if entry.get("signature"):
                summary["last_checkpoint"] = {
                    "timestamp": entry.get("timestamp"),
                    "entry_hash": entry.get("entry_hash"),
                }
        return summary

    def aggregate_org(
        self,
        org_id: str,
        since: float,
        until: float,
        actor_event_types: list[str] | None = None,
    ) -> dict[str, Any]:
        """Compteurs d'une organisation sur [since, until[ (secondes epoch, UTC).

        Retourne : total, by_type, by_risk, by_type_risk, by_day (jour UTC -> type -> n)
        et by_actor (acteur -> n) limité aux `actor_event_types`. Aucun contenu
        d'événement (`details`) n'est lu.
        """
        actor_types = list(actor_event_types or [])
        result: dict[str, Any] = {
            "total": 0,
            "by_type": {},
            "by_risk": {},
            "by_type_risk": {},
            "by_day": {},
            "by_actor": {},
        }

        def add(event_type, risk, day, actor, n=1):
            risk = risk or "info"
            result["total"] += n
            result["by_type"][event_type] = result["by_type"].get(event_type, 0) + n
            result["by_risk"][risk] = result["by_risk"].get(risk, 0) + n
            per_risk = result["by_type_risk"].setdefault(event_type, {})
            per_risk[risk] = per_risk.get(risk, 0) + n
            per_day = result["by_day"].setdefault(day, {})
            per_day[event_type] = per_day.get(event_type, 0) + n
            if event_type in actor_types and actor:
                result["by_actor"][actor] = result["by_actor"].get(actor, 0) + n

        if self.database_url and PSYCOPG_AVAILABLE:
            conn = None
            try:
                conn = psycopg.connect(self.database_url)
                table_identifier = psycopg.sql.Identifier(self._TABLE)
                with conn.cursor() as cur:
                    cur.execute(
                        psycopg.sql.SQL("""
                        SELECT event_type, COALESCE(risk_level, 'info'),
                               to_char(to_timestamp(timestamp) AT TIME ZONE 'UTC', 'YYYY-MM-DD'),
                               COUNT(*)
                        FROM {table}
                        WHERE org_id = %s AND timestamp >= %s AND timestamp < %s
                        GROUP BY 1, 2, 3
                        """).format(table=table_identifier),
                        (org_id, since, until),
                    )
                    for event_type, risk, day, n in cur.fetchall():
                        add(event_type, risk, day, None, n)
                    if actor_types:
                        cur.execute(
                            psycopg.sql.SQL("""
                            SELECT actor, COUNT(*) FROM {table}
                            WHERE org_id = %s AND timestamp >= %s AND timestamp < %s
                              AND event_type = ANY(%s)
                            GROUP BY actor
                            """).format(table=table_identifier),
                            (org_id, since, until, actor_types),
                        )
                        for actor, n in cur.fetchall():
                            result["by_actor"][actor] = n
                return result
            except Exception as e:
                self.degraded = True
                self.last_error = "postgres_aggregate_failed"
                raise AuditPersistenceError(
                    "could not aggregate the canonical PostgreSQL audit chain"
                ) from e
            finally:
                if conn is not None:
                    conn.close()

        for entry in self._stream_entries():
            if entry.get("org_id") != org_id or "__unreadable__" in entry:
                continue
            ts = entry.get("timestamp") or 0
            if not (since <= ts < until):
                continue
            day = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")
            add(
                entry.get("event_type", "unknown"),
                entry.get("risk_level"),
                day,
                entry.get("actor"),
            )
        return result

    def get_stats(self) -> dict[str, Any]:
        """Statistiques de l'audit log."""
        stats = {
            "total_entries": 0,
            "by_event_type": {},
            "by_risk_level": {},
            "oldest_entry": None,
            "newest_entry": None,
            "chain_intact": None,
        }

        if self.database_url and PSYCOPG_AVAILABLE:
            try:
                conn = psycopg.connect(self.database_url)
                with conn.cursor() as cur:
                    table_identifier = psycopg.sql.Identifier(self._TABLE)

                    cur.execute(
                        psycopg.sql.SQL("SELECT COUNT(*) FROM {table}").format(
                            table=table_identifier
                        )
                    )
                    stats["total_entries"] = cur.fetchone()[0]

                    cur.execute(
                        psycopg.sql.SQL("""
                        SELECT event_type, COUNT(*)
                        FROM {table} GROUP BY event_type
                    """).format(table=table_identifier)
                    )
                    stats["by_event_type"] = dict(cur.fetchall())

                    cur.execute(
                        psycopg.sql.SQL("""
                        SELECT risk_level, COUNT(*)
                        FROM {table} GROUP BY risk_level
                    """).format(table=table_identifier)
                    )
                    stats["by_risk_level"] = dict(cur.fetchall())

                    cur.execute(
                        psycopg.sql.SQL("""
                        SELECT MIN(timestamp), MAX(timestamp) FROM {table}
                    """).format(table=table_identifier)
                    )
                    row = cur.fetchone()
                    if row and row[0]:
                        stats["oldest_entry"] = datetime.fromtimestamp(
                            row[0]
                        ).isoformat()
                        stats["newest_entry"] = datetime.fromtimestamp(
                            row[1]
                        ).isoformat()
                conn.close()
            except Exception as e:
                self.degraded = True
                self.last_error = "postgres_stats_failed"
                stats["storage_error"] = "postgres_stats_failed"
                logger.warning("AuditLog stats failed: %s", e)
        # Fallback fichier
        elif os.path.exists(self.backup_file):
            try:
                entries = []
                with open(self.backup_file, "r") as f:
                    for line in f:
                        line = line.strip()
                        if line:
                            try:
                                entries.append(json.loads(line))
                            except Exception as e:
                                logger.debug("Failed to parse audit entry line: %s", e)
                                continue

                stats["total_entries"] = len(entries)

                # by_event_type
                by_type = {}
                for e in entries:
                    t = e.get("event_type", "unknown")
                    by_type[t] = by_type.get(t, 0) + 1
                stats["by_event_type"] = by_type

                # by_risk_level
                by_risk = {}
                for e in entries:
                    r = e.get("risk_level", "info")
                    by_risk[r] = by_risk.get(r, 0) + 1
                stats["by_risk_level"] = by_risk

                # oldest/newest
                if entries:
                    timestamps = [
                        e.get("timestamp", 0) for e in entries if e.get("timestamp")
                    ]
                    if timestamps:
                        stats["oldest_entry"] = datetime.fromtimestamp(
                            min(timestamps)
                        ).isoformat()
                        stats["newest_entry"] = datetime.fromtimestamp(
                            max(timestamps)
                        ).isoformat()
            except Exception as e:
                logger.warning("AuditLog file stats failed: %s", e)

        # Vérification rapide
        try:
            is_valid, _ = self.verify_chain(limit=1000)
            stats["chain_intact"] = is_valid
        except Exception:
            stats["chain_intact"] = None

        # Expose writer/checkpoint degradation through the collector stats API.
        stats["health"] = self.status()
        return stats

    def query(
        self,
        org_id: str | None = None,
        event_type: str | None = None,
        risk_level: str | None = None,
        since: float | None = None,
        until: float | None = None,
        limit: int = 100,
    ) -> list[dict]:
        """Requête sur l'audit log."""
        if self.database_url and PSYCOPG_AVAILABLE:
            try:
                conn = psycopg.connect(self.database_url)
                with conn.cursor(row_factory=psycopg.rows.dict_row) as cur:
                    table_identifier = psycopg.sql.Identifier(self._TABLE)
                    conditions = []
                    params = []

                    if org_id:
                        conditions.append(psycopg.sql.SQL("org_id = %s"))
                        params.append(org_id)
                    if event_type:
                        conditions.append(psycopg.sql.SQL("event_type = %s"))
                        params.append(event_type)
                    if risk_level:
                        conditions.append(psycopg.sql.SQL("risk_level = %s"))
                        params.append(risk_level)
                    if since:
                        conditions.append(psycopg.sql.SQL("timestamp >= %s"))
                        params.append(since)
                    if until:
                        conditions.append(psycopg.sql.SQL("timestamp <= %s"))
                        params.append(until)

                    query_parts = [psycopg.sql.SQL("SELECT * FROM {table}")]
                    if conditions:
                        query_parts.append(
                            psycopg.sql.SQL(" WHERE ")
                            + psycopg.sql.SQL(" AND ").join(conditions)
                        )
                    query_parts.append(
                        psycopg.sql.SQL(" ORDER BY seq_no DESC LIMIT %s")
                    )
                    params.append(limit)

                    query = psycopg.sql.ComposedQuery(*query_parts).format(
                        table=table_identifier
                    )
                    cur.execute(query, params)
                    rows = [dict(r) for r in cur.fetchall()]
                conn.close()
                return rows
            except Exception as e:
                self.degraded = True
                self.last_error = "postgres_query_failed"
                raise AuditPersistenceError(
                    "could not query the canonical PostgreSQL audit chain"
                ) from e

        # Fallback fichier
        results = []

        for entry in reversed(self._load_entries()):
            if org_id and entry.get("org_id") != org_id:
                continue
            if event_type and entry.get("event_type") != event_type:
                continue
            if risk_level and entry.get("risk_level") != risk_level:
                continue
            if since and entry.get("timestamp", 0) < since:
                continue
            if until and entry.get("timestamp", float("inf")) > until:
                continue
            results.append(entry)
            if len(results) >= limit:
                break
        return results

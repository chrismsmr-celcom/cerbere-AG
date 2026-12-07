"""Encrypted persistent Secret Cloaking storage and signed one-use grants.

The database stores ciphertext and non-sensitive scope metadata only. The AES-256
key and Ed25519 signing key are supplied by the operator and must live outside
the database (for example, a secret manager or protected runtime mount).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from threading import RLock
from typing import Any

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError as exc:  # pragma: no cover - depends on optional signing extra
    raise ImportError(
        "Persistent Secret Cloaking requires the optional dependency: "
        "pip install cerbere-ag[signing]"
    ) from exc

_SCHEMA_VERSION = 3
_GRANT_VERSION = 1
_AAD_PREFIX = b"cerbere-secret-store-v1|"
_GRANT_PREFIX = b"cerbere-secret-grant-v1|"


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _canonical_json(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def operation_digest(tool_name: str, arguments: dict[str, Any]) -> str:
    """Hash the exact canonical tool request, including opaque references."""
    if not isinstance(tool_name, str) or not tool_name.strip():
        raise ValueError("A canonical tool name is required")
    if not isinstance(arguments, dict):
        raise TypeError("Tool arguments must be a JSON object")
    return hashlib.sha256(
        _canonical_json({"tool": tool_name, "arguments": arguments})
    ).hexdigest()


@dataclass(frozen=True)
class StoredSecret:
    reference_id: str
    placeholder: str
    tenant_id: str
    org_id: str
    agent_id: str
    session_id: str | None
    source_type: str
    source_id: str
    classification: str
    version: int
    created_at: float
    expires_at: float


class GrantSigner:
    """Issue Ed25519-signed, versioned grants after an external policy allow."""

    def __init__(self, private_key: Ed25519PrivateKey):
        if not isinstance(private_key, Ed25519PrivateKey):
            raise TypeError("An Ed25519 private key is required")
        self._private_key = private_key

    @classmethod
    def generate(cls) -> GrantSigner:
        return cls(Ed25519PrivateKey.generate())

    @property
    def public_key_bytes(self) -> bytes:
        from cryptography.hazmat.primitives import serialization

        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def issue(
        self,
        *,
        reference_id: str,
        secret_version: int,
        tenant_id: str,
        org_id: str,
        agent_id: str,
        session_id: str | None,
        tool_name: str,
        argument_path: str,
        operation_hash: str,
        authorization_attempt_id: str,
        audience: str,
        ttl_seconds: int = 30,
    ) -> str:
        if (
            isinstance(secret_version, bool)
            or not isinstance(secret_version, int)
            or secret_version < 1
        ):
            raise ValueError("Secret version must be a positive integer")
        required = (
            reference_id,
            tenant_id,
            org_id,
            agent_id,
            tool_name,
            argument_path,
            operation_hash,
            authorization_attempt_id,
            audience,
        )
        if not all(isinstance(item, str) and item.strip() for item in required):
            raise ValueError("All grant scope fields must be non-empty")
        if session_id is not None and (
            not isinstance(session_id, str) or not session_id.strip()
        ):
            raise ValueError("session_id must be non-empty or None")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
            raise ValueError("Grant TTL must be a positive integer")
        if not 1 <= ttl_seconds <= 300:
            raise ValueError("Grant TTL must be between 1 and 300 seconds")

        now = int(time.time())
        payload = {
            "v": _GRANT_VERSION,
            "reference_id": reference_id,
            "secret_version": secret_version,
            "tenant_id": tenant_id,
            "org_id": org_id,
            "agent_id": agent_id,
            "session_id": session_id,
            "tool_name": tool_name,
            "argument_path": argument_path,
            "operation_hash": operation_hash,
            "authorization_attempt_id": authorization_attempt_id,
            "audience": audience,
            "nonce": secrets.token_urlsafe(24),
            "issued_at": now,
            "expires_at": now + ttl_seconds,
        }
        encoded = _b64encode(_canonical_json(payload))
        signature = self._private_key.sign(_GRANT_PREFIX + encoded.encode("ascii"))
        return encoded + "." + _b64encode(signature)


class EncryptedSecretStore:
    """SQLite-backed encrypted secret store with atomic one-use grant consumption.

    The encryption key is exactly 32 bytes and is never written to SQLite.
    SQLite transactions serialize nonce consumption and secret lookup so a
    signed grant cannot be replayed concurrently.
    """

    def __init__(
        self,
        database: str | Path,
        *,
        encryption_key: bytes,
        grant_public_key: bytes,
        audience: str,
    ):
        if not isinstance(encryption_key, bytes) or len(encryption_key) != 32:
            raise ValueError("AES-256 encryption_key must contain exactly 32 bytes")
        if not isinstance(grant_public_key, bytes) or len(grant_public_key) != 32:
            raise ValueError("Ed25519 grant_public_key must contain exactly 32 bytes")
        if not isinstance(audience, str) or not audience.strip():
            raise ValueError("A non-empty grant audience is required")
        self._cipher = AESGCM(encryption_key)
        self._binding_key = hashlib.sha256(
            b"cerbere-secret-binding-v1|" + encryption_key
        ).digest()
        self._grant_key = Ed25519PublicKey.from_public_bytes(grant_public_key)
        self._audience = audience
        self._lock = RLock()
        database_path = str(database)
        self._db = sqlite3.connect(
            database_path, timeout=10, isolation_level=None, check_same_thread=False
        )
        if database_path != ":memory:":
            try:
                os.chmod(database_path, 0o600)
            except OSError:
                self._db.close()
                raise PermissionError(
                    "Unable to restrict Secret Store database permissions"
                ) from None
        self._db.execute("PRAGMA foreign_keys = ON")
        self._db.execute("PRAGMA journal_mode = WAL")
        self._initialize()

    def _initialize(self) -> None:
        with self._lock:
            self._db.executescript(
                """
                CREATE TABLE IF NOT EXISTS secret_store_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS secret_records (
                    reference_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    org_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    session_id TEXT,
                    source_type TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    classification TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    revoked_at REAL,
                    max_uses INTEGER NOT NULL DEFAULT 1,
                    uses INTEGER NOT NULL DEFAULT 0,
                    nonce BLOB NOT NULL,
                    ciphertext BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS consumed_grants (
                    nonce TEXT PRIMARY KEY,
                    consumed_at REAL NOT NULL,
                    reference_id TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS secret_bindings (
                    binding_id TEXT PRIMARY KEY,
                    reference_id TEXT NOT NULL UNIQUE,
                    fingerprint BLOB NOT NULL,
                    revoked_at REAL
                );
                """
            )
            row = self._db.execute(
                "SELECT value FROM secret_store_meta WHERE key='schema_version'"
            ).fetchone()
            if row is None:
                self._db.execute(
                    "INSERT INTO secret_store_meta(key,value) VALUES('schema_version',?)",
                    (str(_SCHEMA_VERSION),),
                )
            elif row[0] == "1":
                columns = {
                    item[1]
                    for item in self._db.execute(
                        "PRAGMA table_info(secret_records)"
                    ).fetchall()
                }
                if "max_uses" not in columns:
                    self._db.execute(
                        "ALTER TABLE secret_records ADD COLUMN max_uses INTEGER NOT NULL DEFAULT 1"
                    )
                if "uses" not in columns:
                    self._db.execute(
                        "ALTER TABLE secret_records ADD COLUMN uses INTEGER NOT NULL DEFAULT 0"
                    )
                self._db.execute(
                    "UPDATE secret_store_meta SET value=? WHERE key='schema_version'",
                    (str(_SCHEMA_VERSION),),
                )
            elif row[0] in {"1", "2"}:
                self._db.execute(
                    "UPDATE secret_store_meta SET value=? WHERE key='schema_version'",
                    (str(_SCHEMA_VERSION),),
                )
            elif row[0] != str(_SCHEMA_VERSION):
                raise RuntimeError("Unsupported Secret Store schema version")

    @staticmethod
    def _aad(reference_id: str, tenant_id: str, org_id: str, version: int) -> bytes:
        return _AAD_PREFIX + _canonical_json(
            {
                "reference_id": reference_id,
                "tenant_id": tenant_id,
                "org_id": org_id,
                "version": version,
            }
        )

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
        ttl_seconds: int = 300,
        max_uses: int = 1,
        classification: str = "SECRET",
    ) -> StoredSecret:
        required = (tenant_id, org_id, agent_id, source_type, source_id)
        if not all(isinstance(item, str) and item.strip() for item in required):
            raise ValueError("A complete non-empty secret scope is required")
        if session_id is not None and (
            not isinstance(session_id, str) or not session_id.strip()
        ):
            raise ValueError("session_id must be non-empty or None")
        if not isinstance(value, str) or not value:
            raise ValueError("Secret value must be a non-empty string")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
            raise ValueError("Secret TTL must be a positive integer")
        if isinstance(max_uses, bool) or not isinstance(max_uses, int):
            raise ValueError("Secret max_uses must be a positive integer")
        if not 1 <= max_uses <= 10000:
            raise ValueError("Secret max_uses must be between 1 and 10000")
        if not 1 <= ttl_seconds <= 86400:
            raise ValueError("Secret TTL must be between 1 and 86400 seconds")
        if classification not in {"SECRET", "CONFIDENTIAL"}:
            raise ValueError("Only SECRET or CONFIDENTIAL values can be stored")

        reference_id = secrets.token_urlsafe(24)
        version = 1
        now = time.time()
        expires_at = now + ttl_seconds
        nonce = os.urandom(12)
        aad = self._aad(reference_id, tenant_id, org_id, version)
        ciphertext = self._cipher.encrypt(nonce, value.encode("utf-8"), aad)
        with self._lock:
            self._db.execute(
                """INSERT INTO secret_records(
                    reference_id,tenant_id,org_id,agent_id,session_id,
                    source_type,source_id,classification,version,created_at,
                    expires_at,nonce,ciphertext,max_uses,uses
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    reference_id,
                    tenant_id,
                    org_id,
                    agent_id,
                    session_id,
                    source_type,
                    source_id,
                    classification,
                    version,
                    now,
                    expires_at,
                    nonce,
                    ciphertext,
                    max_uses,
                    0,
                ),
            )
        return StoredSecret(
            reference_id=reference_id,
            placeholder=f"[[CERBERE_SECRET:{reference_id}]]",
            tenant_id=tenant_id,
            org_id=org_id,
            agent_id=agent_id,
            session_id=session_id,
            source_type=source_type,
            source_id=source_id,
            classification=classification,
            version=version,
            created_at=now,
            expires_at=expires_at,
        )

    def register_binding(
        self,
        value: str,
        *,
        binding_id: str,
        tenant_id: str,
        org_id: str,
        agent_id: str,
        source_type: str,
        source_id: str,
        ttl_seconds: int = 300,
        max_uses: int = 1,
        classification: str = "SECRET",
    ) -> StoredSecret:
        """Reuse a durable binding without resetting quota; rotate on value change."""
        if not isinstance(binding_id, str) or not binding_id.strip():
            raise ValueError("A stable non-empty binding_id is required")
        if not isinstance(value, str) or not value:
            raise ValueError("Secret value must be a non-empty string")
        fingerprint = hmac.new(
            self._binding_key, value.encode("utf-8"), hashlib.sha256
        ).digest()
        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE")
                binding = self._db.execute(
                    "SELECT reference_id,fingerprint,revoked_at FROM secret_bindings WHERE binding_id=?",
                    (binding_id,),
                ).fetchone()
                if binding is not None:
                    reference_id, previous_fingerprint, binding_revoked_at = binding
                    if binding_revoked_at is not None:
                        raise PermissionError(
                            "Secret binding has been permanently revoked"
                        )
                    if hmac.compare_digest(previous_fingerprint, fingerprint):
                        row = self._db.execute(
                            """SELECT reference_id,tenant_id,org_id,agent_id,source_type,
                                      source_id,classification,version,created_at,expires_at,revoked_at,
                                      max_uses
                               FROM secret_records WHERE reference_id=?""",
                            (reference_id,),
                        ).fetchone()
                        if row is None or row[10] is not None:
                            raise PermissionError("Secret binding is unavailable")
                        if row[9] <= time.time():
                            raise PermissionError(
                                "Secret binding has expired; explicit rotation is required"
                            )
                        if (row[1], row[2], row[3], row[4], row[5]) != (
                            tenant_id,
                            org_id,
                            agent_id,
                            source_type,
                            source_id,
                        ):
                            raise PermissionError("Secret binding scope mismatch")
                        stored = StoredSecret(
                            reference_id=row[0],
                            placeholder=f"[[CERBERE_SECRET:{row[0]}]]",
                            tenant_id=row[1],
                            org_id=row[2],
                            agent_id=row[3],
                            session_id=None,
                            source_type=row[4],
                            source_id=row[5],
                            classification=row[6],
                            version=row[7],
                            created_at=row[8],
                            expires_at=row[9],
                        )
                        self._db.execute("COMMIT")
                        return stored
                    self._db.execute(
                        "UPDATE secret_records SET revoked_at=? WHERE reference_id=? AND revoked_at IS NULL",
                        (time.time(), reference_id),
                    )
                stored = self.register(
                    value,
                    tenant_id=tenant_id,
                    org_id=org_id,
                    agent_id=agent_id,
                    session_id=None,
                    source_type=source_type,
                    source_id=source_id,
                    ttl_seconds=ttl_seconds,
                    max_uses=max_uses,
                    classification=classification,
                )
                self._db.execute(
                    """INSERT INTO secret_bindings(binding_id,reference_id,fingerprint,revoked_at)
                       VALUES(?,?,?,NULL)
                       ON CONFLICT(binding_id) DO UPDATE SET
                         reference_id=excluded.reference_id,
                         fingerprint=excluded.fingerprint, revoked_at=NULL""",
                    (binding_id, stored.reference_id, fingerprint),
                )
                self._db.execute("COMMIT")
                return stored
            except Exception:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def revoke(self, reference_id: str) -> bool:
        with self._lock:
            cursor = self._db.execute(
                """UPDATE secret_records SET revoked_at=?
                   WHERE reference_id=? AND revoked_at IS NULL""",
                (time.time(), reference_id),
            )
            if cursor.rowcount == 1:
                self._db.execute(
                    "UPDATE secret_bindings SET revoked_at=? WHERE reference_id=? AND revoked_at IS NULL",
                    (time.time(), reference_id),
                )
            return cursor.rowcount == 1

    def resolve_with_grant(
        self,
        signed_grant: str,
        *,
        tenant_id: str,
        org_id: str,
        agent_id: str,
        session_id: str | None,
        tool_name: str,
        argument_path: str,
        operation_hash: str,
        authorization_attempt_id: str,
    ) -> str:
        """Verify scope/signature, atomically consume the nonce, then decrypt."""
        if not isinstance(signed_grant, str) or signed_grant.count(".") != 1:
            raise PermissionError("Invalid resolution grant")
        encoded, encoded_signature = signed_grant.split(".", 1)
        try:
            signature = _b64decode(encoded_signature)
            self._grant_key.verify(signature, _GRANT_PREFIX + encoded.encode("ascii"))
            payload = json.loads(_b64decode(encoded))
        except (ValueError, UnicodeError, json.JSONDecodeError, InvalidSignature):
            raise PermissionError("Invalid resolution grant") from None

        expected = {
            "v": _GRANT_VERSION,
            "tenant_id": tenant_id,
            "org_id": org_id,
            "agent_id": agent_id,
            "session_id": session_id,
            "tool_name": tool_name,
            "argument_path": argument_path,
            "operation_hash": operation_hash,
            "authorization_attempt_id": authorization_attempt_id,
            "audience": self._audience,
        }
        if not isinstance(payload, dict) or any(
            payload.get(key) != value for key, value in expected.items()
        ):
            raise PermissionError("Resolution grant scope mismatch")
        now = int(time.time())
        if (
            not isinstance(payload.get("nonce"), str)
            or not payload["nonce"]
            or not isinstance(payload.get("reference_id"), str)
            or not isinstance(payload.get("issued_at"), int)
            or not isinstance(payload.get("expires_at"), int)
            or isinstance(payload.get("secret_version"), bool)
            or not isinstance(payload.get("secret_version"), int)
            or payload.get("secret_version") < 1
            or payload["issued_at"] > now + 5
            or payload["expires_at"] <= now
            or payload["expires_at"] <= payload["issued_at"]
            or payload["expires_at"] - payload["issued_at"] > 300
        ):
            raise PermissionError("Resolution grant is expired or malformed")

        reference_id = payload["reference_id"]
        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE")
                row = self._db.execute(
                    """SELECT tenant_id,org_id,agent_id,session_id,version,
                              expires_at,revoked_at,nonce,ciphertext,max_uses,uses
                       FROM secret_records WHERE reference_id=?""",
                    (reference_id,),
                ).fetchone()
                if row is None:
                    raise PermissionError("Secret reference is unavailable")
                (
                    stored_tenant,
                    stored_org,
                    stored_agent,
                    stored_session,
                    version,
                    secret_expiry,
                    revoked_at,
                    nonce,
                    ciphertext,
                    max_uses,
                    uses,
                ) = row
                if (
                    payload.get("secret_version") != version
                    or stored_tenant != tenant_id
                    or stored_org != org_id
                    or stored_agent != agent_id
                    or (stored_session is not None and stored_session != session_id)
                    or revoked_at is not None
                    or secret_expiry <= time.time()
                ):
                    raise PermissionError("Secret reference is unavailable")
                # Check nonce replay before the per-secret quota so a reused
                # signed grant keeps its explicit replay-denial semantics.
                self._db.execute(
                    "INSERT INTO consumed_grants(nonce,consumed_at,reference_id) VALUES(?,?,?)",
                    (payload["nonce"], time.time(), reference_id),
                )
                if uses >= max_uses:
                    raise PermissionError("Secret reference usage limit exhausted")
                aad = self._aad(reference_id, tenant_id, org_id, version)
                plaintext = self._cipher.decrypt(nonce, ciphertext, aad)
                self._db.execute(
                    "UPDATE secret_records SET uses=uses+1 WHERE reference_id=? AND uses<max_uses",
                    (reference_id,),
                )
                if self._db.execute("SELECT changes()").fetchone()[0] != 1:
                    raise PermissionError("Secret reference usage limit exhausted")
                self._db.execute("COMMIT")
                return plaintext.decode("utf-8")
            except sqlite3.IntegrityError:
                self._db.execute("ROLLBACK")
                raise PermissionError(
                    "Resolution grant has already been consumed"
                ) from None
            except Exception:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def close(self) -> None:
        with self._lock:
            self._db.close()

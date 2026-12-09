"""Encrypted Redis persistence for the MCP gateway taint registry.

Redis is an optional, dedicated security-state backend. Every mutation is atomic,
capacity is enforced without eviction, and stored values are encrypted with a
Fernet key supplied outside Redis. Scope identifiers are hashed before use as
Redis keys.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from typing import Any

_REGISTER_SCRIPT = """
if redis.call('HEXISTS', KEYS[1], ARGV[1]) == 1 then
    return 0
end
if redis.call('HLEN', KEYS[1]) >= tonumber(ARGV[2]) then
    return -1
end
redis.call('HSET', KEYS[1], ARGV[1], ARGV[3])
redis.call('INCR', KEYS[2])
redis.call('SADD', KEYS[3], ARGV[4])
return 1
"""

_SNAPSHOT_SCRIPT = """
local version = redis.call('GET', KEYS[2]) or '0'
if version == ARGV[1] then
    return {version, 0, {}}
end
local values = redis.call('HVALS', KEYS[1])
return {version, 1, values}
"""

_RECORD_OBSERVATION_SCRIPT = """
local version = redis.call('GET', KEYS[3]) or '0'
local changed = 0
if version ~= ARGV[4] then
    changed = 1
end
if redis.call('HLEN', KEYS[2]) == 0 then
    return {version, changed, {}, {}}
end
redis.call('RPUSH', KEYS[1], ARGV[1])
redis.call('LTRIM', KEYS[1], -tonumber(ARGV[2]), -1)
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[3]))
local values = {}
if changed == 1 then
    values = redis.call('HVALS', KEYS[2])
end
local events = redis.call('LRANGE', KEYS[1], 0, -1)
return {version, changed, values, events}
"""

_CLEAR_SCOPE_SCRIPT = """
redis.call('DEL', KEYS[1])
redis.call('DEL', KEYS[4])
redis.call('INCR', KEYS[2])
redis.call('SREM', KEYS[3], ARGV[1])
return 1
"""

_CLEAR_ALL_SCRIPT = """
local scopes = redis.call('SMEMBERS', KEYS[1])
for _, scope in ipairs(scopes) do
    redis.call('DEL', ARGV[1] .. ':{' .. scope .. '}:values')
    redis.call('DEL', ARGV[1] .. ':{' .. scope .. '}:observations')
    redis.call('INCR', ARGV[1] .. ':{' .. scope .. '}:revision')
end
redis.call('DEL', KEYS[1])
return #scopes
"""


class TaintStoreError(RuntimeError):
    """The persistent taint store could not safely complete an operation."""


class TaintStoreFullError(TaintStoreError):
    """A scope reached its configured hard capacity."""


class RedisTaintStore:
    """Atomic, encrypted, tenant-scoped taint storage backed by Redis."""

    def __init__(
        self,
        client: Any,
        encryption_key: str | bytes,
        *,
        prefix: str = "cerbere:taint:v1",
        max_entries: int = 4096,
        max_observations: int = 64,
        observation_ttl_seconds: int = 600,
    ) -> None:
        if (
            not isinstance(prefix, str)
            or not prefix
            or any(c.isspace() for c in prefix)
        ):
            raise ValueError("Redis taint prefix must be a non-empty token")
        if (
            isinstance(max_entries, bool)
            or not isinstance(max_entries, int)
            or max_entries < 1
        ):
            raise ValueError("max_entries must be a positive integer")
        try:
            from cryptography.fernet import Fernet

            key = (
                encryption_key.encode()
                if isinstance(encryption_key, str)
                else encryption_key
            )
            self._fernet = Fernet(key)
            raw_key = base64.urlsafe_b64decode(key)
        except Exception as exc:
            raise ValueError("Invalid taint encryption key") from exc
        self._digest_key = hashlib.sha256(raw_key + b":cerbere-taint-index").digest()
        self._scope_key = hashlib.sha256(raw_key + b":cerbere-taint-scope").digest()
        self._client = client
        self._prefix = prefix
        if (
            isinstance(max_observations, bool)
            or not isinstance(max_observations, int)
            or max_observations < 1
        ):
            raise ValueError("max_observations must be a positive integer")
        if (
            isinstance(observation_ttl_seconds, bool)
            or not isinstance(observation_ttl_seconds, int)
            or observation_ttl_seconds < 1
        ):
            raise ValueError("observation_ttl_seconds must be a positive integer")
        self._max_entries = max_entries
        self._max_observations = max_observations
        self._observation_ttl_seconds = observation_ttl_seconds
        self._scopes_key = f"{prefix}:scopes"

    def _scope_id(self, scope: tuple[str, str] | None) -> str:
        if scope is None:
            material = b"null-scope"
        else:
            material = (scope[0] + "\x00" + scope[1]).encode("utf-8")
        return hmac.new(self._scope_key, material, hashlib.sha256).hexdigest()

    def _keys(self, scope_id: str) -> tuple[str, str]:
        base = f"{self._prefix}:{{{scope_id}}}"
        return f"{base}:values", f"{base}:revision"

    def register(self, scope: tuple[str, str] | None, value: str) -> bool:
        scope_id = self._scope_id(scope)
        values_key, revision_key = self._keys(scope_id)
        digest = hmac.new(
            self._digest_key, value.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        encrypted = self._fernet.encrypt(value.encode("utf-8"))
        try:
            result = int(
                self._client.eval(
                    _REGISTER_SCRIPT,
                    3,
                    values_key,
                    revision_key,
                    self._scopes_key,
                    digest,
                    self._max_entries,
                    encrypted,
                    scope_id,
                )
            )
        except Exception as exc:
            raise TaintStoreError("Persistent taint registration failed") from exc
        if result < 0:
            raise TaintStoreFullError("Persistent taint scope capacity reached")
        return result == 1

    def snapshot(
        self,
        scope: tuple[str, str] | None,
        known_version: int | None = None,
    ) -> tuple[int, list[str] | None]:
        """Return taints only when the shared scope version has changed."""
        scope_id = self._scope_id(scope)
        values_key, revision_key = self._keys(scope_id)
        try:
            result = self._client.eval(
                _SNAPSHOT_SCRIPT,
                2,
                values_key,
                revision_key,
                str(known_version if known_version is not None else -1),
            )
            version = int(result[0])
            if int(result[1]) == 0:
                return version, None
            values = [
                self._fernet.decrypt(item).decode("utf-8") for item in result[2]
            ]
            return version, values
        except Exception as exc:
            raise TaintStoreError("Persistent taint snapshot failed") from exc

    def record_observation(
        self,
        scope: tuple[str, str] | None,
        serialized_payload: str,
        known_version: int | None = None,
    ) -> tuple[int, list[str] | None, list[str]]:
        """Atomically append bounded egress history and return changed taints."""
        payload = serialized_payload.encode("utf-8")
        if len(payload) > 65536:
            raise TaintStoreError(
                "External payload exceeds persistent inspection limit"
            )
        scope_id = self._scope_id(scope)
        events_key = f"{self._prefix}:{{{scope_id}}}:observations"
        values_key, revision_key = self._keys(scope_id)
        encrypted = self._fernet.encrypt(payload)
        try:
            result = self._client.eval(
                _RECORD_OBSERVATION_SCRIPT,
                3,
                events_key,
                values_key,
                revision_key,
                encrypted,
                self._max_observations,
                self._observation_ttl_seconds,
                str(known_version if known_version is not None else -1),
            )
            version = int(result[0])
            values = None
            if int(result[1]) == 1:
                values = [
                    self._fernet.decrypt(item).decode("utf-8") for item in result[2]
                ]
            events = [
                self._fernet.decrypt(item).decode("utf-8") for item in result[3]
            ]
            return version, values, events
        except Exception as exc:
            raise TaintStoreError("Persistent taint observation failed") from exc

    def clear(self, scope: tuple[str, str] | None = None) -> None:
        if scope is None:
            try:
                self._client.eval(_CLEAR_ALL_SCRIPT, 1, self._scopes_key, self._prefix)
            except Exception as exc:
                raise TaintStoreError("Persistent taint clear failed") from exc
            return
        scope_id = self._scope_id(scope)
        values_key, revision_key = self._keys(scope_id)
        events_key = f"{self._prefix}:{{{scope_id}}}:observations"
        try:
            self._client.eval(
                _CLEAR_SCOPE_SCRIPT,
                4,
                values_key,
                revision_key,
                self._scopes_key,
                events_key,
                scope_id,
            )
        except Exception as exc:
            raise TaintStoreError("Persistent taint clear failed") from exc

    def close(self) -> None:
        """Close the Redis connection pool owned by this store."""
        close = getattr(self._client, "close", None)
        if callable(close):
            close()

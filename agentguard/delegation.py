"""Persistent, tenant-scoped parent/child authority delegation."""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass


def _get_conn():
    from collector.db import get_conn

    return get_conn()


def _is_postgres():
    from collector.db import is_postgres

    return is_postgres()


def _ensure_migrated():
    from collector.migrations import ensure_migrated

    ensure_migrated()


@dataclass(frozen=True)
class Delegation:
    delegation_id: str
    tenant_id: str
    parent_agent_id: str
    child_agent_id: str
    scopes: frozenset[str]
    expires_at: float
    created_at: float
    parent_delegation_id: str | None = None
    revoked_at: float | None = None
    org_id: str | None = None


class DelegationError(ValueError):
    """Invalid or over-privileged delegation."""


class DelegationRegistry:
    @staticmethod
    def _execute(conn, sql, params=()):
        cur = conn.cursor()
        cur.execute(sql.replace("?", "%s") if _is_postgres() else sql, params)
        return cur

    @staticmethod
    def _decode(row):
        if row is None:
            return None
        scopes = row[4]
        if isinstance(scopes, str):
            scopes = json.loads(scopes)
        return Delegation(
            row[0],
            row[1],
            row[2],
            row[3],
            frozenset(scopes),
            float(row[5]),
            float(row[6]),
            row[7],
            float(row[8]) if row[8] is not None else None,
            row[9] if len(row) > 9 else None,
        )

    @staticmethod
    def _matches(scope, allowed):
        return any(
            scope == s or (s.endswith(".*") and scope.startswith(s[:-1]))
            for s in allowed
        )

    def _agent_active(self, conn, tenant_id, org_id, agent_id):
        if not org_id:
            return True
        return (
            self._execute(
                conn,
                "SELECT agent_id FROM agents WHERE agent_id = ? AND tenant_id = ? AND org_id = ? AND active = TRUE",
                (agent_id, tenant_id, org_id),
            ).fetchone()
            is not None
        )

    def _chain_allows(self, conn, item, scope, now, org_id=None):
        if (
            item is None
            or item.revoked_at is not None
            or item.expires_at <= now
            or not self._matches(scope, item.scopes)
            or (org_id is not None and item.org_id != org_id)
        ):
            return False
        if not self._agent_active(conn, item.tenant_id, org_id, item.parent_agent_id):
            return False
        if not self._agent_active(conn, item.tenant_id, org_id, item.child_agent_id):
            return False
        seen = {item.delegation_id}
        parent_id = item.parent_delegation_id
        expected_child = item.parent_agent_id
        while parent_id:
            if parent_id in seen:
                return False
            seen.add(parent_id)
            parent = self._decode(
                self._execute(
                    conn,
                    "SELECT delegation_id,tenant_id,parent_agent_id,child_agent_id,scopes,expires_at,created_at,parent_delegation_id,revoked_at,org_id FROM agent_delegations WHERE delegation_id=?",
                    (parent_id,),
                ).fetchone()
            )
            if (
                not parent
                or parent.tenant_id != item.tenant_id
                or parent.child_agent_id != expected_child
                or parent.revoked_at is not None
                or (org_id is not None and parent.org_id != org_id)
                or parent.expires_at <= now
                or not self._matches(scope, parent.scopes)
                or not self._agent_active(
                    conn, parent.tenant_id, org_id, parent.parent_agent_id
                )
            ):
                return False
            expected_child = parent.parent_agent_id
            parent_id = parent.parent_delegation_id
        return True

    def grant(
        self,
        delegation_id=None,
        tenant_id=None,
        parent_agent_id=None,
        child_agent_id=None,
        scopes=None,
        ttl_seconds=None,
        *,
        parent_delegation_id=None,
        org_id=None,
    ):
        _ensure_migrated()
        identifier = (
            str(delegation_id).strip()
            if delegation_id is not None
            else str(uuid.uuid4())
        )
        if not identifier:
            raise DelegationError("Delegation ID must not be empty")
        scopes = {str(s).strip() for s in (scopes or ()) if str(s).strip()}
        if (
            not tenant_id
            or not parent_agent_id
            or not child_agent_id
            or parent_agent_id == child_agent_id
        ):
            raise DelegationError(
                "Verified, non-self tenant and agent identities are required"
            )
        if not scopes or len(scopes) > 64 or any(len(s) > 256 for s in scopes):
            raise DelegationError("Delegation requires 1–64 valid scopes")
        if ttl_seconds is None or ttl_seconds < 1 or ttl_seconds > 30 * 86400:
            raise DelegationError("TTL must be between 1 second and 30 days")
        now = time.time()
        expires = now + float(ttl_seconds)
        conn = _get_conn()
        try:
            if parent_delegation_id:
                p = self._decode(
                    self._execute(
                        conn,
                        "SELECT delegation_id,tenant_id,parent_agent_id,child_agent_id,scopes,expires_at,created_at,parent_delegation_id,revoked_at,org_id FROM agent_delegations WHERE delegation_id=?",
                        (parent_delegation_id,),
                    ).fetchone()
                )
                if (
                    not p
                    or p.tenant_id != tenant_id
                    or p.child_agent_id != parent_agent_id
                    or p.revoked_at is not None
                    or p.expires_at <= now
                ):
                    raise DelegationError(
                        "Parent delegation is not active for this agent"
                    )
                if not self._chain_allows(
                    conn, p, "delegations:delegate", now, org_id=org_id
                ):
                    raise DelegationError(
                        "Parent delegation does not grant authority to create descendants"
                    )
                if not all(self._matches(s, p.scopes) for s in scopes):
                    raise DelegationError("Child scopes exceed parent authority")
                if expires > p.expires_at:
                    raise DelegationError("Child delegation cannot outlive its parent")
            self._execute(
                conn,
                "INSERT INTO agent_delegations (delegation_id,tenant_id,parent_agent_id,child_agent_id,scopes,expires_at,created_at,parent_delegation_id,revoked_at,org_id) VALUES (?,?,?,?,?,?,?,?,NULL,?)",
                (
                    identifier,
                    tenant_id,
                    parent_agent_id,
                    child_agent_id,
                    json.dumps(sorted(scopes)),
                    expires,
                    now,
                    parent_delegation_id,
                    org_id,
                ),
            )
            if org_id:
                # Serialize grant creation against an explicit root promotion.
                self._execute(
                    conn,
                    "UPDATE agents SET agent_id = agent_id WHERE agent_id = ? AND tenant_id = ? AND org_id = ?",
                    (child_agent_id, tenant_id, org_id),
                )
                self._execute(
                    conn,
                    """INSERT INTO agent_delegation_requirements
                       (tenant_id, org_id, agent_id, required, updated_at)
                       VALUES (?, ?, ?, TRUE, ?)
                       ON CONFLICT (tenant_id, agent_id) DO UPDATE SET
                           org_id = excluded.org_id, required = TRUE,
                           updated_at = excluded.updated_at""",
                    (tenant_id, org_id, child_agent_id, now),
                )
            conn.commit()
            return Delegation(
                identifier,
                tenant_id,
                parent_agent_id,
                child_agent_id,
                frozenset(scopes),
                expires,
                now,
                parent_delegation_id,
                None,
                org_id,
            )
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def authorize(
        self,
        delegation_id,
        *,
        tenant_id,
        parent_agent_id,
        child_agent_id,
        scope,
        now=None,
        org_id=None,
    ):
        _ensure_migrated()
        now = time.time() if now is None else now
        conn = _get_conn()
        try:
            item = self._decode(
                self._execute(
                    conn,
                    "SELECT delegation_id,tenant_id,parent_agent_id,child_agent_id,scopes,expires_at,created_at,parent_delegation_id,revoked_at,org_id FROM agent_delegations WHERE delegation_id=?",
                    (delegation_id,),
                ).fetchone()
            )
            if (
                not item
                or item.tenant_id != tenant_id
                or item.parent_agent_id != parent_agent_id
                or item.child_agent_id != child_agent_id
            ):
                return False
            return self._chain_allows(conn, item, scope, now, org_id=org_id)
        finally:
            conn.close()

    def revoke(self, delegation_id, tenant_id=None):
        """Revoke a grant and descendants; legacy calls retain a boolean result."""
        _ensure_migrated()
        legacy_result = tenant_id is None
        conn = _get_conn()
        try:
            if tenant_id is None:
                owner = self._execute(
                    conn,
                    "SELECT tenant_id FROM agent_delegations WHERE delegation_id=?",
                    (delegation_id,),
                ).fetchone()
                if not owner:
                    return False
                tenant_id = owner[0]
            rows = self._execute(
                conn,
                "SELECT delegation_id,parent_delegation_id,revoked_at FROM agent_delegations WHERE tenant_id=?",
                (tenant_id,),
            ).fetchall()
            root = self._execute(
                conn,
                "SELECT delegation_id,revoked_at FROM agent_delegations WHERE delegation_id=? AND tenant_id=?",
                (delegation_id, tenant_id),
            ).fetchone()
            if not root:
                return False if legacy_result else []
            children = {}
            active_ids = set()
            for child, parent, revoked_at in rows:
                if parent:
                    children.setdefault(parent, []).append(child)
                if revoked_at is None:
                    active_ids.add(child)
            revoked = []
            pending = [delegation_id]
            visited = set()
            while pending:
                current = pending.pop()
                if current in visited:
                    continue
                visited.add(current)
                if current in active_ids:
                    revoked.append(current)
                pending.extend(children.get(current, []))
            if not revoked:
                return False if legacy_result else []
            now = time.time()
            for item in revoked:
                self._execute(
                    conn,
                    "UPDATE agent_delegations SET revoked_at=COALESCE(revoked_at,?) WHERE delegation_id=? AND tenant_id=?",
                    (now, item, tenant_id),
                )
            conn.commit()
            return bool(revoked) if legacy_result else revoked
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def ancestor_agent_ids(
        self,
        delegation_id,
        *,
        tenant_id,
        parent_agent_id,
        child_agent_id,
        scope,
        org_id=None,
    ):
        """Return verified ancestors for provenance joins; invalid chains return an empty set."""
        _ensure_migrated()
        conn = _get_conn()
        try:
            item = self._decode(
                self._execute(
                    conn,
                    "SELECT delegation_id,tenant_id,parent_agent_id,child_agent_id,scopes,expires_at,created_at,parent_delegation_id,revoked_at,org_id FROM agent_delegations WHERE delegation_id=?",
                    (delegation_id,),
                ).fetchone()
            )
            if (
                not item
                or item.tenant_id != tenant_id
                or item.parent_agent_id != parent_agent_id
                or item.child_agent_id != child_agent_id
                or not self._chain_allows(conn, item, scope, time.time(), org_id=org_id)
            ):
                return set()
            ancestors = {item.parent_agent_id}
            parent_id = item.parent_delegation_id
            seen = {item.delegation_id}
            while parent_id:
                if parent_id in seen:
                    return set()
                seen.add(parent_id)
                parent = self._decode(
                    self._execute(
                        conn,
                        "SELECT delegation_id,tenant_id,parent_agent_id,child_agent_id,scopes,expires_at,created_at,parent_delegation_id,revoked_at,org_id FROM agent_delegations WHERE delegation_id=?",
                        (parent_id,),
                    ).fetchone()
                )
                if not parent or parent.tenant_id != tenant_id:
                    return set()
                ancestors.add(parent.parent_agent_id)
                parent_id = parent.parent_delegation_id
            return ancestors
        finally:
            conn.close()

    def is_required(self, tenant_id: str, agent_id: str) -> bool:
        """Return whether this agent identity is bound to delegated-only execution."""
        _ensure_migrated()
        conn = _get_conn()
        try:
            row = self._execute(
                conn,
                "SELECT required FROM agent_delegation_requirements WHERE tenant_id = ? AND agent_id = ?",
                (tenant_id, agent_id),
            ).fetchone()
            return bool(row[0]) if row is not None else False
        finally:
            conn.close()

    def clear_requirement(self, tenant_id: str, org_id: str, agent_id: str) -> bool:
        """Explicit human promotion from delegated-only to independent root identity."""
        _ensure_migrated()
        conn = _get_conn()
        try:
            # Lock the agent row so a concurrent grant cannot race promotion.
            self._execute(
                conn,
                "UPDATE agents SET agent_id = agent_id WHERE agent_id = ? AND tenant_id = ? AND org_id = ?",
                (agent_id, tenant_id, org_id),
            )
            active = self._execute(
                conn,
                "SELECT delegation_id FROM agent_delegations WHERE tenant_id = ? AND child_agent_id = ? AND revoked_at IS NULL AND expires_at > ?",
                (tenant_id, agent_id, time.time()),
            ).fetchone()
            if active is not None:
                conn.rollback()
                return False
            cur = self._execute(
                conn,
                "DELETE FROM agent_delegation_requirements WHERE tenant_id = ? AND org_id = ? AND agent_id = ?",
                (tenant_id, org_id, agent_id),
            )
            conn.commit()
            return cur.rowcount > 0
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def get(self, delegation_id):
        """Fetch one delegation record, including its organization binding."""
        _ensure_migrated()
        conn = _get_conn()
        try:
            return self._decode(
                self._execute(
                    conn,
                    "SELECT delegation_id,tenant_id,parent_agent_id,child_agent_id,scopes,expires_at,created_at,parent_delegation_id,revoked_at,org_id FROM agent_delegations WHERE delegation_id=?",
                    (delegation_id,),
                ).fetchone()
            )
        finally:
            conn.close()

    def list(self, tenant_id, limit=200, org_id=None):
        _ensure_migrated()
        conn = _get_conn()
        try:
            if org_id:
                rows = self._execute(
                    conn,
                    """SELECT delegation_id, tenant_id, parent_agent_id,
                              child_agent_id, scopes, expires_at, created_at,
                              parent_delegation_id, revoked_at, org_id
                       FROM agent_delegations
                       WHERE tenant_id = ? AND org_id = ?
                       ORDER BY created_at DESC LIMIT ?""",
                    (tenant_id, org_id, max(1, min(int(limit), 500))),
                ).fetchall()
            else:
                rows = self._execute(
                    conn,
                    """SELECT delegation_id, tenant_id, parent_agent_id,
                              child_agent_id, scopes, expires_at, created_at,
                              parent_delegation_id, revoked_at, org_id
                       FROM agent_delegations
                       WHERE tenant_id = ?
                       ORDER BY created_at DESC LIMIT ?""",
                    (tenant_id, max(1, min(int(limit), 500))),
                ).fetchall()
            return [self._decode(row) for row in rows]
        finally:
            conn.close()

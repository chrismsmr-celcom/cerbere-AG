"""Persistent least-privilege delegation with verified parent identity and tree revocation."""

from __future__ import annotations

import json
import secrets
import time
from typing import Any

from collector.db import get_db, is_postgres


def _run(sql: str, params=(), fetch: str | None = None, commit: bool = False):
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute(sql.replace("?", "%s") if is_postgres() else sql, params)
        result = (
            cur.fetchone()
            if fetch == "one"
            else cur.fetchall()
            if fetch == "all"
            else None
        )
        if commit:
            conn.commit()
        return result
    finally:
        conn.close()


def _scope_matches(granted: list[str], requested: str) -> bool:
    return any(
        s == requested or (s.endswith(".*") and requested.startswith(s[:-1]))
        for s in granted
    )


def _row(row) -> dict[str, Any] | None:
    if not row:
        return None
    return {
        "delegation_id": row[0],
        "tenant_id": row[1],
        "org_id": row[2],
        "parent_agent_id": row[3],
        "child_agent_id": row[4],
        "parent_delegation_id": row[5],
        "root_delegation_id": row[6],
        "scopes": json.loads(row[7]),
        "created_at": float(row[8]),
        "expires_at": float(row[9]),
        "revoked_at": row[10],
        "revoked_by": row[11],
        "generation": int(row[12]),
    }


_SELECT = """SELECT delegation_id, tenant_id, org_id, parent_agent_id,
child_agent_id, parent_delegation_id, root_delegation_id, scopes, created_at,
expires_at, revoked_at, revoked_by, generation FROM agent_delegations"""


def get_delegation(delegation_id: str, tenant_id: str):
    return _row(
        _run(
            _SELECT + " WHERE delegation_id = ? AND tenant_id = ?",
            (delegation_id, tenant_id),
            "one",
        )
    )


def is_delegated_agent(tenant_id: str, org_id: str, agent_id: str) -> bool:
    """Once delegated, an agent cannot silently drop its token and regain root authority."""
    return (
        _run(
            "SELECT 1 FROM agent_delegations WHERE tenant_id = ? AND org_id = ? AND child_agent_id = ? LIMIT 1",
            (tenant_id, org_id, agent_id),
            "one",
        )
        is not None
    )


def list_delegations(tenant_id: str, org_id: str, limit: int = 250):
    rows = (
        _run(
            _SELECT
            + " WHERE tenant_id = ? AND org_id = ? ORDER BY created_at DESC LIMIT ?",
            (tenant_id, org_id, min(max(limit, 1), 500)),
            "all",
        )
        or []
    )
    return [_row(r) for r in rows]


def authorize_delegation(
    delegation_id: str,
    *,
    tenant_id: str,
    child_agent_id: str,
    scope: str,
    now: float | None = None,
) -> bool:
    now = time.time() if now is None else now
    item = get_delegation(delegation_id, tenant_id)
    if (
        not item
        or item["child_agent_id"] != child_agent_id
        or item["revoked_at"] is not None
        or item["expires_at"] <= now
    ):
        return False
    if not _scope_matches(item["scopes"], scope):
        return False
    parent_id = item["parent_delegation_id"]
    seen = {delegation_id}
    while parent_id:
        if parent_id in seen:
            return False
        seen.add(parent_id)
        parent = get_delegation(parent_id, tenant_id)
        if (
            not parent
            or parent["revoked_at"] is not None
            or parent["expires_at"] <= now
        ):
            return False
        if parent["child_agent_id"] != item["parent_agent_id"]:
            return False
        if not all(_scope_matches(parent["scopes"], s) for s in item["scopes"]):
            return False
        parent_id = parent["parent_delegation_id"]
    return True


def grant_delegation(
    *,
    tenant_id: str,
    org_id: str,
    parent_agent_id: str,
    child_agent_id: str,
    scopes: list[str],
    ttl_seconds: int,
    parent_delegation_id: str | None = None,
    actor_id: str,
) -> dict[str, Any]:
    if (
        not tenant_id
        or not org_id
        or not parent_agent_id
        or not child_agent_id
        or parent_agent_id == child_agent_id
    ):
        raise ValueError("A verified non-self parent and child identity are required")
    clean_scopes = sorted(
        {str(s).strip() for s in scopes if isinstance(s, str) and s.strip()}
    )
    if (
        not clean_scopes
        or len(clean_scopes) > 64
        or any(len(s) > 128 for s in clean_scopes)
    ):
        raise ValueError("Provide 1-64 valid scopes (maximum 128 characters each)")
    if not isinstance(ttl_seconds, int) or ttl_seconds < 30 or ttl_seconds > 86400:
        raise ValueError("TTL must be between 30 and 86400 seconds")
    now = time.time()
    parent = (
        get_delegation(parent_delegation_id, tenant_id)
        if parent_delegation_id
        else None
    )
    if parent_delegation_id:
        if (
            not parent
            or parent["child_agent_id"] != parent_agent_id
            or parent["org_id"] != org_id
        ):
            raise PermissionError(
                "Parent delegation does not belong to the authenticated parent agent"
            )
        if not all(_scope_matches(parent["scopes"], s) for s in clean_scopes):
            raise PermissionError("Child scopes must be a subset of parent authority")
        if not authorize_delegation(
            parent_delegation_id,
            tenant_id=tenant_id,
            child_agent_id=parent_agent_id,
            scope=clean_scopes[0],
            now=now,
        ):
            raise PermissionError(
                "Parent delegation is expired, revoked or out of scope"
            )
        if now + ttl_seconds > parent["expires_at"]:
            raise PermissionError(
                "Child delegation cannot outlive its parent authority"
            )
        root_id = parent["root_delegation_id"]
        generation = parent["generation"] + 1
    else:
        if is_delegated_agent(tenant_id, org_id, parent_agent_id):
            raise PermissionError(
                "A delegated agent must pass its parent_delegation_id"
            )
        # A root agent cannot mint authority from nothing. Operators must
        # explicitly configure the maximum scopes that root agents may delegate.
        import os

        configured = {
            value.strip()
            for value in os.getenv("AGENTGUARD_DELEGABLE_SCOPES", "").split(",")
            if value.strip()
        }
        if not configured or not all(
            _scope_matches(sorted(configured), scope) for scope in clean_scopes
        ):
            raise PermissionError(
                "Root delegation is disabled or exceeds AGENTGUARD_DELEGABLE_SCOPES"
            )
        root_id = ""
        generation = 0
    delegation_id = "dlg_" + secrets.token_urlsafe(18)
    if not root_id:
        root_id = delegation_id
    conn = get_db()
    try:
        cur = conn.cursor()
        ph = "%s" if is_postgres() else "?"
        if not is_postgres():
            cur.execute("BEGIN IMMEDIATE")
        # Lock the root and immediate parent in stable order. Revocation takes
        # the same locks, preventing a child grant racing a parent revocation.
        lock_ids = [root_id] if parent_delegation_id else []
        if parent_delegation_id and parent_delegation_id != root_id:
            lock_ids.append(parent_delegation_id)
        for lock_id in lock_ids:
            suffix = " FOR UPDATE" if is_postgres() else ""
            cur.execute(
                f"SELECT revoked_at, expires_at, child_agent_id FROM agent_delegations WHERE delegation_id = {ph} AND tenant_id = {ph}{suffix}",
                (lock_id, tenant_id),
            )
            locked = cur.fetchone()
            if not locked or locked[0] is not None or float(locked[1]) <= now:
                raise PermissionError(
                    "Parent authority was revoked or expired during delegation"
                )
            if lock_id == parent_delegation_id and locked[2] != parent_agent_id:
                raise PermissionError(
                    "Authenticated parent identity does not match delegation"
                )
        cur.execute(
            f"""INSERT INTO agent_delegations
            (delegation_id, tenant_id, org_id, parent_agent_id, child_agent_id,
             parent_delegation_id, root_delegation_id, scopes, created_at, expires_at,
             revoked_at, revoked_by, generation)
            VALUES ({ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, NULL, NULL, {ph})""",
            (
                delegation_id,
                tenant_id,
                org_id,
                parent_agent_id,
                child_agent_id,
                parent_delegation_id,
                root_id,
                json.dumps(clean_scopes),
                now,
                now + ttl_seconds,
                generation,
            ),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    _audit(
        tenant_id,
        org_id,
        actor_id,
        "delegation.granted",
        delegation_id,
        {
            "parent_agent_id": parent_agent_id,
            "child_agent_id": child_agent_id,
            "scopes": clean_scopes,
            "expires_at": now + ttl_seconds,
            "generation": generation,
        },
    )
    return get_delegation(delegation_id, tenant_id)


def revoke_tree(
    delegation_id: str, *, tenant_id: str, org_id: str, actor_id: str
) -> list[str]:
    """Atomically revoke a delegation and every descendant, without a row cap."""
    conn = get_db()
    affected: list[str] = []
    try:
        cur = conn.cursor()
        if is_postgres():
            cur.execute(
                "SELECT delegation_id FROM agent_delegations WHERE delegation_id = %s AND tenant_id = %s AND org_id = %s FOR UPDATE",
                (delegation_id, tenant_id, org_id),
            )
        else:
            cur.execute("BEGIN IMMEDIATE")
            cur.execute(
                "SELECT delegation_id FROM agent_delegations WHERE delegation_id = ? AND tenant_id = ? AND org_id = ?",
                (delegation_id, tenant_id, org_id),
            )
        if not cur.fetchone():
            raise KeyError("Delegation not found")
        ph = "%s" if is_postgres() else "?"
        pending, seen = [delegation_id], set()
        while pending:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            affected.append(current)
            cur.execute(
                f"SELECT delegation_id FROM agent_delegations WHERE tenant_id = {ph} AND parent_delegation_id = {ph}",
                (tenant_id, current),
            )
            pending.extend(row[0] for row in cur.fetchall())
        now = time.time()
        for item_id in affected:
            cur.execute(
                f"UPDATE agent_delegations SET revoked_at = {ph}, revoked_by = {ph} WHERE delegation_id = {ph} AND tenant_id = {ph} AND revoked_at IS NULL",
                (now, actor_id, item_id, tenant_id),
            )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    _audit(
        tenant_id,
        org_id,
        actor_id,
        "delegation.tree_revoked",
        delegation_id,
        {"revoked_delegations": affected},
    )
    return affected


def _audit(
    tenant_id: str,
    org_id: str,
    actor_id: str,
    event_type: str,
    resource_id: str,
    details: dict,
):
    _run(
        """INSERT INTO governance_events
    (event_id, tenant_id, org_id, actor_id, event_type, resource_id, details, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            "gev_" + secrets.token_hex(12),
            tenant_id,
            org_id,
            actor_id,
            event_type,
            resource_id,
            json.dumps(details),
            time.time(),
        ),
        commit=True,
    )


def list_governance_events(tenant_id: str, org_id: str, limit: int = 250):
    rows = (
        _run(
            "SELECT event_id, actor_id, event_type, resource_id, details, created_at FROM governance_events WHERE tenant_id = ? AND org_id = ? ORDER BY created_at DESC LIMIT ?",
            (tenant_id, org_id, min(max(limit, 1), 500)),
            "all",
        )
        or []
    )
    return [
        {
            "event_id": r[0],
            "actor_id": r[1],
            "event_type": r[2],
            "resource_id": r[3],
            "details": json.loads(r[4]),
            "created_at": r[5],
        }
        for r in rows
    ]


def get_lineage(tenant_id: str, org_id: str):
    """Build a value-free graph from delegation, canonical events and provenance."""
    items = list_delegations(tenant_id, org_id, 500)
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    def add_node(node_id: str, kind: str, **attrs):
        nodes.setdefault(node_id, {"id": node_id, "kind": kind, **attrs})

    for item in items:
        parent = "agent:" + item["parent_agent_id"]
        child = "agent:" + item["child_agent_id"]
        add_node(parent, "agent", label=item["parent_agent_id"])
        add_node(child, "agent", label=item["child_agent_id"])
        edges.append(
            {
                "source": parent,
                "target": child,
                "kind": "delegation",
                "delegation_id": item["delegation_id"],
                "parent_delegation_id": item["parent_delegation_id"],
                "scopes": item["scopes"],
                "revoked": item["revoked_at"] is not None,
                "expired": item["expires_at"] <= time.time(),
                "generation": item["generation"],
            }
        )

    try:
        rows = (
            _run(
                "SELECT event_id, agent_id, session_id, payload FROM agent_event_envelopes WHERE tenant_id = ? AND org_id = ? ORDER BY occurred_at DESC LIMIT ?",
                (tenant_id, org_id, 2000),
                "all",
            )
            or []
        )
        for event_id, agent_id, session_id, raw in rows:
            payload = raw if isinstance(raw, dict) else json.loads(raw or "{}")
            agent_node = "agent:" + str(agent_id)
            add_node(agent_node, "agent", label=str(agent_id))
            parent_id = payload.get("parent_agent_id")
            if parent_id and str(parent_id) != str(agent_id):
                parent_node = "agent:" + str(parent_id)
                add_node(parent_node, "agent", label=str(parent_id))
                edges.append(
                    {
                        "source": parent_node,
                        "target": agent_node,
                        "kind": "parent_child_event",
                        "event_id": event_id,
                    }
                )
            tool_name = payload.get("tool_name")
            tool_node = None
            if tool_name:
                tool_node = f"tool:{agent_id}:{tool_name}"
                add_node(tool_node, "tool", label=str(tool_name))
                edges.append(
                    {
                        "source": agent_node,
                        "target": tool_node,
                        "kind": "tool_call",
                        "event_id": event_id,
                        "session_id": session_id,
                    }
                )
            records = payload.get("provenance_records") or []
            for record in records:
                data_id = str(record.get("data_id") or "")
                if not data_id:
                    continue
                data_node = "data:" + data_id
                classification = str(record.get("classification") or "INTERNAL")
                add_node(
                    data_node,
                    "data",
                    label=data_id,
                    classification=classification,
                    source=str(record.get("source") or "")[:128],
                    transformation=str(record.get("transformation") or "identity"),
                )
                source_node = tool_node or agent_node
                edges.append(
                    {
                        "source": source_node,
                        "target": data_node,
                        "kind": "produces_data",
                        "event_id": event_id,
                    }
                )
                for parent_data_id in record.get("parent_data_ids") or []:
                    parent_data_node = "data:" + str(parent_data_id)
                    add_node(parent_data_node, "data", label=str(parent_data_id))
                    edges.append(
                        {
                            "source": parent_data_node,
                            "target": data_node,
                            "kind": "data_lineage",
                            "event_id": event_id,
                        }
                    )
    except Exception:
        # Older installations may not have received canonical events yet.
        pass

    return {"nodes": list(nodes.values()), "edges": edges}


def set_permission_override(
    *,
    tenant_id: str,
    org_id: str,
    role: str,
    permission: str,
    allowed: bool,
    actor_id: str,
):
    from agentguard.identity import PERMISSIONS, Role

    if role not in {r.value for r in Role if r.value != "agent"}:
        raise ValueError("Unknown human role")
    if permission not in {p for perms in PERMISSIONS.values() for p in perms}:
        raise ValueError("Unknown permission")
    override_id = "rbac_" + secrets.token_hex(12)
    now = time.time()
    _run(
        """INSERT INTO role_permission_overrides
    (override_id, tenant_id, org_id, role, permission, allowed, updated_by, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(tenant_id, org_id, role, permission) DO UPDATE SET
    allowed = excluded.allowed, updated_by = excluded.updated_by, updated_at = excluded.updated_at""",
        (override_id, tenant_id, org_id, role, permission, int(allowed), actor_id, now),
        commit=True,
    )
    _audit(
        tenant_id,
        org_id,
        actor_id,
        "rbac.permission_updated",
        f"{role}:{permission}",
        {"role": role, "permission": permission, "allowed": allowed},
    )
    return {
        "role": role,
        "permission": permission,
        "allowed": allowed,
        "updated_at": now,
    }


def permission_override(tenant_id: str, org_id: str, role: str, permission: str):
    row = _run(
        "SELECT allowed FROM role_permission_overrides WHERE tenant_id = ? AND org_id = ? AND role = ? AND permission = ?",
        (tenant_id, org_id, role, permission),
        "one",
    )
    return None if not row else bool(row[0])


def delete_permission_override(
    *, tenant_id: str, org_id: str, role: str, permission: str, actor_id: str
) -> bool:
    from agentguard.identity import PERMISSIONS, Role

    if role not in {r.value for r in Role if r.value != "agent"}:
        raise ValueError("Unknown human role")
    if permission not in {p for perms in PERMISSIONS.values() for p in perms}:
        raise ValueError("Unknown permission")
    _run(
        "DELETE FROM role_permission_overrides WHERE tenant_id = ? AND org_id = ? AND role = ? AND permission = ?",
        (tenant_id, org_id, role, permission),
        commit=True,
    )
    # _run returns no rowcount for a write; read-after-delete is unnecessary
    # for authorization, so record the reset intent in the audit stream.
    _audit(
        tenant_id,
        org_id,
        actor_id,
        "rbac.permission_reset",
        f"{role}:{permission}",
        {"role": role, "permission": permission},
    )
    return True


def list_permission_overrides(tenant_id: str, org_id: str):
    rows = (
        _run(
            "SELECT role, permission, allowed, updated_by, updated_at FROM role_permission_overrides WHERE tenant_id = ? AND org_id = ? ORDER BY role, permission",
            (tenant_id, org_id),
            "all",
        )
        or []
    )
    return [
        {
            "role": r[0],
            "permission": r[1],
            "allowed": bool(r[2]),
            "updated_by": r[3],
            "updated_at": r[4],
        }
        for r in rows
    ]

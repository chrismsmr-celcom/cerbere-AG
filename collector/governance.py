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
        result = cur.fetchone() if fetch == "one" else cur.fetchall() if fetch == "all" else None
        if commit:
            conn.commit()
        return result
    finally:
        conn.close()


def _scope_matches(granted: list[str], requested: str) -> bool:
    return any(s == requested or (s.endswith(".*") and requested.startswith(s[:-1])) for s in granted)


def _row(row) -> dict[str, Any] | None:
    if not row:
        return None
    return {
        "delegation_id": row[0], "tenant_id": row[1], "org_id": row[2],
        "parent_agent_id": row[3], "child_agent_id": row[4],
        "parent_delegation_id": row[5], "root_delegation_id": row[6],
        "scopes": json.loads(row[7]), "created_at": float(row[8]),
        "expires_at": float(row[9]), "revoked_at": row[10],
        "revoked_by": row[11], "generation": int(row[12]),
    }


_SELECT = """SELECT delegation_id, tenant_id, org_id, parent_agent_id,
child_agent_id, parent_delegation_id, root_delegation_id, scopes, created_at,
expires_at, revoked_at, revoked_by, generation FROM agent_delegations"""


def get_delegation(delegation_id: str, tenant_id: str):
    return _row(_run(_SELECT + " WHERE delegation_id = ? AND tenant_id = ?", (delegation_id, tenant_id), "one"))


def list_delegations(tenant_id: str, org_id: str, limit: int = 250):
    rows = _run(_SELECT + " WHERE tenant_id = ? AND org_id = ? ORDER BY created_at DESC LIMIT ?", (tenant_id, org_id, min(max(limit, 1), 500)), "all") or []
    return [_row(r) for r in rows]


def authorize_delegation(delegation_id: str, *, tenant_id: str, child_agent_id: str, scope: str, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    item = get_delegation(delegation_id, tenant_id)
    if not item or item["child_agent_id"] != child_agent_id or item["revoked_at"] is not None or item["expires_at"] <= now:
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
        if not parent or parent["revoked_at"] is not None or parent["expires_at"] <= now:
            return False
        if parent["child_agent_id"] != item["parent_agent_id"]:
            return False
        if not all(_scope_matches(parent["scopes"], s) for s in item["scopes"]):
            return False
        parent_id = parent["parent_delegation_id"]
    return True


def grant_delegation(*, tenant_id: str, org_id: str, parent_agent_id: str, child_agent_id: str,
                     scopes: list[str], ttl_seconds: int, parent_delegation_id: str | None = None,
                     actor_id: str) -> dict[str, Any]:
    if not tenant_id or not org_id or not parent_agent_id or not child_agent_id or parent_agent_id == child_agent_id:
        raise ValueError("A verified non-self parent and child identity are required")
    clean_scopes = sorted({str(s).strip() for s in scopes if isinstance(s, str) and s.strip()})
    if not clean_scopes or len(clean_scopes) > 64 or any(len(s) > 128 for s in clean_scopes):
        raise ValueError("Provide 1-64 valid scopes (maximum 128 characters each)")
    if not isinstance(ttl_seconds, int) or ttl_seconds < 30 or ttl_seconds > 86400:
        raise ValueError("TTL must be between 30 and 86400 seconds")
    now = time.time()
    parent = get_delegation(parent_delegation_id, tenant_id) if parent_delegation_id else None
    if parent_delegation_id:
        if not parent or parent["child_agent_id"] != parent_agent_id or parent["org_id"] != org_id:
            raise PermissionError("Parent delegation does not belong to the authenticated parent agent")
        if not authorize_delegation(parent_delegation_id, tenant_id=tenant_id, child_agent_id=parent_agent_id, scope=clean_scopes[0], now=now):
            raise PermissionError("Parent delegation is expired, revoked or out of scope")
        if not all(_scope_matches(parent["scopes"], s) for s in clean_scopes):
            raise PermissionError("Child scopes must be a subset of parent authority")
        if now + ttl_seconds > parent["expires_at"]:
            raise PermissionError("Child delegation cannot outlive its parent authority")
        root_id = parent["root_delegation_id"]
        generation = parent["generation"] + 1
    else:
        # A root agent cannot mint authority from nothing. Operators must
        # explicitly configure the maximum scopes that root agents may delegate.
        import os
        configured = {
            value.strip() for value in os.getenv(
                "AGENTGUARD_DELEGABLE_SCOPES", ""
            ).split(",") if value.strip()
        }
        if not configured or not all(_scope_matches(sorted(configured), scope) for scope in clean_scopes):
            raise PermissionError(
                "Root delegation is disabled or exceeds AGENTGUARD_DELEGABLE_SCOPES"
            )
        root_id = ""
        generation = 0
    delegation_id = "dlg_" + secrets.token_urlsafe(18)
    if not root_id:
        root_id = delegation_id
    _run("""INSERT INTO agent_delegations
    (delegation_id, tenant_id, org_id, parent_agent_id, child_agent_id,
     parent_delegation_id, root_delegation_id, scopes, created_at, expires_at,
     revoked_at, revoked_by, generation)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)""",
         (delegation_id, tenant_id, org_id, parent_agent_id, child_agent_id,
          parent_delegation_id, root_id, json.dumps(clean_scopes), now, now + ttl_seconds, generation), commit=True)
    _audit(tenant_id, org_id, actor_id, "delegation.granted", delegation_id,
           {"parent_agent_id": parent_agent_id, "child_agent_id": child_agent_id, "scopes": clean_scopes, "expires_at": now + ttl_seconds, "generation": generation})
    return get_delegation(delegation_id, tenant_id)


def revoke_tree(delegation_id: str, *, tenant_id: str, org_id: str, actor_id: str) -> list[str]:
    root = get_delegation(delegation_id, tenant_id)
    if not root or root["org_id"] != org_id:
        raise KeyError("Delegation not found")
    # Walk the descendant graph; update every node in one DB transaction.
    rows = list_delegations(tenant_id, org_id, 500)
    children: dict[str, list[str]] = {}
    for item in rows:
        if item["parent_delegation_id"]:
            children.setdefault(item["parent_delegation_id"], []).append(item["delegation_id"])
    pending, affected, seen = [delegation_id], [], set()
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        affected.append(current)
        pending.extend(children.get(current, []))
    conn = get_db()
    try:
        cur = conn.cursor()
        ph = "%s" if is_postgres() else "?"
        for item_id in affected:
            cur.execute(f"UPDATE agent_delegations SET revoked_at = {ph}, revoked_by = {ph} WHERE delegation_id = {ph} AND tenant_id = {ph} AND revoked_at IS NULL", (time.time(), actor_id, item_id, tenant_id))
        conn.commit()
    finally:
        conn.close()
    _audit(tenant_id, org_id, actor_id, "delegation.tree_revoked", delegation_id, {"revoked_delegations": affected})
    return affected


def _audit(tenant_id: str, org_id: str, actor_id: str, event_type: str, resource_id: str, details: dict):
    _run("""INSERT INTO governance_events
    (event_id, tenant_id, org_id, actor_id, event_type, resource_id, details, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
         ("gev_" + secrets.token_hex(12), tenant_id, org_id, actor_id, event_type, resource_id, json.dumps(details), time.time()), commit=True)


def list_governance_events(tenant_id: str, org_id: str, limit: int = 250):
    rows = _run("SELECT event_id, actor_id, event_type, resource_id, details, created_at FROM governance_events WHERE tenant_id = ? AND org_id = ? ORDER BY created_at DESC LIMIT ?", (tenant_id, org_id, min(max(limit, 1), 500)), "all") or []
    return [{"event_id": r[0], "actor_id": r[1], "event_type": r[2], "resource_id": r[3], "details": json.loads(r[4]), "created_at": r[5]} for r in rows]


def get_lineage(tenant_id: str, org_id: str):
    items = list_delegations(tenant_id, org_id, 500)
    by_id = {i["delegation_id"]: i for i in items}
    nodes, edges = {}, []
    for item in items:
        for agent_id in (item["parent_agent_id"], item["child_agent_id"]):
            nodes[agent_id] = {"id": agent_id, "kind": "agent"}
        edges.append({"source": item["parent_agent_id"], "target": item["child_agent_id"],
                      "delegation_id": item["delegation_id"], "parent_delegation_id": item["parent_delegation_id"],
                      "scopes": item["scopes"], "revoked": item["revoked_at"] is not None,
                      "expired": item["expires_at"] <= time.time(), "generation": item["generation"]})
    return {"nodes": list(nodes.values()), "edges": edges}


def set_permission_override(*, tenant_id: str, org_id: str, role: str, permission: str,
                            allowed: bool, actor_id: str):
    from agentguard.identity import Role, PERMISSIONS
    if role not in {r.value for r in Role if r.value != "agent"}:
        raise ValueError("Unknown human role")
    if permission not in {p for perms in PERMISSIONS.values() for p in perms}:
        raise ValueError("Unknown permission")
    override_id = "rbac_" + secrets.token_hex(12)
    now = time.time()
    _run("""INSERT INTO role_permission_overrides
    (override_id, tenant_id, org_id, role, permission, allowed, updated_by, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(tenant_id, org_id, role, permission) DO UPDATE SET
    allowed = excluded.allowed, updated_by = excluded.updated_by, updated_at = excluded.updated_at""",
         (override_id, tenant_id, org_id, role, permission, int(allowed), actor_id, now), commit=True)
    _audit(tenant_id, org_id, actor_id, "rbac.permission_updated", f"{role}:{permission}", {"role": role, "permission": permission, "allowed": allowed})
    return {"role": role, "permission": permission, "allowed": allowed, "updated_at": now}


def permission_override(tenant_id: str, org_id: str, role: str, permission: str):
    row = _run("SELECT allowed FROM role_permission_overrides WHERE tenant_id = ? AND org_id = ? AND role = ? AND permission = ?", (tenant_id, org_id, role, permission), "one")
    return None if not row else bool(row[0])


def list_permission_overrides(tenant_id: str, org_id: str):
    rows = _run("SELECT role, permission, allowed, updated_by, updated_at FROM role_permission_overrides WHERE tenant_id = ? AND org_id = ? ORDER BY role, permission", (tenant_id, org_id), "all") or []
    return [{"role": r[0], "permission": r[1], "allowed": bool(r[2]), "updated_by": r[3], "updated_at": r[4]} for r in rows]

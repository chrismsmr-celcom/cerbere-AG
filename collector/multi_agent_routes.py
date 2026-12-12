"""Control-plane APIs for agent authority, lineage and human RBAC."""

from __future__ import annotations

import json
import time
import uuid
from functools import wraps

from flask import Blueprint, jsonify, request

from agentguard.delegation import DelegationError, DelegationRegistry
from collector.auth import resolve_full_identity
from collector.db import get_conn, is_postgres
from collector.migrations import ensure_migrated

security_bp = Blueprint("multi_agent_security", __name__, url_prefix="/api/security")
registry = DelegationRegistry()


def _require_auth(view):
    """Flask view decorator backed by the auth package's boolean check."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        from collector import auth as auth_package

        if not auth_package.require_auth():
            return jsonify({"error": "Unauthorized"}), 401
        return view(*args, **kwargs)

    return wrapped


def _sql(conn, sql, params=()):
    cur = conn.cursor()
    cur.execute(sql.replace("?", "%s") if is_postgres() else sql, params)
    return cur


def _permission_allowed(identity, permission):
    if (
        identity is None
        or getattr(identity.identity_type, "value", identity.identity_type) != "user"
    ):
        return False
    try:
        ensure_migrated()
        conn = get_conn()
        try:
            row = _sql(
                conn,
                "SELECT effect FROM user_permission_overrides WHERE tenant_id=? AND org_id=? AND user_id=? AND permission=?",
                (identity.tenant_id, identity.org_id, identity.subject_id, permission),
            ).fetchone()
        finally:
            conn.close()
        if row is not None:
            return row[0] == "allow"
        from agentguard.identity import role_has_permission

        return role_has_permission(identity.role, permission)
    except Exception:
        return False


def _identity():
    identity = resolve_full_identity()
    if not identity:
        return None
    if getattr(identity.identity_type, "value", identity.identity_type) != "user":
        return None
    return identity


def _delegation_dict(item):
    return {
        "delegation_id": item.delegation_id,
        "tenant_id": item.tenant_id,
        "org_id": item.org_id,
        "parent_agent_id": item.parent_agent_id,
        "child_agent_id": item.child_agent_id,
        "scopes": sorted(item.scopes),
        "expires_at": item.expires_at,
        "created_at": item.created_at,
        "parent_delegation_id": item.parent_delegation_id,
        "revoked_at": item.revoked_at,
        "active": item.revoked_at is None and item.expires_at > time.time(),
    }


@security_bp.get("/delegations")
@_require_auth
def list_delegations():
    identity = resolve_full_identity()
    if not _permission_allowed(identity, "delegations:read"):
        return jsonify(
            {"error": "Forbidden", "required_permission": "delegations:read"}
        ), 403
    return jsonify(
        {
            "delegations": [
                _delegation_dict(x)
                for x in registry.list(identity.tenant_id, org_id=identity.org_id)
            ],
            "can_manage": _permission_allowed(identity, "delegations:manage"),
        }
    )


@security_bp.post("/delegations")
@_require_auth
def create_delegation():
    identity = resolve_full_identity()
    if identity is None:
        return jsonify({"error": "authenticated identity required"}), 401
    identity_type = getattr(identity.identity_type, "value", identity.identity_type)
    if identity_type == "user":
        if not _permission_allowed(identity, "delegations:manage"):
            return jsonify(
                {"error": "Forbidden", "required_permission": "delegations:manage"}
            ), 403
    elif identity_type != "agent":
        return jsonify({"error": "user or agent identity required"}), 403
    data = request.get_json(silent=True) or {}
    parent = str(data.get("parent_agent_id") or "").strip()
    child = str(data.get("child_agent_id") or "").strip()
    parent_delegation_id = str(data.get("parent_delegation_id") or "").strip() or None
    if identity_type == "agent" and (
        parent != identity.subject_id or not parent_delegation_id
    ):
        return jsonify(
            {
                "error": "agent delegation must originate from its own active delegated identity"
            }
        ), 403
    if identity_type == "user" and parent_delegation_id:
        # Human admins may configure descendants, but the registry still enforces
        # the parent-child chain and scope/expiry attenuation.
        pass
    scopes = data.get("scopes")
    if not isinstance(scopes, list) or not all(isinstance(x, str) for x in scopes):
        return jsonify({"error": "scopes must be an array of strings"}), 400
    try:
        ttl = float(data.get("ttl_seconds", 3600))
    except (TypeError, ValueError):
        return jsonify({"error": "ttl_seconds must be numeric"}), 400
    conn = get_conn()
    try:
        for agent_id in (parent, child):
            row = _sql(
                conn,
                "SELECT agent_id FROM agents WHERE agent_id=? AND tenant_id=? AND org_id=? AND active=TRUE",
                (agent_id, identity.tenant_id, identity.org_id),
            ).fetchone()
            if row is None:
                return jsonify(
                    {
                        "error": "parent and child must be active agents in your tenant and organization"
                    }
                ), 404
    finally:
        conn.close()
    try:
        item = registry.grant(
            tenant_id=identity.tenant_id,
            parent_agent_id=parent,
            child_agent_id=child,
            scopes=set(scopes),
            ttl_seconds=ttl,
            parent_delegation_id=parent_delegation_id,
            org_id=identity.org_id,
        )
    except (DelegationError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 400
    _audit(
        identity,
        "delegation.create",
        "delegation",
        item.delegation_id,
        {
            "parent_agent_id": parent,
            "child_agent_id": child,
            "scopes": sorted(item.scopes),
            "parent_delegation_id": parent_delegation_id,
        },
    )
    return jsonify({"delegation": _delegation_dict(item)}), 201


@security_bp.post("/delegations/<delegation_id>/revoke")
@_require_auth
def revoke_delegation(delegation_id):
    identity = resolve_full_identity()
    if identity is None:
        return jsonify({"error": "authenticated identity required"}), 401
    identity_type = getattr(identity.identity_type, "value", identity.identity_type)
    if identity_type == "user":
        if not _permission_allowed(identity, "delegations:manage"):
            return jsonify(
                {"error": "Forbidden", "required_permission": "delegations:manage"}
            ), 403
        target = registry.get(delegation_id)
        if (
            target is None
            or target.tenant_id != identity.tenant_id
            or target.org_id != identity.org_id
        ):
            return jsonify({"error": "delegation not found"}), 404
        conn = get_conn()
        try:
            row = _sql(
                conn,
                "SELECT agent_id FROM agents WHERE agent_id=? AND org_id=? AND tenant_id=?",
                (target.parent_agent_id, identity.org_id, identity.tenant_id),
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            return jsonify({"error": "delegation is outside your organization"}), 403
    elif identity_type == "agent":
        target = registry.get(delegation_id)
        if (
            target is None
            or target.tenant_id != identity.tenant_id
            or target.org_id != identity.org_id
            or target.parent_agent_id != identity.subject_id
        ):
            return jsonify(
                {"error": "agent may revoke only its own child delegation tree"}
            ), 403
    else:
        return jsonify({"error": "unsupported identity"}), 403
    revoked = registry.revoke(delegation_id, tenant_id=identity.tenant_id)
    if not revoked:
        return jsonify({"error": "delegation not found"}), 404
    _audit(
        identity,
        "delegation.revoke",
        "delegation",
        delegation_id,
        {"revoked_descendants": len(revoked)},
    )
    return jsonify({"revoked": revoked, "count": len(revoked)})


@security_bp.delete("/delegations/requirements/<agent_id>")
@_require_auth
def clear_delegation_requirement(agent_id):
    identity = resolve_full_identity()
    if not _permission_allowed(identity, "delegations:manage"):
        return jsonify(
            {"error": "Forbidden", "required_permission": "delegations:manage"}
        ), 403
    conn = get_conn()
    try:
        row = _sql(
            conn,
            "SELECT agent_id FROM agents WHERE agent_id=? AND tenant_id=? AND org_id=? AND active=TRUE",
            (agent_id, identity.tenant_id, identity.org_id),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return jsonify({"error": "agent not found"}), 404
    active = [
        x
        for x in registry.list(identity.tenant_id, org_id=identity.org_id)
        if x.child_agent_id == agent_id
        and x.revoked_at is None
        and x.expires_at > time.time()
    ]
    if active:
        return jsonify(
            {
                "error": "revoke or expire all incoming grants before promoting this agent"
            }
        ), 409
    changed = registry.clear_requirement(identity.tenant_id, identity.org_id, agent_id)
    if not changed:
        return jsonify(
            {
                "error": "delegation requirement could not be cleared; check for active incoming grants"
            }
        ), 409
    _audit(
        identity,
        "delegation.requirement.clear",
        "agent",
        agent_id,
        {"promoted_to_root": True},
    )
    return jsonify(
        {"agent_id": agent_id, "delegation_required": False, "changed": True}
    )


@security_bp.post("/delegations/authorize")
@_require_auth
def authorize_delegation():
    """Runtime authorization endpoint; child identity comes only from its API key."""
    identity = resolve_full_identity()
    if (
        not identity
        or getattr(identity.identity_type, "value", identity.identity_type) != "agent"
    ):
        return jsonify({"allowed": False, "error": "agent identity required"}), 403
    data = request.get_json(silent=True) or {}
    parent = str(data.get("parent_agent_id") or "").strip()
    delegation_id = str(data.get("delegation_id") or "").strip()
    scope = str(data.get("scope") or "").strip()
    if not scope or len(scope) > 256:
        return jsonify({"allowed": False, "error": "scope is required"}), 400
    if not parent and not delegation_id:
        # The server, not local environment variables, decides whether this
        # authenticated agent is allowed to operate as an independent root.
        allowed = not registry.is_required(identity.tenant_id, identity.subject_id)
        if not allowed:
            _audit(
                identity,
                "delegation.authorize.deny",
                "agent",
                identity.subject_id,
                {"reason": "delegated_context_required", "scope": scope},
            )
        return jsonify({"allowed": allowed, "delegation_required": not allowed}), (
            200 if allowed else 403
        )
    if not parent or not delegation_id:
        _audit(
            identity,
            "delegation.authorize.deny",
            "agent",
            identity.subject_id,
            {"reason": "incomplete_delegation_context", "scope": scope},
        )
        return jsonify(
            {
                "allowed": False,
                "error": "parent and delegation must be supplied together",
            }
        ), 403
    allowed = registry.authorize(
        delegation_id,
        tenant_id=identity.tenant_id,
        parent_agent_id=parent,
        child_agent_id=identity.subject_id,
        scope=scope,
        org_id=identity.org_id,
    )
    if not allowed:
        _audit(
            identity,
            "delegation.authorize.deny",
            "agent",
            identity.subject_id,
            {
                "reason": "invalid_expired_revoked_or_out_of_scope",
                "parent_agent_id": parent,
                "delegation_id": delegation_id,
                "scope": scope,
            },
        )
    return jsonify({"allowed": allowed}), (200 if allowed else 403)


@security_bp.post("/lineage")
@_require_auth
def ingest_lineage():
    identity = resolve_full_identity()
    if (
        not identity
        or getattr(identity.identity_type, "value", identity.identity_type) != "agent"
    ):
        return jsonify({"error": "agent identity required"}), 403
    data = request.get_json(silent=True) or {}
    agent_id = str(data.get("agent_id") or "")
    if agent_id != identity.subject_id:
        return jsonify(
            {"error": "event agent identity does not match authenticated principal"}
        ), 403
    parent = str(data.get("parent_agent_id") or "") or None
    delegation_id = str(data.get("delegation_id") or "") or None
    if parent and (
        not delegation_id
        or not registry.authorize(
            delegation_id,
            tenant_id=identity.tenant_id,
            parent_agent_id=parent,
            child_agent_id=agent_id,
            scope=("tools." + str(data.get("tool_name") or "").strip().lower())
            if data.get("tool_name")
            else "events.lifecycle",
            org_id=identity.org_id,
        )
    ):
        return jsonify({"error": "active lineage delegation required"}), 403
    if not parent and delegation_id:
        return jsonify({"error": "delegation ID requires parent identity"}), 400
    if not parent and registry.is_required(identity.tenant_id, agent_id):
        return jsonify(
            {"error": "delegated-only agent must include its parent grant"}
        ), 403
    data_ids = data.get("data_ids", [])
    if (
        not isinstance(data_ids, list)
        or len(data_ids) > 128
        or not all(isinstance(x, str) and len(x) <= 128 for x in data_ids)
    ):
        return jsonify({"error": "data_ids must be up to 128 opaque identifiers"}), 400
    ensure_migrated()
    conn = get_conn()
    try:
        _sql(
            conn,
            "INSERT INTO agent_lineage_events (event_id,tenant_id,org_id,trace_id,parent_agent_id,agent_id,delegation_id,event_kind,tool_name,data_ids,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                str(uuid.uuid4()),
                identity.tenant_id,
                identity.org_id,
                str(data.get("trace_id") or "")[:128] or None,
                parent,
                agent_id,
                delegation_id,
                str(data.get("event_kind") or "tool"),
                str(data.get("tool_name") or "")[:256] or None,
                json.dumps(data_ids),
                time.time(),
            ),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return jsonify({"recorded": True}), 201


@security_bp.get("/lineage")
@_require_auth
def list_lineage():
    identity = resolve_full_identity()
    if not _permission_allowed(identity, "lineage:read"):
        return jsonify(
            {"error": "Forbidden", "required_permission": "lineage:read"}
        ), 403
    ensure_migrated()
    conn = get_conn()
    try:
        rows = _sql(
            conn,
            "SELECT event_id,trace_id,parent_agent_id,agent_id,delegation_id,event_kind,tool_name,data_ids,created_at FROM agent_lineage_events WHERE tenant_id=? AND org_id=? ORDER BY created_at DESC LIMIT 250",
            (identity.tenant_id, identity.org_id),
        ).fetchall()
        provenance_rows = _sql(
            conn,
            "SELECT event_id,data_id,parent_data_ids,classification,source,transformation FROM agent_data_provenance WHERE tenant_id=? AND org_id=? ORDER BY occurred_at DESC LIMIT 2000",
            (identity.tenant_id, identity.org_id),
        ).fetchall()
    finally:
        conn.close()
    provenance_by_event = {}
    for p in provenance_rows:
        parents = json.loads(p[2] or "[]") if isinstance(p[2], str) else (p[2] or [])
        provenance_by_event.setdefault(p[0], []).append(
            {
                "data_id": p[1],
                "parent_data_ids": parents,
                "classification": p[3],
                "source": p[4],
                "transformation": p[5],
            }
        )
    events = []
    for r in rows:
        events.append(
            {
                "event_id": r[0],
                "trace_id": r[1],
                "parent_agent_id": r[2],
                "agent_id": r[3],
                "delegation_id": r[4],
                "event_kind": r[5],
                "tool_name": r[6],
                "data_ids": json.loads(r[7] or "[]")
                if isinstance(r[7], str)
                else (r[7] or []),
                "provenance": provenance_by_event.get(r[0], []),
                "created_at": r[8],
            }
        )
    return jsonify({"events": events})


@security_bp.get("/access")
@_require_auth
def access_matrix():
    identity = resolve_full_identity()
    if not _permission_allowed(identity, "rbac:manage"):
        return jsonify(
            {"error": "Forbidden", "required_permission": "rbac:manage"}
        ), 403
    from collector.authz import Action

    return jsonify(
        {
            "permissions": [x.value for x in Action],
            "roles": ["admin", "developer", "auditor", "viewer", "agent"],
        }
    )


@security_bp.get("/access/users/<user_id>")
@_require_auth
def get_user_access(user_id):
    identity = resolve_full_identity()
    if not _permission_allowed(identity, "rbac:manage"):
        return jsonify(
            {"error": "Forbidden", "required_permission": "rbac:manage"}
        ), 403
    ensure_migrated()
    conn = get_conn()
    try:
        rows = _sql(
            conn,
            "SELECT permission,effect,updated_by,updated_at FROM user_permission_overrides WHERE tenant_id=? AND org_id=? AND user_id=? ORDER BY permission",
            (identity.tenant_id, identity.org_id, user_id),
        ).fetchall()
    finally:
        conn.close()
    return jsonify(
        {
            "user_id": user_id,
            "overrides": [
                {
                    "permission": r[0],
                    "effect": r[1],
                    "updated_by": r[2],
                    "updated_at": r[3],
                }
                for r in rows
            ],
        }
    )


@security_bp.put("/access/users/<user_id>")
@_require_auth
def set_user_access(user_id):
    identity = resolve_full_identity()
    if not _permission_allowed(identity, "rbac:manage"):
        return jsonify(
            {"error": "Forbidden", "required_permission": "rbac:manage"}
        ), 403
    data = request.get_json(silent=True) or {}
    overrides = data.get("overrides")
    if not isinstance(overrides, list) or len(overrides) > 100:
        return jsonify({"error": "overrides must be an array (max 100)"}), 400
    from collector.authz import Action

    allowed = {x.value for x in Action}
    normalized = []
    for item in overrides:
        if (
            not isinstance(item, dict)
            or item.get("permission") not in allowed
            or item.get("effect") not in {"allow", "deny"}
        ):
            return jsonify({"error": "invalid permission override"}), 400
        normalized.append((item["permission"], item["effect"]))
    ensure_migrated()
    conn = get_conn()
    try:
        _sql(
            conn,
            "DELETE FROM user_permission_overrides WHERE tenant_id=? AND org_id=? AND user_id=?",
            (identity.tenant_id, identity.org_id, user_id),
        )
        for permission, effect in normalized:
            _sql(
                conn,
                "INSERT INTO user_permission_overrides (tenant_id,org_id,user_id,permission,effect,updated_by,updated_at) VALUES (?,?,?,?,?,?,?)",
                (
                    identity.tenant_id,
                    identity.org_id,
                    user_id,
                    permission,
                    effect,
                    identity.subject_id,
                    time.time(),
                ),
            )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    _audit(
        identity,
        "rbac.permissions.update",
        "user",
        user_id,
        {"override_count": len(normalized)},
    )
    return jsonify(
        {
            "user_id": user_id,
            "overrides": [{"permission": p, "effect": e} for p, e in normalized],
        }
    )


def _audit(identity, event_type, resource_type, resource_id, details):
    try:
        from collector.identity_routes import _audit_identity_event

        _audit_identity_event(
            event_type, resource_type, resource_id, event_type, details
        )
    except Exception:
        # The identity audit writer emits a critical log on failure.
        return

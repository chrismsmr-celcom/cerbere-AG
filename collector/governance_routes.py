"""Tenant-scoped APIs for delegated authority, lineage and human RBAC."""

from __future__ import annotations

import time

from flask import Blueprint, current_app, jsonify, request

from agentguard.identity import IdentityType
from collector.auth import require_auth, require_human_auth, resolve_full_identity
from collector.auth.rbac import require_permission
from collector.governance import (
    authorize_delegation,
    delete_permission_override,
    get_delegation,
    get_lineage,
    grant_delegation,
    is_delegated_agent,
    list_delegations,
    list_governance_events,
    list_permission_overrides,
    revoke_tree,
    set_permission_override,
)

governance_bp = Blueprint("governance", __name__, url_prefix="/api/governance")


def _identity():
    identity = resolve_full_identity()
    if not identity:
        return None
    return identity


def _scope():
    identity = _identity()
    if not identity:
        return None, None
    return identity.tenant_id, identity.org_id


def _human_viewer():
    if not require_human_auth():
        return None, (jsonify({"error": "Human session required"}), 401)
    identity = _identity()
    if not identity or getattr(identity.role, "value", identity.role) not in {
        "admin",
        "developer",
        "auditor",
        "viewer",
    }:
        return None, (jsonify({"error": "Human dashboard role required"}), 403)
    return identity, None


def _human_admin():
    if not require_human_auth():
        return None, (jsonify({"error": "Human session required"}), 401)
    identity = _identity()
    if not identity or getattr(identity.role, "value", identity.role) != "admin":
        return None, (jsonify({"error": "Admin role required"}), 403)
    return identity, None


@governance_bp.get("/delegations")
@require_permission("audit:view")
def delegations_list():
    _, error = _human_viewer()
    if error:
        return error
    tenant, org = _scope()
    if not tenant or not org:
        return jsonify({"error": "Identity not resolved"}), 401
    return jsonify({"delegations": list_delegations(tenant, org)})


@governance_bp.post("/delegations")
def delegations_grant():
    if not require_auth():
        return jsonify({"error": "Unauthorized"}), 401
    identity = _identity()
    if not identity or identity.identity_type != IdentityType.AGENT:
        return jsonify(
            {"error": "A verified agent API key is required to delegate authority"}
        ), 403
    body = request.get_json(silent=True) or {}
    parent_delegation_id = body.get("parent_delegation_id")
    if parent_delegation_id:
        parent_token = str(
            body.get("delegation_token")
            or request.headers.get("X-Agent-Delegation")
            or ""
        )
        try:
            claims = current_app.auth_serializer.loads(
                parent_token, salt="agentguard-delegation-v1", max_age=86400
            )
        except Exception:
            return jsonify(
                {
                    "error": "A valid parent delegation token is required for nested grants"
                }
            ), 403
        if (
            claims.get("delegation_id") != parent_delegation_id
            or claims.get("tenant_id") != identity.tenant_id
            or claims.get("org_id") != identity.org_id
            or claims.get("child_agent_id") != identity.subject_id
        ):
            return jsonify({"error": "Parent delegation token identity mismatch"}), 403
    try:
        item = grant_delegation(
            tenant_id=identity.tenant_id,
            org_id=identity.org_id,
            parent_agent_id=identity.subject_id,
            child_agent_id=str(body.get("child_agent_id") or "").strip(),
            scopes=body.get("scopes") if isinstance(body.get("scopes"), list) else [],
            ttl_seconds=body.get("ttl_seconds", 900),
            parent_delegation_id=body.get("parent_delegation_id"),
            actor_id=identity.subject_id,
        )
    except PermissionError as exc:
        return jsonify({"error": str(exc)}), 403
    except (ValueError, TypeError) as exc:
        return jsonify({"error": str(exc)}), 400
    token = current_app.auth_serializer.dumps(
        {
            "delegation_id": item["delegation_id"],
            "tenant_id": item["tenant_id"],
            "org_id": item["org_id"],
            "child_agent_id": item["child_agent_id"],
            "issued_at": time.time(),
        },
        salt="agentguard-delegation-v1",
    )
    return jsonify({"delegation": item, "delegation_token": token}), 201


@governance_bp.post("/delegations/verify")
def delegations_verify():
    if not require_auth():
        return jsonify({"error": "Unauthorized"}), 401
    identity = _identity()
    body = request.get_json(silent=True) or {}
    token = str(
        body.get("delegation_token") or request.headers.get("X-Agent-Delegation") or ""
    )
    scope = str(body.get("scope") or "")
    if not identity or identity.identity_type != IdentityType.AGENT or not scope:
        return jsonify(
            {
                "authorized": False,
                "error": "Verified agent identity and scope are required",
            }
        ), 400
    if not token:
        if is_delegated_agent(identity.tenant_id, identity.org_id, identity.subject_id):
            return jsonify(
                {
                    "authorized": False,
                    "error": "Delegated agent must present its signed authority token",
                }
            ), 403
        return jsonify({"authorized": True, "delegated": False, "scope": scope}), 200
    try:
        claims = current_app.auth_serializer.loads(
            token, salt="agentguard-delegation-v1", max_age=86400
        )
    except Exception:
        return jsonify(
            {"authorized": False, "error": "Invalid or expired delegation token"}
        ), 403
    if (
        claims.get("tenant_id") != identity.tenant_id
        or claims.get("org_id") != identity.org_id
        or claims.get("child_agent_id") != identity.subject_id
    ):
        return jsonify(
            {"authorized": False, "error": "Delegation token identity mismatch"}
        ), 403
    allowed = authorize_delegation(
        claims.get("delegation_id", ""),
        tenant_id=identity.tenant_id,
        child_agent_id=identity.subject_id,
        scope=scope,
    )
    return jsonify(
        {
            "authorized": allowed,
            "delegation_id": claims.get("delegation_id"),
            "scope": scope,
        }
    ), 200 if allowed else 403


@governance_bp.post("/delegations/<delegation_id>/revoke")
def delegations_revoke(delegation_id):
    if not require_auth():
        return jsonify({"error": "Unauthorized"}), 401
    identity = _identity()
    if not identity:
        return jsonify({"error": "Identity not resolved"}), 401
    item = get_delegation(delegation_id, identity.tenant_id)
    if not item or item["org_id"] != identity.org_id:
        return jsonify({"error": "Delegation not found"}), 404
    is_admin = (
        identity.identity_type == IdentityType.USER
        and getattr(identity.role, "value", identity.role) == "admin"
    )
    owns = (
        identity.identity_type == IdentityType.AGENT
        and item["parent_agent_id"] == identity.subject_id
    )
    if not (is_admin or owns):
        return jsonify(
            {
                "error": "Only the delegating parent agent or a tenant admin can revoke this authority"
            }
        ), 403
    revoked = revoke_tree(
        delegation_id,
        tenant_id=identity.tenant_id,
        org_id=identity.org_id,
        actor_id=identity.subject_id,
    )
    return jsonify({"revoked": revoked, "count": len(revoked)})


@governance_bp.get("/lineage")
@require_permission("audit:view")
def lineage():
    _, error = _human_viewer()
    if error:
        return error
    tenant, org = _scope()
    if not tenant or not org:
        return jsonify({"error": "Identity not resolved"}), 401
    return jsonify(get_lineage(tenant, org))


@governance_bp.post("/rbac/reset")
def rbac_reset():
    identity, error = _human_admin()
    if error:
        return error
    body = request.get_json(silent=True) or {}
    try:
        delete_permission_override(
            tenant_id=identity.tenant_id,
            org_id=identity.org_id,
            role=str(body.get("role") or ""),
            permission=str(body.get("permission") or ""),
            actor_id=identity.subject_id,
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"reset": True})


@governance_bp.get("/audit")
@require_permission("audit:view")
def governance_audit():
    _, error = _human_viewer()
    if error:
        return error
    tenant, org = _scope()
    if not tenant or not org:
        return jsonify({"error": "Identity not resolved"}), 401
    return jsonify({"events": list_governance_events(tenant, org)})


@governance_bp.get("/rbac")
@require_permission("audit:view")
def rbac_list():
    _, error = _human_viewer()
    if error:
        return error
    tenant, org = _scope()
    if not tenant or not org:
        return jsonify({"error": "Identity not resolved"}), 401
    return jsonify({"overrides": list_permission_overrides(tenant, org)})


@governance_bp.put("/rbac")
def rbac_update():
    identity, error = _human_admin()
    if error:
        return error
    body = request.get_json(silent=True) or {}
    try:
        item = set_permission_override(
            tenant_id=identity.tenant_id,
            org_id=identity.org_id,
            role=str(body.get("role") or ""),
            permission=str(body.get("permission") or ""),
            allowed=body.get("allowed") is True,
            actor_id=identity.subject_id,
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(item)

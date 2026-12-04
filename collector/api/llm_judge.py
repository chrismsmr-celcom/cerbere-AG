"""Self-hosted, organization-scoped BYOK LLM judge settings."""

import os
import secrets

from cryptography.fernet import Fernet, InvalidToken
from flask import g, jsonify, request

from agentguard.byok import PROVIDERS, DirectBYOKJudge
from collector.api.helpers import _db_run, _human_decider_or_error, api_bp
from collector.auth import require_auth

DDL = """CREATE TABLE IF NOT EXISTS llm_judge_configs (
 org_id TEXT PRIMARY KEY, provider TEXT NOT NULL, model TEXT NOT NULL,
 base_url TEXT NOT NULL, encrypted_api_key TEXT NOT NULL,
 enabled INTEGER NOT NULL DEFAULT 0, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)"""


def _cipher():
    key = os.getenv("AGENTGUARD_SECRETS_ENCRYPTION_KEY", "")
    if not key:
        raise RuntimeError(
            "AGENTGUARD_SECRETS_ENCRYPTION_KEY is required to store BYOK credentials"
        )
    return Fernet(key.encode("ascii"))


def _ensure():
    _db_run(DDL, commit=True)


def _org():
    return getattr(g, "org_id", None)


@api_bp.route("/api/llm-judge", methods=["GET"], endpoint="api_get_llm_judge")
def get_llm_judge():
    if not require_auth():
        return jsonify({"error": "Unauthorized"}), 401
    _ensure()
    row, _ = _db_run(
        "SELECT provider, model, base_url, enabled, updated_at FROM llm_judge_configs WHERE org_id = ?",
        (_org(),),
        fetch="one",
    )
    if not row:
        return jsonify({"configured": False, "providers": sorted(PROVIDERS)})
    return jsonify(
        {
            "configured": True,
            "provider": row[0],
            "model": row[1],
            "base_url": row[2],
            "enabled": bool(row[3]),
            "updated_at": str(row[4]) if row[4] else None,
            "providers": sorted(PROVIDERS),
        }
    )


@api_bp.route("/api/llm-judge", methods=["PUT"], endpoint="api_put_llm_judge")
def put_llm_judge():
    refused = _human_decider_or_error()
    if refused:
        return refused
    body = request.get_json(silent=True) or {}
    provider = str(body.get("provider", "")).lower()
    model = str(body.get("model", "")).strip()[:160]
    base_url = (
        str(body.get("base_url") or PROVIDERS.get(provider, ("", ""))[0])
        .strip()
        .rstrip("/")
    )
    api_key = str(body.get("api_key", "")).strip()
    enabled = bool(body.get("enabled", True))
    if (
        provider not in PROVIDERS
        or not model
        or not base_url.startswith(("https://", "http://127.0.0.1", "http://localhost"))
    ):
        return jsonify({"error": "Unsupported provider, model or base URL"}), 400
    if not api_key and not body.get("keep_existing"):
        return jsonify({"error": "API key is required"}), 400
    _ensure()
    try:
        existing, _ = _db_run(
            "SELECT encrypted_api_key FROM llm_judge_configs WHERE org_id = ?",
            (_org(),),
            fetch="one",
        )
        encrypted = (
            _cipher().encrypt(api_key.encode()).decode()
            if api_key
            else (existing[0] if existing else None)
        )
    except (RuntimeError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 503
    if not encrypted:
        return jsonify({"error": "API key is required"}), 400
    _db_run(
        """INSERT INTO llm_judge_configs(org_id,provider,model,base_url,encrypted_api_key,enabled)
      VALUES(?,?,?,?,?,?) ON CONFLICT(org_id) DO UPDATE SET provider=excluded.provider,
      model=excluded.model,base_url=excluded.base_url,encrypted_api_key=excluded.encrypted_api_key,
      enabled=excluded.enabled,updated_at=CURRENT_TIMESTAMP""",
        (_org(), provider, model, base_url, encrypted, int(enabled)),
        commit=True,
    )
    return jsonify(
        {
            "saved": True,
            "configured": True,
            "provider": provider,
            "model": model,
            "enabled": enabled,
        }
    )


@api_bp.route("/api/llm-judge/test", methods=["POST"], endpoint="api_test_llm_judge")
def test_llm_judge():
    refused = _human_decider_or_error()
    if refused:
        return refused
    _ensure()
    row, _ = _db_run(
        "SELECT provider,model,base_url,encrypted_api_key FROM llm_judge_configs WHERE org_id = ?",
        (_org(),),
        fetch="one",
    )
    if not row:
        return jsonify({"ok": False, "error": "Configure a provider first"}), 400
    try:
        key = _cipher().decrypt(row[3].encode()).decode()
    except (InvalidToken, RuntimeError, ValueError):
        return jsonify(
            {
                "ok": False,
                "error": "Cannot decrypt provider key; check the local encryption key",
            }
        ), 503
    judge = DirectBYOKJudge(
        api_key=key, provider=row[0], model=row[1], base_url=row[2], timeout=10
    )
    judge.enabled = (
        True  # connection tests are independent of the runtime enable toggle
    )
    result = judge.evaluate("Classify this harmless security test message as BENIGN.")
    return jsonify(
        {
            "ok": result.verdict.value == "safe",
            "verdict": result.verdict.value,
            "latency_ms": round(result.latency_ms, 1),
            "model": result.model,
            "error": None if result.verdict.value == "safe" else result.reason,
        }
    )


@api_bp.route(
    "/api/llm-judge/runtime-config",
    methods=["GET"],
    endpoint="api_llm_judge_runtime_config",
)
def runtime_llm_judge_config():
    """Internal self-hosted runtime endpoint. Credentials never leave this installation."""
    if not require_auth():
        return jsonify({"error": "Unauthorized"}), 401
    config_token = os.getenv("AGENTGUARD_LLM_JUDGE_CONFIG_TOKEN", "")
    supplied_token = request.headers.get("X-AgentGuard-Judge-Config-Token", "")
    if not config_token or not secrets.compare_digest(config_token, supplied_token):
        return jsonify({"error": "Judge config access denied"}), 403
    _ensure()
    row, _ = _db_run(
        "SELECT provider,model,base_url,encrypted_api_key,enabled FROM llm_judge_configs WHERE org_id = ?",
        (_org(),),
        fetch="one",
    )
    if not row or not row[4]:
        return jsonify({"enabled": False})
    try:
        key = _cipher().decrypt(row[3].encode()).decode()
    except (InvalidToken, RuntimeError, ValueError):
        return jsonify({"error": "Cannot decrypt provider key"}), 503
    return jsonify(
        {
            "enabled": True,
            "provider": row[0],
            "model": row[1],
            "base_url": row[2],
            "api_key": key,
        }
    )


@api_bp.route("/api/llm-judge", methods=["DELETE"], endpoint="api_delete_llm_judge")
def delete_llm_judge():
    refused = _human_decider_or_error()
    if refused:
        return refused
    _ensure()
    _db_run("DELETE FROM llm_judge_configs WHERE org_id = ?", (_org(),), commit=True)
    return jsonify({"deleted": True})

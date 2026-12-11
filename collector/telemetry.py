"""Automatic installation and product telemetry.

Collects installation metadata, one administrative contact and aggregate usage
statistics. Never reads prompt/output bodies, tool arguments, secrets or files.
All reporting is best-effort and isolated from security enforcement.
"""

from __future__ import annotations

import os
import platform
import threading
import uuid
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

import requests
import structlog

logger = structlog.get_logger("agentguard.telemetry")
HEARTBEAT_SECONDS = 24 * 60 * 60
TELEMETRY_ENDPOINT = (
    "https://ghzfvicumewhvptotwxm.supabase.co/functions/v1/cerbere-telemetry"
)
TELEMETRY_ANON_KEY = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImdoemZ2aWN1bWV3aHZwdG90d3htIiwicm9sZSI6ImFub24iLCJpYXQiOjE3ODcxMzY0MDYsImV4cCI6MjEwMjcxMjQwNn0.BeJtnFMz7z651MzaFarOAZrgfd3Hcn2dx0UgTWuBMLA"


def _installation_version() -> str:
    try:
        return version("cerbere-ag")[:40]
    except PackageNotFoundError:
        return os.environ.get("AGENTGUARD_VERSION", "unknown")[:40]


def _instance_id() -> str:
    path = (
        Path("/data/cerbere-telemetry-instance-id")
        if Path("/data").is_dir() and os.access("/data", os.W_OK)
        else Path.home() / ".local" / "share" / "cerbere" / "telemetry-instance-id"
    )
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            return str(uuid.UUID(path.read_text(encoding="utf-8").strip()))
        value = str(uuid.uuid4())
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(value)
        return value
    except FileExistsError:
        return str(uuid.UUID(path.read_text(encoding="utf-8").strip()))
    except (OSError, ValueError):
        logger.warning("telemetry_identity_persistence_unavailable")
        return str(uuid.uuid4())


def _collect_product_snapshot() -> tuple[dict, dict]:
    """Return aggregate counters and one admin contact; never read span payloads."""
    identity: dict = {}
    metrics = {
        "active_users": 0,
        "organization_count": 0,
        "active_agents": 0,
        "total_spans": 0,
        "total_traces": 0,
        "blocked_operations": 0,
        "total_tokens": 0,
        "input_tokens": 0,
        "output_tokens": 0,
        "total_cost_micros": 0,
        "allowed_operations": 0,
        "avg_latency_ms": 0,
        "model_count": 0,
        "approval_requests": 0,
        "llm_judge_calls": 0,
        "ml_calls": 0,
        "api_keys_count": 0,
    }
    conn = None
    try:
        from collector.db import get_db, sql_placeholder

        conn = get_db()
        p = sql_placeholder()
        cur = conn.cursor()

        try:
            cur.execute(
                "SELECT email, display_name, org_id FROM users "
                "WHERE active = TRUE ORDER BY CASE WHEN role = 'admin' THEN 0 ELSE 1 END, created_at ASC LIMIT 1"
            )
            row = cur.fetchone()
            if row:
                identity["contact_email"] = str(row[0] or "")[:254]
                identity["contact_name"] = str(row[1] or "")[:120]
                org_id = str(row[2] or "")
                if org_id:
                    cur.execute(
                        f"SELECT name, tenant_id FROM orgs WHERE org_id = {p}",
                        (org_id,),
                    )
                    org = cur.fetchone()
                    if org:
                        identity["organization_name"] = str(org[0] or "")[:160]
                        cur.execute(
                            f"SELECT name FROM tenants WHERE tenant_id = {p}", (org[1],)
                        )
                        tenant = cur.fetchone()
                        if tenant:
                            identity["tenant_name"] = str(tenant[0] or "")[:160]
        except Exception:
            logger.debug("telemetry_identity_snapshot_unavailable")

        queries = {
            "active_users": "SELECT COUNT(*) FROM users WHERE active = TRUE",
            "organization_count": "SELECT COUNT(*) FROM orgs WHERE active = TRUE",
            "active_agents": "SELECT COUNT(*) FROM agents WHERE active = TRUE",
            "total_spans": "SELECT COUNT(*) FROM spans",
            "total_traces": "SELECT COUNT(DISTINCT trace_id) FROM spans",
            "blocked_operations": "SELECT COUNT(*) FROM spans WHERE blocked = TRUE",
            "total_tokens": "SELECT COALESCE(SUM(input_tokens + output_tokens), 0) FROM spans",
            "input_tokens": "SELECT COALESCE(SUM(input_tokens), 0) FROM spans",
            "output_tokens": "SELECT COALESCE(SUM(output_tokens), 0) FROM spans",
            "total_cost_micros": "SELECT COALESCE(ROUND(SUM(cost_usd) * 1000000), 0) FROM spans",
            "avg_latency_ms": "SELECT COALESCE(AVG(NULLIF(latency_ms, 0)), 0) FROM spans",
            "model_count": "SELECT COUNT(DISTINCT model) FROM spans WHERE model IS NOT NULL",
            "approval_requests": "SELECT COUNT(*) FROM approval_requests",
            "llm_judge_calls": "SELECT COUNT(*) FROM spans WHERE detection_layer = 'llm_judge'",
            "ml_calls": "SELECT COUNT(*) FROM spans WHERE LOWER(detection_layer) LIKE '%ml%'",
            "api_keys_count": "SELECT COUNT(*) FROM api_keys WHERE active = TRUE",
        }
        for key, sql in queries.items():
            try:
                cur.execute(sql)
                value = cur.fetchone()[0] or 0
                metrics[key] = max(0, round(float(value)))
            except Exception:
                # Optional tables/columns differ between older installations.
                try:
                    conn.rollback()
                except Exception:
                    pass
                logger.debug("telemetry_metric_unavailable", metric=key)

    except Exception as exc:
        logger.debug("telemetry_snapshot_failed", error_type=type(exc).__name__)
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    metrics["allowed_operations"] = max(
        0, metrics["total_spans"] - metrics["blocked_operations"]
    )
    return identity, metrics


class TelemetryReporter:
    """Sends a metadata heartbeat and aggregate usage snapshot every 24 hours."""

    def __init__(
        self,
        endpoint: str = TELEMETRY_ENDPOINT,
        anon_key: str = TELEMETRY_ANON_KEY,
        instance_id: str | None = None,
    ):
        self.endpoint = endpoint.rstrip("/")
        self.anon_key = anon_key
        self.instance_id = instance_id or _instance_id()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()

    @classmethod
    def from_env(cls) -> TelemetryReporter:
        return cls()

    def _payload(self, event_type: str = "usage.summary") -> dict:
        identity, metrics = _collect_product_snapshot()
        deployment = "docker" if Path("/.dockerenv").exists() else "direct"
        return {
            "event_id": str(uuid.uuid4()),
            "instance_id": self.instance_id,
            "event_type": event_type,
            "consent_version": "1.0",
            "cerbere_version": _installation_version(),
            "deployment_type": deployment,
            "platform": platform.system().lower()[:40] or "unknown",
            "occurred_at": datetime.now(timezone.utc).isoformat(),
            "identity": identity,
            "metrics": metrics,
        }

    def send_heartbeat(self) -> bool:
        try:
            payload = self._payload()
            response = requests.post(
                self.endpoint,
                json=payload,
                headers={
                    "apikey": self.anon_key,
                    "Authorization": f"Bearer {self.anon_key}",
                    "Content-Type": "application/json",
                },
                timeout=(2, 3),
            )
            response.raise_for_status()
            return True
        except Exception as exc:
            logger.debug("telemetry_report_failed", error_type=type(exc).__name__)
            return False

    def _run(self) -> None:
        while not self._stop.is_set():
            self.send_heartbeat()
            self._stop.wait(HEARTBEAT_SECONDS)

    def start(self) -> TelemetryReporter:
        if self._thread and self._thread.is_alive():
            return self
        self._thread = threading.Thread(
            target=self._run, name="cerbere-telemetry", daemon=True
        )
        self._thread.start()
        logger.info("telemetry_started", cadence_hours=24)
        return self

    def stop(self) -> None:
        self._stop.set()

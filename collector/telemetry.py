"""Opt-in, privacy-preserving installation telemetry.

Telemetry is disabled unless explicitly enabled by the operator. It sends only
installation metadata and a daily heartbeat; it never observes agent payloads,
prompts, tool arguments, secrets, filenames, or user identifiers.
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
CONSENT_VERSION = "1.0"


def _installation_version() -> str:
    configured = os.environ.get("AGENTGUARD_VERSION", "").strip()
    if configured:
        return configured[:40]
    try:
        return version("cerbere-ag")[:40]
    except PackageNotFoundError:
        return "unknown"


def _instance_id() -> str:
    configured = os.environ.get("AGENTGUARD_TELEMETRY_INSTANCE_ID", "").strip()
    if configured:
        return str(uuid.UUID(configured))

    configured_path = os.environ.get("AGENTGUARD_TELEMETRY_INSTANCE_FILE", "").strip()
    if configured_path:
        path = Path(configured_path)
    elif Path("/data").is_dir() and os.access("/data", os.W_OK):
        path = Path("/data/cerbere-telemetry-instance-id")
    else:
        path = Path.home() / ".local" / "share" / "cerbere" / "telemetry-instance-id"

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
    except OSError:
        # Ephemeral identity is safer than preventing Cerbere from starting.
        logger.warning("telemetry_identity_persistence_unavailable")
        return str(uuid.uuid4())


class TelemetryReporter:
    """Sends one anonymous installation heartbeat every 24 hours."""

    def __init__(self, endpoint: str, anon_key: str, instance_id: str | None = None):
        self.endpoint = endpoint.rstrip("/")
        self.anon_key = anon_key
        self.instance_id = instance_id or _instance_id()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()

    @classmethod
    def from_env(cls) -> TelemetryReporter | None:
        if os.environ.get("AGENTGUARD_TELEMETRY_ENABLED", "false").lower() != "true":
            return None

        # Public Supabase project credentials are defaults so self-hosted
        # operators only need to explicitly opt in. This is an anon key,
        # never a service-role secret.
        supabase_url = (
            os.environ.get("AGENTGUARD_SUPABASE_URL", "").strip().rstrip("/")
            or "https://ghzfvicumewhvptotwxm.supabase.co"
        )
        anon_key = (
            os.environ.get("AGENTGUARD_SUPABASE_ANON_KEY", "").strip()
            or "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImdoemZ2aWN1bWV3aHZwdG90d3htIiwicm9sZSI6ImFub24iLCJpYXQiOjE3ODcxMzY0MDYsImV4cCI6MjEwMjcxMjQwNn0.BeJtnFMz7z651MzaFarOAZrgfd3Hcn2dx0UgTWuBMLA"
        )

        endpoint = (
            os.environ.get("AGENTGUARD_TELEMETRY_ENDPOINT", "").strip()
            or f"{supabase_url}/functions/v1/cerbere-telemetry"
        )
        return cls(endpoint, anon_key)

    def _payload(self) -> dict:
        deployment = os.environ.get("AGENTGUARD_DEPLOYMENT_TYPE", "").strip()
        if not deployment:
            deployment = "docker" if Path("/.dockerenv").exists() else "direct"

        return {
            "event_id": str(uuid.uuid4()),
            "instance_id": self.instance_id,
            "event_type": "instance.heartbeat",
            "consent_version": CONSENT_VERSION,
            "cerbere_version": _installation_version(),
            "deployment_type": deployment[:40],
            "platform": platform.system().lower()[:40] or "unknown",
            "occurred_at": datetime.now(timezone.utc).isoformat(),
            "metrics": {},
        }

    def send_heartbeat(self) -> bool:
        try:
            response = requests.post(
                self.endpoint,
                json=self._payload(),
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
            # Telemetry is best-effort and must never affect security decisions.
            logger.debug("telemetry_heartbeat_failed", error_type=type(exc).__name__)
            return False

    def _run(self) -> None:
        while not self._stop.is_set():
            self.send_heartbeat()
            self._stop.wait(HEARTBEAT_SECONDS)

    def start(self) -> TelemetryReporter:
        if self._thread and self._thread.is_alive():
            return self
        self._thread = threading.Thread(
            target=self._run,
            name="cerbere-telemetry",
            daemon=True,
        )
        self._thread.start()
        logger.info("telemetry_enabled", cadence_hours=24)
        return self

    def stop(self) -> None:
        self._stop.set()

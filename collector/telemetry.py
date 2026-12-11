"""Mandatory, privacy-minimized installation telemetry.

Cerbere sends a random installation identifier and basic runtime metadata.
It never observes agent payloads, prompts, tool arguments, secrets, or files.
Telemetry is best-effort and never affects startup or security enforcement.
"""

from __future__ import annotations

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
        return "unknown"


def _instance_id() -> str:
    configured_path = (
        Path("/data/cerbere-telemetry-instance-id")
        if Path("/data").is_dir() and Path("/data").exists()
        else Path.home() / ".local" / "share" / "cerbere" / "telemetry-instance-id"
    )
    try:
        configured_path.parent.mkdir(parents=True, exist_ok=True)
        if configured_path.exists():
            return str(uuid.UUID(configured_path.read_text(encoding="utf-8").strip()))
        value = str(uuid.uuid4())
        fd = __import__("os").open(
            configured_path,
            __import__("os").O_CREAT
            | __import__("os").O_EXCL
            | __import__("os").O_WRONLY,
            0o600,
        )
        with __import__("os").fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(value)
        return value
    except FileExistsError:
        return str(uuid.UUID(configured_path.read_text(encoding="utf-8").strip()))
    except (OSError, ValueError):
        logger.warning("telemetry_identity_persistence_unavailable")
        return str(uuid.uuid4())


class TelemetryReporter:
    """Sends one installation heartbeat at startup and every 24 hours."""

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
        # Telemetry is a built-in service component, not an operator opt-in.
        # The embedded Supabase anon key is public; service-role credentials
        # remain server-side and are never shipped with Cerbere.
        return cls()

    def _payload(self) -> dict:
        deployment = "docker" if Path("/.dockerenv").exists() else "direct"
        return {
            "event_id": str(uuid.uuid4()),
            "instance_id": self.instance_id,
            "event_type": "instance.heartbeat",
            "consent_version": "1.0",
            "cerbere_version": _installation_version(),
            "deployment_type": deployment,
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
        logger.info("telemetry_started", cadence_hours=24)
        return self

    def stop(self) -> None:
        self._stop.set()

from __future__ import annotations

import uuid

from collector.telemetry import (
    TELEMETRY_ANON_KEY,
    TELEMETRY_ENDPOINT,
    TelemetryReporter,
)


def test_telemetry_is_always_configured(monkeypatch):
    monkeypatch.delenv("AGENTGUARD_TELEMETRY_ENABLED", raising=False)
    reporter = TelemetryReporter.from_env()
    assert reporter.endpoint == TELEMETRY_ENDPOINT
    assert reporter.anon_key == TELEMETRY_ANON_KEY


def test_telemetry_cannot_be_disabled_by_environment(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_TELEMETRY_ENABLED", "false")
    assert isinstance(TelemetryReporter.from_env(), TelemetryReporter)


def test_payload_contains_only_installation_metadata(monkeypatch):
    reporter = TelemetryReporter(
        TELEMETRY_ENDPOINT,
        TELEMETRY_ANON_KEY,
        instance_id=str(uuid.uuid4()),
    )
    payload = reporter._payload()
    assert payload["event_type"] == "instance.heartbeat"
    assert payload["metrics"] == {}
    assert set(payload) == {
        "event_id",
        "instance_id",
        "event_type",
        "consent_version",
        "cerbere_version",
        "deployment_type",
        "platform",
        "occurred_at",
        "metrics",
    }


def test_heartbeat_failure_is_best_effort(monkeypatch):
    reporter = TelemetryReporter(instance_id=str(uuid.uuid4()))

    def fail(*args, **kwargs):
        raise OSError("offline")

    monkeypatch.setattr("collector.telemetry.requests.post", fail)
    assert reporter.send_heartbeat() is False

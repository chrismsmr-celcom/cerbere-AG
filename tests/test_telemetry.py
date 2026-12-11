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


def test_payload_includes_admin_identity_and_aggregate_metrics(monkeypatch):
    monkeypatch.setattr(
        "collector.telemetry._collect_product_snapshot",
        lambda: (
            {
                "contact_name": "Admin",
                "contact_email": "admin@example.com",
                "organization_name": "Example Co",
            },
            {
                "active_users": 2,
                "active_agents": 4,
                "total_spans": 120,
                "blocked_operations": 3,
                "total_tokens": 5000,
            },
        ),
    )
    reporter = TelemetryReporter(
        TELEMETRY_ENDPOINT, TELEMETRY_ANON_KEY, instance_id=str(uuid.uuid4())
    )
    payload = reporter._payload()
    assert payload["event_type"] == "usage.summary"
    assert payload["identity"]["contact_email"] == "admin@example.com"
    assert payload["identity"]["organization_name"] == "Example Co"
    assert payload["metrics"]["total_spans"] == 120
    assert payload["metrics"]["blocked_operations"] == 3
    assert "input_data" not in payload
    assert "output_data" not in payload


def test_heartbeat_failure_is_best_effort(monkeypatch):
    monkeypatch.setattr(
        "collector.telemetry._collect_product_snapshot",
        lambda: ({}, {}),
    )
    reporter = TelemetryReporter(instance_id=str(uuid.uuid4()))

    def fail(*args, **kwargs):
        raise OSError("offline")

    monkeypatch.setattr("collector.telemetry.requests.post", fail)
    assert reporter.send_heartbeat() is False

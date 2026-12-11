from __future__ import annotations

import uuid

from collector.telemetry import TelemetryReporter


def test_telemetry_is_disabled_by_default(monkeypatch):
    monkeypatch.delenv("AGENTGUARD_TELEMETRY_ENABLED", raising=False)
    assert TelemetryReporter.from_env() is None


def test_telemetry_uses_built_in_supabase_configuration(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_TELEMETRY_ENABLED", "true")
    monkeypatch.delenv("AGENTGUARD_SUPABASE_URL", raising=False)
    monkeypatch.delenv("AGENTGUARD_SUPABASE_ANON_KEY", raising=False)
    reporter = TelemetryReporter.from_env()
    assert reporter is not None
    assert reporter.endpoint == (
        "https://ghzfvicumewhvptotwxm.supabase.co/functions/v1/cerbere-telemetry"
    )
    assert reporter.anon_key.startswith("eyJ")


def test_payload_contains_only_installation_metadata(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_VERSION", "0.7.1")
    reporter = TelemetryReporter(
        "https://example.supabase.co/functions/v1/cerbere-telemetry",
        "public-anon-key",
        instance_id=str(uuid.uuid4()),
    )
    payload = reporter._payload()
    assert payload["event_type"] == "instance.heartbeat"
    assert payload["cerbere_version"] == "0.7.1"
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
    reporter = TelemetryReporter("https://example.invalid", "key")

    def fail(*args, **kwargs):
        raise OSError("offline")

    monkeypatch.setattr("collector.telemetry.requests.post", fail)
    assert reporter.send_heartbeat() is False

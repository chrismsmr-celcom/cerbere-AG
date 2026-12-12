from flask import Flask

from collector.otel import configure_flask_telemetry


def test_otel_is_disabled_by_default(monkeypatch):
    monkeypatch.delenv("AGENTGUARD_OTEL_ENABLED", raising=False)
    app = Flask(__name__)
    assert configure_flask_telemetry(app) is False
    assert "cerbere_otel_instrumented" not in app.extensions


def test_otel_requires_an_export_endpoint(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_OTEL_ENABLED", "true")
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", raising=False)
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    app = Flask(__name__)
    assert configure_flask_telemetry(app) is False
    assert "cerbere_otel_instrumented" not in app.extensions

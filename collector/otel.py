"""Opt-in OpenTelemetry tracing export for the Flask collector.

No telemetry is exported unless AGENTGUARD_OTEL_ENABLED=true. Export contains
span attributes and request metadata, never request bodies, prompts, tool
arguments, credentials, or response payloads.
"""

from __future__ import annotations

import os
from threading import Lock

import structlog

logger = structlog.get_logger("agentguard.otel")
_lock = Lock()
_provider = None


def configure_flask_telemetry(app) -> bool:
    """Configure OTLP tracing once per process and instrument this Flask app."""
    global _provider
    if os.getenv("AGENTGUARD_OTEL_ENABLED", "false").strip().lower() not in {
        "1",
        "true",
        "yes",
        "on",
    }:
        return False

    endpoint = os.getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") or os.getenv(
        "OTEL_EXPORTER_OTLP_ENDPOINT"
    )
    if not endpoint:
        logger.warning("otel_enabled_without_endpoint")
        return False

    with _lock:
        try:
            from opentelemetry import trace
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import (
                OTLPSpanExporter,
            )
            from opentelemetry.instrumentation.flask import FlaskInstrumentor
            from opentelemetry.sdk.resources import Resource
            from opentelemetry.sdk.trace import TracerProvider
            from opentelemetry.sdk.trace.export import BatchSpanProcessor

            if _provider is None:
                resource = Resource.create(
                    {
                        "service.name": os.getenv(
                            "OTEL_SERVICE_NAME", "cerbere-collector"
                        ),
                        "service.version": os.getenv("AGENTGUARD_VERSION", "unknown")[
                            :64
                        ],
                    }
                )
                # Let the exporter resolve trace-specific and generic OTLP
                # environment variables; generic endpoints gain /v1/traces.
                exporter = OTLPSpanExporter(
                    timeout=float(os.getenv("OTEL_EXPORTER_OTLP_TIMEOUT", "10")),
                )
                provider = TracerProvider(resource=resource)
                provider.add_span_processor(BatchSpanProcessor(exporter))
                trace.set_tracer_provider(provider)
                _provider = provider

            if not app.extensions.get("cerbere_otel_instrumented"):

                def redact_request_metadata(span, status, response_headers):
                    # Run after Flask instrumentation has populated HTTP attributes.
                    # Query strings can contain credentials or customer data.
                    if span and span.is_recording():
                        attributes = span.attributes or {}
                        target = attributes.get("http.target")
                        if isinstance(target, str):
                            span.set_attribute("http.target", target.split("?", 1)[0])
                        if "url.query" in attributes:
                            span.set_attribute("url.query", "[REDACTED]")

                FlaskInstrumentor().instrument_app(
                    app,
                    response_hook=redact_request_metadata,
                    excluded_urls=os.getenv(
                        "AGENTGUARD_OTEL_EXCLUDED_URLS",
                        r"/health,/healthz,/ready",
                    ),
                )
                app.extensions["cerbere_otel_instrumented"] = True
            return True
        except Exception as exc:
            # Observability must never change an authorization decision or stop
            # the collector from starting.
            logger.error(
                "otel_configuration_failed",
                error_type=type(exc).__name__,
            )
            return False

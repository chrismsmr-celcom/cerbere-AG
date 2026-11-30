"""Tests for explicit ML model revision pinning."""

from agentguard.ml import MLDetector


def test_ml_detector_records_pinned_model_revision(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_USE_ML", "false")
    monkeypatch.setenv(
        "AGENTGUARD_MODEL_REVISION",
        "90c9989b1a342275dd0d1a95aad283c04e075671",
    )

    detector = MLDetector()

    assert detector.model_revision == "90c9989b1a342275dd0d1a95aad283c04e075671"


def test_ml_detector_keeps_revision_optional(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_USE_ML", "false")
    monkeypatch.delenv("AGENTGUARD_MODEL_REVISION", raising=False)

    detector = MLDetector()

    assert detector.model_revision is None

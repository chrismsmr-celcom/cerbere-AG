"""Tests for explicit ML model revision pinning and batched inference."""

import threading
from collections import OrderedDict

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



def test_predict_batch_uses_bounded_cache_and_dual_pass(monkeypatch):
    detector = MLDetector.__new__(MLDetector)
    detector.enabled = True
    detector.backend = "torch"
    detector._onnx_session = None
    detector.model = object()
    detector.tokenizer = object()
    detector.dual_pass = True
    detector._normalizer = lambda value: value.upper()
    detector.threshold = 0.60
    detector.max_chars = 8192
    detector.attack_label_id = 1
    detector._cache_max = 32
    detector._cache = OrderedDict()
    detector._cache_lock = threading.Lock()
    detector._lock = threading.Lock()

    scores = {
        "clean": 0.10,
        "CLEAN": 0.20,
        "attack": 0.70,
        "ATTACK": 0.80,
    }
    calls = []

    def fake_score_batch(texts, batch_size):
        calls.append((list(texts), batch_size))
        return [scores[text] for text in texts]

    monkeypatch.setattr(detector, "_score_batch_uncached", fake_score_batch)

    predictions = detector.predict_batch(
        ["clean", "attack", "attack"],
        batch_size=2,
    )

    assert [item["score"] for item in predictions] == [0.20, 0.80, 0.80]
    assert [item["risk"] for item in predictions] == ["LOW", "HIGH", "HIGH"]
    assert calls == [
        (["clean", "attack"], 2),
        (["CLEAN", "ATTACK"], 2),
    ]

    # The normal single-item API must reuse the batch-populated cache.
    assert detector.predict("attack") == predictions[1]
    assert len(calls) == 2

"""Tests for public benchmark report validation."""

import hashlib
import json

import pytest

from benchmarks.validate_public_benchmark import validate_report


def _fixture(layers=("regex",)):
    manifest = {
        "counts": {"attacks": 1200, "paired_clean_controls": 178},
    }
    manifest_hash = hashlib.sha256(
        (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    ).hexdigest()
    run = {
        "layers": list(layers),
        "layers_active": list(layers),
        "degraded": False,
        "engine_errors": 0,
        "counts": {"attacks": 1200, "benign": 178},
        "recall_overall": 0.5,
        "precision_overall": 0.9967,
        "precision_ci95": [0.99, 1.0],
        "f1_overall": 0.6667,
        "confusion_matrix": {"tp": 600, "fp": 2, "tn": 176, "fn": 600},
        "block_precision_overall": 1.0,
        "block_precision_ci95": [0.99, 1.0],
        "block_confusion_matrix": {"tp": 500, "fp": 0, "tn": 178, "fn": 700},
        "false_positive_rate_benign": 0.01,
        "latency_ms": {"p95": 12.3},
    }
    if "ml" in layers:
        run["ml"] = {
            "model_revision": "pinned-revision",
            "model_name": "test-model",
        }
    report = {
        "limited_run": False,
        "degraded_any": False,
        "engine_errors": 0,
        "corpus": {"manifest_sha256": manifest_hash},
        "runs": [run],
    }
    return report, manifest


def test_validates_counts_from_manifest_not_a_hardcoded_benign_threshold():
    report, manifest = _fixture()

    run = validate_report(report, manifest, ["regex"])

    assert run["counts"]["benign"] == 178


def test_rejects_report_count_mismatch():
    report, manifest = _fixture()
    report["runs"][0]["counts"]["benign"] = 500

    with pytest.raises(ValueError, match="does not match manifest"):
        validate_report(report, manifest, ["regex"])


def test_rejects_degraded_or_limited_runs():
    report, manifest = _fixture()
    report["limited_run"] = True

    with pytest.raises(ValueError, match="limited/smoke"):
        validate_report(report, manifest, ["regex"])


def test_requires_expected_ml_model_revision():
    report, manifest = _fixture(("regex", "ml"))

    with pytest.raises(ValueError, match="revision mismatch"):
        validate_report(
            report,
            manifest,
            ["regex", "ml"],
            expected_model_revision="different-revision",
        )


def test_rejects_manifest_hash_mismatch():
    report, manifest = _fixture()
    report["corpus"]["manifest_sha256"] = "0" * 64

    with pytest.raises(ValueError, match="manifest hash"):
        validate_report(report, manifest, ["regex"])



def test_rejects_report_missing_precision_evidence():
    report, manifest = _fixture()
    del report["runs"][0]["precision_overall"]

    with pytest.raises(ValueError, match="missing precision_overall"):
        validate_report(report, manifest, ["regex"])


def test_rejects_confusion_matrix_with_wrong_corpus_denominator():
    report, manifest = _fixture()
    report["runs"][0]["confusion_matrix"]["fn"] = 599

    with pytest.raises(ValueError, match="attack totals do not match manifest"):
        validate_report(report, manifest, ["regex"])

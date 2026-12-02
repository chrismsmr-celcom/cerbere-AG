"""Regression tests for bounded BIPIA smoke-report validation."""

import pytest

from benchmarks.validate_smoke_report import validate_smoke_report


def _report(layers=("regex",)):
    run = {
        "layers": list(layers),
        "layers_active": list(layers),
        "degraded": False,
        "engine_errors": 0,
        "counts": {"attacks": 500, "benign": 150},
        "recall_overall": 0.8,
        "false_positive_rate_benign": 0.1,
        "latency_ms": {"p95": 25.0},
    }
    if "ml" in layers:
        run["ml"] = {"model_revision": "pinned-revision"}
    return {
        "limited_run": True,
        "degraded_any": False,
        "engine_errors": 0,
        "runs": [run],
    }


def test_validates_regex_smoke_report():
    run = validate_smoke_report(_report(), ["regex"])
    assert run["counts"] == {"attacks": 500, "benign": 150}


def test_validates_regex_ml_smoke_and_pinned_revision():
    run = validate_smoke_report(
        _report(("regex", "ml")),
        ["regex", "ml"],
        expected_model_revision="pinned-revision",
    )
    assert run["ml"]["model_revision"] == "pinned-revision"


def test_rejects_full_report_in_smoke_validator():
    report = _report()
    report["limited_run"] = False
    with pytest.raises(ValueError, match="limited smoke"):
        validate_smoke_report(report, ["regex"])


def test_rejects_missing_active_layer():
    report = _report(("regex", "ml"))
    report["runs"][0]["layers_active"] = ["regex"]
    with pytest.raises(ValueError, match="not all active"):
        validate_smoke_report(report, ["regex", "ml"])


def test_rejects_wrong_attack_count():
    report = _report()
    report["runs"][0]["counts"]["attacks"] = 499
    with pytest.raises(ValueError, match="expected 500 attacks"):
        validate_smoke_report(report, ["regex"])


def test_rejects_wrong_model_revision():
    with pytest.raises(ValueError, match="revision mismatch"):
        validate_smoke_report(
            _report(("regex", "ml")),
            ["regex", "ml"],
            expected_model_revision="another-revision",
        )

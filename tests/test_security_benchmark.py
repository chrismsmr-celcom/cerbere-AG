"""Regression tests for the deterministic security benchmark harness."""

from benchmarks.run_security_primitives import _case, build_cases, summarize


def test_case_harness_never_counts_exceptions_as_passes():
    result = _case("broken", "harness", "intentional failure", lambda: 1 / 0)
    assert result["passed"] is False
    assert "ZeroDivisionError" in result["error"]


def test_case_harness_requires_explicit_true():
    assert (
        _case("none", "harness", "None is not a pass", lambda: None)["passed"] is False
    )
    assert (
        _case("truthy", "harness", "Truthy is not a pass", lambda: 1)["passed"] is False
    )


def test_security_primitive_scenarios_have_unique_ids_and_are_executable():
    records = build_cases()
    ids = [record["id"] for record in records]
    assert len(ids) >= 25
    assert len(ids) == len(set(ids))
    assert all(
        {"suite", "description", "passed", "error", "latency_ms"} <= set(r)
        for r in records
    )


def test_summary_reports_failures_and_per_suite_latency():
    records = [
        {"suite": "taint", "passed": True, "latency_ms": 1.0},
        {"suite": "taint", "passed": False, "latency_ms": 3.0},
    ]
    summary = summarize(records)
    assert summary["taint"]["total"] == 2
    assert summary["taint"]["passed"] == 1
    assert summary["taint"]["failed"] == 1
    assert summary["taint"]["latency_ms"]["p50"] == 1.0

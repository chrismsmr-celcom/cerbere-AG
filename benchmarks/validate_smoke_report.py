#!/usr/bin/env python3
"""Validate a bounded smoke benchmark report without treating it as publishable."""

import argparse
import json
from pathlib import Path


def validate_smoke_report(
    report: dict,
    expected_layers: list[str],
    expected_attacks: int = 500,
    expected_model_revision: str | None = None,
):
    if report.get("limited_run") is not True:
        raise ValueError("expected a limited smoke run")
    if report.get("degraded_any") is not False:
        raise ValueError("smoke report is degraded")
    if report.get("engine_errors") != 0:
        raise ValueError("smoke report contains engine errors")

    runs = report.get("runs")
    if not isinstance(runs, list) or len(runs) != 1:
        raise ValueError("expected exactly one benchmark run")
    run = runs[0]

    if run.get("layers") != expected_layers:
        raise ValueError(f"expected layers {expected_layers}, got {run.get('layers')}")
    if run.get("degraded") is not False:
        raise ValueError("smoke run is degraded")
    if run.get("engine_errors") != 0:
        raise ValueError("smoke run contains engine errors")

    active_layers = set(run.get("layers_active") or [])
    if not set(expected_layers).issubset(active_layers):
        raise ValueError(
            f"requested layers {expected_layers} are not all active: "
            f"{sorted(active_layers)}"
        )

    counts = run.get("counts") or {}
    if counts.get("attacks") != expected_attacks:
        raise ValueError(
            f"expected {expected_attacks} attacks, got {counts.get('attacks')}"
        )
    if not isinstance(counts.get("benign"), int) or counts["benign"] < 1:
        raise ValueError("smoke report must contain at least one paired clean control")

    if "ml" in expected_layers:
        ml = run.get("ml")
        if not isinstance(ml, dict):
            raise ValueError("ML metadata is missing")
        if (
            expected_model_revision
            and ml.get("model_revision") != expected_model_revision
        ):
            raise ValueError(
                "ML model revision mismatch: "
                f"{ml.get('model_revision')} != {expected_model_revision}"
            )

    return run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--expected-layers", required=True)
    parser.add_argument("--expected-attacks", type=int, default=500)
    parser.add_argument("--expected-model-revision")
    args = parser.parse_args()

    layers = [
        part.strip().lower() for part in args.expected_layers.split(",") if part.strip()
    ]
    if not layers:
        parser.error("--expected-layers cannot be empty")

    with args.report.open("r", encoding="utf-8") as file:
        report = json.load(file)

    run = validate_smoke_report(
        report,
        layers,
        expected_attacks=args.expected_attacks,
        expected_model_revision=args.expected_model_revision,
    )
    print(
        f"Validated smoke layers={','.join(layers)}; "
        f"attacks={run['counts']['attacks']}; "
        f"paired_controls={run['counts']['benign']}; "
        f"recall={run['recall_overall']:.2%}; "
        f"paired-control FPR={run['false_positive_rate_benign']:.2%}; "
        f"p95={run['latency_ms']['p95']:.2f} ms"
    )


if __name__ == "__main__":
    main()

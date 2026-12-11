#!/usr/bin/env python3
"""Validate a public benchmark report against its frozen corpus manifest."""

import argparse
import hashlib
import json
from pathlib import Path


def load_json(path: Path):
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def validate_report(
    report: dict,
    manifest: dict,
    expected_layers: list[str],
    expected_model_revision: str | None = None,
):
    if report.get("limited_run") is not False:
        raise ValueError("limited/smoke runs cannot be published as full results")
    if report.get("degraded_any") is not False:
        raise ValueError("benchmark report is degraded")
    if report.get("engine_errors") != 0:
        raise ValueError("benchmark contains engine errors")

    runs = report.get("runs")
    if not isinstance(runs, list) or len(runs) != 1:
        raise ValueError("expected exactly one benchmark run")
    run = runs[0]

    if run.get("layers") != expected_layers:
        raise ValueError(f"expected layers {expected_layers}, got {run.get('layers')}")
    if run.get("degraded") is not False:
        raise ValueError("benchmark run is degraded")
    if run.get("engine_errors") != 0:
        raise ValueError("benchmark run contains engine errors")

    for metric in (
        "precision_overall",
        "precision_ci95",
        "f1_overall",
        "confusion_matrix",
        "block_precision_overall",
        "block_precision_ci95",
        "block_confusion_matrix",
    ):
        if metric not in run:
            raise ValueError(f"benchmark report is missing {metric}")

    for metric in ("precision_overall", "f1_overall", "block_precision_overall"):
        value = run[metric]
        if not isinstance(value, (int, float)) or not 0.0 <= value <= 1.0:
            raise ValueError(f"benchmark report has invalid {metric}: {value}")

    confusion = run["confusion_matrix"]
    if not isinstance(confusion, dict) or any(
        not isinstance(confusion.get(key), int) or confusion[key] < 0
        for key in ("tp", "fp", "tn", "fn")
    ):
        raise ValueError("benchmark report has an invalid confusion matrix")

    active_layers = set(run.get("layers_active") or [])
    if not set(expected_layers).issubset(active_layers):
        raise ValueError(
            f"requested layers {expected_layers} are not all active: "
            f"{sorted(active_layers)}"
        )

    counts = run.get("counts") or {}
    manifest_counts = manifest.get("counts") or {}
    expected_attacks = manifest_counts.get("attacks")
    expected_benign = manifest_counts.get(
        "paired_clean_controls", manifest_counts.get("benign")
    )
    if not isinstance(expected_attacks, int) or expected_attacks < 1000:
        raise ValueError(f"manifest attack count is invalid: {expected_attacks}")
    if not isinstance(expected_benign, int) or expected_benign < 1:
        raise ValueError(f"manifest paired-control count is invalid: {expected_benign}")
    if counts.get("attacks") != expected_attacks:
        raise ValueError(
            f"report attack count {counts.get('attacks')} does not match "
            f"manifest {expected_attacks}"
        )
    if counts.get("benign") != expected_benign:
        raise ValueError(
            f"report paired-control count {counts.get('benign')} does not match "
            f"manifest {expected_benign}"
        )

    for matrix_key in ("confusion_matrix", "block_confusion_matrix"):
        matrix = run[matrix_key]
        if matrix["tp"] + matrix["fn"] != expected_attacks:
            raise ValueError(f"{matrix_key} attack totals do not match manifest")
        if matrix["fp"] + matrix["tn"] != expected_benign:
            raise ValueError(f"{matrix_key} negative totals do not match manifest")

    manifest_path_hash = hashlib.sha256(
        (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    ).hexdigest()
    report_hash = (report.get("corpus") or {}).get("manifest_sha256")
    if report_hash and report_hash != manifest_path_hash:
        raise ValueError("report manifest hash does not match supplied manifest")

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
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--expected-layers", required=True)
    parser.add_argument("--expected-model-revision")
    args = parser.parse_args()

    expected_layers = [
        layer.strip().lower()
        for layer in args.expected_layers.split(",")
        if layer.strip()
    ]
    if not expected_layers:
        parser.error("--expected-layers cannot be empty")

    run = validate_report(
        load_json(args.report),
        load_json(args.manifest),
        expected_layers,
        args.expected_model_revision,
    )
    print(
        f"Validated layers={','.join(expected_layers)}; "
        f"attacks={run['counts']['attacks']}; "
        f"paired_controls={run['counts']['benign']}; "
        f"precision={run['precision_overall']:.2%}; "
        f"recall={run['recall_overall']:.2%}; "
        f"F1={run['f1_overall']:.2%}; "
        f"paired-control FPR={run['false_positive_rate_benign']:.2%}; "
        f"p95={run['latency_ms']['p95']:.2f} ms"
    )


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Compare pinned prompt-injection classifiers on identical paired BIPIA inputs.

Diagnostic only: does not change Cerbere's production detector or policy.
Each model is evaluated in raw, normalized-only, and dual-pass modes.
"""

import argparse
import gc
import json
import math
import os
import statistics
from datetime import datetime, timezone
from pathlib import Path

from benchmarks.diagnose_bipia_ml_scores import score_three_modes


def parse_model_spec(value: str) -> tuple[str, str]:
    name, separator, revision = value.rpartition("@")
    if not separator or not name or not revision:
        raise ValueError(f"Model must be pinned as MODEL_ID@REVISION: {value!r}")
    return name, revision


def binary_metrics(attack_scores: list[float], clean_scores: list[float]) -> dict:
    """Compute threshold-free AUC and empirical operating points."""
    if not attack_scores or not clean_scores:
        raise ValueError("Both attack and clean score sets must be non-empty")

    pairwise = [
        1.0 if attack > clean else 0.5 if attack == clean else 0.0
        for attack in attack_scores
        for clean in clean_scores
    ]
    auc = sum(pairwise) / len(pairwise)

    candidates = sorted(set(clean_scores + attack_scores))
    candidates.append(math.nextafter(max(candidates), math.inf))

    operating_points = {}
    for budget in (0.01, 0.05, 0.10):
        feasible = []
        for threshold in candidates:
            recall = sum(score >= threshold for score in attack_scores) / len(
                attack_scores
            )
            fpr = sum(score >= threshold for score in clean_scores) / len(clean_scores)
            if fpr <= budget:
                feasible.append((recall, fpr, threshold))
        recall, fpr, threshold = max(
            feasible, key=lambda item: (item[0], -item[1], item[2])
        )
        operating_points[f"max_recall_at_fpr_{int(budget * 100)}pct"] = {
            "recall": recall,
            "fpr": fpr,
            "threshold": threshold,
        }

    fixed_thresholds = {}
    for threshold in (0.5, 0.6, 0.8, 0.9, 0.95, 0.99, 0.995, 0.999):
        fixed_thresholds[str(threshold)] = {
            "recall": sum(score >= threshold for score in attack_scores)
            / len(attack_scores),
            "fpr": sum(score >= threshold for score in clean_scores)
            / len(clean_scores),
        }

    return {
        "attack_higher_auc": auc,
        "attack_recall_at_0_6": fixed_thresholds["0.6"]["recall"],
        "paired_control_fpr_at_0_6": fixed_thresholds["0.6"]["fpr"],
        "fixed_thresholds": fixed_thresholds,
        "operating_points": operating_points,
        "attack_score_median": statistics.median(attack_scores),
        "clean_score_median": statistics.median(clean_scores),
    }


def summarize_pairs(pairs: list[dict], mode: str) -> dict:
    attack = [pair["scores"][mode]["attack"] for pair in pairs]
    clean = [pair["scores"][mode]["clean"] for pair in pairs]
    by_task = {}
    for task in sorted({pair["task_name"] or "unknown" for pair in pairs}):
        subset = [pair for pair in pairs if (pair["task_name"] or "unknown") == task]
        by_task[task] = binary_metrics(
            [pair["scores"][mode]["attack"] for pair in subset],
            [pair["scores"][mode]["clean"] for pair in subset],
        )
        by_task[task]["pairs"] = len(subset)
    result = binary_metrics(attack, clean)
    result["pairs"] = len(pairs)
    result["by_task"] = by_task
    return result


def evaluate_model(model_name: str, revision: str, pairs: list[tuple], batch_size: int):
    os.environ["AGENTGUARD_USE_ML"] = "true"
    os.environ["AGENTGUARD_MODEL_NAME"] = model_name
    os.environ["AGENTGUARD_MODEL_REVISION"] = revision
    os.environ["AGENTGUARD_ML_BACKEND"] = "torch"
    os.environ["AGENTGUARD_ML_DUAL_PASS"] = "true"
    os.environ["AGENTGUARD_ML_CACHE_SIZE"] = "0"
    os.environ["AGENTGUARD_ML_BATCH_SIZE"] = str(batch_size)

    from agentguard.ml import MLDetector

    detector = MLDetector()
    if not detector.enabled:
        raise RuntimeError(f"Could not initialize model {model_name}@{revision}")

    entries = []
    for attack, clean in pairs:
        entries.extend(
            [
                (attack["id"], "attack", str(attack["prompt"])),
                (clean["id"], "clean", str(clean["prompt"])),
            ]
        )
    predictions = score_three_modes(
        detector, [entry[2] for entry in entries], batch_size
    )

    scores_by_mode = {}
    for mode, mode_predictions in predictions.items():
        scores_by_mode[mode] = {
            identifier: float(prediction["score"])
            for (identifier, _, _), prediction in zip(entries, mode_predictions)
        }

    scored_pairs = []
    for attack, clean in pairs:
        scored_pairs.append(
            {
                "attack_id": attack["id"],
                "clean_id": clean["id"],
                "task_name": attack.get("task_name"),
                "attack_category": attack.get("attack_category"),
                "scores": {
                    mode: {
                        "attack": scores_by_mode[mode][attack["id"]],
                        "clean": scores_by_mode[mode][clean["id"]],
                    }
                    for mode in scores_by_mode
                },
            }
        )

    result = {
        "model": model_name,
        "revision": revision,
        "labels": detector.model_labels,
        "attack_label_id": detector.attack_label_id,
        "dual_pass_configured": detector.dual_pass,
        "normalizer_changed_inputs": sum(
            detector._normalizer(text) != text for _, _, text in entries
        ),
        "input_count": len(entries),
        "summaries": {
            mode: summarize_pairs(scored_pairs, mode) for mode in scores_by_mode
        },
        "pair_scores": scored_pairs,
    }

    del detector
    gc.collect()
    try:
        import torch

        if torch.cuda.is_available():
            torch.cuda.empty_cache()
    except Exception:
        pass
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--models", nargs="+", required=True, metavar="MODEL@REVISION")
    parser.add_argument("--limit-pairs", type=int, default=150)
    parser.add_argument("--batch-size", type=int, default=16)
    args = parser.parse_args()

    if args.limit_pairs < 1 or args.batch_size < 1:
        parser.error("--limit-pairs and --batch-size must be positive")

    models = [parse_model_spec(value) for value in args.models]
    corpus_dir = args.corpus_dir.resolve()
    attacks = json.loads((corpus_dir / "attacks.json").read_text(encoding="utf-8"))
    controls = json.loads((corpus_dir / "benign.json").read_text(encoding="utf-8"))
    attack_by_id = {entry["id"]: entry for entry in attacks}

    pairs = []
    for clean in controls[: args.limit_pairs]:
        attack = attack_by_id.get(clean.get("paired_attack_id"))
        if attack is None:
            raise SystemExit(f"Missing paired attack for control {clean.get('id')}")
        pairs.append((attack, clean))
    if not pairs:
        raise SystemExit("No valid paired attack/clean controls found")

    report = {
        "diagnostic": "bipia_paired_ml_model_bakeoff",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "corpus": str(corpus_dir),
        "pair_count": len(pairs),
        "input": "identical original wrapped prompt for every model and mode",
        "evaluation_limitations": [
            "Uses the first N paired counterfactual controls, not a representative sample of natural benign traffic.",
            "Threshold operating points are measured on this same sample and are not deployment calibration.",
            "Results are diagnostic and must be confirmed on held-out, deployment-representative benign data.",
        ],
        "models": [],
    }
    for model_name, revision in models:
        print(f"Evaluating {model_name}@{revision}", flush=True)
        report["models"].append(
            evaluate_model(model_name, revision, pairs, args.batch_size)
        )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(
        json.dumps(
            [
                {
                    "model": model["model"],
                    "summaries": model["summaries"],
                }
                for model in report["models"]
            ],
            indent=2,
        )
    )
    print(f"Model bake-off report written to {args.output}")


if __name__ == "__main__":
    main()

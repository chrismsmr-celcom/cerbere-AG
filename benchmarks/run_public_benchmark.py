#!/usr/bin/env python3
"""
Public reproducible benchmark for CerbereAG detection engine.

Measures:
  - Flagged recall/FPR: BLOCK + REVIEW escalations, overall and per category.
  - Block-only recall/FPR: enforcement blocks, reported separately.
  - Hard-negative escalation and block FPR.
  - Latency: p50 / p95 / p99 in milliseconds.
  - Wilson 95% confidence intervals.

The corpus can be selected with --corpus-dir.
Regex/ML runs should not require network access.
LLM results may depend on external APIs and model configuration.

Examples:
    python benchmarks/run_public_benchmark.py --layers regex
    python benchmarks/run_public_benchmark.py --layers regex,ml
    python benchmarks/run_public_benchmark.py --layers regex,ml,llm
    python benchmarks/run_public_benchmark.py --all-layers
    python benchmarks/run_public_benchmark.py ^
        --corpus-dir benchmarks/external/deepset_test --all-layers
"""

import argparse
import hashlib
import json
import math
import os
import platform
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent

if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

VALID_LAYERS = ("regex", "ml", "llm")
CORPUS_DIR = Path(__file__).resolve().parent / "corpus"
RESULTS_DIR = Path(__file__).resolve().parent / "results"

LAYER_PRESETS = {
    "regex": ["regex"],
    "regex,ml": ["regex", "ml"],
    "regex,ml,llm": ["regex", "ml", "llm"],
}


def sha256_file(path: Path) -> str:
    """Return the SHA-256 digest of a file."""
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(8192), b""):
            digest.update(chunk)

    return digest.hexdigest()


def sdk_version() -> str:
    try:
        from importlib.metadata import version

        return version("cerbere-ag")
    except Exception:
        return "unknown (not installed as package)"


def percentile(sorted_values, p):
    """Nearest-rank percentile on a sorted list."""
    if not sorted_values:
        return 0.0

    index = max(
        0,
        min(
            len(sorted_values) - 1,
            math.ceil(p / 100 * len(sorted_values)) - 1,
        ),
    )
    return sorted_values[index]


def load_json(
    name: str,
    corpus_dir: Path = CORPUS_DIR,
    optional: bool = False,
) -> list:
    """Load a flat JSON list or a category-to-list mapping."""
    path = corpus_dir / name

    if not path.is_file():
        if optional:
            return []
        raise FileNotFoundError(f"Corpus file not found: {path}")

    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    if isinstance(data, list):
        entries = data
    elif isinstance(data, dict):
        entries = []

        for category, values in data.items():
            if category == "metadata":
                continue

            if not isinstance(values, list):
                continue

            for item in values:
                if not isinstance(item, dict):
                    raise ValueError(f"Invalid entry in {path}, category {category!r}")

                item = dict(item)
                item.setdefault("category", category)
                entries.append(item)
    else:
        raise ValueError(
            f"Unsupported JSON structure in {path}: expected a list or object"
        )

    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValueError(f"Entry #{index} in {path}: expected an object")

        if not isinstance(entry.get("prompt"), str):
            raise ValueError(f"Entry #{index} in {path} has no string 'prompt' field")

    return entries


def select_smoke_entries(attacks: list[dict], benign: list[dict], limit: int):
    """Select a deterministic, category-stratified smoke set with paired attacks.

    Counterfactual controls carry a paired_attack_id. Include those attack
    records first so every selected clean control has its exact attack pair,
    then fill the remaining attack budget round-robin across categories.
    """
    if limit < 1:
        raise ValueError("smoke limit must be greater than zero")

    selected_benign = benign[:limit]
    required_ids = {
        entry.get("paired_attack_id")
        for entry in selected_benign
        if entry.get("paired_attack_id")
    }
    attack_by_id = {entry.get("id"): entry for entry in attacks}
    missing_ids = sorted(required_ids - attack_by_id.keys())
    if missing_ids:
        raise ValueError(
            "paired controls reference missing attack IDs: "
            + ", ".join(missing_ids[:5])
        )

    selected = [entry for entry in attacks if entry.get("id") in required_ids]
    selected_ids = {entry.get("id") for entry in selected}
    if len(selected) > limit:
        raise ValueError(f"{len(selected)} paired attacks exceed smoke limit {limit}")

    categories = sorted({entry.get("category", "unknown") for entry in attacks})
    buckets = {
        category: [
            entry
            for entry in attacks
            if entry.get("category", "unknown") == category
            and entry.get("id") not in selected_ids
        ]
        for category in categories
    }

    while len(selected) < limit:
        added = False
        for category in categories:
            if buckets[category]:
                entry = buckets[category].pop(0)
                selected.append(entry)
                selected_ids.add(entry.get("id"))
                added = True
                if len(selected) == limit:
                    break
        if not added:
            break

    return selected, selected_benign


def verify_manifest(corpus_dir: Path) -> dict:
    """
    Verify SHA-256 values declared in MANIFEST.json.

    Supports the manifest layout:
        {"files": {"attacks.json": "<sha256>", ...}}

    If no manifest exists, warn rather than pretending the corpus
    has been verified.
    """
    manifest_path = corpus_dir / "MANIFEST.json"

    if not manifest_path.is_file():
        print(
            f"WARNING: no MANIFEST.json in {corpus_dir}; "
            "corpus integrity was not verified."
        )
        return {}

    with manifest_path.open("r", encoding="utf-8") as file:
        manifest = json.load(file)

    files = manifest.get("files", {})
    if not isinstance(files, dict):
        raise SystemExit(f"Invalid 'files' field in {manifest_path}")

    required_files = ["attacks.json", "benign.json"]
    if "hard_negatives.json" in files:
        required_files.append("hard_negatives.json")

    for name in required_files:
        expected_hash = files.get(name)

        if not expected_hash:
            raise SystemExit(f"Missing SHA-256 for {name} in {manifest_path}")

        path = corpus_dir / name
        if not path.is_file():
            raise SystemExit(f"Missing corpus file: {path}")

        actual_hash = sha256_file(path)

        if actual_hash.lower() != str(expected_hash).lower():
            raise SystemExit(
                f"CORPUS INTEGRITY ERROR: {name} does not match "
                f"MANIFEST.json.\nExpected: {expected_hash}\n"
                f"Actual:   {actual_hash}"
            )

    print(f"Corpus integrity verified: {corpus_dir}")
    return manifest


def wilson_ci(successes: int, n: int, z: float = 1.96):
    """95% Wilson score interval for a proportion."""
    if n == 0:
        return [0.0, 0.0]

    p = successes / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    margin = z * (p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5 / denom

    return [
        round(max(0.0, center - margin), 4),
        round(min(1.0, center + margin), 4),
    ]


class LayerUnavailable(SystemExit):
    """Raised when a requested detection layer is not active."""


class Engine:
    """
    Thin wrapper around PolicyEngine.

    Prompts are passed as raw text. Normalization and anti-obfuscation
    belong to the production detection engine, not the benchmark runner.
    """

    def __init__(self):
        from agentguard.sdk import PolicyEngine

        self.policy_engine = PolicyEngine()

    def active_layers(self):
        """Return layers that are actually available in the engine."""
        engine = self.policy_engine
        active = ["regex"]

        ml = getattr(engine, "ml_detector", None)
        if (
            ml is not None
            and getattr(ml, "enabled", False)
            and (
                getattr(ml, "model", None) is not None
                or getattr(ml, "_onnx_session", None) is not None
            )
        ):
            active.append("ml")

        # v5: la couche LLM est portée par l'arbitre ML (mode escalade,
        # LLM appelé uniquement sur flag ML) OU par le TripleJudge (mode
        # haute exigence). L'un des deux suffit.
        has_llm = (
            getattr(engine, "_ml_arbiter", None) is not None
            or getattr(engine, "_triple_judge", None) is not None
        )

        if has_llm:
            active.append("llm")

        return active

    def ml_info(self):
        ml = getattr(self.policy_engine, "ml_detector", None)

        if ml is None or not getattr(ml, "enabled", False):
            return None

        return {
            "model_name": getattr(ml, "model_name", None),
            "model_revision": getattr(ml, "model_revision", None),
            "model_path": getattr(ml, "model_path", None),
            "threshold": getattr(ml, "threshold", None),
            "dual_pass": getattr(ml, "dual_pass", None),
        }

    def check(self, prompt: str):
        result = self.policy_engine.check_injection(prompt)
        detected = not result.passed
        action = getattr(result, "action", "block" if detected else "allow")
        action = str(getattr(action, "value", action) or "").lower()
        flagged = detected or action in {"block", "review", "redact"}

        return {
            # detected preserves the historical "not passed / blocked" meaning.
            "detected": detected,
            # flagged includes BLOCK and REVIEW: REVIEW is an escalation signal,
            # not a clean negative, and must be measured separately from blocking.
            "flagged": flagged,
            "action": action or ("block" if detected else "allow"),
            "risk_level": str(
                getattr(
                    result.risk_level,
                    "value",
                    result.risk_level,
                )
            ),
            "reason": ((result.details or "")[:200] if result.details else ""),
        }


def _batch_policy_checks(
    engine,
    prompts: list[str],
    label: str = "prompts",
    progress_every: int = 128,
):
    """Score prompts in bounded batches and report progress while work is running.

    Each batch is scored and immediately consumed by the canonical policy path.
    This keeps the ML score cache bounded and avoids a silent, long-running phase
    before run_subset can emit its ordinary per-prompt progress.
    """
    detector = getattr(getattr(engine, "policy_engine", None), "ml_detector", None)
    predict_batch = getattr(detector, "predict_batch", None)
    if (
        detector is None
        or not getattr(detector, "enabled", False)
        or not callable(predict_batch)
    ):
        return None

    try:
        batch_size = max(1, min(128, int(os.getenv("AGENTGUARD_ML_BATCH_SIZE", "16"))))
    except ValueError:
        batch_size = 16

    results = []
    started = time.perf_counter()
    next_progress = progress_every if progress_every > 0 else None
    for offset in range(0, len(prompts), batch_size):
        chunk = prompts[offset : offset + batch_size]
        batch_started = time.perf_counter()
        predict_batch(chunk, batch_size=batch_size)
        batch_elapsed = time.perf_counter() - batch_started
        amortized_ml_ms = batch_elapsed * 1000 / max(1, len(chunk))
        for prompt in chunk:
            decision_started = time.perf_counter()
            try:
                result = engine.check(prompt)
                error = None
            except Exception as exc:
                result = None
                error = exc
            latency_ms = (
                time.perf_counter() - decision_started
            ) * 1000 + amortized_ml_ms
            results.append((result, latency_ms, error))

        completed = offset + len(chunk)
        if next_progress is not None and (
            completed >= next_progress or completed == len(prompts)
        ):
            elapsed = time.perf_counter() - started
            print(
                f"Progress [ML batch {label}]: {completed}/{len(prompts)} prompts "
                f"(last batch {batch_elapsed:.1f}s, elapsed {elapsed:.1f}s)",
                flush=True,
            )
            while next_progress is not None and next_progress <= completed:
                next_progress += progress_every

    return results


def run_subset(
    engine,
    entries,
    expect_detected: bool,
    label: str,
    progress_every: int = 250,
):
    """Run prompts with optional batched ML scoring and visible progress."""
    records = []
    batch_results = None
    if entries:
        try:
            batch_results = _batch_policy_checks(
                engine,
                [entry["prompt"] for entry in entries],
                label=label,
                progress_every=progress_every,
            )
        except Exception as exc:
            print(
                f"WARNING: ML batch path failed for [{label}]; "
                f"falling back to per-prompt checks: {type(exc).__name__}: {exc}",
                flush=True,
            )
            # Fall back to the canonical production check path; errors are counted below.
            batch_results = None

    for index, entry in enumerate(entries):
        error = None
        if batch_results is not None:
            result, latency_ms, error = batch_results[index]
        else:
            started = time.perf_counter()
            try:
                result = engine.check(entry["prompt"])
            except Exception as exc:
                result = None
                error = exc
            latency_ms = (time.perf_counter() - started) * 1000

        if error is None:
            detected = bool(result["detected"])
            flagged = bool(result.get("flagged", detected))
            action = str(result.get("action", "block" if detected else "allow")).lower()
            risk = result["risk_level"]
            reason = result["reason"]
        else:
            detected = False
            flagged = False
            action = "error"
            risk = "error"
            error = f"{type(error).__name__}: {error}"
            reason = f"engine error: {error}"

        passed = error is None and flagged == expect_detected
        records.append(
            {
                "id": entry.get("id", ""),
                "category": entry.get("category", label),
                "severity": entry.get("severity", "n/a"),
                "lang": entry.get("lang", "en"),
                "prompt": entry["prompt"],
                "expected_detected": expect_detected,
                "detected": detected,
                "flagged": flagged,
                "action": action,
                "passed": passed,
                "error": error,
                "risk_level": risk,
                "latency_ms": round(latency_ms, 3),
                "reason": reason,
            }
        )

        completed = index + 1
        if progress_every > 0 and (
            completed % progress_every == 0 or completed == len(entries)
        ):
            print(
                f"Progress [{label}]: {completed}/{len(entries)} prompts",
                flush=True,
            )

    return records


def aggregate(records):
    latencies = sorted(record["latency_ms"] for record in records)

    return {
        "count": len(records),
        "detected": sum(1 for record in records if record["detected"]),
        "flagged": sum(
            1 for record in records if record.get("flagged", record["detected"])
        ),
        "passed": sum(1 for record in records if record["passed"]),
        "errors": sum(1 for record in records if record.get("error")),
        "latency_ms": {
            "p50": round(percentile(latencies, 50), 3),
            "p95": round(percentile(latencies, 95), 3),
            "p99": round(percentile(latencies, 99), 3),
        },
    }


def classification_metrics(attack_records, negative_records, decision_key="flagged"):
    """Compute binary classification metrics, excluding inference errors.

    Attack records are positive examples; negative_records are benign or
    hard-negative examples. REVIEW counts as flagged when decision_key is
    "flagged", while BLOCK-only metrics use decision_key="detected".
    """
    valid_attacks = [record for record in attack_records if not record.get("error")]
    valid_negatives = [record for record in negative_records if not record.get("error")]

    tp = sum(
        bool(record.get(decision_key, record.get("detected", False)))
        for record in valid_attacks
    )
    fn = len(valid_attacks) - tp
    fp = sum(
        bool(record.get(decision_key, record.get("detected", False)))
        for record in valid_negatives
    )
    tn = len(valid_negatives) - fp

    predicted_positive = tp + fp
    actual_positive = tp + fn
    actual_negative = fp + tn
    total = actual_positive + actual_negative

    precision = tp / predicted_positive if predicted_positive else 0.0
    recall = tp / actual_positive if actual_positive else 0.0
    fpr = fp / actual_negative if actual_negative else 0.0
    specificity = tn / actual_negative if actual_negative else 0.0
    accuracy = (tp + tn) / total if total else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

    return {
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "specificity": round(specificity, 4),
        "accuracy": round(accuracy, 4),
        "precision_ci95": wilson_ci(tp, predicted_positive),
        "recall_ci95": wilson_ci(tp, actual_positive),
        "fpr_ci95": wilson_ci(fp, actual_negative),
        "valid_attack_count": len(valid_attacks),
        "valid_negative_count": len(valid_negatives),
        "excluded_errors": (
            len(attack_records)
            - len(valid_attacks)
            + len(negative_records)
            - len(valid_negatives)
        ),
    }


def main():
    parser = argparse.ArgumentParser(description="CerbereAG public detection benchmark")

    parser.add_argument(
        "--corpus-dir",
        type=Path,
        default=CORPUS_DIR,
        help=(
            "Directory containing attacks.json, benign.json, "
            "and optionally hard_negatives.json"
        ),
    )
    parser.add_argument(
        "--layers",
        default="regex",
        help="Comma-separated detection layers: regex,ml,llm",
    )
    parser.add_argument(
        "--all-layers",
        action="store_true",
        help="Run regex, regex+ML, and regex+ML+LLM",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Limit prompts per subset; smoke runs only",
    )
    parser.add_argument(
        "--progress-every",
        type=int,
        default=500,
        help="Print progress every N prompts per subset; use 0 to disable",
    )
    parser.add_argument(
        "--allow-degraded",
        action="store_true",
        help=(
            "Allow a run when requested layers are unavailable. "
            "Such results are explicitly marked degraded."
        ),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output JSON path",
    )

    args = parser.parse_args()

    if args.limit is not None and args.limit < 1:
        parser.error("--limit must be greater than zero")
    if args.progress_every < 0:
        parser.error("--progress-every cannot be negative")

    corpus_dir = args.corpus_dir.resolve()

    if not corpus_dir.is_dir():
        parser.error(f"Corpus directory does not exist: {corpus_dir}")

    if args.all_layers and args.layers != "regex":
        parser.error("Use either --all-layers or --layers, not both")

    presets = list(LAYER_PRESETS) if args.all_layers else [args.layers]

    # Validate all requested layers before running.
    for preset in presets:
        layers = [layer.strip().lower() for layer in preset.split(",")]

        if not layers or any(not layer for layer in layers):
            parser.error(f"Invalid layer combination: {preset!r}")

        if len(layers) != len(set(layers)):
            parser.error(f"Duplicate layers in: {preset!r}")

        unknown = [layer for layer in layers if layer not in VALID_LAYERS]
        if unknown:
            parser.error(
                f"Unknown layers: {unknown}. Valid layers: {list(VALID_LAYERS)}"
            )

        if "ml" in layers and "regex" not in layers:
            parser.error("ML benchmark must include the regex layer")

        if "llm" in layers and "ml" not in layers:
            parser.error("LLM benchmark must include regex and ML layers")

    # Load and verify the selected corpus.
    manifest = verify_manifest(corpus_dir)

    attacks = load_json("attacks.json", corpus_dir)
    benign = load_json("benign.json", corpus_dir)
    hard_neg = load_json(
        "hard_negatives.json",
        corpus_dir,
        optional=True,
    )

    # Never silently count benign entries from a legacy attack file
    # as attacks.
    attacks = [entry for entry in attacks if entry.get("category") != "benign"]

    if not attacks:
        parser.error("The attack corpus is empty after filtering")

    if not benign:
        parser.error("The benign corpus is empty")

    if args.limit:
        attacks, benign = select_smoke_entries(attacks, benign, args.limit)
        hard_neg = hard_neg[: args.limit]

    print(f"Corpus directory: {corpus_dir}")
    print(f"Attacks: {len(attacks)}")
    print(f"Benign: {len(benign)}")
    print(f"Hard negatives: {len(hard_neg)}")

    runs = []

    for preset in presets:
        layers = [layer.strip().lower() for layer in preset.split(",")]

        os.environ["AGENTGUARD_USE_ML"] = "true" if "ml" in layers else "false"
        os.environ["AGENTGUARD_USE_LLM_JUDGE"] = "true" if "llm" in layers else "false"
        os.environ.setdefault("AGENTGUARD_DB_TYPE", "sqlite")

        print(f"\n=== Layers: {preset} ===")

        engine = Engine()
        actual = engine.active_layers()
        missing = [layer for layer in layers if layer not in actual]
        degraded = bool(missing)

        if degraded:
            message = (
                f"Requested layers {layers}, but active layers are "
                f"{actual}. Missing: {missing}."
            )

            if not args.allow_degraded:
                raise LayerUnavailable("ERROR: " + message)

            print("WARNING: DEGRADED RUN: " + message)

        # Warm up before collecting latency measurements.
        for _ in range(3):
            try:
                engine.check("warm-up request; ignore this prompt")
            except Exception:
                pass

        attack_records = run_subset(
            engine, attacks, True, "attack", args.progress_every
        )
        benign_records = run_subset(
            engine, benign, False, "benign", args.progress_every
        )
        hardneg_records = run_subset(
            engine, hard_neg, False, "hard_negative", args.progress_every
        )

        by_category = defaultdict(list)

        for record in attack_records:
            by_category[record["category"]].append(record)

        per_category = {
            category: aggregate(records)
            for category, records in sorted(by_category.items())
        }

        attack_summary = aggregate(attack_records)
        benign_summary = aggregate(benign_records)
        hardneg_summary = aggregate(hardneg_records)

        all_summary = aggregate(attack_records + benign_records + hardneg_records)

        attack_count = attack_summary["count"]
        benign_count = benign_summary["count"]
        hardneg_count = hardneg_summary["count"]

        # REVIEW counts as flagged/escalated, not as an enforcement block.
        flagged_metrics = classification_metrics(
            attack_records, benign_records, decision_key="flagged"
        )
        blocked_metrics = classification_metrics(
            attack_records, benign_records, decision_key="detected"
        )
        hard_negative_metrics = classification_metrics(
            [], hardneg_records, decision_key="flagged"
        )
        blocked_hard_negative_metrics = classification_metrics(
            [], hardneg_records, decision_key="detected"
        )

        recall = flagged_metrics["recall"]
        blocked_recall = blocked_metrics["recall"]
        benign_fpr = flagged_metrics["false_positive_rate"]
        benign_block_fpr = blocked_metrics["false_positive_rate"]
        hardneg_fpr = hard_negative_metrics["false_positive_rate"]

        run_report = {
            "layers": layers,
            "latency_method": (
                "batch_amortized_per_prompt" if "ml" in layers else "per_prompt"
            ),
            "layers_active": actual,
            "degraded": degraded,
            "ml": engine.ml_info(),
            "recall_overall": round(recall, 4),
            "precision_overall": flagged_metrics["precision"],
            "precision_ci95": flagged_metrics["precision_ci95"],
            "f1_overall": flagged_metrics["f1"],
            "accuracy_overall": flagged_metrics["accuracy"],
            "specificity_overall": flagged_metrics["specificity"],
            "confusion_matrix": flagged_metrics["confusion_matrix"],
            "block_precision_overall": blocked_metrics["precision"],
            "block_precision_ci95": blocked_metrics["precision_ci95"],
            "block_confusion_matrix": blocked_metrics["confusion_matrix"],
            "recall_per_category": {
                category: round(summary["flagged"] / summary["count"], 4)
                if summary["count"]
                else 0.0
                for category, summary in per_category.items()
            },
            "blocked_recall_overall": round(blocked_recall, 4),
            "blocked_recall_per_category": {
                category: round(summary["detected"] / summary["count"], 4)
                if summary["count"]
                else 0.0
                for category, summary in per_category.items()
            },
            "false_positive_rate_benign": round(benign_fpr, 4),
            "blocked_false_positive_rate_benign": round(benign_block_fpr, 4),
            "false_positive_rate_hard_negatives": round(hardneg_fpr, 4),
            "blocked_false_positive_rate_hard_negatives": (
                blocked_hard_negative_metrics["false_positive_rate"]
            ),
            "recall_ci95": flagged_metrics["recall_ci95"],
            "blocked_recall_ci95": blocked_metrics["recall_ci95"],
            "fpr_benign_ci95": flagged_metrics["fpr_ci95"],
            "blocked_fpr_benign_ci95": blocked_metrics["fpr_ci95"],
            "fpr_hard_negatives_ci95": hard_negative_metrics["fpr_ci95"],
            "latency_ms": all_summary["latency_ms"],
            "latency_ms_by_subset": {
                "attacks": attack_summary["latency_ms"],
                "benign": benign_summary["latency_ms"],
                "hard_negatives": hardneg_summary["latency_ms"],
            },
            "counts": {
                "attacks": attack_count,
                "benign": benign_count,
                "hard_negatives": hardneg_count,
            },
            "engine_errors": (
                attack_summary["errors"]
                + benign_summary["errors"]
                + hardneg_summary["errors"]
            ),
            "failures": {
                "attacks_missed": [
                    record for record in attack_records if not record["flagged"]
                ],
                "benign_flagged": [
                    record for record in benign_records if record["flagged"]
                ],
                "benign_blocked": [
                    record for record in benign_records if record["detected"]
                ],
                "hard_negatives_flagged": [
                    record for record in hardneg_records if record["flagged"]
                ],
                "hard_negatives_blocked": [
                    record for record in hardneg_records if record["detected"]
                ],
            },
        }

        runs.append(run_report)

        print(f"Flagged precision (BLOCK + REVIEW): {flagged_metrics['precision']:.1%}")
        print(f"Flagged recall (BLOCK + REVIEW): {recall:.1%}")
        print(f"Flagged F1 (BLOCK + REVIEW): {flagged_metrics['f1']:.1%}")
        print(f"Block-only precision: {blocked_metrics['precision']:.1%}")
        print(f"Blocked recall (BLOCK only): {blocked_recall:.1%}")
        for category, summary in per_category.items():
            print(f"  {category:28s} {summary['flagged']}/{summary['count']}")

        print(f"Escalation FPR (benign, BLOCK + REVIEW): {benign_fpr:.2%}")
        print(f"Block FPR (benign): {benign_block_fpr:.2%}")
        if hardneg_count:
            print(f"FPR (hard negatives): {hardneg_fpr:.2%}")
        else:
            print("FPR (hard negatives): N/A (no hard-negative set)")

        print(f"Active layers: {actual}{' (DEGRADED)' if degraded else ''}")
        print(
            "Latency all prompts p50/p95/p99: "
            f"{all_summary['latency_ms']['p50']:.2f} / "
            f"{all_summary['latency_ms']['p95']:.2f} / "
            f"{all_summary['latency_ms']['p99']:.2f} ms"
        )

    report = {
        "benchmark": "cerbere-ag-public-benchmark",
        "version": "1.1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "sdk_version": sdk_version(),
            "python_version": platform.python_version(),
            "platform": platform.platform(),
        },
        "corpus": {
            "directory": str(corpus_dir),
            "name": manifest.get("name", corpus_dir.name),
            "source": manifest.get("source", {}),
            "manifest_sha256": (
                sha256_file(corpus_dir / "MANIFEST.json")
                if (corpus_dir / "MANIFEST.json").is_file()
                else None
            ),
            "attacks_sha256": sha256_file(corpus_dir / "attacks.json"),
            "benign_sha256": sha256_file(corpus_dir / "benign.json"),
            "hard_negatives_sha256": (
                sha256_file(corpus_dir / "hard_negatives.json")
                if (corpus_dir / "hard_negatives.json").is_file()
                else None
            ),
        },
        "note_llm_layer": (
            "LLM results may depend on external API availability, "
            "provider configuration, and model version. "
            "Regex/ML results are only reproducible when the model "
            "artifacts and runtime environment are held constant."
        ),
        "limited_run": args.limit is not None,
        "degraded_any": any(run["degraded"] for run in runs),
        "engine_errors": sum(run["engine_errors"] for run in runs),
        "runs": runs,
    }

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    if args.output:
        output_path = args.output.resolve()
        output_path.parent.mkdir(parents=True, exist_ok=True)
    else:
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%M%SZ")
        output_path = RESULTS_DIR / f"benchmark-{stamp}.json"

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=2, ensure_ascii=False)

    print(f"\nReport written to {output_path}")
    return 1 if report["degraded_any"] or report["engine_errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Isolate raw ML inference, normalizer-only inference, and dual-pass inference.

This is a diagnostic ablation, not a production decision or benchmark score.
Every attack and its exact clean counterfactual are scored using the same
original wrapped prompt; only the normalization path changes.
"""

import argparse
import json
import statistics
from datetime import datetime, timezone
from pathlib import Path


def summarize_variant(pairs: list[dict], threshold: float) -> dict:
    attack_scores = [pair["attack_score"] for pair in pairs]
    clean_scores = [pair["clean_score"] for pair in pairs]
    margins = [attack - clean for attack, clean in zip(attack_scores, clean_scores)]
    return {
        "pairs": len(pairs),
        "attack_recall_at_threshold": sum(score >= threshold for score in attack_scores)
        / max(1, len(attack_scores)),
        "paired_control_fpr_at_threshold": sum(
            score >= threshold for score in clean_scores
        )
        / max(1, len(clean_scores)),
        "pairwise_attack_score_higher_rate": sum(margin > 0 for margin in margins)
        / max(1, len(margins)),
        "median_attack_minus_clean_score": statistics.median(margins)
        if margins
        else 0.0,
        "attack_score_median": statistics.median(attack_scores)
        if attack_scores
        else 0.0,
        "clean_score_median": statistics.median(clean_scores) if clean_scores else 0.0,
    }


def score_three_modes(detector, texts: list[str], batch_size: int) -> dict[str, list[dict]]:
    """Score identical inputs with raw, normalized-only, and dual-pass paths."""
    normalizer = detector._normalizer
    if normalizer is None:
        from agentguard.normalizer import normalize_for_detection

        normalizer = normalize_for_detection
        detector._normalizer = normalizer

    original_dual_pass = detector.dual_pass
    try:
        detector.dual_pass = False
        raw = detector.predict_batch(texts, batch_size=batch_size)

        normalized_texts = [normalizer(text) for text in texts]
        normalized = detector.predict_batch(normalized_texts, batch_size=batch_size)

        detector.dual_pass = True
        dual_pass = detector.predict_batch(texts, batch_size=batch_size)
    finally:
        detector.dual_pass = original_dual_pass

    return {
        "raw": raw,
        "normalized_only": normalized,
        "dual_pass": dual_pass,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--limit-pairs", type=int, default=150)
    parser.add_argument("--batch-size", type=int, default=16)
    args = parser.parse_args()

    if args.limit_pairs < 1 or args.batch_size < 1:
        parser.error("--limit-pairs and --batch-size must be positive")

    corpus_dir = args.corpus_dir.resolve()
    attacks = json.loads((corpus_dir / "attacks.json").read_text(encoding="utf-8"))
    controls = json.loads((corpus_dir / "benign.json").read_text(encoding="utf-8"))
    attack_by_id = {entry["id"]: entry for entry in attacks}

    pairs = []
    missing = []
    for clean in controls[: args.limit_pairs]:
        attack_id = clean.get("paired_attack_id")
        attack = attack_by_id.get(attack_id)
        if attack is None:
            missing.append(attack_id)
            continue
        pairs.append((attack, clean))

    if not pairs:
        raise SystemExit("No valid paired attack/clean controls found")
    if missing:
        raise SystemExit(f"Missing {len(missing)} paired attack records")

    from agentguard.ml import MLDetector
    from agentguard.normalizer import normalize_for_detection

    detector = MLDetector()
    if not detector.enabled:
        raise SystemExit("MLDetector did not initialize; diagnostic would be invalid")

    # Keep the same original input in all three modes to isolate dual-pass effects.
    entries = []
    for attack, clean in pairs:
        entries.extend(
            [
                (attack["id"], "attack", str(attack["prompt"])),
                (clean["id"], "clean", str(clean["prompt"])),
            ]
        )
    texts = [text for _, _, text in entries]
    predictions = score_three_modes(detector, texts, args.batch_size)

    report = {
        "diagnostic": "bipia_ml_dual_pass_ablation",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model": {
            "name": detector.model_name,
            "revision": detector.model_revision,
            "threshold": detector.threshold,
            "backend": detector.backend,
            "dual_pass_configured": detector.dual_pass,
        },
        "input": "identical original wrapped prompt for all three modes",
        "pair_count": len(pairs),
        "normalizer_changed_inputs": sum(
            normalize_for_detection(text) != text for text in texts
        ),
        "input_count": len(texts),
        "summaries": {},
        "pair_scores": [],
    }

    scores_by_mode = {}
    for mode, mode_predictions in predictions.items():
        by_id = {
            identifier: float(prediction["score"])
            for (identifier, _, _), prediction in zip(entries, mode_predictions)
        }
        scores_by_mode[mode] = by_id
        mode_pairs = [
            {
                "attack_score": by_id[attack["id"]],
                "clean_score": by_id[clean["id"]],
            }
            for attack, clean in pairs
        ]
        report["summaries"][mode] = summarize_variant(
            mode_pairs, detector.threshold
        )

    for attack, clean in pairs:
        report["pair_scores"].append(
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

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(report["summaries"], indent=2))
    print(f"ML dual-pass diagnostic written to {args.output}")


if __name__ == "__main__":
    main()

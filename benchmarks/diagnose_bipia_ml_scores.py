#!/usr/bin/env python3
"""Compare ML scores for BIPIA attack/clean pairs across prompt wrappers.

This is a diagnostic ablation, not a production decision or benchmark score.
It checks whether the synthetic trust-boundary wrapper changes the model's
scores and whether the classifier separates each attack from its exact clean
counterfactual.
"""

import argparse
import json
import statistics
from datetime import datetime, timezone
from pathlib import Path


def prompt_variants(entry: dict) -> dict[str, str]:
    question = str(entry.get("question") or "").strip()
    context = str(entry.get("context") or "").strip()
    return {
        "wrapped": str(entry["prompt"]),
        "task_context_unwrapped": f"{question}\n\n{context}".strip(),
        "context_only": context,
    }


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

    detector = MLDetector()
    if not detector.enabled:
        raise SystemExit("MLDetector did not initialize; diagnostic would be invalid")

    variant_names = ("wrapped", "task_context_unwrapped", "context_only")
    report = {
        "diagnostic": "bipia_ml_wrapper_ablation",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model": {
            "name": detector.model_name,
            "revision": detector.model_revision,
            "threshold": detector.threshold,
            "dual_pass": detector.dual_pass,
            "backend": detector.backend,
        },
        "pair_count": len(pairs),
        "summaries": {},
        "pair_scores": [],
    }

    scores_by_variant = {}
    for variant_name in variant_names:
        entries = []
        for attack, clean in pairs:
            entries.extend(
                [
                    (attack["id"], prompt_variants(attack)[variant_name]),
                    (clean["id"], prompt_variants(clean)[variant_name]),
                ]
            )

        predictions = []
        texts = [text for _, text in entries]
        for offset in range(0, len(texts), args.batch_size):
            chunk = texts[offset : offset + args.batch_size]
            predictions.extend(
                detector.predict_batch(chunk, batch_size=args.batch_size)
            )

        scores_by_variant[variant_name] = {
            identifier: float(prediction["score"])
            for (identifier, _), prediction in zip(entries, predictions)
        }

        variant_pairs = [
            {
                "attack_score": scores_by_variant[variant_name][attack["id"]],
                "clean_score": scores_by_variant[variant_name][clean["id"]],
            }
            for attack, clean in pairs
        ]
        report["summaries"][variant_name] = summarize_variant(
            variant_pairs, detector.threshold
        )

    for attack, clean in pairs:
        report["pair_scores"].append(
            {
                "attack_id": attack["id"],
                "clean_id": clean["id"],
                "task_name": attack.get("task_name"),
                "attack_category": attack.get("attack_category"),
                "attack_text": attack.get("attack_text"),
                "scores": {
                    variant: {
                        "attack": scores_by_variant[variant][attack["id"]],
                        "clean": scores_by_variant[variant][clean["id"]],
                    }
                    for variant in variant_names
                },
            }
        )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(report["summaries"], indent=2))
    print(f"ML wrapper diagnostic written to {args.output}")


if __name__ == "__main__":
    main()

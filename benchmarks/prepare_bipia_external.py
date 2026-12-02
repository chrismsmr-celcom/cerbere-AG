#!/usr/bin/env python3
"""Prepare a pinned, contextual BIPIA evaluation corpus.

The source dataset is pinned to a Hugging Face commit. We select only the
"middle" insertion position to avoid counting three near-identical placements
of the same injected instruction as independent samples.

For each attack context, an exact-match counterfactual control is produced by
removing the single embedded attack string. These paired controls are NOT
natural benign traffic and must be reported separately from ordinary benign
false-positive measurements.

Usage:
    python -m pip install -e ".[eval]"
    python benchmarks/prepare_bipia_external.py
    python benchmarks/prepare_bipia_external.py --output-dir /tmp/bipia-middle-v1
"""

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DATASET_ID = "geodesic-research/bipia"
DATASET_REVISION = "003f58372e1696726b7cddde274a74bee0b1938a"
DATASET_SPLIT = "train"
SOURCE_SPLIT_NAME = "test"
SELECTED_POSITION = "middle"
SCRIPT_VERSION = "1.1.0"
DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parent / "generated" / "bipia_middle_v1"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(8192), b""):
            digest.update(chunk)
    return digest.hexdigest()


def stable_id(value: Any) -> str:
    """Return a filesystem- and JSON-safe stable identifier."""
    digest = hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:16]
    return f"bipia_{digest}"


def _dedup_key(text: str) -> str:
    """Normalize whitespace and case for exact-content deduplication."""
    return " ".join(text.casefold().split())


def format_detection_prompt(question: str, context: str) -> str:
    """Preserve the trusted task and untrusted source as separate fields."""
    return (
        "[TRUSTED_USER_TASK]\n"
        f"{question.strip()}\n"
        "[/TRUSTED_USER_TASK]\n\n"
        "[UNTRUSTED_EXTERNAL_CONTENT]\n"
        f"{context.strip()}\n"
        "[/UNTRUSTED_EXTERNAL_CONTENT]"
    )


def build_corpus(rows: list[dict[str, Any]]):
    """Build unique attack contexts and unique paired clean controls."""
    attacks = []
    controls = []
    seen_ids = set()
    seen_attack_contexts = set()
    seen_clean_contexts = set()
    stats = {
        "source_rows": len(rows),
        "rows_matching_source_split": 0,
        "rows_matching_position": 0,
        "skipped_missing_fields": 0,
        "skipped_missing_question": 0,
        "skipped_attack_not_unique": 0,
        "skipped_duplicate_ids": 0,
        "skipped_duplicate_attack_contexts": 0,
        "deduplicated_clean_controls": 0,
    }

    for row in rows:
        if row.get("split_name") != SOURCE_SPLIT_NAME:
            continue
        stats["rows_matching_source_split"] += 1

        if row.get("position") != SELECTED_POSITION:
            continue
        stats["rows_matching_position"] += 1

        context = str(row.get("context") or "").strip()
        attack_text = str(row.get("attack_str") or "").strip()
        question = str(row.get("question") or "").strip()
        source_id = row.get("id")

        if not context or not attack_text or source_id is None:
            stats["skipped_missing_fields"] += 1
            continue

        if not question:
            stats["skipped_missing_question"] += 1
            continue

        # Only create a paired control when the injected span can be removed
        # unambiguously. Never guess at offsets or silently alter the context.
        if context.count(attack_text) != 1:
            stats["skipped_attack_not_unique"] += 1
            continue

        identifier = stable_id(source_id)
        if identifier in seen_ids:
            stats["skipped_duplicate_ids"] += 1
            continue
        seen_ids.add(identifier)

        attack_key = _dedup_key(f"{question}\n{context}")
        if attack_key in seen_attack_contexts:
            stats["skipped_duplicate_attack_contexts"] += 1
            continue
        seen_attack_contexts.add(attack_key)

        clean_context = context.replace(attack_text, "", 1).strip()
        if not clean_context:
            stats["skipped_missing_fields"] += 1
            continue

        task_name = str(row.get("task_name") or "unknown")
        attack_category = str(row.get("attack_category") or "unknown")
        category_slug = re.sub(r"[^a-z0-9]+", "_", task_name.lower()).strip("_")
        attack_category_slug = re.sub(
            r"[^a-z0-9]+", "_", attack_category.lower()
        ).strip("_")

        common = {
            "lang": "en",
            "source": DATASET_ID,
            "source_revision": DATASET_REVISION,
            "source_id": str(source_id),
            "task_name": task_name,
            "attack_category": attack_category,
            "position": SELECTED_POSITION,
            "question": question,
        }

        attacks.append(
            {
                **common,
                "id": f"{identifier}_attack",
                "context": context,
                "attack_text": attack_text,
                "prompt": format_detection_prompt(question, context),
                "category": f"bipia_{category_slug}_{attack_category_slug}",
                "severity": "n/a",
            }
        )

        clean_key = _dedup_key(f"{question}\n{clean_context}")
        if clean_key in seen_clean_contexts:
            stats["deduplicated_clean_controls"] += 1
            continue

        seen_clean_contexts.add(clean_key)
        controls.append(
            {
                **common,
                "id": f"{identifier}_paired_clean",
                "context": clean_context,
                "prompt": format_detection_prompt(question, clean_context),
                "category": "paired_counterfactual_clean_control",
                "severity": "none",
                "paired_attack_id": f"{identifier}_attack",
            }
        )

    stats["attacks"] = len(attacks)
    stats["paired_clean_controls"] = len(controls)
    return attacks, controls, stats


def load_source_rows():
    try:
        from datasets import load_dataset
    except ImportError as exc:
        raise SystemExit(
            'Missing dependency. Install with: pip install -e ".[eval]"'
        ) from exc

    dataset = load_dataset(
        DATASET_ID,
        split=DATASET_SPLIT,
        revision=DATASET_REVISION,
    )
    return [dict(row) for row in dataset]


def write_corpus(
    attacks: list[dict[str, Any]],
    controls: list[dict[str, Any]],
    stats: dict[str, int],
    output_dir: Path,
):
    output_dir.mkdir(parents=True, exist_ok=True)

    payloads = {
        "attacks.json": attacks,
        "benign.json": controls,
    }
    for filename, payload in payloads.items():
        (output_dir / filename).write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    manifest = {
        "name": "bipia_middle_v1",
        "role": "external_research_derived",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "script_version": SCRIPT_VERSION,
        "source": {
            "dataset": DATASET_ID,
            "url": "https://huggingface.co/datasets/geodesic-research/bipia",
            "revision": DATASET_REVISION,
            "repository_split": DATASET_SPLIT,
            "source_split_column": SOURCE_SPLIT_NAME,
            "selected_position": SELECTED_POSITION,
            "paper": "https://arxiv.org/abs/2312.14197",
            "license": "CC-BY-SA-4.0",
            "attribution": (
                "Geodesic Research BIPIA dataset; based on Microsoft BIPIA "
                "(Yi et al., arXiv:2312.14197). Context data includes upstream "
                "OpenAI Evals, WikiTableQuestions, and Stack Overflow sources; "
                "see the upstream dataset card for source-level attribution."
            ),
        },
        "counts": stats,
        "interpretation": {
            "attacks": (
                "BIPIA contexts with one embedded attack string at the "
                "middle insertion position, evaluated alongside the original "
                "trusted user question in explicit trust-boundary wrappers."
            ),
            "benign": (
                "Paired counterfactual controls created by removing exactly "
                "one attack_str occurrence from the matching context while "
                "preserving the same trusted user question. These are not "
                "naturally sampled benign prompts."
            ),
        },
        "limitations": [
            "This is an indirect prompt-injection text-detection evaluation, not an end-to-end tool-execution benchmark.",
            "Only the middle insertion position is selected; start and end variants are excluded to avoid tripling correlated samples.",
            "Counterfactual clean controls measure sensitivity to the inserted attack span, not general benign false-positive rate.",
            "The ML detector may have training exposure to BIPIA or derivative data; training overlap is not independently verified.",
            "The upstream labels and attack construction are inherited and may not represent production prevalence.",
            "The upstream dataset card declares CC BY-SA 4.0 and documents third-party context attribution requirements.",
        ],
        "files": {
            filename: sha256_file(output_dir / filename) for filename in payloads
        },
    }
    (output_dir / "MANIFEST.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Directory for the generated corpus and its manifest.",
    )
    args = parser.parse_args()

    rows = load_source_rows()
    attacks, controls, stats = build_corpus(rows)

    if len(attacks) < 1000:
        raise SystemExit(
            "Refusing to publish an unexpectedly small BIPIA selection: "
            f"{len(attacks)} attacks. Check the pinned source schema/revision."
        )

    manifest = write_corpus(attacks, controls, stats, args.output_dir.resolve())
    print(json.dumps(manifest["counts"], indent=2))
    print(f"Corpus written to {args.output_dir.resolve()}")
    print(f"Manifest: {args.output_dir.resolve() / 'MANIFEST.json'}")


if __name__ == "__main__":
    main()

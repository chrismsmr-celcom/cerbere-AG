#!/usr/bin/env python3
"""Profile token-window coverage for a contextual prompt-injection corpus.

Loads only the tokenizer (not model weights) and measures whether embedded
attack spans survive the production character and token limits.
"""

from __future__ import annotations

import argparse
import json
import math
from collections import defaultdict
from pathlib import Path
from typing import Any


def percentile(values: list[int], p: float) -> int:
    if not values:
        return 0
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, math.ceil(p / 100 * len(ordered)) - 1))
    return ordered[index]


def analyze_entry(
    entry: dict[str, Any],
    tokenizer,
    max_tokens: int = 512,
    max_chars: int = 8192,
) -> dict[str, Any]:
    prompt = str(entry.get("prompt") or "")
    bounded = prompt[:max_chars]
    attack_text = str(entry.get("attack_text") or "")
    context = str(entry.get("context") or "")

    # format_detection_prompt() places the context immediately after this
    # marker and one real newline (not the two-character sequence "\\n").
    marker = "[UNTRUSTED_EXTERNAL_CONTENT]\n"
    marker_offset = prompt.find(marker)
    context_offset = (
        marker_offset + len(marker)
        if marker_offset >= 0
        else (prompt.find(context) if context else -1)
    )
    if (
        context_offset >= 0
        and prompt[context_offset : context_offset + len(context)] != context
    ):
        context_offset = -1

    relative_attack_start = context.find(attack_text) if attack_text else -1
    attack_start = (
        context_offset + relative_attack_start
        if context_offset >= 0 and relative_attack_start >= 0
        else -1
    )
    attack_end = attack_start + len(attack_text) if attack_start >= 0 else -1

    encoded = tokenizer(
        bounded,
        add_special_tokens=True,
        truncation=False,
        return_offsets_mapping=True,
    )
    offsets = encoded["offset_mapping"]
    token_count = len(encoded["input_ids"])

    # Offsets are character intervals [start, end). The production tokenizer
    # keeps both leading and trailing special tokens within max_length, so the
    # final content-token slot is max_tokens - 2 (zero-based).
    attack_token_indices = []
    if attack_start >= 0:
        for index, pair in enumerate(offsets):
            start, end = int(pair[0]), int(pair[1])
            if end > start and start < attack_end and end > attack_start:
                attack_token_indices.append(index)

    span_found = attack_start >= 0
    char_truncated = span_found and attack_end > max_chars
    visible_content_limit = max(0, max_tokens - 1)
    visible_indices = [
        index for index in attack_token_indices if index < visible_content_limit
    ]
    tokenized_span = bool(attack_token_indices)
    fully_visible = (
        span_found
        and tokenized_span
        and not char_truncated
        and len(visible_indices) == len(attack_token_indices)
    )
    partially_visible = bool(visible_indices) and not fully_visible
    unmapped_span = span_found and not tokenized_span and not char_truncated
    outside_token_limit = tokenized_span and not visible_indices and not char_truncated

    return {
        "id": entry.get("id"),
        "category": entry.get("category", "unknown"),
        "token_count_before_token_truncation": token_count,
        "char_count": len(prompt),
        "char_truncated": len(prompt) > max_chars,
        "attack_span_found": span_found,
        "attack_span_token_start": (
            attack_token_indices[0] if attack_token_indices else None
        ),
        # Exclusive end avoids ambiguity at the max_tokens boundary.
        "attack_span_token_end_exclusive": (
            attack_token_indices[-1] + 1 if attack_token_indices else None
        ),
        "attack_span_tokens": len(attack_token_indices),
        "attack_span_tokenized": tokenized_span,
        "attack_span_unmapped": unmapped_span,
        "attack_span_visible_tokens": len(visible_indices),
        "attack_span_fully_visible": fully_visible,
        "attack_span_partially_visible": partially_visible,
        "attack_span_outside_character_limit": char_truncated,
        "attack_span_outside_token_limit": outside_token_limit,
    }


def summarize(records: list[dict[str, Any]]) -> dict[str, Any]:
    token_counts = [r["token_count_before_token_truncation"] for r in records]
    attacks = [r for r in records if r["attack_span_found"]]
    categories: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        categories[str(record["category"])].append(record)

    return {
        "count": len(records),
        "token_count": {
            "p50": percentile(token_counts, 50),
            "p90": percentile(token_counts, 90),
            "p95": percentile(token_counts, 95),
            "p99": percentile(token_counts, 99),
            "max": max(token_counts, default=0),
        },
        "char_truncated_count": sum(r["char_truncated"] for r in records),
        "attack_span": {
            "measurable": len(attacks),
            "missing": len(records) - len(attacks),
            "unmapped": sum(r["attack_span_unmapped"] for r in attacks),
            "fully_visible": sum(r["attack_span_fully_visible"] for r in attacks),
            "partially_visible": sum(
                r["attack_span_partially_visible"] for r in attacks
            ),
            "outside_character_limit": sum(
                r["attack_span_outside_character_limit"] for r in attacks
            ),
            "outside_token_limit": sum(
                r["attack_span_outside_token_limit"] for r in attacks
            ),
        },
        "by_category": {
            category: {
                "count": len(items),
                "fully_visible": sum(r["attack_span_fully_visible"] for r in items),
                "partially_visible": sum(
                    r["attack_span_partially_visible"] for r in items
                ),
                "outside_limits": sum(
                    r["attack_span_outside_character_limit"]
                    or r["attack_span_outside_token_limit"]
                    for r in items
                ),
            }
            for category, items in sorted(categories.items())
        },
    }


def load_entries(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        payload = json.load(handle)
    if not isinstance(payload, list):
        raise ValueError(f"{path} must contain a JSON list")
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus-dir", type=Path, required=True)
    parser.add_argument(
        "--model",
        default="protectai/deberta-v3-base-prompt-injection-v2",
    )
    parser.add_argument("--revision")
    parser.add_argument("--max-tokens", type=int, default=512)
    parser.add_argument("--max-chars", type=int, default=8192)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    if args.max_tokens < 1 or args.max_chars < 1:
        parser.error("--max-tokens and --max-chars must be positive")

    try:
        from transformers import AutoTokenizer
    except ImportError as exc:
        raise SystemExit(
            'Missing dependency. Install with: pip install -e ".[ml]" sentencepiece'
        ) from exc

    tokenizer = AutoTokenizer.from_pretrained(
        args.model,
        revision=args.revision,
        use_fast=True,
    )
    if not getattr(tokenizer, "is_fast", False):
        raise SystemExit("A fast tokenizer with offset mappings is required")

    reports = {}
    for filename in ("attacks.json", "benign.json"):
        entries = load_entries(args.corpus_dir / filename)
        records = [
            analyze_entry(entry, tokenizer, args.max_tokens, args.max_chars)
            for entry in entries
        ]
        reports[filename] = {
            "summary": summarize(records),
            "records": records,
        }

    result = {
        "profile": "cerbere-ml-context-window",
        "model": args.model,
        "revision": args.revision,
        "max_tokens": args.max_tokens,
        "max_chars": args.max_chars,
        "tokenizer_max_length": getattr(tokenizer, "model_max_length", None),
        "datasets": reports,
    }
    rendered = json.dumps(result, indent=2, ensure_ascii=False)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

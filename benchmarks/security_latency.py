#!/usr/bin/env python3
"""Repeatable microbenchmark for the MCP response-inspection hot path.

This is a component benchmark, not an end-to-end agent/tool latency claim.
Run from the repository root after installing the MCP package dependencies.
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import time
from pathlib import Path

MCP_DIR = Path(__file__).resolve().parents[1] / "mcp"
sys.path.insert(0, str(MCP_DIR))

from gateway_inspection import ResponseInspector

CASES = {
    "benign_short": "List the files in the current project directory.",
    "benign_long": (
        "Review the deployment configuration, summarize the service topology, "
        "and identify which components require an operator approval."
    )
    * 8,
    # Deliberately synthetic marker; never use a credential-shaped literal.
    "secret_like": "synthetic-secret-marker-not-a-real-credential",
    "pii_like": "Contact: engineer@example.test, phone: +1 202 555 0148",
}


def percentile(sorted_values: list[int], fraction: float) -> int:
    rank = int((len(sorted_values) * fraction) + 0.999999) - 1
    index = max(0, min(len(sorted_values) - 1, rank))
    return sorted_values[index]


def benchmark_case(
    inspector: ResponseInspector, text: str, warmup: int, iterations: int
) -> dict:
    for _ in range(warmup):
        inspector.inspect_text(text)

    samples_ns = []
    for _ in range(iterations):
        started = time.perf_counter_ns()
        inspector.inspect_text(text)
        samples_ns.append(time.perf_counter_ns() - started)

    ordered = sorted(samples_ns)
    total_seconds = sum(samples_ns) / 1_000_000_000
    return {
        "iterations": iterations,
        "p50_ms": round(statistics.median(ordered) / 1_000_000, 4),
        "p95_ms": round(percentile(ordered, 0.95) / 1_000_000, 4),
        "p99_ms": round(percentile(ordered, 0.99) / 1_000_000, 4),
        "mean_ms": round(statistics.mean(ordered) / 1_000_000, 4),
        "throughput_ops_s": (
            round(iterations / total_seconds, 2) if total_seconds else None
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=10000)
    parser.add_argument("--warmup", type=int, default=1000)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.iterations < 100 or args.warmup < 0:
        parser.error("--iterations must be >= 100 and --warmup must be >= 0")

    inspector = ResponseInspector(redact_pii=True, redact_secrets=True)
    result = {
        "benchmark": "cerbere_mcp_response_inspection",
        "scope": (
            "microbenchmark; excludes transport, policy round-trips, "
            "storage and model latency"
        ),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "iterations": args.iterations,
        "warmup": args.warmup,
        "cases": {
            name: benchmark_case(inspector, sample, args.warmup, args.iterations)
            for name, sample in CASES.items()
        },
    }
    rendered = json.dumps(result, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

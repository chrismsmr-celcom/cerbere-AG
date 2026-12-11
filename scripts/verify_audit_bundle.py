#!/usr/bin/env python3
"""Verify an exported Cerbere JSONL audit chain against external anchors.

This verifier uses only the Python standard library unless --public-key is
provided. Keep anchors on a separate host or append-only storage.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

_CANONICAL_FIELDS = (
    "event_id",
    "timestamp",
    "event_type",
    "org_id",
    "actor",
    "resource",
    "action",
    "details",
    "risk_level",
    "prev_hash",
)


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    records = []
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_number}: invalid JSON") from exc
            if not isinstance(value, dict):
                raise ValueError(f"{path}:{line_number}: expected a JSON object")
            records.append(value)
    return records


def verify_bundle(
    audit_path: str | Path,
    anchor_path: str | Path,
    public_key_path: str | Path | None = None,
) -> tuple[bool, dict]:
    """Verify entry hashes, every external anchor and optional Ed25519 signatures."""
    entries = _read_jsonl(Path(audit_path))
    anchors = _read_jsonl(Path(anchor_path))
    public_key = None
    if public_key_path is not None:
        try:
            from cryptography.hazmat.primitives import serialization
        except ImportError as exc:
            raise RuntimeError(
                "Ed25519 verification requires cryptography; install the signing extra"
            ) from exc
        public_key = serialization.load_pem_public_key(
            Path(public_key_path).read_bytes()
        )
    if not anchors:
        return False, {"status": "missing_anchor", "entries_checked": len(entries)}

    violations = []
    signatures_verified = 0
    signatures_unverified = 0
    signatures_failed = 0
    prefix_hashes = ["GENESIS"]

    previous_hash = "GENESIS"
    for position, entry in enumerate(entries):
        missing = [key for key in _CANONICAL_FIELDS if key not in entry]
        if missing:
            violations.append(
                {"type": "missing_fields", "position": position, "fields": missing}
            )
            prefix_hashes.append("")
            previous_hash = ""
            continue

        if entry["prev_hash"] != previous_hash:
            violations.append({"type": "chain_break", "position": position})
        canonical = {key: entry[key] for key in _CANONICAL_FIELDS}
        encoded = json.dumps(
            canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        computed = hashlib.sha256(encoded).hexdigest()
        if entry.get("entry_hash") != computed:
            violations.append({"type": "hash_mismatch", "position": position})

        signature_value = entry.get("signature")
        if signature_value:
            if public_key is None:
                signatures_unverified += 1
            else:
                try:
                    signed = (
                        json.loads(signature_value)
                        if isinstance(signature_value, str)
                        else signature_value
                    )
                    signature = base64.b64decode(
                        signed.get("signature", ""), validate=True
                    )
                    payload = {
                        key: value
                        for key, value in signed.items()
                        if key != "signature"
                    }
                    signed_bytes = json.dumps(
                        payload, sort_keys=True, separators=(",", ":")
                    ).encode("utf-8")
                    public_key.verify(signature, signed_bytes)
                    if (
                        payload.get("action") != "audit_checkpoint"
                        or payload.get("policy_name")
                        != f"chain:{entry.get('entry_hash')}"
                    ):
                        raise ValueError("checkpoint does not bind this audit head")
                    signatures_verified += 1
                except Exception:
                    signatures_failed += 1
                    violations.append(
                        {"type": "invalid_checkpoint_signature", "position": position}
                    )

        previous_hash = entry.get("entry_hash", "")
        prefix_hashes.append(previous_hash)

    # Validate every historical anchor against the exact chain prefix it attests.
    seen_counts = set()
    for anchor_index, anchor in enumerate(anchors):
        count = anchor.get("entry_count")
        head = anchor.get("head_hash")
        if (
            not isinstance(count, int)
            or isinstance(count, bool)
            or not 0 <= count <= len(entries)
        ):
            violations.append(
                {"type": "invalid_anchor_count", "anchor_index": anchor_index}
            )
            continue
        if count in seen_counts:
            violations.append(
                {"type": "duplicate_anchor_count", "anchor_index": anchor_index}
            )
        seen_counts.add(count)
        expected_head = prefix_hashes[count]
        if head != expected_head:
            violations.append(
                {
                    "type": "historical_anchor_head_mismatch",
                    "anchor_index": anchor_index,
                    "entry_count": count,
                }
            )

    # Keep an explicit final anchor check so truncation is easy to diagnose.
    final_anchor = anchors[-1]
    if final_anchor.get("entry_count") != len(entries):
        violations.append(
            {
                "type": "anchor_count_mismatch",
                "expected": final_anchor.get("entry_count"),
                "actual": len(entries),
            }
        )
    actual_head = prefix_hashes[-1]
    if final_anchor.get("head_hash") != actual_head:
        violations.append({"type": "anchor_head_mismatch"})

    report = {
        "status": "valid" if not violations else "tampered",
        "entries_checked": len(entries),
        "anchor_count": final_anchor.get("entry_count"),
        "head_hash": actual_head,
        "signatures_verified": signatures_verified,
        "signatures_unverified": signatures_unverified,
        "signatures_failed": signatures_failed,
        "violations": violations,
    }
    return not violations, report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("audit_jsonl", type=Path)
    parser.add_argument("anchor_jsonl", type=Path)
    parser.add_argument(
        "--public-key",
        type=Path,
        help="PEM Ed25519 public key for verifying audit checkpoint signatures",
    )
    args = parser.parse_args(argv)
    try:
        valid, report = verify_bundle(
            args.audit_jsonl, args.anchor_jsonl, args.public_key
        )
    except (OSError, ValueError, RuntimeError) as exc:
        print(json.dumps({"status": "error", "error": str(exc)}), file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0 if valid else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Value-free lineage identifiers for tool inputs and outputs.

Long string leaves are represented by SHA-256 IDs by default. Deployments may
set AGENTGUARD_LINEAGE_HMAC_KEY to prevent offline guessing of low-entropy
values. Raw values are never returned in provenance records.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import Any

_ALLOWED = {"PUBLIC", "INTERNAL", "CONFIDENTIAL", "SECRET", "UNTRUSTED", "MALICIOUS"}


def _string_leaves(value: Any, limit: int = 64):
    found = []

    def walk(item):
        if len(found) >= limit:
            return
        if isinstance(item, str):
            if len(item) >= 16:
                found.append(item)
        elif isinstance(item, dict):
            for child in item.values():
                walk(child)
                if len(found) >= limit:
                    break
        elif isinstance(item, (list, tuple)):
            for child in item:
                walk(child)
                if len(found) >= limit:
                    break

    walk(value)
    return found


def build_provenance_records(
    value: Any,
    *,
    source: str,
    classification: str = "INTERNAL",
    transformation: str = "observed",
    parent_data_ids: list[str] | None = None,
    limit: int = 64,
) -> list[dict[str, Any]]:
    """Build deduplicated, value-free records for long string leaves."""
    level = str(getattr(classification, "value", classification)).upper()
    if level not in _ALLOWED:
        level = "INTERNAL"
    key = os.getenv("AGENTGUARD_LINEAGE_HMAC_KEY", "").encode("utf-8")
    records = []
    seen = set()
    for value_text in _string_leaves(value, limit=max(1, min(limit, 64))):
        raw = value_text.encode("utf-8", errors="replace")
        digest = (
            hmac.new(key, raw, hashlib.sha256).hexdigest()
            if key
            else hashlib.sha256(raw).hexdigest()
        )
        identifier = ("hmac256:" if key else "sha256:") + digest
        if identifier in seen:
            continue
        seen.add(identifier)
        record = {
            "data_id": identifier,
            "parent_data_ids": list(dict.fromkeys(parent_data_ids or []))[:64],
            "classification": level,
            "source": str(source)[:256],
            "transformation": str(transformation)[:128],
        }
        if not key:
            record["content_sha256"] = digest
        records.append(record)
    return records

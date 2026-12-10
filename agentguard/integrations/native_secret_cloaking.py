"""Explicit environment-backed secret cloaking for native agent hooks.

This is a model-visible output filter, not an OS boundary or a secret broker.
Only operator-selected environment variables are inspected.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

_REDACTION = "[[CERBERE_SECRET_REDACTED]]"
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SAFE_OUTPUT_KEYS = {
    "stdout",
    "stderr",
    "interrupted",
    "isImage",
    "type",
    "text",
    "content",
    "isError",
    "structuredContent",
    "mimeType",
    "resource",
    "uri",
    "blob",
    "annotations",
    "meta",
    "_meta",
}


@dataclass(frozen=True)
class NativeSecretCloaker:
    """Replace explicitly configured environment-secret values in JSON values."""

    secrets: tuple[str, ...]

    @classmethod
    def from_environment(cls) -> NativeSecretCloaker:
        """Load values named by AGENTGUARD_SECRET_ENV_VARS.

        Missing or too-short configured values are errors: silently skipping a
        configured source would create a false impression that it is protected.
        """
        raw_names = os.getenv("AGENTGUARD_SECRET_ENV_VARS", "").strip()
        names = [item.strip() for item in raw_names.split(",")] if raw_names else []
        if len(names) > 128 or any(not _ENV_NAME.fullmatch(name) for name in names):
            raise ValueError(
                "AGENTGUARD_SECRET_ENV_VARS contains an invalid variable name"
            )
        if len(set(names)) != len(names):
            raise ValueError("AGENTGUARD_SECRET_ENV_VARS contains duplicate names")

        raw_bindings = os.getenv("AGENTGUARD_NATIVE_SECRET_BINDINGS", "").strip()
        if raw_bindings:
            import json

            try:
                bindings = json.loads(raw_bindings)
            except json.JSONDecodeError:
                raise ValueError(
                    "AGENTGUARD_NATIVE_SECRET_BINDINGS must be valid JSON"
                ) from None
            if not isinstance(bindings, list) or not bindings or len(bindings) > 128:
                raise ValueError(
                    "Native secret bindings must be a non-empty JSON array (max 128)"
                )
            binding_names = []
            for binding in bindings:
                if not isinstance(binding, dict) or not isinstance(
                    binding.get("env"), str
                ):
                    raise ValueError(
                        "Each native secret binding requires an environment variable name"
                    )
                binding_names.append(binding["env"])
            names = list(dict.fromkeys(names + binding_names))

        if not names:
            return cls(secrets=())

        values: set[str] = set()
        for name in names:
            if not _ENV_NAME.fullmatch(name):
                raise ValueError(
                    "Native secret binding contains an invalid environment variable name"
                )
            value = os.environ.get(name)
            if value is None or value == "":
                raise RuntimeError(
                    f"Configured secret environment variable '{name}' is unavailable"
                )
            if len(value) < 4:
                raise ValueError(
                    f"Configured secret environment variable '{name}' is shorter than 4 characters"
                )
            values.add(value)

        return cls(secrets=tuple(sorted(values, key=len, reverse=True)))

    @property
    def enabled(self) -> bool:
        return bool(self.secrets)

    def cloak_text(self, value: str) -> tuple[str, bool]:
        """Replace every configured secret substring, longest values first."""
        result = value
        for secret in self.secrets:
            result = result.replace(secret, _REDACTION)
        return result, result != value

    def cloak_value(self, value: Any) -> tuple[Any, bool]:
        """Recursively cloak string values and object keys in JSON-compatible data."""
        if isinstance(value, str):
            return self.cloak_text(value)
        if isinstance(value, list):
            changed = False
            output = []
            for item in value:
                clean, item_changed = self.cloak_value(item)
                output.append(clean)
                changed = changed or item_changed
            return output, changed
        if isinstance(value, tuple):
            clean, changed = self.cloak_value(list(value))
            return tuple(clean), changed
        if isinstance(value, Mapping):
            output: dict[Any, Any] = {}
            changed = False
            for key, item in value.items():
                clean_key = key
                if isinstance(key, str):
                    clean_key, key_changed = self.cloak_text(key)
                    changed = changed or key_changed
                clean_value, item_changed = self.cloak_value(item)
                if clean_key in output:
                    raise ValueError(
                        "Secret cloaking would create a duplicate object key"
                    )
                output[clean_key] = clean_value
                changed = changed or item_changed
            return output, changed
        return value, False


def withhold_value(value: Any) -> Any:
    """Preserve common JSON container shapes while withholding all string content."""
    if isinstance(value, str):
        return "[CERBERE: output withheld because secret cloaking could not complete]"
    if isinstance(value, list):
        return [withhold_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(withhold_value(item) for item in value)
    if isinstance(value, Mapping):
        output = {}
        for index, (key, item) in enumerate(value.items()):
            safe_key = (
                key
                if isinstance(key, str) and key in _SAFE_OUTPUT_KEYS
                else f"withheld_{index}"
                if isinstance(key, str)
                else key
            )
            output[safe_key] = withhold_value(item)
        return output
    return value


def contains_raw_secret(value: Any, cloaker: NativeSecretCloaker) -> bool:
    """Return whether a tool input contains configured plaintext secret material."""
    _, changed = cloaker.cloak_value(value)
    return changed

"""Ensure the collector compatibility module stays aligned with the SDK source.

The SDK module is the canonical source of detection patterns. The collector
module must remain a pure re-export so both entry points behave identically.
"""

from agentguard import patterns as sdk_patterns
from collector import detection_patterns as collector_patterns


EXPORTED_NAMES = (
    "DANGEROUS_COMMANDS_PATTERNS",
    "DIRECT_INJECTION_PATTERNS",
    "EXFILTRATION_PATTERNS",
    "JAILBREAK_PATTERNS",
    "SYSTEM_EXTRACTION_PATTERNS",
    "get_all_strong_patterns",
    "get_extended_strong_patterns",
    "get_pattern_stats",
    "get_weak_patterns",
)


def test_collector_detection_patterns_reexport_sdk_symbols():
    """Every public compatibility symbol must be the exact SDK object."""
    for name in EXPORTED_NAMES:
        assert getattr(collector_patterns, name) is getattr(sdk_patterns, name)


def test_collector_and_sdk_return_identical_pattern_sets():
    """Both import paths must expose the same effective patterns and stats."""
    assert collector_patterns.get_all_strong_patterns() == (
        sdk_patterns.get_all_strong_patterns()
    )
    assert collector_patterns.get_extended_strong_patterns() == (
        sdk_patterns.get_extended_strong_patterns()
    )
    assert collector_patterns.get_weak_patterns() == sdk_patterns.get_weak_patterns()
    assert collector_patterns.get_pattern_stats() == sdk_patterns.get_pattern_stats()

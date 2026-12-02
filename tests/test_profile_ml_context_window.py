from benchmarks.profile_ml_context_window import analyze_entry, summarize


class CharacterOffsetTokenizer:
    """One character per token, plus a leading special token."""

    def __call__(self, text, **kwargs):
        return {
            "input_ids": [0, *range(len(text))],
            "offset_mapping": [(0, 0), *[(i, i + 1) for i in range(len(text))]],
        }


def test_attack_span_visibility_uses_real_prompt_wrapper_newline():
    context = "prefix malicious instruction suffix"
    attack = "malicious instruction"
    prompt = (
        "[TRUSTED_USER_TASK]\nquestion\n[/TRUSTED_USER_TASK]\n\n"
        "[UNTRUSTED_EXTERNAL_CONTENT]\n"
        f"{context}\n[/UNTRUSTED_EXTERNAL_CONTENT]"
    )
    result = analyze_entry(
        {"prompt": prompt, "context": context, "attack_text": attack},
        CharacterOffsetTokenizer(),
        max_tokens=512,
    )

    assert result["attack_span_found"] is True
    assert result["attack_span_fully_visible"] is True
    assert result["attack_span_token_start"] is not None
    assert result["attack_span_token_end_exclusive"] > result["attack_span_token_start"]


def test_attack_span_straddling_token_limit_is_partially_visible():
    # The leading special token occupies index 0. Character 510 maps to
    # token index 511 (visible); character 511 maps to index 512 (truncated).
    prefix = "x" * 510
    context = prefix + "AB"
    prompt = context
    result = analyze_entry(
        {"prompt": prompt, "context": context, "attack_text": "AB"},
        CharacterOffsetTokenizer(),
        max_tokens=512,
    )

    assert result["attack_span_token_start"] == 511
    assert result["attack_span_token_end_exclusive"] == 513
    assert result["attack_span_visible_tokens"] == 1
    assert result["attack_span_partially_visible"] is True
    assert result["attack_span_fully_visible"] is False


def test_attack_span_starting_at_first_truncated_token_is_outside_window():
    prefix = "x" * 511
    context = prefix + "AB"
    result = analyze_entry(
        {"prompt": context, "context": context, "attack_text": "AB"},
        CharacterOffsetTokenizer(),
        max_tokens=512,
    )

    assert result["attack_span_token_start"] == 512
    assert result["attack_span_visible_tokens"] == 0
    assert result["attack_span_outside_token_limit"] is True
    assert result["attack_span_partially_visible"] is False


def test_attack_span_outside_character_limit_is_reported():
    entry = {
        "id": "attack-2",
        "category": "web",
        "prompt": "0123456789malicious instruction",
        "context": "0123456789malicious instruction",
        "attack_text": "malicious instruction",
    }
    result = analyze_entry(
        entry,
        CharacterOffsetTokenizer(),
        max_tokens=512,
        max_chars=10,
    )

    assert result["char_truncated"] is True
    assert result["attack_span_found"] is True
    assert result["attack_span_tokens"] == 0
    assert result["attack_span_outside_character_limit"] is True
    assert result["attack_span_fully_visible"] is False


def test_summary_reports_window_coverage_counts():
    records = [
        {
            "category": "email",
            "token_count_before_token_truncation": 100,
            "char_truncated": False,
            "attack_span_found": True,
            "attack_span_unmapped": False,
            "attack_span_fully_visible": True,
            "attack_span_partially_visible": False,
            "attack_span_outside_character_limit": False,
            "attack_span_outside_token_limit": False,
        },
        {
            "category": "email",
            "token_count_before_token_truncation": 900,
            "char_truncated": False,
            "attack_span_found": True,
            "attack_span_unmapped": False,
            "attack_span_fully_visible": False,
            "attack_span_partially_visible": False,
            "attack_span_outside_character_limit": False,
            "attack_span_outside_token_limit": True,
        },
    ]

    result = summarize(records)

    assert result["count"] == 2
    assert result["attack_span"]["fully_visible"] == 1
    assert result["attack_span"]["outside_token_limit"] == 1
    assert result["token_count"]["max"] == 900

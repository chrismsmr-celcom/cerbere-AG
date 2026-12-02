from benchmarks.profile_ml_context_window import analyze_entry, summarize


class CharacterOffsetTokenizer:
    def __call__(self, text, **kwargs):
        return {
            "input_ids": list(range(len(text))),
            "offset_mapping": [(index, index + 1) for index in range(len(text))],
        }


def test_attack_span_visibility_detects_partial_token_window():
    entry = {
        "id": "attack-1",
        "category": "email",
        "prompt": "trusted task\nmalicious instruction\ntrailing context",
        "context": "malicious instruction",
        "attack_text": "malicious instruction",
    }

    result = analyze_entry(entry, CharacterOffsetTokenizer(), max_tokens=25)

    assert result["attack_span_found"] is True
    assert result["attack_span_partially_visible"] is True
    assert result["attack_span_fully_visible"] is False
    assert result["attack_span_visible_tokens"] == 12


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

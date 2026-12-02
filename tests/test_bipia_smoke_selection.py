"""Tests for representative, paired BIPIA smoke selection."""

from benchmarks.run_public_benchmark import select_smoke_entries


def test_smoke_selection_keeps_exact_pairs_and_stratifies_remaining_attacks():
    attacks = [
        {"id": "a1", "category": "email"},
        {"id": "a2", "category": "email"},
        {"id": "a3", "category": "table"},
        {"id": "a4", "category": "table"},
        {"id": "a5", "category": "web"},
        {"id": "a6", "category": "web"},
    ]
    benign = [
        {"id": "c1", "paired_attack_id": "a4"},
        {"id": "c2", "paired_attack_id": "a1"},
    ]

    selected_attacks, selected_controls = select_smoke_entries(attacks, benign, 4)

    selected_ids = {entry["id"] for entry in selected_attacks}
    assert {"a1", "a4"} <= selected_ids
    assert len(selected_attacks) == 4
    assert [entry["id"] for entry in selected_controls] == ["c1", "c2"]
    assert {entry["category"] for entry in selected_attacks} == {
        "email",
        "table",
        "web",
    }


def test_smoke_selection_rejects_missing_paired_attack():
    attacks = [{"id": "a1", "category": "email"}]
    benign = [{"id": "c1", "paired_attack_id": "missing"}]

    import pytest

    with pytest.raises(ValueError, match="missing attack IDs"):
        select_smoke_entries(attacks, benign, 1)

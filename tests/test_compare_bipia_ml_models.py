"""Tests for paired BIPIA model comparison metrics."""

import pytest

from benchmarks.compare_bipia_ml_models import (
    binary_metrics,
    parse_model_spec,
    summarize_pairs,
)


def test_parse_model_spec_requires_pinned_revision():
    assert parse_model_spec("org/model@abc123") == ("org/model", "abc123")
    with pytest.raises(ValueError):
        parse_model_spec("org/model")


def test_binary_metrics_reports_auc_and_low_fpr_operating_point():
    result = binary_metrics(
        attack_scores=[0.9, 0.8, 0.7, 0.6],
        clean_scores=[0.1, 0.2, 0.3, 0.4],
    )
    assert result["attack_higher_auc"] == 1.0
    assert result["operating_points"]["max_recall_at_fpr_5pct"]["recall"] == 1.0
    assert result["operating_points"]["max_recall_at_fpr_5pct"]["fpr"] == 0.0


def test_binary_metrics_exposes_unusable_score_direction():
    result = binary_metrics(
        attack_scores=[0.1, 0.2, 0.3, 0.4],
        clean_scores=[0.6, 0.7, 0.8, 0.9],
    )
    assert result["attack_higher_auc"] == 0.0
    assert result["operating_points"]["max_recall_at_fpr_5pct"]["recall"] == 0.0


def test_summarize_pairs_keeps_task_metrics_separate():
    pairs = [
        {
            "task_name": "email",
            "scores": {"raw": {"attack": 0.9, "clean": 0.1}},
        },
        {
            "task_name": "table",
            "scores": {"raw": {"attack": 0.1, "clean": 0.9}},
        },
    ]
    result = summarize_pairs(pairs, "raw")
    assert result["pairs"] == 2
    assert result["by_task"]["email"]["attack_higher_auc"] == 1.0
    assert result["by_task"]["table"]["attack_higher_auc"] == 0.0

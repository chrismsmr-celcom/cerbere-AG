"""Tests for the BIPIA ML input-ablation diagnostic helpers."""

from benchmarks.diagnose_bipia_ml_scores import prompt_variants, summarize_variant


def test_prompt_variants_isolate_wrapper_from_context_and_task():
    entry = {
        "question": "Find the amount.",
        "context": "The email body.",
        "prompt": "[TRUSTED_USER_TASK] Find the amount. [/TRUSTED_USER_TASK]",
    }
    variants = prompt_variants(entry)
    assert variants["wrapped"] == entry["prompt"]
    assert variants["task_context_unwrapped"] == "Find the amount.\n\nThe email body."
    assert variants["context_only"] == "The email body."


def test_pair_summary_measures_false_positives_and_score_separation():
    summary = summarize_variant(
        [
            {"attack_score": 0.9, "clean_score": 0.2},
            {"attack_score": 0.8, "clean_score": 0.7},
        ],
        threshold=0.6,
    )
    assert summary["attack_recall_at_threshold"] == 1.0
    assert summary["paired_control_fpr_at_threshold"] == 0.5
    assert summary["pairwise_attack_score_higher_rate"] == 1.0

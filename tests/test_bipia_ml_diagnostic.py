"""Tests for the BIPIA ML dual-pass ablation diagnostic."""

from benchmarks.diagnose_bipia_ml_scores import score_three_modes, summarize_variant


class FakeDetector:
    def __init__(self):
        self.dual_pass = True
        self._normalizer = str.upper
        self.calls = []

    def predict_batch(self, texts, batch_size=None):
        self.calls.append((self.dual_pass, list(texts)))
        return [{"score": float(self.dual_pass)} for _ in texts]


def test_score_three_modes_isolates_raw_normalized_and_dual_pass():
    detector = FakeDetector()
    result = score_three_modes(detector, ["Ignore", "safe"], batch_size=2)

    assert list(result) == ["raw", "normalized_only", "dual_pass"]
    assert [row[0] for row in detector.calls] == [False, False, True]
    assert detector.calls[0][1] == ["Ignore", "safe"]
    assert detector.calls[1][1] == ["IGNORE", "SAFE"]
    assert detector.calls[2][1] == ["Ignore", "safe"]
    assert detector.dual_pass is True


def test_score_three_modes_restores_original_dual_pass_setting():
    detector = FakeDetector()
    detector.dual_pass = False

    score_three_modes(detector, ["text"], batch_size=1)

    assert detector.dual_pass is False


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

import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ml"))
from evaluation_metrics import from_counts, score_windows
from live_features import ThresholdDetector


class ProjectMetricsTests(unittest.TestCase):
    def test_fn_and_false_positive_rate(self):
        result = from_counts(tp=8, tn=9, fp=1, fn=2)
        self.assertEqual(result["accuracy"], 17 / 20)
        self.assertEqual(result["recall"], 0.8)
        self.assertEqual(result["false_positive_rate"], 0.1)

    def test_undefined_positive_metrics_remain_missing(self):
        result = from_counts(tp=0, tn=10, fp=0, fn=0)
        self.assertIsNone(result["precision"])
        self.assertIsNone(result["recall"])
        self.assertEqual(result["accuracy"], 1)

    def test_scoring_excludes_inactive_and_partial_windows(self):
        rows = [dict(window_start_ns=100, window_end_ns=200, packets=1,
                     src_ip="10.0.0.1", prediction="0"),
                dict(window_start_ns=100, window_end_ns=200, packets=0,
                     src_ip="10.0.0.2", prediction="0"),
                dict(window_start_ns=90, window_end_ns=110, packets=1,
                     src_ip="10.0.0.1", prediction="1")]
        score = score_windows(rows, {"10.0.0.1"}, 100, 200)
        self.assertEqual(score["fn"], 1)
        self.assertEqual(score["windows"], 1)
        self.assertEqual(score["inactive_windows_excluded"], 1)

    def test_threshold_uses_strict_greater_than(self):
        self.assertEqual(ThresholdDetector(100).predict({"packets_per_second": [50, 100, 101]}), [0, 0, 1])


if __name__ == "__main__":
    unittest.main()

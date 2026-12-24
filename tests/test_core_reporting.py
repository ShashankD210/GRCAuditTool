import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from core.reporting import summarize_results


def result(status, benchmark=None):
    item = {"status": status}
    if benchmark is not None:
        item["benchmark"] = benchmark
    return item


class ReportScoringTests(unittest.TestCase):
    def test_score_and_coverage_exclude_info_manual_and_benchmark_results(self):
        results = [
            result("PASS"),
            result("WARN"),
            result("FAIL"),
            result("INFO"),
            result("MANUAL"),
            result("PASS", benchmark={"authority": "CIS"}),
            result("MANUAL", benchmark={"authority": "CIS"}),
        ]
        score, counts, coverage = summarize_results(results)
        self.assertEqual(score, 33)
        self.assertEqual(counts, {
            "PASS": 2, "WARN": 1, "FAIL": 1, "INFO": 1, "MANUAL": 2,
        })
        self.assertEqual(coverage, 60)

    def test_empty_results_have_no_score_and_zero_coverage(self):
        self.assertEqual(summarize_results([]), (
            None,
            {"PASS": 0, "WARN": 0, "FAIL": 0, "INFO": 0, "MANUAL": 0},
            0,
        ))

    def test_only_non_scored_results_have_no_score_and_zero_coverage(self):
        results = [result("INFO"), result("MANUAL")]
        score, _, coverage = summarize_results(results)
        self.assertIsNone(score)
        self.assertEqual(coverage, 0)

    def test_benchmark_only_results_do_not_inflate_coverage(self):
        results = [result("PASS", benchmark={"authority": "CIS"})]
        score, counts, coverage = summarize_results(results)
        self.assertIsNone(score)
        self.assertEqual(counts["PASS"], 1)
        self.assertEqual(coverage, 0)


if __name__ == "__main__":
    unittest.main()

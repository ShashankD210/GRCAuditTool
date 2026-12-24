"""Shared report aggregation and heuristic scoring helpers."""

from core.models import FAIL, INFO, MANUAL, PASS, WARN


def summarize_results(results):
    """Return (heuristic_score, status_counts, assessment_coverage).

    Benchmark recommendation results are intentionally excluded from the
    heuristic score and coverage denominator. INFO and MANUAL results remain
    visible in status counts but do not contribute to the score.
    """
    scored = [
        result
        for result in results
        if result["status"] in (PASS, WARN, FAIL) and not result.get("benchmark")
    ]
    passed = sum(1 for result in scored if result["status"] == PASS)
    score = round(100 * passed / len(scored)) if scored else None

    status_counts = {
        status: sum(1 for result in results if result["status"] == status)
        for status in (PASS, WARN, FAIL, INFO, MANUAL)
    }
    non_benchmark_results = [
        result for result in results if not result.get("benchmark")
    ]
    coverage = (
        round(100 * len(scored) / len(non_benchmark_results))
        if non_benchmark_results
        else 0
    )
    return score, status_counts, coverage

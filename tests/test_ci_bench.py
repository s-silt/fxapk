"""tools/ci_bench.py：A-B-B-A 配对、环境变量解析与汇总核对。"""

from __future__ import annotations

from typing import Any

import pytest

from tools import ci_bench


def _run(idx: int, pair: int, label: str, wall: float, *, rc: int = 0, collected: str = "c", skipped: str = "s") -> dict[str, Any]:
    return {"index": idx, "pair": pair, "label": label, "exit_code": rc, "wall_sec": wall, "workers": 2 if label == "A" else 4,
            "junit": {"collected_sha256": collected, "skipped_sha256": skipped}}


def _result(runs: list[dict[str, Any]], replica: str = "1") -> dict[str, Any]:
    return {"schema": ci_bench.SCHEMA, "run_id": "1", "replica": replica, "cpu": {"model": "x"}, "runs": runs}


def test_abba_pairs_each_label_once_per_pair_and_alternates_order() -> None:
    assert ci_bench.abba(2) == [(0, "A"), (0, "B"), (1, "B"), (1, "A"), (2, "A"), (2, "B"), (3, "B"), (3, "A")]


@pytest.mark.parametrize("spec", ["COVERAGE_CORE", "lower=1", "1X=2", "A-B=1"])
def test_parse_env_rejects_malformed_items(spec: str) -> None:
    with pytest.raises(ValueError):
        ci_bench.parse_env(spec)


def test_parse_env_keeps_quoted_values() -> None:
    assert ci_bench.parse_env('COVERAGE_CORE=sysmon X_Y="a b"') == {"COVERAGE_CORE": "sysmon", "X_Y": "a b"}


@pytest.mark.parametrize(("args", "expected"), [(["-n", "3"], 3), (["-n7"], 7), (["--numprocesses=5"], 5), (["-q"], None)])
def test_resolved_workers_reads_explicit_counts(args: list[str], expected: int | None) -> None:
    assert ci_bench.resolved_workers(args) == expected


def test_summarize_reports_paired_median_and_faster_verdict() -> None:
    runs = [_run(0, 0, "A", 600), _run(1, 0, "B", 500), _run(2, 1, "B", 520), _run(3, 1, "A", 610)]
    shifted = [_result([{**r, "wall_sec": r["wall_sec"] + k} for r in runs], str(k)) for k in (0, 50, 90)]
    report, ok = ci_bench.summarize(shifted)
    assert ok
    assert "配对数 6" in report and "B−A 中位数 -95.0" in report
    assert "结论：B 更快" in report


def test_summarize_withholds_verdict_below_minimum_pairs() -> None:
    runs = [_run(0, 0, "A", 600), _run(1, 0, "B", 500), _run(2, 1, "B", 520), _run(3, 1, "A", 610)]
    report, ok = ci_bench.summarize([_result(runs)])
    assert ok and "配对不足 6 对，不下结论" in report and "B 更快" not in report


def test_summarize_does_not_claim_difference_when_interval_spans_zero() -> None:
    runs = [_run(0, 0, "A", 600), _run(1, 0, "B", 650), _run(2, 1, "B", 560), _run(3, 1, "A", 600)]
    report, ok = ci_bench.summarize([_result(runs, str(k)) for k in range(3)])
    assert ok and "区间含 0" in report


@pytest.mark.parametrize(
    ("bad", "problem"),
    [
        ({"rc": 1}, "exit=1"),
        ({"collected": "other"}, "collected test sets differ"),
        ({"skipped": "other"}, "skipped test sets differ"),
    ],
)
def test_summarize_fails_on_failed_run_or_changed_test_sets(bad: dict[str, Any], problem: str) -> None:
    runs = [_run(0, 0, "A", 600), _run(1, 0, "B", 500, **bad)]
    report, ok = ci_bench.summarize([_result(runs)])
    assert not ok and problem in report


def test_summarize_flags_incomplete_pair_and_coverage_drift() -> None:
    a = {**_run(0, 0, "A", 600), "coverage": {"percent": 83.0, "files": {"f.py": "1", "g.py": "2"}}}
    b = {**_run(1, 0, "B", 500), "coverage": {"percent": 82.9, "files": {"f.py": "1", "g.py": "3"}}}
    report, ok = ci_bench.summarize([_result([a, b, _run(2, 1, "B", 500)])])
    assert not ok and "pair 1 incomplete" in report
    assert "逐文件已执行行不同的文件 1 个：g.py" in report

"""Tests for the offline-only, bounded synthetic corpus recall and single-run benchmark."""

from __future__ import annotations

import json
import math
import os
import socket
import tempfile
from pathlib import Path
from typing import Any

import pytest

from tools import bench_corpus_recall as bench


def test_candidate_recall_synthetic_suite_deterministic_and_bounded() -> None:
    first = bench.run_candidate_recall_benchmark(ks=(1, 3, 5))
    second = bench.run_candidate_recall_benchmark(ks=(1, 3, 5))

    assert first["corpus_mode"] == "isolated_synthetic"
    assert first["top_k"] == [1, 3, 5]
    assert first["selection_order"] == "deterministic_sorted_by_family_and_fixture_id"

    # Deterministic selection and rankings across repeated runs.
    assert [q["fixture_id"] for q in first["queries"]] == [
        q["fixture_id"] for q in second["queries"]
    ]
    assert [q["rank"] for q in first["queries"]] == [q["rank"] for q in second["queries"]]
    assert [q["status"] for q in first["queries"]] == [q["status"] for q in second["queries"]]

    families = first["families"]
    assert "device_identity" in families
    assert "im_socket" in families
    assert "sms_intercept" in families
    assert "negative_non_admitted" in families

    for fam_name in ("device_identity", "im_socket", "sms_intercept"):
        fam = families[fam_name]
        assert fam["coverage"]["planned"] >= 1
        assert fam["coverage"]["evaluated"] == fam["positives_evaluated"]
        assert fam["positives_planned"] >= 1
        assert fam["positives_evaluated"] >= 1
        assert fam["positives_missing"] == 0
        assert fam["negatives"]["planned"] == 0
        assert math.isfinite(fam["total_ms"]) and fam["total_ms"] >= 0.0
        for k in ("1", "3", "5"):
            entry = fam["recall_at_k"][k]
            assert entry["denominator"] == fam["positives_evaluated"]
            assert 0 <= entry["hits"] <= entry["denominator"]

    # Negative / non-admitted fixtures remain missing with null hits and separate counts.
    neg = families["negative_non_admitted"]
    assert neg["coverage"] == {"planned": 2, "evaluated": 0, "unevaluated": 2}
    assert neg["positives_planned"] == 0
    assert neg["positives_evaluated"] == 0
    assert neg["positives_missing"] == 0
    assert neg["negatives"] == {
        "planned": 2,
        "evaluated": 0,
        "not_admitted": 2,
        "pending_budget": 0,
    }
    for k in ("1", "3", "5"):
        assert neg["recall_at_k"][k]["hits"] == 0
        assert neg["recall_at_k"][k]["denominator"] == 0
        assert neg["recall_at_k"][k]["rate"] is None

    for q in first["queries"]:
        assert math.isfinite(q["duration_ms"]) and q["duration_ms"] >= 0.0
        if q["family"] == "negative_non_admitted":
            assert q["status"] == "not_evaluated"
            assert q["rank"] is None
            assert all(hit is None for hit in q["hits_at_k"].values())

    agg = first["aggregate"]
    assert agg["coverage"]["planned"] == len(first["queries"])
    assert agg["positives_planned"] == 3
    assert agg["positives_evaluated"] == 3
    assert agg["positives_missing"] == 0
    assert agg["negatives"]["planned"] == 2
    assert agg["negatives"]["not_admitted"] == 2
    assert agg["truncated"] is False
    assert math.isfinite(agg["total_ms"]) and agg["total_ms"] >= 0.0


def test_candidate_recall_budget_truncation_emits_pending_rows_and_honest_denominators(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Deterministic sorted query order:
    # 0: device_identity (positive) -> executes
    # 1: im_socket (positive)       -> executes
    # 2..4: remaining fixtures      -> cut off by scheduling budget
    ticks = iter([0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 10.0, 10.0, 10.0])
    monkeypatch.setattr(bench.time, "perf_counter", lambda: next(ticks, 10.0))

    result = bench.run_candidate_recall_benchmark(ks=(1, 3), scheduling_budget_s=1.0)
    agg = result["aggregate"]
    assert agg["truncated"] is True
    assert agg["coverage"]["planned"] == 5
    assert agg["coverage"]["evaluated"] == 2
    assert agg["coverage"]["unevaluated"] == 3
    assert agg["pending_budget_count"] == 3

    # Only the 2 evaluated positives enter the observed recall denominator; 1 positive is missing.
    assert agg["positives_planned"] == 3
    assert agg["positives_evaluated"] == 2
    assert agg["positives_missing"] == 1
    for k in ("1", "3"):
        assert agg["recall_at_k"][k]["denominator"] == 2
        assert agg["recall_at_k"][k]["rate"] is not None

    # Negatives were both pending due to budget, kept separate from positives.
    assert agg["negatives"] == {
        "planned": 2,
        "evaluated": 0,
        "not_admitted": 0,
        "pending_budget": 2,
    }

    pending_rows = [q for q in result["queries"] if q["reason"] == "scheduling_budget_exceeded"]
    assert len(pending_rows) == 3
    for row in pending_rows:
        assert row["status"] == "not_evaluated"
        assert row["duration_ms"] is None
        assert row["rank"] is None
        assert all(hit is None for hit in row["hits_at_k"].values())

    # Pending positive family has 0 evaluated positives -> rate must be None, no artificial 0 duration.
    sms_fam = result["families"]["sms_intercept"]
    assert sms_fam["coverage"] == {"planned": 1, "evaluated": 0, "unevaluated": 1}
    assert sms_fam["positives_planned"] == 1
    assert sms_fam["positives_evaluated"] == 0
    assert sms_fam["positives_missing"] == 1
    assert sms_fam["total_ms"] is None
    assert sms_fam["mean_ms"] is None
    for k in ("1", "3"):
        assert sms_fam["recall_at_k"][k] == {"hits": 0, "denominator": 0, "rate": None}


def test_candidate_recall_zero_evaluated_has_null_rates_and_timings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ticks = iter([0.0, 5.0])
    monkeypatch.setattr(bench.time, "perf_counter", lambda: next(ticks, 5.0))

    result = bench.run_candidate_recall_benchmark(ks=(1, 3), scheduling_budget_s=1.0)
    agg = result["aggregate"]
    assert agg["truncated"] is True
    assert agg["coverage"] == {"planned": 5, "evaluated": 0, "unevaluated": 5}
    assert agg["positives_planned"] == 3
    assert agg["positives_evaluated"] == 0
    assert agg["positives_missing"] == 3
    assert agg["total_ms"] is None
    assert agg["mean_ms"] is None
    for k in ("1", "3"):
        assert agg["recall_at_k"][k] == {"hits": 0, "denominator": 0, "rate": None}


def test_single_run_offline_completeness_and_phase_timings() -> None:
    result = bench.run_single_run_benchmark()

    assert result["fixtures_planned"] == 2
    assert result["fixtures_evaluated"] == 2
    assert result["fixtures_unevaluated"] == 0
    assert result["truncated"] is False
    agg = result["aggregate"]
    assert agg["artifacts_total"] == 10
    assert agg["artifacts_present"] == 10
    assert agg["completeness_ratio"] == 1.0
    assert math.isfinite(agg["total_ms"]) and agg["total_ms"] >= 0.0

    for run in result["runs"]:
        assert run["status"] == "evaluated"
        assert run["reason"] is None
        assert run["offline"] is True
        assert run["with_offline_artifacts"] is True
        assert run["delivery_ok"] is True
        assert run["publish_ok"] is True
        assert run["artifacts"] == {
            "report_json": True,
            "report_html": True,
            "sha256_sidecar": True,
            "digest_json": True,
            "provider_plan_json": True,
        }
        timings = run["phase_timings_ms"]
        for key in (
            "load_apk_ms",
            "pipeline_run_ms",
            "write_reports_ms",
            "publish_offline_artifacts_ms",
            "total_ms",
        ):
            assert math.isfinite(timings[key]) and timings[key] >= 0.0


def test_single_run_budget_truncation_discloses_planned_and_evaluated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Allow first fixture to run, then exceed budget before second fixture.
    ticks = iter([0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 5.0])
    monkeypatch.setattr(bench.time, "perf_counter", lambda: next(ticks, 5.0))

    result = bench.run_single_run_benchmark(scheduling_budget_s=1.0)
    assert result["fixtures_planned"] == 2
    assert result["fixtures_evaluated"] == 1
    assert result["fixtures_unevaluated"] == 1
    assert result["truncated"] is True
    assert len(result["runs"]) == 2
    assert result["runs"][0]["status"] == "evaluated"
    assert result["runs"][1]["status"] == "not_evaluated"
    assert result["runs"][1]["reason"] == "scheduling_budget_exceeded"
    assert result["runs"][1]["phase_timings_ms"] is None
    assert result["runs"][1]["completeness"] is None


def test_bounds_and_validation_reject_invalid_inputs() -> None:
    for bad_budget in (float("nan"), float("inf"), float("-inf"), 0.0, -1.0):
        with pytest.raises(ValueError, match="finite positive"):
            bench.validate_scheduling_budget(bad_budget)

    with pytest.raises(ValueError, match="top-k value"):
        bench.parse_top_k(f"1,{bench.MAX_TOP_K + 1}")

    with pytest.raises(ValueError, match="at least one top-k"):
        bench.parse_top_k(" , ")


def test_cli_main_default_args_stdout_only_and_no_network(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _deny_network(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("network access is forbidden in offline benchmark")

    monkeypatch.setattr(socket, "create_connection", _deny_network)

    code = bench.main([])
    assert code == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["schema"] == bench.SCHEMA_VERSION
    assert payload["synthetic_only"] is True
    assert payload["offline_only"] is True
    assert payload["review_only"] is True
    assert payload["attribution_established"] is False
    assert payload["evidence_mutated"] is False
    assert "scheduling_budget_seconds" in payload["bounds"]
    assert "scheduling_budget_note" in payload["bounds"]
    assert payload["single_run"]["fixtures_planned"] == 2
    assert payload["single_run"]["fixtures_evaluated"] == 2


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinked tempdir O_NOFOLLOW regression")
def test_benchmark_succeeds_when_tempdir_traverses_symlink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_root = tmp_path.resolve(strict=True) / "real_tmp"
    real_root.mkdir()
    link_root = tmp_path / "symlink_tmp"
    try:
        link_root.symlink_to(real_root, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlink unavailable: {exc}")

    monkeypatch.setattr(tempfile, "tempdir", str(link_root))

    result = bench.run_benchmark(ks=(1, 3, 5), include_single_run=True)

    assert result["schema"] == bench.SCHEMA_VERSION
    recall = result["candidate_recall"]
    assert recall["aggregate"]["truncated"] is False
    assert recall["aggregate"]["positives_planned"] == 3
    assert recall["aggregate"]["positives_evaluated"] == 3
    assert recall["aggregate"]["positives_missing"] == 0
    assert recall["aggregate"]["negatives"]["not_admitted"] == 2
    assert recall["families"]["negative_non_admitted"]["coverage"] == {
        "planned": 2,
        "evaluated": 0,
        "unevaluated": 2,
    }

    single = result["single_run"]
    assert single["truncated"] is False
    assert single["fixtures_planned"] == 2
    assert single["fixtures_evaluated"] == 2
    assert single["aggregate"]["completeness_ratio"] == 1.0


def test_candidate_recall_reads_production_corpus_id_and_preserves_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dev_hash = bench._synthetic_sha256("gallery_device_id_heldout")
    im_hash = bench._synthetic_sha256("gallery_im_socket_heldout")
    distractor_a = bench._synthetic_sha256("gallery_device_id_train")
    distractor_b = bench._synthetic_sha256("gallery_im_socket_train")

    fake_responses: dict[str, dict[str, Any]] = {
        "query_device_id_heldout": {
            "status": "evaluated",
            "candidates": [
                {"kind": "cross_view_candidate", "corpus_id": dev_hash, "cosine_ppm": 950_000},
                {"kind": "cross_view_candidate", "corpus_id": distractor_a, "cosine_ppm": 600_000},
            ],
        },
        "query_im_socket_heldout": {
            "status": "evaluated",
            "candidates": [
                {"kind": "cross_view_candidate", "corpus_id": distractor_b, "cosine_ppm": 880_000},
                {"kind": "cross_view_candidate", "corpus_id": im_hash, "cosine_ppm": 720_000},
            ],
        },
        "query_sms_intercept_heldout": {
            "status": "evaluated",
            "candidates": [
                {"kind": "cross_view_candidate", "corpus_id": distractor_a, "cosine_ppm": 510_000},
            ],
        },
        "query_negative_conflicting_runtime": {
            "status": "not_evaluated",
            "reason": "conflicting_runtime_variant",
            "candidates": [],
        },
        "query_negative_no_admitted_features": {
            "status": "not_evaluated",
            "reason": "no_admitted_runtime_features",
            "candidates": [],
        },
    }

    def _fake_preview(
        corpus_root: Path,
        query_path: Path,
        *,
        limit: int = 10,
        use_stored_reports: bool = False,
    ) -> dict[str, Any]:
        del corpus_root, limit, use_stored_reports
        return fake_responses[query_path.stem]

    monkeypatch.setattr(bench.corpus_mod, "bridge_cross_view_preview", _fake_preview)

    result = bench.run_candidate_recall_benchmark(ks=(1, 3, 5))
    by_id = {row["fixture_id"]: row for row in result["queries"]}

    assert by_id["query_device_id_heldout"]["rank"] == 1
    assert by_id["query_device_id_heldout"]["candidates_returned"] == 2
    assert by_id["query_device_id_heldout"]["hits_at_k"] == {"1": True, "3": True, "5": True}

    assert by_id["query_im_socket_heldout"]["rank"] == 2
    assert by_id["query_im_socket_heldout"]["candidates_returned"] == 2
    assert by_id["query_im_socket_heldout"]["hits_at_k"] == {"1": False, "3": True, "5": True}

    assert by_id["query_sms_intercept_heldout"]["rank"] is None
    assert by_id["query_sms_intercept_heldout"]["candidates_returned"] == 1
    assert by_id["query_sms_intercept_heldout"]["hits_at_k"] == {
        "1": False,
        "3": False,
        "5": False,
    }

    for neg_id in ("query_negative_conflicting_runtime", "query_negative_no_admitted_features"):
        assert by_id[neg_id]["status"] == "not_evaluated"
        assert by_id[neg_id]["rank"] is None
        assert by_id[neg_id]["candidates_returned"] == 0
        assert by_id[neg_id]["hits_at_k"] == {"1": None, "3": None, "5": None}

    agg = result["aggregate"]
    assert agg["positives_planned"] == 3
    assert agg["positives_evaluated"] == 3
    assert agg["positives_missing"] == 0
    assert agg["recall_at_k"]["1"] == {"hits": 1, "denominator": 3, "rate": round(1 / 3, 4)}
    assert agg["recall_at_k"]["3"] == {"hits": 2, "denominator": 3, "rate": round(2 / 3, 4)}
    assert agg["recall_at_k"]["5"] == {"hits": 2, "denominator": 3, "rate": round(2 / 3, 4)}

    neg = result["families"]["negative_non_admitted"]
    assert neg["negatives"] == {
        "planned": 2,
        "evaluated": 0,
        "not_admitted": 2,
        "pending_budget": 0,
    }
    for k in ("1", "3", "5"):
        assert neg["recall_at_k"][k] == {"hits": 0, "denominator": 0, "rate": None}


def test_synthetic_paired_cohort_and_abstentions() -> None:
    result = bench.run_paired_benchmark((1, 3), 30)
    assert result["planned_pairs"] == result["complete_pairs"] == 3
    assert result["incomplete_pairs"] == 0
    assert list(result["arms"]) == list(bench.PAIRED_ARMS)
    for arm in result["arms"].values():
        assert arm["denominator"] == 3
        assert 0 <= arm["evaluated"] <= arm["denominator"]
        assert "admitted" not in arm
        assert arm["recall"]["3"] == arm["hits"]["3"] / 3
    assert result["arms"]["no_channels"]["hits"]["3"] == 0


def test_paired_timeout_excludes_whole_groups(monkeypatch: pytest.MonkeyPatch) -> None:
    ticks = iter(range(100))
    monkeypatch.setattr(bench.time, "perf_counter", lambda: float(next(ticks)))
    result = bench.run_paired_benchmark((1,), 3)
    assert result["incomplete_pairs"] == result["planned_pairs"] == 3
    assert all(
        arm["denominator"] == 3 and arm["recall"]["1"] == 0 for arm in result["arms"].values()
    )

"""Synthetic Java trees, real filesystem reads and extractors. Only the external process is stubbed."""
from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from fxapk.analyzers import jadx
from fxapk.core import proctree, visibility
from fxapk.core.jadx_index import find_value_usage
from tests.test_jadx import _ctx, _owned, _patch_run_owned
from tests.test_jadx_index_wiring import _ctx as _index_ctx
from tests.test_jadx_index_wiring import _load


@pytest.fixture(autouse=True)
def _no_external_jadx(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(jadx.tools, "resolve_jadx", lambda: (["jadx"], {}))


def _small_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(jadx, "_JAVA_WINDOW_FILES", 2)
    monkeypatch.setattr(jadx, "_MAX_JAVA_FILES", 2)


def _body(i: int) -> bytes:
    return f'class F{i} {{ String url = "https://part-{i}.example.com/x"; }}'.encode()


def test_large_source_tail_reaches_endpoint_extractor_and_oversize_is_counted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    # A generated Java file can exceed the previous 4 MiB boundary. Keep the
    # first URL beyond that boundary and the second beyond the actual budget.
    line = b"// " + b"ordinary " * 28 + b"\n"
    assert len(line) == 256
    prefix = line * 20_000
    first = prefix + _body(40)
    second = line * 32_768 + _body(80)
    assert (4 << 20) < len(first) < (8 << 20)

    def produce(cmd: list[str]) -> proctree.OwnedRun:
        dest = Path(cmd[cmd.index("-d") + 1])
        (dest / "Large.java").write_bytes(first)
        (dest / "Over.java").write_bytes(second)
        return _owned()

    _patch_run_owned(monkeypatch, produce)
    result = jadx.JadxAnalyzer().analyze(_ctx(tmp_path))
    assert result.error is None
    receipt = result.meta["jadx_receipt"]
    scan = receipt["scan"]
    assert scan["files_processed"] == scan["files_scanned"] == 2
    assert scan["bytes_total"] == len(first) + len(second)
    assert scan["bytes_scanned"] == len(first) + (8 << 20)
    assert scan["truncated_files"] == 1 and not receipt["complete"]
    assert "source_file_truncated" in receipt["reason_codes"]
    urls = {item.value for item in result.endpoints}
    assert "https://part-40.example.com/x" in urls
    assert "https://part-80.example.com/x" not in urls


def test_real_second_window_content_reaches_extractors_on_nonzero_exit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """Verify every byte delivered to the actual scanner, including the final source."""
    n = 21_465
    markers = {0, 11_999, 12_000, n - 1}
    expected = hashlib.sha256()
    observed = hashlib.sha256()
    expected_bytes = 0

    def produce(cmd: list[str]) -> proctree.OwnedRun:
        nonlocal expected_bytes
        dest = Path(cmd[cmd.index("-d") + 1]) / "sources"
        dest.mkdir()
        for i in range(n):
            data = _body(i) if i in markers else f"class F{i} {{}}".encode()
            (dest / f"F{i:05}.java").write_bytes(data)
            expected.update(data)
            expected_bytes += len(data)
        return _owned(returncode=2)

    _patch_run_owned(monkeypatch, produce)
    analyzer = jadx.JadxAnalyzer()
    original = analyzer._scan_text

    def observe(text: str, location: str, collector: dict, secret_hits: dict) -> None:
        observed.update(text.encode())
        original(text, location, collector, secret_hits)

    monkeypatch.setattr(analyzer, "_scan_text", observe)
    result = analyzer.analyze(_ctx(tmp_path))
    assert result.error is None
    receipt = result.meta["jadx_receipt"]
    scan = receipt["scan"]
    assert observed.digest() == expected.digest()
    assert scan["bytes_total"] == scan["bytes_scanned"] == expected_bytes > 0
    assert scan["files_total"] == scan["files_selected"] == scan["files_scanned"] == n
    assert scan["files_processed"] == result.meta["jadx_java_files"] == n
    assert scan["files_skipped"] == scan["read_failed"] == scan["scan_exceptions"] == 0
    assert scan["truncated_files"] == 0 and scan["files_total_exact"] is True
    assert scan["batch_count"] == 2
    assert [(b["offset"], b["files_processed"]) for b in scan["batches"]] == [(0, 12_000), (12_000, 9_465)]
    assert {f"https://part-{i}.example.com/x" for i in markers} <= {e.value for e in result.endpoints}
    assert not scan["scan_limit_hit"] and "jadx_scan_truncated" not in result.meta
    assert receipt["status"] == "partial" and receipt["runs"][0]["returncode"] == 2
    assert receipt["complete"] is False and receipt["reason_codes"] == ["producer_partial"]
    assert visibility.assess({"meta": result.meta})["sources"]["java"]["visibility"] == "partial"


def test_later_batches_reach_real_optional_structure_index(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    _small_windows(monkeypatch)

    def produce(cmd: list[str], **kwargs) -> proctree.OwnedRun:  # noqa: ANN003
        if "--version" in cmd:
            return _owned(stdout="1.5.2\n")
        dest = Path(cmd[cmd.index("-d") + 1]) / "sources"
        dest.mkdir()
        for i in reversed(range(5)):
            (dest / f"F{i}.java").write_bytes(_body(i))
        return _owned()

    monkeypatch.setattr(jadx.proctree, "run_owned", produce)
    ctx = _index_ctx(tmp_path)
    result = jadx.JadxAnalyzer().analyze(ctx)
    receipt = result.meta["jadx_receipt"]
    assert receipt["complete"] is True
    assert [b["files_scanned"] for b in receipt["scan"]["batches"]] == [2, 2, 1]
    counts = receipt["index"]["scan"]
    assert counts["files_total"] == counts["files_scanned"] == 5
    assert counts["files_skipped"] == counts["read_failed"] == counts["truncated_files"] == 0
    assert visibility.assess({"meta": result.meta})["sources"]["java"]["visibility"] == "complete"
    index = _load(ctx, result.meta["jadx_index_key"])
    assert index.coverage == "complete"
    hits = find_value_usage(index, "https://part-4.example.com/x")
    assert [(hit.relative_path, hit.line) for hit in hits] == [("sources/F4.java", 1)]
    reused = jadx.JadxAnalyzer().analyze(ctx).meta["jadx_receipt"]["index"]
    assert reused["status"] == "reused" and reused["coverage"] == "complete"
    assert "scan" not in reused


def test_cross_batch_errors_keep_positives_and_distinguish_empty_unreadable_truncated(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    _small_windows(monkeypatch)
    monkeypatch.setattr(jadx, "_MAX_FILE_BYTES", 128)

    def produce(cmd: list[str]) -> proctree.OwnedRun:
        dest = Path(cmd[cmd.index("-d") + 1])
        for i, data in enumerate((_body(0), b"", b"unreadable", b"X" * 129, b"bad", _body(5))):
            (dest / f"F{i}.java").write_bytes(data)
        return _owned()

    original_open = Path.open
    original_graph = jadx.scan_java_source

    def open_java(path: Path, mode: str = "r", *args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        if path.name == "F2.java" and mode == "rb":
            raise PermissionError("synthetic read failure")
        return original_open(path, mode, *args, **kwargs)

    def graph(text: str, rel: str, **kwargs):  # noqa: ANN003, ANN202
        if text == "bad":
            raise ValueError("synthetic extraction failure")
        return original_graph(text, rel, **kwargs)

    monkeypatch.setattr(Path, "open", open_java)
    monkeypatch.setattr(jadx, "scan_java_source", graph)
    _patch_run_owned(monkeypatch, produce)
    result = jadx.JadxAnalyzer().analyze(_ctx(tmp_path))
    receipt = result.meta["jadx_receipt"]
    scan = receipt["scan"]
    assert scan["files_total"] == scan["files_selected"] == 6 and not scan["scan_limit_hit"]
    assert scan["files_scanned"] == 5 and scan["files_processed"] == 4
    assert scan["batches"][0]["empty_files"] == 1
    assert scan["batches"][1]["read_failed"] == scan["batches"][1]["truncated_files"] == 1
    assert scan["batches"][2]["files_with_scan_exceptions"] == 1
    assert scan["bytes_total"] - scan["bytes_scanned"] == 1
    assert receipt["complete"] is False
    assert set(receipt["reason_codes"]) == {"read_failed", "source_file_truncated", "scan_exception"}
    assert {f"https://part-{i}.example.com/x" for i in (0, 5)} <= {e.value for e in result.endpoints}


@pytest.mark.parametrize(("budget", "selected", "truncated"), [(20, 2, 0), (24, 3, 1), (40, 4, 0)])
def test_aggregate_bytes_bounded_across_windows(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, budget: int, selected: int, truncated: int,
) -> None:
    _small_windows(monkeypatch)
    monkeypatch.setattr(jadx, "_MAX_JAVA_SCAN_BYTES", budget)
    for i in range(4):
        (tmp_path / f"F{i}.java").write_bytes(b"class F {}")
    scan = jadx.JadxAnalyzer()._scan_java(tmp_path).receipt
    assert scan["bytes_scanned"] == sum(b["bytes_scanned"] for b in scan["batches"]) == budget
    assert scan["files_selected"] == selected and scan["files_skipped"] == 4 - selected
    assert scan["truncated_files"] == truncated
    assert scan["byte_limit_hit"] is (budget < 40)
    assert scan["scan_limit_hit"] is (selected < 4)


def test_count_budget_keeps_sorted_prefix_and_rekeys_cache(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    _small_windows(monkeypatch)
    digest = jadx._options_digest("fixture.apk", [], 1)
    monkeypatch.setattr(jadx, "_MAX_JAVA_SCAN_FILES", 3)
    assert digest != jadx._options_digest("fixture.apk", [], 1)
    for i in reversed(range(6)):
        (tmp_path / f"F{i}.java").write_bytes(_body(i))
    result = jadx.JadxAnalyzer()._scan_java(tmp_path)
    scan = result.receipt
    assert scan["files_total"] == 6 and scan["files_skipped"] == scan["files_processed"] == 3
    assert scan["file_limit_hit"] is True and result.truncated
    assert scan["files_total_exact"] is True and not scan["discovery_failed"]
    assert scan["selected_paths_digest"] == "sha256:" + hashlib.sha256(b"f0.java\0f1.java\0f2.java").hexdigest()
    assert {e.value for e in result.endpoints if e.value.startswith("https://")} == {
        f"https://part-{i}.example.com/x" for i in range(3)
    }


def test_discovery_budget_reports_lower_bound(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _small_windows(monkeypatch)
    monkeypatch.setattr(jadx, "_MAX_JAVA_DISCOVERY", 3)
    for i in range(6):
        (tmp_path / f"F{i}.java").write_bytes(_body(i))
    scan = jadx.JadxAnalyzer()._scan_java(tmp_path).receipt
    assert scan["discovery_failed"] and scan["discovery_limit_hit"]
    assert not scan["files_total_exact"] and scan["files_total"] == 4
    assert scan["files_processed"] == 3 and scan["files_skipped"] == 1


def test_partial_cached_index_survives_pipeline_and_ledger_replay(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """A successful cache hit cannot turn a limited index into complete coverage."""
    from fxapk.core import judgment_ledger as jl
    from fxapk.core import pipeline
    from fxapk.core import recognition_contract as rc
    from fxapk.core.models import AnalysisConfig
    from tests.test_jadx_index_wiring import _patch
    from tests.test_jadx_run_ledger import _ledger_name, _read_chain

    _patch(monkeypatch, returncode=1)
    ctx = _index_ctx(tmp_path)
    initial = jadx.JadxAnalyzer().analyze(ctx).meta["jadx_receipt"]["index"]
    assert initial["status"] == initial["coverage"] == "partial"
    assert _load(ctx, initial["key"]).coverage == "partial"
    monkeypatch.setattr(pipeline, "discover_analyzers", lambda: [jadx.JadxAnalyzer()])
    monkeypatch.setattr(pipeline, "discover_enrichers", lambda: [])
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: {"jadx", "apk"})
    out = tmp_path / "output"
    out.mkdir()
    report = pipeline.run(ctx, AnalysisConfig(online=False, out_dir=str(out)))
    receipt = report.meta["jadx_receipt"]
    cached = receipt["index"]
    assert cached["key"] == initial["key"] and cached["status"] == "reused"
    assert cached["coverage"] == "partial" and "scan" not in cached
    assert not receipt["complete"] and "producer_partial" in receipt["reason_codes"]
    events = _read_chain(out / _ledger_name(ctx))
    (outcome,) = [e.payload for e in events if e.event_type is jl.EventType.ACTION_OUTCOME_RECORDED]
    assert isinstance(outcome, rc.ActionOutcome)
    assert outcome.status is rc.OutcomeStatus.COMPLETE
    assert outcome.coverage_assertions[0].source is rc.CoverageSource.JADX_INDEX
    assert outcome.coverage_assertions[0].status is rc.CoverageStatus.PARTIAL


def test_legacy_and_malformed_cache_coverage() -> None:
    from fxapk.core.jadx_index_ledger import IndexQueryState
    from fxapk.core.jadx_run_ledger import _index_state_and_coverage

    assert _index_state_and_coverage({"status": "reused"}) == (IndexQueryState.HIT, "complete")
    assert _index_state_and_coverage({"status": "reused", "coverage": "partial"}) == (IndexQueryState.HIT, "partial")
    for malformed in (None, False, "bad", {"unexpected": 1}):
        assert _index_state_and_coverage({"status": "reused", "coverage": malformed}) == (
            IndexQueryState.UNAVAILABLE, None
        )

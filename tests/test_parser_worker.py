"""Deterministic offline regressions for parser worker IPC and decode accounting."""

from __future__ import annotations

import base64
import contextvars
import json
from pathlib import Path
from typing import Any

import pytest

from fxapk.core import apk as apk_mod, parallel, parser_worker
from fxapk.core.models import AnalysisConfig, AnalyzerResult, ComponentSet
from fxapk.core.parser_limits import ParserLimits
from fxapk.core.snapshot import SnapshotContext, build_snapshot


def _limits() -> ParserLimits:
    return ParserLimits(timeout_sec=90, memory_bytes=2 * 1024**3)


class _BudgetReader:
    def __init__(
        self,
        files: dict[str, bytes],
        overhead: dict[str, int] | None = None,
    ) -> None:
        self.files = dict(files)
        self.overhead = dict(overhead or {})
        self.calls: list[str] = []

    def get_file(self, path: str) -> bytes:
        self.calls.append(path)
        data = self.files[path]
        # 与真实解码器一致：classes*.dex 走独立的 DEX 聚合计数器，不计入
        # 非 DEX 的 _other_extract_total_bytes 预算（见 apk._charge_other_total）。
        if apk_mod._is_dex_entry_name(path):
            return data
        prior = apk_mod._other_extract_total_bytes.get()
        if prior is not None:
            total = prior + len(data) + self.overhead.get(path, 0)
            if total > apk_mod._OTHER_TOTAL_LIMIT_BYTES:
                apk_mod._other_extract_total_bytes.set(apk_mod._OTHER_TOTAL_LIMIT_BYTES + 1)
                raise apk_mod.ZipEntryTooLargeError(
                    path,
                    apk_mod._OTHER_TOTAL_LIMIT_BYTES,
                    resource_budget=True,
                )
            apk_mod._other_extract_total_bytes.set(total)
        return data

    def get_files(self) -> list[str]:
        return list(self.files)


class _BudgetAnalyzer:
    def __init__(self, name: str, paths: list[str]) -> None:
        self.name = name
        self.paths = list(paths)

    def analyze(self, ctx: Any) -> AnalyzerResult:
        return AnalyzerResult(
            analyzer=self.name,
            meta={"readable": [ctx.read_file(path) is not None for path in self.paths]},
        )


def _budget_bytes(rows: list[Any]) -> bytes:
    return json.dumps(
        [(name, result.meta, result.input_gaps, error) for name, result, error in rows],
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")


def _make_apk_context(
    monkeypatch: pytest.MonkeyPatch,
    files: dict[str, bytes],
    overhead: dict[str, int] | None = None,
) -> apk_mod.ApkContext:
    reader: Any = _BudgetReader(files, overhead)
    ctx = apk_mod.ApkContext(
        reader,
        [],
        AnalysisConfig(online=False),
        apk_path="synthetic.apk",
        sample_sha256="a" * 64,
        parser_execution={"status": "completed_under_limits"},
    )
    ctx.__dict__.update(
        _pkg_decision=("com.test.synthetic", None),
        manifest_xml="",
        parser_limits=_limits().to_dict(),
        declared_sizes={path: len(data) for path, data in files.items()},
        hiddenapi_relaxation={},
    )
    monkeypatch.setattr(ctx, "permissions", lambda: [])
    monkeypatch.setattr(ctx, "components", ComponentSet)
    monkeypatch.setattr(ctx, "certificates", lambda: [])
    return ctx


def _make_snapshot(
    files: dict[str, bytes],
    *,
    cached: dict[str, bytes] | None = None,
    overhead: dict[str, int] | None = None,
    isolated: bool = False,
    declared_sizes: dict[str, int] | None = None,
) -> SnapshotContext:
    sizes = (
        dict(declared_sizes)
        if declared_sizes is not None
        else {path: len(data) for path, data in files.items()}
    )
    return SnapshotContext(
        package_name="com.test.synthetic",
        manifest_xml="",
        platform="android",
        config=AnalysisConfig(online=False),
        apk_path="synthetic.apk",
        extra_dex_paths=[],
        jadx_cache_root=None,
        jadx_baseline_index=None,
        permissions=[],
        components=ComponentSet(),
        dex_strings=(),
        file_list=list(files),
        native_libs=[],
        certificates=[],
        files=dict(cached or {}),
        sample_sha256="a" * 64,
        parser_limits=_limits().to_dict() if isolated else None,
        parser_execution={"status": "completed_under_limits"},
        declared_sizes=sizes,
        hiddenapi_relaxation={},
        prefetch_decode_overhead=dict(overhead or {}),
    )


def _install_isolated_worker_loopback(
    monkeypatch: pytest.MonkeyPatch,
    reader: _BudgetReader,
    *,
    digest: str = "a" * 64,
) -> list[dict[str, Any]]:
    requests_seen: list[dict[str, Any]] = []
    monkeypatch.setattr("fxapk.core.integrity.sha256_file", lambda _path: digest)
    monkeypatch.setattr(SnapshotContext, "_ensure_worker_apk", lambda _self: reader)

    def run_in_fresh_context(
        request: dict[str, Any],
        _limits_arg: ParserLimits,
    ) -> dict[str, Any]:
        requests_seen.append(dict(request))
        response = contextvars.Context().run(parser_worker._handle_request, dict(request))
        response["_run_receipt"] = {
            "ownership_complete": True,
            "termination_complete": True,
            "forced_tree_kill": False,
            "memory_limit_enforced": True,
        }
        return response

    monkeypatch.setattr(parser_worker, "_run_operation", run_in_fresh_context)
    return requests_seen


def test_snapshot_receiver_uses_records_without_a_second_string_tuple(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = parser_worker.snapshot_to_dict(_make_snapshot({}, isolated=True))
    payload["records"] = [
        {"value": "", "provenance": {}, "locator": {}},
        {"value": "same", "provenance": {"source_kind": "main"}, "locator": {"byte_offset": 0}},
        {"value": "same", "provenance": {"source_kind": "main"}, "locator": {"byte_offset": 8}},
    ]

    def from_records(**kwargs: Any) -> SnapshotContext:
        assert kwargs["dex_strings"] == ()
        return SnapshotContext(**kwargs)

    monkeypatch.setattr("fxapk.core.snapshot.SnapshotContext", from_records)
    wire = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    restored = parser_worker.snapshot_from_dict(parser_worker._loads(wire))
    assert list(restored.dex_strings()) == ["", "same", "same"]
    assert json.dumps(
        parser_worker.snapshot_to_dict(restored),
        ensure_ascii=False, allow_nan=False, separators=(",", ":"),
    ).encode() == wire
    records = list(restored.dex_string_records())
    records[1].provenance["source_kind"] = "extra"
    assert records[2].provenance == {"source_kind": "main"}


def test_snapshot_receiver_accepts_empty_but_not_missing_or_null_records() -> None:
    payload = parser_worker.snapshot_to_dict(_make_snapshot({}, isolated=True))
    restored = parser_worker.snapshot_from_dict(payload)
    assert list(restored.dex_string_records()) == list(restored.dex_strings()) == []
    payload["records"] = None
    with pytest.raises(ValueError, match="^parser_invalid_response:records$"):
        parser_worker.snapshot_from_dict(payload)
    del payload["records"]
    with pytest.raises(ValueError, match="^parser_invalid_response:snapshot_fields$"):
        parser_worker.snapshot_from_dict(payload)


def test_prefetch_decode_overhead_round_trips_and_matches_direct_accounting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(apk_mod, "_OTHER_TOTAL_LIMIT_BYTES", 5)
    files = {"prefix.txt": b"ab", "body.bin": b"cd"}
    overhead = {"prefix.txt": 2}
    ctx = _make_apk_context(monkeypatch, files, overhead)
    snapshot = build_snapshot(ctx)
    assert snapshot._files == {"prefix.txt": b"ab"}
    assert snapshot._prefetch_decode_overhead == {"prefix.txt": 2}

    raw_payload = parser_worker._loads(
        json.dumps(parser_worker.snapshot_to_dict(snapshot))
    )
    assert raw_payload["prefetch_decode_overhead"] == {"prefix.txt": 2}
    restored = parser_worker.snapshot_from_dict(raw_payload)
    assert restored._prefetch_decode_overhead == {"prefix.txt": 2}

    with apk_mod._analyzer_file_read_scope():
        budget = apk_mod._ANALYZER_RESOURCE_BUDGET.get()
        assert budget is not None
        assert restored.read_file("prefix.txt") == b"ab"
        assert (budget.logical_bytes, budget.decode_bytes, budget.exhausted) == (2, 4, False)
        assert restored.read_file("prefix.txt") is None
        assert restored.file_read_ledger.failure_for("prefix.txt") == "decompression_budget"
        assert (budget.logical_bytes, budget.decode_bytes, budget.exhausted) == (2, 5, True)

    with apk_mod._analyzer_file_read_scope():
        budget = apk_mod._ANALYZER_RESOURCE_BUDGET.get()
        assert budget is not None
        assert restored.read_file("prefix.txt") == b"ab"
        assert (budget.logical_bytes, budget.decode_bytes, budget.exhausted) == (2, 4, False)

    _install_isolated_worker_loopback(monkeypatch, _BudgetReader(files, overhead))
    tasks = [
        ("twice", _BudgetAnalyzer("twice", ["prefix.txt", "prefix.txt"])),
        ("pair", _BudgetAnalyzer("pair", ["prefix.txt", "body.bin"])),
        ("once", _BudgetAnalyzer("once", ["prefix.txt"])),
    ]
    serial_ctx = _make_apk_context(monkeypatch, files, overhead)
    fresh_snapshot = build_snapshot(_make_apk_context(monkeypatch, files, overhead))
    fresh_restored = parser_worker.snapshot_from_dict(
        parser_worker._loads(json.dumps(parser_worker.snapshot_to_dict(fresh_snapshot)))
    )
    serial_rows = parallel._analyze_serial(serial_ctx, tasks)
    snapshot_rows = parallel._analyze_serial(fresh_snapshot, tasks)
    restored_rows = parallel._analyze_serial(fresh_restored, tasks)

    assert [row[1].meta["readable"] for row in restored_rows] == [
        [True, False],
        [True, False],
        [True],
    ]
    assert _budget_bytes(serial_rows) == _budget_bytes(snapshot_rows)
    assert _budget_bytes(serial_rows) == _budget_bytes(restored_rows)


def test_old_snapshot_payload_without_prefetch_overhead_is_accepted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(apk_mod, "_OTHER_TOTAL_LIMIT_BYTES", 5)
    files = {"prefix.txt": b"ab"}
    snapshot = _make_snapshot(
        files,
        cached={"prefix.txt": b"ab"},
        overhead={"prefix.txt": 2},
        isolated=True,
    )
    payload = parser_worker._loads(json.dumps(parser_worker.snapshot_to_dict(snapshot)))
    payload.pop("prefetch_decode_overhead")

    legacy_restored = parser_worker.snapshot_from_dict(payload)
    assert legacy_restored._prefetch_decode_overhead == {}

    with apk_mod._analyzer_file_read_scope():
        budget = apk_mod._ANALYZER_RESOURCE_BUDGET.get()
        assert budget is not None
        assert legacy_restored.read_file("prefix.txt") == b"ab"
        assert (budget.logical_bytes, budget.decode_bytes, budget.exhausted) == (2, 2, False)
        assert legacy_restored.read_file("prefix.txt") == b"ab"
        assert (budget.logical_bytes, budget.decode_bytes, budget.exhausted) == (4, 4, False)
        assert legacy_restored.read_file("prefix.txt") is None
        assert (budget.logical_bytes, budget.decode_bytes, budget.exhausted) == (4, 5, True)


@pytest.mark.parametrize(
    "bad_overhead",
    [
        {"unknown.txt": 1},
        {"prefix.txt": -1},
        {"prefix.txt": True},
        {"prefix.txt": False},
        {"prefix.txt": 1.5},
        {"prefix.txt": "2"},
        {"prefix.txt": None},
        [],
        "invalid",
        1,
    ],
)
def test_snapshot_from_dict_strictly_validates_prefetch_decode_overhead(
    bad_overhead: Any,
) -> None:
    snapshot = _make_snapshot(
        {"prefix.txt": b"ab"},
        cached={"prefix.txt": b"ab"},
        overhead={"prefix.txt": 2},
        isolated=True,
    )
    payload = parser_worker.snapshot_to_dict(snapshot)
    payload["prefetch_decode_overhead"] = bad_overhead

    with pytest.raises(ValueError, match="parser_invalid_response:prefetch_decode_overhead"):
        parser_worker.snapshot_from_dict(payload)


@pytest.mark.parametrize(("encoded", "expected"), [
    ("", b""), ("/w==", b"\xff"), ("AAH/", b"\x00\x01\xff"),
    (b"AA==", None), (123, None), ("\u4e2d", None), ("\ud800", None),
    ("AA", None), ("!!!!", None), ("A A=", None), ("AAAAAAAA", None),
])
def test_parser_read_requires_strict_base64_text_within_encoded_limit(
    monkeypatch: pytest.MonkeyPatch, encoded: object, expected: bytes | None,
) -> None:
    limits = ParserLimits(timeout_sec=90, memory_bytes=2 * 1024**3, max_output_bytes=4)
    response = {
        "version": parser_worker.IPC_VERSION, "kind": "read_file", "data": encoded,
        "failure_reason": None, "parser_limits": limits.to_dict(), "decode_bytes": 4,
    }
    monkeypatch.setattr(parser_worker, "_run_operation", lambda *_: dict(response))
    with apk_mod._analyzer_file_read_scope():
        result = parser_worker.run_parser_read(
            apk_path="synthetic.apk", expected_sha256="a" * 64, file_path="body.bin",
            limits=limits, declared_sizes={},
        )
        reason = "parser_invalid_response" if expected is None else None
        assert result == (expected, reason, None)
        budget = apk_mod._ANALYZER_RESOURCE_BUDGET.get()
        assert budget is not None
        assert budget.decode_bytes == (0 if expected is None else 4 - len(expected))


def test_run_parser_read_old_payload_compatibility_and_strict_decode_bytes_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(apk_mod, "_OTHER_TOTAL_LIMIT_BYTES", 5)
    limits = _limits()
    files = {"body.bin": b"ab"}

    legacy_ok_response: dict[str, Any] = {
        "version": parser_worker.IPC_VERSION,
        "kind": "read_file",
        "data": base64.b64encode(b"ab").decode("ascii"),
        "failure_reason": None,
        "parser_limits": limits.to_dict(),
    }
    monkeypatch.setattr(
        parser_worker,
        "_run_operation",
        lambda *_a, **_kw: dict(legacy_ok_response),
    )
    isolated = _make_snapshot(files, isolated=True)
    with apk_mod._analyzer_file_read_scope():
        budget = apk_mod._ANALYZER_RESOURCE_BUDGET.get()
        assert budget is not None
        assert isolated.read_file("body.bin") == b"ab"
        assert (budget.logical_bytes, budget.decode_bytes, budget.exhausted) == (2, 2, False)
        assert isolated.read_file("body.bin") == b"ab"
        assert (budget.logical_bytes, budget.decode_bytes, budget.exhausted) == (4, 4, False)

    legacy_denied_response: dict[str, Any] = {
        "version": parser_worker.IPC_VERSION,
        "kind": "read_file",
        "data": None,
        "failure_reason": "decompression_budget",
        "parser_limits": limits.to_dict(),
    }
    monkeypatch.setattr(
        parser_worker,
        "_run_operation",
        lambda *_a, **_kw: dict(legacy_denied_response),
    )
    isolated_denied = _make_snapshot(files, isolated=True)
    with apk_mod._analyzer_file_read_scope():
        budget = apk_mod._ANALYZER_RESOURCE_BUDGET.get()
        assert budget is not None
        assert isolated_denied.read_file("body.bin") is None
        assert isolated_denied.file_read_ledger.failure_for("body.bin") == "decompression_budget"
        assert (budget.logical_bytes, budget.decode_bytes, budget.exhausted) == (0, 5, True)

    for bad_decode_bytes in (-1, True, False, 1.5, "2", None, [], {}):
        bad_response = dict(legacy_ok_response)
        bad_response["decode_bytes"] = bad_decode_bytes
        monkeypatch.setattr(
            parser_worker,
            "_run_operation",
            lambda *_a, _resp=bad_response, **_kw: dict(_resp),
        )
        candidate = _make_snapshot(files, isolated=True)
        with apk_mod._analyzer_file_read_scope():
            budget = apk_mod._ANALYZER_RESOURCE_BUDGET.get()
            assert budget is not None
            assert candidate.read_file("body.bin") is None
            assert (
                candidate.file_read_ledger.failure_for("body.bin")
                == "parser_invalid_response"
            )
            assert (budget.logical_bytes, budget.decode_bytes, budget.exhausted) == (0, 0, False)

    extra_field_response = dict(legacy_ok_response)
    extra_field_response["decode_bytes"] = 2
    extra_field_response["unexpected"] = 1
    monkeypatch.setattr(
        parser_worker,
        "_run_operation",
        lambda *_a, **_kw: dict(extra_field_response),
    )
    extra_candidate = _make_snapshot(files, isolated=True)
    with apk_mod._analyzer_file_read_scope():
        budget = apk_mod._ANALYZER_RESOURCE_BUDGET.get()
        assert budget is not None
        assert extra_candidate.read_file("body.bin") is None
        assert (
            extra_candidate.file_read_ledger.failure_for("body.bin")
            == "parser_invalid_response"
        )
        assert (budget.logical_bytes, budget.decode_bytes, budget.exhausted) == (0, 0, False)


def test_isolated_lazy_read_matches_direct_caller_logical_and_decode_accounting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(apk_mod, "_OTHER_TOTAL_LIMIT_BYTES", 5)
    files = {
        "prefix.bin": b"ab",
        "body.bin": b"cd",
        "tail.bin": b"e",
        "classes.dex": b"dexdata",
    }
    overhead = {"prefix.bin": 2, "tail.bin": 2}
    _install_isolated_worker_loopback(monkeypatch, _BudgetReader(files, overhead))

    direct_ctx = _make_apk_context(monkeypatch, files, overhead)
    legacy_ctx = _make_snapshot(files, isolated=False)
    isolated_ctx = _make_snapshot(files, isolated=True)

    for ctx in (direct_ctx, legacy_ctx, isolated_ctx):
        with apk_mod._analyzer_file_read_scope():
            budget = apk_mod._ANALYZER_RESOURCE_BUDGET.get()
            assert budget is not None
            assert ctx.read_file("prefix.bin") == b"ab"
            assert (budget.logical_bytes, budget.decode_bytes, budget.exhausted) == (2, 4, False)
            assert ctx.read_file("classes.dex") == b"dexdata"
            assert (budget.logical_bytes, budget.decode_bytes, budget.exhausted) == (2, 4, False)
            assert ctx.read_file("tail.bin") is None
            assert ctx.file_read_ledger.failure_for("tail.bin") == "decompression_budget"
            assert (budget.logical_bytes, budget.decode_bytes, budget.exhausted) == (2, 5, True)

    tasks = [
        ("repeat_ok", _BudgetAnalyzer("repeat_ok", ["body.bin", "body.bin"])),
        (
            "repeat_cap",
            _BudgetAnalyzer("repeat_cap", ["body.bin", "body.bin", "body.bin"]),
        ),
        ("overhead_cap", _BudgetAnalyzer("overhead_cap", ["prefix.bin", "body.bin"])),
        ("overhead_only_cap", _BudgetAnalyzer("overhead_only_cap", ["prefix.bin", "tail.bin"])),
        ("after_cap", _BudgetAnalyzer("after_cap", ["prefix.bin"])),
    ]
    serial_rows = parallel._analyze_serial(_make_apk_context(monkeypatch, files, overhead), tasks)
    legacy_rows = parallel._analyze_serial(_make_snapshot(files, isolated=False), tasks)
    isolated_rows = parallel._analyze_serial(_make_snapshot(files, isolated=True), tasks)

    assert [row[1].meta["readable"] for row in isolated_rows] == [
        [True, True],
        [True, True, False],
        [True, False],
        [True, False],
        [True],
    ]
    assert _budget_bytes(serial_rows) == _budget_bytes(legacy_rows)
    assert _budget_bytes(serial_rows) == _budget_bytes(isolated_rows)


def test_child_decompression_budget_denial_exhausts_caller_and_skips_next_child_spawn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(apk_mod, "_OTHER_TOTAL_LIMIT_BYTES", 5)
    files = {
        "oversize.bin": b"abcdef",
        "small.bin": b"ab",
        "declared_big.bin": b"ab",
        "classes.dex": b"dexdata",
    }
    reader = _BudgetReader(files)
    requests_seen = _install_isolated_worker_loopback(monkeypatch, reader)
    declared_sizes = {
        "oversize.bin": 6,
        "small.bin": 2,
        "declared_big.bin": apk_mod._MAX_DECOMPRESSED_FILE_BYTES + 1,
        "classes.dex": 7,
    }
    isolated = _make_snapshot(files, isolated=True, declared_sizes=declared_sizes)

    with apk_mod._analyzer_file_read_scope():
        budget = apk_mod._ANALYZER_RESOURCE_BUDGET.get()
        assert budget is not None
        assert isolated.read_file("declared_big.bin") is None
        assert isolated.file_read_ledger.failure_for("declared_big.bin") == "declared_limit"
        assert (budget.logical_bytes, budget.decode_bytes, budget.exhausted) == (0, 0, False)
        assert len(requests_seen) == 1

        assert isolated.read_file("oversize.bin") is None
        assert isolated.file_read_ledger.failure_for("oversize.bin") == "decompression_budget"
        assert (budget.logical_bytes, budget.decode_bytes, budget.exhausted) == (0, 5, True)
        assert len(requests_seen) == 2

        assert isolated.read_file("small.bin") is None
        assert isolated.file_read_ledger.failure_for("small.bin") == "decompression_budget"
        assert len(requests_seen) == 2

        assert isolated.read_file("classes.dex") == b"dexdata"
        assert len(requests_seen) == 3

    standalone = _make_snapshot(files, isolated=True, declared_sizes=declared_sizes)
    assert standalone.read_file("small.bin") == b"ab"
    assert len(requests_seen) == 4


def test_load_response_path_streams_snapshot_to_file_and_emits_file_ref(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import io
    import zipfile
    from dataclasses import asdict

    apk_path = tmp_path / "stream_resp.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b'<manifest package="com.example.stream.resp"/>')
        zf.writestr("assets/cfg.json", b'{"host":"api.example.test"}')

    req_path = tmp_path / "req.json"
    resp_path = tmp_path / "resp.json"
    req_path.write_text(
        json.dumps({
            "version": parser_worker.IPC_VERSION,
            "operation": "load",
            "path": str(apk_path),
            "config": asdict(AnalysisConfig(online=False)),
            "extra_dex": [],
            "jadx_cache_root": None,
            "jadx_baseline_index": None,
            "parser_limits": _limits().to_dict(),
            "response_path": str(resp_path),
        }),
        encoding="utf-8",
    )

    class _BufStdout:
        buffer = io.BytesIO()

    captured = _BufStdout()
    monkeypatch.setattr(parser_worker.sys, "stdout", captured)
    assert parser_worker.main([str(req_path)]) == 0
    stdout_receipt = parser_worker._loads(captured.buffer.getvalue())
    assert stdout_receipt == {"version": parser_worker.IPC_VERSION, "kind": "file_ref"}
    assert resp_path.is_file()
    payload = parser_worker._loads(resp_path.read_bytes())
    assert payload["kind"] == "snapshot"
    restored = parser_worker.snapshot_from_dict(payload["snapshot"])
    assert restored.read_file("assets/cfg.json") == b'{"host":"api.example.test"}'


def test_load_response_path_enforces_size_limit_and_calls_release_heavy_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib
    from dataclasses import asdict
    from fxapk.core.proctree import OwnedRun
    from tests.conftest import FakeContext

    apk_path = tmp_path / "release_state.apk"
    apk_path.write_bytes(b"synthetic-apk-bytes")
    digest = hashlib.sha256(apk_path.read_bytes()).hexdigest()
    released = []

    class _ReleasingContext(FakeContext):
        def release_heavy_state(self) -> None:
            released.append(True)

    ctx = _ReleasingContext(apk_path=str(apk_path))
    ctx.sample_sha256 = digest
    ctx._declared_sizes = {}
    monkeypatch.setattr(apk_mod, "_load_apk_inprocess", lambda *_a, **_kw: ctx)
    monkeypatch.setattr(apk_mod, "hiddenapi_relax_report", lambda *_a: {})
    resp = parser_worker._handle_request({
        "version": parser_worker.IPC_VERSION,
        "operation": "load",
        "path": str(apk_path),
        "config": asdict(AnalysisConfig(online=False)),
        "extra_dex": [],
        "jadx_cache_root": None,
        "jadx_baseline_index": None,
        "parser_limits": _limits().to_dict(),
    })
    assert resp["kind"] == "snapshot"
    assert released == [True]

    # Empty response_path file returned via file_ref must fail closed as parser_invalid_response.
    def _empty_file_ref(argv: list[str], **_kwargs: Any) -> OwnedRun:
        req = json.loads(Path(argv[-1]).read_text(encoding="utf-8"))
        Path(req["response_path"]).write_bytes(b"")
        return OwnedRun(
            0,
            json.dumps({"version": 1, "kind": "file_ref"}),
            "",
            False,
            True,
            True,
            False,
            (),
            memory_limit_enforced=True,
        )

    monkeypatch.setattr("fxapk.core.proctree.run_owned", _empty_file_ref)
    with pytest.raises(parser_worker.ParserBridgeError) as raised:
        parser_worker.run_parser_load(
            str(apk_path), AnalysisConfig(online=False), None, None, None, _limits()
        )
    assert raised.value.receipt["reason"] == "parser_invalid_response"


def test_dedup_cache_replays_resource_budget_and_excludes_transient_state_from_pickle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib
    import pickle
    import sys
    import zipfile

    if sys.platform == "darwin":
        pytest.skip("macOS parser memory enforcement is fail-closed")

    apk_path = tmp_path / "dedup_cache.apk"
    blob = b"A" * 100
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b'<manifest package="com.example.dedup"/>')
        zf.writestr("lib/arm64-v8a/libdedup.so", blob)

    limits = _limits()
    snap = SnapshotContext(
        package_name="com.example.dedup",
        manifest_xml="",
        platform="android",
        config=AnalysisConfig(online=False),
        apk_path=str(apk_path),
        extra_dex_paths=[],
        jadx_cache_root=None,
        jadx_baseline_index=None,
        permissions=[],
        components=ComponentSet(),
        dex_strings=(),
        file_list=["lib/arm64-v8a/libdedup.so"],
        native_libs=["lib/arm64-v8a/libdedup.so"],
        certificates=[],
        files={},
        sample_sha256=hashlib.sha256(apk_path.read_bytes()).hexdigest(),
        parser_limits=limits.to_dict(),
        parser_execution={"status": "completed_under_limits"},
        declared_sizes={"lib/arm64-v8a/libdedup.so": len(blob)},
        hiddenapi_relaxation={},
    )
    monkeypatch.setattr(apk_mod, "_OTHER_TOTAL_LIMIT_BYTES", 250)
    try:
        # Scope 1: cold read populates _lazy_cache; 2nd read hits cache & charges budget; 3rd trips budget.
        with apk_mod._analyzer_file_read_scope():
            budget = apk_mod._ANALYZER_RESOURCE_BUDGET.get()
            assert budget is not None
            assert snap.read_file("lib/arm64-v8a/libdedup.so") == blob
            assert (budget.logical_bytes, budget.decode_bytes) == (100, 100)
            assert "lib/arm64-v8a/libdedup.so" in snap._lazy_cache
            session = snap._read_session
            assert session is not None
            req_count_after_first = session._req_id

            # Second read MUST hit _lazy_cache without sending an IPC request, while still charging budget.
            assert snap.read_file("lib/arm64-v8a/libdedup.so") == blob
            assert session._req_id == req_count_after_first
            assert (budget.logical_bytes, budget.decode_bytes) == (200, 200)

            # Third read exceeds 250-byte analyzer budget -> denied identically to cold read.
            assert snap.read_file("lib/arm64-v8a/libdedup.so") is None
            assert snap.file_read_ledger.failure_for("lib/arm64-v8a/libdedup.so") == "decompression_budget"

        # __getstate__ must exclude session, lock, and dedup cache.
        state = snap.__getstate__()
        for excluded in ("_read_session", "_session_lock", "_lazy_cache", "_lazy_overhead"):
            assert excluded not in state
        restored = pickle.loads(pickle.dumps(snap))
        assert restored._read_session is None
        assert restored._lazy_cache == {}
    finally:
        snap.close_read_session()


def test_load_file_ref_enforces_configured_max_output_bytes(tmp_path: Path) -> None:
    """VULN-1E: file_ref load transport enforces limits.max_output_bytes strictly."""
    import sys
    import zipfile

    if sys.platform == "darwin":
        pytest.skip("macOS parser memory enforcement is fail-closed")

    apk_path = tmp_path / "tight_output.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b'<manifest package="com.example.tight"/>')
        zf.writestr("assets/config.json", b'{"k":"' + b"A" * 8192 + b'"}')

    tight_limits = ParserLimits(
        timeout_sec=30,
        memory_bytes=512 * 1024 * 1024,
        max_output_bytes=1024,
    )
    with pytest.raises(parser_worker.ParserBridgeError) as raised:
        parser_worker.run_parser_load(
            str(apk_path),
            AnalysisConfig(online=False),
            None,
            None,
            None,
            tight_limits,
        )
    assert raised.value.receipt["reason"] == "parser_output_limit"


def test_session_extract_member_inflates_full_underdeclared_deflate_stream(tmp_path: Path) -> None:
    """Finding #5 [P1]: _session_extract_member inflates complete DEFLATE stream, never truncating at CD size."""
    import struct
    import zipfile
    import zlib

    full_payload = b"0123456789" + (b"X" * 40)
    assert len(full_payload) == 50
    prefix_crc = zlib.crc32(full_payload[:10]) & 0xFFFFFFFF
    comp = zlib.compressobj(level=6, wbits=-15)
    comp_bytes = comp.compress(full_payload) + comp.flush()

    name = b"assets/under.bin"
    lh = (
        struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            20,
            0,
            zipfile.ZIP_DEFLATED,
            0,
            0,
            prefix_crc,
            len(comp_bytes),
            10,  # under-declared!
            len(name),
            0,
        )
        + name
        + comp_bytes
    )
    cd = (
        struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            20,
            20,
            0,
            zipfile.ZIP_DEFLATED,
            0,
            0,
            prefix_crc,
            len(comp_bytes),
            10,  # under-declared!
            len(name),
            0,
            0,
            0,
            0,
            0,
            0,
        )
        + name
    )
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cd), len(lh), 0)
    apk_path = tmp_path / "underdeclared.apk"
    apk_path.write_bytes(lh + cd + eocd)

    with open(apk_path, "rb") as fh:
        with zipfile.ZipFile(fh, "r") as zf:
            # Uncapped: returns ALL 50 bytes, not a 10-byte prefix!
            data, reason, decoded = parser_worker._session_extract_member(
                zf, fh, [None], {"assets/under.bin": 10}, "assets/under.bin", None
            )
            assert data == full_payload
            assert reason is None
            assert decoded == 50

            # Capped at 20 bytes: rejects with member_cap instead of returning 10-byte prefix!
            data_cap, reason_cap, decoded_cap = parser_worker._session_extract_member(
                zf, fh, [None], {"assets/under.bin": 10}, "assets/under.bin", 20
            )
            assert data_cap is None
            assert reason_cap == "member_cap"
            assert decoded_cap >= 21


def test_session_extract_member_fallback_reports_nonzero_decode_bytes(tmp_path: Path) -> None:
    """Finding #7 [P2]: Non-standard compression fallback reads work.bytes_used AFTER with-block exits."""
    import struct
    import zipfile
    import zlib

    payload = b"FALLBACK_DECODED_BYTES_56_______________________________"
    assert len(payload) == 56
    comp = zlib.compressobj(level=6, wbits=-15)
    comp_bytes = comp.compress(payload) + comp.flush()
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    name = b"assets/method99.bin"
    lh = (
        struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            20,
            0,
            99,  # non-standard method -> apkInspector bounded fallback
            0,
            0,
            crc,
            len(comp_bytes),
            len(payload),
            len(name),
            0,
        )
        + name
        + comp_bytes
    )
    cd = (
        struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            20,
            20,
            0,
            99,
            0,
            0,
            crc,
            len(comp_bytes),
            len(payload),
            len(name),
            0,
            0,
            0,
            0,
            0,
            0,
        )
        + name
    )
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cd), len(lh), 0)
    apk_path = tmp_path / "method99_fallback.apk"
    apk_path.write_bytes(lh + cd + eocd)

    with open(apk_path, "rb") as fh:
        with zipfile.ZipFile(fh, "r") as zf:
            data, reason, decoded = parser_worker._session_extract_member(
                zf, fh, [None], {"assets/method99.bin": len(payload)}, "assets/method99.bin", None
            )
            assert data == payload
            assert reason is None
            assert decoded >= len(payload)

            data_cap, reason_cap, decoded_cap = parser_worker._session_extract_member(
                zf, fh, [None], {"assets/method99.bin": len(payload)}, "assets/method99.bin", 16
            )
            assert data_cap is None
            assert reason_cap == "member_cap"
            assert decoded_cap >= 17


def test_main_response_path_aborts_mid_write_when_exceeding_max_output_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Finding #11 [P2]: main() enforces max_output_bytes WHILE streaming response_path and unlinks it."""
    response_path = tmp_path / "bounded_resp.json"
    req_path = tmp_path / "req.json"
    tight = ParserLimits(timeout_sec=30, memory_bytes=512 * 1024 * 1024, max_output_bytes=256)
    req_path.write_text(
        json.dumps(
            {
                "version": parser_worker.IPC_VERSION,
                "operation": "load",
                "path": str(tmp_path / "dummy.apk"),
                "config": {},
                "extra_dex": [],
                "jadx_cache_root": None,
                "jadx_baseline_index": None,
                "parser_limits": tight.to_dict(),
                "response_path": str(response_path),
            }
        ),
        encoding="utf-8",
    )
    big_snapshot = {"version": parser_worker.IPC_VERSION, "kind": "snapshot", "snapshot": {"blob": "A" * 50_000}}
    monkeypatch.setattr(parser_worker, "_handle_request", lambda _req: big_snapshot)

    rc = parser_worker.main([str(req_path)])
    assert rc == 0
    assert not response_path.exists(), "Oversized response_path must be unlinked on mid-write abort"
    stdout_msg = json.loads(capsys.readouterr().out)
    assert stdout_msg["kind"] == "error"
    assert stdout_msg["reason"] == "parser_output_limit"


def test_r3_4_session_extract_truncated_deflate_no_cap_sized_allocation(tmp_path: Path) -> None:
    """Round-3 Finding #4 [P1]: Truncated 1 KiB DEFLATE under 8 MiB cap rejects without 8 MiB flush allocation."""
    import struct
    import tracemalloc
    import zipfile
    import zlib

    raw_src = bytes((i * 73 + (i // 17) * 29) & 0xFF for i in range(4096))
    comp = zlib.compressobj(level=6, wbits=-15)
    full_comp = comp.compress(raw_src) + comp.flush()
    trunc_comp = full_comp[: min(1024, max(32, len(full_comp) // 2))]

    name = b"assets/trunc.bin"
    crc = zlib.crc32(raw_src) & 0xFFFFFFFF
    lh = (
        struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            20,
            0,
            zipfile.ZIP_DEFLATED,
            0,
            0,
            crc,
            len(trunc_comp),
            len(raw_src),
            len(name),
            0,
        )
        + name
        + trunc_comp
    )
    cd = (
        struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            20,
            20,
            0,
            zipfile.ZIP_DEFLATED,
            0,
            0,
            crc,
            len(trunc_comp),
            len(raw_src),
            len(name),
            0,
            0,
            0,
            0,
            0,
            0,
        )
        + name
    )
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cd), len(lh), 0)
    apk_path = tmp_path / "trunc_deflate.apk"
    apk_path.write_bytes(lh + cd + eocd)

    with open(apk_path, "rb") as fh:
        with zipfile.ZipFile(fh, "r") as zf:
            tracemalloc.start()
            try:
                data, reason, _decoded = parser_worker._session_extract_member(
                    zf,
                    fh,
                    [None],
                    {"assets/trunc.bin": len(raw_src)},
                    "assets/trunc.bin",
                    8 * 1024 * 1024,
                )
                _cur, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()

    assert data is None
    assert reason == "read_failure"
    assert peak < 1 * 1024 * 1024, f"Truncated DEFLATE allocated {peak / (1024 * 1024):.2f} MiB"


def test_r3_9_session_extract_preserves_local_header_semantics_on_cd_disagreement(
    tmp_path: Path,
) -> None:
    """Round-3 Finding #9 [P2]: Fast path defers to bounded extractor when local header and CD sizes disagree."""
    import struct
    import zipfile
    import zlib

    defl_payload = b"DEFLATE_LOCAL_VS_CD_MISMATCH_" * 8
    comp = zlib.compressobj(level=6, wbits=-15)
    defl_comp = comp.compress(defl_payload) + comp.flush()
    assert len(defl_comp) > 20
    stored_payload = b"STORED_LOCAL_VS_CD_MISMATCH__" * 8

    lh_buf = bytearray()
    cd_buf = bytearray()

    # Entry 1: valid local DEFLATE, shorter CD compress_size.
    off1 = len(lh_buf)
    name1 = b"assets/defl_mismatch.bin"
    lh_buf.extend(
        struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            20,
            0,
            zipfile.ZIP_DEFLATED,
            0,
            0,
            zlib.crc32(defl_payload) & 0xFFFFFFFF,
            len(defl_comp),
            len(defl_payload),
            len(name1),
            0,
        )
        + name1
        + defl_comp
    )
    cd_buf.extend(
        struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            20,
            20,
            0,
            zipfile.ZIP_DEFLATED,
            0,
            0,
            zlib.crc32(defl_payload) & 0xFFFFFFFF,
            len(defl_comp) - 10,  # shorter CD compress_size!
            len(defl_payload),
            len(name1),
            0,
            0,
            0,
            0,
            0,
            off1,
        )
        + name1
    )

    # Entry 2: valid local STORED, shorter CD compress_size.
    off2 = len(lh_buf)
    name2 = b"assets/stored_mismatch.bin"
    lh_buf.extend(
        struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            20,
            0,
            zipfile.ZIP_STORED,
            0,
            0,
            zlib.crc32(stored_payload) & 0xFFFFFFFF,
            len(stored_payload),
            len(stored_payload),
            len(name2),
            0,
        )
        + name2
        + stored_payload
    )
    cd_buf.extend(
        struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            20,
            20,
            0,
            zipfile.ZIP_STORED,
            0,
            0,
            zlib.crc32(stored_payload) & 0xFFFFFFFF,
            40,  # shorter CD compress_size!
            len(stored_payload),
            len(name2),
            0,
            0,
            0,
            0,
            0,
            off2,
        )
        + name2
    )

    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 2, 2, len(cd_buf), len(lh_buf), 0)
    apk_path = tmp_path / "lh_cd_disagree.apk"
    apk_path.write_bytes(bytes(lh_buf + cd_buf + eocd))

    with open(apk_path, "rb") as fh:
        with zipfile.ZipFile(fh, "r") as zf:
            d1, r1, dec1 = parser_worker._session_extract_member(
                zf,
                fh,
                [None],
                {"assets/defl_mismatch.bin": len(defl_payload)},
                "assets/defl_mismatch.bin",
                None,
            )
            assert d1 == defl_payload and r1 is None and dec1 == len(defl_payload)

            d2, r2, dec2 = parser_worker._session_extract_member(
                zf,
                fh,
                [None],
                {"assets/stored_mismatch.bin": len(stored_payload)},
                "assets/stored_mismatch.bin",
                None,
            )
            assert d2 == stored_payload and r2 is None and dec2 == len(stored_payload)


def test_a42_review_real_ios_and_windows_loader_e2e_lazy_readback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A42-review: real ios_loader/windows_loader snapshots (.fxapk-internal/*.json) support isolated lazy readback."""
    import plistlib
    import struct
    import sys
    import zipfile

    if sys.platform == "darwin":
        pytest.skip("macOS parser memory enforcement is fail-closed")

    from fxapk.core import ios_loader, windows_loader
    from fxapk.core.models import AnalysisConfig
    from fxapk.core.parser_limits import ParserLimits

    limits = ParserLimits(
        timeout_sec=15,
        memory_bytes=512 * 1024 * 1024,
        max_output_bytes=32 * 1024 * 1024,
        max_stderr_bytes=1 * 1024 * 1024,
    )
    fake_eocd_comment = b"comment-" + struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 0, 0, 0, 0, 0)

    # 1) Real ios_loader snapshot with .fxapk-internal/ios_bundle.json & fake EOCD in comment.
    # Use neutral .bin suffix so _resolve_non_android_zip_kind must read .fxapk-internal/ios_bundle.json.
    ipa_path = tmp_path / "real_e2e_ios.bin"
    info_plist = plistlib.dumps(
        {
            "CFBundleIdentifier": "org.synthetic.e2e",
            "CFBundleExecutable": "Demo",
            "CFBundleShortVersionString": "1.0.0",
        },
        fmt=plistlib.FMT_BINARY,
    )
    oversized_js = b"const e2eIosHost = 'ios.synthetic.test'; // " + b"X" * 512
    z64_stored_js = b"const z64StoredIos = 'ios64s.synthetic.test'; // " + b"S" * 256
    z64_defl_js = b"const z64DeflIos = 'ios64d.synthetic.test'; // " + b"D" * 256
    with zipfile.ZipFile(ipa_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Payload/Demo.app/Info.plist", info_plist)
        zf.writestr("Payload/Demo.app/large.js", oversized_js)
        zi_ios_s = zipfile.ZipInfo("Payload/Demo.app/z64_stored.js")
        zi_ios_s.compress_type = zipfile.ZIP_STORED
        with zf.open(zi_ios_s, "w", force_zip64=True) as zout:
            zout.write(z64_stored_js)
        zi_defl = zipfile.ZipInfo("Payload/Demo.app/z64_defl.js")
        zi_defl.compress_type = zipfile.ZIP_DEFLATED
        with zf.open(zi_defl, "w", force_zip64=True) as zout:
            zout.write(z64_defl_js)
        zf.comment = fake_eocd_comment

    # Cap prefetch snapshot budget so Info.plist fits while large.js records decompression_budget.
    monkeypatch.setattr(ios_loader, "MAX_FILES_SNAPSHOT_BYTES", len(info_plist) + 32)
    ios_snap = ios_loader.load_ios_sample(ipa_path, AnalysisConfig(online=False), "ios_ipa")
    ios_snap.parser_limits = limits.to_dict()
    try:
        assert ios_loader.IOS_BUNDLE_META_KEY in ios_snap._files
        assert "Payload/Demo.app/large.js" not in ios_snap._files
        assert ios_snap.file_read_ledger.failure_for("Payload/Demo.app/large.js") == "decompression_budget"
        ios_snap._file_list.append(".fxapk-internal/secret.json")
        ios_snap.declared_sizes[".fxapk-internal/secret.json"] = 1
        assert not ios_snap._can_lazy_read_non_android_member(".fxapk-internal/secret.json")

        # member_cap hit (surfaced as actual_over_cap) must keep prefetch decompression_budget gap intact.
        ios_snap.declared_sizes["Payload/Demo.app/large.js"] = 16
        ios_snap._worker_declared_sizes = None
        capped, cap_reason = ios_snap.read_file_bounded("Payload/Demo.app/large.js", 32)
        assert capped is None and cap_reason == "actual_over_cap"
        assert ios_snap.file_read_ledger.failure_for("Payload/Demo.app/large.js") == "decompression_budget"

        # Full bounded readback through persistent session succeeds and clears prefetch gap.
        ios_snap.declared_sizes["Payload/Demo.app/large.js"] = len(oversized_js)
        ios_snap._worker_declared_sizes = None
        loaded, load_reason = ios_snap.read_file_bounded("Payload/Demo.app/large.js", 4096)
        assert load_reason is None and loaded == oversized_js
        assert ios_snap.file_read_ledger.failure_for("Payload/Demo.app/large.js") is None
        # ZIP64 force_zip64=True STORED and DEFLATED members read back cleanly.
        z64s, z64s_reason = ios_snap.read_file_bounded("Payload/Demo.app/z64_stored.js", 4096)
        assert z64s_reason is None and z64s == z64_stored_js
        z64d, z64d_reason = ios_snap.read_file_bounded("Payload/Demo.app/z64_defl.js", 4096)
        assert z64d_reason is None and z64d == z64_defl_js
    finally:
        ios_snap.close_read_session()

    # 2) Real windows_loader snapshot with .fxapk-internal/windows_pe.json & fake EOCD in comment.
    # Use neutral .bin suffix so _resolve_non_android_zip_kind must read .fxapk-internal/windows_pe.json.
    win_zip = tmp_path / "real_e2e_win.bin"
    win_js = b"export const e2eWinHost = 'win.synthetic.test'; // " + b"Y" * 512
    win_z64_stored = b"export const winZ64Stored = 'win64s.synthetic.test'; // " + b"W" * 256
    win_z64_defl = b"export const winZ64Defl = 'win64d.synthetic.test'; // " + b"Z" * 256
    with zipfile.ZipFile(win_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("resources/app/package.json", b'{"name":"demo"}')
        zf.writestr("resources/app/oversized.js", win_js)
        zi_win_s = zipfile.ZipInfo("resources/app/z64_stored.js")
        zi_win_s.compress_type = zipfile.ZIP_STORED
        with zf.open(zi_win_s, "w", force_zip64=True) as zout:
            zout.write(win_z64_stored)
        zi_wd = zipfile.ZipInfo("resources/app/z64_defl.js")
        zi_wd.compress_type = zipfile.ZIP_DEFLATED
        with zf.open(zi_wd, "w", force_zip64=True) as zout:
            zout.write(win_z64_defl)
        zf.comment = fake_eocd_comment

    monkeypatch.setattr(windows_loader, "MAX_FILES_SNAPSHOT_BYTES", 64)
    win_snap = windows_loader.load_windows_sample(win_zip, AnalysisConfig(online=False), "windows_zip")
    win_snap.parser_limits = limits.to_dict()
    try:
        assert windows_loader.WINDOWS_BUNDLE_META_KEY in win_snap._files
        assert "resources/app/oversized.js" not in win_snap._files
        assert win_snap._resolve_non_android_zip_kind() == "windows_zip"
        win_snap._file_list.append(".fxapk-internal/windows_pe.json")
        win_snap.declared_sizes[".fxapk-internal/windows_pe.json"] = 1
        assert not win_snap._can_lazy_read_non_android_member(".fxapk-internal/windows_pe.json")
        got_win, win_reason = win_snap.read_file_bounded("resources/app/oversized.js", 4096)
        assert win_reason is None and got_win == win_js
        got_ws, ws_reason = win_snap.read_file_bounded("resources/app/z64_stored.js", 4096)
        assert ws_reason is None and got_ws == win_z64_stored
        got_wd, wd_reason = win_snap.read_file_bounded("resources/app/z64_defl.js", 4096)
        assert wd_reason is None and got_wd == win_z64_defl
    finally:
        win_snap.close_read_session()


@pytest.mark.parametrize(
    "platform,meta_key,kind",
    [
        ("ios", "__fxapk_ios_bundle__.json", "ios_ipa"),
        ("windows", "__fxapk_windows_pe__.json", "windows_zip"),
    ],
)
def test_a42_review_internal_paths_in_member_list(platform: str, meta_key: str, kind: str) -> None:
    internal = (
        ".fxapk-internal/config.json", "app/.fxapk-internal/config.json",
        r".fxapk-internal\config.json", r"app\.FXAPK-INTERNAL\config.json", meta_key,
    )
    regular = "__FXAPK_regular.js"
    snap = _make_snapshot(
        {path: b"x" for path in (*internal, regular)},
        cached={meta_key: json.dumps({"input_kind": kind}).encode()},
        isolated=True,
    )
    snap.platform = platform
    assert snap._resolve_non_android_zip_kind() == kind
    assert snap._can_lazy_read_non_android_member(regular)
    for path in internal:
        assert path in snap._file_list and path in snap.declared_sizes
        assert snap.file_read_ledger.failure_for(path) is None
        assert not snap._can_lazy_read_non_android_member(path)


@pytest.mark.parametrize("persistent", [False, True])
@pytest.mark.parametrize("payload,hit", [(b"extra", False), (b"data", True), (b"data", False)])
def test_a42_review_prefetch_gap_requires_complete_read(
    monkeypatch: pytest.MonkeyPatch, persistent: bool, payload: bytes, hit: bool
) -> None:
    from unittest.mock import Mock

    path = "app.js"
    snap = _make_snapshot({path: b"data"}, isolated=True)
    snap.platform = "windows"
    snap.apk_path = "sample.zip"
    snap.file_read_ledger.record_failure(path, "decompression_budget")
    snap._bounded_capture_failures[path] = ("decompression_budget", 4)

    def reply(
        *args: object, **kwargs: object
    ) -> tuple[bytes, None, None] | tuple[bytes, None, None, int]:
        member = apk_mod._MEMBER_READ_CAP.get()
        assert member is not None and member.limit == kwargs["max_bytes"] == 4
        member.hit = hit
        if persistent:
            return payload, None, None, len(payload)
        return payload, None, None

    read = Mock(side_effect=reply)
    monkeypatch.setattr(parser_worker, "_use_persistent_session", lambda: persistent)
    if persistent:
        snap._read_session = Mock(read_file=read, stat_sig=None)
    else:
        monkeypatch.setattr(parser_worker, "run_parser_read", read)
    result = snap.read_file_bounded(path, 4)
    read.assert_called_once()
    if hit or len(payload) > 4:
        assert result == (None, "actual_over_cap")
        assert snap.file_read_ledger.failure_for(path) == "decompression_budget"
        assert snap._bounded_capture_failures[path] == ("decompression_budget", 4)
    else:
        assert result == (payload, None)
        assert snap.file_read_ledger.failure_for(path) is None
        assert path not in snap._bounded_capture_failures


def test_a42_review_cached_read_keeps_gap_after_member_hit(monkeypatch: pytest.MonkeyPatch) -> None:
    from unittest.mock import Mock

    path = "app.js"
    snap = _make_snapshot({path: b"data"}, isolated=True)
    snap.platform = "windows"
    snap.apk_path = "sample.zip"
    snap.file_read_ledger.record_failure(path, "decompression_budget")
    snap._lazy_cache[path] = b"data"
    snap._lazy_stat_sig = (1, 2, 100, 3)
    monkeypatch.setattr(parser_worker, "_use_persistent_session", Mock(return_value=True))
    fresh = Mock(return_value=True)
    monkeypatch.setattr(parser_worker, "_check_apk_fresh", fresh)
    token = apk_mod._MEMBER_READ_CAP.set(apk_mod._MemberReadCap(4, hit=True))
    try:
        assert snap.read_file(path) == b"data"
        assert snap.file_read_ledger.failure_for(path) == "decompression_budget"
    finally:
        apk_mod._MEMBER_READ_CAP.reset(token)
    assert snap.read_file_bounded(path, 4) == (b"data", None)
    assert snap.file_read_ledger.failure_for(path) is None
    assert fresh.call_count == 2


def test_a42_review_one_shot_checks_sample_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib
    import zipfile
    from types import SimpleNamespace
    from unittest.mock import Mock

    from fxapk.core import bounded_io, integrity

    path = tmp_path / "sample.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("app.js", b"data")
    request = {
        "operation": "read_file", "platform": "windows", "parser_limits": _limits().to_dict(),
        "apk_path": str(path), "expected_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "file_path": "app.js", "declared_sizes": {"app.js": 4}, "max_bytes": 4,
    }
    st = path.stat()
    opened = Mock(wraps=apk_mod._open_shared_readonly)
    monkeypatch.setattr(apk_mod, "_open_shared_readonly", opened)
    chain = Mock(return_value=True)
    monkeypatch.setattr(bounded_io, "has_unsafe_link_in_chain", chain)
    assert parser_worker._handle_request(request)["reason"] == "parser_input_changed"
    opened.assert_not_called()

    chain.return_value = False
    changed = SimpleNamespace(
        st_mode=st.st_mode, st_size=st.st_size, st_mtime_ns=st.st_mtime_ns,
        st_dev=st.st_dev + 1, st_ino=0,
    )
    with monkeypatch.context() as ctx:
        ctx.setattr(parser_worker.os, "lstat", Mock(return_value=changed))
        preflight = Mock(wraps=parser_worker._open_zip_compat_stream)
        ctx.setattr(parser_worker, "_open_zip_compat_stream", preflight)
        assert parser_worker._handle_request(request)["reason"] == "parser_input_changed"
        preflight.assert_not_called()

    with monkeypatch.context() as ctx:
        ctx.setattr(parser_worker.os, "lstat", Mock(side_effect=[st, changed]))
        rehash = Mock(wraps=integrity.sha256_file)
        ctx.setattr(integrity, "sha256_file", rehash)
        assert parser_worker._handle_request(request)["reason"] == "parser_input_changed"
        rehash.assert_not_called()


@pytest.mark.parametrize("change", ["non_regular", "reparse", "size"])
def test_a42_review_one_shot_rejects_opened_sample(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    import hashlib
    import stat
    import zipfile
    from types import SimpleNamespace
    from unittest.mock import Mock

    path = tmp_path / "sample.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("app.js", b"data")
    st = path.stat()
    opened = SimpleNamespace(
        st_mode=stat.S_IFDIR if change == "non_regular" else st.st_mode,
        st_file_attributes=0x400 if change == "reparse" else 0,
        st_size=st.st_size + int(change == "size"), st_dev=st.st_dev, st_ino=st.st_ino,
    )
    request = {
        "operation": "read_file", "platform": "windows", "parser_limits": _limits().to_dict(),
        "apk_path": str(path), "expected_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "file_path": "app.js", "declared_sizes": {"app.js": 4}, "max_bytes": 4,
    }
    fstat = Mock(return_value=opened)
    preflight = Mock(wraps=parser_worker._open_zip_compat_stream)
    monkeypatch.setattr(parser_worker.os, "fstat", fstat)
    monkeypatch.setattr(parser_worker, "_open_zip_compat_stream", preflight)
    response = parser_worker._handle_request(request)
    assert response["kind"] == "error" and response["reason"] == "parser_input_changed"
    fstat.assert_called_once()
    preflight.assert_not_called()


@pytest.mark.parametrize("limit", [3, 4])
def test_a42_review_rechecks_rejected_directory_candidate(
    tmp_path: Path, limit: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib
    import struct
    import zipfile
    from unittest.mock import Mock

    from fxapk.core import sample_intake

    chunk = parser_worker._SESSION_CHUNK_BYTES
    path = tmp_path / "candidates.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("padding.bin", bytes(3 * chunk))
        zf.writestr("app.js", b"data")
        zf.comment = bytes(22)
    raw = path.read_bytes()
    # The later candidate points into padding and is rejected after reading that region.
    candidate = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(raw) - 22 - chunk, chunk, 0)
    raw = raw[:-22] + candidate
    path.write_bytes(raw)
    hashes = [hashlib.sha256(raw[i:i + chunk]).digest() for i in range(0, len(raw), chunk)]
    with path.open("r+b", buffering=0) as fh:
        stream = parser_worker._ChunkVerifiedBinaryStream(fh, hashes, len(raw))
        assert stream.readable() and stream.seekable() and not stream.writable()
        parse_cd = sample_intake._parse_cd
        observed: list[set[int]] = []

        def inspect_cd(cd: bytes, total: int) -> list[tuple[str, int]] | None:
            observed.append(set(stream.touched_chunks))
            return parse_cd(cd, total)

        monkeypatch.setattr(sample_intake, "_parse_cd", inspect_cd)
        recheck = Mock(wraps=stream.verify_chunks)
        monkeypatch.setattr(stream, "verify_chunks", recheck)
        view = parser_worker._open_zip_compat_stream(stream, len(raw), raw_fd=fh.fileno())
        assert observed == [{1, 2, 3}, {1, 2, 3}]
        recheck.assert_called_with({1, 2, 3})
        with zipfile.ZipFile(view) as zf:
            cd_chunks = set(stream.touched_chunks)
            assert cd_chunks == {1, 2, 3}
            fh.seek(chunk)
            fh.write(b"x")
            with pytest.raises(apk_mod.ApkInputChangedError):
                parser_worker._session_extract_member(
                    zf, view, [None], {"app.js": 4}, "app.js", limit,
                    chunk_hashes=hashes, file_size=len(raw), cd_chunks_holder=cd_chunks,
                    platform="windows",
                )


def test_a42_review_rechecks_padded_zip_search_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib
    import zipfile
    from unittest.mock import Mock

    chunk = parser_worker._SESSION_CHUNK_BYTES
    path = tmp_path / "padded.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("app.js", b"data")
        zf.comment = b"metadata"
    raw = path.read_bytes() + bytes(2 * chunk)
    path.write_bytes(raw)
    hashes = [hashlib.sha256(raw[i:i + chunk]).digest() for i in range(0, len(raw), chunk)]
    with path.open("rb") as fh:
        stream = parser_worker._ChunkVerifiedBinaryStream(fh, hashes, len(raw))
        recheck = Mock(wraps=stream.verify_chunks)
        monkeypatch.setattr(stream, "verify_chunks", recheck)
        view = parser_worker._open_zip_compat_stream(stream, len(raw), raw_fd=stream.fileno())
        recheck.assert_called_with({0, 1, 2})
        assert isinstance(view, parser_worker._TrimmedZipStream)
        with zipfile.ZipFile(view) as zf:
            assert zf.comment == b"" and zf.read("app.js") == b"data"


def _a42_review_read_entry(path: Path, persistent: bool) -> tuple[bytes | None, str | None, int]:
    import hashlib
    import io

    config = {
        "version": parser_worker.IPC_VERSION, "platform": "windows", "apk_path": str(path),
        "expected_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "parser_limits": _limits().to_dict(),
    }
    sizes = {"entry0.js": 4}
    request = {"operation": "read_file", "file_path": "entry0.js", "max_bytes": 4}
    if persistent:
        declared = path.with_name("sizes.json")
        declared.write_text(json.dumps(sizes), encoding="utf-8")
        startup = path.with_name("startup.json")
        config.update(declared_sizes_path=str(declared), temp_dir=str(path.parent))
        startup.write_text(json.dumps(config), encoding="utf-8")
        line = json.dumps(dict(request, version=parser_worker.IPC_VERSION, req_id=1)) + "\n"
        output = io.BytesIO()
        assert parser_worker._run_session_worker_loop(str(startup), io.BytesIO(line.encode()), output) == 0
        ready, response = map(json.loads, output.getvalue().splitlines())
        assert ready["kind"] == "ready" and response["req_id"] == 1
        data = (path.parent / response["file_name"]).read_bytes() if response["file_name"] else None
    else:
        response = parser_worker._handle_request({**config, **request, "declared_sizes": sizes})
        data = base64.b64decode(response["data"]) if response["data"] is not None else None
    assert response["kind"] == "read_file"
    return data, response["failure_reason"], response["decode_bytes"]


@pytest.mark.parametrize("persistent", [False, True])
@pytest.mark.parametrize("comment", [b"", b"abc"])
def test_a42_review_empty_zip_read(tmp_path: Path, persistent: bool, comment: bytes) -> None:
    import zipfile

    path = tmp_path / "empty.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.comment = comment
    assert path.stat().st_size == 22 + len(comment)
    assert _a42_review_read_entry(path, persistent) == (None, "read_failure", 0)


def _a42_review_padded_directory(tmp_path: Path) -> tuple[Path, bytes, set[int]]:
    import zipfile

    chunk = parser_worker._SESSION_CHUNK_BYTES
    path = tmp_path / "padded-directory.zip"
    with zipfile.ZipFile(path, "w") as zf:
        for index in range(16):
            member = zipfile.ZipInfo(f"entry{index}.js")
            member.comment = bytes(0xFFFF)
            zf.writestr(member, b"data")
    # The search window sees the end of the directory but misses two interior chunks.
    raw = path.read_bytes() + bytes(7 * chunk)
    path.write_bytes(raw)
    expected = set(range((len(raw) + chunk - 1) // chunk))
    return path, raw, expected


@pytest.mark.parametrize("persistent", [False, True])
def test_a42_review_rechecks_full_directory_before_use(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, persistent: bool
) -> None:
    import hashlib
    import io
    from unittest.mock import Mock

    path, raw, expected = _a42_review_padded_directory(tmp_path)
    checks: list[set[int]] = []
    verify = parser_worker._ChunkVerifiedBinaryStream.verify_chunks

    def check(stream: parser_worker._ChunkVerifiedBinaryStream, indices: set[int]) -> None:
        verify(stream, indices)
        checks.append(set(indices))
        if indices == expected:
            assert stream._cache
            raise apk_mod.ApkInputChangedError("Directory changed during initialization")

    extract = Mock(wraps=parser_worker._session_extract_member)
    monkeypatch.setattr(parser_worker._ChunkVerifiedBinaryStream, "verify_chunks", check)
    monkeypatch.setattr(parser_worker, "_session_extract_member", extract)
    config = {
        "version": parser_worker.IPC_VERSION, "platform": "windows", "apk_path": str(path),
        "expected_sha256": hashlib.sha256(raw).hexdigest(), "parser_limits": _limits().to_dict(),
    }
    sizes = {"entry0.js": 4}
    if persistent:
        declared = tmp_path / "sizes.json"
        declared.write_text(json.dumps(sizes), encoding="utf-8")
        startup = tmp_path / "startup.json"
        config.update(declared_sizes_path=str(declared), temp_dir=str(tmp_path))
        startup.write_text(json.dumps(config), encoding="utf-8")
        output = io.BytesIO()
        assert parser_worker._run_session_worker_loop(str(startup), io.BytesIO(), output) == 0
        response = json.loads(output.getvalue())
    else:
        response = parser_worker._handle_request({
            **config, "operation": "read_file", "file_path": "entry0.js",
            "declared_sizes": sizes, "max_bytes": 4,
        })
    assert expected - checks[0] == {1, 2}
    assert checks[-1] == expected
    extract.assert_not_called()
    assert response["kind"] == "error" and response["reason"] == "parser_input_changed"


@pytest.mark.parametrize("persistent", [False, True])
def test_a42_review_rechecks_full_directory_after_extraction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, persistent: bool
) -> None:
    from unittest.mock import Mock

    path, _, expected = _a42_review_padded_directory(tmp_path)
    extract = Mock(wraps=parser_worker._session_extract_member)
    verify = parser_worker._ChunkVerifiedBinaryStream.verify_chunks
    checks: list[tuple[set[int], set[int]]] = []

    def check(stream: parser_worker._ChunkVerifiedBinaryStream, indices: set[int]) -> None:
        if extract.called:
            checks.append((set(stream.touched_chunks), set(indices)))
        verify(stream, indices)

    monkeypatch.setattr(parser_worker, "_session_extract_member", extract)
    monkeypatch.setattr(parser_worker._ChunkVerifiedBinaryStream, "verify_chunks", check)
    assert _a42_review_read_entry(path, persistent) == (b"data", None, 4)
    extract.assert_called_once()
    assert extract.call_args.kwargs["cd_chunks_holder"] == expected
    assert checks == [({0}, expected)]


def test_a42_review_zip64_preflight_reads_locator_through_verified_stream(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib
    import zipfile

    path = tmp_path / "directory64.zip"
    with monkeypatch.context() as ctx:
        ctx.setattr(zipfile, "ZIP64_LIMIT", 1)
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("app.js", b"data")
            # A maximal comment puts the locator outside the EOCD search window.
            zf.comment = bytes(0xFFFF)
    raw = path.read_bytes()
    with path.open("rb") as fh:
        stream = parser_worker._ChunkVerifiedBinaryStream(fh, [hashlib.sha256(raw).digest()], len(raw))
        reads: list[tuple[int, int]] = []
        read = stream.read

        def record_read(size: int = -1) -> bytes:
            reads.append((stream.tell(), size))
            return read(size)

        monkeypatch.setattr(stream, "read", record_read)
        view = parser_worker._open_zip_compat_stream(stream, len(raw), raw_fd=stream.fileno())
        assert (raw.index(b"PK\x06\x07"), 20) in reads
        assert (raw.index(b"PK\x06\x06"), 56) in reads
        assert isinstance(view, parser_worker._TrimmedZipStream)
        with zipfile.ZipFile(view) as zf:
            assert zf.comment == b"" and zf.read("app.js") == b"data"


@pytest.mark.parametrize("limit", [29, 42, 706, None])
def test_a42_review_rechecks_chunks_on_header_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: int | None
) -> None:
    import hashlib
    import struct
    import zipfile
    from unittest.mock import Mock

    name = "folder/app.js"
    chunk = parser_worker._SESSION_CHUNK_BYTES
    path = tmp_path / "header.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr(name, bytes(672))
        zf.writestr("padding.bin", bytes(chunk))
    raw = bytearray(path.read_bytes())
    if limit is None:
        # ZIP64 sizes require an extra field, absent from this local header.
        struct.pack_into("<II", raw, 18, 0xFFFFFFFF, 0xFFFFFFFF)
        path.write_bytes(raw)
    hashes = [hashlib.sha256(raw[i:i + chunk]).digest() for i in range(0, len(raw), chunk)]
    verify = parser_worker._ChunkVerifiedBinaryStream.verify_chunks
    checks: list[set[int]] = []

    def record_check(stream: parser_worker._ChunkVerifiedBinaryStream, indices: set[int]) -> None:
        checks.append(set(indices))
        verify(stream, indices)

    monkeypatch.setattr(parser_worker._ChunkVerifiedBinaryStream, "verify_chunks", record_check)
    extract = Mock()
    monkeypatch.setattr(apk_mod, "_bounded_extract_file_based_on_header_info", extract)
    with path.open("r+b", buffering=0) as fh, zipfile.ZipFile(fh) as zf:
        view = parser_worker._TrimmedZipStream(fh, limit if limit is not None else len(raw))

        def read_member() -> tuple[bytes | None, str | None, int]:
            return parser_worker._session_extract_member(
                zf, view, [None], {name: 672}, name, 672, chunk_hashes=hashes,
                file_size=len(raw), cd_chunks_holder={1}, platform="windows",
            )

        assert read_member() == (None, "read_failure", 0)
        assert checks == [{1} if limit == 29 else {0, 1}]
        fh.seek(chunk)
        fh.write(b"x")
        with pytest.raises(apk_mod.ApkInputChangedError):
            read_member()
        extract.assert_not_called()


@pytest.mark.parametrize(
    "bad_header,missing_lookup",
    [(None, None), ({"file_name_length": "invalid"}, None), ({}, "local"), ({}, "central")],
)
def test_a42_review_rejects_invalid_fallback_metadata(
    monkeypatch: pytest.MonkeyPatch, bad_header: object, missing_lookup: str | None
) -> None:
    import io
    import zipfile
    from unittest.mock import Mock

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("app.js", b"data")
    headers = Mock()
    headers.get_local_header_dict.return_value = bad_header
    headers.get_central_directory_entry_dict.return_value = {"relative_offset_of_local_file_header": 0}
    if missing_lookup == "local":
        headers.get_local_header_dict.side_effect = KeyError("app.js")
    elif missing_lookup == "central":
        headers.get_central_directory_entry_dict.side_effect = KeyError("app.js")
    extract = Mock()
    monkeypatch.setattr(apk_mod, "_bounded_extract_file_based_on_header_info", extract)
    with zipfile.ZipFile(archive) as zf:
        zf.getinfo("app.js").compress_type = zipfile.ZIP_BZIP2
        assert parser_worker._session_extract_member(
            zf, archive, [headers], {"app.js": 4}, "app.js", 4,
            file_size=len(archive.getvalue()), platform="ios",
        ) == (None, "read_failure", 0)
        headers.get_local_header_dict.assert_called_once_with("app.js")
        if missing_lookup == "central":
            headers.get_central_directory_entry_dict.assert_called_once_with("app.js")
        extract.assert_not_called()


@pytest.mark.parametrize("limit", [35, 39], ids=["header_offset", "read_length"])
def test_a42_review_rejects_fallback_bounds(
    monkeypatch: pytest.MonkeyPatch, limit: int
) -> None:
    import io
    import zipfile
    from unittest.mock import Mock

    from apkInspector.headers import ZipEntry

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("prefix", b"seed")
        zf.writestr("app.js", b"data")
    headers = ZipEntry.parse(archive, True)
    extract = Mock()
    monkeypatch.setattr(apk_mod, "_bounded_extract_file_based_on_header_info", extract)
    with zipfile.ZipFile(archive) as zf:
        info = zf.getinfo("app.js")
        info.compress_type = zipfile.ZIP_BZIP2
        # The local header ends at offset + 36 and the stored bytes at offset + 40.
        view = parser_worker._TrimmedZipStream(archive, info.header_offset + limit)
        assert parser_worker._session_extract_member(
            zf, view, [headers], {"app.js": 4}, "app.js", 4,
            file_size=len(archive.getvalue()), platform="windows",
        ) == (None, "read_failure", 0)
    extract.assert_not_called()


@pytest.mark.parametrize("method", [0, 8], ids=["stored", "deflated"])
def test_a42_review_reads_local_span_with_overstated_directory_size(
    monkeypatch: pytest.MonkeyPatch, method: int
) -> None:
    import io
    import struct
    import zipfile
    from unittest.mock import Mock

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", compression=method) as zf:
        zf.writestr("app.js", b"data")
    raw = bytearray(archive.getvalue())
    struct.pack_into("<I", raw, raw.index(b"PK\x01\x02") + 20, len(raw) + 1)
    extract = Mock(wraps=apk_mod._bounded_extract_file_based_on_header_info)
    monkeypatch.setattr(apk_mod, "_bounded_extract_file_based_on_header_info", extract)
    with io.BytesIO(raw) as fh, zipfile.ZipFile(fh) as zf:
        assert zf.getinfo("app.js").compress_size > len(raw)
        assert parser_worker._session_extract_member(
            zf, fh, [None], {"app.js": 4}, "app.js", 4, file_size=len(raw), platform="ios",
        ) == (b"data", None, 4)
    extract.assert_called_once()


@pytest.mark.parametrize("platform", ["ios", "windows"])
@pytest.mark.parametrize("same_name", [True, False])
def test_a42_review_real_zip64_fallback_offset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, platform: str, same_name: bool
) -> None:
    import hashlib
    import struct
    import zipfile
    from unittest.mock import Mock

    path = tmp_path / "offset64.zip"
    with monkeypatch.context() as ctx:
        ctx.setattr(zipfile, "ZIP64_LIMIT", 1)
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("prefix", b"seed")
            zf.writestr("app.js", b"data")
    raw = bytearray(path.read_bytes())
    cd = raw.rindex(b"PK\x01\x02")
    assert struct.unpack_from("<I", raw, cd + 42)[0] == 0xFFFFFFFF
    # A method disagreement routes the real ZIP64 entry through the shared extractor.
    struct.pack_into("<H", raw, cd + 10, zipfile.ZIP_BZIP2)
    offset = raw.rindex(b"PK\x03\x04")
    if not same_name:
        raw[offset + 30:offset + 36] = b"alt.js"
    path.write_bytes(raw)
    extract = Mock(wraps=apk_mod._bounded_extract_file_based_on_header_info)
    monkeypatch.setattr(apk_mod, "_bounded_extract_file_based_on_header_info", extract)
    with path.open("rb") as fh, zipfile.ZipFile(fh) as zf:
        assert zf.getinfo("app.js").header_offset == offset > 0
        result = parser_worker._session_extract_member(
            zf, fh, [None], {"app.js": 4}, "app.js", 4, chunk_hashes=[hashlib.sha256(raw).digest()],
            file_size=len(raw), platform=platform,
        )
    if same_name:
        assert result == (b"data", None, 4)
        extract.assert_called_once()
        _, local, central = extract.call_args.args
        assert central["relative_offset_of_local_file_header"] == offset
        assert local["compressed_size"] == local["uncompressed_size"] == 4
        assert central["compressed_size"] == central["uncompressed_size"] == 4
    else:
        assert result == (None, "read_failure", 0)
        extract.assert_not_called()


def test_a42_review_fallback_uses_verified_zip64_copies(monkeypatch: pytest.MonkeyPatch) -> None:
    import io
    import zipfile
    from unittest.mock import Mock

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        with zf.open("app.js", "w", force_zip64=True) as member:
            member.write(b"data")
    sentinel = 0xFFFFFFFF
    local = {
        "file_name_length": 6, "extra_field_length": 20, "compression_method": 0,
        "compressed_size": sentinel, "uncompressed_size": sentinel,
    }
    central = {
        "relative_offset_of_local_file_header": sentinel,
        "compressed_size": sentinel, "uncompressed_size": sentinel,
    }
    headers = Mock()
    headers.get_local_header_dict.return_value = local
    headers.get_central_directory_entry_dict.return_value = central
    extract = Mock(wraps=apk_mod._bounded_extract_file_based_on_header_info)
    monkeypatch.setattr(apk_mod, "_bounded_extract_file_based_on_header_info", extract)
    with zipfile.ZipFile(archive) as zf:
        zf.getinfo("app.js").compress_type = zipfile.ZIP_BZIP2
        assert parser_worker._session_extract_member(
            zf, archive, [headers], {"app.js": 4}, "app.js", 4,
            file_size=len(archive.getvalue()), platform="windows",
        ) == (b"data", None, 4)
    extract.assert_called_once()
    _, checked_local, checked_central = extract.call_args.args
    assert checked_local is not local and checked_central is not central
    assert checked_local == {**local, "compressed_size": 4, "uncompressed_size": 4}
    assert checked_central == {
        "relative_offset_of_local_file_header": 0, "compressed_size": 4, "uncompressed_size": 4,
    }
    assert local["compressed_size"] == local["uncompressed_size"] == sentinel
    assert set(central.values()) == {sentinel}


@pytest.mark.parametrize("special_kind", ["symlink", "fifo", "reparse"])
@pytest.mark.parametrize("special_first", [False, True])
def test_a42_review_rejects_mixed_casefold_group(special_kind: str, special_first: bool) -> None:
    import io
    import stat
    import zipfile

    regular = zipfile.ZipInfo("resources/app/Straße.js")
    regular.external_attr = (stat.S_IFREG | 0o644) << 16
    special = zipfile.ZipInfo("resources/app/STRASSE.js")
    special.external_attr = {
        "symlink": (stat.S_IFLNK | 0o777) << 16,
        "fifo": (stat.S_IFIFO | 0o644) << 16,
        "reparse": 0x400,
    }[special_kind]
    entries = (special, regular) if special_first else (regular, special)
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        for entry in entries:
            zf.writestr(entry, b"data")
        zf.writestr("resources/app/unique.js", b"safe")

    with zipfile.ZipFile(archive) as zf:
        holder: list[dict[str, zipfile.ZipInfo | None] | None] = [None]
        sizes = {entry.filename: entry.file_size for entry in zf.infolist()}
        for entry in (regular, special):
            assert parser_worker._resolve_zip_member_info(
                zf, entry.filename, platform="windows", norm_index_holder=holder
            ) == (None, None)
            assert parser_worker._session_extract_member(
                zf, archive, [None], sizes, entry.filename, 4,
                platform="windows", norm_index_holder=holder,
            ) == (None, "read_failure", 0)
        assert holder[0] is not None and set(holder[0]) == {"resources/app/unique.js"}
        assert parser_worker._session_extract_member(
            zf, archive, [None], sizes, "resources/app/unique.js", 4,
            platform="windows", norm_index_holder=holder,
        ) == (b"safe", None, 4)


def test_a42_review_trimmed_stream_seek_and_member_security_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A42-review: _TrimmedZipStream seek semantics, non-Android member filter, casefold collision, and TOCTOU error."""
    import hashlib
    import io
    import stat
    import zipfile

    from fxapk.core.apk import ApkInputChangedError
    from fxapk.core.parser_limits import ParserLimits

    # 1) _TrimmedZipStream standard seek semantics and comment_len zeroing.
    raw = io.BytesIO(b"0123456789\x34\x12TRAILING")
    stream = parser_worker._TrimmedZipStream(raw, 12, comment_len_off=10)
    assert stream.writable() is False
    assert stream.seek(20, io.SEEK_SET) == 20
    assert stream.read(4) == b""
    with pytest.raises(ValueError):
        stream.seek(-1, io.SEEK_SET)
    assert stream.seek(8, io.SEEK_SET) == 8
    assert stream.read(10) == b"89\x00\x00"

    # 2) Non-Android zip member name & ZipInfo attribute guards.
    assert parser_worker._normalize_non_android_zip_name("resources\\app\\bundle.js", platform="windows") == "resources/app/bundle.js"
    assert parser_worker._normalize_non_android_zip_name("a\x00b.js", platform="windows") is None
    assert parser_worker._normalize_non_android_zip_name("C:evil.js", platform="windows") is None
    assert parser_worker._normalize_non_android_zip_name("dir/a:stream.js", platform="windows") is None
    assert parser_worker._normalize_non_android_zip_name(".fxapk-internal/ios_bundle.json", platform="windows") is None
    assert parser_worker._normalize_non_android_zip_name("sub/.fxapk-internal/x.json", platform="windows") is None
    assert parser_worker._normalize_non_android_zip_name("./rel.js", platform="windows") is None
    assert parser_worker._normalize_non_android_zip_name("../escape.js", platform="windows") is None
    assert parser_worker._normalize_non_android_zip_name("app//main.js", platform="windows") is None

    link_info = zipfile.ZipInfo("Payload/Demo.app/link.js")
    link_info.external_attr = (stat.S_IFLNK | 0o777) << 16
    assert parser_worker._normalize_non_android_zip_name(link_info.filename, platform="windows", info=link_info) is None

    fifo_info = zipfile.ZipInfo("Payload/Demo.app/fifo.js")
    fifo_info.external_attr = (stat.S_IFIFO | 0o644) << 16
    assert parser_worker._normalize_non_android_zip_name(fifo_info.filename, platform="windows", info=fifo_info) is None

    reparse_info = zipfile.ZipInfo("Payload/Demo.app/reparse.js")
    reparse_info.external_attr = 0x400
    assert parser_worker._normalize_non_android_zip_name(reparse_info.filename, platform="windows", info=reparse_info) is None

    mismatch_info = zipfile.ZipInfo("Payload/Demo.app/a.js")
    mismatch_info.orig_filename = "Payload/Demo.app/a.js\x00extra"
    assert parser_worker._normalize_non_android_zip_name(mismatch_info.filename, platform="windows", info=mismatch_info) is None
    mismatch_info.orig_filename = "Payload/Demo.app/b.js"
    assert parser_worker._normalize_non_android_zip_name(mismatch_info.filename, platform="windows", info=mismatch_info) is None
    mismatch_info.orig_filename = r"Payload\Demo.app\a.js"
    assert parser_worker._normalize_non_android_zip_name(
        mismatch_info.filename, platform="windows", info=mismatch_info
    ) == "Payload/Demo.app/a.js"

    # 2b) Real ZIP containing literal backslash entry name in central directory resolves cleanly.
    bs_zip = tmp_path / "win_backslash.zip"
    bs_payload = b"export const bsHost = 'win.synthetic.test';"
    with zipfile.ZipFile(bs_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("resources/app/bundle.js", bs_payload)
    raw_bs = bs_zip.read_bytes().replace(b"resources/app/bundle.js", b"resources\\app\\bundle.js")
    bs_zip.write_bytes(raw_bs)
    with zipfile.ZipFile(bs_zip, "r") as zf:
        info_bs, lookup_name = parser_worker._resolve_zip_member_info(
            zf, "resources/app/bundle.js", platform="windows", norm_index_holder=[None]
        )
        assert info_bs is not None
        assert info_bs.orig_filename == "resources\\app\\bundle.js"
        assert lookup_name == info_bs.orig_filename
        with open(bs_zip, "rb") as fh_bs:
            d_bs, r_bs, _ = parser_worker._session_extract_member(
                zf,
                fh_bs,
                [None],
                {"resources/app/bundle.js": len(bs_payload)},
                "resources/app/bundle.js",
                None,
                file_size=len(raw_bs),
                platform="windows",
            )
            assert d_bs == bs_payload and r_bs is None

            # 2c) data_end_off past effective_limit returns read_failure directly without fallback.
            trimmed = parser_worker._TrimmedZipStream(fh_bs, info_bs.header_offset + 35)
            d_oob, r_oob, dec_oob = parser_worker._session_extract_member(
                zf,
                trimmed,
                [None],
                {"resources/app/bundle.js": len(bs_payload)},
                "resources/app/bundle.js",
                None,
                file_size=len(raw_bs),
                platform="windows",
            )
            assert (d_oob, r_oob, dec_oob) == (None, "read_failure", 0)

    # 2d) CD size within limit but local-header size exceeds effective_limit: reject without fallback.
    import struct as _struct
    import zlib as _zlib
    from fxapk.core import apk as _apk_mod

    oob_payload = b"STORED_LOCAL_OOB_" * 4
    oob_name = b"resources/app/oob.js"
    lh_oob = (
        _struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            20,
            0,
            zipfile.ZIP_STORED,
            0,
            0,
            _zlib.crc32(oob_payload) & 0xFFFFFFFF,
            len(oob_payload) + 4096,
            len(oob_payload) + 4096,
            len(oob_name),
            0,
        )
        + oob_name
        + oob_payload
    )
    cd_oob = (
        _struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            20,
            20,
            0,
            zipfile.ZIP_STORED,
            0,
            0,
            _zlib.crc32(oob_payload) & 0xFFFFFFFF,
            len(oob_payload),
            len(oob_payload),
            len(oob_name),
            0,
            0,
            0,
            0,
            0,
            0,
        )
        + oob_name
    )
    eocd_oob = _struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cd_oob), len(lh_oob), 0)
    oob_zip = tmp_path / "lh_oob.zip"
    oob_bytes = lh_oob + cd_oob + eocd_oob
    oob_zip.write_bytes(oob_bytes)

    fallback_called = False

    def _fail_fallback(*_a: object, **_k: object) -> tuple[bytes, str]:
        nonlocal fallback_called
        fallback_called = True
        raise AssertionError("fallback extractor must not be entered when local header size exceeds effective_limit")

    monkeypatch.setattr(_apk_mod, "_bounded_extract_file_based_on_header_info", _fail_fallback)
    with open(oob_zip, "rb") as fh_oob:
        chunks_oob = [hashlib.sha256(oob_bytes).digest()]
        v_oob = parser_worker._ChunkVerifiedBinaryStream(fh_oob, chunks_oob, len(oob_bytes))
        compat_oob = parser_worker._open_zip_compat_stream(v_oob, len(oob_bytes), raw_fd=fh_oob.fileno())
        assert 0 in v_oob.touched_chunks
        with zipfile.ZipFile(compat_oob, "r") as zf_oob:
            d_lhoob, r_lhoob, dec_lhoob = parser_worker._session_extract_member(
                zf_oob,
                compat_oob,
                [None],
                {"resources/app/oob.js": len(oob_payload)},
                "resources/app/oob.js",
                None,
                chunk_hashes=chunks_oob,
                file_size=len(oob_bytes),
                cd_chunks_holder=set(v_oob.touched_chunks),
                platform="windows",
            )
            assert (d_lhoob, r_lhoob, dec_lhoob) == (None, "read_failure", 0)
            assert not fallback_called

    # 2e) Explicit 0xFFFFFFFF local-header sentinel with 0x0001 ZIP64 extra field resolves cleanly.
    z64_payload = b"ZIP64_SENTINEL_PAYLOAD_OK_" * 4
    z64_name = b"resources/app/z64_hdr.js"
    z64_extra = _struct.pack("<HHQQ", 0x0001, 16, len(z64_payload), len(z64_payload))
    lh_z64 = (
        _struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            45,
            0,
            zipfile.ZIP_STORED,
            0,
            0,
            _zlib.crc32(z64_payload) & 0xFFFFFFFF,
            0xFFFFFFFF,
            0xFFFFFFFF,
            len(z64_name),
            len(z64_extra),
        )
        + z64_name
        + z64_extra
        + z64_payload
    )
    cd_z64 = (
        _struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            45,
            45,
            0,
            zipfile.ZIP_STORED,
            0,
            0,
            _zlib.crc32(z64_payload) & 0xFFFFFFFF,
            len(z64_payload),
            len(z64_payload),
            len(z64_name),
            0,
            0,
            0,
            0,
            0,
            0,
        )
        + z64_name
    )
    eocd_z64 = _struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cd_z64), len(lh_z64), 0)
    z64_zip = tmp_path / "lh_z64_sentinel.zip"
    z64_bytes = lh_z64 + cd_z64 + eocd_z64
    z64_zip.write_bytes(z64_bytes)
    with open(z64_zip, "rb") as fh_z64:
        chunks_z64 = [hashlib.sha256(z64_bytes).digest()]
        v_z64 = parser_worker._ChunkVerifiedBinaryStream(fh_z64, chunks_z64, len(z64_bytes))
        compat_z64 = parser_worker._open_zip_compat_stream(v_z64, len(z64_bytes), raw_fd=fh_z64.fileno())
        with zipfile.ZipFile(compat_z64, "r") as zf_z64:
            d_z64, r_z64, dec_z64 = parser_worker._session_extract_member(
                zf_z64,
                compat_z64,
                [None],
                {"resources/app/z64_hdr.js": len(z64_payload)},
                "resources/app/z64_hdr.js",
                None,
                chunk_hashes=chunks_z64,
                file_size=len(z64_bytes),
                cd_chunks_holder=set(v_z64.touched_chunks),
                platform="windows",
            )
            assert d_z64 == z64_payload and r_z64 is None and dec_z64 == len(z64_payload)

    # 2f) Fallback path with Windows literal backslash + ZIP64 0xFFFFFFFF sentinel passes resolved sizes.
    monkeypatch.undo()
    fb_payload = b"ZIP64_FALLBACK_21BYTE"
    assert len(fb_payload) == 21
    fb_name = b"resources\\app\\z64_fb.js"
    fb_extra = _struct.pack("<HHQQ", 0x0001, 16, len(fb_payload), len(fb_payload))
    lh_fb = (
        _struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            45,
            0,
            zipfile.ZIP_STORED,
            0,
            0,
            _zlib.crc32(fb_payload) & 0xFFFFFFFF,
            0xFFFFFFFF,
            0xFFFFFFFF,
            len(fb_name),
            len(fb_extra),
        )
        + fb_name
        + fb_extra
        + fb_payload
    )
    # CD advertises shorter compress_size (10 < 21) so fast-path defers to fallback extractor.
    cd_fb = (
        _struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            45,
            45,
            0,
            zipfile.ZIP_STORED,
            0,
            0,
            _zlib.crc32(fb_payload) & 0xFFFFFFFF,
            10,
            len(fb_payload),
            len(fb_name),
            0,
            0,
            0,
            0,
            0,
            0,
        )
        + fb_name
    )
    eocd_fb = _struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cd_fb), len(lh_fb), 0)
    fb_zip = tmp_path / "lh_z64_fallback.zip"
    fb_bytes = lh_fb + cd_fb + eocd_fb
    fb_zip.write_bytes(fb_bytes)
    with open(fb_zip, "rb") as fh_fb:
        chunks_fb = [hashlib.sha256(fb_bytes).digest()]
        v_fb = parser_worker._ChunkVerifiedBinaryStream(fh_fb, chunks_fb, len(fb_bytes))
        compat_fb = parser_worker._open_zip_compat_stream(v_fb, len(fb_bytes), raw_fd=fh_fb.fileno())
        with zipfile.ZipFile(compat_fb, "r") as zf_fb:
            d_fb, r_fb, dec_fb = parser_worker._session_extract_member(
                zf_fb,
                compat_fb,
                [None],
                {"resources/app/z64_fb.js": len(fb_payload)},
                "resources/app/z64_fb.js",
                None,
                chunk_hashes=chunks_fb,
                file_size=len(fb_bytes),
                cd_chunks_holder=set(v_fb.touched_chunks),
                platform="windows",
            )
            assert d_fb == fb_payload and r_fb is None and dec_fb == len(fb_payload)

    # 3) Casefold collision rejects both entries.
    col_zip = tmp_path / "casefold_collision.zip"
    with zipfile.ZipFile(col_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("resources/app/Config.json", b'{"v":1}')
        zf.writestr("resources/app/config.json", b'{"v":2}')
        zf.writestr("resources/app/unique.json", b'{"v":3}')
    with zipfile.ZipFile(col_zip, "r") as zf:
        holder: list[dict[str, zipfile.ZipInfo | None] | None] = [None]
        assert parser_worker._resolve_zip_member_info(
            zf, "resources/app/Config.json", platform="windows", norm_index_holder=holder
        ) == (None, None)
        assert parser_worker._resolve_zip_member_info(
            zf, "resources/app/config.json", platform="windows", norm_index_holder=holder
        ) == (None, None)
        info_u, name_u = parser_worker._resolve_zip_member_info(
            zf, "resources/app/unique.json", platform="windows", norm_index_holder=holder
        )
        assert info_u is not None and name_u == "resources/app/unique.json"

    # 4) One-shot non-Android _handle_request maps ApkInputChangedError to parser_input_changed.
    sha = hashlib.sha256(col_zip.read_bytes()).hexdigest()
    limits = ParserLimits(
        timeout_sec=15,
        memory_bytes=512 * 1024 * 1024,
        max_output_bytes=32 * 1024 * 1024,
        max_stderr_bytes=1 * 1024 * 1024,
    )

    def _raise_changed(*_args: object, **_kwargs: object) -> tuple[bytes | None, str | None, int]:
        raise ApkInputChangedError("synthetic mid-read tamper")

    monkeypatch.setattr(parser_worker, "_session_extract_member", _raise_changed)
    resp = parser_worker._handle_request(
        {
            "version": parser_worker.IPC_VERSION,
            "operation": "read_file",
            "apk_path": str(col_zip),
            "expected_sha256": sha,
            "file_path": "resources/app/unique.json",
            "declared_sizes": {"resources/app/unique.json": 7},
            "parser_limits": limits.to_dict(),
            "max_bytes": 1024,
            "platform": "windows",
        }
    )
    assert resp["kind"] == "error"
    assert resp["reason"] == "parser_input_changed"

def _readback_member(
    path: Path, platform: str, member: str, size: int, persistent: bool
) -> tuple[bytes | None, str | None, int]:
    import hashlib
    import io

    config = {
        "version": parser_worker.IPC_VERSION, "platform": platform, "apk_path": str(path),
        "expected_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "parser_limits": _limits().to_dict(),
    }
    sizes = {member: size}
    request = {"operation": "read_file", "file_path": member, "max_bytes": 4096}
    if persistent:
        declared = path.with_name("sizes.json")
        declared.write_text(json.dumps(sizes), encoding="utf-8")
        startup = path.with_name("startup.json")
        config.update(declared_sizes_path=str(declared), temp_dir=str(path.parent))
        startup.write_text(json.dumps(config), encoding="utf-8")
        line = json.dumps(dict(request, version=parser_worker.IPC_VERSION, req_id=1)) + "\n"
        output = io.BytesIO()
        assert parser_worker._run_session_worker_loop(str(startup), io.BytesIO(line.encode()), output) == 0
        ready, response = map(json.loads, output.getvalue().splitlines())
        assert ready["kind"] == "ready" and response["req_id"] == 1
        data = (path.parent / response["file_name"]).read_bytes() if response["file_name"] else None
    else:
        response = parser_worker._handle_request({**config, **request, "declared_sizes": sizes})
        data = base64.b64decode(response["data"]) if response["data"] is not None else None
    assert response["kind"] == "read_file"
    return data, response["failure_reason"], response["decode_bytes"]


def _stored_pair_archive(path: Path, prefix: str, victim: bytes, bystander: bytes) -> None:
    import zipfile

    with zipfile.ZipFile(path, "w") as zf:
        for name, payload in ((f"{prefix}/victim.js", victim), (f"{prefix}/bystander.js", bystander)):
            info = zipfile.ZipInfo(name)
            info.compress_type = zipfile.ZIP_STORED
            zf.writestr(info, payload)


@pytest.mark.parametrize("persistent", [False, True])
@pytest.mark.parametrize("platform,prefix", [("ios", "Payload/Demo.app"), ("windows", "resources/app")])
def test_isolated_readback_rejects_same_length_crc_corruption(
    tmp_path: Path, platform: str, prefix: str, persistent: bool
) -> None:
    victim = b"const victimHost = 'victim.synthetic.test'; // " + b"V" * 128
    bystander = b"const bystanderHost = 'bystander.synthetic.test'; // " + b"B" * 128
    archive = tmp_path / "crc.zip"
    _stored_pair_archive(archive, prefix, victim, bystander)
    raw = archive.read_bytes()
    assert raw.count(victim) == 1
    corrupted = victim.replace(b"victim.synthetic", b"attack.synthetic")
    assert len(corrupted) == len(victim) and corrupted != victim
    archive.write_bytes(raw.replace(victim, corrupted))

    data, reason, _ = _readback_member(archive, platform, f"{prefix}/victim.js", len(victim), persistent)
    assert data is None and reason == "read_failure"
    data, reason, _ = _readback_member(archive, platform, f"{prefix}/bystander.js", len(bystander), persistent)
    assert data == bystander and reason is None


@pytest.mark.parametrize("persistent", [False, True])
@pytest.mark.parametrize("platform,prefix", [("ios", "Payload/Demo.app"), ("windows", "resources/app")])
def test_isolated_readback_rejects_local_header_name_mismatch(
    tmp_path: Path, platform: str, prefix: str, persistent: bool
) -> None:
    victim = b"const victimHost = 'victim.synthetic.test'; // " + b"V" * 128
    bystander = b"const bystanderHost = 'bystander.synthetic.test'; // " + b"B" * 128
    archive = tmp_path / "name.zip"
    _stored_pair_archive(archive, prefix, victim, bystander)
    raw = archive.read_bytes()
    original_name = f"{prefix}/victim.js".encode()
    alias = f"{prefix}/vvvvvv.js".encode()
    assert len(alias) == len(original_name) and raw.count(original_name) == 2
    archive.write_bytes(raw.replace(original_name, alias, 1))

    data, reason, _ = _readback_member(archive, platform, f"{prefix}/victim.js", len(victim), persistent)
    assert data is None and reason == "read_failure"
    data, reason, _ = _readback_member(archive, platform, f"{prefix}/bystander.js", len(bystander), persistent)
    assert data == bystander and reason is None


def test_isolated_readback_allows_colon_member_in_ipa_but_not_windows_zip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import plistlib
    import sys
    import zipfile

    assert parser_worker._normalize_non_android_zip_name("Payload/Demo.app/a:b.js", platform="ios") == (
        "Payload/Demo.app/a:b.js"
    )
    assert parser_worker._normalize_non_android_zip_name("C:evil.js", platform="ios") == "C:evil.js"
    assert parser_worker._normalize_non_android_zip_name("Payload/a:b.js", platform="windows") is None
    if sys.platform == "darwin":
        pytest.skip("macOS parser memory enforcement is fail-closed")

    from fxapk.core import ios_loader, windows_loader
    from fxapk.core.models import AnalysisConfig

    body = b"const colonHost = 'colon.synthetic.test'; // " + b"C" * 512
    info_plist = plistlib.dumps(
        {"CFBundleIdentifier": "org.synthetic.colon", "CFBundleExecutable": "Demo"},
        fmt=plistlib.FMT_BINARY,
    )
    ipa = tmp_path / "colon.ipa"
    with zipfile.ZipFile(ipa, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Payload/Demo.app/Info.plist", info_plist)
        zf.writestr("Payload/Demo.app/a:b.js", body)
    monkeypatch.setattr(ios_loader, "MAX_FILES_SNAPSHOT_BYTES", len(info_plist) + 32)
    ios_snap = ios_loader.load_ios_sample(ipa, AnalysisConfig(online=False), "ios_ipa")
    ios_snap.parser_limits = _limits().to_dict()
    try:
        assert "Payload/Demo.app/a:b.js" in ios_snap._file_list
        assert "Payload/Demo.app/a:b.js" not in ios_snap._files
        loaded, reason = ios_snap.read_file_bounded("Payload/Demo.app/a:b.js", 4096)
        assert reason is None and loaded == body
    finally:
        ios_snap.close_read_session()

    win_zip = tmp_path / "colon.zip"
    with zipfile.ZipFile(win_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("resources/app/package.json", b'{"name":"demo"}')
        zf.writestr("resources/app/a:b.js", body)
    monkeypatch.setattr(windows_loader, "MAX_FILES_SNAPSHOT_BYTES", 64)
    win_snap = windows_loader.load_windows_sample(win_zip, AnalysisConfig(online=False), "windows_zip")
    win_snap.parser_limits = _limits().to_dict()
    try:
        assert "resources/app/a:b.js" not in win_snap._file_list
        got, win_reason = win_snap.read_file_bounded("resources/app/a:b.js", 4096)
        assert got is None and win_reason is not None
    finally:
        win_snap.close_read_session()


@pytest.mark.parametrize("persistent", [False, True])
@pytest.mark.parametrize("platform,prefix", [("ios", "Payload/Demo.app"), ("windows", "resources/app")])
@pytest.mark.parametrize("cd_patch", ["encrypted_flag", "method_99"])
def test_isolated_readback_rejects_swapped_local_header_names_when_fast_path_is_skipped(
    tmp_path: Path, platform: str, prefix: str, cd_patch: str, persistent: bool
) -> None:
    import struct
    import zipfile

    alpha = b"const alphaHost = 'alpha.synthetic.test'; // " + b"A" * 128
    bravo = b"const bravoHost = 'bravo.synthetic.test'; // " + b"B" * 128
    assert len(alpha) == len(bravo)
    alpha_name, bravo_name = f"{prefix}/alpha1.js", f"{prefix}/bravo2.js"
    cd_signature = bytes([0x50, 0x4B, 0x01, 0x02])

    def build(archive: Path, swap: bool) -> None:
        with zipfile.ZipFile(archive, "w") as zf:
            for name, payload in ((alpha_name, alpha), (bravo_name, bravo)):
                info = zipfile.ZipInfo(name)
                info.compress_type = zipfile.ZIP_STORED
                zf.writestr(info, payload)
        raw = bytearray(archive.read_bytes())
        if swap:
            a_pos = raw.index(alpha_name.encode())
            b_pos = raw.index(bravo_name.encode())
            raw[a_pos : a_pos + len(alpha_name)] = bravo_name.encode()
            raw[b_pos : b_pos + len(bravo_name)] = alpha_name.encode()
        pos = raw.index(cd_signature)
        while True:
            (cd_name_len,) = struct.unpack_from("<H", raw, pos + 28)
            if bytes(raw[pos + 46 : pos + 46 + cd_name_len]) == alpha_name.encode():
                break
            pos = raw.index(cd_signature, pos + 4)
        if cd_patch == "encrypted_flag":
            (flags,) = struct.unpack_from("<H", raw, pos + 8)
            struct.pack_into("<H", raw, pos + 8, flags | 1)
        else:
            struct.pack_into("<H", raw, pos + 10, 99)
        archive.write_bytes(bytes(raw))

    swapped_dir = tmp_path / "swapped"
    swapped_dir.mkdir()
    swapped = swapped_dir / "swapped.zip"
    build(swapped, swap=True)
    data, reason, _ = _readback_member(swapped, platform, alpha_name, len(alpha), persistent)
    assert data is None and reason == "read_failure"

    control_dir = tmp_path / "control"
    control_dir.mkdir()
    control = control_dir / "control.zip"
    build(control, swap=False)
    data, reason, _ = _readback_member(control, platform, alpha_name, len(alpha), persistent)
    assert data == alpha and reason is None

@pytest.mark.parametrize("persistent", [False, True])
@pytest.mark.parametrize(
    "platform,prefix",
    [("android", "assets"), ("ios", "Payload/Demo.app"), ("windows", "resources/app")],
)
def test_isolated_readback_reads_deflate_member_with_tampered_local_method_at_archive_tail(
    tmp_path: Path, platform: str, prefix: str, persistent: bool
) -> None:
    import struct
    import zipfile

    payload = b"const tailHost = 'tail.synthetic.test'; // " + b"T" * 3900
    name = f"{prefix}/tail.js"
    archive = tmp_path / "tail.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        head_info = zipfile.ZipInfo(f"{prefix}/head.js")
        head_info.compress_type = zipfile.ZIP_STORED
        zf.writestr(head_info, b"var head = 1;")
        tail_info = zipfile.ZipInfo(name)
        tail_info.compress_type = zipfile.ZIP_DEFLATED
        zf.writestr(tail_info, payload)
    with zipfile.ZipFile(archive) as zf_probe:
        tail = zf_probe.getinfo(name)
        header_offset, compress_size = tail.header_offset, tail.compress_size
    raw = bytearray(archive.read_bytes())
    name_len, extra_len = struct.unpack_from("<HH", raw, header_offset + 26)
    data_start = header_offset + 30 + name_len + extra_len
    assert data_start + len(payload) > len(raw)
    assert data_start + compress_size <= len(raw)
    struct.pack_into("<H", raw, header_offset + 8, 0x1234)
    archive.write_bytes(bytes(raw))

    data, reason, _ = _readback_member(archive, platform, name, len(payload), persistent)
    assert data == payload and reason is None


def test_isolated_readback_android_session_matches_one_shot_for_tampered_stored_fallback(tmp_path: Path) -> None:
    import struct
    import zipfile

    payload = b"plain synthetic text that is not a deflate stream; " * 4
    name = "assets/tail.js"
    archive = tmp_path / "fallback.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        head_info = zipfile.ZipInfo("assets/head.js")
        head_info.compress_type = zipfile.ZIP_STORED
        zf.writestr(head_info, b"var head = 1;")
        tail_info = zipfile.ZipInfo(name)
        tail_info.compress_type = zipfile.ZIP_STORED
        zf.writestr(tail_info, payload)
    with zipfile.ZipFile(archive) as zf_probe:
        header_offset = zf_probe.getinfo(name).header_offset
    raw = bytearray(archive.read_bytes())
    struct.pack_into("<H", raw, header_offset + 8, 0x1234)
    struct.pack_into("<I", raw, header_offset + 18, 100)
    struct.pack_into("<I", raw, header_offset + 22, 5000)
    archive.write_bytes(bytes(raw))

    session = _readback_member(archive, "android", name, len(payload), True)
    one_shot = _readback_member(archive, "android", name, len(payload), False)
    assert session[:2] == one_shot[:2]
    assert session[1] is None


@pytest.mark.parametrize("persistent", [False, True])
@pytest.mark.parametrize(
    "platform,prefix",
    [("android", "assets"), ("ios", "Payload/Demo.app"), ("windows", "resources/app")],
)
@pytest.mark.parametrize("patch", ["comp_huge", "comp_huge_dd", "both_huge_dd", "comp_sentinel", "both_sentinel"])
def test_isolated_readback_ignores_overdeclared_local_header_sizes_for_deflate(
    tmp_path: Path, platform: str, prefix: str, patch: str, persistent: bool
) -> None:
    import struct
    import zipfile

    payload = (b"const midHost = 'mid.synthetic.test'; // " + b"M" * 80 + b"\n") * 30
    name = f"{prefix}/mid.js"
    archive = tmp_path / "overdeclared.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{prefix}/head.js", b"var head = 1;")
        zf.writestr(name, payload)
        zf.writestr(f"{prefix}/tail.js", b"var tail = 1;" * 50)
    with zipfile.ZipFile(archive) as zf_probe:
        header_offset = zf_probe.getinfo(name).header_offset
    raw = bytearray(archive.read_bytes())
    huge, sentinel = 0x7FFFFFF0, 0xFFFFFFFF
    (flags,) = struct.unpack_from("<H", raw, header_offset + 6)
    if patch == "comp_huge":
        struct.pack_into("<I", raw, header_offset + 18, huge)
    elif patch == "comp_huge_dd":
        struct.pack_into("<I", raw, header_offset + 18, huge)
        struct.pack_into("<H", raw, header_offset + 6, flags | 0x08)
    elif patch == "both_huge_dd":
        struct.pack_into("<I", raw, header_offset + 18, huge)
        struct.pack_into("<I", raw, header_offset + 22, huge)
        struct.pack_into("<H", raw, header_offset + 6, flags | 0x08)
    elif patch == "comp_sentinel":
        struct.pack_into("<I", raw, header_offset + 18, sentinel)
    else:
        struct.pack_into("<I", raw, header_offset + 18, sentinel)
        struct.pack_into("<I", raw, header_offset + 22, sentinel)
    archive.write_bytes(bytes(raw))

    data, reason, _ = _readback_member(archive, platform, name, len(payload), persistent)
    assert data == payload and reason is None


@pytest.mark.parametrize("platform", ["ios", "windows"])
@pytest.mark.parametrize("persistent", [False, True])
def test_isolated_readback_stored_member_with_overdeclared_local_header_sizes(
    tmp_path: Path, platform: str, persistent: bool
) -> None:
    archive, name, payload = _stored_overdeclared_archive(tmp_path, platform)
    data, reason, _ = _readback_member(archive, platform, name, len(payload), persistent)
    assert data is None and reason == "read_failure"


def test_isolated_readback_stored_member_with_overdeclared_local_header_sizes_android(tmp_path: Path) -> None:
    archive, name, payload = _stored_overdeclared_archive(tmp_path, "android")
    session = _readback_member(archive, "android", name, len(payload), True)
    one_shot = _readback_member(archive, "android", name, len(payload), False)
    assert session[:2] == one_shot[:2]


def _stored_overdeclared_archive(tmp_path: Path, platform: str) -> tuple[Path, str, bytes]:
    import struct
    import zipfile

    prefix = {"android": "assets", "ios": "Payload/Demo.app", "windows": "resources/app"}[platform]
    payload = (b"const midHost = 'mid.synthetic.test'; // " + b"M" * 80 + b"\n") * 30
    name = f"{prefix}/mid.js"
    archive = tmp_path / "stored_overdeclared.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{prefix}/head.js", b"var head = 1;")
        info = zipfile.ZipInfo(name)
        info.compress_type = zipfile.ZIP_STORED
        zf.writestr(info, payload)
        zf.writestr(f"{prefix}/tail.js", b"var tail = 1;" * 50)
    with zipfile.ZipFile(archive) as zf_probe:
        header_offset = zf_probe.getinfo(name).header_offset
    raw = bytearray(archive.read_bytes())
    struct.pack_into("<I", raw, header_offset + 18, 0x7FFFFFF0)
    struct.pack_into("<I", raw, header_offset + 22, 0x7FFFFFF0)
    archive.write_bytes(bytes(raw))
    return archive, name, payload


def test_a42_review_session_checks_sample_identity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import hashlib
    import io
    import zipfile
    from types import SimpleNamespace
    from unittest.mock import Mock

    archive = tmp_path / "sample.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("app.js", b"data")
    sizes = tmp_path / "sizes.json"
    sizes.write_text(json.dumps({"app.js": 4}), encoding="utf-8")
    startup = tmp_path / "startup.json"
    startup.write_text(json.dumps({
        "version": parser_worker.IPC_VERSION, "platform": "windows", "apk_path": str(archive),
        "expected_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        "parser_limits": _limits().to_dict(),
        "declared_sizes_path": str(sizes), "temp_dir": str(tmp_path),
    }), encoding="utf-8")

    def run() -> list[dict[str, Any]]:
        output = io.BytesIO()
        parser_worker._run_session_worker_loop(str(startup), io.BytesIO(b""), output)
        return [json.loads(line) for line in output.getvalue().splitlines()]

    control = run()
    assert control[0]["kind"] == "ready"

    st = archive.stat()
    changed = SimpleNamespace(
        st_mode=st.st_mode, st_size=st.st_size, st_mtime_ns=st.st_mtime_ns,
        st_dev=st.st_dev + 1, st_ino=0,
    )
    from fxapk.core import bounded_io

    with monkeypatch.context() as ctx:
        ctx.setattr(parser_worker.os, "lstat", Mock(return_value=changed))
        ctx.setattr(bounded_io, "has_unsafe_link_in_chain", Mock(return_value=False))
        lines = run()
    assert len(lines) == 1
    assert lines[0]["kind"] == "error" and lines[0]["reason"] == "parser_input_changed"

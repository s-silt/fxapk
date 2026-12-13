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

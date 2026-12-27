from __future__ import annotations

import hashlib
import io
import json
import pickle
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from typer.testing import CliRunner

from fxapk.core import apk as apk_module, parallel, parser_worker
from fxapk.core.models import (
    AnalysisConfig,
    AnalyzerResult,
    CertInfo,
    Component,
    ComponentSet,
)
from fxapk.core.observations import DexStringRecord
from fxapk.core.parser_limits import ParserLimits
from fxapk.core.proctree import OwnedRun, run_owned
from fxapk.core.snapshot import SnapshotContext


def _limits() -> ParserLimits:
    return ParserLimits(timeout_sec=90, memory_bytes=2 * 1024**3)


def _set_limits(monkeypatch: pytest.MonkeyPatch) -> ParserLimits:
    monkeypatch.setenv("FXAPK_PARSER_TIMEOUT_SEC", "90")
    monkeypatch.setenv("FXAPK_PARSER_MEMORY_MB", "2048")
    monkeypatch.delenv("FXAPK_PARSER_OUTPUT_MB", raising=False)
    return _limits()


def test_unconfigured_loader_is_explicitly_not_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "FXAPK_PARSER_TIMEOUT_SEC",
        "FXAPK_PARSER_MEMORY_MB",
        "FXAPK_PARSER_OUTPUT_MB",
    ):
        monkeypatch.delenv(name, raising=False)
    context = SimpleNamespace(parser_execution={})
    monkeypatch.setattr(apk_module, "_load_apk_inprocess", lambda *_a, **_kw: context)

    result = apk_module.load_apk("synthetic.apk", AnalysisConfig(online=False))

    assert result is context
    assert result.parser_execution["status"] == "not_enforced"
    assert result.parser_execution["parser_isolation"] == "not_enforced"


def test_invalid_public_loader_configuration_does_not_fall_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FXAPK_PARSER_TIMEOUT_SEC", "10")
    monkeypatch.delenv("FXAPK_PARSER_MEMORY_MB", raising=False)
    monkeypatch.setattr(
        apk_module,
        "_load_apk_inprocess",
        lambda *_a, **_kw: pytest.fail("invalid policy fell back to in-process parsing"),
    )

    with pytest.raises(apk_module.ApkParseError) as raised:
        apk_module.load_apk("synthetic.apk", AnalysisConfig(online=False))

    assert raised.value.parser_receipt["reason"] == "parser_configuration_invalid"


def test_ipc_parser_rejects_nonfinite_and_duplicate_json_fields() -> None:
    with pytest.raises(ValueError, match="non-finite"):
        parser_worker._loads('{"value":NaN}')
    with pytest.raises(ValueError, match="duplicate"):
        parser_worker._loads('{"value":1,"value":2}')


def test_worker_reports_memory_exhaustion_only_for_memoryerror(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class CapturedStdout:
        buffer = io.BytesIO()

    monkeypatch.setattr(parser_worker, "_read_request", lambda _path: {})

    def raise_memory_error(_request):
        raise MemoryError

    monkeypatch.setattr(parser_worker, "_handle_request", raise_memory_error)
    monkeypatch.setattr(parser_worker.sys, "stdout", CapturedStdout())

    assert parser_worker.main(["request.json"]) == 0
    response = parser_worker._loads(CapturedStdout.buffer.getvalue())
    assert response["reason"] == "parser_memory_limit"


def _make_apk(path: Path, **members: bytes) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            "AndroidManifest.xml",
            b'<?xml version="1.0"?><manifest package="com.test.synthetic"/>',
        )
        for name, data in members.items():
            archive.writestr(name, data)


def _snapshot(
    path: Path,
    limits: ParserLimits,
    *,
    digest: str | None = None,
    declared_sizes: dict[str, int] | None = None,
) -> SnapshotContext:
    return SnapshotContext(
        package_name="com.test.synthetic",
        manifest_xml="",
        platform="android",
        config=AnalysisConfig(online=False),
        apk_path=str(path),
        extra_dex_paths=[],
        jadx_cache_root=None,
        jadx_baseline_index=None,
        permissions=[],
        components=ComponentSet(),
        dex_strings=(),
        file_list=[],
        native_libs=[],
        certificates=[],
        files={},
        sample_sha256=digest or hashlib.sha256(path.read_bytes()).hexdigest(),
        parser_limits=limits.to_dict(),
        parser_execution={"status": "completed_under_limits"},
        declared_sizes=declared_sizes if declared_sizes is not None else {},
        hiddenapi_relaxation={},
    )


def test_snapshot_json_roundtrip_preserves_occurrence_and_context_ledgers() -> None:
    limits = _limits()
    component = Component("com.test.Main", True, "activity")
    certificate = CertInfo("subject", "issuer", "a" * 64, "before", "after", True, ["v2"])
    record = DexStringRecord(
        "https://example.test/api",
        provenance={"sample_sha256": "b" * 64, "source_kind": "main"},
        locator={"member_path": "classes.dex", "string_index": 9},
    )
    snapshot = SnapshotContext(
        package_name="com.test.synthetic",
        manifest_xml="<manifest/>",
        platform="android",
        config=AnalysisConfig(online=False, formats=["json"]),
        apk_path="synthetic.apk",
        extra_dex_paths=["extra.dex"],
        jadx_cache_root=None,
        jadx_baseline_index=None,
        permissions=["android.permission.INTERNET"],
        components=ComponentSet(activities=[component]),
        dex_strings=(record.value,),
        records=(record,),
        file_list=["assets/config.json"],
        native_libs=["lib/arm64-v8a/libsample.so"],
        certificates=[certificate],
        files={"assets/config.json": b'{"ok":true}'},
        read_failures={"assets/missing.txt": "parser_timeout"},
        main_dex_report={"requested": 1, "loaded": 0, "failed": 1},
        extra_dex_report={"requested": 1, "loaded": 1, "failed": 0},
        dex_decode_report={"truncated": True},
        parser_limits=limits.to_dict(),
        parser_execution={"status": "completed_under_limits"},
        declared_sizes={},
        hiddenapi_relaxation={},
    )

    decoded = parser_worker.snapshot_from_dict(parser_worker.snapshot_to_dict(snapshot))

    assert list(decoded.dex_string_records()) == [record]
    assert decoded.components() == ComponentSet(activities=[component])
    assert decoded.certificates() == [certificate]
    assert decoded.read_file("assets/config.json") == b'{"ok":true}'
    assert decoded.file_read_ledger.failure_for("assets/missing.txt") == "parser_timeout"
    assert decoded.parser_limits == limits.to_dict()
    assert decoded.parser_execution == {"status": "completed_under_limits"}
    assert decoded.main_dex_report == {"requested": 1, "loaded": 0, "failed": 1}
    assert decoded.extra_dex_report == {"requested": 1, "loaded": 1, "failed": 0}
    assert decoded.dex_decode_report == {"truncated": True}
    assert decoded.declared_sizes == {}
    assert decoded.hiddenapi_relaxation == {}


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS parser memory enforcement is fail-closed",
)
def test_configured_loader_uses_real_child_and_parses_local_synthetic_apk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_limits(monkeypatch)
    apk_path = tmp_path / "synthetic.apk"
    _make_apk(apk_path, **{"assets/settings.json": b'{"mode":"offline"}'})

    def forbid_in_process(*_args, **_kwargs):
        pytest.fail("configured parser must not use the parent loader")

    monkeypatch.setattr(apk_module, "_load_apk_inprocess", forbid_in_process)
    context = apk_module.load_apk(str(apk_path), AnalysisConfig(online=False))

    assert isinstance(context, SnapshotContext)
    assert context.parser_execution["status"] == "completed_under_limits"
    assert context.parser_execution["parser_isolation"] == "enforced"
    assert context.parser_execution["memory_limit_enforced"] is True
    assert context.parser_limits == _limits().to_dict()
    assert context.hiddenapi_relaxation == {"applied": False, "unknown_flags": []}
    assert context.declared_size("assets/settings.json") == len(b'{"mode":"offline"}')
    assert context.read_file("assets/settings.json") == b'{"mode":"offline"}'


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS parser memory enforcement is fail-closed",
)
def test_isolated_loader_ships_large_string_pool_within_output_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.fixtures.dex_query.dexgen import build_dex

    _set_limits(monkeypatch)
    monkeypatch.setenv("FXAPK_PARSER_OUTPUT_MB", "4")
    pool = tuple(f"https://api{i % 97}.example.test/v1/resource/path{i:06d}" for i in range(30_000))
    apk_path = tmp_path / "synthetic.apk"
    _make_apk(apk_path, **{"classes.dex": build_dex((), extra_strings=pool).data})
    monkeypatch.setattr(apk_module, "_load_apk_inprocess", lambda *_a, **_kw: pytest.fail("must parse in child"))

    context = apk_module.load_apk(str(apk_path), AnalysisConfig(online=False))

    records = list(context.dex_string_records())
    assert context.parser_execution["status"] == "completed_under_limits"
    assert {r.value for r in records} >= set(pool)
    assert len({id(r.provenance) for r in records}) == len(records)
    assert {r.provenance["member_path"] for r in records} == {"classes.dex"}
    assert all(r.locator["offset_unit"] == "dex-bytes" and r.locator["byte_offset"] > 0 for r in records)
    legacy_wire = sum(
        len(json.dumps({"value": r.value, "provenance": r.provenance, "locator": r.locator}, ensure_ascii=False)) + 1
        for r in records
    )
    assert legacy_wire > 4 * 1024 * 1024


@pytest.mark.parametrize(
    "records",
    [
        [],
        {"rows": []},
        {"provenances": [], "rows": [], "extra": 1},
        {"provenances": [1], "rows": []},
        {"provenances": [{}], "rows": [["v", 1, 0]]},
        {"provenances": [{}, {}], "rows": [["v", True, 0]]},
        {"provenances": [{}], "rows": [["v", 0, -1]]},
        {"provenances": [{}], "rows": [["v", 0, "0"]]},
        {"provenances": [{}], "rows": [["v", 0]]},
        {"provenances": [{}], "rows": [[1, 0, 0]]},
    ],
)
def test_snapshot_receiver_rejects_malformed_compact_records(records: object, tmp_path: Path) -> None:
    _make_apk(tmp_path / "synthetic.apk")
    payload = parser_worker.snapshot_to_dict(_snapshot(tmp_path / "synthetic.apk", _limits()))
    parser_worker.snapshot_from_dict(json.loads(json.dumps(payload)))
    payload["records"] = records
    with pytest.raises(ValueError, match=r"^parser_invalid_response:record"):
        parser_worker.snapshot_from_dict(payload)


def test_compact_records_round_trip_shorthand_and_custom_locators() -> None:
    shared = {"source_kind": "main", "member_path": "classes.dex"}
    other = {"source_kind": "extra", "member_path": "classes2.dex"}
    originals = [
        DexStringRecord("a", shared, {"byte_offset": 112, "offset_unit": "dex-bytes"}),
        DexStringRecord("b", dict(shared), {"byte_offset": 0, "offset_unit": "dex-bytes"}),
        DexStringRecord("c", other, {"class_descriptor": "Lx;", "code_offset": 3, "offset_unit": "dex-code-units"}),
        DexStringRecord("d", other, {}),
        DexStringRecord("e", other, {"byte_offset": 5}),
        DexStringRecord("f", other, {"byte_offset": 7, "offset_unit": "dex-code-units"}),
    ]
    wire = parser_worker._records_to_wire(originals)  # pyright: ignore[reportPrivateUsage]
    assert wire["provenances"] == [shared, other]
    assert [row[1:] for row in wire["rows"]] == [
        [0, 112], [0, 0], [1, originals[2].locator], [1, {}], [1, originals[4].locator], [1, originals[5].locator],
    ]
    restored = parser_worker._records_from_wire(json.loads(json.dumps(wire)))  # pyright: ignore[reportPrivateUsage]
    assert restored == originals


@pytest.mark.parametrize(
    ("run", "expected"),
    [
        (
            OwnedRun(None, "", "", True, True, True, False, ("timeout",)),
            "parser_timeout",
        ),
        (
            OwnedRun(None, "", "", False, True, True, False, ("output_limit",)),
            "parser_output_limit",
        ),
        (
            OwnedRun(
                None, "", "", False, False, True, False, ("memory_limit_unavailable",)
            ),
            "parser_memory_limit_unavailable",
        ),
        (
            OwnedRun(
                -9, "", "", False, True, True, False, (), memory_limit_enforced=True
            ),
            "parser_worker_failed",
        ),
        (
            OwnedRun(
                0, "not-json", "", False, True, True, False, (),
                memory_limit_enforced=True,
            ),
            "parser_invalid_response",
        ),
    ],
)
def test_configured_loader_errors_never_fall_back(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    run: OwnedRun,
    expected: str,
) -> None:
    _set_limits(monkeypatch)
    apk_path = tmp_path / "synthetic.apk"
    _make_apk(apk_path)
    monkeypatch.setattr("fxapk.core.proctree.run_owned", lambda *_a, **_kw: run)
    monkeypatch.setattr(
        apk_module,
        "_load_apk_inprocess",
        lambda *_a, **_kw: pytest.fail("configured failure fell back in process"),
    )

    with pytest.raises(apk_module.ApkParseError) as raised:
        apk_module.load_apk(str(apk_path), AnalysisConfig(online=False))

    assert raised.value.parser_receipt is not None
    assert raised.value.parser_receipt["reason"] == expected
    if expected == "parser_memory_limit_unavailable":
        assert raised.value.parser_receipt["parser_isolation"] == "not_enforced"


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS parser memory enforcement is fail-closed",
)
def test_isolated_late_read_uses_child_policy_and_rejects_changed_input(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    limits = _limits()
    apk_path = tmp_path / "binary.apk"
    contents = b"\x7fELFsynthetic"
    _make_apk(apk_path, **{"lib/arm64-v8a/libsample.so": contents})
    declared_size = len(contents)
    context = _snapshot(
        apk_path,
        limits,
        declared_sizes={"lib/arm64-v8a/libsample.so": declared_size},
    )
    worker_copy = pickle.loads(pickle.dumps(context))
    assert worker_copy.declared_size("lib/arm64-v8a/libsample.so") == declared_size
    monkeypatch.setattr(
        "fxapk.core.snapshot.zipfile.ZipFile",
        lambda *_a, **_kw: pytest.fail(
            "isolated declared-size lookup reopened the ZIP in parent"
        ),
    )
    monkeypatch.setattr(
        context,
        "_ensure_worker_apk",
        lambda: pytest.fail("isolated lazy read reopened Androguard in parent"),
    )

    assert context.declared_size("lib/arm64-v8a/libsample.so") == declared_size
    assert context.read_file("lib/arm64-v8a/libsample.so") == contents

    changed = _snapshot(apk_path, limits)
    old_digest = changed.sample_sha256
    apk_path.write_bytes(b"changed APK input")
    assert hashlib.sha256(apk_path.read_bytes()).hexdigest() != old_digest
    assert changed.read_file("lib/arm64-v8a/libsample.so") is None
    assert changed.file_read_ledger.failure_for("lib/arm64-v8a/libsample.so") == (
        "parser_input_changed"
    )


def test_child_hiddenapi_snapshot_keeps_empty_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.conftest import FakeContext

    apk_path = tmp_path / "hiddenapi.apk"
    apk_path.write_bytes(b"synthetic APK input")
    digest = hashlib.sha256(apk_path.read_bytes()).hexdigest()
    context = FakeContext(apk_path=str(apk_path))
    context.sample_sha256 = digest
    context.hiddenapi_flags_baseline = 37
    context._declared_sizes = {}
    seen: list[int | None] = []
    monkeypatch.setattr(apk_module, "_load_apk_inprocess", lambda *_a, **_kw: context)
    monkeypatch.setattr(
        apk_module,
        "hiddenapi_relax_report",
        lambda since=None: seen.append(since) or {},
    )
    response = parser_worker._handle_request({
        "version": parser_worker.IPC_VERSION,
        "operation": "load",
        "path": str(apk_path),
        "config": {
            "online": False,
            "out_dir": "out",
            "formats": ["html", "json"],
            "mode": "passive",
            "enrich_max_targets": 32,
            "enrich_static_ip_max_targets": 16,
            "enrichment_dry_run": False,
            "web_supplement": None,
            "web_supplement_request": None,
            "flutter": "auto",
            "flutter_toolchain": None,
            "flutter_timeout": 300,
            "hermes": "auto",
            "hermes_timeout": 30,
            "deep_enrich": None,
            "enrich_profile": "all",
        },
        "extra_dex": [],
        "jadx_cache_root": None,
        "jadx_baseline_index": None,
        "parser_limits": _limits().to_dict(),
    })
    decoded = parser_worker.snapshot_from_dict(response["snapshot"])

    assert seen == [37]
    assert decoded.hiddenapi_relaxation == {}


def test_load_drops_parser_after_digest_recheck_before_snapshot_encoding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import gc
    import weakref
    from dataclasses import asdict

    from fxapk.core import integrity
    from tests.conftest import FakeContext

    path = tmp_path / "inert.apk"
    _make_apk(path, **{"assets/a.txt": b"ok"})
    digest = integrity.sha256_file(str(path))
    live = weakref.WeakSet()
    checks = []
    encode = parser_worker.snapshot_to_dict

    def load(*_args, **_kwargs):
        ctx = FakeContext(apk_path=str(path), files={"assets/a.txt": b"ok"})
        ctx.sample_sha256 = digest
        ctx._declared_sizes = {"assets/a.txt": 2}
        live.add(ctx)
        return ctx

    def fingerprint(_path):
        checks.append(len(live))
        return digest

    def project(snapshot):
        if live:
            gc.collect()
        assert not live
        return encode(snapshot)

    monkeypatch.setattr(apk_module, "_load_apk_inprocess", load)
    monkeypatch.setattr(integrity, "sha256_file", fingerprint)
    monkeypatch.setattr(parser_worker, "snapshot_to_dict", project)
    response = parser_worker._handle_request({
        "operation": "load", "path": str(path), "extra_dex": [],
        "config": asdict(AnalysisConfig(online=False)), "parser_limits": _limits().to_dict(),
    })
    assert checks == [0, 1]
    decoded = parser_worker.snapshot_from_dict(response["snapshot"])
    assert decoded.sample_sha256 == digest
    assert decoded.read_file("assets/a.txt") == b"ok"


def test_initial_parser_load_rejects_input_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.conftest import FakeContext

    apk_path = tmp_path / "mutating.apk"
    apk_path.write_bytes(b"original APK input")
    digest = hashlib.sha256(apk_path.read_bytes()).hexdigest()
    context = FakeContext(apk_path=str(apk_path))
    context.sample_sha256 = digest
    context.hiddenapi_flags_baseline = 0
    context._declared_sizes = {}

    def mutate_during_load(*_args, **_kwargs):
        apk_path.write_bytes(b"changed APK input")
        return context

    monkeypatch.setattr(apk_module, "_load_apk_inprocess", mutate_during_load)
    monkeypatch.setattr(apk_module, "hiddenapi_relax_report", lambda *_a: {})
    response = parser_worker._handle_request({
        "version": parser_worker.IPC_VERSION,
        "operation": "load",
        "path": str(apk_path),
        "config": {
            "online": False,
            "out_dir": "out",
            "formats": ["html", "json"],
            "mode": "passive",
            "enrich_max_targets": 32,
            "enrich_static_ip_max_targets": 16,
            "enrichment_dry_run": False,
            "web_supplement": None,
            "web_supplement_request": None,
            "flutter": "auto",
            "flutter_toolchain": None,
            "flutter_timeout": 300,
            "hermes": "auto",
            "hermes_timeout": 30,
            "deep_enrich": None,
            "enrich_profile": "all",
        },
        "extra_dex": [],
        "jadx_cache_root": None,
        "jadx_baseline_index": None,
        "parser_limits": _limits().to_dict(),
    })

    assert response["kind"] == "error"
    assert response["reason"] == "parser_input_changed"


@pytest.mark.parametrize(
    ("run", "expected_fields", "expected_tree_codes"),
    [
        (
            OwnedRun(3, "fixture-private-output", "fixture-private-error", False, True,
                     True, False, (), memory_limit_enforced=True),
            "returncode=3 ownership_complete=True termination_complete=True forced_tree_kill=False",
            "none",
        ),
        (
            OwnedRun(0, "", "fixture-private-error", False, False, False, True,
                     ("tree_state_unverified", "fixture-private-code"), memory_limit_enforced=True),
            "returncode=0 ownership_complete=False termination_complete=False forced_tree_kill=True",
            "tree_state_unverified",
        ),
        (
            OwnedRun(0, "fixture-private-output", "fixture-private-error", False, True,
                     False, False, ("survivors_after_kill",), memory_limit_enforced=True),
            "returncode=0 ownership_complete=True termination_complete=False forced_tree_kill=False",
            "survivors_after_kill",
        ),
        (
            OwnedRun(0, "fixture-private-output", "fixture-private-error", False, True,
                     False, False, ("survivors_after_kill", "process_exit_unverified",
                                    "survivors_after_kill", "fixture-private-code"),
                     memory_limit_enforced=True),
            "returncode=0 ownership_complete=True termination_complete=False forced_tree_kill=False",
            "process_exit_unverified,survivors_after_kill",
        ),
    ],
)
def test_lazy_read_generic_failure_logs_only_safe_runner_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
    run: OwnedRun, expected_fields: str, expected_tree_codes: str,
) -> None:
    apk_path = tmp_path / "fixture-private-path.apk"
    _make_apk(apk_path, **{"assets/fixture-private-member.bin": b"benign"})
    snapshot = _snapshot(apk_path, _limits())
    monkeypatch.setattr("fxapk.core.proctree.run_owned", lambda *_a, **_kw: run)

    member = "assets/fixture-private-member.bin"
    assert snapshot.read_file(member) is None
    assert snapshot.file_read_ledger.failure_for(member) == "parser_worker_failed"
    messages = [
        record.getMessage()
        for record in caplog.records
        if record.name == "fxapk.core.parser_worker"
    ]
    assert len(messages) == 1
    assert "phase=owned_run" in messages[0]
    assert expected_fields in messages[0]
    assert messages[0].endswith(f"tree_reason_codes={expected_tree_codes}")
    assert "fixture-private" not in messages[0]


@pytest.mark.parametrize(("member", "source"), [
    ("assets/fixture.txt", "resource"), ("lib/arm64/libfixture.so", "native"),
])
@pytest.mark.parametrize("timed_out_first", [True, False])
def test_lazy_parser_timeout_does_not_prove_all_analyzers_missed_content(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, member: str, source: str, timed_out_first: bool,
) -> None:
    from fxapk.core import pipeline, visibility

    apk = tmp_path / "synthetic.apk"
    _make_apk(apk, **{member: b"fixture"})
    snapshot = _snapshot(apk, _limits(), declared_sizes={member: 7})

    def run_fixture(argv, **_kwargs):
        request = json.loads(Path(argv[-1]).read_text(encoding="utf-8"))
        assert request["expected_sha256"] == hashlib.sha256(apk.read_bytes()).hexdigest()
        assert request["file_path"] == member
        if request["max_bytes"] is None:
            return OwnedRun(None, "", "", True, True, True, False, ("timeout",))
        # Exercise the real digest-bound read for the other analyzer's bounded scope.
        output = json.dumps(parser_worker._handle_request(request))
        return OwnedRun(0, output, "", False, True, True, False, (), memory_limit_enforced=True)

    monkeypatch.setattr("fxapk.core.proctree.run_owned", run_fixture)
    meta = {}
    for name in (("ordinary", "bounded") if timed_out_first else ("bounded", "ordinary")):
        snapshot.file_read_ledger.begin_scope()
        if name == "ordinary":
            assert snapshot.read_file(member) is None
        else:
            assert snapshot.read_file_bounded(member, 16) == (b"fixture", None)
        pipeline._merge_file_read_gaps(meta, snapshot.file_read_ledger.end_scope(name))

    assert meta["file_read_visibility"] == [{"path": member, "source": "ordinary", "reason": "parser_timeout"}]
    result = visibility.assess({"meta": meta})
    assert result["sources"][source]["visibility"] == visibility.VIS_PARTIAL
    assert "static_endpoint_exhaustive" in result["blocked_claims"]
    assert "内容未进入本次分析" not in str(result)


def test_worker_failures_stay_bound_to_the_right_file_in_reversed_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from fxapk.core import pipeline

    first, second = "assets/first.bin", "assets/second.bin"
    apk_path = tmp_path / "synthetic.apk"
    _make_apk(apk_path, **{first: b"one", second: b"two"})
    serial_context = _snapshot(apk_path, _limits())
    worker_context = pickle.loads(pickle.dumps(serial_context))
    runs = {
        first: OwnedRun(3, "", "", False, True, True, False, (), memory_limit_enforced=True),
        second: OwnedRun(0, "", "", False, False, False, True, (), memory_limit_enforced=True),
    }

    def run_owned_fixture(argv, **_kwargs):
        import json

        request = json.loads(Path(argv[-1]).read_text(encoding="utf-8"))
        return runs[request["file_path"]]

    class Reader:
        name = "synthetic_reader"

        def __init__(self, order: tuple[str, str]) -> None:
            self.order = order

        def analyze(self, ctx):
            for member in self.order:
                assert ctx.read_file(member) is None
            return AnalyzerResult(self.name)

    monkeypatch.setattr("fxapk.core.proctree.run_owned", run_owned_fixture)
    serial = parallel._analyze_serial(serial_context, [(Reader.name, Reader((first, second)))])
    monkeypatch.setitem(parallel._WORKER_STATE, "snapshot", worker_context)
    monkeypatch.setitem(parallel._WORKER_STATE, "analyzers", {Reader.name: Reader((second, first))})
    worker = parallel._worker_analyze(Reader.name)
    assert serial == [worker]
    result = worker[1]
    assert result is not None
    meta: dict = {}
    pipeline._merge_file_read_gaps(meta, result.input_gaps)
    assert meta["file_read_visibility"] == [
        {"path": first, "source": Reader.name, "reason": "parser_worker_failed",
         "diagnostic": "worker_nonzero_exit"},
        {"path": second, "source": Reader.name, "reason": "parser_worker_failed",
         "diagnostic": "worker_tree_unverified"},
    ]


def test_parser_read_rejects_data_with_failure_and_changed_policy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    limits = _limits()
    base_response = {
        "version": parser_worker.IPC_VERSION,
        "kind": "read_file",
        "data": "Ynl0ZXM=",
        "failure_reason": "parser_worker_failed",
        "parser_limits": limits.to_dict(),
    }
    monkeypatch.setattr(parser_worker, "_run_operation", lambda *_a, **_kw: dict(base_response))

    data, reason, diagnostic = parser_worker.run_parser_read(
        apk_path="synthetic.apk",
        expected_sha256="a" * 64,
        file_path="assets/sample.bin",
        limits=limits,
        declared_sizes={},
    )

    assert data is None
    assert reason == "parser_invalid_response"
    assert diagnostic is None

    changed_policy = dict(base_response)
    changed_policy["failure_reason"] = None
    changed_policy["parser_limits"] = ParserLimits(
        timeout_sec=91, memory_bytes=limits.memory_bytes
    ).to_dict()
    monkeypatch.setattr(
        parser_worker, "_run_operation", lambda *_a, **_kw: dict(changed_policy)
    )

    data, reason, diagnostic = parser_worker.run_parser_read(
        apk_path="synthetic.apk",
        expected_sha256="a" * 64,
        file_path="assets/sample.bin",
        limits=limits,
        declared_sizes={},
    )

    assert data is None
    assert reason == "parser_invalid_response"
    assert diagnostic is None


def test_parser_load_rejects_snapshot_with_changed_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    apk_path = tmp_path / "policy.apk"
    apk_path.write_bytes(b"synthetic APK input")
    limits = _limits()
    snapshot = _snapshot(apk_path, limits)
    payload = parser_worker.snapshot_to_dict(snapshot)
    payload["parser_limits"] = ParserLimits(
        timeout_sec=91, memory_bytes=limits.memory_bytes
    ).to_dict()
    monkeypatch.setattr(
        parser_worker,
        "_run_operation",
        lambda *_a, **_kw: {
            "version": parser_worker.IPC_VERSION,
            "kind": "snapshot",
            "snapshot": payload,
            "_run_receipt": {
                "ownership_complete": True,
                "termination_complete": True,
                "forced_tree_kill": False,
                "memory_limit_enforced": True,
            },
        },
    )

    with pytest.raises(parser_worker.ParserBridgeError) as raised:
        parser_worker.run_parser_load(
            str(apk_path),
            AnalysisConfig(online=False),
            None,
            None,
            None,
            limits,
        )

    assert raised.value.receipt["reason"] == "parser_invalid_response"


@pytest.mark.parametrize("flag", [None, "output_drain_unverified", "output_read_failed"])
def test_clean_exit_with_unverified_output_is_never_a_successful_parse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, flag: str | None,
) -> None:
    apk_path = tmp_path / "synthetic.apk"
    _make_apk(apk_path, **{"assets/sample.bin": b"bytes"})
    limits = _limits()
    responses = {
        "load": {
            "version": parser_worker.IPC_VERSION,
            "kind": "snapshot",
            "snapshot": parser_worker.snapshot_to_dict(_snapshot(apk_path, limits)),
        },
        "read_file": {
            "version": parser_worker.IPC_VERSION,
            "kind": "read_file",
            "data": "Ynl0ZXM=",
            "failure_reason": None,
            "parser_limits": limits.to_dict(),
        },
    }

    def run_owned_fixture(argv, **_kwargs):
        request = json.loads(Path(argv[-1]).read_text(encoding="utf-8"))
        return OwnedRun(
            0, json.dumps(responses[request["operation"]]), "", False, True, True, False,
            (flag,) if flag else (), memory_limit_enforced=True,
        )

    monkeypatch.setattr("fxapk.core.proctree.run_owned", run_owned_fixture)

    def load() -> SnapshotContext:
        return parser_worker.run_parser_load(
            str(apk_path), AnalysisConfig(online=False), None, None, None, limits,
        )

    read = parser_worker.run_parser_read(
        apk_path=str(apk_path),
        expected_sha256="a" * 64,
        file_path="assets/sample.bin",
        limits=limits,
        declared_sizes={},
    )
    if flag is None:
        assert load().parser_execution["status"] == "completed_under_limits"
        assert read == (b"bytes", None, None)
        return
    with pytest.raises(parser_worker.ParserBridgeError) as raised:
        load()
    receipt = raised.value.receipt
    assert receipt["status"] == "failed"
    assert receipt["reason"] == "parser_invalid_response"
    assert receipt["blocked_claims"] == ["parser_derived_observations"]
    assert receipt["ownership_complete"] is True
    assert receipt["termination_complete"] is True
    assert receipt["forced_tree_kill"] is False
    assert read == (None, "parser_invalid_response", None)


def test_parser_execution_flows_through_pipeline_contract_and_digest() -> None:
    from fxapk.core import meta_contract, pipeline
    from fxapk.report.digest import build_digest

    receipt = {"status": "completed_under_limits", "policy": {"memory_bytes": 1}}
    state = pipeline._PipelineState(
        ctx=SimpleNamespace(parser_execution=receipt),
        config=AnalysisConfig(online=False),
        platform="android",
        capabilities=set(),
    )
    pipeline._stage_degradation_flags(state)
    contract = meta_contract.META_KEY_REGISTRY["parser_execution"]
    digest = build_digest({"meta": state.meta, "leads": []})

    assert state.meta["parser_execution"] == receipt
    assert meta_contract.PIPELINE_OWNER in contract.owners
    assert contract.category == "coverage"
    assert digest["parser_execution"] == receipt


def test_isolated_serial_and_pickled_worker_analysis_are_equivalent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if sys.platform == "darwin":
        pytest.skip("macOS parser memory enforcement is fail-closed")
    limits = _limits()
    apk_path = tmp_path / "parallel.apk"
    contents = b"synthetic-binary"
    _make_apk(apk_path, **{"assets/runtime.bin": contents})
    context = _snapshot(apk_path, limits)

    class Reader:
        name = "parser_reader"

        def analyze(self, ctx):
            data = ctx.read_file("assets/runtime.bin")
            return AnalyzerResult(
                analyzer=self.name,
                meta={"length": len(data) if data is not None else None},
            )

    analyzer = Reader()
    serial = parallel._analyze_serial(context, [(analyzer.name, analyzer)])
    worker_context = pickle.loads(pickle.dumps(context))
    monkeypatch.setitem(parallel._WORKER_STATE, "snapshot", worker_context)
    monkeypatch.setitem(parallel._WORKER_STATE, "analyzers", {analyzer.name: analyzer})
    worker = parallel._worker_analyze(analyzer.name)

    assert serial == [worker]
    assert worker[1].meta == {"length": len(contents)}


@pytest.mark.skipif(
    sys.platform != "linux",
    reason="RLIMIT_AS allocation test is Linux-specific",
)
def test_run_owned_enforces_timeout_output_and_address_space() -> None:
    timeout_run = run_owned(
        [sys.executable, "-c", "import time; time.sleep(10)"],
        timeout=0.2,
        memory_bytes=1024**3,
        max_stdout_bytes=4096,
        max_stderr_bytes=4096,
    )
    assert timeout_run.timed_out
    assert "timeout" in timeout_run.reason_codes

    output_run = run_owned(
        [sys.executable, "-c", "print('x' * 1000000)"],
        timeout=10,
        memory_bytes=1024**3,
        max_stdout_bytes=1024,
        max_stderr_bytes=4096,
    )
    assert "output_limit" in output_run.reason_codes

    allocation_run = run_owned(
        [
            sys.executable,
            "-c",
            (
                "try:\n"
                "    bytearray(512 * 1024 * 1024)\n"
                "except MemoryError:\n"
                "    print('allocation_blocked')\n"
                "else:\n"
                "    print('allocation_succeeded')\n"
            ),
        ],
        timeout=10,
        memory_bytes=256 * 1024 * 1024,
        max_stdout_bytes=4096,
        max_stderr_bytes=4096,
    )
    assert allocation_run.memory_limit_enforced
    assert (
        allocation_run.returncode != 0
        or "allocation_blocked" in allocation_run.stdout
    )
    assert "allocation_succeeded" not in allocation_run.stdout


def test_cli_writes_parser_failure_sidecar_and_exits_two(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fxapk import cli
    from fxapk.core.apk import ApkParseError

    apk_path = tmp_path / "blocked.apk"
    apk_path.write_bytes(b"synthetic")
    out_dir = tmp_path / "out"
    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: False)

    def fail_parse(*_args, **_kwargs):
        raise ApkParseError(
            "blocked",
            parser_receipt={
                "schema_version": 1,
                "status": "failed",
                "reason": "parser_timeout",
                "blocked_claims": ["parser_derived_observations"],
            },
        )

    monkeypatch.setattr(cli, "load_apk", fail_parse)

    result = CliRunner().invoke(
        cli.app,
        ["analyze", str(apk_path), "--offline", "--out", str(out_dir)],
    )

    sidecar = out_dir / "blocked.parser-failure.json"
    assert result.exit_code == 2
    assert str(sidecar) in result.output
    assert sidecar.is_file()
    assert not (out_dir / "report.json").exists()
    content = sidecar.read_text(encoding="utf-8")
    assert '"status": "failed"' in content
    assert '"reason": "parser_timeout"' in content


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS parser memory enforcement is fail-closed",
)
def test_persistent_session_reuses_worker_enforces_singleton_and_closes_in_pipeline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fxapk.core import pipeline

    apk1 = tmp_path / "reuse1.apk"
    apk2 = tmp_path / "reuse2.apk"
    _make_apk(
        apk1,
        **{
            "lib/arm64-v8a/liba.so": b"\x7fELFa",
            "lib/arm64-v8a/libb.so": b"\x7fELFb",
            "lib/arm64-v8a/libc.so": b"\x7fELFc",
        },
    )
    _make_apk(apk2, **{"lib/arm64-v8a/libd.so": b"\x7fELFd"})

    limits = _limits()
    ctx1 = _snapshot(
        apk1,
        limits,
        declared_sizes={
            "lib/arm64-v8a/liba.so": 5,
            "lib/arm64-v8a/libb.so": 5,
            "lib/arm64-v8a/libc.so": 5,
        },
    )
    ctx2 = _snapshot(apk2, limits, declared_sizes={"lib/arm64-v8a/libd.so": 5})
    try:
        assert ctx1.read_file("lib/arm64-v8a/liba.so") == b"\x7fELFa"
        sess1 = ctx1._read_session
        assert sess1 is not None and sess1.is_alive()
        assert ctx1.read_file("lib/arm64-v8a/libb.so") == b"\x7fELFb"
        assert ctx1.read_file("lib/arm64-v8a/libc.so") == b"\x7fELFc"
        # Same persistent session handled all 3 reads without respawning.
        assert ctx1._read_session is sess1
        assert sess1._req_id == 3

        # Opening a session on ctx2 must deterministically close ctx1's active session (max 1 per process).
        assert ctx2.read_file("lib/arm64-v8a/libd.so") == b"\x7fELFd"
        assert sess1.closed is True
        assert ctx2._read_session is not None and ctx2._read_session.is_alive()

        # pipeline._stage_run_analyzers must close_read_session() in its finally block.
        class _MiniAnalyzer:
            name = "mini_reader"
            requires: list[str] = []

            def analyze(self, ctx):
                assert ctx.read_file("lib/arm64-v8a/libd.so") == b"\x7fELFd"
                return AnalyzerResult(self.name)

        monkeypatch.setattr(pipeline, "discover_analyzers", lambda: [_MiniAnalyzer()])
        monkeypatch.setattr(pipeline, "validate_registry_owners", lambda _names: set())
        state = pipeline._init_pipeline_state(ctx2, AnalysisConfig(online=False))
        pipeline._stage_run_analyzers(state)
        assert ctx2._read_session is None
    finally:
        ctx1.close_read_session()
        ctx2.close_read_session()


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS parser memory enforcement is fail-closed",
)
def test_persistent_session_timeout_crash_output_limit_and_clean_respawn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    apk_path = tmp_path / "respawn.apk"
    _make_apk(
        apk_path,
        **{
            "assets/one.bin": b"one-payload",
            "assets/two.bin": b"two-payload",
            "assets/three.bin": b"three-payload",
            "assets/four.bin": b"four-payload",
            "assets/huge.bin": b"Z" * 2048,
        },
    )
    # Tight output limit (512 bytes) allows small members but rejects huge.bin via wire budget.
    limits = ParserLimits(timeout_sec=30, memory_bytes=2 * 1024**3, max_output_bytes=512)
    ctx = _snapshot(
        apk_path,
        limits,
        declared_sizes={
            "assets/one.bin": 11,
            "assets/two.bin": 11,
            "assets/three.bin": 13,
            "assets/four.bin": 12,
            "assets/huge.bin": 2048,
        },
    )
    try:
        # 1. Cold read starts session 1.
        assert ctx.read_file("assets/one.bin") == b"one-payload"
        sess1 = ctx._read_session
        assert sess1 is not None and sess1.is_alive()

        # 2. Wire output budget rejection affects ONLY huge.bin and leaves session healthy.
        assert ctx.read_file("assets/huge.bin") is None
        assert ctx.file_read_ledger.failure_for("assets/huge.bin") == "parser_output_limit"
        assert ctx._read_session is sess1 and sess1.is_alive()

        # 3. Simulated per-request timeout kills session 1, records parser_timeout ONLY for two.bin,
        #    clears _read_session, and lets three.bin lazily respawn a clean session 2.
        monkeypatch.setattr(sess1._proc, "recv_line", lambda timeout: ("timeout", None))
        assert ctx.read_file("assets/two.bin") is None
        assert ctx.file_read_ledger.failure_for("assets/two.bin") == "parser_timeout"
        assert sess1.closed is True
        assert ctx._read_session is None

        assert ctx.read_file("assets/three.bin") == b"three-payload"
        sess2 = ctx._read_session
        assert sess2 is not None and sess2 is not sess1 and sess2.is_alive()

        # 4. Simulated mid-request worker crash kills session 2, records parser_crashed ONLY for two.bin,
        #    and reading two.bin again respawns a fresh session 3 that succeeds!
        def _crash_on_send(_payload: bytes) -> None:
            sess2._proc.kill_and_reap()

        monkeypatch.setattr(sess2._proc, "send_line", _crash_on_send)
        assert ctx.read_file("assets/two.bin") is None
        assert ctx.file_read_ledger.failure_for("assets/two.bin") == "parser_crashed"
        assert ctx._read_session is None

        assert ctx.read_file("assets/two.bin") == b"two-payload"
        sess3 = ctx._read_session
        assert sess3 is not None and sess3 is not sess2 and sess3.is_alive()

        # 5. Simulated worker OOM (EOF + detect_oom()=True) kills session 3, records parser_memory_limit
        #    ONLY for uncached member, clears _read_session, and lets four.bin respawn cleanly.
        monkeypatch.setattr(sess3._proc, "recv_line", lambda timeout: ("eof", None))
        monkeypatch.setattr(sess3._proc, "detect_oom", lambda: True)
        assert ctx.read_file("assets/uncached.bin") is None
        assert ctx.file_read_ledger.failure_for("assets/uncached.bin") == "parser_memory_limit"
        assert sess3.closed is True
        assert ctx._read_session is None

        assert ctx.read_file("assets/four.bin") == b"four-payload"
        sess4 = ctx._read_session
        assert sess4 is not None and sess4 is not sess3 and sess4.is_alive()
    finally:
        ctx.close_read_session()


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS parser memory enforcement is fail-closed",
)
def test_persistent_session_and_dedup_cache_reject_same_size_same_tick_file_swap(
    tmp_path: Path,
) -> None:
    import os

    apk_path = tmp_path / "swap_target.apk"
    _make_apk(
        apk_path,
        **{
            "assets/first.bin": b"AAAA1111",
            "assets/second.bin": b"BBBB2222",
        },
    )
    orig_bytes = apk_path.read_bytes()
    orig_st = os.lstat(apk_path)

    limits = _limits()
    ctx = _snapshot(
        apk_path,
        limits,
        declared_sizes={"assets/first.bin": 8, "assets/second.bin": 8},
    )
    try:
        # Populate both live session and _lazy_cache.
        assert ctx.read_file("assets/first.bin") == b"AAAA1111"
        assert "assets/first.bin" in ctx._lazy_cache

        # Same-size, same-mtime_ns overwrite on disk (simulates same-tick test swap).
        mutated = bytearray(orig_bytes)
        idx = mutated.find(b"AAAA1111")
        assert idx > 0
        mutated[idx : idx + 8] = b"ZZZZ9999"
        apk_path.write_bytes(bytes(mutated))
        os.utime(apk_path, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))

        # Cached member read must detect mutation via <=4 MiB rehash and reject!
        assert ctx.read_file("assets/first.bin") is None
        assert ctx.file_read_ledger.failure_for("assets/first.bin") == "parser_input_changed"
        assert ctx._lazy_cache == {}

        # Uncached member read must also reject via session freshness check!
        assert ctx.read_file("assets/second.bin") is None
        assert ctx.file_read_ledger.failure_for("assets/second.bin") == "parser_input_changed"
    finally:
        ctx.close_read_session()


def _forge_same_crc32_bytes(prefix: bytes, target_crc: int) -> bytes:
    """Append 4 bytes to *prefix* so zlib.crc32(result) matches *target_crc*."""
    import struct
    import zlib

    poly = 0xEDB88320
    crc = zlib.crc32(prefix) & 0xFFFFFFFF
    want = target_crc & 0xFFFFFFFF
    cur = want ^ 0xFFFFFFFF
    for _ in range(32):
        if cur & 0x80000000:
            cur = ((cur << 1) & 0xFFFFFFFF) ^ 0xDB710641
        else:
            cur = (cur << 1) & 0xFFFFFFFF
    patch = struct.pack("<I", (cur ^ (crc ^ 0xFFFFFFFF)) & 0xFFFFFFFF)
    out = prefix + patch
    assert (zlib.crc32(out) & 0xFFFFFFFF) == want
    _ = poly
    return out


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS parser memory enforcement is fail-closed",
)
def test_persistent_session_over_4mib_same_size_preserved_mtime_overwrite_rejected(
    tmp_path: Path,
) -> None:
    """VULN-1A: >4 MiB in-place overwrite with preserved mtime & same CRC32 fails closed."""
    import os
    import zlib

    apk_path = tmp_path / "large_over_4mib.apk"
    orig = b"ORIGINAL_SECRET_1234____"
    tamp = _forge_same_crc32_bytes(b"TAMPERED_EVIL___9999", zlib.crc32(orig))
    assert len(orig) == len(tamp)
    filler = b"F" * (4 * 1024 * 1024 + 200_000)
    _make_apk(
        apk_path,
        **{
            "assets/first.bin": b"FIRST",
            "assets/pad.bin": filler,
            "assets/target.bin": orig,
        },
    )
    raw = apk_path.read_bytes()
    assert len(raw) > 4 * 1024 * 1024
    idx = raw.index(orig)
    st_before = os.lstat(apk_path)

    limits = _limits()
    ctx = _snapshot(
        apk_path,
        limits,
        declared_sizes={
            "assets/first.bin": 5,
            "assets/pad.bin": len(filler),
            "assets/target.bin": len(orig),
        },
    )
    try:
        assert ctx.read_file("assets/first.bin") == b"FIRST"
        with open(apk_path, "r+b") as wf:
            wf.seek(idx)
            wf.write(tamp)
        os.utime(apk_path, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))

        assert ctx.read_file("assets/target.bin") is None
        assert ctx.file_read_ledger.failure_for("assets/target.bin") == "parser_input_changed"
    finally:
        ctx.close_read_session()


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS parser memory enforcement is fail-closed",
)
def test_persistent_session_fd1_stdout_pollution_isolated_from_protocol(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """VULN-1B: Direct OS fd-1 writes inside session worker do not corrupt JSON-lines protocol."""
    from fxapk.core.proctree import OwnedProcessSession

    apk_path = tmp_path / "fd1_pollute.apk"
    _make_apk(apk_path, **{"assets/ok.bin": b"CLEAN_PAYLOAD"})
    digest = hashlib.sha256(apk_path.read_bytes()).hexdigest()
    limits = _limits()

    wrapper = (
        "import os, sys\n"
        "from fxapk.core import parser_worker as pw\n"
        "orig = pw._session_extract_member\n"
        "def noisy(*a, **kw):\n"
        "    os.write(1, b'CLIB_STRAY_STDOUT_LINE\\n')\n"
        "    return orig(*a, **kw)\n"
        "pw._session_extract_member = noisy\n"
        "raise SystemExit(pw._run_session_worker(sys.argv[1]))\n"
    )
    orig_start = OwnedProcessSession.start

    def _patched_start(cls: object, cmd: list[str], **kwargs: object) -> OwnedProcessSession:
        return orig_start([sys.executable, "-c", wrapper, cmd[-1]], **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(OwnedProcessSession, "start", classmethod(_patched_start))
    sess = parser_worker.ParserReadSession(
        apk_path=str(apk_path),
        expected_sha256=digest,
        declared_sizes={"assets/ok.bin": len(b"CLEAN_PAYLOAD")},
        limits=limits,
    )
    try:
        assert sess.is_alive()
        data, reason, _diag, _dec = sess.read_file("assets/ok.bin")
        assert data == b"CLEAN_PAYLOAD" and reason is None
    finally:
        sess.close()


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS parser memory enforcement is fail-closed",
)
def test_persistent_session_rejects_non_member_filename_hijack_without_unlinking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """VULN-1C: Rogue worker returning 'startup.json' is rejected without reading or unlinking it."""
    apk_path = tmp_path / "hijack.apk"
    _make_apk(apk_path, **{"assets/a.bin": b"AAA"})
    digest = hashlib.sha256(apk_path.read_bytes()).hexdigest()
    limits = _limits()

    sess = parser_worker.ParserReadSession(
        apk_path=str(apk_path),
        expected_sha256=digest,
        declared_sizes={"assets/a.bin": 3},
        limits=limits,
    )
    try:
        assert sess.is_alive()
        startup_file = Path(sess._temp_dir.name) / "startup.json"
        assert startup_file.is_file()
        startup_size = startup_file.stat().st_size

        forged = json.dumps({
            "version": parser_worker.IPC_VERSION,
            "kind": "read_file",
            "req_id": 1,
            "file_name": "startup.json",
            "size": startup_size,
            "failure_reason": None,
            "decode_bytes": startup_size,
            "parser_limits": limits.to_dict(),
        }).encode("utf-8")
        monkeypatch.setattr(sess._proc, "send_line", lambda _p: None)
        monkeypatch.setattr(sess._proc, "recv_line", lambda timeout: ("line", forged))

        data, reason, _diag, _dec = sess.read_file("assets/a.bin")
        assert data is None and reason == "parser_invalid_response"
        assert sess.closed is True
    finally:
        sess.close()


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS parser memory enforcement is fail-closed",
)
def test_persistent_session_error_frame_validates_req_id_and_charges_decode_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """VULN-1D: parser_output_limit propagates real decode_bytes and rejects mismatched req_id."""
    apk_path = tmp_path / "err_frame.apk"
    _make_apk(apk_path, **{"assets/big.bin": b"B" * 4096, "assets/small.bin": b"S" * 16})
    limits = ParserLimits(timeout_sec=30, memory_bytes=512 * 1024 * 1024, max_output_bytes=512)
    ctx = _snapshot(
        apk_path,
        limits,
        declared_sizes={"assets/big.bin": 4096, "assets/small.bin": 16},
    )
    try:
        with apk_module._analyzer_file_read_scope():
            budget = apk_module._ANALYZER_RESOURCE_BUDGET.get()
            assert budget is not None
            assert ctx.read_file("assets/big.bin") is None
            assert ctx.file_read_ledger.failure_for("assets/big.bin") == "parser_output_limit"
            assert budget.decode_bytes >= 4096

        sess = ctx._read_session
        assert sess is not None and sess.is_alive()
        bad_err = json.dumps({
            "version": parser_worker.IPC_VERSION,
            "kind": "error",
            "req_id": 99999,
            "reason": "parser_output_limit",
            "message": "forged",
            "decode_bytes": 0,
        }).encode("utf-8")
        monkeypatch.setattr(sess._proc, "send_line", lambda _p: None)
        monkeypatch.setattr(sess._proc, "recv_line", lambda timeout: ("line", bad_err))
        _d, reason, _diag, _dec = sess.read_file("assets/small.bin")
        assert reason == "parser_invalid_response" and sess.closed
    finally:
        ctx.close_read_session()


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS parser memory enforcement is fail-closed",
)
def test_persistent_session_concurrent_startup_keeps_at_most_one_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """VULN-1F + Round-3 #12 [P2]: Concurrent ParserReadSession init serializes startup so peak live workers == 1."""
    import threading

    from fxapk.core.proctree import OwnedProcessSession

    apk_a = tmp_path / "conc_a.apk"
    apk_b = tmp_path / "conc_b.apk"
    _make_apk(apk_a, **{"assets/a.bin": b"A"})
    _make_apk(apk_b, **{"assets/b.bin": b"B"})
    dig_a = hashlib.sha256(apk_a.read_bytes()).hexdigest()
    dig_b = hashlib.sha256(apk_b.read_bytes()).hexdigest()
    limits = _limits()

    barrier = threading.Barrier(2, timeout=10.0)
    count_lock = threading.Lock()
    live_procs: set[int] = set()
    peak_live = 0
    orig_start = OwnedProcessSession.start

    def _tracking_start(cls: object, cmd: list[str], **kwargs: object) -> OwnedProcessSession:
        nonlocal peak_live
        proc = orig_start(cmd, **kwargs)  # type: ignore[arg-type]
        proc_id = id(proc)
        with count_lock:
            live_procs.add(proc_id)
            peak_live = max(peak_live, len(live_procs))
        orig_close = proc.close_graceful
        orig_kill = proc.kill_and_reap

        def _wrapped_close(timeout: float = 2.0) -> bool:
            res = orig_close(timeout=timeout)
            with count_lock:
                live_procs.discard(proc_id)
            return res

        def _wrapped_kill() -> bool:
            res = orig_kill()
            with count_lock:
                live_procs.discard(proc_id)
            return res

        proc.close_graceful = _wrapped_close  # type: ignore[method-assign]
        proc.kill_and_reap = _wrapped_kill  # type: ignore[method-assign]
        return proc

    monkeypatch.setattr(OwnedProcessSession, "start", classmethod(_tracking_start))
    sessions: list[parser_worker.ParserReadSession] = []
    errors: list[BaseException] = []

    def _worker(path: Path, digest: str) -> None:
        try:
            barrier.wait()
            sessions.append(
                parser_worker.ParserReadSession(
                    apk_path=str(path),
                    expected_sha256=digest,
                    declared_sizes={},
                    limits=limits,
                )
            )
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    t1 = threading.Thread(target=_worker, args=(apk_a, dig_a))
    t2 = threading.Thread(target=_worker, args=(apk_b, dig_b))
    t1.start()
    t2.start()
    t1.join(timeout=20.0)
    t2.join(timeout=20.0)
    try:
        assert not errors
        assert len(sessions) == 2
        assert peak_live == 1, f"Peak live persistent workers was {peak_live}, expected 1"
        assert sum(1 for s in sessions if s.is_alive()) <= 1
    finally:
        for s in sessions:
            s.close()
        parser_worker.close_active_read_session()


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS parser memory enforcement is fail-closed",
)
def test_persistent_session_large_apk_cache_hit_detects_inplace_overwrite_with_restored_mtime(
    tmp_path: Path,
) -> None:
    """Finding #2 [P1]: >4 MiB _lazy_cache hits verify member chunk hashes and detect same-mtime overwrite."""
    import os
    import zlib

    apk_path = tmp_path / "cache_5mib.apk"
    orig = b"ORIGINAL_CACHED_TARGET__"
    tamp = _forge_same_crc32_bytes(b"TAMPERED_CACHED_EVIL", zlib.crc32(orig))
    assert len(orig) == len(tamp)
    pad = b"P" * (4 * 1024 * 1024 + 512 * 1024)
    _make_apk(
        apk_path,
        **{
            "assets/pad.bin": pad,
            "assets/target.bin": orig,
        },
    )
    raw = apk_path.read_bytes()
    assert len(raw) > 4 * 1024 * 1024
    idx = raw.index(orig)
    st_before = os.lstat(apk_path)

    limits = _limits()
    ctx = _snapshot(
        apk_path,
        limits,
        declared_sizes={"assets/pad.bin": len(pad), "assets/target.bin": len(orig)},
    )
    try:
        assert ctx.read_file("assets/target.bin") == orig
        assert "assets/target.bin" in ctx._lazy_cache
        assert "assets/target.bin" in ctx._lazy_cache_spans

        # Same-size, same-CRC32, restored-mtime in-place overwrite on >4 MiB APK.
        with open(apk_path, "r+b") as wf:
            wf.seek(idx)
            wf.write(tamp)
        os.utime(apk_path, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))

        # Cached read MUST verify member chunk hashes and fail closed with parser_input_changed.
        assert ctx.read_file("assets/target.bin") is None
        assert ctx.file_read_ledger.failure_for("assets/target.bin") == "parser_input_changed"
        assert ctx._lazy_cache == {}
    finally:
        ctx.close_read_session()


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS parser memory enforcement is fail-closed",
)
def test_persistent_session_releases_previous_large_member_between_requests(
    tmp_path: Path,
) -> None:
    """Finding #8 [P2]: Consecutive large reads in one session release prior payload before decoding next."""
    import zipfile

    apk_path = tmp_path / "two_32m.apk"
    big_a = b"A" * (32 * 1024 * 1024)
    big_b = b"B" * (32 * 1024 * 1024)
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b'<manifest package="com.example.mem"/>')
        zf.writestr("assets/big_a.bin", big_a)
        zf.writestr("assets/big_b.bin", big_b)

    limits = ParserLimits(
        timeout_sec=30,
        memory_bytes=128 * 1024 * 1024,
        max_output_bytes=64 * 1024 * 1024,
    )
    ctx = _snapshot(
        apk_path,
        limits,
        declared_sizes={"assets/big_a.bin": len(big_a), "assets/big_b.bin": len(big_b)},
    )
    try:
        got_a = ctx.read_file("assets/big_a.bin")
        assert got_a is not None and len(got_a) == len(big_a)
        del got_a
        sess = ctx._read_session
        assert sess is not None and sess.is_alive()

        got_b = ctx.read_file("assets/big_b.bin")
        assert got_b is not None and len(got_b) == len(big_b)
        assert ctx._read_session is sess
    finally:
        ctx.close_read_session()


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS parser memory enforcement is fail-closed",
)
def test_pool_run_cleans_up_persistent_session_temp_dirs_even_on_terminate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Finding #10 [P2]: _run_pool leaves zero fxapk-session-* / fxapk-pool-sessions-* temp dirs."""
    import tempfile

    from fxapk.core import parallel

    apk_path = tmp_path / "pool_cleanup.apk"
    _make_apk(apk_path, **{"lib/arm64-v8a/libpool.so": b"\x7fELFpool-bytes"})
    limits = _limits()
    ctx = _snapshot(
        apk_path,
        limits,
        declared_sizes={"lib/arm64-v8a/libpool.so": len(b"\x7fELFpool-bytes")},
    )
    ctx._file_list = ["lib/arm64-v8a/libpool.so"]
    ctx._native_libs = ["lib/arm64-v8a/libpool.so"]

    isolated_tmp = tmp_path / "isolated_tmp"
    isolated_tmp.mkdir()
    monkeypatch.setenv("TMP", str(isolated_tmp))
    monkeypatch.setenv("TEMP", str(isolated_tmp))
    monkeypatch.setenv("TMPDIR", str(isolated_tmp))
    monkeypatch.setattr(tempfile, "tempdir", str(isolated_tmp))

    rows = parallel._run_pool(ctx, ["native_obfuscation", "re_toolkit"], workers=2)
    assert len(rows) == 2

    assert list(isolated_tmp.glob("fxapk-session-*")) == []
    assert list(isolated_tmp.glob("fxapk-pool-sessions-*")) == []


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS parser memory enforcement is fail-closed",
)
@pytest.mark.wallclock
def test_cold_lazy_read_enforces_single_monotonic_deadline_across_startup_send_recv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Finding #12 [P2]: Cold read shares ONE monotonic deadline across startup, send, and receive."""
    import time

    apk_path = tmp_path / "single_deadline.apk"
    _make_apk(apk_path, **{"assets/slow.bin": b"SLOW_DATA"})
    limits = ParserLimits(timeout_sec=1, memory_bytes=512 * 1024 * 1024)
    ctx = _snapshot(apk_path, limits, declared_sizes={"assets/slow.bin": 9})

    orig_init = parser_worker.ParserReadSession.__init__
    observed_send_start: list[float] = []
    observed_recv_timeouts: list[float] = []

    def _slow_init(self: object, *args: object, **kwargs: object) -> None:
        time.sleep(0.55)
        orig_init(self, *args, **kwargs)  # type: ignore[arg-type]
        proc = getattr(self, "_proc", None)
        if proc is not None:
            orig_recv = proc.recv_line

            def _blocking_send(_payload: bytes) -> None:
                observed_send_start.append(time.monotonic())
                time.sleep(2.0)

            def _tracking_recv(timeout: float) -> tuple[str, bytes | None]:
                observed_recv_timeouts.append(timeout)
                return orig_recv(timeout)

            proc.send_line = _blocking_send
            proc.recv_line = _tracking_recv

    monkeypatch.setattr(parser_worker.ParserReadSession, "__init__", _slow_init)
    t0 = time.monotonic()
    try:
        assert ctx.read_file("assets/slow.bin") is None
        elapsed = time.monotonic() - t0
        assert ctx.file_read_ledger.failure_for("assets/slow.bin") == "parser_timeout"
        # Single 1s deadline (plus small process kill overhead), never 2x timeout or infinite send block.
        assert elapsed < 1.85, f"Cold read exceeded single 1s monotonic deadline ({elapsed:.2f}s)"
    finally:
        ctx.close_read_session()


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS parser memory enforcement is fail-closed",
)
def test_unverified_session_cleanup_surfaces_worker_tree_unverified_diagnostic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Finding #13 [P2]: Unverified kill_and_reap / close_graceful records worker_tree_unverified."""
    apk_path = tmp_path / "cleanup_diag.apk"
    _make_apk(apk_path, **{"assets/a.bin": b"AAA", "assets/b.bin": b"BBB"})
    limits = _limits()
    ctx = _snapshot(
        apk_path,
        limits,
        declared_sizes={"assets/a.bin": 3, "assets/b.bin": 3},
    )
    try:
        # Case A: Timeout whose kill_and_reap() returns False -> parser_worker_failed + worker_tree_unverified.
        assert ctx.read_file("assets/a.bin") == b"AAA"
        sess1 = ctx._read_session
        assert sess1 is not None and sess1.is_alive()
        proc1 = sess1._proc
        orig_kill = proc1.kill_and_reap

        def _unverified_kill() -> bool:
            orig_kill()
            proc1.termination_complete = False
            return False

        monkeypatch.setattr(proc1, "recv_line", lambda timeout: ("timeout", None))
        monkeypatch.setattr(proc1, "kill_and_reap", _unverified_kill)
        ctx.file_read_ledger.begin_scope()
        assert ctx.read_file("assets/b.bin") is None
        gaps = ctx.file_read_ledger.end_scope("test_analyzer")
        assert gaps == [
            {
                "path": "assets/b.bin",
                "source": "test_analyzer",
                "reason": "parser_worker_failed",
                "diagnostic": "worker_tree_unverified",
            }
        ]

        # Case B: close_read_session() when close_graceful() returns False -> receipt + ledger gap.
        assert ctx.read_file("assets/b.bin") == b"BBB"
        sess2 = ctx._read_session
        assert sess2 is not None and sess2.is_alive()
        proc2 = sess2._proc
        orig_close = proc2.close_graceful

        def _unverified_close(timeout: float = 2.0) -> bool:
            orig_close(timeout=timeout)
            proc2.termination_complete = False
            return False

        monkeypatch.setattr(proc2, "close_graceful", _unverified_close)
        ctx.file_read_ledger.begin_scope()
        ctx.close_read_session()
        close_gaps = ctx.file_read_ledger.end_scope("test_analyzer")
        assert ctx.parser_execution.get("tree_cleanup_complete") is False
        assert ctx.parser_execution.get("termination_complete") is False
        assert close_gaps == [
            {
                "path": "<parser_session>",
                "source": "test_analyzer",
                "reason": "parser_worker_failed",
                "diagnostic": "worker_tree_unverified",
            }
        ]
    finally:
        ctx.close_read_session()


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS parser memory enforcement is fail-closed",
)
@pytest.mark.wallclock
def test_r3_3_force_reap_terminates_worker_before_closing_blocked_stdin() -> None:
    """Round-3 Finding #3 [P1]: kill_and_reap & close_graceful do not hang when a writer thread holds stdin lock."""
    import threading
    import time

    from fxapk.core.proctree import OwnedProcessSession

    big_payload = b"X" * (4 * 1024 * 1024) + b"\n"

    # Case A: kill_and_reap while writer thread is blocked on a full stdin pipe.
    sess_kill = OwnedProcessSession.start(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        memory_bytes=256 * 1024 * 1024,
        max_processes=2,
        max_line_bytes=4096,
        max_stderr_bytes=4096,
    )
    t_kill = threading.Thread(target=lambda: _swallow_send(sess_kill, big_payload), daemon=True)
    t_kill.start()
    time.sleep(0.25)
    t0 = time.monotonic()
    terminated = sess_kill.kill_and_reap()
    elapsed = time.monotonic() - t0
    assert terminated is True
    assert elapsed < 4.0, f"kill_and_reap blocked on stdin lock ({elapsed:.2f}s)"
    t_kill.join(timeout=2.0)

    # Case B: close_graceful while writer thread is blocked on a full stdin pipe.
    sess_grace = OwnedProcessSession.start(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        memory_bytes=256 * 1024 * 1024,
        max_processes=2,
        max_line_bytes=4096,
        max_stderr_bytes=4096,
    )
    t_grace = threading.Thread(target=lambda: _swallow_send(sess_grace, big_payload), daemon=True)
    t_grace.start()
    time.sleep(0.25)
    t1 = time.monotonic()
    terminated_g = sess_grace.close_graceful(timeout=0.3)
    elapsed_g = time.monotonic() - t1
    assert terminated_g is True
    assert elapsed_g < 4.0, f"close_graceful blocked on stdin lock ({elapsed_g:.2f}s)"
    t_grace.join(timeout=2.0)


def _swallow_send(sess: Any, payload: bytes) -> None:
    try:
        sess.send_line(payload)
    except (OSError, ValueError):
        return


def test_r3_7_pool_worker_unverified_session_cleanup_propagates_to_parent_and_pipeline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round-3 Finding #7 [P1]: Unverified session cleanup in pool worker surfaces in input_gaps and parent meta."""
    from fxapk.core import pipeline

    apk_path = tmp_path / "cleanup_prop.apk"
    _make_apk(apk_path, **{"assets/item.bin": b"DATA"})
    limits = _limits()

    class _FakeUnverifiedSession:
        last_cleanup_diagnostic = "worker_tree_unverified"

        def close(self) -> bool:
            return False

    class _SessionOpeningAnalyzer:
        name = "session_opener"
        requires: list[str] = []

        def analyze(self, ctx: Any) -> AnalyzerResult:
            ctx._read_session = _FakeUnverifiedSession()
            return AnalyzerResult(self.name)

    # 1. Pool worker path: _worker_analyze closes session BEFORE end_scope() so input_gaps captures it.
    worker_ctx = _snapshot(apk_path, limits)
    analyzer = _SessionOpeningAnalyzer()
    monkeypatch.setitem(parallel._WORKER_STATE, "snapshot", worker_ctx)
    monkeypatch.setitem(parallel._WORKER_STATE, "analyzers", {analyzer.name: analyzer})
    worker_row = parallel._worker_analyze(analyzer.name)
    assert worker_row[2] is None
    assert worker_row[1].input_gaps == [
        {
            "path": "<parser_session>",
            "source": "session_opener",
            "reason": "parser_worker_failed",
            "diagnostic": "worker_tree_unverified",
        }
    ]

    # 2. Parent pipeline receiving worker_row via parallel path mirrors parser_execution & file_read_visibility.
    parent_parallel = _snapshot(apk_path, limits)
    monkeypatch.setattr(pipeline, "discover_analyzers", lambda: [analyzer])
    monkeypatch.setattr(pipeline, "validate_registry_owners", lambda _n: set())
    monkeypatch.setattr(parallel, "_should_parallelize", lambda _c, _e: True)
    monkeypatch.setattr(parallel, "_analyze_parallel", lambda _c, _e: [worker_row])
    p_state = pipeline._init_pipeline_state(parent_parallel, AnalysisConfig(online=False))
    pipeline._stage_run_analyzers(p_state)
    pipeline._stage_degradation_flags(p_state)
    assert p_state.meta["parser_execution"]["termination_complete"] is False
    assert p_state.meta["parser_execution"]["tree_cleanup_complete"] is False
    assert any(
        g["path"] == "<parser_session>"
        and g["reason"] == "parser_worker_failed"
        and g.get("diagnostic") == "worker_tree_unverified"
        for g in p_state.meta.get("file_read_visibility", [])
    )

    # 3. Serial pipeline path with unverified session close surfaces matching parser_execution & file_read_visibility.
    parent_serial = _snapshot(apk_path, limits)
    monkeypatch.setattr(parallel, "_should_parallelize", lambda _c, _e: False)
    s_state = pipeline._init_pipeline_state(parent_serial, AnalysisConfig(online=False))
    pipeline._stage_run_analyzers(s_state)
    pipeline._stage_degradation_flags(s_state)
    assert s_state.meta["parser_execution"]["termination_complete"] is False
    assert s_state.meta["parser_execution"]["tree_cleanup_complete"] is False
    assert any(
        g["path"] == "<parser_session>"
        and g["reason"] == "parser_worker_failed"
        and g.get("diagnostic") == "worker_tree_unverified"
        for g in s_state.meta.get("file_read_visibility", [])
    )


def test_r3_11_posix_detect_oom_does_not_classify_bare_sigkill_as_oom(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Round-3 Finding #11 [P2]: Bare POSIX SIGKILL is not OOM; positive MemoryError stderr is OOM."""
    from fxapk.core import proctree

    monkeypatch.setattr(proctree.sys, "platform", "linux")

    sess_sigkill = object.__new__(proctree.OwnedProcessSession)
    sess_sigkill._proc = SimpleNamespace(poll=lambda: -9)
    sess_sigkill._job = None
    sess_sigkill._memory_bytes = 256 * 1024 * 1024
    sess_sigkill._pipes = SimpleNamespace(stderr_text=lambda: "")
    assert sess_sigkill.detect_oom() is False

    sess_memerr = object.__new__(proctree.OwnedProcessSession)
    sess_memerr._proc = SimpleNamespace(poll=lambda: 1)
    sess_memerr._job = None
    sess_memerr._memory_bytes = 256 * 1024 * 1024
    sess_memerr._pipes = SimpleNamespace(stderr_text=lambda: "Traceback:\nMemoryError\n")
    assert sess_memerr.detect_oom() is True


@pytest.mark.skipif(sys.platform != "win32", reason="Windows venv redirector __PYVENV_LAUNCHER__")
def test_pr391_windows_venv_launcher_inheritance_for_isolated_load_and_session(
    tmp_path: Path,
) -> None:
    """PR #391 Devin BUG #1: Bypassed Windows venv sets __PYVENV_LAUNCHER__ for isolated load & session."""
    import os
    import site
    import subprocess

    from tests.test_axml_stream import _build_string_pool, _end_elem, _start_elem, _wrap_axml
    from fxapk.core.axml_stream import AXML_NO_INDEX

    fresh_venv = tmp_path / "fresh_venv"
    base_exe = getattr(sys, "_base_executable", None) or sys.executable
    subprocess.run(
        [base_exe, "-m", "venv", "--without-pip", str(fresh_venv)],
        check=True,
        capture_output=True,
        text=True,
    )
    venv_python = fresh_venv / "Scripts" / "python.exe"
    assert venv_python.is_file()

    repo_root = str(Path(__file__).resolve().parents[1])
    pth_lines = [repo_root]
    for sp_dir in [*site.getsitepackages(), *sys.path]:
        if (
            sp_dir
            and os.path.isdir(sp_dir)
            and ("site-packages" in sp_dir or "dist-packages" in sp_dir)
            and sp_dir not in pth_lines
        ):
            pth_lines.append(sp_dir)
    user_sp = site.getusersitepackages()
    if isinstance(user_sp, str) and os.path.isdir(user_sp) and user_sp not in pth_lines:
        pth_lines.append(user_sp)
    (fresh_venv / "Lib" / "site-packages" / "00_pr391_test.pth").write_text(
        "\n".join(pth_lines) + "\n", encoding="utf-8"
    )

    sp = _build_string_pool(["manifest", "package", "com.example.venvinherit"])
    axml = _wrap_axml(sp + _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _end_elem(0))
    apk_path = tmp_path / "venv_sample.apk"
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", axml)
        zf.writestr("lib/arm64-v8a/libvenv.so", b"\x7fELFvenv-ok")

    driver = tmp_path / "run_in_venv.py"
    driver.write_text(
        "import os, sys\n"
        "from fxapk.core.apk import load_apk\n"
        "from fxapk.core.models import AnalysisConfig\n"
        "from fxapk.core.proctree import run_owned\n"
        "r_non = run_owned([sys._base_executable, '-c', \"import os, sys; print(sys.prefix); print('__PYVENV_LAUNCHER__' in os.environ)\"], timeout=15)\n"
        "assert r_non.returncode == 0, r_non\n"
        "non_lines = [ln.strip() for ln in r_non.stdout.strip().splitlines()]\n"
        "assert os.path.normcase(non_lines[0]) == os.path.normcase(sys.base_prefix), non_lines\n"
        "assert non_lines[1] == 'False', f'non-bypassed leaked launcher: {non_lines}'\n"
        "r_byp = run_owned([sys.executable, '-I', '-c', \"import sys; print(sys.prefix); print(sys.executable)\"], timeout=15)\n"
        "assert r_byp.returncode == 0, r_byp\n"
        "byp_lines = [ln.strip() for ln in r_byp.stdout.strip().splitlines()]\n"
        "assert os.path.normcase(byp_lines[0]) == os.path.normcase(sys.prefix), byp_lines\n"
        "assert os.path.normcase(byp_lines[1]) == os.path.normcase(sys.executable), byp_lines\n"
        "ctx = load_apk(sys.argv[1], AnalysisConfig(online=False))\n"
        "try:\n"
        "    assert ctx.parser_execution.get('status') == 'completed_under_limits', ctx.parser_execution\n"
        "    assert ctx.package_name == 'com.example.venvinherit', ctx.package_name\n"
        "    got = ctx.read_file('lib/arm64-v8a/libvenv.so')\n"
        "    assert got == b'\\x7fELFvenv-ok', got\n"
        "    assert getattr(ctx, '_read_session', None) is not None and ctx._read_session.is_alive()\n"
        "finally:\n"
        "    if hasattr(ctx, 'close_read_session'):\n"
        "        ctx.close_read_session()\n"
        "print('VENV_INHERIT_OK')\n",
        encoding="utf-8",
    )
    clean_env = {k: v for k, v in os.environ.items() if k.upper() != "__PYVENV_LAUNCHER__"}
    clean_env["FXAPK_PARSER_TIMEOUT_SEC"] = "30"
    clean_env["FXAPK_PARSER_MEMORY_MB"] = "512"
    clean_env.pop("PYTHONPATH", None)
    run_res = subprocess.run(
        [str(venv_python), str(driver), str(apk_path)],
        cwd=str(tmp_path),
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert run_res.returncode == 0, f"stdout={run_res.stdout}\nstderr={run_res.stderr}"
    assert "VENV_INHERIT_OK" in run_res.stdout


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS parser memory enforcement is fail-closed",
)
def test_pr391_persistent_session_fallback_rejects_post_startup_cd_mutation(
    tmp_path: Path,
) -> None:
    """PR #391 Devin SEC #1: Mutating >4 MiB APK Central Directory after startup fails closed in fallback."""
    import os
    import struct
    import zlib

    from tests.test_axml_stream import _build_raw_zip_entries

    payload_m99 = b"ORIGINAL_METHOD99_PAYLOAD_" * 8
    comp_m99 = zlib.compressobj(level=6, wbits=-15)
    defl_m99 = comp_m99.compress(payload_m99) + comp_m99.flush()
    pad_bytes = b"P" * (4 * 1024 * 1024 + 262_144)
    trig_bytes = b"TRIGGER_SESSION"

    raw_zip = _build_raw_zip_entries([
        (
            b"assets/trigger.bin",
            0,
            len(trig_bytes),
            len(trig_bytes),
            0,
            len(trig_bytes),
            len(trig_bytes),
            zlib.crc32(trig_bytes),
            trig_bytes,
        ),
        (
            b"assets/pad.bin",
            0,
            len(pad_bytes),
            len(pad_bytes),
            0,
            len(pad_bytes),
            len(pad_bytes),
            zlib.crc32(pad_bytes),
            pad_bytes,
        ),
        (
            b"assets/m99.bin",
            99,  # forces apkInspector ZipEntry.parse + _bounded_extract fallback!
            len(defl_m99),
            len(payload_m99),
            99,
            len(defl_m99),
            len(payload_m99),
            zlib.crc32(payload_m99),
            defl_m99,
        ),
    ])
    assert len(raw_zip) > 4 * 1024 * 1024
    apk_path = tmp_path / "cd_tamper_4m.apk"
    apk_path.write_bytes(raw_zip)

    limits = _limits()
    ctx = _snapshot(
        apk_path,
        limits,
        declared_sizes={
            "assets/trigger.bin": len(trig_bytes),
            "assets/pad.bin": len(pad_bytes),
            "assets/m99.bin": len(payload_m99),
        },
    )
    try:
        # Start session via normal member read.
        assert ctx.read_file("assets/trigger.bin") == trig_bytes
        assert ctx._read_session is not None and ctx._read_session.is_alive()

        # Mutate the Central Directory entry for assets/m99.bin (at the end of the >4 MiB file)
        # while preserving file size and mtime_ns and leaving m99.bin's local header & payload intact!
        cd_pos = raw_zip.rindex(b"assets/m99.bin")
        cd_hdr_start = cd_pos - 46
        assert raw_zip[cd_hdr_start : cd_hdr_start + 4] == b"PK\x01\x02"
        st_before = os.lstat(apk_path)
        with open(apk_path, "r+b") as wf:
            # Redirect relative_offset_of_local_file_header in CD to point at assets/trigger.bin (offset 0)!
            wf.seek(cd_hdr_start + 42)
            wf.write(struct.pack("<I", 0))
        os.utime(apk_path, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))

        # Fallback ZipEntry.parse MUST fail closed on chunk-verified stream -> parser_input_changed!
        assert ctx.read_file("assets/m99.bin") is None
        assert ctx.file_read_ledger.failure_for("assets/m99.bin") == "parser_input_changed"
    finally:
        ctx.close_read_session()


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS parser memory enforcement is fail-closed",
)
def test_pr391_timeout_unverified_cleanup_latches_parser_execution_serial_and_parallel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR #391 Devin REVIEWER #3: Member timeout with worker_tree_unverified latches parser_execution permanently."""
    from fxapk.core import pipeline

    apk_path = tmp_path / "latch_cleanup.apk"
    _make_apk(
        apk_path,
        **{"assets/a.bin": b"AAA", "assets/b.bin": b"BBB", "assets/c.bin": b"CCC"},
    )
    limits = _limits()
    ctx = _snapshot(
        apk_path,
        limits,
        declared_sizes={"assets/a.bin": 3, "assets/b.bin": 3, "assets/c.bin": 3},
    )
    ctx.parser_execution = {
        "status": "completed_under_limits",
        "termination_complete": True,
        "tree_cleanup_complete": True,
    }
    try:
        assert ctx.read_file("assets/a.bin") == b"AAA"
        sess1 = ctx._read_session
        assert sess1 is not None and sess1.is_alive()
        proc1 = sess1._proc
        orig_kill = proc1.kill_and_reap

        def _unverified_kill() -> bool:
            orig_kill()
            proc1.termination_complete = False
            return False

        monkeypatch.setattr(proc1, "recv_line", lambda timeout: ("timeout", None))
        monkeypatch.setattr(proc1, "kill_and_reap", _unverified_kill)

        assert ctx.read_file("assets/b.bin") is None
        assert ctx.parser_execution["tree_cleanup_complete"] is False
        assert ctx.parser_execution["termination_complete"] is False

        # Subsequent read respawns a healthy session and succeeds, then closes cleanly;
        # the latched unverified cleanup failure MUST remain False!
        assert ctx.read_file("assets/c.bin") == b"CCC"
        ctx.close_read_session()
        assert ctx.parser_execution["tree_cleanup_complete"] is False
        assert ctx.parser_execution["termination_complete"] is False
    finally:
        ctx.close_read_session()

    # Parallel path: member-level worker_tree_unverified gap (not <parser_session>) MUST latch parent receipt.
    parent_ctx = _snapshot(apk_path, limits)
    parent_ctx.parser_execution = {
        "status": "completed_under_limits",
        "termination_complete": True,
        "tree_cleanup_complete": True,
    }

    class _DummyAnalyzer:
        name = "member_timeout_reader"
        requires: list[str] = []

        def analyze(self, _c: Any) -> AnalyzerResult:
            return AnalyzerResult(self.name)

    worker_row = (
        "member_timeout_reader",
        AnalyzerResult(
            analyzer="member_timeout_reader",
            input_gaps=[
                {
                    "path": "assets/b.bin",
                    "source": "member_timeout_reader",
                    "reason": "parser_worker_failed",
                    "diagnostic": "worker_tree_unverified",
                }
            ],
        ),
        None,
    )
    monkeypatch.setattr(pipeline, "discover_analyzers", lambda: [_DummyAnalyzer()])
    monkeypatch.setattr(pipeline, "validate_registry_owners", lambda _n: set())
    monkeypatch.setattr(parallel, "_should_parallelize", lambda _c, _e: True)
    monkeypatch.setattr(parallel, "_analyze_parallel", lambda _c, _e: [worker_row])
    p_state = pipeline._init_pipeline_state(parent_ctx, AnalysisConfig(online=False))
    pipeline._stage_run_analyzers(p_state)
    pipeline._stage_degradation_flags(p_state)
    assert p_state.meta["parser_execution"]["tree_cleanup_complete"] is False
    assert p_state.meta["parser_execution"]["termination_complete"] is False


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="macOS parser memory enforcement is fail-closed",
)
def test_pr391_persistent_session_stderr_overflow_returns_output_limit_and_tracks_drain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR #391 Devin REVIEWER #4: Stderr past max_stderr_bytes returns parser_output_limit and tracks drain separately."""
    from fxapk.core.proctree import OwnedProcessSession

    apk_path = tmp_path / "stderr_cap.apk"
    _make_apk(apk_path, **{"assets/ok.bin": b"VALID_BYTES"})
    digest = hashlib.sha256(apk_path.read_bytes()).hexdigest()

    # Part A: Clean session close confirms both termination_complete and output_drain_complete independently.
    clean_sess = parser_worker.ParserReadSession(
        apk_path=str(apk_path),
        expected_sha256=digest,
        declared_sizes={"assets/ok.bin": 11},
        limits=ParserLimits(timeout_sec=30, memory_bytes=512 * 1024 * 1024, max_stderr_bytes=4096),
    )
    try:
        data, reason, _diag, _dec = clean_sess.read_file("assets/ok.bin")
        assert data == b"VALID_BYTES" and reason is None
        assert clean_sess.close() is True
        assert clean_sess.termination_complete is True
        assert clean_sess.output_drain_complete is True
        assert clean_sess.stderr_limit_exceeded is False
    finally:
        clean_sess.close()

    # Part B: Worker emitting 1024 bytes to stderr under a 32-byte stderr cap MUST return parser_output_limit.
    wrapper = (
        "import os, sys\n"
        "from fxapk.core import parser_worker as pw\n"
        "orig = pw._session_extract_member\n"
        "def noisy(*a, **kw):\n"
        "    os.write(2, b'E' * 1024)\n"
        "    return orig(*a, **kw)\n"
        "pw._session_extract_member = noisy\n"
        "raise SystemExit(pw._run_session_worker(sys.argv[1]))\n"
    )
    orig_start = OwnedProcessSession.start

    def _patched_start(cls: object, cmd: list[str], **kwargs: object) -> OwnedProcessSession:
        return orig_start([sys.executable, "-c", wrapper, cmd[-1]], **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(OwnedProcessSession, "start", classmethod(_patched_start))
    tight_stderr = ParserLimits(
        timeout_sec=30,
        memory_bytes=512 * 1024 * 1024,
        max_stderr_bytes=32,
    )
    noisy_sess = parser_worker.ParserReadSession(
        apk_path=str(apk_path),
        expected_sha256=digest,
        declared_sizes={"assets/ok.bin": 11},
        limits=tight_stderr,
    )
    try:
        assert noisy_sess.is_alive()
        data2, reason2, _diag2, _dec2 = noisy_sess.read_file("assets/ok.bin")
        assert data2 is None
        assert reason2 == "parser_output_limit"
        assert noisy_sess.closed is True
        assert noisy_sess.stderr_limit_exceeded is True
        assert noisy_sess.termination_complete is True
    finally:
        noisy_sess.close()

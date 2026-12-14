"""Synthetic Flutter contracts; no Docker, APK cases or external network required."""

from __future__ import annotations

from dataclasses import asdict
import hashlib
import importlib
import json
from pathlib import Path
import struct
from types import SimpleNamespace
import zipfile

import pytest

from fxapk.core.integrity import evidence_id
from fxapk.core.models import AnalysisConfig
from fxapk.report.json import _to_jsonable


@pytest.fixture
def flutter(monkeypatch):
    pytest.importorskip("elftools")
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-flutter/src"))
    return SimpleNamespace(**{name: importlib.import_module("fxapk_flutter." + name) for name in
                              ("runtime", "evidence", "index", "projection", "detect", "plugin")})


def elf_bytes() -> bytes:
    raw = bytearray(0x1100)
    raw[:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<HHIQQQIHHHHHH", raw, 16, 3, 183, 1, 0, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 5, 0x100, 0x1000, 0x1000, 0x1000, 0x1000, 0x1000)
    struct.pack_into("<I", raw, 0x100, 0x94000004)
    return bytes(raw)


def outputs(root: Path):
    asm = root / "raw/asm/synthetic.dart"
    asm.parent.mkdir(parents=True)
    asm.write_text('''// lib: , url: package:synthetic/main.dart
class UploadService extends Object {
  _ uploadContacts(/* No info */) async {
    // ** addr: 0x1000, size: 0x10
    //     0x1000: bl              #0x1010
    // 0x1004: r1 = "https://example.invalid/api"
    // 0x1008: r2 = "contacts"
    // 0x100c: blr x0
  }
  _ post(/* No info */) {
    // ** addr: 0x1010, size: 0x10
    // 0x1010: r0 = "ok"
  }
}
''', encoding="utf-8")
    for name in ("pp.txt", "objs.txt"):
        (root / "raw" / name).write_text("synthetic pool", encoding="utf-8")


@pytest.fixture
def prepared(flutter, tmp_path, monkeypatch):
    r, e = flutter.runtime, flutter.evidence
    compatibility = {"dart_version": "0.0.0", "snapshot": "1" * 32, "abi": "android_arm64",
                     "compressed_pointers": True, "snapshot_flags": ["synthetic"]}
    binary = tmp_path / "tool"
    binary.write_bytes(b"synthetic-not-executable")
    entry = {**compatibility, "binary": str(binary), "binary_sha256": e.digest(binary), "image_id": "sha256:" + "2" * 64,
             "blutter_revision": "synthetic"}
    config = tmp_path / "toolchain.json"
    cache = tmp_path / "cache"
    e.save(config, {"schema_version": "fxapk-flutter-toolchain/1", "entries": [entry], "cache_dir": str(cache)})
    apks = []
    for n in (1, 2):
        apk = tmp_path / f"sample{n}.apk"
        with zipfile.ZipFile(apk, "w") as z:
            for member in e.MEMBERS:
                z.writestr(member, elf_bytes())
            z.writestr("identity.txt", str(n))
        apks.append(apk)
    executions = []
    def execute(root, *_):
        executions.append(root)
        outputs(root)
    monkeypatch.setattr(r, "inspect_pair", lambda *_: compatibility)
    monkeypatch.setattr(r.tools.shutil, "which", lambda _: "/usr/bin/synthetic-docker")
    monkeypatch.setattr(r, "docker_check", lambda *_: None)
    monkeypatch.setattr(r, "execute", execute)
    return SimpleNamespace(apks=apks, config=config, cache=cache, executions=executions, compatibility=compatibility, entry=entry)


def test_real_address_translation_and_calls(flutter, prepared, tmp_path):
    out = tmp_path / "out"
    result = flutter.runtime.analyze(prepared.apks[0], out, prepared.config)
    assert result["coverage"]["functions"] == 2
    assert result["coverage"]["raw_call_mismatches"] == 0
    assert result["coverage"]["unresolved_indirect_calls"] == 1
    match = flutter.index.query(out, symbol="UploadService.uploadContacts")["matches"][0]
    assert match["calls"][0]["verified"] == 1
    assert match["calls"][0]["target"] == 0x1010
    assert match["strings"][1]["value"] == "contacts"
    assert flutter.index.query(out, text="contacts")["matches"][0]["function"] == 0x1000


def test_cache_rebinds_each_apk_and_detects_tampering(flutter, prepared, tmp_path):
    first = flutter.runtime.analyze(prepared.apks[0], tmp_path / "one", prepared.config)
    second = flutter.runtime.analyze(prepared.apks[1], tmp_path / "two", prepared.config)
    assert second["cache_hit"] and not first["cache_hit"]
    assert first["source"]["apk_sha256"] != second["source"]["apk_sha256"]
    assert first["cache_key"] == second["cache_key"]
    assert first["coverage"]["index_version"] == "5"
    assert first["coverage"]["aot_unicode"]["status"] == "unavailable"
    assert second["coverage"]["aot_unicode"] == first["coverage"]["aot_unicode"]
    assert len(prepared.executions) == 1
    (prepared.cache / first["cache_key"] / "raw/pp.txt").write_text("changed")
    third = flutter.runtime.analyze(prepared.apks[0], tmp_path / "three", prepared.config)
    assert not third["cache_hit"] and third["cache_reason"] == "invalid_cache_recomputed"
    assert len(prepared.executions) == 2


def test_no_cache_actually_runs(flutter, prepared, tmp_path):
    flutter.runtime.analyze(prepared.apks[0], tmp_path / "one", prepared.config)
    result = flutter.runtime.analyze(prepared.apks[0], tmp_path / "two", prepared.config, use_cache=False)
    assert not result["cache_hit"] and len(prepared.executions) == 2


def test_attach_exact_apk_preserves_original_fields(flutter, prepared, tmp_path):
    root = tmp_path / "bundle"
    result = flutter.runtime.analyze(prepared.apks[0], root, prepared.config)
    report = tmp_path / "report.json"
    data = {"schema_version": "1.3", "meta": {"sample_sha256": result["source"]["apk_sha256"], "closure": {"status": "partial"}},
            "endpoints": [], "leads": [], "private_extension": {"keep": True}}
    flutter.evidence.save(report, data)
    before = report.read_bytes()
    flutter.projection.attach(root, report, tmp_path / "attached")
    updated = flutter.evidence.load(tmp_path / "attached/report.json")
    assert report.read_bytes() == before
    assert updated["private_extension"] == data["private_extension"]
    assert updated["meta"]["closure"] == data["meta"]["closure"]
    assert updated["endpoints"][0]["evidences"][0]["source"] == "derived-native"
    expected = {
        ev["location"]: ev
        for ep in flutter.projection.project(
            tmp_path / "attached/flutter" / result["cache_key"], "flutter/" + result["cache_key"]
        )["endpoints"]
        for ev in _to_jsonable(ep)["evidences"]
    }
    for evidence in updated["endpoints"][0]["evidences"]:
        assert evidence["source"] == "derived-native"
        assert evidence["reachability"] == "unknown"
        assert evidence["evidence_id"] == evidence_id(evidence["source"], evidence["location"])
        assert evidence["occurrence_id"] == expected[evidence["location"]]["occurrence_id"]
    assert updated["meta"]["flutter_analysis"]["runtime_observed"] is False
    data["meta"]["sample_sha256"] = "a" * 64
    flutter.evidence.save(report, data)
    with pytest.raises(flutter.evidence.FlutterError, match="report_apk_mismatch"):
        flutter.projection.attach(root, report, tmp_path / "wrong")
    assert not (tmp_path / "wrong").exists()


def test_raw_call_mismatch_not_verified(flutter, tmp_path):
    root = tmp_path / "bundle"
    (root / "input").mkdir(parents=True)
    (root / "input/libapp.so").write_bytes(elf_bytes().replace(struct.pack("<I", 0x94000004), struct.pack("<I", 0x94000008)))
    outputs(root)
    result = flutter.index.build(root)
    assert result["raw_call_mismatches"] == 1
    assert flutter.index.query(root, symbol="uploadContacts")["matches"][0]["calls"][0]["verified"] == 0


@pytest.mark.parametrize("field,value", [("snapshot", "x"), ("abi", "x"), ("compressed_pointers", False), ("snapshot_flags", [])])
def test_exact_compatibility_required(flutter, prepared, field, value):
    bad = {**prepared.compatibility, field: value}
    with pytest.raises(flutter.evidence.FlutterError, match="unsupported_snapshot"):
        flutter.runtime.select({"entries": [prepared.entry]}, bad)


def test_duplicate_toolchain_refused(flutter, prepared):
    with pytest.raises(flutter.evidence.FlutterError, match="ambiguous"):
        flutter.runtime.select({"entries": [prepared.entry, prepared.entry]}, prepared.compatibility)


def test_input_output_and_failure_boundaries(flutter, prepared, tmp_path, monkeypatch):
    out = tmp_path / "existing"
    out.mkdir()
    (out / "keep").write_text("keep")
    with pytest.raises(FileExistsError):
        flutter.runtime.analyze(prepared.apks[0], out, prepared.config)
    assert list(out.iterdir()) == [out / "keep"]
    monkeypatch.setattr(flutter.runtime, "execute", lambda *_: (_ for _ in ()).throw(flutter.evidence.FlutterError("analysis_timeout")))
    with pytest.raises(flutter.evidence.FlutterError, match="analysis_timeout"):
        flutter.runtime.analyze(prepared.apks[0], tmp_path / "timeout", prepared.config)
    assert flutter.evidence.load(tmp_path / "timeout/failure.json")["reason"] == "analysis_timeout"
    assert not (prepared.cache / "analysis.lock").exists()


@pytest.mark.parametrize("relative", ["../escape", "/absolute", "C:/outside", "a/../../escape", "a\\b"])
def test_path_escape_refused(flutter, tmp_path, relative):
    with pytest.raises(flutter.evidence.FlutterError):
        flutter.evidence.contained(tmp_path, relative)


def test_truncated_elf_and_missing_outputs(flutter, tmp_path):
    bad = tmp_path / "bad.so"
    bad.write_bytes(b"\x7fELF")
    with pytest.raises(flutter.evidence.FlutterError, match="invalid_flutter_elf"):
        flutter.detect.inspect_pair(bad, bad)
    with pytest.raises(flutter.evidence.FlutterError, match="required_output_missing"):
        flutter.index.build(tmp_path)


def test_bundle_tamper_rejected_before_query(flutter, prepared, tmp_path):
    root = tmp_path / "bundle"
    flutter.runtime.analyze(prepared.apks[0], root, prepared.config)
    (root / "raw/pp.txt").write_text("changed")
    with pytest.raises(flutter.evidence.FlutterError, match="bundle_incomplete_or_changed"):
        flutter.evidence.validate_bundle(root)


def test_stage_modes_and_missing_plugin(flutter, monkeypatch):
    from fxapk.core import flutter_analysis as stage
    from fxapk.core.pipeline import _PipelineState, _analysis_health
    state = _PipelineState(ctx=SimpleNamespace(apk_path="synthetic.apk"), config=AnalysisConfig(), platform="android", capabilities=set())
    state.meta["app_framework"] = {"identified": True, "name": "flutter", "own_code_libs": ["libapp.so"]}
    monkeypatch.setattr(stage, "discover_plugins", lambda names=None: ([], []))
    stage.run_flutter_stage(state)
    assert state.meta["flutter_analysis"]["reason"] == "plugin_not_installed"
    assert _analysis_health(state.analyzer_status)[0] == "failed"
    state.config.flutter = "off"
    stage.run_flutter_stage(state)
    assert state.meta["flutter_analysis"]["reason"] == "disabled"


def test_stage_uses_plugin_and_preserves_static_provenance(flutter, prepared, tmp_path, monkeypatch):
    from fxapk.core import flutter_analysis as stage
    from fxapk.core.pipeline import _PipelineState
    cfg = AnalysisConfig(out_dir=str(tmp_path / "pipeline"), flutter="required", flutter_toolchain=str(prepared.config))
    state = _PipelineState(ctx=SimpleNamespace(apk_path=str(prepared.apks[0]), sample_sha256=flutter.evidence.digest(prepared.apks[0])), config=cfg, platform="android", capabilities=set())
    state.meta["app_framework"] = {"identified": True, "name": "flutter"}
    monkeypatch.setattr(stage, "discover_plugins", lambda names=None: ([flutter.plugin.FlutterPlugin()], []))
    stage.run_flutter_stage(state)
    assert state.meta["flutter_analysis"]["status"] == "ok"
    assert asdict(state.endpoints[0])["evidences"][0]["reachability"] == "unknown"


def test_distribution_and_cli(flutter):
    import tomllib
    from typer.testing import CliRunner
    metadata = tomllib.loads((Path(__file__).parents[1] / "plugins/fxapk-flutter/pyproject.toml").read_text())
    assert metadata["project"]["entry-points"]["fxapk.plugins"]["flutter"] == "fxapk_flutter.plugin:plugin_factory"
    result = CliRunner().invoke(flutter.plugin.app, ["capabilities", "--toolchain", "missing-config.json"])
    assert result.exit_code == 1
    assert json.loads(result.stdout)["reason"] == "toolchain_not_configured"


def test_abstract_class_static_method_index(flutter, tmp_path):
    root = tmp_path / "bundle"
    (root / "input").mkdir(parents=True)
    (root / "input/libapp.so").write_bytes(elf_bytes())
    outputs(root)
    asm = root / "raw/asm/synthetic.dart"
    asm.write_text(asm.read_text().replace("class UploadService", "abstract class MasterConfig")
                   .replace("_ uploadContacts(/* No info */)", "static Future<void> init()"))
    flutter.index.build(root)
    assert flutter.index.query(root, symbol="MasterConfig.init")["matches"][0]["address"] == 0x1000


def test_anonymous_closure_signature(flutter, tmp_path):
    root = tmp_path / "bundle"
    (root / "input").mkdir(parents=True)
    (root / "input/libapp.so").write_bytes(elf_bytes())
    outputs(root)
    asm = root / "raw/asm/synthetic.dart"
    asm.write_text(asm.read_text().replace("_ uploadContacts(/* No info */)", "(/* No info */)"))
    flutter.index.build(root)
    assert flutter.index.query(root, symbol="closure@1000")["matches"][0]["address"] == 0x1000


def test_timeout_removes_only_owned_container(flutter, tmp_path, monkeypatch):
    from fxapk.core.proctree import OwnedRun
    calls = []
    entry = {"binary": str(tmp_path / "tool"), "image_id": "sha256:" + "a" * 64}
    def run(argv, **kwargs):
        calls.append(argv)
        if argv[1] == "run":
            return OwnedRun(None, "", "", True, True, True, True, ("timeout",))
        return OwnedRun(0, "", "", False, True, True, False, ())
    monkeypatch.setattr(flutter.runtime, "run_owned", run)
    with pytest.raises(flutter.evidence.FlutterError, match="analysis_timeout"):
        flutter.runtime.execute(tmp_path, entry, "docker", 1)
    run_args, cleanup = calls
    name = run_args[run_args.index("--name") + 1]
    assert cleanup == ["docker", "rm", "-f", name]
    assert run_args[run_args.index("--network") + 1] == "none"
    assert "--read-only" in run_args and "--pull" in run_args
    assert (tmp_path / "execution.json").is_file()


def test_missing_container_cleanup_is_not_success(flutter, tmp_path, monkeypatch):
    from fxapk.core.proctree import OwnedRun
    monkeypatch.setattr(flutter.runtime, "run_owned", lambda argv, **_: OwnedRun(
        0 if argv[1] == "run" else 1, "", "", False, True, True, False, ()))
    with pytest.raises(flutter.evidence.FlutterError, match="container_cleanup_failed"):
        flutter.runtime.execute(tmp_path, {"binary": str(tmp_path / "tool"), "image_id": "sha256:" + "a" * 64}, "docker", 1)


def test_digest_exposes_counts_not_raw_strings():
    from fxapk.report.digest import build_digest
    report = {"meta": {"flutter_analysis": {"status": "ok", "coverage": {"functions": 2, "source_namespaces": ["private"]},
                                              "compatibility": {"dart_version": "0.0.0"}}}, "leads": [], "endpoints": [], "findings": []}
    result = build_digest(report)["flutter_analysis"]
    assert result["functions"] == 2 and "private" not in str(result)


@pytest.mark.parametrize("encoded,decoded", [
    (r'"https://example.invalid/config\?app=demo"', "https://example.invalid/config?app=demo"),
    (r'"a\\?b"', "a\\?b"),
    (r'"a\'b"', "a'b"),
    ('"中文"', "中文"),
    (r'"a\nb"', "a\nb"),
])
def test_blutter_string_encoding(flutter, encoded, decoded):
    assert flutter.index.decode_string(encoded) == decoded


def test_unknown_string_escape_rejected(flutter):
    with pytest.raises(flutter.evidence.FlutterError, match="unsupported_string_escape"):
        flutter.index.decode_string(r'"\x00"')


@pytest.mark.parametrize("key,value", [("flutter", "bad"), ("flutter", []), ("flutter_timeout", True),
                                      ("flutter_timeout", 0), ("flutter_toolchain", 1)])
def test_parser_bridge_validates_flutter_config(key, value):
    from fxapk.core.parser_worker import _config_from_request
    config = asdict(AnalysisConfig())
    assert _config_from_request(config).flutter == "auto"
    config[key] = value
    with pytest.raises(ValueError, match="parser_invalid_request"):
        _config_from_request(config)


@pytest.mark.parametrize("bad_key", ["../../escaped", "/absolute", "x", None, 123])
def test_attach_rejects_unsafe_cache_key(flutter, prepared, tmp_path, bad_key):
    root = tmp_path / "bundle"
    flutter.runtime.analyze(prepared.apks[0], root, prepared.config)
    manifest = flutter.evidence.load(root / "manifest.json")
    manifest["cache_key"] = bad_key
    flutter.evidence.save(root / "manifest.json", manifest)
    report = tmp_path / "report.json"
    data = {"schema_version": "1.3",
            "meta": {"sample_sha256": manifest["source"]["apk_sha256"]},
            "endpoints": [], "leads": []}
    flutter.evidence.save(report, data)
    before = sorted(p.name for p in tmp_path.iterdir())
    out = tmp_path / "attached"
    with pytest.raises(flutter.evidence.FlutterError, match="invalid_cache_key"):
        flutter.projection.attach(root, report, out)
    assert not out.exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == before


def test_attach_reads_one_report_snapshot(flutter, prepared, tmp_path, monkeypatch):
    root = tmp_path / "bundle"
    result = flutter.runtime.analyze(prepared.apks[0], root, prepared.config)
    report = tmp_path / "report.json"
    data = {"schema_version": "1.3",
            "meta": {"sample_sha256": result["source"]["apk_sha256"], "closure": {"status": "partial"}},
            "endpoints": [], "leads": [], "private_extension": {"keep": True}}
    flutter.evidence.save(report, data)
    before = report.read_bytes()
    replaced = {"schema_version": "1.3", "meta": {"sample_sha256": "a" * 64},
                "endpoints": [], "leads": [], "private_extension": {"keep": False}}
    real_read = flutter.projection.read

    def swap(path, *args, **kwargs):
        raw = real_read(path, *args, **kwargs)
        flutter.evidence.save(report, replaced)
        return raw

    monkeypatch.setattr(flutter.projection, "read", swap)
    attached = tmp_path / "attached"
    flutter.projection.attach(root, report, attached)
    assert (attached / "source-report.json").read_bytes() == before
    updated = flutter.evidence.load(attached / "report.json")
    assert updated["private_extension"] == {"keep": True}
    assert updated["meta"]["flutter_analysis"]["source_report"]["sha256"] == hashlib.sha256(before).hexdigest()
    assert report.read_bytes() != before
    assert json.loads(report.read_bytes())["meta"]["sample_sha256"] == "a" * 64


def _stub_pipeline(monkeypatch, plugin=None):
    from fxapk.core import flutter_analysis as stage
    from fxapk.core import pipeline

    def _analyzers(state):
        state.meta["app_framework"] = {"identified": True, "name": "flutter"}
        state.meta.setdefault("analyzer_receipts", {})
        state.analyzer_status.append({"name": "synthetic", "status": "ran"})

    monkeypatch.setattr(pipeline, "_stage_run_analyzers", _analyzers)
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())
    monkeypatch.setattr(pipeline, "discover_enrichers", lambda: [])
    monkeypatch.setattr(stage, "discover_plugins", lambda names=None: ([plugin] if plugin else [], []))


def _fake_plugin(calls):
    from fxapk.core.models import Endpoint, Evidence

    class _FakePlugin:
        name = "flutter"

        def run_static(self, request):
            calls.append(request)
            return {
                "metadata": {"schema_version": "fxapk-flutter/1", "status": "ok", "runtime_observed": False,
                          "source": {"apk_sha256": request["expected_apk_sha256"]}},
                "endpoints": [
                    Endpoint(
                        value="https://example.invalid/api", kind="url",
                        evidences=[Evidence(source="derived-native", location="synthetic",
                                            structure_status="parsed", reference_status="static_literal",
                                            reachability="unknown")],
                    )
                ],
            }

    return _FakePlugin()


def test_pipeline_flutter_stage_runs_plugin(fake_ctx, tmp_path, monkeypatch):
    from fxapk.core import pipeline
    from fxapk.core.models import evidence_source_is_direct, has_case_evidence

    calls = []
    _stub_pipeline(monkeypatch, _fake_plugin(calls))
    fake_ctx.sample_sha256 = "a" * 64
    report = pipeline.run(fake_ctx, AnalysisConfig(online=False, flutter="required", out_dir=str(tmp_path)))
    assert report.meta["flutter_analysis"]["status"] == "ok"
    assert calls and calls[0]["apk"] == fake_ctx.apk_path
    candidate = next(e for e in report.endpoints if e.value == "https://example.invalid/api")
    assert evidence_source_is_direct(candidate.evidences[0].source) is False
    assert has_case_evidence(candidate.evidences) is False
    from fxapk.core.admission import evaluate_evidence
    assert evaluate_evidence(candidate.evidences[0], "closure_candidate").state == "review"
    assert evaluate_evidence(candidate.evidences[0], "passive_enrichment").state == "review"
    evidence = _to_jsonable(candidate)["evidences"][0]
    assert evidence["source"] == "derived-native" and evidence["reachability"] == "unknown"
    assert evidence["evidence_id"] == evidence_id("derived-native", "synthetic")


def test_pipeline_flutter_off_skips_plugin(fake_ctx, tmp_path, monkeypatch):
    from fxapk.core import pipeline

    calls = []
    _stub_pipeline(monkeypatch, _fake_plugin(calls))
    report = pipeline.run(fake_ctx, AnalysisConfig(online=False, flutter="off", out_dir=str(tmp_path)))
    assert calls == []
    assert report.meta["flutter_analysis"]["status"] == "skipped"
    assert report.meta["flutter_analysis"]["reason"] == "disabled"
    assert all(s["name"] != "flutter" for s in report.analyzer_status)
    assert all(e.value != "https://example.invalid/api" for e in report.endpoints)


def test_pipeline_flutter_missing_plugin_marks_partial(fake_ctx, tmp_path, monkeypatch):
    from fxapk.core import pipeline

    _stub_pipeline(monkeypatch)
    report = pipeline.run(fake_ctx, AnalysisConfig(online=False, flutter="auto", out_dir=str(tmp_path)))
    assert report.meta["flutter_analysis"]["status"] == "unavailable"
    assert report.meta["flutter_analysis"]["reason"] == "plugin_not_installed"
    statuses = {s["name"]: s["status"] for s in report.analyzer_status}
    assert statuses["synthetic"] == "ran" and statuses["flutter"] == "error"
    assert report.analysis_status == "partial"


def _stub_cli(monkeypatch, report):
    import fxapk.cli as cli
    import fxapk.core.pipeline as pipeline

    monkeypatch.setattr(cli, "_adb_owned_at_start", lambda: False)
    monkeypatch.setattr(cli.device, "has_device", lambda: False)
    monkeypatch.setattr(cli, "load_apk",
                        lambda *a, **k: SimpleNamespace(package_name="synthetic.test", extra_dex_report=None))
    monkeypatch.setattr(pipeline, "run", lambda ctx, config: report)


def test_cli_flutter_required_exit4_preserves_report(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from fxapk.cli import app
    from fxapk.core.models import Report

    report = Report(package_name="synthetic.test", meta={"flutter_analysis": {"status": "failed"}},
                    leads=[], endpoints=[], findings=[], analyzer_status=[], analysis_status="complete")
    _stub_cli(monkeypatch, report)
    apk = tmp_path / "synthetic.apk"
    apk.write_bytes(b"synthetic")
    out = tmp_path / "out-required"
    result = CliRunner().invoke(app, ["analyze", str(apk), "--offline", "--flutter", "required",
                                      "--fmt", "json", "--out", str(out)])
    assert result.exit_code == 4
    written = out / "synthetic.json"
    assert written.is_file()
    assert json.loads(written.read_bytes())["meta"]["flutter_analysis"]["status"] == "failed"


def test_cli_flutter_invalid_mode_exit2(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from fxapk.cli import app

    _stub_cli(monkeypatch, None)
    apk = tmp_path / "synthetic.apk"
    apk.write_bytes(b"synthetic")
    result = CliRunner().invoke(app, ["analyze", str(apk), "--offline", "--flutter", "bogus",
                                      "--out", str(tmp_path / "out-invalid")])
    assert result.exit_code == 2


def test_cli_flutter_auto_preserves_report_without_gate(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from fxapk.cli import app
    from fxapk.core.models import Report

    report = Report(package_name="synthetic.test", meta={"flutter_analysis": {"status": "failed"}},
                    leads=[], endpoints=[], findings=[], analyzer_status=[], analysis_status="complete")
    _stub_cli(monkeypatch, report)
    apk = tmp_path / "synthetic.apk"
    apk.write_bytes(b"synthetic")
    out = tmp_path / "out-auto"
    result = CliRunner().invoke(app, ["analyze", str(apk), "--offline", "--flutter", "auto",
                                    "--fmt", "json", "--out", str(out)])
    assert result.exit_code == 0
    assert json.loads((out / "synthetic.json").read_bytes())["meta"]["flutter_analysis"]["status"] == "failed"


@pytest.mark.parametrize("sub", ["attached", ""])
def test_attach_rejects_overlapping_output(flutter, prepared, tmp_path, monkeypatch, sub):
    root = tmp_path / "bundle"
    result = flutter.runtime.analyze(prepared.apks[0], root, prepared.config)
    report = tmp_path / "report.json"
    data = {"schema_version": "1.3",
            "meta": {"sample_sha256": result["source"]["apk_sha256"]},
            "endpoints": [], "leads": []}
    flutter.evidence.save(report, data)
    manifest_before = (root / "manifest.json").read_bytes()
    inventory_before = flutter.evidence.inventory(root)
    copied = []

    def _copy(*args, **kwargs):
        copied.append(args)
        raise AssertionError("copy should not be reached")

    monkeypatch.setattr(flutter.projection.shutil, "copytree", _copy)
    out = root / sub if sub else root
    with pytest.raises(flutter.evidence.FlutterError, match="overlapping_paths"):
        flutter.projection.attach(root, report, out)
    assert copied == []
    if sub:
        assert not out.exists()
    assert flutter.evidence.inventory(root) == inventory_before
    assert (root / "manifest.json").read_bytes() == manifest_before


@pytest.mark.parametrize("cache_kind", ["same", "inside", "parent"])
def test_analyze_rejects_overlapping_cache(flutter, prepared, tmp_path, monkeypatch, cache_kind):
    out = tmp_path / "out"
    cache = {"same": out, "inside": out / "cache", "parent": out.parent}[cache_kind]
    config = tmp_path / "toolchain-overlap.json"
    flutter.evidence.save(config, {"schema_version": "fxapk-flutter-toolchain/1",
                                   "entries": [prepared.entry], "cache_dir": str(cache)})
    monkeypatch.setattr(flutter.runtime, "execute",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("execute should not be reached")))
    with pytest.raises(flutter.evidence.FlutterError, match="overlapping_paths"):
        flutter.runtime.analyze(prepared.apks[0], out, config)
    assert not out.exists()
    assert prepared.executions == []
    assert not (cache / "analysis.lock").exists()


def test_pipeline_flutter_apk_identity_mismatch(flutter, prepared, fake_ctx, tmp_path, monkeypatch):
    from fxapk.core import pipeline

    _stub_pipeline(monkeypatch, flutter.plugin.FlutterPlugin())
    fake_ctx.apk_path = str(prepared.apks[1])
    fake_ctx.sample_sha256 = flutter.evidence.digest(prepared.apks[0])
    cfg = AnalysisConfig(online=False, flutter="required", out_dir=str(tmp_path / "pipeline"),
                         flutter_toolchain=str(prepared.config))
    report = pipeline.run(fake_ctx, cfg)
    assert report.meta["flutter_analysis"]["status"] == "failed"
    assert report.meta["flutter_analysis"]["reason"] == "apk_identity_mismatch"
    assert report.endpoints == []
    assert prepared.executions == []
    assert report.analysis_status == "partial"


def test_pipeline_flutter_rejects_dishonest_source(fake_ctx, tmp_path, monkeypatch):
    from fxapk.core import pipeline
    from fxapk.core.models import Endpoint, Evidence

    class _DishonestPlugin:
        name = "flutter"

        def run_static(self, request):
            return {
                "metadata": {"schema_version": "fxapk-flutter/1", "status": "ok", "runtime_observed": False,
                             "source": {"apk_sha256": "b" * 64}},
                "endpoints": [Endpoint(value="https://example.invalid/api", kind="url",
                                       evidences=[Evidence(source="derived-native", location="synthetic")])],
            }

    _stub_pipeline(monkeypatch, _DishonestPlugin())
    fake_ctx.sample_sha256 = "a" * 64
    report = pipeline.run(fake_ctx, AnalysisConfig(online=False, flutter="required", out_dir=str(tmp_path)))
    assert report.meta["flutter_analysis"]["status"] == "failed"
    assert report.meta["flutter_analysis"]["reason"] == "apk_identity_mismatch"
    assert all(e.value != "https://example.invalid/api" for e in report.endpoints)
    assert report.analysis_status == "partial"


def test_pipeline_flutter_missing_snapshot_identity(fake_ctx, tmp_path, monkeypatch):
    from fxapk.core import pipeline

    calls = []
    _stub_pipeline(monkeypatch, _fake_plugin(calls))
    report = pipeline.run(fake_ctx, AnalysisConfig(online=False, flutter="required", out_dir=str(tmp_path)))
    assert calls == []
    assert report.meta["flutter_analysis"]["status"] == "unavailable"
    assert report.meta["flutter_analysis"]["reason"] == "snapshot_identity_missing"


@pytest.mark.parametrize("dynamic", [False, True])
def test_cli_input_changed_preserves_snapshot(tmp_path, monkeypatch, dynamic):
    from typer.testing import CliRunner

    import fxapk.cli as cli
    from fxapk.cli import app
    from fxapk.core.models import Report

    original = hashlib.sha256(b"original").hexdigest()
    replaced = hashlib.sha256(b"replaced").hexdigest()
    report = Report(package_name="synthetic.test", meta={"flutter_analysis": {"status": "ok"}},
                    leads=[], endpoints=[], findings=[], analyzer_status=[], analysis_status="complete")
    _stub_cli(monkeypatch, report)
    monkeypatch.setattr(cli, "load_apk",
                        lambda *a, **k: SimpleNamespace(package_name="synthetic.test",
                                                       extra_dex_report=None,
                                                       sample_sha256=original))
    apk = tmp_path / "synthetic.apk"
    apk.write_bytes(b"replaced")
    out = tmp_path / "out-changed"
    dynamic_calls = []
    monkeypatch.setattr(cli.device, "has_device", lambda: True)
    monkeypatch.setattr(cli, "_run_dynamic_after_static", lambda *a, **k: dynamic_calls.append(a))
    result = CliRunner().invoke(app, ["analyze", str(apk), "--offline", "--flutter", "auto",
                                      "--fmt", "json", "--out", str(out)] + (["--dynamic"] if dynamic else []))
    assert result.exit_code == 4
    assert dynamic_calls == []
    saved = json.loads((out / "synthetic.json").read_bytes())
    assert saved["meta"]["sample_sha256"] == original
    manifest = saved["meta"]["evidence_manifest"]
    assert manifest["sha256"] == original
    assert manifest["post_analysis_sha256"] == replaced
    assert manifest["md5"] == "" and manifest["sha1"] == "" and manifest["size"] == 0
    assert manifest["status"] == "input_changed"
    assert saved["analysis_status"] == "failed"
    assert saved["completeness"] == 0.0


def test_index_ignores_payloads_inside_strings(flutter, tmp_path):
    root = tmp_path / "bundle"
    (root / "input").mkdir(parents=True)
    (root / "input/libapp.so").write_bytes(elf_bytes())
    outputs(root)
    asm = root / "raw/asm/synthetic.dart"
    asm.write_text(asm.read_text().replace(
        "    // 0x1010: r0 = \"ok\"",
        "    // 0x1010: r0 = \"// 0x1000: bl #0x1010\"\n"
        "    // 0x1014: r1 = \"// ** addr: 0x2000, size: 0x10\"\n"
        "    // 0x1018: r2 = \"blr x0\"\n"
        "    // 0x101c: r3 = \"https://example.invalid/post\""))
    result = flutter.index.build(root)
    assert result["functions"] == 2
    assert result["direct_calls"] == 1
    assert result["unresolved_indirect_calls"] == 1
    assert result["index_version"] == "5"
    post = flutter.index.query(root, symbol="UploadService.post")["matches"][0]
    assert post["calls"] == []
    url = flutter.index.query(root, text="https://example.invalid/post")["matches"][0]
    assert url["function"] == 0x1010 and url["address"] == 0x101c
    upload = flutter.index.query(root, symbol="UploadService.uploadContacts")["matches"][0]
    assert upload["calls"][0]["verified"] == 1


def test_index_rejects_callsite_outside_function_range(flutter, tmp_path):
    root = tmp_path / "bundle"
    (root / "input").mkdir(parents=True)
    (root / "input/libapp.so").write_bytes(elf_bytes())
    outputs(root)
    asm = root / "raw/asm/synthetic.dart"
    asm.write_text(asm.read_text().replace(
        "    // 0x1010: r0 = \"ok\"",
        "    // 0x1000: bl #0x1010\n    // 0x1010: r0 = \"ok\""))
    result = flutter.index.build(root)
    assert result["raw_call_mismatches"] == 1
    post = flutter.index.query(root, symbol="UploadService.post")["matches"][0]
    assert post["calls"][0]["verified"] == 0
    upload = flutter.index.query(root, symbol="UploadService.uploadContacts")["matches"][0]
    assert upload["calls"][0]["verified"] == 1


def _synthetic_aot_apk(tmp_path: Path, name: str, strings: list[tuple[bytes, bool]], *, include_arm64: bool = True) -> tuple[Path, str]:
    from tests.test_flutter_unicode import _build_multi_string_elf

    apk = tmp_path / name
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_STORED) as z:
        if include_arm64:
            z.writestr("lib/arm64-v8a/libapp.so", _build_multi_string_elf(strings))
            z.writestr("lib/arm64-v8a/libflutter.so", elf_bytes())
        else:
            z.writestr("lib/armeabi-v7a/libapp.so", b"\x7fELF")
        z.writestr("AndroidManifest.xml", b"synthetic")
    return apk, hashlib.sha256(apk.read_bytes()).hexdigest()


def test_docker_free_auto_fallback_extracts_static_candidates_and_hides_terms_in_digest(
    flutter, fake_ctx, tmp_path, monkeypatch
):
    from fxapk.core import pipeline
    from fxapk.core.admission import evaluate_evidence
    from fxapk.core.models import evidence_source_is_direct, has_case_evidence
    from fxapk.report.digest import build_digest
    from fxapk.report.json import to_dict

    apk, apk_sha = _synthetic_aot_apk(
        tmp_path,
        "flutter-aot-auto.apk",
        [
            (b"https://api.portal-alpha.test/v1/recharge", False),
            ("账户充值管理".encode("utf-16-le"), True),
            ("返回".encode("utf-16-le"), True),  # Flutter tooltip filtered
        ],
    )
    monkeypatch.setenv("FXAPK_FLUTTER_TOOLCHAIN", str(tmp_path / "nonexistent-toolchain.json"))
    _stub_pipeline(monkeypatch, flutter.plugin.FlutterPlugin())
    fake_ctx.apk_path = str(apk)
    fake_ctx.sample_sha256 = apk_sha

    report = pipeline.run(fake_ctx, AnalysisConfig(online=False, flutter="auto", out_dir=str(tmp_path / "out")))
    fa = report.meta["flutter_analysis"]
    assert fa["status"] == "partial"
    assert fa["mode"] == "aot_static_only"
    assert fa["reason"] == "toolchain_not_configured_aot_static_fallback"
    assert fa["runtime_observed"] is False
    assert fa["extracted_url_count"] == 1
    assert fa["business_term_count"] == 1
    assert fa["business_terms"] == ["账户充值管理"]
    assert fa["aot_unicode"]["status"] == "partial"

    statuses = {row["name"]: row["status"] for row in report.analyzer_status}
    assert statuses["flutter"] == "ran"

    ep = next(e for e in report.endpoints if e.value == "https://api.portal-alpha.test/v1/recharge")
    ev = ep.evidences[0]
    assert ev.source == "derived-native"
    assert ev.location.startswith("lib/arm64-v8a/libapp.so@0x")
    assert "#str0:latin1+c0" in ev.location
    assert ev.locator["member"] == "lib/arm64-v8a/libapp.so"
    assert ev.locator["string_index"] == 0
    assert ev.locator["encoding"] == "latin1"
    assert ev.structure_status == "parsed"
    assert ev.reference_status == "static_literal"
    assert ev.reachability == "unknown"
    assert ev.provenance["producer"] == "fxapk-flutter"
    assert ev.provenance["mode"] == "aot_static_only"
    assert ev.provenance["basis"] == "derived_static"
    assert ev.provenance["runtime_observed"] is False
    assert ev.provenance["apk_sha256"] == apk_sha
    assert evidence_source_is_direct(ev.source) is False
    assert has_case_evidence(ep.evidences) is False
    assert evaluate_evidence(ev, "closure_candidate").state == "review"

    # Digest must NEVER leak raw business_terms
    digest = build_digest(to_dict(report))
    assert "账户充值管理" not in json.dumps(digest["flutter_analysis"], ensure_ascii=False)
    assert digest["flutter_analysis"]["status"] == "partial"
    assert digest["flutter_analysis"]["runtime_observed"] is False

    # Corpus view includes flutter_analysis.business_terms for downstream classification
    from fxapk.analyzers.classify import _build_corpus
    assert "账户充值管理" in _build_corpus(report, report.meta)


def test_docker_free_fallback_arm64_absent_and_identity_mismatch(flutter, tmp_path, monkeypatch):
    monkeypatch.setenv("FXAPK_FLUTTER_TOOLCHAIN", str(tmp_path / "nonexistent-toolchain.json"))
    plugin = flutter.plugin.FlutterPlugin()

    apk32, sha32 = _synthetic_aot_apk(tmp_path, "flutter-32bit.apk", [], include_arm64=False)
    res32 = plugin.run_static({
        "apk": str(apk32),
        "out_dir": str(tmp_path / "out32"),
        "toolchain": None,
        "timeout": 60,
        "expected_apk_sha256": sha32,
    })
    assert res32["metadata"]["status"] == "unavailable"
    assert res32["metadata"]["mode"] == "aot_static_only"
    assert res32["metadata"]["reason"] == "arm64_libapp_not_present"
    assert res32["metadata"]["runtime_observed"] is False
    assert res32["endpoints"] == []
    assert res32["metadata"]["business_terms"] == []

    # Mixed-ABI APK (arm64 libapp.so + x86 libflutter.so, missing arm64 libflutter.so) MUST fail closed
    from tests.test_flutter_unicode import _build_multi_string_elf

    mixed_apk = tmp_path / "flutter-mixed-abi.apk"
    with zipfile.ZipFile(mixed_apk, "w", compression=zipfile.ZIP_STORED) as z:
        z.writestr(
            "lib/arm64-v8a/libapp.so",
            _build_multi_string_elf([(b"https://api.portal-alpha.test/v1/mixed", False)]),
        )
        z.writestr("lib/x86/libflutter.so", elf_bytes())
        z.writestr("AndroidManifest.xml", b"synthetic")
    mixed_sha = hashlib.sha256(mixed_apk.read_bytes()).hexdigest()
    res_mixed = plugin.run_static({
        "apk": str(mixed_apk),
        "out_dir": str(tmp_path / "out-mixed"),
        "toolchain": None,
        "timeout": 60,
        "expected_apk_sha256": mixed_sha,
    })
    assert res_mixed["metadata"]["status"] == "unavailable"
    assert res_mixed["metadata"]["reason"] == "arm64_flutter_engine_missing"
    assert res_mixed["endpoints"] == []
    assert res_mixed["metadata"]["business_terms"] == []

    # Wrong SHA-256 MUST fail closed
    mismatch = plugin.run_static({
        "apk": str(apk32),
        "out_dir": str(tmp_path / "out-bad"),
        "toolchain": None,
        "timeout": 60,
        "expected_apk_sha256": "0" * 64,
    })
    assert mismatch["metadata"]["status"] == "failed"
    assert mismatch["metadata"]["reason"] == "apk_identity_mismatch"
    assert mismatch["endpoints"] == []


def test_required_mode_still_fails_without_blutter_toolchain(flutter, fake_ctx, tmp_path, monkeypatch):
    from fxapk.analyzers.classify import _build_corpus
    from fxapk.core import pipeline
    from fxapk.core.models import Endpoint, Evidence

    apk, apk_sha = _synthetic_aot_apk(
        tmp_path,
        "flutter-required.apk",
        [
            (b"https://api.portal-alpha.test/v1/ping", False),
            ("个人借款额度".encode("utf-16-le"), True),
        ],
    )
    monkeypatch.setenv("FXAPK_FLUTTER_TOOLCHAIN", str(tmp_path / "nonexistent-toolchain.json"))
    _stub_pipeline(monkeypatch, flutter.plugin.FlutterPlugin())
    fake_ctx.apk_path = str(apk)
    fake_ctx.sample_sha256 = apk_sha

    report = pipeline.run(fake_ctx, AnalysisConfig(online=False, flutter="required", out_dir=str(tmp_path / "out")))
    assert report.meta["flutter_analysis"]["status"] == "partial"
    assert report.meta["flutter_analysis"]["admitted"] is False
    # Rejected required-mode fallback MUST strip business_terms so classifier cannot ingest them
    assert "business_terms" not in report.meta["flutter_analysis"]
    assert "个人借款额度" not in _build_corpus(report, report.meta)
    statuses = {row["name"]: row["status"] for row in report.analyzer_status}
    assert statuses["flutter"] == "error"
    assert report.endpoints == []
    assert report.analysis_status == "partial"

    # Even with a direct /loan/apply URL, stripped required-mode terms MUST NOT push into classification
    report.endpoints.append(
        Endpoint(
            value="https://api.example.test/loan/apply",
            kind="url",
            evidences=[Evidence(source="dex", location="classes.dex")],
        )
    )
    from fxapk.analyzers.classify import classify_app

    classify_app(report)
    assert report.meta["app_classification"]["type"] == "未定"


def test_benign_flutter_app_has_zero_primary_and_zero_review_false_positives(
    flutter, fake_ctx, tmp_path, monkeypatch
):
    from fxapk.core import pipeline
    from fxapk.core.sideload_correlator import assess_sideload
    from fxapk.report.json import to_dict

    apk, apk_sha = _synthetic_aot_apk(
        tmp_path,
        "flutter-benign-notes.apk",
        [
            (b"https://api.notes-app.example.com/v1/sync", False),
            ("我的云端笔记本".encode("utf-16-le"), True),
            ("天气预报查询".encode("utf-16-le"), True),
            ("个人资料设置".encode("utf-16-le"), True),
        ],
    )
    monkeypatch.setenv("FXAPK_FLUTTER_TOOLCHAIN", str(tmp_path / "nonexistent-toolchain.json"))
    _stub_pipeline(monkeypatch, flutter.plugin.FlutterPlugin())
    fake_ctx.apk_path = str(apk)
    fake_ctx.sample_sha256 = apk_sha

    report = pipeline.run(fake_ctx, AnalysisConfig(online=False, flutter="auto", out_dir=str(tmp_path / "out")))
    assert report.meta["flutter_analysis"]["status"] == "partial"
    assert report.meta["app_classification"]["type"] == "未定"

    apk_report = to_dict(report)
    web_report = {
        "analysis_status": "complete",
        "meta": {"web_sideload_surface": {}},
        "endpoints": [{"kind": "url", "value": "https://notes-app.example.com/download"}],
        "findings": [],
        "leads": [],
    }
    assessment = assess_sideload(web_report=web_report, apk_report=apk_report)
    assert assessment["primary"]["triggered"] is False
    assert assessment["review"]["triggered"] is False


def test_classify_app_quarantines_derived_only_flutter_lead_and_ignores_failed_status():
    from fxapk.analyzers.classify import _build_corpus, classify_app
    from fxapk.core.leads import quarantine_reference_only_leads
    from fxapk.core.models import (
        ADVICE_INVESTIGATE,
        ADVICE_REVIEW,
        DOWNGRADE_EVIDENCE_SCOPE,
        Confidence,
        Endpoint,
        Evidence,
        Report,
        has_case_evidence,
    )

    # (a) Failed flutter_analysis status MUST NOT feed business_terms into corpus.
    failed_report = Report(
        package_name="com.example.failed.flutter",
        meta={"flutter_analysis": {"status": "failed", "business_terms": ["个人借款额度"]}},
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status=[],
    )
    assert "个人借款额度" not in _build_corpus(failed_report, failed_report.meta)

    # (b) Threshold crossed ONLY via derived-native endpoint + flutter_analysis.business_terms
    #     MUST be quarantined as ADVICE_REVIEW / LOW / DOWNGRADE_EVIDENCE_SCOPE.
    derived_report = Report(
        package_name="com.example.derived.flutter",
        meta={"flutter_analysis": {"status": "partial", "business_terms": ["个人借款额度"]}},
        leads=[],
        endpoints=[
            Endpoint(
                value="https://api.example.test/loan/apply",
                kind="url",
                evidences=[Evidence(source="derived-native", location="lib/arm64-v8a/libapp.so")],
            )
        ],
        findings=[],
        analyzer_status=[],
    )
    classify_app(derived_report)
    quarantine_reference_only_leads(derived_report.leads, derived_report.endpoints)
    assert len(derived_report.leads) == 1
    lead = derived_report.leads[0]
    assert lead.advice == ADVICE_REVIEW
    assert lead.confidence is Confidence.LOW
    assert DOWNGRADE_EVIDENCE_SCOPE in lead.downgrades
    assert has_case_evidence(lead.source_refs) is False

    # (c) Direct case evidence meeting threshold independently remains ADVICE_INVESTIGATE.
    direct_report = Report(
        package_name="com.example.direct.flutter",
        meta={
            "dangerous_matched": ["READ_CONTACTS", "READ_SMS"],
            "flutter_analysis": {"status": "partial", "business_terms": ["个人借款额度"]},
        },
        leads=[],
        endpoints=[
            Endpoint(
                value="https://api.example.test/loan/apply",
                kind="url",
                evidences=[Evidence(source="dex", location="classes.dex")],
            )
        ],
        findings=[],
        analyzer_status=[],
    )
    classify_app(direct_report)
    assert len(direct_report.leads) == 1
    direct_lead = direct_report.leads[0]
    assert direct_lead.advice == ADVICE_INVESTIGATE
    assert has_case_evidence(direct_lead.source_refs) is True


def test_fallback_propagates_unavailable_cleartext_decompression_and_older_core(
    flutter, fake_ctx, tmp_path, monkeypatch
):
    import builtins
    import zlib
    from fxapk.core import pipeline
    from fxapk.report.digest import build_digest
    from fxapk.report.json import to_dict
    from tests.test_flutter_unicode import _build_multi_string_elf

    monkeypatch.setenv("FXAPK_FLUTTER_TOOLCHAIN", str(tmp_path / "nonexistent-toolchain.json"))
    plugin = flutter.plugin.FlutterPlugin()

    # (a) Cleartext flag: http:// and ws:// MUST set is_cleartext=True; https:// and wss:// False.
    apk_clear, sha_clear = _synthetic_aot_apk(
        tmp_path,
        "flutter-cleartext.apk",
        [
            (b"http://203.0.113.10/plain", False),
            (b"ws://198.51.100.20/sock", False),
            (b"https://api.example.test/tls", False),
            (b"wss://api.example.test/wss", False),
        ],
    )
    res_clear = plugin.run_static({
        "apk": str(apk_clear),
        "out_dir": str(tmp_path / "out-clear"),
        "toolchain": None,
        "timeout": 60,
        "expected_apk_sha256": sha_clear,
    })
    by_url = {ep.value: ep for ep in res_clear["endpoints"]}
    assert by_url["http://203.0.113.10/plain"].is_cleartext is True
    assert by_url["ws://198.51.100.20/sock"].is_cleartext is True
    assert by_url["https://api.example.test/tls"].is_cleartext is False
    assert by_url["wss://api.example.test/wss"].is_cleartext is False

    # (b) Unavailable AOT extraction (unverified snapshot hash) MUST return status="unavailable",
    #     degrade pipeline analysis_status to "partial", and expose failure reason in digest.
    bad_snap_apk = tmp_path / "flutter-bad-snap.apk"
    with zipfile.ZipFile(bad_snap_apk, "w", compression=zipfile.ZIP_STORED) as z:
        z.writestr(
            "lib/arm64-v8a/libapp.so",
            _build_multi_string_elf([(b"https://api.example.test/v1", False)], snapshot=b"deadbeef" * 4),
        )
        z.writestr("lib/arm64-v8a/libflutter.so", elf_bytes())
        z.writestr("AndroidManifest.xml", b"synthetic")
    bad_snap_sha = hashlib.sha256(bad_snap_apk.read_bytes()).hexdigest()
    _stub_pipeline(monkeypatch, plugin)
    fake_ctx.apk_path = str(bad_snap_apk)
    fake_ctx.sample_sha256 = bad_snap_sha
    report = pipeline.run(fake_ctx, AnalysisConfig(online=False, flutter="auto", out_dir=str(tmp_path / "out-bad-snap")))
    assert report.meta["flutter_analysis"]["status"] == "unavailable"
    assert report.meta["flutter_analysis"]["reason"] == "unsupported_snapshot"
    statuses = {row["name"]: row["status"] for row in report.analyzer_status}
    assert statuses["flutter"] == "error"
    assert report.analysis_status == "partial"
    assert report.completeness < 1.0
    digest = build_digest(to_dict(report))
    assert digest["flutter_analysis"]["status"] == "unavailable"
    assert digest["flutter_analysis"]["reason"] == "unsupported_snapshot"

    # (c) Decompression error (zlib.error) reading libapp.so MUST return stable archive_decode_failed receipt.
    with monkeypatch.context() as mp:
        def _boom_read(self, name, cap):
            raise zlib.error("corrupt deflate stream")

        mp.setattr(flutter.plugin._StreamingApkZip, "read", _boom_read)
        res_zlib = plugin.run_static({
            "apk": str(apk_clear),
            "out_dir": str(tmp_path / "out-zlib"),
            "toolchain": None,
            "timeout": 60,
            "expected_apk_sha256": sha_clear,
        })
    assert res_zlib["metadata"]["status"] == "unavailable"
    assert res_zlib["metadata"]["reason"] == "archive_decode_failed"
    assert res_zlib["endpoints"] == []
    assert res_zlib["metadata"]["business_terms"] == []

    # (d) Older core lacking evidence_archive MUST return explicit unsupported_core without breaking plugin import.
    real_import = builtins.__import__
    with monkeypatch.context() as mp:
        def _no_evidence_archive(name, globals=None, locals=None, fromlist=(), level=0):
            if name == "fxapk.core.evidence_archive":
                raise ImportError("missing on older core")
            return real_import(name, globals, locals, fromlist, level)

        mp.setattr(builtins, "__import__", _no_evidence_archive)
        res_old = plugin.run_static({
            "apk": str(apk_clear),
            "out_dir": str(tmp_path / "out-old"),
            "toolchain": None,
            "timeout": 60,
            "expected_apk_sha256": sha_clear,
        })
    assert res_old["metadata"]["status"] == "unavailable"
    assert res_old["metadata"]["reason"] == "unsupported_core"
    assert res_old["endpoints"] == []


def test_fallback_validates_arm64_flutter_engine_elf_and_streams_large_apk_under_16mb(
    flutter, tmp_path, monkeypatch
):
    import tracemalloc
    from tests.test_flutter_unicode import _build_multi_string_elf

    monkeypatch.setenv("FXAPK_FLUTTER_TOOLCHAIN", str(tmp_path / "nonexistent-toolchain.json"))
    plugin = flutter.plugin.FlutterPlugin()
    valid_libapp = _build_multi_string_elf([(b"https://api.portal-alpha.test/v1/stream", False)])

    # (a) 0-byte libflutter.so MUST fail closed as arm64_flutter_engine_invalid.
    zero_engine_apk = tmp_path / "flutter-zero-engine.apk"
    with zipfile.ZipFile(zero_engine_apk, "w", compression=zipfile.ZIP_STORED) as z:
        z.writestr("lib/arm64-v8a/libapp.so", valid_libapp)
        z.writestr("lib/arm64-v8a/libflutter.so", b"")
        z.writestr("AndroidManifest.xml", b"synthetic")
    res_zero = plugin.run_static({
        "apk": str(zero_engine_apk),
        "out_dir": str(tmp_path / "out-zero"),
        "toolchain": None,
        "timeout": 60,
        "expected_apk_sha256": hashlib.sha256(zero_engine_apk.read_bytes()).hexdigest(),
    })
    assert res_zero["metadata"]["status"] == "unavailable"
    assert res_zero["metadata"]["reason"] == "arm64_flutter_engine_invalid"
    assert res_zero["endpoints"] == [] and res_zero["metadata"]["business_terms"] == []

    # (b) x86-64 ELF renamed into lib/arm64-v8a/libflutter.so MUST fail closed.
    x86_64_elf = bytearray(elf_bytes())
    struct.pack_into("<H", x86_64_elf, 18, 62)  # EM_X86_64 instead of EM_AARCH64 (183)
    wrong_arch_apk = tmp_path / "flutter-x86-64-engine.apk"
    with zipfile.ZipFile(wrong_arch_apk, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("lib/arm64-v8a/libapp.so", valid_libapp)
        z.writestr("lib/arm64-v8a/libflutter.so", bytes(x86_64_elf))
        z.writestr("AndroidManifest.xml", b"synthetic")
    res_wrong = plugin.run_static({
        "apk": str(wrong_arch_apk),
        "out_dir": str(tmp_path / "out-wrong-arch"),
        "toolchain": None,
        "timeout": 60,
        "expected_apk_sha256": hashlib.sha256(wrong_arch_apk.read_bytes()).hexdigest(),
    })
    assert res_wrong["metadata"]["status"] == "unavailable"
    assert res_wrong["metadata"]["reason"] == "arm64_flutter_engine_invalid"
    assert res_wrong["endpoints"] == [] and res_wrong["metadata"]["business_terms"] == []

    # (c) 32 MiB APK with tiny Flutter libs MUST stream without full-APK buffering (peak < 16 MiB).
    big_apk = tmp_path / "flutter-32mb-stream.apk"
    pad_chunk = b"P" * (1024 * 1024)
    with zipfile.ZipFile(big_apk, "w", compression=zipfile.ZIP_STORED) as z:
        with z.open("assets/padding.bin", "w") as dst:
            for _ in range(32):
                dst.write(pad_chunk)
        z.writestr("lib/arm64-v8a/libapp.so", valid_libapp, compress_type=zipfile.ZIP_DEFLATED)
        z.writestr("lib/arm64-v8a/libflutter.so", elf_bytes(), compress_type=zipfile.ZIP_DEFLATED)
        z.writestr("AndroidManifest.xml", b"synthetic")
    big_hasher = hashlib.sha256()
    with big_apk.open("rb") as fh:
        for block in iter(lambda: fh.read(256 * 1024), b""):
            big_hasher.update(block)
    big_sha = big_hasher.hexdigest()

    tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        res_big = plugin.run_static({
            "apk": str(big_apk),
            "out_dir": str(tmp_path / "out-big"),
            "toolchain": None,
            "timeout": 60,
            "expected_apk_sha256": big_sha,
        })
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert res_big["metadata"]["status"] == "partial"
    assert [ep.value for ep in res_big["endpoints"]] == ["https://api.portal-alpha.test/v1/stream"]
    assert peak_bytes < 16 * 1024 * 1024, f"Expected streaming peak < 16 MiB, got {peak_bytes / (1024 * 1024):.2f} MiB"

    # (d) Mid-read chunk tampering after Pass-1 SHA-256 verification MUST fail closed as apk_input_changed.
    real_load_chunk = flutter.plugin._VerifiedChunkStream._load_chunk

    def _tampered_chunk(self, idx):
        self._chunk_digests[idx] = b"\x00" * 32
        return real_load_chunk(self, idx)

    with monkeypatch.context() as mp:
        mp.setattr(flutter.plugin._VerifiedChunkStream, "_load_chunk", _tampered_chunk)
        res_tamper = plugin.run_static({
            "apk": str(big_apk),
            "out_dir": str(tmp_path / "out-tamper"),
            "toolchain": None,
            "timeout": 60,
            "expected_apk_sha256": big_sha,
        })
    assert res_tamper["metadata"]["status"] == "failed"
    assert res_tamper["metadata"]["reason"] == "apk_input_changed"
    assert res_tamper["endpoints"] == []


def test_blutter_cache_invalidates_when_aot_unicode_grammar_version_changes(
    flutter, prepared, tmp_path, monkeypatch
):
    aot_mod = importlib.import_module("fxapk_flutter.aot_unicode")
    first = flutter.runtime.analyze(prepared.apks[0], tmp_path / "v1", prepared.config)
    assert not first["cache_hit"] and len(prepared.executions) == 1

    # Same grammar version hits cache
    second = flutter.runtime.analyze(prepared.apks[0], tmp_path / "v1-hit", prepared.config)
    assert second["cache_hit"] and second["cache_key"] == first["cache_key"]
    assert len(prepared.executions) == 1

    # Bumping AOT_UNICODE_GRAMMAR_VERSION MUST invalidate cache key and recompute coverage
    monkeypatch.setattr(aot_mod, "AOT_UNICODE_GRAMMAR_VERSION", "aot-unicode/999")
    third = flutter.runtime.analyze(prepared.apks[0], tmp_path / "v2", prepared.config)
    assert not third["cache_hit"] and third["cache_key"] != first["cache_key"]
    assert len(prepared.executions) == 2


def test_round3_engine_elf_crc_zip64_empty_zip_single_buffer_evidence_id_and_partial_gate(
    flutter, fake_ctx, tmp_path, monkeypatch
):
    import tracemalloc
    from fxapk.analyzers.classify import _build_corpus
    from fxapk.core import pipeline
    from fxapk.core.models import Endpoint, Evidence
    from tests.test_flutter_unicode import _build_multi_string_elf

    monkeypatch.setenv("FXAPK_FLUTTER_TOOLCHAIN", str(tmp_path / "nonexistent-toolchain.json"))
    plugin = flutter.plugin.FlutterPlugin()
    valid_libapp = _build_multi_string_elf([
        (b"https://first.example.test/v1", False),
        ("https://second.example.test/v2，https://third.example.test/v3".encode("utf-16-le"), True),
    ])

    # (7a) Truncated 64-byte ELF declaring phdr beyond EOF MUST fail closed.
    truncated_engine = elf_bytes()[:64]
    trunc_apk = tmp_path / "flutter-trunc-engine.apk"
    with zipfile.ZipFile(trunc_apk, "w", compression=zipfile.ZIP_STORED) as z:
        z.writestr("lib/arm64-v8a/libapp.so", valid_libapp)
        z.writestr("lib/arm64-v8a/libflutter.so", truncated_engine)
        z.writestr("AndroidManifest.xml", b"synthetic")
    res_trunc = plugin.run_static({
        "apk": str(trunc_apk),
        "out_dir": str(tmp_path / "out-trunc"),
        "toolchain": None,
        "timeout": 60,
        "expected_apk_sha256": hashlib.sha256(trunc_apk.read_bytes()).hexdigest(),
    })
    assert res_trunc["metadata"]["status"] == "unavailable"
    assert res_trunc["metadata"]["reason"] == "arm64_flutter_engine_invalid"
    assert res_trunc["endpoints"] == []

    # (7b) ET_EXEC (non-shared-object) engine MUST fail closed.
    exec_engine = bytearray(elf_bytes())
    struct.pack_into("<H", exec_engine, 16, 2)  # ET_EXEC instead of ET_DYN (3)
    exec_apk = tmp_path / "flutter-exec-engine.apk"
    with zipfile.ZipFile(exec_apk, "w", compression=zipfile.ZIP_STORED) as z:
        z.writestr("lib/arm64-v8a/libapp.so", valid_libapp)
        z.writestr("lib/arm64-v8a/libflutter.so", bytes(exec_engine))
        z.writestr("AndroidManifest.xml", b"synthetic")
    res_exec = plugin.run_static({
        "apk": str(exec_apk),
        "out_dir": str(tmp_path / "out-exec"),
        "toolchain": None,
        "timeout": 60,
        "expected_apk_sha256": hashlib.sha256(exec_apk.read_bytes()).hexdigest(),
    })
    assert res_exec["metadata"]["status"] == "unavailable"
    assert res_exec["metadata"]["reason"] == "arm64_flutter_engine_invalid"
    assert res_exec["endpoints"] == []

    # (7c) Engine with bad ZIP CRC (stored) MUST fail closed during full streaming CRC verification.
    bad_crc_apk = tmp_path / "flutter-bad-engine-crc.apk"
    with zipfile.ZipFile(bad_crc_apk, "w", compression=zipfile.ZIP_STORED) as z:
        z.writestr("lib/arm64-v8a/libapp.so", valid_libapp)
        z.writestr("lib/arm64-v8a/libflutter.so", elf_bytes())
        z.writestr("AndroidManifest.xml", b"synthetic")
    raw_bad = bytearray(bad_crc_apk.read_bytes())
    with zipfile.ZipFile(bad_crc_apk, "r") as z:
        eng_info = z.getinfo("lib/arm64-v8a/libflutter.so")
        # Flip one byte inside libflutter.so payload past the 64-byte ELF header (keeping header valid!).
        payload_start = eng_info.header_offset + 30 + len(eng_info.filename.encode("utf-8"))
        raw_bad[payload_start + 128] ^= 0xFF
    bad_crc_apk.write_bytes(bytes(raw_bad))
    res_crc = plugin.run_static({
        "apk": str(bad_crc_apk),
        "out_dir": str(tmp_path / "out-crc"),
        "toolchain": None,
        "timeout": 60,
        "expected_apk_sha256": hashlib.sha256(bad_crc_apk.read_bytes()).hexdigest(),
    })
    assert res_crc["metadata"]["status"] == "unavailable"
    assert res_crc["metadata"]["reason"] == "apk_zip_crc_mismatch"
    assert res_crc["endpoints"] == []

    # (8) Conflicting ZIP64 locator + non-sentinel classic EOCD MUST fail closed at preflight.
    base_zip = tmp_path / "zip64-conflict.apk"
    with zipfile.ZipFile(base_zip, "w", compression=zipfile.ZIP_STORED) as z:
        z.writestr("AndroidManifest.xml", b"synthetic")
    orig = base_zip.read_bytes()
    eocd_pos = orig.rfind(b"PK\x05\x06")
    _, disk, cd_disk, dcnt, cnt, cd_size, cd_off, cmt = struct.unpack_from("<4s4H2LH", orig, eocd_pos)
    # Build a ZIP64 EOCD record claiming a conflicting huge count (999) + ZIP64 locator right before classic EOCD.
    z64_off = eocd_pos
    z64_eocd = struct.pack("<4sQ2H2L4Q", b"PK\x06\x06", 44, 45, 45, 0, 0, 999, 999, cd_size, cd_off)
    z64_loc = struct.pack("<4sLQL", b"PK\x06\x07", 0, z64_off, 1)
    classic_eocd = struct.pack("<4s4H2LH", b"PK\x05\x06", disk, cd_disk, dcnt, cnt, cd_size, cd_off, cmt)
    conflict_bytes = orig[:eocd_pos] + z64_eocd + z64_loc + classic_eocd
    base_zip.write_bytes(conflict_bytes)
    res_z64 = plugin.run_static({
        "apk": str(base_zip),
        "out_dir": str(tmp_path / "out-z64"),
        "toolchain": None,
        "timeout": 60,
        "expected_apk_sha256": hashlib.sha256(conflict_bytes).hexdigest(),
    })
    assert res_z64["metadata"]["status"] == "failed"
    assert res_z64["metadata"]["reason"] == "archive_directory_invalid"
    assert res_z64["endpoints"] == []

    # (13) Valid 22-byte empty ZIP MUST return structured arm64_libapp_not_present (never uncaught ValueError).
    empty_zip = tmp_path / "empty.apk"
    empty_bytes = b"PK\x05\x06" + b"\x00" * 18
    empty_zip.write_bytes(empty_bytes)
    res_empty = plugin.run_static({
        "apk": str(empty_zip),
        "out_dir": str(tmp_path / "out-empty"),
        "toolchain": None,
        "timeout": 60,
        "expected_apk_sha256": hashlib.sha256(empty_bytes).hexdigest(),
    })
    assert res_empty["metadata"]["status"] == "unavailable"
    assert res_empty["metadata"]["reason"] == "arm64_libapp_not_present"
    assert res_empty["endpoints"] == []

    # (14) Large 16 MiB libapp.so (STORED and DEFLATED) MUST NOT duplicate full buffer (peak < 1.35x).
    big_libapp = _build_multi_string_elf(
        [(b"https://biglib.example.test/v1/ok", False)],
        min_size=16 * 1024 * 1024,
    )
    for label, comp in (("stored", zipfile.ZIP_STORED), ("deflated", zipfile.ZIP_DEFLATED)):
        big_lib_apk = tmp_path / f"flutter-16mb-libapp-{label}.apk"
        with zipfile.ZipFile(big_lib_apk, "w", compression=comp) as z:
            z.writestr("lib/arm64-v8a/libapp.so", big_libapp)
            z.writestr("lib/arm64-v8a/libflutter.so", elf_bytes())
            z.writestr("AndroidManifest.xml", b"synthetic")
        big_sha = hashlib.sha256(big_lib_apk.read_bytes()).hexdigest()
        tracemalloc.start()
        try:
            tracemalloc.reset_peak()
            res_lib = plugin.run_static({
                "apk": str(big_lib_apk),
                "out_dir": str(tmp_path / f"out-big-{label}"),
                "toolchain": None,
                "timeout": 60,
                "expected_apk_sha256": big_sha,
            })
            _, peak_bytes = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert res_lib["metadata"]["status"] == "partial"
        assert [ep.value for ep in res_lib["endpoints"]] == ["https://biglib.example.test/v1/ok"]
        assert peak_bytes < int(1.35 * 16 * 1024 * 1024), (
            f"16 MiB {label} libapp.so duplicated buffer: peak={peak_bytes / (1024 * 1024):.2f} MiB"
        )

    # (15) Distinct extracted URLs (across strings & within same string) MUST have unique evidence_id & occurrence_id.
    multi_apk = tmp_path / "flutter-multi-id.apk"
    with zipfile.ZipFile(multi_apk, "w", compression=zipfile.ZIP_STORED) as z:
        z.writestr("lib/arm64-v8a/libapp.so", valid_libapp)
        z.writestr("lib/arm64-v8a/libflutter.so", elf_bytes())
        z.writestr("AndroidManifest.xml", b"synthetic")
    res_multi = plugin.run_static({
        "apk": str(multi_apk),
        "out_dir": str(tmp_path / "out-multi"),
        "toolchain": None,
        "timeout": 60,
        "expected_apk_sha256": hashlib.sha256(multi_apk.read_bytes()).hexdigest(),
    })
    assert len(res_multi["endpoints"]) == 3
    serialized_evs = [_to_jsonable(ep)["evidences"][0] for ep in res_multi["endpoints"]]
    ev_ids = [ev["evidence_id"] for ev in serialized_evs]
    occ_ids = [ev["occurrence_id"] for ev in serialized_evs]
    assert len(set(ev_ids)) == 3, f"Duplicate evidence_id across distinct URLs: {ev_ids!r}"
    assert len(set(occ_ids)) == 3 and all(isinstance(oid, str) and oid.startswith("occ-v1-") for oid in occ_ids)

    # (9) Auto mode MUST reject arbitrary partial plugin results (admitted=False, unverified contract, runtime endpoint).
    for case_name, bad_meta, bad_eps in (
        (
            "explicit-admitted-false",
            {
                "schema_version": "fxapk-flutter/1",
                "status": "partial",
                "mode": "aot_static_only",
                "reason": "toolchain_not_configured_aot_static_fallback",
                "runtime_observed": False,
                "admitted": False,
                "source": {"apk_sha256": "a" * 64},
                "aot_static": {"available": True, "reason": "canonical_isolate_only"},
                "business_terms": ["个人借款额度"],
            },
            [],
        ),
        (
            "arbitrary-partial-contract",
            {
                "schema_version": "fxapk-flutter/1",
                "status": "partial",
                "mode": "custom_unverified",
                "reason": "custom_partial",
                "runtime_observed": False,
                "source": {"apk_sha256": "a" * 64},
                "business_terms": ["个人借款额度"],
            },
            [],
        ),
        (
            "runtime-labelled-endpoint",
            {
                "schema_version": "fxapk-flutter/1",
                "status": "partial",
                "mode": "aot_static_only",
                "reason": "toolchain_not_configured_aot_static_fallback",
                "runtime_observed": False,
                "source": {"apk_sha256": "a" * 64},
                "aot_static": {"available": True, "reason": "canonical_isolate_only"},
                "business_terms": ["个人借款额度"],
            },
            [
                Endpoint(
                    value="https://rogue.example.test/api",
                    kind="url",
                    evidences=[
                        Evidence(
                            source="runtime",
                            location="rogue",
                            provenance={"runtime_observed": True, "apk_sha256": "a" * 64},
                        )
                    ],
                )
            ],
        ),
    ):
        class _RoguePartialPlugin:
            name = "flutter"

            def run_static(self, request, _m=bad_meta, _e=bad_eps):
                return {"metadata": dict(_m), "endpoints": list(_e)}

        _stub_pipeline(monkeypatch, _RoguePartialPlugin())
        fake_ctx.sample_sha256 = "a" * 64
        rep = pipeline.run(
            fake_ctx,
            AnalysisConfig(online=False, flutter="auto", out_dir=str(tmp_path / f"out-rogue-{case_name}")),
        )
        statuses = {row["name"]: row["status"] for row in rep.analyzer_status}
        assert statuses["flutter"] == "error", f"{case_name} should not be marked ran"
        assert rep.meta["flutter_analysis"]["status"] == "failed"
        assert rep.meta["flutter_analysis"]["admitted"] is False
        assert "business_terms" not in rep.meta["flutter_analysis"]
        assert "个人借款额度" not in _build_corpus(rep, rep.meta)
        assert all(ep.value != "https://rogue.example.test/api" for ep in rep.endpoints)
        assert rep.analysis_status == "partial"


def test_round4_contradictory_partial_required_exit4_elf_shoff_provenance_and_eocd(
    flutter, fake_ctx, tmp_path, monkeypatch
):
    from typer.testing import CliRunner

    from fxapk.analyzers.classify import _build_corpus
    from fxapk.cli import app
    from fxapk.core import pipeline
    from fxapk.core.models import Endpoint, Evidence, Report
    from tests.test_flutter_unicode import _build_multi_string_elf

    monkeypatch.setenv("FXAPK_FLUTTER_TOOLCHAIN", str(tmp_path / "nonexistent-toolchain.json"))
    plugin = flutter.plugin.FlutterPlugin()
    expected_sha = "a" * 64
    libapp_sha = "b" * 64

    # (2) Contradictory outer reason="canonical_isolate_only" + aot_static.available=False MUST be rejected!
    class _ContradictoryPartialPlugin:
        name = "flutter"

        def run_static(self, request):
            return {
                "metadata": {
                    "schema_version": "fxapk-flutter/1",
                    "status": "partial",
                    "mode": "aot_static_only",
                    "reason": "canonical_isolate_only",
                    "runtime_observed": False,
                    "source": {
                        "apk_sha256": expected_sha,
                        "libapp": {"member": "lib/arm64-v8a/libapp.so", "sha256": libapp_sha, "size": 64},
                    },
                    "aot_static": {
                        "available": False,
                        "status": "unavailable",
                        "reason": "invalid_layout",
                    },
                    "business_terms": ["个人借款额度"],
                },
                "endpoints": [],
            }

    _stub_pipeline(monkeypatch, _ContradictoryPartialPlugin())
    fake_ctx.sample_sha256 = expected_sha
    rep_contra = pipeline.run(
        fake_ctx, AnalysisConfig(online=False, flutter="auto", out_dir=str(tmp_path / "out-contra"))
    )
    assert rep_contra.meta["flutter_analysis"]["status"] == "failed"
    assert rep_contra.meta["flutter_analysis"]["admitted"] is False
    assert "business_terms" not in rep_contra.meta["flutter_analysis"]
    assert "个人借款额度" not in _build_corpus(rep_contra, rep_contra.meta)
    statuses_c = {row["name"]: row["status"] for row in rep_contra.analyzer_status}
    assert statuses_c["flutter"] == "error"
    assert rep_contra.analysis_status == "partial"

    # (3) Rejected ok receipts (ok + admitted=False, ok + runtime evidence) MUST NOT satisfy --flutter required (exit 4)!
    apk_dummy = tmp_path / "req-check.apk"
    apk_dummy.write_bytes(b"synthetic")
    for case_name, plugin_result, expected_exit in (
        (
            "valid-ok",
            {
                "metadata": {
                    "schema_version": "fxapk-flutter/1",
                    "status": "ok",
                    "runtime_observed": False,
                    "source": {"apk_sha256": expected_sha},
                },
                "endpoints": [
                    Endpoint(
                        value="https://ok.example.test/api",
                        kind="url",
                        evidences=[Evidence(source="derived-native", location="lib/arm64-v8a/libapp.so@0x10")],
                    )
                ],
            },
            0,
        ),
        (
            "ok-admitted-false",
            {
                "metadata": {
                    "schema_version": "fxapk-flutter/1",
                    "status": "ok",
                    "admitted": False,
                    "runtime_observed": False,
                    "source": {"apk_sha256": expected_sha},
                },
                "endpoints": [],
            },
            4,
        ),
        (
            "ok-runtime-endpoint",
            {
                "metadata": {
                    "schema_version": "fxapk-flutter/1",
                    "status": "ok",
                    "runtime_observed": False,
                    "source": {"apk_sha256": expected_sha},
                },
                "endpoints": [
                    Endpoint(
                        value="https://rt.example.test/api",
                        kind="url",
                        evidences=[
                            Evidence(
                                source="runtime",
                                location="rt",
                                provenance={"runtime_observed": True},
                            )
                        ],
                    )
                ],
            },
            4,
        ),
    ):
        class _ReqPlugin:
            name = "flutter"

            def run_static(self, request, _res=plugin_result):
                return {"metadata": dict(_res["metadata"]), "endpoints": list(_res["endpoints"])}

        _stub_pipeline(monkeypatch, _ReqPlugin())
        fake_ctx.sample_sha256 = expected_sha
        built_report = pipeline.run(
            fake_ctx, AnalysisConfig(online=False, flutter="required", out_dir=str(tmp_path / f"pipe-{case_name}"))
        )
        if expected_exit == 4:
            assert built_report.meta["flutter_analysis"]["status"] == "failed"
            assert built_report.meta["flutter_analysis"]["admitted"] is False
        else:
            assert built_report.meta["flutter_analysis"]["status"] == "ok"

        with monkeypatch.context() as cli_mp:
            _stub_cli(cli_mp, built_report)
            cli_res = CliRunner().invoke(
                app,
                ["analyze", str(apk_dummy), "--offline", "--flutter", "required", "--fmt", "json", "--out", str(tmp_path / f"cli-{case_name}")],
            )
        assert cli_res.exit_code == expected_exit, f"{case_name}: expected exit {expected_exit}, got {cli_res.exit_code}"

    # Defense-in-depth CLI check: even a forged Report with status="ok" + admitted=False MUST exit 4.
    forged_report = Report(
        package_name="synthetic.test",
        meta={"flutter_analysis": {"status": "ok", "admitted": False}},
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status=[{"name": "flutter", "status": "error", "reason": "rejected"}],
        analysis_status="partial",
    )
    with monkeypatch.context() as cli_mp:
        _stub_cli(cli_mp, forged_report)
        res_forged_cli = CliRunner().invoke(
            app,
            ["analyze", str(apk_dummy), "--offline", "--flutter", "required", "--fmt", "json", "--out", str(tmp_path / "cli-forged")],
        )
    assert res_forged_cli.exit_code == 4

    # (9) ELF section-header offset out-of-bounds (e_shoff=4353 with e_shnum=0 on 4352-byte ELF) MUST fail closed!
    valid_libapp = _build_multi_string_elf([(b"https://shoff.example.test/v1", False)])
    bad_shoff_elf = bytearray(elf_bytes())
    assert len(bad_shoff_elf) == 4352
    struct.pack_into("<Q", bad_shoff_elf, 40, 4353)  # e_shoff past EOF while e_shnum == 0
    for label, comp in (("stored", zipfile.ZIP_STORED), ("deflated", zipfile.ZIP_DEFLATED)):
        shoff_apk = tmp_path / f"flutter-bad-shoff-{label}.apk"
        with zipfile.ZipFile(shoff_apk, "w", compression=comp) as z:
            z.writestr("lib/arm64-v8a/libapp.so", valid_libapp)
            z.writestr("lib/arm64-v8a/libflutter.so", bytes(bad_shoff_elf))
            z.writestr("AndroidManifest.xml", b"synthetic")
        res_shoff = plugin.run_static({
            "apk": str(shoff_apk),
            "out_dir": str(tmp_path / f"out-shoff-{label}"),
            "toolchain": None,
            "timeout": 60,
            "expected_apk_sha256": hashlib.sha256(shoff_apk.read_bytes()).hexdigest(),
        })
        assert res_shoff["metadata"]["status"] == "unavailable"
        assert res_shoff["metadata"]["reason"] == "arm64_flutter_engine_invalid"
        assert res_shoff["endpoints"] == []

    # (10) Incomplete endpoint provenance (wrong binary_sha256, duplicate location, empty locator) MUST be rejected!
    valid_two_url_libapp = _build_multi_string_elf([
        (b"https://prov1.example.test/a", False),
        (b"https://prov2.example.test/b", False),
    ])
    good_apk = tmp_path / "flutter-good-prov.apk"
    with zipfile.ZipFile(good_apk, "w", compression=zipfile.ZIP_STORED) as z:
        z.writestr("lib/arm64-v8a/libapp.so", valid_two_url_libapp)
        z.writestr("lib/arm64-v8a/libflutter.so", elf_bytes())
        z.writestr("AndroidManifest.xml", b"synthetic")
    good_sha = hashlib.sha256(good_apk.read_bytes()).hexdigest()
    genuine = plugin.run_static({
        "apk": str(good_apk),
        "out_dir": str(tmp_path / "out-good-prov"),
        "toolchain": None,
        "timeout": 60,
        "expected_apk_sha256": good_sha,
    })
    assert genuine["metadata"]["status"] == "partial" and len(genuine["endpoints"]) == 2

    import copy

    for mutation in ("bad_binary_sha256", "empty_locator", "duplicate_location"):
        mutated = copy.deepcopy(genuine)
        second_ev = mutated["endpoints"][1].evidences[0]
        if mutation == "bad_binary_sha256":
            second_ev.provenance["binary_sha256"] = "0" * 64
        elif mutation == "empty_locator":
            second_ev.locator = {}
        elif mutation == "duplicate_location":
            second_ev.location = mutated["endpoints"][0].evidences[0].location

        class _MutatedFallbackPlugin:
            name = "flutter"

            def run_static(self, request, _payload=mutated):
                return _payload

        _stub_pipeline(monkeypatch, _MutatedFallbackPlugin())
        fake_ctx.sample_sha256 = good_sha
        rep_mut = pipeline.run(
            fake_ctx, AnalysisConfig(online=False, flutter="auto", out_dir=str(tmp_path / f"out-mut-{mutation}"))
        )
        assert rep_mut.meta["flutter_analysis"]["status"] == "failed", f"{mutation} should fail admission"
        assert rep_mut.meta["flutter_analysis"]["reason"] == "invalid_endpoint_provenance"
        assert rep_mut.meta["flutter_analysis"]["admitted"] is False
        assert {row["name"]: row["status"] for row in rep_mut.analyzer_status}["flutter"] == "error"
        assert rep_mut.endpoints == []

    # (11) EOCD fast-path MUST handle spurious PK\x05\x06 bytes inside real zero-comment EOCD AND commented ZIPs!
    # Build a synthetic tail where real 22-byte EOCD at EOF has count=0x4b50 (19280) and cd_size=0x100605,
    # causing bytes [10:14] of the EOCD to literally spell b"PK\x05\x06" (50 4b 05 06).
    spurious_eocd = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 0x4B50, 0x4B50, 0x00100605, 0x00001000, 0)
    assert spurious_eocd.count(b"PK\x05\x06") == 2
    located = flutter.plugin._locate_eocd_in_tail(b"prefix" + spurious_eocd)
    assert located is not None and located[0] == 6 and located[4] == 0x4B50 and located[5] == 0x00100605

    # Build a REAL valid zero-comment ZIP with 19,280 entries (0x4b50) and cd_size=0x100605
    # so both CPython zipfile and _validate_zip_directory_preflight agree end-to-end!
    import io
    from fxapk.core.evidence_archive import ArchiveError, Limits

    cd_buf = bytearray()
    local_buf = bytearray()
    for idx in range(0x4B50):
        # 19279 entries with 8-byte names (54-byte CD each -> 1,041,066 bytes) + 1 final entry
        # padded to reach exact cd_size == 0x100605 (1,050,117 bytes).
        if idx < 0x4B4F:
            name_b = f"f{idx:07d}".encode("ascii")
        else:
            pad_len = 0x100605 - len(cd_buf) - 46
            name_b = b"z" * pad_len
        lh_off = len(local_buf)
        local_buf.extend(struct.pack("<4s5H3L2H", b"PK\x03\x04", 20, 0, 0, 0, 0, 0, 0, 0, len(name_b), 0))
        local_buf.extend(name_b)
        cd_buf.extend(
            struct.pack(
                "<4s6H3L5H2L",
                b"PK\x01\x02", 20, 20, 0, 0, 0, 0, 0, 0, 0,
                len(name_b), 0, 0, 0, 0, 0, lh_off,
            )
        )
        cd_buf.extend(name_b)
    assert len(cd_buf) == 0x100605
    real_spurious_eocd = struct.pack(
        "<4s4H2LH", b"PK\x05\x06", 0, 0, 0x4B50, 0x4B50, len(cd_buf), len(local_buf), 0
    )
    assert real_spurious_eocd.count(b"PK\x05\x06") == 2
    real_spurious_zip = bytes(local_buf) + bytes(cd_buf) + real_spurious_eocd
    with zipfile.ZipFile(io.BytesIO(real_spurious_zip), "r") as zchk:
        assert len(zchk.infolist()) == 0x4B50 and zchk.testzip() is None
    preflight_res = flutter.plugin._validate_zip_directory_preflight(
        io.BytesIO(real_spurious_zip),
        len(real_spurious_zip),
        Limits(archive_bytes=64 << 20, total_bytes=64 << 20, member_bytes=64 << 20, members=100_000, metadata_bytes=32 << 20),
        ArchiveError,
    )
    assert preflight_res == (0x4B50, 0x100605, len(local_buf))

    # Also verify a real commented ZIP opens cleanly via plugin.run_static().
    comment_apk = tmp_path / "flutter-comment-eocd.apk"
    with zipfile.ZipFile(comment_apk, "w", compression=zipfile.ZIP_STORED) as z:
        z.writestr("lib/arm64-v8a/libapp.so", valid_libapp)
        z.writestr("lib/arm64-v8a/libflutter.so", elf_bytes())
        z.writestr("AndroidManifest.xml", b"synthetic")
        z.comment = b"valid zip archive comment"
    res_cmt = plugin.run_static({
        "apk": str(comment_apk),
        "out_dir": str(tmp_path / "out-cmt"),
        "toolchain": None,
        "timeout": 60,
        "expected_apk_sha256": hashlib.sha256(comment_apk.read_bytes()).hexdigest(),
    })
    assert res_cmt["metadata"]["status"] == "partial"
    assert [ep.value for ep in res_cmt["endpoints"]] == ["https://shoff.example.test/v1"]


def test_round5_contradictory_ok_fallback_duplicate_locator_and_single_rfind_eocd(
    flutter, fake_ctx, tmp_path, monkeypatch
):
    import copy
    from typer.testing import CliRunner

    from fxapk.cli import app
    from fxapk.core import pipeline
    from fxapk.core.models import Report
    from tests.test_flutter_unicode import _build_multi_string_elf

    monkeypatch.setenv("FXAPK_FLUTTER_TOOLCHAIN", str(tmp_path / "nonexistent-toolchain.json"))
    plugin = flutter.plugin.FlutterPlugin()
    valid_two_url_libapp = _build_multi_string_elf([
        (b"https://loc1.example.test/a", False),
        (b"https://loc2.example.test/b", False),
    ])
    good_apk = tmp_path / "flutter-r5.apk"
    with zipfile.ZipFile(good_apk, "w", compression=zipfile.ZIP_STORED) as z:
        z.writestr("lib/arm64-v8a/libapp.so", valid_two_url_libapp)
        z.writestr("lib/arm64-v8a/libflutter.so", elf_bytes())
        z.writestr("AndroidManifest.xml", b"synthetic")
    good_sha = hashlib.sha256(good_apk.read_bytes()).hexdigest()
    genuine = plugin.run_static({
        "apk": str(good_apk),
        "out_dir": str(tmp_path / "out-r5-genuine"),
        "toolchain": None,
        "timeout": 60,
        "expected_apk_sha256": good_sha,
    })
    assert genuine["metadata"]["status"] == "partial" and len(genuine["endpoints"]) == 2

    # (P1-2) Changing outer status="partial" -> "ok" while keeping mode="aot_static_only" /
    # nested aot_static.status="partial" MUST fail admission AND exit 4 under --flutter required!
    masquerade = copy.deepcopy(genuine)
    masquerade["metadata"]["status"] = "ok"

    class _MasqueradeOkPlugin:
        name = "flutter"

        def run_static(self, request):
            return copy.deepcopy(masquerade)

    _stub_pipeline(monkeypatch, _MasqueradeOkPlugin())
    fake_ctx.sample_sha256 = good_sha
    rep_masq = pipeline.run(
        fake_ctx, AnalysisConfig(online=False, flutter="required", out_dir=str(tmp_path / "out-masq"))
    )
    assert rep_masq.meta["flutter_analysis"]["status"] == "failed"
    assert rep_masq.meta["flutter_analysis"]["reason"] == "contradictory_flutter_receipt"
    assert rep_masq.meta["flutter_analysis"]["admitted"] is False
    assert {row["name"]: row["status"] for row in rep_masq.analyzer_status}["flutter"] == "error"
    assert rep_masq.endpoints == []

    with monkeypatch.context() as cli_mp:
        _stub_cli(cli_mp, rep_masq)
        cli_masq = CliRunner().invoke(
            app,
            ["analyze", str(good_apk), "--offline", "--flutter", "required", "--fmt", "json", "--out", str(tmp_path / "cli-masq")],
        )
    assert cli_masq.exit_code == 4

    # Defense-in-depth CLI check: even a forged Report with status="ok" + mode="aot_static_only" exits 4.
    forged_ok_mode = Report(
        package_name="synthetic.test",
        meta={
            "flutter_analysis": {
                "status": "ok",
                "mode": "aot_static_only",
                "aot_static": {"status": "partial"},
            }
        },
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status=[{"name": "flutter", "status": "ran"}],
        analysis_status="complete",
    )
    with monkeypatch.context() as cli_mp:
        _stub_cli(cli_mp, forged_ok_mode)
        cli_forged_mode = CliRunner().invoke(
            app,
            ["analyze", str(good_apk), "--offline", "--flutter", "required", "--fmt", "json", "--out", str(tmp_path / "cli-forged-mode")],
        )
    assert cli_forged_mode.exit_code == 4

    # (P2-7) Duplicate structured locator MUST fail admission even when textual ev.location differs!
    dup_loc = copy.deepcopy(genuine)
    dup_loc["endpoints"][1].evidences[0].locator = dict(dup_loc["endpoints"][0].evidences[0].locator)
    assert dup_loc["endpoints"][1].evidences[0].location != dup_loc["endpoints"][0].evidences[0].location

    class _DupLocatorPlugin:
        name = "flutter"

        def run_static(self, request):
            return copy.deepcopy(dup_loc)

    _stub_pipeline(monkeypatch, _DupLocatorPlugin())
    fake_ctx.sample_sha256 = good_sha
    rep_duploc = pipeline.run(
        fake_ctx, AnalysisConfig(online=False, flutter="auto", out_dir=str(tmp_path / "out-duploc"))
    )
    assert rep_duploc.meta["flutter_analysis"]["status"] == "failed"
    assert rep_duploc.meta["flutter_analysis"]["reason"] == "invalid_endpoint_provenance"
    assert rep_duploc.meta["flutter_analysis"]["admitted"] is False
    assert {row["name"]: row["status"] for row in rep_duploc.analyzer_status}["flutter"] == "error"
    assert rep_duploc.endpoints == []

    # (EOCD alignment) Comment containing embedded PK\x05\x06 MUST return None in _locate_eocd_in_tail,
    # matching CPython zipfile._EndRecData single-rfind behavior byte-for-byte.
    comment = b"nested PK\x05\x06 signature inside comment"
    commented_eocd = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 0, 0, 0, 0, len(comment)) + comment
    assert flutter.plugin._locate_eocd_in_tail(commented_eocd) is None


def test_pr393_standalone_aot_url_literal_preserves_rfc3986_trailing_punctuation_end_to_end(
    flutter, fake_ctx, tmp_path, monkeypatch
):
    from fxapk.core import pipeline

    apk, apk_sha = _synthetic_aot_apk(
        tmp_path,
        "flutter-standalone-literal.apk",
        [
            (b"https://example.test/download!", False),
            (b"https://example.test/v1/doc.", False),
            (b"https://example.test/v1/item;", False),
            (b"(https://example.test/v1/info)", False),
            (b"Visit https://example.test/v1/help.", False),
            (b"Visit https://example.test/download!?k=1.", False),
        ],
    )
    monkeypatch.setenv("FXAPK_FLUTTER_TOOLCHAIN", str(tmp_path / "nonexistent-toolchain.json"))
    _stub_pipeline(monkeypatch, flutter.plugin.FlutterPlugin())
    fake_ctx.apk_path = str(apk)
    fake_ctx.sample_sha256 = apk_sha

    report = pipeline.run(
        fake_ctx, AnalysisConfig(online=False, flutter="auto", out_dir=str(tmp_path / "out-lit"))
    )
    values = [ep.value for ep in report.endpoints]
    assert "https://example.test/download!" in values
    assert "https://example.test/download" not in values
    assert "https://example.test/v1/doc." in values
    assert "https://example.test/v1/item;" in values
    assert "https://example.test/v1/info" in values
    assert "https://example.test/v1/help" in values
    assert "https://example.test/download!?k=1" in values


def test_pr393_flutter_partial_fallback_wires_visibility_and_blocks_exhaustive_claim(
    flutter, fake_ctx, tmp_path, monkeypatch
):
    from fxapk.core import flutter_analysis as stage
    from fxapk.core import pipeline, visibility
    from fxapk.report.json import to_dict

    apk, apk_sha = _synthetic_aot_apk(
        tmp_path,
        "flutter-visibility-gap.apk",
        [
            (b"https://api.example.test/search?q=hello%20a", False),
            ("账户安全中心".encode("utf-16-le"), True),
        ],
    )
    monkeypatch.setenv("FXAPK_FLUTTER_TOOLCHAIN", str(tmp_path / "nonexistent-toolchain.json"))

    def _analyzers_positive_native(state):
        state.meta["app_framework"] = {"identified": True, "name": "flutter"}
        state.meta["native_files_scanned"] = 3
        state.meta["native_obfuscation"] = []
        state.meta.setdefault("analyzer_receipts", {})
        state.analyzer_status.append({"name": "synthetic", "status": "ran"})

    monkeypatch.setattr(pipeline, "_stage_run_analyzers", _analyzers_positive_native)
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())
    monkeypatch.setattr(pipeline, "discover_enrichers", lambda: [])
    monkeypatch.setattr(stage, "discover_plugins", lambda names=None: ([flutter.plugin.FlutterPlugin()], []))
    fake_ctx.apk_path = str(apk)
    fake_ctx.sample_sha256 = apk_sha

    report = pipeline.run(
        fake_ctx, AnalysisConfig(online=False, flutter="auto", out_dir=str(tmp_path / "out-vis"))
    )
    # Partial Flutter static fallback stays healthy (not an analyzer execution failure)
    assert report.analysis_status == "complete"
    assert {row["name"]: row["status"] for row in report.analyzer_status}["flutter"] == "ran"
    assert report.meta["flutter_analysis"]["status"] == "partial"
    assert report.meta["flutter_analysis"]["mode"] == "aot_static_only"
    assert any(ep.value == "https://api.example.test/search?q=hello%20a" for ep in report.endpoints)

    # Visibility MUST degrade native from complete -> partial and block static_endpoint_exhaustive!
    assessment = visibility.assess(to_dict(report))
    native_vis = assessment["sources"]["native"]
    assert native_vis["visibility"] == visibility.VIS_PARTIAL
    assert "flutter_analysis" in native_vis["inputs_seen"]
    assert any("canonical isolate" in w for w in native_vis["why"])
    claim = assessment["claims"]["static_endpoint_exhaustive"]
    assert claim["eligible"] is False
    assert "native" in claim["missing_sources"]
    assert "static_endpoint_exhaustive" in assessment["blocked_claims"]

    # When native is also opaque (obfuscated .so), opaque wins while preserving Flutter gap reason.
    opaque_report = to_dict(report)
    opaque_report["meta"]["native_obfuscation"] = ["libenc.so"]
    opaque_assessment = visibility.assess(opaque_report)
    assert opaque_assessment["sources"]["native"]["visibility"] == visibility.VIS_OPAQUE
    assert any("libenc.so" in w or "加密/虚拟化" in w for w in opaque_assessment["sources"]["native"]["why"])
    assert any("canonical isolate" in w for w in opaque_assessment["sources"]["native"]["why"])

    # Non-Flutter report with identical positive native signals remains complete.
    non_flutter = {
        "meta": {"native_files_scanned": 3, "native_obfuscation": []},
        "leads": [],
        "endpoints": [],
        "findings": [],
    }
    assert visibility.assess(non_flutter)["sources"]["native"]["visibility"] == visibility.VIS_COMPLETE


def test_pr393_flutter_budget_truncation_receipt_reaches_report_digest_and_visibility(
    flutter, fake_ctx, tmp_path, monkeypatch
):
    from fxapk.core import pipeline, visibility
    from fxapk.report.digest import build_digest
    from fxapk.report.json import to_dict

    sat_strings: list[tuple[bytes, bool]] = [
        (f"https://u{idx:03d}.example.test/p".encode("ascii"), False)
        for idx in range(257)
    ] + [
        (f"账户安全中心{idx:03d}".encode("utf-16-le"), True)
        for idx in range(130)
    ]
    apk, apk_sha = _synthetic_aot_apk(tmp_path, "flutter-budget-sat.apk", sat_strings)
    monkeypatch.setenv("FXAPK_FLUTTER_TOOLCHAIN", str(tmp_path / "nonexistent-toolchain.json"))
    _stub_pipeline(monkeypatch, flutter.plugin.FlutterPlugin())
    fake_ctx.apk_path = str(apk)
    fake_ctx.sample_sha256 = apk_sha

    report = pipeline.run(
        fake_ctx, AnalysisConfig(online=False, flutter="auto", out_dir=str(tmp_path / "out-sat"))
    )
    fa = report.meta["flutter_analysis"]
    url_endpoints = [ep for ep in report.endpoints if ep.kind == "url"]
    domain_endpoints = [ep for ep in report.endpoints if ep.kind == "domain"]
    assert len(url_endpoints) == 256
    assert len(domain_endpoints) == 256
    assert fa["extracted_url_count"] == 256
    assert fa["url_total_matched"] == 257
    assert fa["url_budget_truncated"] is True
    assert fa["business_term_count"] == 128
    assert fa["business_term_total_matched"] == 130
    assert fa["business_term_budget_truncated"] is True
    assert "url_budget_truncated" in fa["coverage_gaps"]
    assert "business_term_budget_truncated" in fa["coverage_gaps"]
    assert fa["aot_static"]["url_count"] == 256
    assert fa["aot_static"]["url_total_matched"] == 257
    assert fa["aot_static"]["url_budget_truncated"] is True
    assert fa["aot_static"]["business_term_count"] == 128
    assert fa["aot_static"]["business_term_total_matched"] == 130
    assert fa["aot_static"]["business_term_budget_truncated"] is True

    report_dict = to_dict(report)
    digest = build_digest(report_dict)
    dfa = digest["flutter_analysis"]
    assert dfa["mode"] == "aot_static_only"
    assert dfa["url_budget_truncated"] is True
    assert dfa["business_term_budget_truncated"] is True
    assert dfa["aot_static"]["url_count"] == 256
    assert dfa["aot_static"]["url_total_matched"] == 257
    assert dfa["aot_static"]["url_budget_truncated"] is True
    assert dfa["aot_static"]["business_term_count"] == 128
    assert dfa["aot_static"]["business_term_total_matched"] == 130
    assert dfa["aot_static"]["business_term_budget_truncated"] is True
    assert "url_budget_truncated" in dfa["coverage_gaps"]
    assert "business_term_budget_truncated" in dfa["coverage_gaps"]
    # Digest MUST NEVER leak raw business terms
    assert "账户安全中心000" not in json.dumps(dfa, ensure_ascii=False)

    # Visibility MUST reflect both URL and business-term budget truncation in native why.
    vis = visibility.assess(report_dict)
    native_why = " ".join(vis["sources"]["native"]["why"])
    assert vis["sources"]["native"]["visibility"] == visibility.VIS_PARTIAL
    assert "URL 候选达到上限已截断" in native_why
    assert "业务词候选达到上限已截断" in native_why


def test_pr_r2_flutter_companion_domain_and_ip_leads_dedup_and_benign_zero_fp(
    flutter, fake_ctx, tmp_path, monkeypatch
):
    """PR-R2: Flutter static URLs emit deduplicated companion domain/ip endpoints & review Leads without benign FPs."""
    from fxapk.core import flutter_analysis as stage
    from fxapk.core import pipeline
    from fxapk.core.models import (
        ADVICE_REVIEW,
        DOWNGRADE_EVIDENCE_SCOPE,
        Confidence,
        Endpoint,
        EnrichmentResult,
        Evidence,
        LeadCategory,
        has_case_evidence,
    )
    from fxapk.core.registry import BaseEnricher
    from fxapk.report.digest import build_digest
    from fxapk.report.json import to_dict

    apk, apk_sha = _synthetic_aot_apk(
        tmp_path,
        "flutter-r2-leads.apk",
        [
            (b"https://api.portal-alpha.test/v1/login?app=1", False),
            (b"https://api.portal-alpha.test/v1/pay?k=2", False),
            (b"https://existing.example.test/v1/sub", False),
            (b"http://203.0.113.10:8080/gate?id=9", False),
            (b"ws://198.51.100.20:8443/ws", False),
            (b"https://flutter.dev/docs", False),
        ],
    )
    monkeypatch.setenv("FXAPK_FLUTTER_TOOLCHAIN", str(tmp_path / "nonexistent-toolchain.json"))

    enriched_values: list[str] = []

    class _SpyEnricher(BaseEnricher):
        name = "spy_enrich"
        applies_to = ["domain", "ip"]

        def enrich(self, endpoint):
            enriched_values.append(endpoint.value)
            return EnrichmentResult(provider=self.name, ok=True, data={"hit": True})

    def _analyzers_with_existing_domain(state):
        state.meta["app_framework"] = {"identified": True, "name": "flutter"}
        state.meta.setdefault("analyzer_receipts", {})
        state.analyzer_status.append({"name": "synthetic", "status": "ran"})
        # Pre-existing direct domain endpoint from DEX to test deduplication against existing endpoints.
        state.endpoints.append(
            Endpoint(
                value="existing.example.test",
                kind="domain",
                evidences=[Evidence(source="dex", location="classes.dex")],
            )
        )

    monkeypatch.setattr(pipeline, "_stage_run_analyzers", _analyzers_with_existing_domain)
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())
    monkeypatch.setattr(pipeline, "discover_enrichers", lambda: [_SpyEnricher()])
    monkeypatch.setattr(stage, "discover_plugins", lambda *_a, **_kw: ([flutter.plugin.FlutterPlugin()], []))
    fake_ctx.apk_path = str(apk)
    fake_ctx.sample_sha256 = apk_sha

    report = pipeline.run(
        fake_ctx, AnalysisConfig(online=True, flutter="auto", out_dir=str(tmp_path / "out-r2"))
    )
    # Zero live enrichment calls for derived-native Flutter companion endpoints!
    assert enriched_values == []
    from fxapk.core.admission import evaluate_evidence

    fa = report.meta["flutter_analysis"]
    assert fa["extracted_url_count"] == 5
    assert fa["aot_static"]["url_count"] == 5

    # Pre-existing DEX domain endpoint is deduplicated and not duplicated by Flutter companion derivation.
    existing_domains = [ep for ep in report.endpoints if ep.kind == "domain" and ep.value == "existing.example.test"]
    assert len(existing_domains) == 1
    assert [ev.source for ev in existing_domains[0].evidences] == ["dex"]

    companion_domains = [ep for ep in report.endpoints if ep.kind == "domain" and ep.value == "api.portal-alpha.test"]
    assert len(companion_domains) == 1
    assert len(companion_domains[0].evidences) == 2
    assert has_case_evidence(companion_domains[0].evidences) is False
    assert evaluate_evidence(companion_domains[0].evidences[0], "passive_enrichment").state == "review"

    companion_ips = {ep.value: ep for ep in report.endpoints if ep.kind == "ip"}
    assert set(companion_ips) == {"203.0.113.10", "198.51.100.20"}
    for ip_ep in companion_ips.values():
        assert ip_ep.is_private is False
        assert has_case_evidence(ip_ep.evidences) is False
        assert evaluate_evidence(ip_ep.evidences[0], "passive_enrichment").state == "review"

    leads_by_key = {(ld.category, ld.value): ld for ld in report.leads}
    for key in (
        (LeadCategory.DOMAIN, "api.portal-alpha.test"),
        (LeadCategory.IP, "203.0.113.10"),
        (LeadCategory.IP, "198.51.100.20"),
    ):
        assert key in leads_by_key
        ld = leads_by_key[key]
        assert ld.advice == ADVICE_REVIEW
        assert ld.confidence is Confidence.LOW
        assert ld.is_c2 is False
        assert DOWNGRADE_EVIDENCE_SCOPE in ld.downgrades

    digest_raw = build_digest(to_dict(report), redact=False)
    digest_lead_keys = {(item["category"], item["value"]) for item in digest_raw["leads"]}
    assert ("DOMAIN", "api.portal-alpha.test") in digest_lead_keys
    assert ("IP", "203.0.113.10") in digest_lead_keys
    assert ("IP", "198.51.100.20") in digest_lead_keys

    # Also verify IPv6 & IPv4-mapped IPv6 companion IP derivation in core helper (RFC 3849 / RFC 5737 -> is_private=False).
    ipv6_companions = stage._derive_companion_host_endpoints(
        [
            Endpoint(
                value="https://[2001:db8::42]:8443/v1",
                kind="url",
                evidences=[Evidence(source="derived-native", location="synthetic")],
            ),
            Endpoint(
                value="https://[::ffff:198.51.100.9]/v1",
                kind="url",
                evidences=[Evidence(source="derived-native", location="synthetic")],
            ),
        ],
        [],
    )
    assert {(ep.kind, ep.value, ep.is_private) for ep in ipv6_companions} == {
        ("ip", "2001:db8::42", False),
        ("ip", "::ffff:198.51.100.9", False),
    }

    # PR-R2 Red-Team Finding 3: Blutter ok-mode private/CGNAT/octal/numeric/SDK URLs MUST NOT emit companion Leads!
    blutter_ev = Evidence(
        source="derived-native",
        location="flutter/cache/asm.dart:1",
        snippet="https://synthetic.example.test",
        provenance={"producer": "fxapk-flutter", "runtime_observed": False},
        structure_status="parsed",
        reference_status="static_literal",
        reachability="unknown",
    )
    adversarial_blutter_urls = [
        "http://127.0.0.1:8080/local",
        "http://10.0.0.5/rfc1918",
        "http://192.168.1.1/router",
        "http://100.64.0.1/cgnat",
        "http://[::ffff:127.0.0.1]/v6loop",
        "http://[fd00::1]/ula",
        "http://[fe80::1]/ll",
        "http://224.0.0.1/mcast",  # leak-scan: allow RFC 5771 multicast IP rejection regression fixture
        "http://[ff02::1]/mcast6",  # leak-scan: allow RFC 4291 multicast IPv6 rejection regression fixture
        "https://0177.0.0.1/octal",
        "https://1.2.3/short",
        "https://foo_bar.123/badlabel",
        "https://home.arpa/cfg",
        "https://gw.home.arpa/cfg",
        "https://router.lan/admin",
        "https://api.example.internal/v1",
        "https://docs.flutter.dev/ui",
        "https://dart.dev/guides",
        "https://pub.dev/packages/http",
        "https://github.com/flutter/flutter",
        "https://github.com/dart-lang/sdk",
        "https://www.w3.org/1999/xhtml",
        "https://schemas.android.com/apk/res/android",
        "https://real-c2.example.test/v1/gate",
        "http://203.0.113.77:9090/beacon",
    ]

    class _BlutterOkPlugin:
        name = "flutter"

        def run_static(self, request):
            return {
                "metadata": {
                    "schema_version": "fxapk-flutter/1",
                    "status": "ok",
                    "runtime_observed": False,
                    "source": {"apk_sha256": request["expected_apk_sha256"]},
                },
                "endpoints": [
                    Endpoint(value=u, kind="url", evidences=[blutter_ev])
                    for u in adversarial_blutter_urls
                ],
            }

    _stub_pipeline(monkeypatch, _BlutterOkPlugin())
    fake_ctx.sample_sha256 = "c" * 64
    blutter_report = pipeline.run(
        fake_ctx, AnalysisConfig(online=False, flutter="required", out_dir=str(tmp_path / "out-blutter-r2"))
    )
    blutter_companions = {
        (ep.kind, ep.value, ep.is_private)
        for ep in blutter_report.endpoints
        if ep.kind in {"domain", "ip"}
    }
    assert blutter_companions == {
        ("domain", "real-c2.example.test", False),
        ("ip", "203.0.113.77", False),
    }
    assert {(ld.category, ld.value) for ld in blutter_report.leads} == {
        (LeadCategory.DOMAIN, "real-c2.example.test"),
        (LeadCategory.IP, "203.0.113.77"),
    }

    # Positive control: benign Flutter APK with only SDK boilerplate URLs emits 0 endpoints and 0 leads.
    benign_apk, benign_sha = _synthetic_aot_apk(
        tmp_path,
        "flutter-r2-benign.apk",
        [
            (b"https://flutter.dev/docs", False),
            (b"https://www.w3.org/1999/xhtml", False),
            (b"https://schemas.android.com/apk/res/android", False),
        ],
    )
    _stub_pipeline(monkeypatch, flutter.plugin.FlutterPlugin())
    fake_ctx.apk_path = str(benign_apk)
    fake_ctx.sample_sha256 = benign_sha
    benign_report = pipeline.run(
        fake_ctx, AnalysisConfig(online=False, flutter="auto", out_dir=str(tmp_path / "out-benign"))
    )
    assert benign_report.endpoints == []
    assert benign_report.leads == []


def _build_raw_zip(
    entries: list[dict[str, object]],
    *,
    leading_junk: bytes = b"",
) -> bytes:
    """Build a raw ZIP archive with full control over flags, names, offsets, and descriptors."""
    import zlib

    local_buf = bytearray(leading_junk)
    cd_buf = bytearray()
    for spec in entries:
        name_bytes = bytes(spec["name"])  # type: ignore[arg-type]
        lfh_name_bytes = bytes(spec.get("lfh_name", name_bytes))  # type: ignore[arg-type]
        payload = bytes(spec.get("data", b""))  # type: ignore[arg-type]
        flags = int(spec.get("flags", 0))  # type: ignore[arg-type]
        method = int(spec.get("method", zipfile.ZIP_STORED))  # type: ignore[arg-type]
        ext_attr = int(spec.get("external_attr", 0))  # type: ignore[arg-type]
        cd_flags = int(spec.get("cd_flags", flags))  # type: ignore[arg-type]
        crc = int(spec.get("crc_override", zlib.crc32(payload) & 0xFFFFFFFF))  # type: ignore[arg-type]
        comp = zlib.compress(payload)[2:-4] if method == zipfile.ZIP_DEFLATED else payload
        if "offset_override" in spec:
            lh_off = int(spec["offset_override"])  # type: ignore[arg-type]
        else:
            lh_off = len(local_buf)
            local_crc = 0 if (flags & 0x8) else crc
            local_comp_size = int(
                spec.get("lfh_comp_size_override", 0 if (flags & 0x8) else len(comp))  # type: ignore[arg-type]
            )
            local_plain_size = int(
                spec.get("lfh_plain_size_override", 0 if (flags & 0x8) else len(payload))  # type: ignore[arg-type]
            )
            lfh_extra_bytes = bytes(spec.get("lfh_extra", b""))  # type: ignore[arg-type]
            local_buf.extend(
                struct.pack(
                    "<4s5H3L2H",
                    b"PK\x03\x04",
                    20,
                    flags,
                    method,
                    0,
                    0,
                    local_crc,
                    local_comp_size,
                    local_plain_size,
                    len(lfh_name_bytes),
                    len(lfh_extra_bytes),
                )
            )
            local_buf.extend(lfh_name_bytes)
            local_buf.extend(lfh_extra_bytes)
            local_buf.extend(comp)
            if flags & 0x8:
                local_buf.extend(struct.pack("<4s3L", b"PK\x07\x08", crc, len(comp), len(payload)))
        cd_buf.extend(
            struct.pack(
                "<4s6H3L5H2L",
                b"PK\x01\x02",
                20,
                20,
                cd_flags,
                method,
                0,
                0,
                crc,
                len(comp),
                len(payload),
                len(name_bytes),
                0,
                0,
                0,
                0,
                ext_attr,
                lh_off,
            )
        )
        cd_buf.extend(name_bytes)
    cd_off = len(local_buf)
    count = len(entries)
    eocd = struct.pack(
        "<4s4H2LH",
        b"PK\x05\x06",
        0,
        0,
        count,
        count,
        len(cd_buf),
        cd_off,
        0,
    )
    return bytes(local_buf) + bytes(cd_buf) + eocd


def test_pr_i1_target_scoped_zip_accepts_unrelated_andresguard_decoys_and_rejects_target_attacks(
    flutter, tmp_path, monkeypatch
):
    """PR-I1: Unrelated case collisions, decoy names, and pseudo-encrypted entries stay resilient; target attacks fail closed."""
    from tests.test_flutter_unicode import _build_multi_string_elf

    monkeypatch.setenv("FXAPK_FLUTTER_TOOLCHAIN", str(tmp_path / "nonexistent-toolchain.json"))
    plugin = flutter.plugin.FlutterPlugin()
    valid_libapp = _build_multi_string_elf([
        (b"https://api.resilient.test/v1/ok", False),
        ("账户充值管理".encode("utf-16-le"), True),
    ])
    valid_engine = elf_bytes()

    def _run_apk(name: str, raw_zip: bytes) -> dict:
        apk_path = tmp_path / name
        apk_path.write_bytes(raw_zip)
        return plugin.run_static({
            "apk": str(apk_path),
            "out_dir": str(tmp_path / f"out-{name}"),
            "toolchain": None,
            "timeout": 60,
            "expected_apk_sha256": hashlib.sha256(raw_zip).hexdigest(),
        })

    # Positive resilience case: AndResGuard case-colliding resources, invalid decoy names,
    # and unrelated pseudo-encrypted entries (0x809 with data descriptor and 0x1) MUST succeed.
    resilient_zip = _build_raw_zip([
        {"name": b"AndroidManifest.xml", "data": b"synthetic"},
        {"name": b"res/a.png", "data": b"png-lower"},
        {"name": b"res/A.png", "data": b"png-upper"},
        {"name": b"res/bad\x01.xml", "data": b"ctrl-decoy"},
        {"name": b"assets/evil..name ", "data": b"trailing-space"},
        {"name": b"assets/decoy.", "data": b"trailing-dot"},
        {"name": b"assets/pseudo_0x809.bin", "data": b"decoy-dd", "flags": 0x809},
        {"name": b"assets/pseudo_0x001.bin", "data": b"decoy-enc", "flags": 0x1},
        {"name": b"lib/arm64-v8a/", "data": b""},
        {"name": b"lib/arm64-v8a/libapp.so", "data": valid_libapp, "method": zipfile.ZIP_DEFLATED},
        {"name": b"lib/arm64-v8a/libflutter.so", "data": valid_engine, "method": zipfile.ZIP_DEFLATED},
    ])
    res_ok = _run_apk("resilient-andresguard.apk", resilient_zip)
    assert res_ok["metadata"]["status"] == "partial"
    assert res_ok["metadata"]["mode"] == "aot_static_only"
    assert [ep.value for ep in res_ok["endpoints"]] == ["https://api.resilient.test/v1/ok"]
    assert res_ok["metadata"]["business_terms"] == ["账户充值管理"]

    # Negative fail-closed security cases on target members and archive structure.
    base_entries = [
        {"name": b"AndroidManifest.xml", "data": b"synthetic"},
        {"name": b"lib/arm64-v8a/libapp.so", "data": valid_libapp},
        {"name": b"lib/arm64-v8a/libflutter.so", "data": valid_engine},
    ]

    # 1) Exact duplicate lib/arm64-v8a/libapp.so
    res_dup = _run_apk(
        "dup-libapp.apk",
        _build_raw_zip([*base_entries, {"name": b"lib/arm64-v8a/libapp.so", "data": valid_libapp}]),
    )
    assert res_dup["metadata"]["status"] == "failed"
    assert res_dup["metadata"]["reason"] == "apk_zip_duplicate_member"
    assert res_dup["endpoints"] == []

    # 2) Case-variant lib/arm64-v8a/LIBAPP.SO (alone and alongside exact target)
    res_case_only = _run_apk(
        "case-libapp-only.apk",
        _build_raw_zip([
            {"name": b"AndroidManifest.xml", "data": b"synthetic"},
            {"name": b"lib/arm64-v8a/LIBAPP.SO", "data": valid_libapp},
            {"name": b"lib/arm64-v8a/libflutter.so", "data": valid_engine},
        ]),
    )
    assert res_case_only["metadata"]["status"] == "failed"
    assert res_case_only["metadata"]["reason"] == "apk_zip_duplicate_member"
    assert res_case_only["endpoints"] == []

    res_case_pair = _run_apk(
        "case-libapp-pair.apk",
        _build_raw_zip([*base_entries, {"name": b"lib/arm64-v8a/LIBAPP.SO", "data": valid_libapp}]),
    )
    assert res_case_pair["metadata"]["status"] == "failed"
    assert res_case_pair["metadata"]["reason"] == "apk_zip_duplicate_member"
    assert res_case_pair["endpoints"] == []

    # 3) Ancestor non-directory file lib/arm64-v8a
    res_anc = _run_apk(
        "ancestor-file.apk",
        _build_raw_zip([*base_entries, {"name": b"lib/arm64-v8a", "data": b"not-a-dir"}]),
    )
    assert res_anc["metadata"]["status"] == "failed"
    assert res_anc["metadata"]["reason"] == "apk_zip_path_collision"
    assert res_anc["endpoints"] == []

    # 4) Descendant entry lib/arm64-v8a/libapp.so/x
    res_desc = _run_apk(
        "descendant-entry.apk",
        _build_raw_zip([*base_entries, {"name": b"lib/arm64-v8a/libapp.so/x", "data": b"child"}]),
    )
    assert res_desc["metadata"]["status"] == "failed"
    assert res_desc["metadata"]["reason"] == "apk_zip_path_collision"
    assert res_desc["endpoints"] == []

    # 5) Directory entry at exact target path lib/arm64-v8a/libapp.so/
    res_tdir = _run_apk(
        "target-as-dir.apk",
        _build_raw_zip([
            {"name": b"AndroidManifest.xml", "data": b"synthetic"},
            {"name": b"lib/arm64-v8a/libapp.so/", "data": b""},
            {"name": b"lib/arm64-v8a/libflutter.so", "data": valid_engine},
        ]),
    )
    assert res_tdir["metadata"]["status"] == "failed"
    assert res_tdir["metadata"]["reason"] == "apk_zip_path_collision"
    assert res_tdir["endpoints"] == []

    # 6) Overlapping local header offsets
    res_overlap = _run_apk(
        "overlap-offsets.apk",
        _build_raw_zip([
            {"name": b"AndroidManifest.xml", "data": b"synthetic"},
            {"name": b"assets/overlap.bin", "data": b"synthetic", "offset_override": 0},
            {"name": b"lib/arm64-v8a/libapp.so", "data": valid_libapp},
            {"name": b"lib/arm64-v8a/libflutter.so", "data": valid_engine},
        ]),
    )
    assert res_overlap["metadata"]["status"] == "failed"
    assert res_overlap["metadata"]["reason"] == "apk_zip_member_overlap"
    assert res_overlap["endpoints"] == []

    # 7) Target libapp.so with pseudo-encrypted flag_bits |= 0x1
    res_enc_target = _run_apk(
        "encrypted-libapp.apk",
        _build_raw_zip([
            {"name": b"AndroidManifest.xml", "data": b"synthetic"},
            {"name": b"lib/arm64-v8a/libapp.so", "data": valid_libapp, "flags": 0x1},
            {"name": b"lib/arm64-v8a/libflutter.so", "data": valid_engine},
        ]),
    )
    assert res_enc_target["metadata"]["status"] == "failed"
    assert res_enc_target["metadata"]["reason"] == "archive_local_header_invalid"
    assert res_enc_target["endpoints"] == []

    # 8) Target libflutter.so with pseudo-encrypted flag_bits |= 0x1
    res_enc_engine = _run_apk(
        "encrypted-libflutter.apk",
        _build_raw_zip([
            {"name": b"AndroidManifest.xml", "data": b"synthetic"},
            {"name": b"lib/arm64-v8a/libapp.so", "data": valid_libapp},
            {"name": b"lib/arm64-v8a/libflutter.so", "data": valid_engine, "flags": 0x809},
        ]),
    )
    assert res_enc_engine["metadata"]["status"] == "failed"
    assert res_enc_engine["metadata"]["reason"] == "archive_local_header_invalid"
    assert res_enc_engine["endpoints"] == []

    # 9) Prepended polyglot bytes before first local header MUST fail closed
    res_poly = _run_apk("prepended-junk.apk", _build_raw_zip(base_entries, leading_junk=b"JUNK"))
    assert res_poly["metadata"]["status"] == "failed"
    assert res_poly["metadata"]["reason"] == "apk_zip_invalid_first_offset"
    assert res_poly["endpoints"] == []

    # 10) Red-team canonical smuggling vectors in CD (dot/slash/traversal/trailing/NUL/NFKC/backslash/ancestor/descendant)
    import os
    import stat

    smuggle_cases: list[tuple[str, dict[str, object]]] = [
        ("dot-prefix-target", {"name": b"./lib/arm64-v8a/libapp.so", "data": valid_libapp}),
        ("abs-slash-target", {"name": b"/lib/arm64-v8a/libapp.so", "data": valid_libapp}),
        ("double-slash-target", {"name": b"lib//arm64-v8a/libapp.so", "data": valid_libapp}),
        ("dotdot-target", {"name": b"lib/x/../arm64-v8a/libapp.so", "data": valid_libapp}),
        ("trailing-space-target", {"name": b"lib/arm64-v8a/libapp.so ", "data": valid_libapp}),
        ("trailing-dot-target", {"name": b"lib/arm64-v8a/libapp.so.", "data": valid_libapp}),
        ("trailing-tab-target", {"name": b"lib/arm64-v8a/libapp.so\t", "data": valid_libapp}),
        ("nul-smuggle-target", {"name": b"lib/arm64-v8a/\x00libapp.so", "data": valid_libapp}),
        (
            "nfkc-fullwidth-utf8",
            {"name": "\uff4cib/arm64-v8a/libapp.so".encode("utf-8"), "data": valid_libapp, "flags": 0x800},
        ),
        (
            "nfkc-fullwidth-cp437",
            {"name": "\uff4cib/arm64-v8a/libapp.so".encode("utf-8"), "data": valid_libapp, "flags": 0},
        ),
        ("backslash-target", {"name": b"lib\\arm64-v8a\\libapp.so", "data": valid_libapp}),
        ("case-ancestor-dir", {"name": b"LIB/ARM64-V8A/", "data": b""}),
        ("nonempty-ancestor-dir", {"name": b"lib/arm64-v8a/", "data": b"junk"}),
        ("symlink-ancestor-dir", {"name": b"lib/arm64-v8a/", "data": b"", "external_attr": stat.S_IFLNK << 16}),
        ("dot-prefix-ancestor", {"name": b"./lib/arm64-v8a", "data": b"file"}),
        ("dot-prefix-descendant", {"name": b"./lib/arm64-v8a/libapp.so/x", "data": b"child"}),
        ("backslash-descendant", {"name": b"lib\\arm64-v8a\\libapp.so\\x", "data": b"child"}),
        # 11) LFH-vs-CD filename smuggling (CD looks innocent, LFH names target / descendant / ancestor)
        (
            "lfh-smuggle-target",
            {"name": b"assets/innocent.bin", "lfh_name": b"lib/arm64-v8a/libapp.so", "data": b"decoy"},
        ),
        (
            "lfh-smuggle-backslash-target",
            {"name": b"assets/innocent2.bin", "lfh_name": b"lib\\arm64-v8a\\libapp.so", "data": b"decoy"},
        ),
        (
            "lfh-smuggle-descendant",
            {"name": b"assets/innocent3.bin", "lfh_name": b"./lib/arm64-v8a/libapp.so/x", "data": b"decoy"},
        ),
        (
            "lfh-smuggle-ancestor",
            {"name": b"assets/innocent4.bin", "lfh_name": b"lib/arm64-v8a/", "data": b"decoy"},
        ),
    ]
    with monkeypatch.context() as mp:
        # Force POSIX os.sep to prove backslash canonicalization is platform-independent.
        mp.setattr(os, "sep", "/")
        for label, entry_spec in smuggle_cases:
            res_smuggle = _run_apk(
                f"smuggle-{label}.apk",
                _build_raw_zip([*base_entries, entry_spec]),
            )
            assert res_smuggle["metadata"]["status"] == "failed", f"{label} MUST fail closed"
            assert res_smuggle["metadata"]["reason"] in {
                "apk_zip_duplicate_member",
                "apk_zip_path_collision",
                "apk_zip_invalid_member_name",
                "archive_local_header_invalid",
            }, f"{label} unexpected reason: {res_smuggle['metadata']['reason']!r}"
            assert res_smuggle["endpoints"] == []

    # 12) DEFLATE-compressed empty ancestor directory (lib/arm64-v8a/) MUST succeed via run_static()!
    deflated_dir_zip = _build_raw_zip([
        {"name": b"AndroidManifest.xml", "data": b"synthetic"},
        {"name": b"lib/", "data": b"", "method": zipfile.ZIP_DEFLATED},
        {"name": b"lib/arm64-v8a/", "data": b"", "method": zipfile.ZIP_DEFLATED},
        {"name": b"lib/arm64-v8a/libapp.so", "data": valid_libapp, "method": zipfile.ZIP_DEFLATED},
        {"name": b"lib/arm64-v8a/libflutter.so", "data": valid_engine, "method": zipfile.ZIP_DEFLATED},
    ])
    res_deflated_dir = _run_apk("deflated-ancestor-dir.apk", deflated_dir_zip)
    assert res_deflated_dir["metadata"]["status"] == "partial"
    assert [ep.value for ep in res_deflated_dir["endpoints"]] == ["https://api.resilient.test/v1/ok"]
    assert "账户充值管理" in res_deflated_dir["metadata"]["business_terms"]

    # 13) Non-target entry with benign CD size but oversized LFH compress_size / STORED plain_size
    #     crossing into lib/arm64-v8a/libapp.so MUST fail closed as apk_zip_member_overlap!
    res_lfh_csize = _run_apk(
        "lfh-csize-overlap.apk",
        _build_raw_zip([
            {"name": b"AndroidManifest.xml", "data": b"synthetic"},
            {
                "name": b"assets/lfh_csize_bomb.bin",
                "data": b"tiny",
                "method": zipfile.ZIP_DEFLATED,
                "lfh_comp_size_override": len(valid_libapp) + 512,
            },
            {"name": b"lib/arm64-v8a/libapp.so", "data": valid_libapp},
            {"name": b"lib/arm64-v8a/libflutter.so", "data": valid_engine},
        ]),
    )
    assert res_lfh_csize["metadata"]["status"] == "failed"
    assert res_lfh_csize["metadata"]["reason"] == "apk_zip_member_overlap"
    assert res_lfh_csize["endpoints"] == []

    res_lfh_usize = _run_apk(
        "lfh-usize-overlap.apk",
        _build_raw_zip([
            {"name": b"AndroidManifest.xml", "data": b"synthetic"},
            {
                "name": b"assets/lfh_usize_bomb.bin",
                "data": b"tiny",
                "method": zipfile.ZIP_STORED,
                "lfh_plain_size_override": len(valid_libapp) + 512,
            },
            {"name": b"lib/arm64-v8a/libapp.so", "data": valid_libapp},
            {"name": b"lib/arm64-v8a/libflutter.so", "data": valid_engine},
        ]),
    )
    assert res_lfh_usize["metadata"]["status"] == "failed"
    assert res_lfh_usize["metadata"]["reason"] == "apk_zip_member_overlap"
    assert res_lfh_usize["endpoints"] == []

    # 14) DEFLATE empty ancestor dir with data-descriptor flag (0x8) and conflicting oversized
    #     LFH compress_size crossing into lib/arm64-v8a/libapp.so MUST fail closed!
    res_anc_dd_overlap = _run_apk(
        "deflated-ancestor-dd-lfh-overlap.apk",
        _build_raw_zip([
            {"name": b"AndroidManifest.xml", "data": b"synthetic"},
            {
                "name": b"lib/arm64-v8a/",
                "data": b"",
                "method": zipfile.ZIP_DEFLATED,
                "flags": 0x8,
                "lfh_comp_size_override": len(valid_libapp) + 512,
            },
            {"name": b"lib/arm64-v8a/libapp.so", "data": valid_libapp},
            {"name": b"lib/arm64-v8a/libflutter.so", "data": valid_engine},
        ]),
    )
    assert res_anc_dd_overlap["metadata"]["status"] == "failed"
    assert res_anc_dd_overlap["metadata"]["reason"] == "apk_zip_member_overlap"
    assert res_anc_dd_overlap["endpoints"] == []

    # 15) STORED exact ancestor dir with mismatched LFH flags or non-zero CRC MUST fail closed!
    res_stored_anc_crc = _run_apk(
        "stored-ancestor-bad-crc.apk",
        _build_raw_zip([
            {"name": b"AndroidManifest.xml", "data": b"synthetic"},
            {"name": b"lib/arm64-v8a/", "data": b"", "crc_override": 0x12345678},
            {"name": b"lib/arm64-v8a/libapp.so", "data": valid_libapp},
            {"name": b"lib/arm64-v8a/libflutter.so", "data": valid_engine},
        ]),
    )
    assert res_stored_anc_crc["metadata"]["status"] == "failed"
    assert res_stored_anc_crc["metadata"]["reason"] in {
        "apk_zip_crc_mismatch",
        "archive_local_header_invalid",
    }
    assert res_stored_anc_crc["endpoints"] == []

    res_stored_anc_flags = _run_apk(
        "stored-ancestor-lfh-mismatch.apk",
        _build_raw_zip([
            {"name": b"AndroidManifest.xml", "data": b"synthetic"},
            {"name": b"lib/arm64-v8a/", "data": b"", "flags": 0x800, "cd_flags": 0},
            {"name": b"lib/arm64-v8a/libapp.so", "data": valid_libapp},
            {"name": b"lib/arm64-v8a/libflutter.so", "data": valid_engine},
        ]),
    )
    assert res_stored_anc_flags["metadata"]["status"] == "failed"
    assert res_stored_anc_flags["metadata"]["reason"] == "archive_local_header_invalid"
    assert res_stored_anc_flags["endpoints"] == []

    # 16) Non-target ZIP64 local span (0xFFFFFFFF + tag 0x0001) crossing into libapp.so MUST fail closed,
    #     and 0xFFFFFFFF without a valid ZIP64 extra field MUST fail closed as archive_local_header_invalid!
    z64_overlap_extra = struct.pack("<HHQQ", 1, 16, 4, len(valid_libapp) + 512)
    res_z64_overlap = _run_apk(
        "nontarget-zip64-overlap.apk",
        _build_raw_zip([
            {"name": b"AndroidManifest.xml", "data": b"synthetic"},
            {
                "name": b"assets/z64_overlap.bin",
                "data": b"tiny",
                "method": zipfile.ZIP_DEFLATED,
                "lfh_plain_size_override": 0xFFFFFFFF,
                "lfh_comp_size_override": 0xFFFFFFFF,
                "lfh_extra": z64_overlap_extra,
            },
            {"name": b"lib/arm64-v8a/libapp.so", "data": valid_libapp},
            {"name": b"lib/arm64-v8a/libflutter.so", "data": valid_engine},
        ]),
    )
    assert res_z64_overlap["metadata"]["status"] == "failed"
    assert res_z64_overlap["metadata"]["reason"] == "apk_zip_member_overlap"
    assert res_z64_overlap["endpoints"] == []

    res_z64_missing = _run_apk(
        "nontarget-zip64-missing-extra.apk",
        _build_raw_zip([
            {"name": b"AndroidManifest.xml", "data": b"synthetic"},
            {
                "name": b"assets/z64_missing.bin",
                "data": b"tiny",
                "method": zipfile.ZIP_DEFLATED,
                "lfh_comp_size_override": 0xFFFFFFFF,
            },
            {"name": b"lib/arm64-v8a/libapp.so", "data": valid_libapp},
            {"name": b"lib/arm64-v8a/libflutter.so", "data": valid_engine},
        ]),
    )
    assert res_z64_missing["metadata"]["status"] == "failed"
    assert res_z64_missing["metadata"]["reason"] == "archive_local_header_invalid"
    assert res_z64_missing["endpoints"] == []





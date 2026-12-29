"""End-to-end checks for the shared stage, without any external process observations."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
import sys
import zipfile

import pytest
from typer.testing import CliRunner

from fxapk.cli import app
from fxapk.core import apk, pipeline, upload_config, visibility
from fxapk.core.coverage import collect_coverage
from fxapk.core.models import AnalysisConfig
from fxapk.core.parser_worker import _config_from_request, _parser_config
from fxapk.core.proctree import OwnedRun
from fxapk.core.upload_config import integration
from fxapk.core.upload_config.model import sha
from fxapk.report.digest import build_digest
from fxapk.report.html import render_to_string
from tests.conftest import FakeContext


class _Snapshot(FakeContext):
    sample_sha256: str


@pytest.fixture
def snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Snapshot:
    p = tmp_path / "unit.apk"
    entries = {
        "AndroidManifest.xml": b"<manifest/>",
        "assets/profile": b'{"submitPrivateKeyUrl":"https://192.0.2.33/route"}',
    }
    with zipfile.ZipFile(p, "w") as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    ctx = _Snapshot(apk_path=str(p), files=entries)
    ctx.sample_sha256 = sha(p.read_bytes())
    monkeypatch.setattr(pipeline, "discover_analyzers", lambda: [])
    monkeypatch.setattr(pipeline, "discover_enrichers", lambda: [])
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())
    return ctx


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_default_pipeline_shared_result(snapshot):
    report = pipeline.run(snapshot, AnalysisConfig(online=False))
    review = report.meta["upload_config"]
    assert review["status"] == "hit" and review["unique_ips"] == ["192.0.2.33"]
    (stage,) = (s for s in report.analyzer_status if s["name"] == "upload_config")
    assert stage["coverage_status"] == "hit"
    assert len([r for r in report.analyzer_status if r["name"] == "upload_config"]) == 1
    assert (
        len(
            [
                r
                for r in report.meta["stage_status"]
                if r["name"] == "upload_config" and r["status"] == "ran"
            ]
        )
        == 1
    )
    assert [f.id for f in report.findings].count("UPLOAD_CONFIG_CANDIDATE") == 1
    assert not report.endpoints and not report.leads
    assert build_digest({"meta": report.meta})["upload_config"]["candidate_ips"] == ["192.0.2.33"]
    pipeline.invalidate_upload_config(report)
    assert stage["coverage_status"] == "failed"
    assert not report.meta["upload_config"]["targets"] and report.analysis_status != "complete"
    assert not any(f.id == "UPLOAD_CONFIG_CANDIDATE" for f in report.findings)
    assert not build_digest({"meta": report.meta})["upload_config"].get("candidate_ips")


@pytest.mark.parametrize(
    "case", ["off", "directory", "split", "extra_only", "missing_digest", "not_mobile"]
)
def test_auto_gate(snapshot, monkeypatch, case):
    def unexpected(*args, **kwargs):
        pytest.fail("should not dispatch")

    monkeypatch.setattr(integration, "inspect", unexpected)
    if case == "directory":
        snapshot.main_dex_report = {"directory_bundle": {"input_kind": "directory"}}
    elif case == "split":
        snapshot.main_dex_report = {"split_bundle": {"input_kind": "file"}}
    elif case == "missing_digest":
        snapshot.sample_sha256 = ""
    elif case == "extra_only":
        snapshot._files = {"AndroidManifest.xml": b"x", "classes.dex": b"x"}
    elif case == "not_mobile":
        snapshot.platform = "windows"
    config = AnalysisConfig(online=False, upload_config=False if case == "off" else None)
    assert integration.run(snapshot, config, snapshot.platform, snapshot.sample_sha256) is None


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_report_identity_mismatch(snapshot):
    snapshot.sample_sha256 = "f" * 64
    report = pipeline.run(snapshot, AnalysisConfig(online=False, upload_config=True))
    assert report.meta["upload_config"]["gaps"] == ["sample_hash_mismatch"]
    assert not report.endpoints and not report.meta["upload_config"]["targets"]
    assert report.analysis_status in {"partial", "failed"}


@pytest.fixture
def unavailable_memory_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    job = OwnedRun(None, "", "", False, False, True, False, ("memory_limit_unavailable",))
    monkeypatch.setattr(upload_config, "run_owned", lambda *args, **kwargs: job)


@pytest.mark.parametrize(
    "mode,execution,health", [(None, "skipped", "complete"), (True, "error", "partial")]
)
def test_unsupported_upload_coverage(
    snapshot: _Snapshot, unavailable_memory_limit: None, monkeypatch: pytest.MonkeyPatch,
    mode: bool | None, execution: str, health: str,
) -> None:
    def successful_analyzer(state: pipeline._PipelineState) -> None:
        state.analyzer_status.append({"name": "synthetic", "status": "ran"})
        state.meta.update(native_files_scanned=3, resource_files_scanned=3)

    monkeypatch.setattr(pipeline, "_stage_run_analyzers", successful_analyzer)
    report = pipeline.run(snapshot, AnalysisConfig(online=False, upload_config=mode))
    review = report.meta["upload_config"]
    assert review["status"] == "unsupported"
    assert review["gaps"] == ["platform_memory_limit_unavailable"]
    assert not review["targets"] and not review["unique_ips"]
    (row,) = (s for s in report.analyzer_status if s["name"] == "upload_config")
    assert row["status"] == execution and row["coverage_status"] == "unsupported"
    assert row["reason"] == "platform_memory_limit_unavailable"
    assert report.analysis_status == health
    assert report.completeness == (1.0 if mode is None else 0.5)
    assert visibility._native_visibility(report.meta)[0] == "complete"
    assert visibility._resource_visibility(report.meta)[0] == "complete"
    digest = build_digest({"meta": report.meta})["upload_config"]
    assert digest["status"] == "unsupported" and not digest["candidate_ips"]
    assert digest["reason"] == "platform_memory_limit_unavailable"
    assert "未运行上传配置核查" in render_to_string(report)


@pytest.mark.parametrize("phase", ["parser", "worker"])
@pytest.mark.parametrize("strict", [False, True])
def test_unsupported_upload_cli_preserves_failure_exit(
    snapshot: _Snapshot, unavailable_memory_limit: None, monkeypatch: pytest.MonkeyPatch,
    phase: str, strict: bool,
) -> None:
    def load_sample(path: str, config: AnalysisConfig) -> _Snapshot:
        if phase == "parser":
            raise apk.ApkParseError(parser_receipt={"reason": "parser_memory_limit_unavailable"})
        return snapshot

    monkeypatch.setattr(apk, "load_sample", load_sample)
    args = ["upload-config", str(snapshot.apk_path)]
    if strict:
        args.append("--strict")
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 2, result.output
    review = json.loads(result.stdout)
    assert review["status"] == "unsupported"
    assert review["gaps"] == ["platform_memory_limit_unavailable"]
    assert not review["targets"] and not review["unique_ips"]


@pytest.mark.parametrize("code,enforced,reasons", [
    (1, True, ()), (None, True, ()), (0, False, ()), (1, True, ("memory_limit_unavailable",)),
])
def test_incomplete_worker_is_still_a_failure(
    snapshot: _Snapshot, monkeypatch: pytest.MonkeyPatch,
    code: int | None, enforced: bool, reasons: tuple[str, ...],
) -> None:
    job = OwnedRun(code, "", "", False, True, True, False, reasons, memory_limit_enforced=enforced)
    monkeypatch.setattr(upload_config, "run_owned", lambda *args, **kwargs: job)
    review = upload_config.inspect(
        Path(snapshot.apk_path), snapshot.sample_sha256, "android", snapshot.package_name
    )
    assert review["status"] == "failed" and review["gaps"] == ["worker_incomplete"]


@pytest.mark.parametrize("mode", [False, None])
def test_skipped_review_cannot_appear_as_a_completed_inspection(snapshot, mode):
    if mode is None:
        snapshot.sample_sha256 = ""
    report = pipeline.run(snapshot, AnalysisConfig(online=False, upload_config=mode))
    expected = "disabled" if mode is False else "not_applicable_or_unbound"
    assert report.meta["upload_config_skip_reason"] == expected
    assert build_digest({"meta": report.meta})["upload_config"] == {
        "status": "skipped",
        "reason": expected,
    }
    assert not any(r["name"] == "upload_config" for r in report.analyzer_status)
    assert "upload_config" not in report.meta


@pytest.mark.parametrize(
    "issue",
    [
        "encrypted_main_not_run",
        "missing_ipa_identity",
        "main_image_unavailable",
        "bad_info_plist",
    ],
)
def test_native_coverage_accounts_for_main_image_blockers(issue):
    meta = {
        "native_files_scanned": 3,
        "resource_files_scanned": 3,
        "upload_config": {"status": "partial", "gaps": [issue], "libraries": []},
    }
    assert visibility._native_visibility(meta)[0] == "partial"
    expected = "partial" if issue == "bad_info_plist" else "complete"
    assert visibility._resource_visibility(meta)[0] == expected


def test_companion_paths_are_never_accepted_from_parser(snapshot):
    config = AnalysisConfig(online=False, upload_trace="trace")
    wire = _parser_config(config)
    assert not any(key.startswith("upload_") for key in wire)
    assert _config_from_request(wire) == AnalysisConfig(online=False)
    with pytest.raises(ValueError, match="invalid_request"):
        _config_from_request({**wire, "upload_peer": None})
    with pytest.raises(ValueError, match="invalid_request"):
        _config_from_request({**wire, "unexpected": True})
    review = integration.run(snapshot, config, "android", snapshot.sample_sha256)
    assert review is not None and review["status"] == "failed"
    with pytest.raises(ValueError, match="invalid_request"):
        _config_from_request(asdict(config))
    raw = asdict(AnalysisConfig())
    raw["upload_config"] = "enabled"
    with pytest.raises(ValueError, match="invalid_request"):
        _config_from_request(raw)


def test_partial_coverage_affects_only_relevant_layers(snapshot, monkeypatch):
    def review(*args, **kwargs):
        return {
            "status": "partial",
            "gaps": ["config_parse_incomplete"],
            "targets": [],
            "large_resources_excluded": 4,
        }

    monkeypatch.setattr(integration, "inspect", review)
    report = pipeline.run(snapshot, AnalysisConfig(online=False))
    assert report.analysis_status == "partial"
    assert collect_coverage(report.meta)["upload_config_oversize_skipped"] == 4
    native = {
        "native_files_scanned": 3,
        "resource_files_scanned": 3,
        "upload_config": {
            "status": "partial",
            "gaps": ["additional_initializers_not_run"],
            "libraries": [],
        },
    }
    assert visibility._native_visibility(native)[0] == "partial"
    assert visibility._resource_visibility(native)[0] == "complete"
    native["upload_config"]["gaps"] = ["trace_identity_mismatch"]
    assert visibility._native_visibility(native)[0] == "complete"
    assert visibility._resource_visibility(native)[0] == "complete"


def test_analyze_auto_and_off(snapshot, monkeypatch, tmp_path):
    monkeypatch.setattr(apk, "load_sample", lambda *a, **kw: snapshot)
    monkeypatch.setenv("FXAPK_NO_DEVICE_PROBE", "1")
    calls = []
    original = integration.inspect

    def record(*a, **kw):
        calls.append(a[1])
        return original(*a, **kw)

    monkeypatch.setattr(integration, "inspect", record)
    for mode in ("auto", "off"):
        dest = tmp_path / mode
        opts = [
            "analyze",
            str(snapshot.apk_path),
            "--offline",
            "--no-companion",
            "--out",
            str(dest),
        ]
        if mode == "off":
            opts.append("--no-upload-config")
        res = CliRunner().invoke(app, opts)
        assert res.exit_code == 0, (res.output, str(res.exception))
        data = json.loads((dest / (Path(snapshot.apk_path).stem + ".json")).read_bytes())
        assert ("upload_config" in data["meta"]) == (mode == "auto")
        assert ("上传地址配置核查" in next(dest.glob("*.html")).read_text("utf-8")) == (
            mode == "auto"
        )
    assert calls == [snapshot.sample_sha256]

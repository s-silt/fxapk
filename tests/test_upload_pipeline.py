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
    assert {(ep.kind, ep.value) for ep in report.endpoints} == {
        ("url", "https://192.0.2.33/route"),
        ("ip", "192.0.2.33"),
    }
    assert all(ev.source == "upload-config" for ep in report.endpoints for ev in ep.evidences)
    assert [(lead.category.value, lead.value) for lead in report.leads] == [("IP", "192.0.2.33")]
    assert build_digest({"meta": report.meta})["upload_config"]["candidate_ips"] == ["192.0.2.33"]
    pipeline.invalidate_upload_config(report)
    assert stage["coverage_status"] == "failed"
    assert not report.meta["upload_config"]["targets"] and report.analysis_status != "complete"
    assert not report.endpoints and not report.leads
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


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_upload_config_targets_enter_passive_enrichment_and_invalidation_keeps_other_sources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from fxapk.core.models import AnalyzerResult, Endpoint, EnrichmentResult, Evidence
    from fxapk.core.registry import BaseEnricher

    apk_path = tmp_path / "enrich_targets.apk"
    entries = {
        "AndroidManifest.xml": b"<manifest/>",
        "assets/profile": json.dumps({
            "uploadMnemonicUrl": "https://upload-target.example.com/collect",
            "submitPrivateKeyUrl": "https://second-upload.example.com/upload",
            "reportLocalUrl": "https://192.168.1.9/skip",
        }).encode("utf-8"),
    }
    with zipfile.ZipFile(apk_path, "w") as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    ctx = _Snapshot(apk_path=str(apk_path), files=entries)
    ctx.sample_sha256 = sha(apk_path.read_bytes())

    seen_enriched: list[tuple[str, str]] = []

    class _FakePassiveEnricher(BaseEnricher):
        name = "synthetic_passive"
        applies_to = ("domain", "ip")
        phase = "attribution"
        active = False

        def enrich(self, endpoint: Endpoint) -> EnrichmentResult:
            seen_enriched.append((endpoint.kind, endpoint.value))
            return EnrichmentResult(provider=self.name, ok=True, data={"observed": True})

    class _FakeStaticAnalyzer:
        name = "synthetic_static"

        def analyze(self, _ctx: object) -> AnalyzerResult:
            return AnalyzerResult(
                analyzer=self.name,
                endpoints=[
                    Endpoint(
                        value="upload-target.example.com",
                        kind="domain",
                        evidences=[Evidence(source="resource", location="assets/other.json", snippet="independent")],
                    )
                ],
            )

    monkeypatch.setattr(pipeline, "discover_analyzers", lambda: [_FakeStaticAnalyzer()])
    monkeypatch.setattr(pipeline, "discover_enrichers", lambda: [_FakePassiveEnricher()])
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())

    report = pipeline.run(ctx, AnalysisConfig(online=True))
    assert ("domain", "upload-target.example.com") in seen_enriched
    assert ("domain", "second-upload.example.com") in seen_enriched
    assert ("ip", "192.168.1.9") not in seen_enriched

    by_lead = {(lead.category.value, lead.value): lead for lead in report.leads}
    assert ("DOMAIN", "upload-target.example.com") in by_lead
    assert ("DOMAIN", "second-upload.example.com") in by_lead
    assert by_lead[("DOMAIN", "second-upload.example.com")].advice == "建议调证"
    assert by_lead[("DOMAIN", "second-upload.example.com")].is_runtime_contact is False
    assert by_lead[("DOMAIN", "second-upload.example.com")].is_runtime_seen is False

    pipeline.invalidate_upload_config(report)
    remaining_eps = {(ep.kind, ep.value): ep for ep in report.endpoints}
    assert ("domain", "second-upload.example.com") not in remaining_eps
    assert ("url", "https://second-upload.example.com/upload") not in remaining_eps
    assert ("ip", "192.168.1.9") not in remaining_eps
    assert ("domain", "upload-target.example.com") in remaining_eps
    assert [ev.source for ev in remaining_eps[("domain", "upload-target.example.com")].evidences] == ["resource"]
    assert {(lead.category.value, lead.value) for lead in report.leads} == {("DOMAIN", "upload-target.example.com")}


def test_upload_config_initializer_target_enters_enrichment(
    snapshot: _Snapshot, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from fxapk.core.models import Endpoint, EnrichmentResult
    from fxapk.core.registry import BaseEnricher

    seen_enriched: list[tuple[str, str]] = []

    class _FakePassiveEnricher(BaseEnricher):
        name = "synthetic_passive"
        applies_to = ("domain", "ip")
        phase = "attribution"
        active = False

        def enrich(self, endpoint: Endpoint) -> EnrichmentResult:
            seen_enriched.append((endpoint.kind, endpoint.value))
            return EnrichmentResult(provider=self.name, ok=True, data={"observed": True})

    def _fake_inspect(*_args: object, **_kwargs: object) -> dict:
        return {
            "schema": "upload-config/1",
            "status": "hit",
            "platform": "ios",
            "sample_sha256": snapshot.sample_sha256,
            "network_access": False,
            "gaps": [],
            "libraries": [],
            "dex": [],
            "unique_ips": [],
            "targets": [
                {
                    "host": "ios-init.example.com",
                    "ip": None,
                    "port": 443,
                    "explicit_port": False,
                    "scheme": "https",
                    "path": "/push",
                    "url": "https://ios-init.example.com/push",
                    "redacted": False,
                    "role": "mnemonic",
                    "source": "initializer",
                    "member": "Payload/App.app/Frameworks/Upload.dylib",
                    "member_sha256": "a" * 64,
                    "runtime_observed": False,
                    "reachability": "unknown",
                    "body_verified": False,
                }
            ],
        }

    monkeypatch.setattr(integration, "inspect", _fake_inspect)
    monkeypatch.setattr(pipeline, "discover_enrichers", lambda: [_FakePassiveEnricher()])
    report = pipeline.run(snapshot, AnalysisConfig(online=True))
    assert seen_enriched == [("domain", "ios-init.example.com")]
    ep = next(ep for ep in report.endpoints if ep.kind == "domain" and ep.value == "ios-init.example.com")
    assert ep.evidences[0].reference_status == "referenced"
    assert ep.evidences[0].provenance["request_reference_resolved"] is False
    assert any(
        lead.category.value == "DOMAIN" and lead.value == "ios-init.example.com" and lead.advice == "建议调证"
        for lead in report.leads
    )


def test_upload_config_redacted_url_emits_host_only_and_static_consumers_recognize_source() -> None:
    from fxapk.config.asset_score import score_asset
    from fxapk.core.integrity import evidence_id
    from fxapk.core.phase2.evidence_map import PackageEvidenceIndex
    from fxapk.core.phase2.inventory import ReviewCandidate, _stable_parent_id, candidate_id
    from fxapk.report import json as report_json

    review = {
        "schema": "upload-config/1",
        "status": "hit",
        "platform": "android",
        "sample_sha256": "a" * 64,
        "targets": [
            {
                "host": "redacted-upload.example.com",
                "ip": None,
                "port": 443,
                "explicit_port": False,
                "scheme": "https",
                "path": "/submit",
                "url": "https://redacted-upload.example.com/submit",
                "redacted": True,
                "role": "mnemonic",
                "source": "config",
                "member": "assets/profile.json",
                "member_sha256": "b" * 64,
                "runtime_observed": False,
                "reachability": "unknown",
                "body_verified": False,
            },
            {
                "host": "linked-init.example.com",
                "ip": None,
                "port": 443,
                "explicit_port": False,
                "scheme": "https",
                "path": "/push",
                "url": "https://linked-init.example.com/push",
                "redacted": False,
                "role": "mnemonic",
                "source": "initializer",
                "member": "Payload/App.app/Frameworks/Upload.dylib",
                "member_sha256": "c" * 64,
                "request_reference": {"load": "0x100", "call": "0x104", "callee": "0x200"},
                "runtime_observed": False,
                "reachability": "unknown",
                "body_verified": False,
            },
        ],
    }
    eps = integration.endpoints(review)
    keys = {(ep.kind, ep.value) for ep in eps}
    assert ("domain", "redacted-upload.example.com") in keys
    assert ("url", "https://redacted-upload.example.com/submit") not in keys
    assert ("domain", "linked-init.example.com") in keys
    assert ("url", "https://linked-init.example.com/push") in keys

    redacted_ep = next(ep for ep in eps if ep.kind == "domain" and ep.value == "redacted-upload.example.com")
    assert redacted_ep.evidences[0].provenance["url_redacted"] is True
    assert redacted_ep.evidences[0].reference_status == "resolved"
    linked_ep = next(ep for ep in eps if ep.kind == "domain" and ep.value == "linked-init.example.com")
    assert linked_ep.evidences[0].reference_status == "resolved"
    assert linked_ep.evidences[0].provenance["request_reference_resolved"] is True

    scored = score_asset(redacted_ep)
    assert scored.score == 40
    assert "apk-code-ref+30" in scored.reasons

    serialized_ep = report_json._to_jsonable(redacted_ep)
    ev0 = serialized_ep["evidences"][0]
    eid = ev0.get("evidence_id") or evidence_id(ev0["source"], ev0["location"])
    ev0["evidence_id"] = eid
    identity = _stable_parent_id("endpoints", serialized_ep)
    assert identity is not None
    parent_id, display = identity
    cand = ReviewCandidate(
        candidate_id("pkg", "endpoints", parent_id, eid, "case_evidence"),
        "pkg",
        "endpoints",
        parent_id,
        eid,
        "case_evidence",
        True,
        "m" * 64,
        "report.json",
        display_value=display,
    )
    payload = {
        "meta": {"platform": "android"},
        "endpoints": [serialized_ep],
        "leads": [],
    }
    index = PackageEvidenceIndex(payload, [cand])
    resolved = index.resolve(redacted_ep)
    assert resolved["candidate_refs"]
    assert resolved["candidate_refs"][0]["stages"] == ["static"]


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_report_reread_hides_unbound_upload_endpoints_and_leads_while_keeping_independent_sources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from fxapk.core.models import AnalyzerResult, Endpoint, Evidence
    from fxapk.report import json as report_json

    apk_path = tmp_path / "reread.apk"
    entries = {
        "AndroidManifest.xml": b"<manifest/>",
        "assets/profile": json.dumps({
            "uploadMnemonicUrl": "https://upload-only.example.com/collect",
            "submitPrivateKeyUrl": "https://shared-host.example.com/upload",
        }).encode("utf-8"),
    }
    with zipfile.ZipFile(apk_path, "w") as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    ctx = _Snapshot(apk_path=str(apk_path), files=entries)
    ctx.sample_sha256 = sha(apk_path.read_bytes())

    class _FakeStaticAnalyzer:
        name = "synthetic_static"

        def analyze(self, _ctx: object) -> AnalyzerResult:
            return AnalyzerResult(
                analyzer=self.name,
                endpoints=[
                    Endpoint(
                        value="shared-host.example.com",
                        kind="domain",
                        evidences=[Evidence(source="resource", location="assets/app.json", snippet="independent")],
                    )
                ],
            )

    monkeypatch.setattr(pipeline, "discover_analyzers", lambda: [_FakeStaticAnalyzer()])
    report = pipeline.run(ctx, AnalysisConfig(online=False))
    serialized = report_json._to_jsonable(report)

    valid_digest = build_digest(serialized)
    valid_lead_vals = {row["value"] for row in valid_digest["leads"]}
    assert {"upload-only.example.com", "shared-host.example.com"} <= valid_lead_vals
    assert render_to_string(report).count("upload-only.example.com") >= 1

    tampered_dict = json.loads(json.dumps(serialized))
    tampered_dict["meta"]["sample_sha256"] = "0" * 64
    tampered_digest = build_digest(tampered_dict)
    assert tampered_digest["upload_config"]["status"] == "unknown"
    tampered_lead_vals = {row["value"] for row in tampered_digest["leads"]}
    assert tampered_lead_vals.isdisjoint({"upload-only.example.com"})
    assert {"shared-host.example.com"} <= tampered_lead_vals

    report.meta["sample_sha256"] = "0" * 64
    tampered_html = render_to_string(report)
    assert tampered_html.count("upload-only.example.com") == 0
    assert tampered_html.count("shared-host.example.com") >= 1


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_invalidation_restores_mixed_tier_dry_run_provider_plan_and_offline_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from fxapk.core import infra
    from fxapk.core.models import AnalyzerResult, Endpoint, EnrichmentResult, Evidence
    from fxapk.core.registry import BaseEnricher

    apk_path = tmp_path / "reconcile.apk"
    entries = {
        "AndroidManifest.xml": b"<manifest/>",
        "assets/profile": json.dumps({
            "uploadMnemonicUrl": "https://mixed-lib.example.com/collect",
            "submitPrivateKeyUrl": "https://only-upload.example.com/upload",
        }).encode("utf-8"),
    }
    with zipfile.ZipFile(apk_path, "w") as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    ctx = _Snapshot(apk_path=str(apk_path), files=entries)
    ctx.sample_sha256 = sha(apk_path.read_bytes())

    class _FakeLibraryAnalyzer:
        name = "synthetic_lib"

        def analyze(self, _ctx: object) -> AnalyzerResult:
            return AnalyzerResult(
                analyzer=self.name,
                endpoints=[
                    Endpoint(
                        value="mixed-lib.example.com",
                        kind="domain",
                        evidences=[
                            Evidence(
                                source="resource",
                                location="assets/node_modules/pkg/index.js",
                                snippet="library-entry",
                            )
                        ],
                        enrichment={"tier": infra.TIER_LIBRARY_FILE},
                    ),
                    Endpoint(
                        value="independent-app.example.com",
                        kind="domain",
                        evidences=[
                            Evidence(
                                source="resource",
                                location="assets/app.json",
                                snippet="app-entry",
                            )
                        ],
                        enrichment={"tier": infra.TIER_APP},
                    ),
                ],
            )

    class _FakeDryRunEnricher(BaseEnricher):
        name = "synthetic_dry_run"
        applies_to = ("domain",)
        phase = "attribution"
        active = False

        def enrich(self, endpoint: Endpoint) -> EnrichmentResult:
            raise AssertionError("dry-run must not call enrich()")

    monkeypatch.setattr(pipeline, "discover_analyzers", lambda: [_FakeLibraryAnalyzer()])
    monkeypatch.setattr(pipeline, "discover_enrichers", lambda: [_FakeDryRunEnricher()])
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())

    dry_report = pipeline.run(ctx, AnalysisConfig(online=True, enrichment_dry_run=True))
    mixed_ep = next(ep for ep in dry_report.endpoints if ep.kind == "domain" and ep.value == "mixed-lib.example.com")
    assert mixed_ep.enrichment["tier"] == infra.TIER_APP
    assert dry_report.meta["enrichment_plan"]["provider_plan"]["synthetic_dry_run"]["applicable"] == 3
    assert dry_report.meta["enrichment_plan"]["estimated_provider_invocations"]["synthetic_dry_run"] == 3

    pipeline.invalidate_upload_config(dry_report)
    mixed_after = next(ep for ep in dry_report.endpoints if ep.kind == "domain" and ep.value == "mixed-lib.example.com")
    assert mixed_after.enrichment["tier"] == infra.TIER_LIBRARY_FILE
    mixed_lead = next(lead for lead in dry_report.leads if lead.value == "mixed-lib.example.com")
    assert mixed_lead.advice == infra.ADVICE_REVIEW
    plan_after = dry_report.meta["enrichment_plan"]
    assert plan_after["candidate_total"] == 1
    assert plan_after["low_tier_static_excluded"] == 1
    assert plan_after["provider_plan"]["synthetic_dry_run"]["applicable"] == 1
    assert plan_after["provider_plan"]["synthetic_dry_run"]["selected"] == 1
    assert plan_after["estimated_provider_invocations"]["synthetic_dry_run"] == 1

    offline_report = pipeline.run(ctx, AnalysisConfig(online=False))
    assert "online" not in offline_report.meta
    pipeline.invalidate_upload_config(offline_report)
    ind_lead = next(lead for lead in offline_report.leads if lead.value == "independent-app.example.com")
    assert "离线扫描" in ind_lead.notes

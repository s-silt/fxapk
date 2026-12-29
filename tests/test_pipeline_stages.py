"""阶段化执行 + 韧性（④，承接 pipeline 拆 stage）。

锁死：每个核心阶段经 _run_stage 执行 → stage_status 记 {name,status,error?}；阶段级异常被捕获、
不中断流水线（后续阶段照跑、仍产出报告），并反馈 analysis_status（analyze 崩→failed，其它→partial）。
计时只入日志、不入报告（保持串行==并行逐字节一致）。
"""

from __future__ import annotations

from fxapk.core import pipeline
from fxapk.core.models import AnalysisConfig

_EXPECTED_STAGES = [
    "analyze",
    "degradation_flags",
    "flutter",
    "hermes",
    "upload_config",
    "web_supplement",
    "remote_config_fetch",
    "enrich",
    "attribution",
    "build_leads",
    "overseas_targets",
    "credibility",
    "network_attribution",
    "control_chain",
    "asset_score",
    # 配置探测预案要用 asset_score 的"最像自有后端"排序挑 host，故必须排在它之后。
    "config_probe_plan",
    # ★可见性求值必须在全部事实收集之后：它读遍前面各阶段写下的事实（is_hardened /
    # dex_string_pool / artifact_lineage / repack_identity / config_probe_plan）。
    # 曾排在 config_probe_plan 之前，结果预案生成了 16 条候选而补法建议是空的。
    "visibility",
    # 查询账本 sidecar 在可见性之后收尾（P2-D2）：读 jadx meta 终态，内部 fail-open。
    "judgment_ledger",
]


def _stub_discovery(monkeypatch, *, analyzers=None, enrichers=None) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(pipeline, "discover_analyzers", lambda: analyzers or [])
    monkeypatch.setattr(pipeline, "discover_enrichers", lambda: enrichers or [])
    monkeypatch.setattr(pipeline, "detect_capabilities", lambda online=True: set())
    # 空/fake 发现名单只用于隔离阶段行为，不参与生产注册表快照对账。


def test_stage_status_recorded_in_order_happy_path(fake_ctx, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _stub_discovery(monkeypatch)
    report = pipeline.run(fake_ctx, AnalysisConfig(online=False))
    ss = report.meta["stage_status"]
    assert [s["name"] for s in ss] == _EXPECTED_STAGES  # 核心阶段，固定顺序
    assert all(s["status"] == "ran" for s in ss)
    assert all("error" not in s for s in ss)  # 无故障时不带 error 键
    assert report.analysis_status == "complete"


def test_stage_status_has_no_timing_deterministic(fake_ctx, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    # 计时不入报告：stage_status 每项只含 name/status（+error），无 duration → 输出确定、可比对。
    _stub_discovery(monkeypatch)
    report = pipeline.run(fake_ctx, AnalysisConfig(online=False))
    for s in report.meta["stage_status"]:
        assert set(s.keys()) <= {"name", "status", "error"}


def test_stage_failure_captured_pipeline_continues(fake_ctx, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    # ★韧性：某非 analyze 阶段崩 → 捕获记录、后续阶段照跑、run 不抛、analysis_status 至少 partial。
    _stub_discovery(monkeypatch)

    def _boom(_state: object) -> None:
        raise RuntimeError("enrich boom")

    monkeypatch.setattr(pipeline, "_stage_enrich", _boom)
    report = pipeline.run(fake_ctx, AnalysisConfig(online=True))  # 不抛异常

    ss = {s["name"]: s for s in report.meta["stage_status"]}
    assert ss["enrich"]["status"] == "error"
    assert "enrich boom" in ss["enrich"]["error"]
    assert ss["build_leads"]["status"] == "ran"  # 崩溃阶段之后的阶段仍执行
    assert ss["overseas_targets"]["status"] == "ran"
    assert ss["credibility"]["status"] == "ran"
    assert report.analysis_status == "partial"  # 阶段级故障反馈完整度


def test_analyze_stage_failure_marks_failed(fake_ctx, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    # analyze 是核心阶段：崩溃 → analysis_status=failed（核心产出缺失），但仍返回 Report、不抛。
    _stub_discovery(monkeypatch)

    def _boom(_state: object) -> None:
        raise RuntimeError("analyze boom")

    monkeypatch.setattr(pipeline, "_stage_run_analyzers", _boom)
    report = pipeline.run(fake_ctx, AnalysisConfig(online=False))

    ss = {s["name"]: s for s in report.meta["stage_status"]}
    assert ss["analyze"]["status"] == "error"
    assert report.analysis_status == "failed"
    # ★codex 复审:analyze 崩时 analyzer_status 为空、_analysis_health 会算出误导性的 completeness=1.0，
    #   须校正为 0.0，与 failed 一致（否则报告出现 failed + 满完整度的矛盾）。
    assert report.completeness == 0.0


def test_apply_stage_failures_does_not_upgrade_failed() -> None:
    # 单元：已判 failed 的不因"其它阶段也崩"被上调；有 analyze 崩即 failed（优先级最高）。
    from fxapk.core.models import ANALYSIS_STATUS_FAILED

    state = pipeline._PipelineState(
        ctx=object(), config=AnalysisConfig(), platform="android", capabilities=set()
    )
    state.analysis_status = ANALYSIS_STATUS_FAILED  # 分析器侧已判 failed
    state.stage_status = [{"name": "enrich", "status": "error", "error": "x"}]  # 非 analyze 崩
    pipeline._apply_stage_failures(state)
    assert state.analysis_status == ANALYSIS_STATUS_FAILED  # 不被上调回 partial


def _boom(_state: object) -> None:
    raise RuntimeError("assemble boom")


def test_network_attribution_failure_is_additive_no_degrade(fake_ctx, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    # ★codex 复审 P1-2：network_attribution 是纯被动附加视图（_ADDITIVE_STAGES）——其组装故障只记
    #   stage_status 供审计、**不反哺 analysis_status**，附加视图崩不该把整份报告降 partial。
    _stub_discovery(monkeypatch)
    baseline = pipeline.run(fake_ctx, AnalysisConfig(online=False))  # 未 patch 的干净基线

    monkeypatch.setattr(pipeline, "_stage_network_attribution", _boom)
    report = pipeline.run(fake_ctx, AnalysisConfig(online=False))

    ss = {s["name"]: s for s in report.meta["stage_status"]}
    assert ss["network_attribution"]["status"] == "error"  # error 审计痕迹保留
    assert "assemble boom" in ss["network_attribution"]["error"]
    assert report.analysis_status == "complete"  # 附加视图崩不降级
    assert report.completeness == baseline.completeness  # 分析器层完整度不受附加视图影响


def test_network_attribution_failure_does_not_touch_strict_exit(fake_ctx, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    # ★codex 复审 P1-2：附加视图崩不得污染 --strict 退出码（analysis_status 仍 complete → 无错误退出码）。
    from fxapk.cli import _strict_exit_code

    _stub_discovery(monkeypatch)
    monkeypatch.setattr(pipeline, "_stage_network_attribution", _boom)
    report = pipeline.run(fake_ctx, AnalysisConfig(online=False))
    assert _strict_exit_code(report) is None


def test_additive_exemption_does_not_mask_real_stage_failure(fake_ctx, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    # ★豁免只对 _ADDITIVE_STAGES：非附加阶段（enrich）崩仍照常降 partial，即便 network_attribution 同时崩。
    _stub_discovery(monkeypatch)

    def _boom_enrich(_state: object) -> None:
        raise RuntimeError("enrich boom")

    monkeypatch.setattr(pipeline, "_stage_enrich", _boom_enrich)
    monkeypatch.setattr(pipeline, "_stage_network_attribution", _boom)
    report = pipeline.run(fake_ctx, AnalysisConfig(online=True))
    assert report.analysis_status == "partial"  # enrich 崩（非附加）→ 仍降级，附加豁免不掩盖真故障


def test_apply_stage_failures_exempts_additive_stages() -> None:
    # 单元：stage_status 只有附加阶段 network_attribution error → analysis_status 不从 complete 降级。
    from fxapk.core.models import ANALYSIS_STATUS_COMPLETE

    state = pipeline._PipelineState(
        ctx=object(), config=AnalysisConfig(), platform="android", capabilities=set()
    )
    state.analysis_status = ANALYSIS_STATUS_COMPLETE
    state.stage_status = [{"name": "network_attribution", "status": "error", "error": "x"}]
    pipeline._apply_stage_failures(state)
    assert state.analysis_status == ANALYSIS_STATUS_COMPLETE  # 附加阶段崩不降级


def test_stage_attribution_forms_fronting_cluster_across_endpoints() -> None:
    """★B2-b 生产入口触发：_stage_attribution 跑完后，两个认不出名但共享同一 SPKI 前置指纹的 IP 端点
    被跨端点聚成 fronting-cluster-0001；孤点保留证据但不编号。验证接线端到端生效（非仅单测）。"""
    from fxapk.core.models import Endpoint

    state = pipeline._PipelineState(
        ctx=object(), config=AnalysisConfig(), platform="android", capabilities=set()
    )
    state.endpoints = [
        Endpoint(value="1.1.1.1", kind="ip", enrichment={"tls": {"spki_sha256": "sharedspki"}}),
        Endpoint(value="198.51.100.21", kind="ip", enrichment={"tls": {"spki_sha256": "sharedspki"}}),
        Endpoint(value="198.51.100.27", kind="ip", enrichment={"tls": {"spki_sha256": "solo"}}),
    ]
    pipeline._stage_attribution(state)

    def _edge(ep: object) -> dict:
        return ep.enrichment["attribution"]["ips"][0]["edge_provider"]  # type: ignore[attr-defined]

    e1, e2, e3 = (_edge(ep) for ep in state.endpoints)
    assert e1["tier"] == "clustered" and "spki:sharedspki" in e1["matched_signals"]
    assert e1["cluster_id"] == e2["cluster_id"] == "fronting-cluster-0001"
    assert e3["cluster_id"] is None  # 孤点：指纹已保留，不编号


def test_jadx_execution_receipt_reaches_visibility(fake_ctx, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """★B2 消费端接线（真入口）：pipeline.run → _stage_run_analyzers 写 meta.analyzer_receipts
    （jadx 落 long lane、异常定 analyzer_error）→ _stage_visibility 消费 → java 面定 failed 并阻断
    Java 穷尽性主张。突变验证：删掉 _stage_run_analyzers 里 analyzer_receipts 那行赋值，
    java 只能落回 unknown、本测必红。"""

    class _BoomJadx:
        name = "jadx"
        requires: list[str] = []

        def analyze(self, ctx):  # type: ignore[no-untyped-def]
            raise RuntimeError("jadx boom")

    _stub_discovery(monkeypatch, analyzers=[_BoomJadx()])
    report = pipeline.run(fake_ctx, AnalysisConfig(online=False))

    assert report.meta["analyzer_receipts"]["jadx"] == {
        "lane": "long", "execution": "analyzer_error",
    }
    vis = report.meta["visibility"]
    assert vis["sources"]["java"]["visibility"] == "failed"
    assert "static_endpoint_exhaustive" in vis["blocked_claims"]
    assert "no_hardcoded_credential" in vis["blocked_claims"]


def test_manifest_analyzer_error_blocks_exhaustive_claim_and_survives_refresh(fake_ctx, monkeypatch):
    from fxapk.core.closure import refresh_visibility_snapshot
    from fxapk.core.models import AnalyzerResult

    class _ManifestWithError:
        name = "manifest"
        requires = []

        def analyze(self, ctx):
            return AnalyzerResult(analyzer="manifest", error="synthetic parse failure")

    _stub_discovery(monkeypatch, analyzers=[_ManifestWithError()])
    report = pipeline.run(fake_ctx, AnalysisConfig(online=False))
    assert "manifest" in report.critical_failures
    assert report.meta.get("apk_validation_ok") is not False
    assert report.meta["visibility"]["sources"]["manifest"]["visibility"] == "unavailable"
    assert "static_endpoint_exhaustive" in report.meta["visibility"]["blocked_claims"]

    refresh_visibility_snapshot(report.meta)
    source = report.meta["visibility"]["sources"]["manifest"]
    assert source["visibility"] == "unavailable"
    assert any("manifest_analyzer_error" in why for why in source["why"])
    assert all("synthetic parse failure" not in why for why in source["why"])

    report.meta.pop("manifest_analysis_failed")
    refresh_visibility_snapshot(report.meta)
    cropped = report.meta["visibility"]
    assert cropped["sources"]["manifest"]["visibility"] == "unavailable"
    assert any("Manifest 覆盖不足" in action for action in cropped["next_actions"])
    assert all("Manifest 校验失败" not in action for action in cropped["next_actions"])


def test_manifest_parse_reason_reaches_json_and_digest(tmp_path, monkeypatch):
    import json

    from typer.testing import CliRunner

    from fxapk import cli
    from fxapk.analyzers.manifest import ManifestAnalyzer
    from fxapk.report.json import dump
    from tests.conftest import FakeContext

    _stub_discovery(monkeypatch, analyzers=[ManifestAnalyzer()])
    cases = [
        ("", "manifest_xml_empty"),
        ("<manifest><application></manifest", "manifest_xml_malformed"),
        ("<manifest><application/></manifest>", None),
    ]
    for index, (xml, expected) in enumerate(cases):
        report = pipeline.run(FakeContext(manifest_xml=xml), AnalysisConfig(online=False))
        assert report.meta.get("manifest_parse_reason") == expected
        assert ("manifest" in report.critical_failures) == (expected is not None)
        path = tmp_path / f"report-{index}.json"
        dump(report, str(path))
        result = CliRunner().invoke(cli.app, ["digest", str(path)])
        assert result.exit_code == 0, result.output
        evidence = json.loads(result.stdout)["visibility"]
        if expected is None:
            assert evidence["sources"]["manifest"] == "complete"
        else:
            assert evidence["sources"]["manifest"] == "unavailable"
            assert any(expected in note for note in evidence["notes"])


def test_unknown_manifest_parse_reason_uses_stable_fallback() -> None:
    from fxapk.core import visibility

    private_text = "unrecognized synthetic marker"
    assessment = visibility.assess({"meta": {
        "manifest_analysis_failed": True,
        "manifest_parse_reason": private_text,
    }})
    assert all(private_text not in note for note in assessment["notes"])
    assert any("manifest_analyzer_error" in note for note in assessment["notes"])

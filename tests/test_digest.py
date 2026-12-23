"""紧凑调证摘要（Codex 友好）测试：build_digest 优先级排序 / 压缩字段 / 计数 + CLI stdout JSON。"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from fxapk import cli
from fxapk.analyzers.jadx import _build_jadx_receipt
from fxapk.core import pipeline
from fxapk.core.admission import evaluate_usage
from fxapk.core.models import AnalysisConfig, Endpoint, EnrichmentResult, Evidence
from fxapk.core.registry import BaseEnricher
from fxapk.report.digest import build_digest

runner = CliRunner()


def test_build_digest_sorts_and_summarizes() -> None:
    report = {
        "meta": {"package_name": "com.x", "sample_sha256": "AB12", "comm_sessions": [{}, {}]},
        "leads": [
            {"category": "DOMAIN", "value": "infra.com", "advice": "无需调证", "confidence": "LOW"},
            {"category": "WALLET_SECRET", "value": "seed", "advice": "建议调证", "confidence": "HIGH",
             "source_refs": [{"source": "dex", "location": "classes.dex", "scope": "case_evidence"}]},
            {"category": "ADMIN_PANEL", "value": "a.com", "advice": "待核", "confidence": "MEDIUM"},
        ],
    }
    d = build_digest(report)
    assert d["package"] == "com.x"
    assert d["sha256"] == "AB12"
    assert d["summary"]["total_leads"] == 3
    assert d["summary"]["comm_sessions"] == 2
    # 优先级排序：建议调证 > 待核 > 无需调证
    assert [lead["advice"] for lead in d["leads"]] == ["建议调证", "待核", "无需调证"]
    assert d["leads"][0]["category"] == "WALLET_SECRET"
    # 压缩：去掉 source_refs 等冗长内部结构
    assert "source_refs" not in d["leads"][0]
    assert d["summary"]["by_advice"]["建议调证"] == 1


def test_digest_recomputes_runtime_flags_from_case_scoped_evidence() -> None:
    def report(scope: str) -> dict:
        return {
            "leads": [
                {
                    "category": "IP",
                    "value": "203.0.113.9",
                    "advice": "建议调证",
                    "confidence": "HIGH",
                    "is_runtime_seen": True,
                    "is_runtime_contact": True,
                    "source_refs": [
                        {
                            "source": "runtime-pcap",
                            "location": "capture.pcap",
                            "scope": scope,
                        }
                    ],
                }
            ]
        }

    for scope in ("batch_reference", "legacy_unspecified"):
        lead = build_digest(report(scope))["leads"][0]
        assert lead["is_runtime_seen"] is False, scope
        assert lead["is_runtime_contact"] is False, scope

    lead = build_digest(report("case_evidence"))["leads"][0]
    assert lead["is_runtime_seen"] is True
    assert lead["is_runtime_contact"] is True


def test_build_digest_redacts_remote_control_value() -> None:
    """★回归（codex 全库审计 P1）：REMOTE_CONTROL 被动态侧标为高敏（含被害人关联），`digest --redact` 须脱敏
    其 value（与脱敏表同步）；非高敏类（IP）仍明文。"""
    report = {
        "leads": [
            {"category": "REMOTE_CONTROL", "value": "com.icbc.bank 被害人账户 6222abcd", "advice": "建议调证", "confidence": "HIGH"},
            {"category": "IP", "value": "1.2.3.4", "advice": "建议调证", "confidence": "HIGH"},
        ],
    }
    d = build_digest(report, redact=True)
    by_cat = {lead["category"]: lead["value"] for lead in d["leads"]}
    assert "6222" not in by_cat["REMOTE_CONTROL"] and "已脱敏" in by_cat["REMOTE_CONTROL"]
    assert by_cat["IP"] == "1.2.3.4"  # 非高敏类不脱敏


def test_redact_scrubs_pii_from_freetext_fields() -> None:
    """★codex C1：redact 时 subject/notes/where_to_request/evidence_to_obtain 自由文本里的结构化 PII
    （手机号/证件号/邮箱/卡号）被抹除，不再绕过脱敏进云端摘要；并置 redaction_warning 告警。"""
    report = {
        "leads": [{
            "category": "VICTIM_DATA",
            "value": "受害人物证",
            "subject": "受害人 张三 手机 13800138000",
            "notes": "身份证 11010119900307391X，邮箱 victim@example.com",
            "where_to_request": "向 6222021234567890123 开户行调证",
            "evidence_to_obtain": ["联系电话 13900139000 的通话记录"],
            "advice": "建议调证", "confidence": "HIGH",
        }],
    }
    d = build_digest(report, redact=True)
    lead = d["leads"][0]
    blob = f"{lead['subject']} {lead['notes']} {lead['where_to_request']} {lead['evidence_to_obtain']}"
    assert "13800138000" not in blob and "13900139000" not in blob  # 手机号
    assert "11010119900307391X" not in blob                          # 身份证
    assert "victim@example.com" not in blob                          # 邮箱
    assert "6222021234567890123" not in blob                         # 卡号
    assert "PII已脱敏" in blob                                        # 有替换标记
    assert "张三" in lead["subject"]  # 非结构化姓名保留（如实局限）：仅证明结构化 PII 被抹
    assert d.get("redaction_warning")  # 告警不静默


def test_no_redact_keeps_freetext_plaintext() -> None:
    """显式关掉脱敏（``redact=False``）时自由文本原样，无告警。

    ★这里必须**显式**传 ``redact=False``：默认值已翻转成脱敏，不传参数拿到的是脱敏结果。
    """
    report = {"leads": [{"category": "VICTIM_DATA", "value": "x",
                         "notes": "手机 13800138000", "advice": "待核", "confidence": "LOW"}]}
    d = build_digest(report, redact=False)
    assert d["leads"][0]["notes"] == "手机 13800138000"
    assert "redaction_warning" not in d


def test_integrity_flags_low_completeness_and_enrichment() -> None:
    """分析完整度/富化成功终态率低 + 关键分析器失败 → integrity.reliable=False + warnings。"""
    report = {
        "leads": [],
        "analysis_status": "partial",
        "completeness": 0.5,
        "critical_failures": ["endpoints"],
        "enricher_status": [
            {"provider": "asn", "attempted": 10, "ok": 2, "failed": 8},
            {"provider": "rdap", "attempted": 4, "ok": 1, "failed": 3},
        ],
    }
    d = build_digest(report)
    integ = d["integrity"]
    assert integ["reliable"] is False
    assert integ["enrichment_ok_rate"] == round(3 / 14, 4)
    assert any("完整度" in w for w in integ["warnings"])
    assert any("关键分析器失败" in w for w in integ["warnings"])
    assert any("富化成功终态率" in w for w in integ["warnings"])


def test_integrity_reliable_when_healthy() -> None:
    """完整度高 + 富化命中率高 + 无关键失败 → reliable=True、无 warnings。"""
    report = {
        "leads": [], "analysis_status": "complete", "completeness": 1.0,
        "critical_failures": [],
        "enricher_status": [{"provider": "asn", "attempted": 10, "ok": 9, "failed": 1}],
    }
    integ = build_digest(report)["integrity"]
    assert integ["reliable"] is True
    assert integ["warnings"] == []


def test_integrity_dirty_counts_never_throw() -> None:
    """★codex P0：脏 enricher_status（attempted="bad"/列表/负数）→ 不抛，跳过并降可靠性告警。"""
    report = {
        "leads": [], "analysis_status": "partial", "completeness": 1.0, "critical_failures": [],
        "enricher_status": [
            {"provider": "asn", "attempted": "bad", "ok": 1},        # 脏字符串
            {"provider": "rdap", "attempted": [1, 2], "ok": 0},       # 脏列表
            {"provider": "x", "attempted": 3, "ok": 5},               # ok>attempted
            {"provider": "y", "attempted": 10, "ok": 9},              # 正常
        ],
    }
    d = build_digest(report)  # 绝不抛
    integ = d["integrity"]
    assert integ["enrichment_ok_rate"] == round(9 / 10, 4)  # 仅正常条目
    assert any("异常条目" in w for w in integ["warnings"])


def test_integrity_nan_completeness_not_reliable() -> None:
    """★codex P1：NaN/越界 completeness 不得绕过阈值伪装 reliable=True。"""
    d1 = build_digest({"leads": [], "completeness": float("nan"), "enricher_status": []})
    assert d1["integrity"]["reliable"] is False
    d2 = build_digest({"leads": [], "completeness": 1.5, "enricher_status": []})
    assert d2["integrity"]["reliable"] is False
    d3 = build_digest({"leads": [], "completeness": -0.1, "enricher_status": []})
    assert d3["integrity"]["reliable"] is False


def test_partial_status_makes_integrity_unreliable() -> None:
    """★D1-a：analysis_status=partial（即使 completeness=1.0、无 critical_failures，如仅
    pipeline 阶段崩溃降档）→ reliable=False，warning 同时点名 status 与失败阶段。

    夹具用**存盘形状**：stage_status 由 pipeline 写在 meta 下（pipeline.run →
    ``state.meta["stage_status"]``），不是根级——根级形状比真实流程干净，会把缺陷盖住。
    """
    report = {
        "leads": [],
        "analysis_status": "partial",
        "completeness": 1.0,
        "critical_failures": [],
        "enricher_status": [],
        "meta": {"stage_status": [{"name": "enrich", "status": "error"}]},
    }
    integ = build_digest(report)["integrity"]
    assert integ["reliable"] is False
    assert any("partial" in w and "enrich" in w for w in integ["warnings"])


@pytest.mark.parametrize(
    ("report_fields", "expected_rate", "malformed"),
    [
        pytest.param({}, None, False, id="legacy-missing"),
        pytest.param({"enricher_status": []}, None, False, id="observed-empty"),
        pytest.param({"enricher_status": [{"attempted": 10, "ok": 9}]}, 0.9, False, id="healthy"),
        pytest.param(
            {"enricher_status": [{"attempted": 10, "ok": 9}, "synthetic-unparsed-row"]},
            0.9, True, id="mixed",
        ),
        pytest.param({"enricher_status": [None]}, None, True, id="null-row"),
        pytest.param({"enricher_status": None}, None, True, id="explicit-null"),
        pytest.param(
            {"enricher_status": {"attempted": 10, "ok": 9}}, None, True, id="wrong-container",
        ),
    ],
)
def test_cli_digest_does_not_hide_malformed_enrichment_stats(
    tmp_path: Path, report_fields: dict[str, object],
    expected_rate: float | None, malformed: bool,
) -> None:
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps({
        "analysis_status": "complete", "completeness": 1.0,
        "critical_failures": [], "leads": [], **report_fields,
    }), encoding="utf-8")

    result = runner.invoke(cli.app, ["digest", str(report_path)])

    assert result.exit_code == 0
    integrity = json.loads(result.stdout)["integrity"]
    assert integrity["analysis_status"] == "complete"
    assert integrity["enrichment_ok_rate"] == expected_rate
    assert integrity["reliable"] is (not malformed)
    if malformed:
        assert len(integrity["warnings"]) == 1
        assert "富化统计含异常条目" in integrity["warnings"][0]
    else:
        assert integrity["warnings"] == []
    assert "synthetic-unparsed-row" not in result.stdout


def test_integrity_no_enrichment_attempts_not_flagged() -> None:
    """零富化尝试（离线/无端点）→ enrichment_ok_rate=None，不因此告警（不是失败）。"""
    report = {"leads": [], "analysis_status": "complete", "completeness": 1.0,
              "critical_failures": [], "enricher_status": []}
    integ = build_digest(report)["integrity"]
    assert integ["enrichment_ok_rate"] is None
    assert integ["reliable"] is True


def _run_enrichment_stage(monkeypatch, endpoints, enrichers, **config_overrides):  # noqa: ANN001
    state = SimpleNamespace(
        config=AnalysisConfig(online=True, **config_overrides),
        meta={},
        endpoints=endpoints,
        enricher_status=[],
    )
    monkeypatch.setattr(pipeline, "_enrichment_targets", lambda _endpoints: endpoints)
    monkeypatch.setattr(pipeline, "discover_enrichers", lambda: enrichers)
    pipeline._stage_enrich(state)
    return state


def _digest_from_pipeline_state(state) -> dict:  # noqa: ANN001
    return build_digest(
        {
            "meta": state.meta,
            "leads": [],
            "analysis_status": "complete",
            "completeness": 1.0,
            "critical_failures": [],
            "enricher_status": state.enricher_status,
        }
    )


def test_pipeline_digest_exposes_consistent_high_cardinality_deferral(monkeypatch) -> None:
    class _Rdap(BaseEnricher):
        name = "rdap"
        applies_to = ["domain"]

        def enrich(self, ep: Endpoint) -> EnrichmentResult:
            raise AssertionError(f"熔断后不得查询 {ep.kind}")

    class _MissingKey(BaseEnricher):
        name = "icp"
        applies_to = ["domain"]
        required_env = ("FXAPK_SYNTHETIC_MISSING_DIGEST_KEY",)

        def enrich(self, ep: Endpoint) -> EnrichmentResult:
            raise AssertionError(f"缺凭据不得查询 {ep.kind}")

    monkeypatch.delenv("FXAPK_SYNTHETIC_MISSING_DIGEST_KEY", raising=False)
    endpoints = [
        Endpoint(
            value=f"node-{index}.example.test",
            kind="domain",
            evidences=[Evidence(
                source="dex",
                location=f"classes-{index}.dex",
                provenance={"member_path": f"classes-{index}.dex", "member_sha256": "a" * 64},
                locator={"byte_offset": index, "offset_unit": "byte"},
                structure_status="parsed",
                reference_status="referenced",
                reachability="reachable",
            )],
        )
        for index in range(33)
    ]
    for endpoint in endpoints:
        endpoint.enrichment["evidence_admission"] = {
            "passive_enrichment": evaluate_usage(endpoint.evidences, "passive_enrichment")
        }
    state = _run_enrichment_stage(
        monkeypatch,
        endpoints,
        [_Rdap(), _MissingKey()],
        enrich_max_targets=32,
    )
    report_plan = state.meta["enrichment_plan"]
    report_execution = state.meta["enrichment_execution"]

    digest = _digest_from_pipeline_state(state)

    assert report_plan["provider_plan"]["rdap"] == {
        "applicable": 33,
        "selected": 0,
        "deferred": 33,
        "disabled": 0,
        "skipped": 0,
        "configured": True,
        "mode_allowed": True,
        "status": "deferred",
        "reason": "target_cap",
    }
    assert report_plan["provider_plan"]["icp"] == {
        "applicable": 33,
        "selected": 0,
        "deferred": 0,
        "disabled": 33,
        "skipped": 0,
        "configured": False,
        "mode_allowed": True,
        "status": "disabled",
        "reason": "credential_not_configured",
    }
    assert report_plan["estimated_provider_invocations"] == {"rdap": 0, "icp": 0}
    assert report_execution["status"] == "not_run"
    assert report_execution["attempted_total"] == 0
    assert endpoints[0].enrichment["source_status"] == {
        "rdap": {"status": "skipped", "reason": "target_cap"},
        "icp": {"status": "disabled", "reason": "credential_not_configured"},
    }
    assert digest["enrichment"]["status"] == "deferred_high_cardinality"
    assert digest["enrichment"]["candidate_total"] == 33
    assert digest["enrichment"]["provider_plan"] == report_plan["provider_plan"]
    assert digest["enrichment"]["estimated_provider_invocations"] == {"rdap": 0, "icp": 0}
    assert digest["integrity"]["reliable"] is False
    assert any("联网富化整轮未执行" in item for item in digest["integrity"]["warnings"])


def test_pipeline_digest_treats_no_record_as_successful_terminal_outcome(monkeypatch) -> None:
    class _NoRecord(BaseEnricher):
        name = "rdap"
        applies_to = ["domain"]

        def enrich(self, ep: Endpoint) -> EnrichmentResult:
            return EnrichmentResult(
                provider=self.name,
                ok=True,
                data={"_source_status": "no_record"},
            )

    endpoint = Endpoint(value="empty.example.test", kind="domain")
    state = _run_enrichment_stage(monkeypatch, [endpoint], [_NoRecord()])

    digest = _digest_from_pipeline_state(state)

    assert endpoint.enrichment["source_status"]["rdap"] == {"status": "no_record"}
    assert state.enricher_status == [
        {
            "provider": "rdap",
            "attempted": 1,
            "ok": 0,
            "no_record": 1,
            "failed": 0,
            "typical_error": None,
        }
    ]
    assert state.meta["enrichment_execution"]["status"] == "completed"
    assert state.meta["enrichment_execution"]["failed_total"] == 0
    assert digest["enrichment"]["execution_status"] == "completed"
    assert digest["enrichment"]["attempted_total"] == 1
    assert digest["integrity"]["enrichment_ok_rate"] == 1.0
    assert digest["integrity"]["reliable"] is True


def test_build_digest_bad_input_never_throws() -> None:
    assert build_digest(["not a dict"])["leads"] == []
    assert build_digest(None)["leads"] == []
    assert build_digest({})["leads"] == []


def test_build_digest_exposes_compact_closure_without_raw_targets() -> None:
    report = {
        "meta": {
            "closure": {
                "status": "partial",
                "targets": [{"value": "198.51.100.10", "raw": {"large": "payload"}}],
                "gaps": ["Origin is missing"],
                "next_actions": ["request edge origin logs"],
                "source_summary": {"hit": 3, "failed": 1},
            }
        },
        "leads": [],
    }

    digest = build_digest(report)

    assert digest["closure"]["status"] == "partial"
    assert digest["closure"]["target_count"] == 1
    assert digest["closure"]["gaps"] == ["Origin is missing"]
    assert "targets" not in digest["closure"]
    assert "large" not in str(digest["closure"])


def test_findings_reach_the_digest() -> None:
    """★Finding 必须进 digest —— 它承载 leads 不表达的判断。

    实测一个真实样本产 31 条 Finding，而 digest 此前完全不透 findings：那些结论对 AI
    消费方等于不存在。丢的包括「疑似正版重打包，接口不能直接作线索」这种防误伤的警示，
    以及 HIGH 级的通讯录窃取接口。这正是"提取出来却在最后一环沉默"。
    """
    report = {
        "meta": {"package_name": "com.x"},
        "leads": [],
        "findings": [
            {"id": "API-SEMANTIC-CONTACT-THEFT", "severity": "HIGH", "title": "通讯录窃取接口"},
            {"id": "REPACK-IDENTITY-SUSPECTED", "severity": "MEDIUM", "title": "疑似正版重打包"},
            {"id": "BUILD-PROVENANCE-PATHS", "severity": "INFO", "title": "构建来源"},
        ],
    }
    d = build_digest(report)
    ids = {f["id"] for f in d["findings"]["items"]}
    assert "API-SEMANTIC-CONTACT-THEFT" in ids
    assert "REPACK-IDENTITY-SUSPECTED" in ids
    # findings 排在 leads 之前：研判次序是「哪里没看见 → 看见了什么 → 向谁调证」
    keys = list(d)
    assert keys.index("visibility") < keys.index("findings") < keys.index("leads")


def test_omitted_findings_are_counted_not_silently_dropped() -> None:
    """★省略必须说出来：只列 CRITICAL/HIGH/MEDIUM，但省了几条、什么分布要写清楚。

    静默丢弃会被读成"只有这些"——与本项目反复要防的"缺失被当不存在"是同一个错。
    """
    report = {
        "meta": {},
        "leads": [],
        "findings": [
            {"id": "A", "severity": "HIGH", "title": "x"},
            {"id": "B", "severity": "INFO", "title": "y"},
            {"id": "C", "severity": "LOW", "title": "z"},
        ],
    }
    c = build_digest(report)["findings"]["counts"]
    assert c["total"] == 3 and c["shown"] == 1 and c["omitted"] == 2
    assert c["by_severity"] == {"HIGH": 1, "INFO": 1, "LOW": 1}


def test_severity_survives_enum_serialization() -> None:
    """★严重度经 JSON 往返会变成 dict（Enum 的 __dict__），不能只 str()。

    直接 str 会得到一大坨对象文本，既污染 digest 又让严重度筛选整个失效——
    结果是 HIGH 级结论被当成未知级别丢掉。
    """
    report = {
        "meta": {},
        "leads": [],
        "findings": [
            {"id": "X", "severity": {"_name_": "HIGH", "_value_": "HIGH"}, "title": "枚举序列化形态"},
            {"id": "Y", "severity": None, "title": "缺失"},
        ],
    }
    d = build_digest(report)
    items = {f["id"]: f["severity"] for f in d["findings"]["items"]}
    assert items.get("X") == "HIGH", "枚举序列化后的严重度没认出来，HIGH 结论会被丢掉"
    assert "Y" not in items  # severity 缺失 → UNKNOWN → 不进（但计数里有）
    assert d["findings"]["counts"]["by_severity"].get("UNKNOWN") == 1


def test_findings_absent_or_malformed_never_throws() -> None:
    for bad in ({"meta": {}, "leads": []},
                {"meta": {}, "leads": [], "findings": "x"},
                {"meta": {}, "leads": [], "findings": [None, 7, {"id": "ok", "severity": "HIGH"}]}):
        d = build_digest(bad)
        assert isinstance(d["findings"]["items"], list)


def test_cli_digest_emits_json_stdout(tmp_path) -> None:
    rep = tmp_path / "report.json"
    rep.write_text(
        json.dumps(
            {
                "meta": {"package_name": "com.evil"},
                "leads": [
                    {"category": "DOMAIN", "value": "c2.evil.com", "advice": "建议调证",
                     "confidence": "HIGH", "is_c2": True, "evidence_to_obtain": ["x"]}
                ],
            }
        ),
        encoding="utf-8",
    )
    res = runner.invoke(cli.app, ["digest", str(rep)])
    assert res.exit_code == 0
    assert '"c2.evil.com"' in res.output
    assert '"leads"' in res.output


def test_cli_digest_warns_on_stderr_without_corrupting_json_stdout(tmp_path) -> None:
    rep = tmp_path / "old-report.json"
    rep.write_text(
        json.dumps({"meta": {"tool_version": "0.0.0-old"}, "leads": []}),
        encoding="utf-8",
    )

    res = runner.invoke(cli.app, ["digest", str(rep)])

    assert res.exit_code == 0
    assert isinstance(json.loads(res.stdout), dict)
    assert "分析修订与当前 fxapk 不一致" in res.stderr


def test_cli_digest_bad_path_exits_1() -> None:
    res = runner.invoke(cli.app, ["digest", "/no/such/report.json"])
    assert res.exit_code == 1


def test_build_digest_carries_downgrade_ledger() -> None:
    """★抑制账本必须进 digest：降档原因不再拼 notes，digest 的主要读者是 AI，
    它要判断「这条为什么被压着、能不能放回」全靠这个字段——漏了它，压档就成了无来由的档位。"""
    from fxapk.core import infra

    report = {
        "leads": [
            {"category": "DOMAIN", "value": "pressed.example.com",
             "advice": infra.ADVICE_REVIEW, "confidence": "HIGH",
             "source_refs": [{"source": "dex", "location": "classes.dex", "scope": "case_evidence"}],
             "downgrades": {"sni_masquerade": "只在非标准 TLS 端口作 SNI 出现"}},
            {"category": "DOMAIN", "value": "clean.example.com",
             "advice": infra.ADVICE_INVESTIGATE, "confidence": "HIGH",
             "source_refs": [{"source": "dex", "location": "classes.dex", "scope": "case_evidence"}]},
        ],
    }
    d = build_digest(report)
    by_val = {lead["value"]: lead for lead in d["leads"]}
    assert by_val["pressed.example.com"]["downgrades"] == {
        "sni_masquerade": "只在非标准 TLS 端口作 SNI 出现"
    }
    assert by_val["clean.example.com"]["downgrades"] == {}, "无抑制的也要有该键（空 dict），消费方不必判缺"


def test_build_digest_redact_keeps_ledger_usable() -> None:
    """redact 路径：账本的值过脱敏兜底后仍是字符串、键不丢——账本值是判据产生的固定文案，
    脱敏是防御性的（防上游把 PII 写进说明），不该把整个字段抹没。"""
    from fxapk.core import infra

    report = {
        "leads": [
                {"category": "DOMAIN", "value": "pressed.example.com",
                 "advice": infra.ADVICE_REVIEW, "confidence": "HIGH",
                 "downgrades": {"repack_identity": "按疑似正版资产隔离"},
                 "source_refs": [{
                     "source": "dex",
                     "location": "classes.dex",
                     "scope": "case_evidence",
                 }]},
        ],
    }
    d = build_digest(report, redact=True)
    dg = d["leads"][0]["downgrades"]
    assert set(dg.keys()) == {"repack_identity"}
    assert isinstance(dg["repack_identity"], str) and dg["repack_identity"], "脱敏后值仍须可读"


def test_build_digest_flags_manually_restored_leads() -> None:
    """★人工放行必须在 digest 上可见：AI 要能分清「判据说它干净」与「人把它放回来了」。

    手改 advice 会被 closure 的一致性守卫挡下，手塞一条墓碑不会——不呈现就等于给绕过守卫留了
    一条更安静的路。墓碑不做真伪校验，可见性是唯一站得住的保证。
    """
    from fxapk.core import infra
    from fxapk.core.restore import MANUAL_RESTORES_KEY

    report = {
        "meta": {MANUAL_RESTORES_KEY: [
            {"category": "DOMAIN", "value": "restored.example.com",
             "source": "repack_identity", "note": "已差分核实"},
        ]},
        "leads": [
            {"category": "DOMAIN", "value": "restored.example.com",
             "advice": infra.ADVICE_INVESTIGATE, "confidence": "HIGH",
             "source_refs": [{"source": "dex", "location": "classes.dex", "scope": "case_evidence"}]},
            {"category": "DOMAIN", "value": "clean.example.com",
             "advice": infra.ADVICE_INVESTIGATE, "confidence": "HIGH",
             "source_refs": [{"source": "dex", "location": "classes.dex", "scope": "case_evidence"}]},
        ],
    }
    d = build_digest(report)
    by_val = {lead["value"]: lead for lead in d["leads"]}
    assert by_val["restored.example.com"]["manually_restored"] == ["repack_identity"]
    assert by_val["clean.example.com"]["manually_restored"] == [], "判据说它干净的不该被标成人工放行"


def test_digest_surfaces_jadx_index_status() -> None:
    """P2-A 消费面锁：meta 带 jadx_index_status → digest 顶层出现 jadx_index 段。

    删掉 build_digest 里的透出线（消费面接线）本测试必须变红。
    """
    key = "a1" * 32
    report = {"meta": {"jadx_index_status": "built", "jadx_index_key": key}, "leads": []}
    d = build_digest(report)
    assert d["jadx_index"] == {"status": "built", "key": key}

    # disabled（无 key）→ 只出 status；key 非 hex64 语法（如被塞了路径）绝不透出。
    forged = {
        "meta": {"jadx_index_status": "disabled", "jadx_index_key": "C:/evil/path"},
        "leads": [],
    }
    d2 = build_digest(forged)
    assert d2["jadx_index"] == {"status": "disabled"}

    # 旧报告（无该键）：整段省略，不出现空壳。
    d3 = build_digest({"meta": {}, "leads": []})
    assert "jadx_index" not in d3


@pytest.mark.parametrize(
    "report_fields",
    [
        {"completeness": 1.0},
        {"analysis_status": "unrecognized", "completeness": 1.0},
        {"analysis_status": [], "completeness": 1.0},
        {"analysis_status": None, "completeness": 1.0},
        {"analysis_status": "complete"},
        {"analysis_status": "complete", "completeness": None},
        {"analysis_status": "complete", "completeness": True},
    ],
)
def test_integrity_requires_reported_status_and_completeness(report_fields) -> None:
    result = build_digest({"leads": [], **report_fields})
    assert result["integrity"]["reliable"] is False
    assert result["integrity"]["warnings"]


@pytest.mark.parametrize(
    ("completeness", "expected", "reliable"),
    [(10**400, None, False), (1.25, 1.25, False), (True, None, False), (0, 0.0, False), (1, 1.0, True)],
    ids=["source-integer-overflows-float", "finite-out-of-range", "boolean", "zero", "one"],
)
def test_cli_digest_reports_completeness_without_numeric_overflow(
    tmp_path: Path, completeness: int | float, expected: float | None, reliable: bool,
) -> None:
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps({
        "leads": [], "analysis_status": "complete", "completeness": completeness,
    }, allow_nan=False), encoding="utf-8")

    result = runner.invoke(cli.app, ["digest", str(report_path)])

    assert result.exit_code == 0, result.stderr
    integrity = json.loads(result.stdout)["integrity"]
    assert integrity["completeness"] == expected
    assert integrity["reliable"] is reliable
    if expected is None:
        assert any("完整度字段异常" in warning for warning in integrity["warnings"])
    elif expected > 1.0:
        assert any("越界" in warning for warning in integrity["warnings"])


@pytest.mark.parametrize(
    ("raw_status", "projected_status"),
    [
        ("complete", "complete"), ("partial", "partial"), ("failed", "failed"), ("unknown", "unknown"),
        (" complete ", None), ("synthetic-marker", None), (["synthetic-marker"], None), (3, None),
    ],
)
def test_integrity_projects_only_known_analysis_status(raw_status: object, projected_status: str | None) -> None:
    result = build_digest({"leads": [], "analysis_status": raw_status, "completeness": 1.0})
    integrity = result["integrity"]
    assert integrity["analysis_status"] == projected_status
    assert integrity["reliable"] is (projected_status == "complete")
    if projected_status in (None, "unknown"):
        assert any("分析状态缺失或无法识别" in warning for warning in integrity["warnings"])


@pytest.mark.parametrize("redaction", ["--redact", "--no-redact"])
def test_cli_digest_never_copies_unrecognized_status_payload(tmp_path: Path, redaction: str) -> None:
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps({
        "leads": [], "analysis_status": {"label": "synthetic-marker"}, "completeness": 1.0,
    }), encoding="utf-8")

    result = runner.invoke(cli.app, ["digest", str(report_path), redaction])

    assert result.exit_code == 0, result.stderr
    integrity = json.loads(result.stdout)["integrity"]
    assert integrity["analysis_status"] is None
    assert integrity["reliable"] is False
    assert "synthetic-marker" not in result.stdout + result.stderr


@pytest.mark.parametrize("raw", ["null", "[]", '"text"', "42", "true", "{"])
def test_cli_digest_requires_json_object(tmp_path, raw) -> None:
    report_path = tmp_path / "report.json"
    report_path.write_text(raw, encoding="utf-8")
    result = runner.invoke(cli.app, ["digest", str(report_path)])
    assert result.exit_code == 1
    assert not result.stdout
    assert "错误" in result.stderr


def test_build_digest_non_object_remains_tolerant() -> None:
    assert build_digest(None) == {"error": "report 非 dict", "leads": []}


def test_cli_digest_keeps_partial_legacy_json_readable(tmp_path) -> None:
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps({"meta": {}, "leads": []}), encoding="utf-8")
    result = runner.invoke(cli.app, ["digest", str(report_path)])
    assert result.exit_code == 0
    assert "未记录工具版本" in result.stderr
    summary = json.loads(result.stdout)
    assert summary["integrity"]["reliable"] is False


@pytest.mark.parametrize(
    ("field", "malformed"),
    [
        ("sources", [{"visibility": "partial"}]),
        ("sources", "synthetic-shape-marker"),
        ("sources", None),
        ("blocked_claims", 7),
        ("notes", "synthetic-shape-marker"),
        ("next_actions", {"synthetic-shape-marker": True}),
    ],
    ids=["source-list", "source-string", "source-null", "claim-int", "notes-string", "actions-object"],
)
def test_cli_digest_preserves_other_sections_when_visibility_is_malformed(
    tmp_path: Path, field: str, malformed: object,
) -> None:
    existing_visibility: dict[str, object] = {
        "degraded": True,
        "sources": {"java": {"visibility": "partial"}},
        "blocked_claims": ["static_endpoint_exhaustive"],
        "notes": ["synthetic coverage note"],
        "next_actions": [],
    }
    existing_visibility[field] = malformed
    report = {
        "analysis_status": "complete",
        "completeness": 1.0,
        "meta": {"package_name": "com.example.synthetic", "visibility": existing_visibility},
        "leads": [{"category": "DOMAIN", "value": "evidence.example", "confidence": "LOW"}],
    }
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")

    result = runner.invoke(cli.app, ["digest", str(report_path)])

    assert result.exit_code == 0, result.stderr
    summary = json.loads(result.stdout)
    assert summary["package"] == "com.example.synthetic"
    assert [lead["value"] for lead in summary["leads"]] == ["evidence.example"]
    visibility = summary["visibility"]
    assert visibility["available"] is False
    assert "未知" in visibility["note"]
    assert not {"sources", "blocked_claims", "notes", "next_actions"}.intersection(visibility)
    assert "synthetic-shape-marker" not in result.stdout + result.stderr

@pytest.mark.parametrize("saved_java", [
    "complete",
    {"visibility": "complete", "why": False},
    {"visibility": "complete", "why": None},
    {"visibility": "complete", "why": ""},
    {"visibility": "complete", "why": ["synthetic legacy reason", 7]},
    {"visibility": "complete", "why": []},
])
def test_cli_digest_downgrades_conflicting_saved_java_without_rewriting_input(
    tmp_path: Path, saved_java: object,
) -> None:
    report_path = tmp_path / "legacy.json"
    # Real receipt builder, synthetic inputs; the legacy saved view is the test fixture.
    receipt = _build_jadx_receipt(
        status="ok", runs=[{"options_digest": "synthetic", "ownership_complete": True,
                            "termination_complete": True}],
        scan={"files_scanned": 3, "files_total": 3, "files_selected": 3, "truncated_files": 1,
              "scan_limit_hit": False, "discovery_failed": False, "scan_exceptions": 0, "read_failed": 0},
        cleanup={"complete": True}, analyzer_error=False,
    )
    assert receipt["complete"] is False and receipt["reason_codes"] == ["source_file_truncated"]
    report_path.write_text(json.dumps({
        "analysis_status": "complete",
        "meta": {
            "visibility": {"sources": {"java": saved_java}, "blocked_claims": []},
            "jadx_receipt": receipt,
        },
    }), encoding="utf-8")
    original = report_path.read_bytes()
    first = runner.invoke(cli.app, ["digest", str(report_path)])
    second = runner.invoke(cli.app, ["digest", str(report_path)])
    assert first.exit_code == 0, first.stderr
    assert second.exit_code == 0, second.stderr
    assert first.stdout == second.stdout
    assert report_path.read_bytes() == original
    visibility = json.loads(first.stdout)["visibility"]
    assert visibility["sources"]["java"] == "partial"
    assert visibility["java_scan"] == {"files_scanned": 3, "files_total": 3}
    assert {row["claim"] for row in visibility["blocked_claims"]} == {
        "static_endpoint_exhaustive", "no_hardcoded_credential",
    }


@pytest.mark.parametrize(("stored", "expected", "warn"), [
    ("stub_only", "stub_only", False),
    ({"visibility": "stub_only"}, "stub_only", False),
    ({"visibility": "unknown"}, "unknown", False),
    ({"visibility": "synthetic-invalid-level"}, "unknown", True),
    ({"visibility": {"synthetic-invalid-level": "complete"}}, "unknown", True),
])
def test_cli_digest_normalizes_saved_source_levels(
    tmp_path: Path, stored: object, expected: str, warn: bool,
) -> None:
    path = tmp_path / "report.json"
    path.write_text(json.dumps({
        "analysis_status": "complete",
        "meta": {"visibility": {
            "sources": {"dex": stored, "resource": {"visibility": "partial"}},
            "blocked_claims": ["static_endpoint_exhaustive"],
        }},
    }), encoding="utf-8")
    original = path.read_bytes()

    result = runner.invoke(cli.app, ["digest", str(path)])

    assert result.exit_code == 0, result.stderr
    section = json.loads(result.stdout)["visibility"]
    assert section["available"] is True
    assert section["sources"] == {"dex": expected, "resource": "partial"}
    assert [item["claim"] for item in section["blocked_claims"]] == ["static_endpoint_exhaustive"]
    assert ("note" in section) is warn
    assert "synthetic-invalid-level" not in result.stdout + result.stderr
    assert path.read_bytes() == original


def test_digest_blocked_claims_keep_unassessed_separate_from_missing() -> None:
    report = {"meta": {"visibility": {
        "sources": {"dex": {"visibility": "stub_only"}, "resource": {"visibility": "unknown"}},
        "claims": {"static_endpoint_exhaustive": {
            "label": "synthetic label", "eligible": False,
            "missing_sources": ["dex"], "unassessed_sources": ["resource"],
        }},
        "blocked_claims": ["static_endpoint_exhaustive", "legacy_claim"],
    }}}

    blocked = build_digest(report)["visibility"]["blocked_claims"]

    assert blocked == [
        {"claim": "static_endpoint_exhaustive", "label": "synthetic label",
         "missing_sources": ["dex"], "unassessed_sources": ["resource"]},
        {"claim": "legacy_claim", "label": "legacy_claim", "missing_sources": [], "unassessed_sources": []},
    ]


def test_digest_deduplicates_redundant_fields_and_preserves_redaction_and_claim_labels() -> None:
    from fxapk.core.visibility import _CLAIM_LABELS

    report = {
        "analysis_status": "partial",
        "completeness": 1.0,
        "critical_failures": ["dex", "dex"],
        "stage_status": [
            {"name": "dex", "status": "failed"},
            {"name": "dex", "status": "error"},
        ],
        "findings": [
            {"id": "R-MED", "severity": "medium", "title": "Medium finding"},
            {"id": "R-CRIT", "severity": "CRITICAL", "title": "Critical finding"},
            {"id": "R-HIGH", "severity": "High", "title": "High finding"},
        ],
        "leads": [
            {
                "category": "DOMAIN",
                "value": "api.example.test",
                "advice": "建议调证",
                "confidence": "HIGH",
                "where_to_request": "注册商",
                "evidence_to_obtain": ["注册实名", " ", "注册实名", "解析日志"],
                "notes": "第一行说明\n第一行说明\n第二行说明",
                "downgrades": {"z_gate": "z", "a_gate": "a"},
                "source_refs": [
                    {"source": "dex", "location": "classes.dex", "scope": "case_evidence"}
                ],
            },
            {
                "category": "BACKEND_CREDENTIAL",
                "value": "aliyun:aliyun_access_key=[REDACTED]",
                "advice": "待核",
                "confidence": "MEDIUM",
                "where_to_request": "无直接调证对象",
                "evidence_to_obtain": ["核实服务归属"],
            },
        ],
        "meta": {
            "visibility": {
                "sources": {"dex": {"visibility": "stub_only"}, "java": {"visibility": "unknown"}},
                "claims": {
                    "static_endpoint_exhaustive": {
                        "eligible": False,
                        "missing_sources": ["dex", "dex", " "],
                        "unassessed_sources": ["dex", "java", "java"],
                    },
                    "no_hardcoded_credential": {
                        "eligible": False,
                        "missing_sources": "malformed",
                        "unassessed_sources": None,
                    },
                },
                "blocked_claims": [
                    "static_endpoint_exhaustive",
                    "static_endpoint_exhaustive",
                    "no_hardcoded_credential",
                ],
                "notes": ["note-1", "note-1"],
                "next_actions": ["act-1", "act-1"],
            },
            "closure": {
                "status": "partial",
                "gaps": ["origin", "origin"],
                "next_actions": ["close-step", "close-step"],
            },
            "control_chains": [
                {
                    "source_url": "https://cfg.example.test/c.json",
                    "backends": [
                        {
                            "kind": "domain",
                            "value": "api.example.test",
                            "attribution": [
                                {"ip": "198.51.100.10", "country": "US", "hosting_provider": "ExampleHost"},
                                {"ip": "198.51.100.10", "country": "US", "hosting_provider": "ExampleHost"},
                                {"ip": ["198.51.100.11"], "country": {"code": "US"}, "hosting_provider": None},
                                {"ip": True, "country": None, "hosting_provider": None},
                                {"ip": 1, "country": None, "hosting_provider": None},
                            ],
                            "runtime_gaps": "not-a-list",
                        },
                        {
                            "kind": "domain",
                            "value": "bad-gaps.example.test",
                            "attribution": [],
                            "runtime_gaps": [123, None],
                        },
                        {
                            "kind": "domain",
                            "value": "clean-gaps.example.test",
                            "attribution": [],
                            "runtime_gaps": [],
                        },
                    ],
                }
            ],
        },
    }

    digest = build_digest(report, redact=True)

    assert [f["id"] for f in digest["findings"]["items"]] == ["R-CRIT", "R-HIGH", "R-MED"]
    assert digest["integrity"]["critical_failures"] == ["dex"]
    assert any("失败阶段：dex）" in w for w in digest["integrity"]["warnings"])

    domain_lead = next(item for item in digest["leads"] if item["category"] == "DOMAIN")
    assert domain_lead["evidence_to_obtain"] == ["注册实名", "解析日志"]
    assert domain_lead["notes"] == "第一行说明\n第二行说明"
    assert list(domain_lead["downgrades"].keys()) == ["a_gate", "z_gate"]

    cred_lead = next(
        item for item in digest["leads"] if item["category"] == "BACKEND_CREDENTIAL"
    )
    assert cred_lead["value"] == "aliyun:aliyun_access_key=[REDACTED]"

    vis = digest["visibility"]
    assert vis["notes"] == ["note-1"]
    assert vis["next_actions"] == ["act-1"]
    assert vis["blocked_claims"] == [
        {
            "claim": "static_endpoint_exhaustive",
            "label": _CLAIM_LABELS["static_endpoint_exhaustive"],
            "missing_sources": ["dex"],
            "unassessed_sources": ["dex", "java"],
        },
        {
            "claim": "no_hardcoded_credential",
            "label": _CLAIM_LABELS["no_hardcoded_credential"],
            "missing_sources": [],
            "unassessed_sources": [],
        },
    ]

    assert digest["closure"]["gaps"] == ["origin"]
    assert digest["closure"]["next_actions"] == ["close-step"]

    backends = digest["control_chains"][0]["backends"]
    assert backends[0]["landing"] == [
        {"ip": "198.51.100.10", "country": "US", "hosting": "ExampleHost"},
        {"ip": ["198.51.100.11"], "country": {"code": "US"}, "hosting": None},
        {"ip": True, "country": None, "hosting": None},
        {"ip": 1, "country": None, "hosting": None},
    ]
    assert backends[0]["runtime_gaps"] == ["runtime_binding_unavailable"]
    assert backends[1]["runtime_gaps"] == ["runtime_binding_unavailable"]
    assert backends[2]["runtime_gaps"] == []


def test_digest_omits_network_topology_when_bgp_topology_unavailable_offline() -> None:
    from fxapk.attribution.models import TOPOLOGY_CAVEAT

    stale_topology = {
        "network_topology": {
            "source": "ripestat+peeringdb",
            "classification": "observed_route",
            "prefix": "198.51.100.0/24",
            "completeness": "partial",
            "origin_asns": [64512],
            "multiple_origins": False,
            "origins_truncated": False,
            "origins": [
                {
                    "asn": 64512,
                    "upstream_transit": {
                        "observed_upstream": [64513],
                        "upstream_truncated": False,
                        "uncertain_count": 0,
                        "observed_at": None,
                    },
                    "rpki": "valid",
                    "irr": None,
                    "facilities": {"count": 1},
                    "exchanges": {"count": 0},
                }
            ],
            "adjacent_presence": [],
            "adjacent_omitted": 0,
            "missing": ["network_info:observed_at_unknown"],
            "observed_at": None,
        }
    }
    offline_report = {
        "endpoints": [
            {
                "kind": "ip",
                "value": "198.51.100.20",
                "enrichment": {
                    "bgp_topology": stale_topology,
                    "supplemental_source_status": {"bgp_topology": {"status": "disabled"}},
                },
            }
        ]
    }
    assert "network_topology" not in build_digest(offline_report)

    hit_report = {
        "endpoints": [
            {
                "kind": "ip",
                "value": "198.51.100.20",
                "enrichment": {
                    "bgp_topology": stale_topology,
                    "supplemental_source_status": {"bgp_topology": {"status": "hit"}},
                },
            }
        ]
    }
    topo = build_digest(hit_report)["network_topology"]
    assert topo["count"] == 1
    assert topo["entries"][0]["caveat"] == TOPOLOGY_CAVEAT


def test_b1_4_digest_redact_scrubs_all_blocks_and_runs_urls_before_pii() -> None:
    url_secret = "https://alice:13800138000@api.example.test/v1/cfg?token=SECRET_TOK_99&phone=13900139000#frag99"
    host_path = r"C:\Users\analyst_secret\work\report.json"
    cert_sha = "c" * 64
    report: dict[str, object] = {
        "meta": {
            "package_name": "app.example.test",
            "sample_sha256": "a" * 64,
            "visibility": {
                "sources": {"java": {"visibility": "partial"}},
                "degraded": True,
                "blocked_claims": ["static_endpoint_exhaustive"],
                "claims": {
                    "static_endpoint_exhaustive": {
                        "label": f"See {url_secret} at {host_path}",
                        "missing_sources": [f"src {url_secret}"],
                        "unassessed_sources": [f"unassessed {host_path}"],
                    }
                },
                "remediation": f"Re-run on {url_secret} ({host_path})",
                "notes": [f"vis note {url_secret}"],
                "next_actions": [f"vis action {host_path}"],
            },
            "control_chains": [
                {
                    "source_url": url_secret,
                    "artifact_sha256": cert_sha,
                    "gaps": [f"gap {url_secret}"],
                    "transforms": [{"step": f"fetch {url_secret} {host_path}"}],
                    "backends": [
                        {
                            "kind": "url",
                            "value": url_secret,
                            "field_paths": [host_path],
                            "consumer_gaps": [f"cg {host_path}"],
                            "runtime_gaps": [f"rg {url_secret}"],
                        }
                    ],
                },
                {
                    "source_url": "s3://ak:sk@bucket.example.test/cfg's.bin?X-Amz-Signature=SIG999#s3frag",
                    "artifact_sha256": cert_sha,
                    "backends": [],
                },
                {
                    "source_url": "/relative/cfg.bin?token=RELTOK#relfrag",
                    "artifact_sha256": cert_sha,
                    "backends": [],
                },
            ],
            "ios_bundle": {
                "cdhash": "12345678901234567890abcdef1234567890abcd",
                "app_name": 'Demo {"otp":"654321"}',
            },
            "overseas_targets": [
                {
                    "host": "edge.example.test",
                    "otp": "778899",
                    "banner": f"Redirect {url_secret} contact ops@example.test {host_path}",
                }
            ],
            "closure": {
                "status": "partial",
                "gaps": [f"closure gap {url_secret}"],
                "next_actions": [f"closure action {host_path}"],
                "source_summary": {
                    "note": f"summary {url_secret}",
                    "https://u:p@sum.example.test/p?k=SUMKEY#sumfrag": 1,
                },
                "checks": [
                    {
                        "id": f"CHK-{url_secret}",
                        "source": "https://u:p@src.example.test/p?k=SRCKEY#srcfrag",
                        "detail": f"detail {url_secret} {host_path}",
                    }
                ],
                "targets": [
                    {
                        "value": "edge.example.test",
                        "kind": "domain",
                        "status": "partial",
                        "layers": {
                            "request_target": {
                                "status": "partial",
                                "evidence": {
                                    "provider": "ExampleHost",
                                    "provider_role": "hosting_or_network_provider",
                                    "required_identifiers": [url_secret],
                                },
                            }
                        },
                        "source_context": {
                            "https://u:p@ctx.example.test/p?k=CTXTOK#ctxfrag": {"source_family": "rdap"},
                        },
                        "actual_service_operator": {
                            "evidence": {
                                "name": "Verified Ops Ltd.",
                                "source": "tls_certificate_ov_ev",
                                "cert_type": "OV",
                                "certificate_sha256": cert_sha,
                            }
                        },
                    }
                ],
            },
        },
        "findings": [
            {
                "id": "F-REDACT-1",
                "severity": "HIGH",
                "title": f"Fetch {url_secret} from {host_path} contact ops@example.test",
            }
        ],
        "leads": [
            {
                "category": "DOMAIN",
                "value": "edge.example.test",
                "advice": "建议调证",
                "confidence": "HIGH",
                "notes": f"URL {url_secret}",
                "source_refs": [
                    {"source": "dex", "location": "A.java", "scope": "case_evidence"}
                ],
            }
        ],
    }
    d = build_digest(report, redact=True)
    blob = json.dumps(d, ensure_ascii=False)
    for leaked in (
        "alice",
        "13800138000",
        "13900139000",
        "SECRET_TOK_99",
        "frag99",
        "analyst_secret",
        "ops@example.test",
        "SIG999",
        "s3frag",
        "RELTOK",
        "relfrag",
        "CTXTOK",
        "ctxfrag",
        "SUMKEY",
        "sumfrag",
        "SRCKEY",
        "srcfrag",
        "654321",
        "778899",
    ):
        assert leaked not in blob, f"leaked {leaked!r}"
    # scrub_urls runs before scrub_pii so lead note keeps clean redacted URL without email-corrupted userinfo.
    assert "https://api.example.test/v1/cfg?***#***" in d["leads"][0]["notes"]
    assert d["control_chains"][0]["source_url"] == "https://api.example.test/v1/cfg?***#***"
    assert d["control_chains"][1]["source_url"] == "s3://bucket.example.test/cfg's.bin?***#***"
    assert d["control_chains"][2]["source_url"] == "<redacted-url>"
    assert d["ios_bundle"]["cdhash"] == "12345678901234567890abcdef1234567890abcd"
    assert d["overseas_targets"][0]["otp"] == "[REDACTED]"
    assert d["control_chains"][0]["artifact_sha256"] == cert_sha
    assert d["closure"]["request_targets"][0]["service_operator"] == "Verified Ops Ltd."
    assert "remote_config_artifacts" not in d
    assert d.get("redaction_warning")


def test_digest_redacts_telegram_bot_token_while_preserving_local_report() -> None:
    """外发 digest(redact=True) 必须遮蔽各字段中的 Telegram bot token，但本地报告与 redact=False 保留原值。"""
    tok = "1234567890:ABCdefGHIjklMNOpqrsTUVwxyz123456789"  # leak-scan: allow 脱敏回归测试合成 Telegram bot token
    tok8 = "12345678:XYZdefGHIjklMNOpqrsTUVwxyz123456789"  # leak-scan: allow 脱敏回归测试合成 8 位前缀 Telegram bot token
    report = {
        "package_name": "com.example.tgbot",
        "analysis_status": "complete",
        "completeness": 1.0,
        "leads": [
            {
                "category": "CHANNEL",
                "value": tok,
                "subject": "Telegram（境外平台，Bot 通信通道）",
                "advice": "待核",
                "confidence": "HIGH",
                "where_to_request": "Telegram",
                "notes": (
                    f"getMe 在线验证通过：bot @pipeline_bot。"
                    f"url=https://botapi.example.test/bot{tok}/getMe token:{tok} otp={tok8}"
                ),
                "source_refs": [
                    {"source": "dex", "location": "classes.dex", "scope": "case_evidence"},
                ],
            },
            {
                "category": "CONFIG_KEY",
                "value": f"tg_cfg={tok}",
                "subject": "配置键",
                "advice": "待核",
                "confidence": "MEDIUM",
                "where_to_request": "",
                "notes": "",
                "source_refs": [
                    {"source": "resource", "location": "res/values/strings.xml", "scope": "case_evidence"},
                ],
            },
        ],
        "endpoints": [],
        "findings": [],
        "meta": {
            "closure": {
                "status": "partial",
                "targets": [],
                "checks": [{"id": tok, "status": "warn", "reason": "synthetic"}],
                "gaps": [],
            }
        },
    }
    redacted = build_digest(report, redact=True)
    blob = json.dumps(redacted, ensure_ascii=False)
    assert tok not in blob
    assert tok8 not in blob
    assert "ABCdefGHIjklMNOpqrsTUVwxyz123456789" not in blob
    assert "XYZdefGHIjklMNOpqrsTUVwxyz123456789" not in blob
    assert redacted["leads"][0]["value"] == "[REDACTED]"
    assert redacted["leads"][1]["value"] == "tg_cfg=[REDACTED]"
    assert "bot[REDACTED]" in redacted["leads"][0]["notes"]
    assert "token:[REDACTED]" in redacted["leads"][0]["notes"]
    assert "otp=[REDACTED]" in redacted["leads"][0]["notes"]
    assert report["leads"][0]["value"] == tok

    raw = build_digest(report, redact=False)
    assert raw["leads"][0]["value"] == tok


def test_a16_digest_redact_preserves_distinct_keys_after_path_scrub() -> None:
    """A16 回归：不同原键经脱敏收敛到同一占位时，dict 条目不得互相覆盖（计数与合计须保留）。"""
    report = {
        "meta": {
            "package_name": "com.example.synthetic",
            "online": False,
            "closure": {
                "status": "partial",
                "targets": [],
                "source_summary": {
                    r"C:\Users\alice\work\a.apk": {"total": 2, "admitted": 2},
                    r"C:\Users\bob\work\b.apk": {"total": 3, "admitted": 3},
                    "pcap": {"total": 1, "admitted": 1},
                },
                "checks": [],
                "gaps": [],
            },
        },
        "leads": [],
        "endpoints": [],
        "findings": [],
        "analyzer_status": [],
    }
    redacted = build_digest(report, redact=True)
    summary = redacted["closure"]["source_summary"]
    assert len(summary) == 3
    assert "alice" not in json.dumps(redacted, ensure_ascii=False)
    assert "bob" not in json.dumps(redacted, ensure_ascii=False)
    assert sum(v["total"] for v in summary.values()) == 6
    assert summary["pcap"] == {"total": 1, "admitted": 1}


def test_a16_digest_redact_covers_chain_recipe_selection_and_package_fields() -> None:
    """A16 补强（变异存活 DG2/DG6/DG7/DG15/DG21）：这些投影字段里的固定形态隐私须遮蔽。

    - control_chains.source_url 路径段里的手机号（redact_url 保留路径，靠后续 PII 清洗）；
    - control_chains.decode_chain / crypto_recipe 文本里的邮箱与 URL 查询串；
    - closure.target_selection 计数值以外的文本；
    - 包名中的手机号形态片段。
    本地 report 原值不变，redact=False 保留原值。
    """
    phone = "139" + "0" * 8  # 合成号码，运行时拼接
    email = "ops@example.test"
    report: dict[str, object] = {
        "meta": {
            "package_name": f"com.example.u{phone}",
            "control_chains": [
                {
                    "source_url": f"https://cfg.example.test/u/{phone}/cfg.bin?token=PATHTOK",
                    "artifact_sha256": "d" * 64,
                    "backends": [],
                    "decode_chain": [f"base64 from {email}", "https://k.example.test/x?sig=DCSIG"],
                    "crypto_recipe": {"note": f"key from {email}", "source": "https://k.example.test/r?k=CRSIG"},
                },
            ],
            "closure": {
                "status": "partial",
                "targets": [],
                "gaps": [],
                "target_selection": {"scope_excluded": [f"contact {email}"], "truncated": 2},
            },
        },
        "leads": [],
        "endpoints": [],
        "findings": [],
    }
    import copy
    original = copy.deepcopy(report)
    d = build_digest(report, redact=True)
    blob = json.dumps(d, ensure_ascii=False)
    for leaked in (phone, email, "PATHTOK", "DCSIG", "CRSIG"):
        assert leaked not in blob, f"leaked {leaked!r}"
    chain = d["control_chains"][0]
    assert chain["source_url"].startswith("https://cfg.example.test/u/")
    assert chain["decode_chain"][0].startswith("base64 from ")
    assert d["closure"]["target_selection"]["truncated"] == 2
    assert d["package"].startswith("com.example.u")
    assert report == original
    raw = build_digest(report, redact=False)
    raw_blob = json.dumps(raw, ensure_ascii=False)
    assert phone in raw["package"] and email in raw_blob


def test_a16_remote_config_artifacts_stay_local_and_never_reach_digest() -> None:
    """remote_config_artifacts 只留在本地报告（用户确认维持原设计）：digest 不输出该段，也不出现其中任何值。

    其 URL、后端、解码链与加密配方经 control_chains 投影并清洗（见上一用例）。
    """
    import copy
    report: dict[str, object] = {
        "meta": {
            "package_name": "app.example.test",
            "remote_config_artifacts": [
                {
                    "source_url": "https://cfg.example.test/c.bin?token=RCATOKEN",
                    "sha256": "e" * 64,
                    "size": 42,
                    "decoded": True,
                    "decode_chain": ["aes-cbc"],
                    "domains": ["backend-rca.example.test"],
                    "ips": [],
                    "stored_path": r"C:\Users\analyst_rca\out\cfg.bin",
                    "fields": {"api_secret": "RCAFIELDSECRET", "admin_mail": "rca@example.test"},
                    "transforms": [],
                    "material": {"key_hex": "RCAKEYMATERIAL"},
                    "gaps": [],
                }
            ],
        },
        "leads": [],
        "endpoints": [],
        "findings": [],
    }
    original = copy.deepcopy(report)
    for redact in (True, False):
        d = build_digest(report, redact=redact)
        assert "remote_config_artifacts" not in d
        blob = json.dumps(d, ensure_ascii=False)
        for value in ("RCATOKEN", "RCAFIELDSECRET", "rca@example.test", "RCAKEYMATERIAL", "analyst_rca"):
            assert value not in blob, (redact, value)
    assert report == original


def test_a16_identifier_keys_mask_phone_or_id_shaped_values_but_keep_hashes() -> None:
    """标识键（id/status/check_id/哈希）取值整体为手机号或 18 位证件号形态时照常遮蔽；哈希与枚举原样。"""
    phone = "138" + "0" * 8  # 合成号码，运行时拼接
    id_card = "1" * 17 + "X"
    sha = "1234567890123456" + "a" * 48
    report: dict[str, object] = {
        "meta": {
            "closure": {
                "status": "partial",
                "targets": [],
                "gaps": [],
                "checks": [
                    {"id": phone, "status": "warn", "reason": "synthetic"},
                    {"id": id_card, "status": "ok", "check_id": sha},
                    {"id": "B1-2.origin", "status": "fail", "sha256": sha},
                    {"id": "check.20261222123456", "status": "ok", "license_no": "LIC-12345678901234"},
                ],
            }
        },
        "leads": [],
        "endpoints": [],
        "findings": [],
    }
    d = build_digest(report, redact=True)
    blob = json.dumps(d, ensure_ascii=False)
    assert phone not in blob and id_card not in blob
    checks = d["closure"]["checks"]
    assert [c["status"] for c in checks] == ["warn", "ok", "fail", "ok"]
    assert checks[1]["check_id"] == sha and checks[2]["sha256"] == sha
    assert checks[2]["id"] == "B1-2.origin"
    # 含长数字串但非手机号/证件号整体形态的标识仍原样（放行规则本身仍生效）。
    assert checks[3]["id"] == "check.20261222123456"
    assert checks[3]["license_no"] == "LIC-12345678901234"
    raw = build_digest(report, redact=False)
    assert raw["closure"]["checks"][0]["id"] == phone


def test_a16_identifier_keys_mask_embedded_phone_plus86_and_card_shaped_digits() -> None:
    """标识键取值中以分隔符隔开的手机号（含 86/+86/0086 前缀）、18 位证件号和 16–19 位卡号形态数字段照常遮蔽。

    合法哈希、规则编号、枚举、统一社会信用代码与备案号原样；本地报告原值与 redact=False 输出不变。
    """
    phone = "139" + "0" * 8  # 合成号码，运行时拼接
    card16 = "6222" + "0" * 12
    card19 = "6217" + "1" * 15
    id_card = "1" * 17 + "X"
    sha = "1234567890123456" + "a" * 48
    algo_digest = "sha256:" + "b" * 10 + "1234567890123" + "c" * 41
    phone_in_hash = "sha256:" + "a" * 10 + phone + "b" * 43
    md5_with_card = "md5:" + "e" * 8 + card16 + "f" * 8
    uscc = "91350100M000100Y43"
    icp = "京ICP备12345678号-1"
    leaky = {
        "embedded_dot": f"check.{phone}",
        "embedded_cjk": f"号码{phone}",
        "embedded_letter": f"user{phone}x",
        "plus86": f"+86{phone}",
        "prefix0086": f"0086{phone}",
        "card16": f"card-{card16}",
        "card19": card19,
        "id_in_token": f"id.{id_card}",
        "fake_algo_prefix": f"user{phone}x:" + "a" * 32,
        "wrong_hash_length": "sha256:" + "a" * 10 + phone + "b" * 11,
        "otp_kv": "otp:" + "4" * 6,
        "otp_cn": "验证码:" + "5" * 6,
    }
    checks: list[dict[str, str]] = [
        {"id": value, "status": "warn", "reason": "synthetic"} for value in leaky.values()
    ]
    checks += [
        {"id": "B1-2.origin", "status": "ok", "check_id": sha, "sha256": sha},
        {"id": "check.20261222123456", "status": "fail", "digest": algo_digest},
        {"id": "license", "status": "ok", "license_no": uscc},
        {"id": "icp", "status": "ok", "license_no": icp},
        {"id": "ts", "status": "ok", "return_id": "ret-1798000000000"},
        {"id": "hash-forms", "status": "ok", "digest": phone_in_hash, "chain_hash": md5_with_card,
         "prev_hash": "a" * 10 + phone + "b" * 43},
    ]
    report: dict[str, object] = {
        "meta": {"closure": {"status": "partial", "targets": [], "gaps": [], "checks": checks}},
        "leads": [],
        "endpoints": [],
        "findings": [],
    }
    import copy

    original = copy.deepcopy(report)
    d = build_digest(report, redact=True)
    leaked_blob = json.dumps(d["closure"]["checks"][: len(leaky)], ensure_ascii=False)
    for leaked in (phone, card16, card19, id_card, "4" * 6, "5" * 6):
        assert leaked not in leaked_blob, leaked
    out = d["closure"]["checks"]
    assert len(out) == len(checks)
    assert [c["status"] for c in out] == [c["status"] for c in checks]
    assert out[0]["id"].startswith("check.")
    assert out[3]["id"].startswith("+")
    tail = out[len(leaky):]
    assert tail[0] == {"id": "B1-2.origin", "status": "ok", "check_id": sha, "sha256": sha}
    assert tail[1]["id"] == "check.20261222123456" and tail[1]["digest"] == algo_digest
    assert tail[2]["license_no"] == uscc
    assert tail[3]["license_no"] == icp
    assert tail[4]["return_id"] == "ret-1798000000000"
    assert tail[5]["digest"] == phone_in_hash
    assert tail[5]["chain_hash"] == md5_with_card
    assert tail[5]["prev_hash"] == "a" * 10 + phone + "b" * 43
    assert report == original
    raw = build_digest(report, redact=False)
    assert [c["id"] for c in raw["closure"]["checks"][: len(leaky)]] == list(leaky.values())


def test_a48_digest_redacts_cn_otp_keys_and_control_chain_passthrough_fields() -> None:
    """结构化 / JSON 文本里的中文验证码键值，以及 control_chains 的 artifact_sha256、material.complete 都经清洗；合法哈希原样。"""
    otp_struct, otp_json, otp_sha, otp_material = "1" * 6, "2" * 6, "3" * 6, "4" * 6
    otp_sms_key = "6" * 6
    otp_in_key, otp_under_key = "7" * 6, "8" * 6
    sha = "c" * 64
    report: dict[str, object] = {
        "meta": {
            "closure": {
                "status": "partial",
                "targets": [],
                "gaps": ['{"验证码":"' + otp_json + '"}'],
                "checks": [{"id": "otp-check", "status": "warn", "验证码": otp_struct, "短信验证码": otp_sms_key,
                            f"otp:{otp_in_key}短信验证码": otp_under_key}],
            },
            "control_chains": [
                {"source_url": "https://cfg.example.test/c.bin", "artifact_sha256": "otp:" + otp_sha,
                 "material": {"complete": "otp=" + otp_material}, "gaps": [], "backends": []},
                {"source_url": "https://cfg.example.test/d.bin", "artifact_sha256": sha,
                 "material": {"complete": True}, "gaps": [], "backends": []},
            ],
        },
        "leads": [],
        "endpoints": [],
        "findings": [],
    }
    import copy

    original = copy.deepcopy(report)
    d = build_digest(report, redact=True)
    blob = json.dumps(d, ensure_ascii=False)
    for leaked in (otp_struct, otp_json, otp_sha, otp_material, otp_sms_key, otp_in_key, otp_under_key):
        assert leaked not in blob, leaked
    assert d["closure"]["checks"][0]["id"] == "otp-check"
    assert d["control_chains"][1]["artifact_sha256"] == sha
    assert d["control_chains"][1]["material"] == {"complete": True}
    assert report == original
    raw = json.dumps(build_digest(report, redact=False), ensure_ascii=False)
    assert otp_sha in raw and otp_material in raw


def test_a48_digest_masks_letter_bounded_id_lead_url_path_pii_and_matrix_params() -> None:
    """标识键里字母相邻的证件号、非高敏线索 URL 路径中的 OTP/手机号、URL 路径段矩阵参数都不外发；本地原值不变。"""
    import copy

    from fxapk.core.redact import redact_url

    id_card = "1" * 17 + "X"
    phone = "137" + "0" * 8
    otp = "9" * 6
    report: dict[str, object] = {
        "meta": {
            "control_chains": [
                {"source_url": "https://cfg.example.test/app;jsessionid=MATRIXSECRET/c.bin",
                 "artifact_sha256": "ID" + id_card, "material": {"complete": True}, "gaps": [], "backends": []},
            ],
        },
        "leads": [
            {"category": "REMOTE_CONFIG", "value": f"https://cfg.example.test/otp:{otp}/u/{phone}/config.json",
             "advice": "待核", "confidence": "LOW"},
            {"category": "REMOTE_CONFIG", "value": "https://cfg.example.test/s;jsessionid=LEADMATRIX/x.json",
             "advice": "待核", "confidence": "LOW"},
        ],
        "endpoints": [],
        "findings": [],
    }
    original = copy.deepcopy(report)
    d = build_digest(report, redact=True)
    blob = json.dumps(d, ensure_ascii=False)
    for leaked in (id_card, otp, phone, "MATRIXSECRET", "LEADMATRIX"):
        assert leaked not in blob, leaked
    values = sorted(lead["value"] for lead in d["leads"])
    assert all(v.startswith("https://cfg.example.test/") for v in values)
    assert d["control_chains"][0]["source_url"].startswith("https://cfg.example.test/app;")
    assert report == original
    raw_blob = json.dumps(build_digest(report, redact=False), ensure_ascii=False)
    assert "MATRIXSECRET" in raw_blob and otp in raw_blob
    assert redact_url("https://h.example.test/a;sid=S1/b;v=2?q=1", include_fingerprint=False) == (
        "https://h.example.test/a;***/b;***?***"
    )


def test_a48_config_key_url_values_are_scrubbed_including_protocol_relative_and_key_side_urls() -> None:
    """CONFIG_KEY：值里的 URL 路径 OTP、首个等号前的 URL 矩阵参数、协议相对 URL 的矩阵参数与查询串都不外发。"""
    import copy

    otp = "5" * 6
    leads = [
        {"category": "CONFIG_KEY", "value": f"apiUrl=https://cfg.example.test/otp:{otp}/a;sid=SIDONE",
         "advice": "待核", "confidence": "LOW"},
        {"category": "CONFIG_KEY", "value": "https://cfg.example.test/config;sid=SIDTWO",
         "advice": "待核", "confidence": "LOW"},
        {"category": "CONFIG_KEY", "value": "apiUrl=//cfg.example.test/a;sid=SIDTHREE?q=QVALUE",
         "advice": "待核", "confidence": "LOW"},
        {"category": "CONFIG_KEY", "value": "channel=huawei", "advice": "待核", "confidence": "LOW"},
        {"category": "CONFIG_KEY", "value": "otp=" + "3" * 6, "advice": "待核", "confidence": "LOW"},
    ]
    report: dict[str, object] = {"meta": {}, "leads": leads, "endpoints": [], "findings": []}
    original = copy.deepcopy(report)
    d = build_digest(report, redact=True)
    blob = json.dumps(d, ensure_ascii=False)
    for leaked in (otp, "SIDONE", "SIDTWO", "SIDTHREE", "QVALUE", "3" * 6):
        assert leaked not in blob, leaked
    values = {lead["value"] for lead in d["leads"]}
    assert "channel=huawei" in values
    assert any(v.startswith("apiUrl=//cfg.example.test/a;***?***") for v in values)
    assert any(v.startswith("https://cfg.example.test/config;***") for v in values)
    assert report == original
    raw_blob = json.dumps(build_digest(report, redact=False), ensure_ascii=False)
    assert "SIDTWO" in raw_blob and otp in raw_blob


def test_a48_lead_values_mask_otp_but_keep_investigation_anchors() -> None:
    """各类别线索 value 中的字面 OTP 键值遮蔽；转发目标号码与运营方邮箱等调证锚点按现行约定保留。"""
    import copy

    otp = "6" * 6
    forward_to = "1" + "3" * 2 + "0" * 8  # 合成号码，运行时拼接
    leads = [
        {"category": "SMS_FORWARDING", "value": f"正文命中6位验证码={otp}  → 转发", "advice": "待核", "confidence": "LOW"},
        {"category": "SMS_FORWARDING", "value": f"destinationAddress={forward_to}", "advice": "待核", "confidence": "LOW"},
        {"category": "CONTACT", "value": "邮箱：ops@example.test", "advice": "待核", "confidence": "LOW"},
    ]
    report: dict[str, object] = {"meta": {}, "leads": leads, "endpoints": [], "findings": []}
    original = copy.deepcopy(report)
    d = build_digest(report, redact=True)
    values = [lead["value"] for lead in d["leads"]]
    assert all(otp not in v for v in values)
    assert any(v.startswith("正文命中6位验证码=[REDACTED]") for v in values)
    assert f"destinationAddress={forward_to}" in values
    assert "邮箱：ops@example.test" in values
    assert report == original
    raw_values = [lead["value"] for lead in build_digest(report, redact=False)["leads"]]
    assert any(otp in v for v in raw_values)

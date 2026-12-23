"""fxapk.dynamic.merge 的单测。

策略：合成 Report + 运行时 Endpoint，全程无设备/无子进程：
- 验证运行时端点去重并入 report.endpoints（与静态 value 重叠时并进同一端点）。
- 验证仅运行时引入的 domain/ip 走 infra 分级生成线索（默认建议调证 / 已知基础设施无需调证）。
- 验证 source="runtime" 标注、meta 打标、统计计数。
- load_runtime_endpoints：从 capture 写出的 runtime_report.json 还原；缺文件/坏 JSON → []。
- merge_and_rerender：惰性 import report.{html,json} 重渲；report 模块缺失不致命。
- 全程不抛（结构化返回）。
"""

from __future__ import annotations

import base64 as _b64
import hashlib as _hashlib
import json
import warnings as _warnings
from typing import Any

import pytest

from fxapk.core import infra
from fxapk.core import visibility
from fxapk.core.models import (
    Confidence,
    Endpoint,
    Evidence,
    EvidenceScope,
    Lead,
    LeadCategory,
    Report,
)
from fxapk.dynamic import merge


# ---------------------------------------------------------------------------
# 合成 Report / Endpoint 帮助器
# ---------------------------------------------------------------------------


def _make_report(
    *,
    endpoints: list[Endpoint] | None = None,
    leads: list[Lead] | None = None,
    meta: dict[str, Any] | None = None,
) -> Report:
    return Report(
        package_name="com.test.app",
        meta=dict(meta or {}),
        leads=list(leads or []),
        endpoints=list(endpoints or []),
        findings=[],
        analyzer_status=[],
    )


def _runtime_ep(value: str, kind: str, **kwargs: Any) -> Endpoint:
    return Endpoint(
        value=value,
        kind=kind,
        evidences=[Evidence(source="runtime", location="flows.mitm", snippet=value)],
        **kwargs,
    )


# ---------------------------------------------------------------------------
# merge_runtime_endpoints：去重 / 并入
# ---------------------------------------------------------------------------


def test_merge_runtime_endpoints_adds_new_endpoint() -> None:
    report = _make_report()
    eps = [_runtime_ep("api.fraud-c2.cn", "domain")]
    stats = merge.merge_runtime_endpoints(report, eps)

    values = {ep.value for ep in report.endpoints}
    assert "api.fraud-c2.cn" in values
    assert stats["merged"] == 1
    assert stats["total_endpoints"] == 1


def test_merge_dedups_runtime_endpoint_matching_static_value() -> None:
    """运行时端点 value 已在静态端点 → 并进同一 Endpoint，不新增端点。"""
    static_ep = Endpoint(
        value="api.fraud-c2.cn",
        kind="domain",
        evidences=[Evidence(source="dex", location="classes.dex", snippet="api.fraud-c2.cn")],
    )
    report = _make_report(endpoints=[static_ep])
    eps = [_runtime_ep("api.fraud-c2.cn", "domain")]

    stats = merge.merge_runtime_endpoints(report, eps)

    # 仍只有 1 个端点（同 value 合并）
    matching = [ep for ep in report.endpoints if ep.value == "api.fraud-c2.cn"]
    assert len(matching) == 1
    # 同时带 dex + runtime 两条证据
    sources = {ev.source for ev in matching[0].evidences}
    assert sources == {"dex", "runtime"}
    assert stats["merged"] == 0  # 净增端点 0
    assert stats["total_endpoints"] == 1


def test_merge_runtime_evidence_source_is_runtime() -> None:
    """非 runtime* 的来源（写串 / 手编）并入后钉成 ``runtime-derived``——仍 runtime*（is_runtime_seen 不变）、
    但不是最强的 ``runtime``（非 observed-contact，不凭空授予运行时接触信任）。"""
    report = _make_report()
    ep = Endpoint(
        value="api.fraud-c2.cn",
        kind="domain",
        evidences=[Evidence(source="dex", location="x", snippet="y")],  # 故意写错来源
    )
    merge.merge_runtime_endpoints(report, [ep])
    merged = next(e for e in report.endpoints if e.value == "api.fraud-c2.cn")
    assert all(ev.source == "runtime-derived" for ev in merged.evidences)
    assert all(ev.source.startswith("runtime") for ev in merged.evidences)  # 仍属运行时来源


def test_merge_preserves_runtime_subsource_markers() -> None:
    """★复审 Finding1：in-process 合并保留 runtime* 子来源（runtime-tls-decrypted 等），仅非 runtime* 钉 runtime。"""
    report = _make_report()
    eps = [
        Endpoint(value="dec.fraud-c2.cn", kind="domain",
                 evidences=[Evidence(source="runtime-tls-decrypted", location="tls-http", snippet="TLS 解密")]),
        Endpoint(value="static.fraud-c2.cn", kind="domain",
                 evidences=[Evidence(source="static-dex", location="x", snippet="y")]),  # 非 runtime* → runtime-derived
    ]
    merge.merge_runtime_endpoints(report, eps)
    by = {e.value: e for e in report.endpoints}
    assert by["dec.fraud-c2.cn"].evidences[0].source == "runtime-tls-decrypted"
    assert by["static.fraud-c2.cn"].evidences[0].source == "runtime-derived"  # 非 runtime* → 弱兜底、非 observed-contact


# ---------------------------------------------------------------------------
# merge_runtime_endpoints：infra 分级生成线索
# ---------------------------------------------------------------------------


def test_merge_generates_domain_lead_with_investigate_advice() -> None:
    """疑似 App 自有服务（未命中 KNOWN_INFRA）→ 建议调证。"""
    report = _make_report()
    eps = [_runtime_ep("c2.fraud-gw.cn", "domain")]
    stats = merge.merge_runtime_endpoints(report, eps)

    domain_leads = [
        lead for lead in report.leads if lead.category == LeadCategory.DOMAIN
    ]
    assert len(domain_leads) == 1
    assert domain_leads[0].value == "c2.fraud-gw.cn"
    assert domain_leads[0].advice == infra.ADVICE_INVESTIGATE
    assert stats["new_leads"] == 1


def test_merge_known_infra_runtime_domain_marked_skip() -> None:
    """命中 KNOWN_INFRA（如腾讯云）→ 无需调证。"""
    report = _make_report()
    eps = [_runtime_ep("res.myqcloud.com", "domain")]
    merge.merge_runtime_endpoints(report, eps)

    lead = next(lead for lead in report.leads if lead.value == "res.myqcloud.com")
    assert lead.advice == infra.ADVICE_SKIP


def test_merge_offline_meta_propagates_offline_note_to_runtime_lead() -> None:
    """离线扫描（report.meta['online']=False）：运行时引入的 domain 线索应带"离线未查询"
    标注，与静态侧一致，不被默认 online=True 当成已联网核实（不假成功）。"""
    report = _make_report(meta={"online": False})
    eps = [_runtime_ep("c2.fraud-gw.cn", "domain")]
    merge.merge_runtime_endpoints(report, eps)

    lead = next(lead for lead in report.leads if lead.value == "c2.fraud-gw.cn")
    assert "离线扫描" in lead.notes


def test_merge_online_meta_no_offline_note() -> None:
    """联网扫描（meta['online']=True）：运行时线索不带离线标注。"""
    report = _make_report(meta={"online": True})
    eps = [_runtime_ep("c2.fraud-gw.cn", "domain")]
    merge.merge_runtime_endpoints(report, eps)

    lead = next(lead for lead in report.leads if lead.value == "c2.fraud-gw.cn")
    assert "离线扫描" not in lead.notes


def test_merge_does_not_duplicate_existing_static_lead() -> None:
    """运行时端点 value 已有同 (category, value) 的静态 Lead → 不重复生成。"""
    static_lead = Lead(
        category=LeadCategory.DOMAIN,
        value="api.fraud-c2.cn",
        confidence=Confidence.HIGH,
        advice=infra.ADVICE_INVESTIGATE,
    )
    static_ep = Endpoint(
        value="api.fraud-c2.cn",
        kind="domain",
        evidences=[Evidence(source="dex", location="x", snippet="y")],
    )
    report = _make_report(endpoints=[static_ep], leads=[static_lead])

    eps = [_runtime_ep("api.fraud-c2.cn", "domain")]
    stats = merge.merge_runtime_endpoints(report, eps)

    domain_leads = [
        lead for lead in report.leads if lead.value == "api.fraud-c2.cn"
    ]
    assert len(domain_leads) == 1  # 仍只有静态那一条
    assert stats["new_leads"] == 0


def test_merge_ip_lead_generated_for_runtime_ip() -> None:
    report = _make_report()
    # ★占位不能用 203.0.113.x（TEST-NET-3 文档段）：classify_ip 判它无需调证，
    #   因为文档段永远不会是真实后端。要测"公网 IP 建议调证"就得用真能路由的段。
    eps = [_runtime_ep("45.79.10.20", "ip")]  # leak-scan: allow 动态回灌合并夹具，须是公网 IP 才得到 ADVICE_INVESTIGATE
    merge.merge_runtime_endpoints(report, eps)

    ip_leads = [lead for lead in report.leads if lead.category == LeadCategory.IP]
    assert len(ip_leads) == 1
    assert ip_leads[0].value == "45.79.10.20"  # leak-scan: allow 动态回灌合并夹具，须是公网 IP 才得到 ADVICE_INVESTIGATE
    # 公网 IP 默认建议调证
    assert ip_leads[0].advice == infra.ADVICE_INVESTIGATE


def test_merge_private_ip_marked_skip() -> None:
    """内网 IP（is_private）→ 无需调证。"""
    report = _make_report()
    eps = [_runtime_ep("192.168.1.1", "ip", is_private=True)]
    merge.merge_runtime_endpoints(report, eps)
    lead = next(lead for lead in report.leads if lead.value == "192.168.1.1")
    assert lead.advice == infra.ADVICE_SKIP


def test_merge_applies_default_advice_to_new_leads() -> None:
    """新生成的 DOMAIN/IP Lead advice 非空（infra 分级或默认兜底）。"""
    report = _make_report()
    eps = [
        _runtime_ep("c2.fraud-gw.cn", "domain"),
        _runtime_ep("203.0.113.9", "ip"),
    ]
    merge.merge_runtime_endpoints(report, eps)
    for lead in report.leads:
        assert lead.advice  # 非空


def test_merge_url_endpoint_does_not_generate_lead() -> None:
    """URL 端点本身不直接产 Lead（与 build_endpoint_leads 语义一致），但仍并入端点。"""
    report = _make_report()
    eps = [_runtime_ep("https://c2.fraud-gw.cn/notify", "url")]
    stats = merge.merge_runtime_endpoints(report, eps)
    assert any(ep.value == "https://c2.fraud-gw.cn/notify" for ep in report.endpoints)
    assert stats["new_leads"] == 0


# ---------------------------------------------------------------------------
# meta 打标 / 统计
# ---------------------------------------------------------------------------


def test_merge_sets_meta_runtime_merged_flag() -> None:
    report = _make_report()
    eps = [_runtime_ep("c2.fraud-gw.cn", "domain")]
    merge.merge_runtime_endpoints(report, eps)
    assert report.meta["runtime_merged"] is True
    assert report.meta["runtime_endpoint_count"] == 1


def test_merge_returns_counts() -> None:
    report = _make_report()
    eps = [
        _runtime_ep("c2.fraud-gw.cn", "domain"),
        _runtime_ep("203.0.113.9", "ip"),
    ]
    stats = merge.merge_runtime_endpoints(report, eps)
    assert stats == {"merged": 2, "new_leads": 2, "total_endpoints": 2}


def test_merge_uses_pipeline_dedup_semantics(monkeypatch) -> None:
    """合并必须复用 pipeline._dedup_endpoints（确保零行为偏移）。"""
    from fxapk.core import pipeline

    called: dict[str, bool] = {"dedup": False}
    real_dedup = pipeline._dedup_endpoints

    def _spy(endpoints):
        called["dedup"] = True
        return real_dedup(endpoints)

    monkeypatch.setattr(pipeline, "_dedup_endpoints", _spy)
    report = _make_report()
    merge.merge_runtime_endpoints(report, [_runtime_ep("c2.fraud-gw.cn", "domain")])
    assert called["dedup"] is True


def test_merge_never_raises_on_internal_error(monkeypatch) -> None:
    """内部异常（如 dedup 炸）不抛，返回零统计。"""
    from fxapk.core import pipeline

    def _boom(endpoints):
        raise RuntimeError("dedup exploded")

    monkeypatch.setattr(pipeline, "_dedup_endpoints", _boom)
    report = _make_report()
    stats = merge.merge_runtime_endpoints(report, [_runtime_ep("c2.fraud-gw.cn", "domain")])
    # 不抛；返回的统计是初始零值（total_endpoints 为原始端点数）
    assert stats["merged"] == 0
    assert stats["new_leads"] == 0


# ---------------------------------------------------------------------------
# load_runtime_endpoints
# ---------------------------------------------------------------------------


def _write_runtime_report(path, endpoints_payload: list[dict[str, Any]], **extra: Any) -> None:
    payload = {
        "package_name": "com.test.app",
        "source": "runtime",
        "endpoints": endpoints_payload,
        **extra,
    }
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def test_load_runtime_endpoints_rebuilds_from_json(tmp_path) -> None:
    report_file = tmp_path / "runtime_report.json"
    _write_runtime_report(
        report_file,
        [
            {
                "value": "https://c2.fraud-gw.cn/notify",
                "kind": "url",
                "evidences": [
                    {"source": "runtime", "location": "flows.mitm", "snippet": "x"}
                ],
                "is_cleartext": False,
                "is_private": False,
                "is_suspicious": True,
                "enrichment": {},
            },
            {
                "value": "c2.fraud-gw.cn",
                "kind": "domain",
                "evidences": [
                    {"source": "runtime", "location": "flows.mitm", "snippet": "y"}
                ],
            },
        ],
    )

    eps = merge.load_runtime_endpoints(str(report_file))
    by_value = {ep.value: ep for ep in eps}
    assert set(by_value) == {"https://c2.fraud-gw.cn/notify", "c2.fraud-gw.cn"}
    assert by_value["https://c2.fraud-gw.cn/notify"].kind == "url"
    assert by_value["https://c2.fraud-gw.cn/notify"].is_suspicious is True
    assert by_value["c2.fraud-gw.cn"].kind == "domain"
    # source 一律 runtime
    for ep in eps:
        assert all(ev.source == "runtime" for ev in ep.evidences)


def test_load_runtime_endpoints_preserves_runtime_subsource(tmp_path) -> None:
    """★复审 Finding1（主路径）：从 runtime_report.json reload 时保留 runtime* 子来源，非 runtime* → runtime。

    这是 P2 解密标记进最终报告的关键：capture 写 runtime-tls-decrypted → cli reload 不能把它抹成 runtime。
    """
    report_file = tmp_path / "runtime_report.json"
    _write_runtime_report(
        report_file,
        [
            {"value": "dec.fraud-c2.cn", "kind": "domain",
             "evidences": [{"source": "runtime-tls-decrypted", "location": "tls-http", "snippet": "TLS 解密"}]},
            {"value": "http.fraud-c2.cn", "kind": "domain",
             "evidences": [{"source": "runtime-tshark", "location": "http", "snippet": "明文 HTTP"}]},
            {"value": "junk.fraud-c2.cn", "kind": "domain",
             "evidences": [{"source": "dex", "location": "x", "snippet": "y"}]},
        ],
    )
    by = {ep.value: ep for ep in merge.load_runtime_endpoints(str(report_file))}
    assert by["dec.fraud-c2.cn"].evidences[0].source == "runtime-tls-decrypted"  # 解密标记保住
    assert by["http.fraud-c2.cn"].evidences[0].source == "runtime-tshark"  # 明文 tshark 标记保住
    assert by["junk.fraud-c2.cn"].evidences[0].source == "runtime-derived"  # 非 runtime* → 弱兜底（非 observed-contact）


def test_load_runtime_endpoints_preserves_scope_and_fails_closed_when_missing(tmp_path) -> None:
    report_file = tmp_path / "runtime_report.json"
    _write_runtime_report(
        report_file,
        [
            {
                "value": "case.example.com",
                "kind": "domain",
                "evidences": [
                    {
                        "source": "runtime",
                        "location": "flows.mitm",
                        "scope": "case_evidence",
                    }
                ],
            },
            {
                "value": "batch.example.com",
                "kind": "domain",
                "evidences": [
                    {
                        "source": "runtime",
                        "location": "batch.json",
                        "scope": "batch_reference",
                    }
                ],
            },
            {
                "value": "legacy.example.com",
                "kind": "domain",
                "evidences": [{"source": "runtime", "location": "legacy.json"}],
            },
        ],
    )

    by_value = {ep.value: ep for ep in merge.load_runtime_endpoints(str(report_file))}

    assert by_value["case.example.com"].evidences[0].scope is EvidenceScope.CASE_EVIDENCE
    assert by_value["batch.example.com"].evidences[0].scope is EvidenceScope.BATCH_REFERENCE
    assert (
        by_value["legacy.example.com"].evidences[0].scope
        is EvidenceScope.LEGACY_UNSPECIFIED
    )


def test_load_runtime_endpoints_missing_file_returns_empty(tmp_path) -> None:
    assert merge.load_runtime_endpoints(str(tmp_path / "nope.json")) == []


def test_load_runtime_endpoints_bad_json_returns_empty_logged(tmp_path, caplog) -> None:
    report_file = tmp_path / "runtime_report.json"
    report_file.write_text("{not valid json", encoding="utf-8")
    import logging

    with caplog.at_level(logging.WARNING):
        eps = merge.load_runtime_endpoints(str(report_file))
    assert eps == []
    assert any("runtime" in rec.message for rec in caplog.records)


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (b'{"marker":"SYNTHETIC_RAW"}', "runtime_report_size_limit"),
        (b'{"marker":"SYNTHETIC_RAW","marker":"SYNTHETIC_RAW"}',
         "runtime_report_invalid_json"),
        (b'{"marker":"SYNTHETIC_RAW","value":NaN}', "runtime_report_invalid_json"),
        (b'["SYNTHETIC_RAW"]', "runtime_report_invalid_root"),
    ],
)
def test_load_runtime_endpoints_uses_bounded_fail_closed_reader(
    tmp_path, monkeypatch, caplog, raw: bytes, reason: str,
) -> None:
    from fxapk.dynamic import runtime_input

    path = tmp_path / "runtime_report.json"
    path.write_bytes(raw)
    if reason == "runtime_report_size_limit":
        monkeypatch.setattr(runtime_input, "REPORT_JSON_MAX_BYTES", len(raw) - 1)

    calls: list[str] = []
    real_read = merge.read_runtime_input

    def _counting_read(candidate) -> Any:
        calls.append(str(candidate))
        return real_read(candidate)

    monkeypatch.setattr(merge, "read_runtime_input", _counting_read)
    with caplog.at_level("WARNING"):
        assert merge.load_runtime_endpoints(str(path)) == []

    assert calls == [str(path)]
    assert reason in caplog.text
    assert "SYNTHETIC_RAW" not in caplog.text


def test_load_runtime_endpoints_missing_endpoints_array_returns_empty(tmp_path) -> None:
    report_file = tmp_path / "runtime_report.json"
    report_file.write_text(json.dumps({"package_name": "x"}), encoding="utf-8")
    assert merge.load_runtime_endpoints(str(report_file)) == []


def test_load_runtime_endpoints_skips_bad_entries(tmp_path) -> None:
    """坏端点条目（无 value / 非 dict）被跳过，好的仍还原。"""
    report_file = tmp_path / "runtime_report.json"
    _write_runtime_report(
        report_file,
        [
            "not-a-dict",
            {"kind": "domain"},  # 无 value
            {"value": "good.fraud-gw.cn", "kind": "domain"},
        ],
    )
    eps = merge.load_runtime_endpoints(str(report_file))
    assert [ep.value for ep in eps] == ["good.fraud-gw.cn"]


def test_load_runtime_endpoints_synthesizes_evidence_when_missing(tmp_path) -> None:
    """端点无 evidences 时合成一条 ``runtime-derived`` 证据，保证下游分级有据可依。

    合成证据只证明"该值出现在 runtime 报告里"、不证明运行时真接触，故钉 ``runtime-derived``（非
    observed-contact）而非最强的 ``runtime``——否则手编端点凭空拿到运行时接触信任。"""
    report_file = tmp_path / "runtime_report.json"
    _write_runtime_report(
        report_file,
        [{"value": "c2.fraud-gw.cn", "kind": "domain"}],
    )
    eps = merge.load_runtime_endpoints(str(report_file))
    assert len(eps) == 1
    assert len(eps[0].evidences) == 1
    assert eps[0].evidences[0].source == "runtime-derived"
    assert eps[0].evidences[0].source.startswith("runtime")  # 仍属运行时来源（is_runtime_seen 不变）


# ---------------------------------------------------------------------------
# merge_and_rerender
# ---------------------------------------------------------------------------


def test_merge_and_rerender_writes_html_and_json(tmp_path) -> None:
    report = _make_report()
    eps = [_runtime_ep("c2.fraud-gw.cn", "domain")]
    stats = merge.merge_and_rerender(report, eps, str(tmp_path))

    assert (tmp_path / "report.json").exists()
    assert (tmp_path / "report.html").exists()
    assert str(tmp_path / "report.json") in stats["report_paths"]
    assert str(tmp_path / "report.html") in stats["report_paths"]
    # 合并统计也透传
    assert stats["merged"] == 1
    assert stats["new_leads"] == 1


def test_merge_and_rerender_only_json_format(tmp_path) -> None:
    report = _make_report()
    eps = [_runtime_ep("c2.fraud-gw.cn", "domain")]
    stats = merge.merge_and_rerender(report, eps, str(tmp_path), formats=["json"])

    assert (tmp_path / "report.json").exists()
    assert not (tmp_path / "report.html").exists()
    assert stats["report_paths"] == [str(tmp_path / "report.json")]


def test_merge_and_rerender_copies_capture_quality(tmp_path) -> None:
    runtime_report = tmp_path / "runtime_report.json"
    quality = {
        "channel_ready": True,
        "pcap_valid": True,
        "packet_count": 4,
        "business_candidate_count": 1,
        "target_attributed_count": 1,
        "bidirectional_target_count": 1,
        "bidirectional_business_count": 1,
        "bidirectional_floor_count": 1,
        "bidirectional_mitm_count": 0,
        "bidirectional_mitm_attributed_count": 0,
        "infrastructure_excluded_count": 0,
        # P0-a：缺省干净轮标注（quality 透传 variant，供闭环门读）。
        "runtime_variant": "original-runtime",
        # P0-c：缺省身份可确认（quality 同款透传，供闭环门读）。
        "capture_apk_identity_which": "original",
        "dynamic_status": "complete",
        "reason": "target-attributed endpoint observed with bidirectional payload on that same endpoint",
        "floor_parse_status": "ok",
    }
    _write_runtime_report(
        runtime_report,
        [],
        capture_signals={"quality": quality, "mitm_channel_ok": True},
    )
    report = _make_report()

    merge.merge_and_rerender(
        report,
        [],
        str(tmp_path),
        formats=["json"],
        runtime_report_path=str(runtime_report),
    )

    # 路线 A 新增来源透传键：merge 这一步没有来源信息，故存盘态是占位 "unknown"
    # （闭环二次求值时由 _capture_meta 据实覆写为 "capture_quality"，见 T-A5）。
    # 此处**只增不改**：其余 16 项断言一字未动。
    expected = {**quality, "quality_input_source": "unknown"}
    assert report.meta["capture_quality"] == expected
    assert report.meta["capture_signals"]["quality"] == expected


def test_merge_and_rerender_copies_runtime_variant(tmp_path) -> None:
    """★P0-a：runtime_report.json 顶层 runtime_variant 必须拷进 report.meta（报告级 original/modified 标注）。"""
    runtime_report = tmp_path / "runtime_report.json"
    _write_runtime_report(runtime_report, [], runtime_variant="modified-runtime")
    report = _make_report()

    merge.merge_and_rerender(
        report, [], str(tmp_path), formats=["json"], runtime_report_path=str(runtime_report)
    )

    assert report.meta["runtime_variant"] == "modified-runtime"


def test_merge_and_rerender_omits_runtime_variant_when_absent(tmp_path) -> None:
    """★fail-safe：runtime_report 无 runtime_variant（旧报告/向后兼容）→ 不写 meta、不抛。"""
    runtime_report = tmp_path / "runtime_report.json"
    _write_runtime_report(runtime_report, [])
    report = _make_report()

    merge.merge_and_rerender(
        report, [], str(tmp_path), formats=["json"], runtime_report_path=str(runtime_report)
    )

    assert "runtime_variant" not in report.meta


def test_endpoint_variant_survives_runtime_merge(tmp_path) -> None:
    """★接线锁：端点级 variant 必须穿过 load_runtime_endpoints → merge_runtime_endpoints 存活。

    closure 的 modified 封顶守卫读的正是 enrichment["runtime"]["variant"]——若 merge 链把它丢了，
    那道守卫就是空接线（写进 json 没人读）。本测试钉死这条链。
    """
    runtime_report = tmp_path / "runtime_report.json"
    _write_runtime_report(
        runtime_report,
        [
            {
                "value": "100.64.0.10",
                "kind": "ip",
                "enrichment": {"runtime": {"target_attributed": True, "variant": "modified-runtime"}},
                "evidences": [
                    {"source": "runtime-modified", "location": "flows.mitm", "snippet": "100.64.0.10"}
                ],
            }
        ],
    )
    endpoints = merge.load_runtime_endpoints(str(runtime_report))
    assert endpoints, "端点应被还原"
    assert endpoints[0].enrichment["runtime"]["variant"] == "modified-runtime"

    report = _make_report()
    merge.merge_runtime_endpoints(report, endpoints)
    merged = [ep for ep in report.endpoints if ep.value == "100.64.0.10"]
    assert merged, "端点应并入报告"
    assert merged[0].enrichment["runtime"]["variant"] == "modified-runtime"


def test_modified_runtime_end_to_end_capture_merge_closure(tmp_path) -> None:
    """★★端到端接线锁（codex 复审要求）：capture 真产出 → merge → closure 全链，modified 轮不得结案。

    此前的 variant 测试要么直接手写 JSON、要么只走单段，删掉 P0-a 生产代码仍可能绿。本测试从
    **capture.run 实际写出的 runtime_report.json** 出发，覆盖 floor 侧 runtime-pcap 的降钉（缺口②），
    并一路验到 closure 的 complete 判定与 quality 门（缺口③）。附 original 对照。
    """
    from fxapk.core.closure import ClosureConfig, close_report, evaluate_capture_quality
    from fxapk.core.models import OBSERVED_CONTACT_SOURCES
    from fxapk.dynamic import capture as _capture

    def _write_and_merge(*, allow: bool, antidetect: str) -> tuple[dict, Report]:
        out_dir = tmp_path / ("mod" if allow else "orig")
        out_dir.mkdir()
        # floor 侧来源（runtime-pcap）——缺口②：验证它同样被降钉。
        ep = Endpoint(
            value="198.51.100.10",
            kind="ip",
            evidences=[
                Evidence(
                    source="runtime-pcap", location="floor.pcap", snippet="198.51.100.10",
                    scope=EvidenceScope.CASE_EVIDENCE,
                )
            ],
            enrichment={"runtime": {"target_attributed": True, "has_payload": True}},
        )
        variant = "modified-runtime" if allow else "original-runtime"
        if variant == "modified-runtime":
            for evidence in ep.evidences:
                if evidence.source in ("runtime", "runtime-pcap"):
                    evidence.source = _capture.RUNTIME_MODIFIED_SOURCE
            ep.enrichment["runtime"]["variant"] = variant
        quality = evaluate_capture_quality(
            {
                "runtime_variant": variant, "channel_ready": True, "pcap_valid": True,
                "packet_count": 12, "business_candidate_count": 1,
                "target_attributed_count": 1, "bidirectional_target_count": 1,
            }
        )
        rr = out_dir / "runtime_report.json"
        # 用生产侧序列化器（capture 写 runtime_report 用的就是它），保证与真实产物同形。
        from fxapk.report import json as report_json

        _write_runtime_report(
            rr,
            [report_json._to_jsonable(ep)],
            runtime_variant=variant,
            capture_signals={"quality": quality, "runtime_variant": variant},
        )
        # closure 的候选目标来自 leads（advice="建议调证" 的 DOMAIN/IP），不是 endpoints——必须造。
        lead = Lead(
            category=LeadCategory.IP,
            value="198.51.100.10",
            where_to_request="IP 归属运营商",
            confidence=Confidence.HIGH,
            advice="建议调证",
            source_refs=[
                Evidence(
                    source=ep.evidences[0].source, location="floor.pcap", snippet="198.51.100.10",
                    scope=EvidenceScope.CASE_EVIDENCE,
                )
            ],
        )
        report = _make_report(leads=[lead])
        merge.merge_and_rerender(
            report, merge.load_runtime_endpoints(str(rr)), str(out_dir),
            formats=["json"], runtime_report_path=str(rr),
        )
        closure = close_report(report, ClosureConfig(online=False, require_dynamic=True), enrichers=[])
        return closure, report

    mod_closure, mod_report = _write_and_merge(allow=True, antidetect="java")
    # ① 报告级 variant 落进 meta；② 端点 source 保留 runtime-modified（不进 observed-contact allowlist）；
    # ③ 默认模式下已核验目标 UID 双向载荷解锁 complete；strict_unmodified_closure=True 严格封顶 PARTIAL。
    assert mod_report.meta["runtime_variant"] == "modified-runtime"
    assert mod_report.meta["capture_quality"]["dynamic_status"] == "complete"
    mod_eps = [ep for ep in mod_report.endpoints if ep.value == "198.51.100.10"]
    assert mod_eps and mod_eps[0].evidences[0].source == "runtime-modified"
    assert mod_eps[0].evidences[0].source.startswith("runtime")
    assert mod_eps[0].evidences[0].source not in OBSERVED_CONTACT_SOURCES
    mod_target = next(t for t in mod_closure["targets"] if t["value"] == "198.51.100.10")
    assert mod_target["layers"]["runtime_evidence"]["status"] == "complete"
    assert mod_target["layers"]["runtime_evidence"]["evidence"]["variant"] == "modified-runtime"

    strict_closure = close_report(
        mod_report,
        ClosureConfig(online=False, require_dynamic=True, strict_unmodified_closure=True),
        enrichers=[],
    )
    assert strict_closure["status"] != "complete"
    strict_target = next(t for t in strict_closure["targets"] if t["value"] == "198.51.100.10")
    assert strict_target["layers"]["runtime_evidence"]["status"] != "complete"
    assert "modified-runtime" in str(strict_target["layers"]["runtime_evidence"].get("reason", ""))

    # original 对照：同构造的干净轮即使 strict=True 仍保留 observed-contact 且动态质量 complete。
    orig_closure, orig_report = _write_and_merge(allow=False, antidetect="off")
    orig_eps = [ep for ep in orig_report.endpoints if ep.value == "198.51.100.10"]
    assert orig_eps and orig_eps[0].evidences[0].source == "runtime-pcap"
    assert orig_eps[0].evidences[0].source in OBSERVED_CONTACT_SOURCES  # 干净轮保留 observed-contact
    assert orig_report.meta["capture_quality"]["dynamic_status"] == "complete"
    assert orig_closure["status"] != strict_closure["status"] or strict_closure["status"] != "complete"


def test_merge_and_rerender_refreshes_visibility(tmp_path) -> None:
    """★接线：合并写入运行时证据后必须重算可见性快照。

    快照是派生视图。analyze 期算它时还没有动态证据（runtime=unavailable）；
    合并刚写进 runtime_merged / capture_quality，不重算就会出现同一份报告里
    「已成功抓包」与「未做运行时观测、建议去抓包」并存。

    退回 merge_and_rerender 里的那段重算，本测试即红。
    """
    from fxapk.core import visibility

    runtime_report = tmp_path / "runtime_report.json"
    _write_runtime_report(
        runtime_report,
        [],
        capture_signals={
            "quality": {
                "channel_ready": True,
                "pcap_valid": True,
                "packet_count": 4,
                "business_candidate_count": 1,
                "target_attributed_count": 1,
                "bidirectional_target_count": 1,
                "bidirectional_business_count": 1,
                "bidirectional_floor_count": 1,
                "bidirectional_mitm_count": 0,
                "infrastructure_excluded_count": 0,
                "dynamic_status": "complete",
                "reason": "ok",
                "floor_parse_status": "ok",
            },
            "mitm_channel_ok": True,
        },
    )
    report = _make_report(meta={"dex_available": True})
    # 分析期快照：那时确实还没有运行时证据
    report.meta["visibility"] = visibility.assess({"meta": {"dex_available": True}})
    assert report.meta["visibility"]["sources"]["runtime"]["visibility"] == visibility.VIS_UNAVAILABLE

    merge.merge_and_rerender(
        report, [], str(tmp_path), formats=["json"], runtime_report_path=str(runtime_report)
    )

    vis = report.meta["visibility"]
    assert vis["sources"]["runtime"]["visibility"] == visibility.VIS_COMPLETE, (
        "合并后未重算：报告会一边说抓包成功、一边说没做运行时观测"
    )
    assert "runtime_contact_observed" not in vis["blocked_claims"]
    assert not any("capture" in x for x in vis["next_actions"]), "已抓过包就别再劝去抓包"


def test_merge_and_rerender_copies_capture_capabilities(tmp_path) -> None:
    """A1-3：runtime_report.json 的 capture_capabilities（能力计划快照）拷进 report.meta。"""
    runtime_report = tmp_path / "runtime_report.json"
    caps = {
        "mode": "floor-only",
        "ready": True,
        "required": ["adb", "device", "device_tcpdump", "root_capture"],
        "available": ["adb", "device", "device_tcpdump", "root_capture"],
        "missing": [],
        "degraded_to": None,
        "plaintext_reachable": [],
        "plaintext_best": None,
        "notes": ["floor-only 底座就绪"],
    }
    _write_runtime_report(runtime_report, [], capture_capabilities=caps)
    report = _make_report()

    stats = merge.merge_and_rerender(
        report,
        [],
        str(tmp_path),
        formats=["json"],
        runtime_report_path=str(runtime_report),
    )

    assert report.meta["capture_capabilities"] == caps
    assert stats["capture_capabilities_mode"] == "floor-only"


def test_merge_capture_capabilities_absent_is_noop(tmp_path) -> None:
    """无 capture_capabilities（旧 runtime_report / 抓包未跑）→ 不写 meta、返回 {}，不抛。"""
    runtime_report = tmp_path / "runtime_report.json"
    _write_runtime_report(runtime_report, [])  # 无 capture_capabilities 键
    report = _make_report()
    assert merge.merge_capture_capabilities(report, str(runtime_report)) == {}
    assert "capture_capabilities" not in report.meta


def test_merge_and_rerender_uses_same_base(tmp_path) -> None:
    """问题 2：merge 重渲用传入的 base（APK 名）写 <base>.{json,html}，不写死 report.*。

    这是「静态写 <apk>.* 而重渲写 report.* 产两套」回退坑的锁定测试：base 一致则只一套。
    """
    report = _make_report()
    eps = [_runtime_ep("c2.fraud-gw.cn", "domain")]
    stats = merge.merge_and_rerender(report, eps, str(tmp_path), "demo")

    assert (tmp_path / "demo.json").exists()
    assert (tmp_path / "demo.html").exists()
    # 不再写死 report.*（否则与静态侧 <apk>.* 产两套报告）。
    assert not (tmp_path / "report.json").exists()
    assert not (tmp_path / "report.html").exists()
    assert str(tmp_path / "demo.json") in stats["report_paths"]
    assert str(tmp_path / "demo.html") in stats["report_paths"]


def test_merge_and_rerender_base_preserves_chinese(tmp_path) -> None:
    """中文 base 也正常写出（报告本就中文）。"""
    report = _make_report()
    stats = merge.merge_and_rerender(report, [], str(tmp_path), "深远记算", formats=["json"])
    assert (tmp_path / "深远记算.json").exists()
    assert stats["report_paths"] == [str(tmp_path / "深远记算.json")]


def test_merge_and_rerender_report_module_missing_not_fatal(tmp_path, monkeypatch) -> None:
    """重渲单格式失败（如渲染异常）不致命：不计入 report_paths，仍返回统计。"""
    report = _make_report()
    eps = [_runtime_ep("c2.fraud-gw.cn", "domain")]

    def _boom(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("render exploded")

    # 让 html 渲染炸，json 正常。
    from fxapk.report import html as report_html

    monkeypatch.setattr(report_html, "render", _boom)

    stats = merge.merge_and_rerender(report, eps, str(tmp_path))
    assert (tmp_path / "report.json").exists()
    assert str(tmp_path / "report.json") in stats["report_paths"]
    assert str(tmp_path / "report.html") not in stats["report_paths"]
    # 合并仍完成
    assert report.meta["runtime_merged"] is True


def test_merge_json_failure_still_renders_html_once_in_canonical_order(tmp_path, monkeypatch) -> None:
    from fxapk.core.report_delivery import ReportDelivery
    from fxapk.report import json as report_json

    def fail_json(*args: Any) -> None:
        raise OSError("synthetic write failure")

    monkeypatch.setattr(report_json, "dump", fail_json)
    progress: list[str] = []
    stats = merge.merge_and_rerender(
        _make_report(), [], str(tmp_path), formats=["pdf", "html", "json", "html"], on_progress=progress.append,
    )
    assert progress[-2:] == ["重渲 report.json ...", "重渲 report.html ..."]
    assert stats["report_paths"] == [str(tmp_path / "report.html")]
    assert stats["report_delivery"] == ReportDelivery(("json", "html", "pdf"), ("html",), ("json",), ("pdf",))


def test_merge_and_rerender_returns_report_paths(tmp_path) -> None:
    report = _make_report()
    eps = [_runtime_ep("c2.fraud-gw.cn", "domain")]
    stats = merge.merge_and_rerender(report, eps, str(tmp_path))
    assert isinstance(stats["report_paths"], list)
    assert all(isinstance(p, str) for p in stats["report_paths"])


def test_merge_and_rerender_on_progress_called(tmp_path) -> None:
    report = _make_report()
    eps = [_runtime_ep("c2.fraud-gw.cn", "domain")]
    msgs: list[str] = []
    merge.merge_and_rerender(
        report, eps, str(tmp_path), on_progress=lambda m: msgs.append(m)
    )
    assert msgs  # 至少上报了一条进度
    assert any("并入" in m for m in msgs)


def test_merge_and_rerender_on_progress_exception_swallowed(tmp_path) -> None:
    """GUI 回调炸不应影响合并/重渲。"""
    report = _make_report()
    eps = [_runtime_ep("c2.fraud-gw.cn", "domain")]

    def _bad_cb(_m: str) -> None:
        raise RuntimeError("gui callback exploded")

    stats = merge.merge_and_rerender(report, eps, str(tmp_path), on_progress=_bad_cb)
    assert (tmp_path / "report.json").exists()
    assert stats["report_paths"]


# ---------------------------------------------------------------------------
# 性能：一次 merge_and_rerender 内 runtime_report.json 只读盘 + 解析一次
# ---------------------------------------------------------------------------


def _write_full_runtime_report(tmp_path) -> str:
    """写出一份含所有运行时事件数组的 runtime_report.json，触发全部 _load_* 消费者。"""
    path = tmp_path / "runtime_report.json"
    payload = {
        "package_name": "com.test.app",
        "source": "runtime",
        "endpoints": [],
        "messages": [{"url": "https://api.example.cn/x", "response_body": None}],
        "crypto_events": [],
        "jsbridge_events": [],
        "sensitive_api_events": [],
        "antidetect_events": [],
        "credential_events": [],
        "sqlcipher_events": [],
        "clipboard_events": [],
        "remote_control_events": [],
    }
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return str(path)


def test_merge_and_rerender_reads_runtime_report_once(tmp_path, monkeypatch) -> None:
    """回归锁定：一次 merge_and_rerender 对同一 runtime_report.json 只读盘 + json 解析一次。

    历史坑：decrypt/traces/credentials/... 各消费者各自 read_text + json.loads，
    同一文件在一次 merge 内被读/解析约 11 次。修复后经进程内缓存去重到 1 次。
    """
    rr_path = _write_full_runtime_report(tmp_path)
    report = _make_report()

    from pathlib import Path

    real_read = merge.read_runtime_input
    read_counts: dict[str, int] = {}

    def _counting_read(path: Path) -> Any:
        key = str(path)
        read_counts[key] = read_counts.get(key, 0) + 1
        return real_read(path)

    monkeypatch.setattr(merge, "read_runtime_input", _counting_read)

    real_loads = json.loads
    loads_count = {"n": 0}

    def _counting_loads(*args: Any, **kwargs: Any) -> Any:
        loads_count["n"] += 1
        return real_loads(*args, **kwargs)

    monkeypatch.setattr(merge.json, "loads", _counting_loads)

    merge.merge_and_rerender(report, [], str(tmp_path))

    # runtime_report.json 只被读盘一次（重渲写出的 report.json 是「写」不是「读」）。
    assert read_counts.get(rr_path, 0) == 1, read_counts
    # 该文件内容也只被 json 解析一次。
    assert loads_count["n"] == 1, loads_count["n"]


def test_merge_none_loads_endpoints_and_shares_verified_payload_with_events(
    tmp_path, monkeypatch,
) -> None:
    import fxapk.core.integrity as integrity

    runtime_path = tmp_path / "runtime_report.json"
    payload = {
        "package_name": "com.test.app",
        "runtime_variant": "original-runtime",
        "endpoints": [
            {
                "value": "capture.example.test",
                "kind": "domain",
                "evidences": [
                    {
                        "source": "runtime",
                        "location": "source/evidence",
                        "scope": "case_evidence",
                    },
                ],
            },
        ],
        "jsbridge_events": [{"event": "register", "iface": "SyntheticBridge"}],
    }
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    runtime_path.write_bytes(raw)
    runtime_hash = _hashlib.sha256(raw).hexdigest()
    sample_hash = "b" * 64
    report = _make_report(meta={
        "capture_apk_identity": {
            "which": "original",
            "original": {"sha256": sample_hash},
        },
        "capture_rounds": [{
            "sample_sha256": sample_hash,
            "runtime_report_sha256": runtime_hash,
        }],
    })

    real_read = merge.read_runtime_input
    reads: list[str] = []

    def _counting_read(path) -> Any:
        reads.append(str(path))
        return real_read(path)

    monkeypatch.setattr(merge, "read_runtime_input", _counting_read)
    monkeypatch.setattr(
        integrity, "sha256_file",
        lambda *_args, **_kwargs: pytest.fail("namespace verification reopened runtime report"),
    )

    merge.merge_and_rerender(
        report,
        None,
        str(tmp_path),
        formats=["json"],
        runtime_report_path=str(runtime_path),
        evidence_namespace=f"capture:{runtime_hash}",
    )

    assert reads == [str(runtime_path)]
    assert report.meta["runtime_report_input"]["artifact_sha256"] == runtime_hash
    endpoint = next(ep for ep in report.endpoints if ep.value == "capture.example.test")
    assert endpoint.evidences[0].location == f"capture:{runtime_hash}::source/evidence"
    assert endpoint.evidences[0].source == "runtime"
    bridge_lead = next(lead for lead in report.leads if lead.value == "JSBridge:SyntheticBridge")
    assert bridge_lead.source_refs[0].provenance["artifact_sha256"] == runtime_hash


def test_runtime_payload_cache_scoped_to_call(tmp_path) -> None:
    """缓存是 per-call 的：merge_and_rerender 外单独调用 loader 不受上一次调用缓存影响。

    改文件内容后再单独调 loader，必须读到新内容（缓存不得跨调用泄漏 / 变陈旧）。
    """
    rr_path = _write_full_runtime_report(tmp_path)
    report = _make_report()
    merge.merge_and_rerender(report, [], str(tmp_path))

    # 改写文件：messages 变为 2 条。缓存若泄漏则仍读到旧的 1 条。
    from pathlib import Path

    payload = json.loads(Path(rr_path).read_text(encoding="utf-8"))
    payload["messages"] = [
        {"url": "https://a.cn/1", "response_body": None},
        {"url": "https://b.cn/2", "response_body": None},
    ]
    Path(rr_path).write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    assert len(merge._load_runtime_messages(rr_path)) == 2


def test_loaders_unchanged_without_active_cache(tmp_path) -> None:
    """无活动缓存（直接调 loader）时行为不变：缺文件 → []，坏 JSON → []（不抛）。"""
    missing = str(tmp_path / "nope.json")
    assert merge._load_runtime_messages(missing) == []
    assert merge._load_events_field(missing, "crypto_events") == []

    bad = tmp_path / "runtime_report.json"
    bad.write_text("{not json", encoding="utf-8")
    assert merge._load_runtime_messages(str(bad)) == []
    assert merge._load_events_field(str(bad), "clipboard_events") == []


def test_load_runtime_endpoints_preserves_evidence_facts_and_review_status(tmp_path) -> None:
    from fxapk.core.admission import evaluate_evidence
    from fxapk.core.observations import occurrence_id

    report_file = tmp_path / "runtime_report.json"
    _write_runtime_report(
        report_file,
        [
            {
                "value": "suspicious.example.test",
                "kind": "domain",
                "evidences": [
                    {
                        "source": "runtime",
                        "location": "source/evidence",
                        "snippet": "synthetic",
                        "observed_at": 1700000000.25,
                        "scope": "case_evidence",
                        "provenance": {"artifact_sha256": "a" * 64, "producer": "synthetic"},
                        "locator": {
                            "json_pointer": "/source/evidence",
                            "coordinate_system": "synthetic",
                        },
                        "structure_status": "malformed",
                        "reference_status": "resolved",
                        "reachability": "unreachable",
                        "suspicions": [{"kind": "synthetic_suspicion"}],
                    },
                    {
                        "source": "runtime",
                        "location": "source/malformed",
                        "provenance": "not-a-mapping",
                        "locator": "not-a-mapping",
                        "structure_status": 7,
                        "reference_status": None,
                        "reachability": False,
                        "suspicions": "not-a-list",
                    },
                ],
            },
        ],
    )

    report = _make_report()
    endpoints = merge.load_runtime_endpoints(str(report_file))
    merge.merge_runtime_endpoints(report, endpoints)
    evidences = report.endpoints[0].evidences

    preserved = next(ev for ev in evidences if ev.location == "source/evidence")
    assert preserved.provenance["artifact_sha256"] == "a" * 64
    assert preserved.locator["json_pointer"] == "/source/evidence"
    assert preserved.structure_status == "malformed"
    assert preserved.reference_status == "resolved"
    assert preserved.reachability == "unreachable"
    assert preserved.suspicions == [{"kind": "synthetic_suspicion"}]
    assert preserved.observed_at == 1700000000.25
    assert occurrence_id(preserved)
    assert evaluate_evidence(preserved, "lead_priority").state == "review"

    malformed = next(ev for ev in evidences if ev.location == "source/malformed")
    assert {item["kind"] for item in malformed.suspicions} >= {
        "malformed_suspicion", "malformed_evidence_fact",
    }


# ---------------------------------------------------------------------------
# stats glue：表驱动透传子统计（行为不变）
# ---------------------------------------------------------------------------


def test_merge_and_rerender_stats_glue_maps_all_substats(tmp_path) -> None:
    """merge_and_rerender 把各子步骤统计（含 key 重映射）透传进 stats，键齐全。"""
    _write_full_runtime_report(tmp_path)
    report = _make_report()
    stats = merge.merge_and_rerender(report, [], str(tmp_path))

    for key in (
        "decrypted",
        "decrypt_failed",
        "plaintext_endpoints",
        "live_recipe",
        "jsbridge_leads",
        "api_confirmed",
        "credential_leads",
        "credential_endpoints",
        "victim_leads",
        "victim_databases",
        "clipboard_leads",
        "rc_leads",
        "rc_gesture_count",
        "secondary_c2",
        "comm_sessions",
    ):
        assert key in stats, key
        assert isinstance(stats[key], int), key


# ---------------------------------------------------------------------------
# GUI-ready：核心模块不含 print / typer / sys.exit
# ---------------------------------------------------------------------------


def test_merge_module_has_no_print_or_typer() -> None:
    """核心模块禁 print / typer / sys.exit / input —— 用 AST 检查真实调用，

    避免误伤 docstring / 注释里对这些禁用项的说明性提及。
    """
    import ast
    from pathlib import Path

    # PB-2e 门面瘦身后，merge.py 的实现分布在同目录 _merge_*.py：一并扫描，防止门面变薄后成为空检查。
    merge_path = Path(merge.__file__)
    sources = [merge_path, *sorted(merge_path.parent.glob("_merge_*.py"))]
    called_names: set[str] = set()
    for node in (n for src in sources for n in ast.walk(ast.parse(src.read_text(encoding="utf-8")))):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                called_names.add(func.id)
            elif isinstance(func, ast.Attribute):
                # 形如 typer.echo / sys.exit：记 "<root>.<attr>"
                if isinstance(func.value, ast.Name):
                    called_names.add(f"{func.value.id}.{func.attr}")

    assert "print" not in called_names
    assert "input" not in called_names
    assert "sys.exit" not in called_names
    assert not any(n.startswith("typer.") for n in called_names)


# ---------------------------------------------------------------------------
# C5b：用静态配方解密运行时信封报文 → 明文端点并入
# ---------------------------------------------------------------------------

_C5B_KEY = "0123456789abcdef0123456789abcdef"
_C5B_TS = 1700000000000


def _c5b_recipe_meta() -> dict[str, Any]:
    return {
        "algo": "AES",
        "mode": "CFB",
        "padding": "Pkcs7",
        "segment_size": 128,
        "key": _C5B_KEY,
        "key_encoding": "utf8",
        "iv_derive": "md5(key+ts)[:16]",
        "iv_value": None,
        "envelope_fields": ["data", "timestamp"],
        "payload_encoding": "base64",
        "source": "assets/.../app-service.js",
    }


def _c5b_encrypt(plaintext: str) -> str:
    """用 C5b 配方加密明文，返回信封 data（base64）。"""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

    try:
        from cryptography.hazmat.decrepit.ciphers.modes import CFB
    except ImportError:
        from cryptography.hazmat.primitives.ciphers.modes import CFB

    kb = _C5B_KEY.encode("utf-8")
    iv = _hashlib.md5(kb + str(_C5B_TS).encode()).hexdigest()[:16].encode("utf-8")
    pb = plaintext.encode("utf-8")
    pad = 16 - (len(pb) % 16)
    padded = pb + bytes([pad]) * pad
    with _warnings.catch_warnings():
        _warnings.simplefilter("ignore")
        enc = Cipher(algorithms.AES(kb), CFB(iv)).encryptor()
        ct = enc.update(padded) + enc.finalize()
    return _b64.b64encode(ct).decode("ascii")


def _write_runtime_report_with_messages(tmp_path, messages: list[dict[str, Any]]) -> str:
    path = tmp_path / "runtime_report.json"
    payload = {
        "package_name": "com.test.app",
        "source": "runtime",
        "capture_complete": True,
        "endpoint_total": 0,
        "endpoints": [],
        "messages": messages,
    }
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return str(path)


_C5B_PLAINTEXT = json.dumps(
    {
        "webName": "示例证券",
        "register": "/api/register",
        "login": "/api/login",
        "webConfig": "https://gw.synthetic-c2a.vip/config",
        "inviteCode": "ABC123",
    },
    ensure_ascii=False,
)


def test_decrypt_runtime_messages_extracts_plaintext_endpoints(tmp_path) -> None:
    """合成 runtime_report.json（含信封）+ report.meta 配方 → 明文端点以
    source=runtime-decrypted 并入 report.endpoints，并产新 lead。"""
    data = _c5b_encrypt(_C5B_PLAINTEXT)
    env = json.dumps({"data": data, "timestamp": _C5B_TS})
    rr_path = _write_runtime_report_with_messages(
        tmp_path, [{"url": "https://api.synthetic-c2a.vip/post", "response_body": env}]
    )
    report = _make_report(meta={"crypto_recipe": _c5b_recipe_meta()})

    stats = merge.decrypt_runtime_messages(report, rr_path)

    assert stats["decrypted"] == 1
    assert stats["failed"] == 0
    assert stats["plaintext_endpoints"] >= 1
    assert report.meta["runtime_decrypted"] is True

    # 明文里的 webConfig URL 与其 host 应作为端点并入，证据来源 runtime-decrypted。
    values = {ep.value for ep in report.endpoints}
    assert "https://gw.synthetic-c2a.vip/config" in values
    assert "/api/register" in values or "/api/login" in values
    decrypted_eps = [
        ep
        for ep in report.endpoints
        if any(ev.source == "runtime-decrypted" for ev in ep.evidences)
    ]
    assert decrypted_eps
    # 解密引入的 domain 应产线索。
    domain_leads = [l for l in report.leads if l.category == LeadCategory.DOMAIN]
    assert any("synthetic-c2a.vip" in l.value for l in domain_leads)


def test_decrypt_runtime_messages_no_recipe_skips(tmp_path) -> None:
    """report.meta 无 crypto_recipe → 不解密、保留密文、不崩、统计 decrypted=0。"""
    data = _c5b_encrypt(_C5B_PLAINTEXT)
    env = json.dumps({"data": data, "timestamp": _C5B_TS})
    rr_path = _write_runtime_report_with_messages(tmp_path, [{"response_body": env}])
    report = _make_report()  # 无配方

    stats = merge.decrypt_runtime_messages(report, rr_path)

    assert stats["decrypted"] == 0
    assert stats["plaintext_endpoints"] == 0
    assert "runtime_decrypted" not in report.meta
    assert report.endpoints == []


def test_decrypt_runtime_messages_bad_envelope_preserved(tmp_path, caplog) -> None:
    """坏信封（坏 base64） → warning + 不并入明文端点，不崩。"""
    env = json.dumps({"data": "!!!not base64!!!", "timestamp": _C5B_TS})
    rr_path = _write_runtime_report_with_messages(tmp_path, [{"response_body": env}])
    report = _make_report(meta={"crypto_recipe": _c5b_recipe_meta()})

    import logging

    with caplog.at_level(logging.WARNING):
        stats = merge.decrypt_runtime_messages(report, rr_path)

    assert stats["decrypted"] == 0
    assert stats["failed"] == 1
    assert report.endpoints == []  # 未并入明文端点
    assert caplog.records


def test_decrypt_runtime_messages_non_envelope_ignored(tmp_path) -> None:
    """报文体非信封（无 data/timestamp） → 不解密、不报失败。"""
    rr_path = _write_runtime_report_with_messages(
        tmp_path, [{"response_body": json.dumps({"foo": "bar"})}]
    )
    report = _make_report(meta={"crypto_recipe": _c5b_recipe_meta()})
    stats = merge.decrypt_runtime_messages(report, rr_path)
    assert stats["decrypted"] == 0
    assert stats["failed"] == 0


def test_decrypt_runtime_messages_deep_json_does_not_abort_merge(tmp_path) -> None:
    """★深嵌套 JSON 回归（sfind-3f138d1e 残留）：服务端可下发数千层嵌套明文，
    json.loads 的 RecursionError 不得让整个解密合并阶段被跳过——统计须照常写入，
    原文里的 URL 仍按降级路径抽取。"""
    deep = '{"u":"https://deep.synthetic-c2a.test/x","nest":' + '{"a":' * 3000 + "1" + "}" * 3000 + "}"
    data = _c5b_encrypt(deep)
    env = json.dumps({"data": data, "timestamp": _C5B_TS})
    rr_path = _write_runtime_report_with_messages(
        tmp_path, [{"url": "https://api.synthetic-c2a.test/post", "response_body": env}]
    )
    report = _make_report(meta={"crypto_recipe": _c5b_recipe_meta()})

    stats = merge.decrypt_runtime_messages(report, rr_path)

    assert stats["decrypted"] == 1
    assert stats["failed"] == 0
    assert report.meta.get("runtime_decrypted") is True
    values = {ep.value for ep in report.endpoints}
    assert "https://deep.synthetic-c2a.test/x" in values


def test_decrypt_runtime_messages_deep_json_envelope_does_not_abort(tmp_path) -> None:
    """★信封解析逃逸路径回归（kiro 二轮复核）：响应体是数千层嵌套 JSON 时
    ``_parse_envelope`` 的 json.loads RecursionError 不得冒泡炸掉整个解密合并
    阶段——按"非信封"跳过，统计照常写入。"""
    deep_body = "[" * 3000 + "]" * 3000  # 合法 JSON 但远超递归上限
    rr_path = _write_runtime_report_with_messages(
        tmp_path, [{"url": "https://api.synthetic-c2a.test/post", "response_body": deep_body}]
    )
    report = _make_report(meta={"crypto_recipe": _c5b_recipe_meta()})

    stats = merge.decrypt_runtime_messages(report, rr_path)

    assert stats["decrypted"] == 0
    assert stats["failed"] == 0
    assert report.endpoints == []


def test_walk_json_strings_is_iterative_and_depth_bounded() -> None:
    """★_walk_json_strings 显式栈 + 深度上限：5000 层嵌套用递归版必 RecursionError，
    迭代版不炸；超出 _WALK_JSON_STRINGS_MAX_DEPTH 的分支跳过并置 truncated。"""
    obj: dict[str, Any] = {"shallow_url": "https://ok.example/x"}
    node = obj
    for _ in range(5000):
        node["n"] = {}
        node = node["n"]
    node["deep_leaf"] = "deep-value"  # ~5002 层深，超出深度上限应被跳过

    pairs, truncated = merge._walk_json_strings(obj)
    keys = {k for k, _ in pairs}
    assert "shallow_url" in keys
    assert "deep_leaf" not in keys
    assert truncated is True

    # 未截断的正常结构：truncated=False，产出与递归版一致的 DFS (key, value) 序列。
    pairs2, truncated2 = merge._walk_json_strings({"a": {"b": ["x", {"c": "y"}]}, "d": "z"})
    assert truncated2 is False
    assert pairs2 == [("b", "x"), ("c", "y"), ("d", "z")]


def test_decrypt_runtime_messages_missing_crypto_lib(tmp_path, monkeypatch) -> None:
    """缺 cryptography → 不解密、warning、静态报告不受损（保留密文，不崩）。"""
    from fxapk.core import appcrypto

    monkeypatch.setattr(appcrypto, "_HAS_CRYPTO", False)
    data = "anybase64=="
    env = json.dumps({"data": data, "timestamp": _C5B_TS})
    rr_path = _write_runtime_report_with_messages(tmp_path, [{"response_body": env}])
    report = _make_report(meta={"crypto_recipe": _c5b_recipe_meta()})

    stats = merge.decrypt_runtime_messages(report, rr_path)
    assert stats["decrypted"] == 0
    assert stats["failed"] == 1
    assert report.endpoints == []


def test_merge_and_rerender_runs_decryption(tmp_path) -> None:
    """merge_and_rerender 端到端：信封 messages + 配方 → 解密统计进 stats、明文端点入报告。"""
    data = _c5b_encrypt(_C5B_PLAINTEXT)
    env = json.dumps({"data": data, "timestamp": _C5B_TS})
    _write_runtime_report_with_messages(
        tmp_path, [{"url": "https://api.synthetic-c2a.vip/post", "response_body": env}]
    )
    report = _make_report(meta={"crypto_recipe": _c5b_recipe_meta()})

    stats = merge.merge_and_rerender(report, [], str(tmp_path))

    assert stats["decrypted"] == 1
    assert stats["plaintext_endpoints"] >= 1
    values = {ep.value for ep in report.endpoints}
    assert "https://gw.synthetic-c2a.vip/config" in values
    assert (tmp_path / "report.json").exists()


def test_merge_and_rerender_no_runtime_report_no_decrypt(tmp_path) -> None:
    """无 runtime_report.json → 解密零统计、不崩、正常重渲。"""
    report = _make_report(meta={"crypto_recipe": _c5b_recipe_meta()})
    stats = merge.merge_and_rerender(report, [], str(tmp_path))
    assert stats["decrypted"] == 0
    assert (tmp_path / "report.json").exists()


# ---------------------------------------------------------------------------
# P0：运行时密钥 hook —— 实测配方优先 + 冒充品牌线索
# ---------------------------------------------------------------------------

# JS getEncoded() 回传的 key bytes 的 hex（真样本 key 是 ASCII 串当 UTF-8 key）。
_C5B_KEY_HEX = _C5B_KEY.encode("utf-8").hex()


def _write_rr(
    tmp_path,
    messages: list[dict[str, Any]] | None = None,
    crypto_events: list[dict[str, Any]] | None = None,
) -> str:
    """写出含 messages + crypto_events 的 runtime_report.json（P0 形态）。"""
    path = tmp_path / "runtime_report.json"
    payload = {
        "package_name": "com.test.app",
        "source": "runtime",
        "capture_complete": True,
        "endpoint_total": 0,
        "endpoints": [],
        "messages": list(messages or []),
        "crypto_events": list(crypto_events or []),
    }
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return str(path)


def test_decrypt_uses_runtime_recipe_over_static(tmp_path) -> None:
    """活体实测 key 反哺：静态配方填错 key，运行时 hook 抓到真 key → 仍解出明文。"""
    data = _c5b_encrypt(_C5B_PLAINTEXT)  # 用真 key 加密
    env = json.dumps({"data": data, "timestamp": _C5B_TS})
    # 运行时事件带真 key（无 iv → 不设 fixed，iv 仍交静态 md5(key+ts) 推导）。
    crypto_events = [
        {
            "src": "cipher",
            "event": "init",
            "transformation": "AES/CFB/PKCS5Padding",
            "key_hex": _C5B_KEY_HEX,
            "iv_hex": None,
        }
    ]
    rr_path = _write_rr(
        tmp_path,
        messages=[{"url": "https://api.synthetic-c2a.vip/post", "response_body": env}],
        crypto_events=crypto_events,
    )
    # 静态配方故意填错 key（单用它会解密失败）。
    wrong_meta = _c5b_recipe_meta()
    wrong_meta["key"] = "0" * 32
    report = _make_report(meta={"crypto_recipe": wrong_meta})

    stats = merge.decrypt_runtime_messages(report, rr_path)

    assert stats["live_recipe"] == 1
    assert stats["decrypted"] == 1  # 用实测真 key 解出
    assert report.meta["runtime_crypto_recipe"]["key"] == _C5B_KEY
    assert report.meta["runtime_crypto_event_count"] == 1
    values = {ep.value for ep in report.endpoints}
    assert "https://gw.synthetic-c2a.vip/config" in values


def test_decrypt_static_only_wrong_key_fails_without_events(tmp_path) -> None:
    """对照组：同样的错 key 静态配方、但无运行时事件 → 解密失败（证明上一个用例靠的是实测 key）。"""
    data = _c5b_encrypt(_C5B_PLAINTEXT)
    env = json.dumps({"data": data, "timestamp": _C5B_TS})
    rr_path = _write_rr(tmp_path, messages=[{"response_body": env}], crypto_events=[])
    wrong_meta = _c5b_recipe_meta()
    wrong_meta["key"] = "0" * 32
    report = _make_report(meta={"crypto_recipe": wrong_meta})

    stats = merge.decrypt_runtime_messages(report, rr_path)
    assert stats["live_recipe"] == 0
    assert stats["decrypted"] == 0
    assert stats["failed"] == 1


def test_decrypt_falls_back_to_static_when_no_events(tmp_path) -> None:
    """无 crypto_events → 沿用静态配方解密（锁定无回归），live_recipe=0、无 runtime_crypto_recipe。"""
    data = _c5b_encrypt(_C5B_PLAINTEXT)
    env = json.dumps({"data": data, "timestamp": _C5B_TS})
    rr_path = _write_rr(tmp_path, messages=[{"response_body": env}], crypto_events=[])
    report = _make_report(meta={"crypto_recipe": _c5b_recipe_meta()})  # 正确静态 key

    stats = merge.decrypt_runtime_messages(report, rr_path)
    assert stats["live_recipe"] == 0
    assert stats["decrypted"] == 1
    assert "runtime_crypto_recipe" not in report.meta


def test_decrypt_runtime_brand_hints_recorded(tmp_path) -> None:
    """运行时明文捕获的冒充对象（webName）写进 report.meta['runtime_brand_hints']。"""
    plain = json.dumps({"webName": "示例证券"}, ensure_ascii=False).encode("utf-8")
    crypto_events = [
        {
            "src": "cipher",
            "event": "doFinal",
            "opmode": 2,
            "plaintext_b64": _b64.b64encode(plain).decode("ascii"),
        }
    ]
    rr_path = _write_rr(tmp_path, crypto_events=crypto_events)
    report = _make_report()  # 无静态配方、无 messages

    merge.decrypt_runtime_messages(report, rr_path)
    assert report.meta.get("runtime_brand_hints") == ["示例证券"]


def test_merge_recipe_meta_overlays_live_over_static() -> None:
    static = {"algo": "AES", "mode": "CFB", "key": "static", "iv_derive": "md5(key+ts)[:16]"}
    live = {"key": "live", "key_encoding": "utf8"}  # 只覆盖 key
    merged = merge._merge_recipe_meta(static, live)
    assert merged is not None
    assert merged["key"] == "live"  # 实测覆盖
    assert merged["iv_derive"] == "md5(key+ts)[:16]"  # 静态保留
    assert merged["mode"] == "CFB"


def test_merge_recipe_meta_none_when_both_empty() -> None:
    assert merge._merge_recipe_meta(None, None) is None
    assert merge._merge_recipe_meta({}, None) is None


def test_load_crypto_events_missing_or_bad(tmp_path) -> None:
    # 缺文件
    assert merge._load_crypto_events(str(tmp_path / "nope.json")) == []
    # 旧版报告无 crypto_events 字段
    p = tmp_path / "runtime_report.json"
    p.write_text(json.dumps({"endpoints": []}), encoding="utf-8")
    assert merge._load_crypto_events(str(p)) == []


# ---------------------------------------------------------------------------
# P1：运行时追踪并回（merge_runtime_traces）
# ---------------------------------------------------------------------------


def _write_rr_traces(tmp_path, jsbridge=None, sensitive=None, antidetect=None) -> str:
    path = tmp_path / "runtime_report.json"
    path.write_text(
        json.dumps(
            {
                "package_name": "com.test.app",
                "source": "runtime",
                "endpoints": [],
                "messages": [],
                "crypto_events": [],
                "jsbridge_events": list(jsbridge or []),
                "sensitive_api_events": list(sensitive or []),
                "antidetect_events": list(antidetect or []),
            }
        ),
        encoding="utf-8",
    )
    return str(path)


def test_merge_runtime_traces_anti_analysis_finding(tmp_path) -> None:
    """反检测探测 → 反分析行为 Finding（root/frida → HIGH）+ meta 画像。"""
    rr = _write_rr_traces(
        tmp_path,
        antidetect=[
            {"kind": "root", "probe": "File.exists: /system/bin/su"},
            {"kind": "emulator", "probe": "Build fields spoofed"},
            {"kind": "frida", "probe": "File.exists: frida-server"},
        ],
    )
    report = _make_report()
    stats = merge.merge_runtime_traces(report, rr)

    assert stats["antidetect_probes"] == 3
    from fxapk.core.models import Severity

    aa = [f for f in report.findings if f.category == "anti_analysis"]
    assert len(aa) == 1
    assert aa[0].severity == Severity.HIGH  # 含 root/frida
    assert aa[0].analyzer == "runtime-merge"  # 运行时合入的 finding 显式归属，非空串
    assert aa[0].kind == "observation"  # 运行时实测行为 = 直接观测，非规则推导
    assert report.meta["runtime_antidetect"] == {"root": 1, "emulator": 1, "frida": 1}
    assert report.meta["runtime_traced"] is True


def test_merge_runtime_traces_emulator_only_is_medium(tmp_path) -> None:
    rr = _write_rr_traces(tmp_path, antidetect=[{"kind": "emulator", "probe": "qemu"}])
    report = _make_report()
    merge.merge_runtime_traces(report, rr)
    from fxapk.core.models import Severity

    aa = next(f for f in report.findings if f.category == "anti_analysis")
    assert aa.severity == Severity.MEDIUM  # 仅模拟器检测


def test_merge_runtime_traces_adds_jsbridge_leads(tmp_path) -> None:
    rr = _write_rr_traces(
        tmp_path,
        jsbridge=[
            {"event": "register", "iface": "AndroidNative", "methods": "pay,getDeviceInfo"},
            {"event": "call", "iface": "AndroidNative", "method": "pay"},
        ],
    )
    report = _make_report()
    stats = merge.merge_runtime_traces(report, rr)

    assert stats["jsbridge_leads"] >= 1
    jsbridge_leads = [l for l in report.leads if l.value.startswith("JSBridge:")]
    assert any(l.value == "JSBridge:AndroidNative" for l in jsbridge_leads)
    lead = next(l for l in jsbridge_leads if l.value == "JSBridge:AndroidNative")
    assert lead.is_runtime_seen is True  # source=runtime
    assert report.meta["runtime_jsbridge"]
    assert report.meta["runtime_traced"] is True


def test_merge_runtime_traces_confirms_sensitive_api_finding(tmp_path) -> None:
    from fxapk.core.models import Finding, Severity

    rr = _write_rr_traces(
        tmp_path, sensitive=[{"api": "TelephonyManager.getDeviceId"}]
    )
    static_finding = Finding(
        id="SAPI-IMEI",
        title="读取 IMEI / 设备序列号 (getDeviceId/getImei)",
        severity=Severity.HIGH,
        category="sensitive_api",
        description="代码调用 getDeviceId 读取 IMEI",
    )
    report = _make_report()
    report.findings.append(static_finding)

    stats = merge.merge_runtime_traces(report, rr)
    assert stats["api_confirmed"] == 1
    # 静态 Finding 被追加 runtime 证据（活体确认）
    assert any(ev.source == "runtime" for ev in static_finding.evidences)
    assert report.meta["runtime_sensitive_apis"] == ["TelephonyManager.getDeviceId"]


def test_merge_runtime_traces_existing_jsbridge_lead_gets_runtime_evidence(tmp_path) -> None:
    """静态桥接框架 Lead 已存在 → 运行时同名只追加证据、不重复产 Lead。"""
    rr = _write_rr_traces(tmp_path, jsbridge=[{"event": "register", "iface": "com.tencent.smtt"}])
    report = _make_report(
        leads=[
            Lead(category=LeadCategory.CONFIG_KEY, value="JSBridge:com.tencent.smtt", confidence=Confidence.HIGH)
        ]
    )
    before = len(report.leads)
    merge.merge_runtime_traces(report, rr)
    assert len(report.leads) == before  # 未新增重复 Lead
    lead = report.leads[0]
    assert lead.is_runtime_seen is True  # 追加了 runtime 证据


def test_merge_runtime_traces_no_events_noop(tmp_path) -> None:
    rr = _write_rr_traces(tmp_path)  # 空
    report = _make_report()
    stats = merge.merge_runtime_traces(report, rr)
    assert stats == {"jsbridge_leads": 0, "api_confirmed": 0, "antidetect_probes": 0}
    assert "runtime_traced" not in report.meta


def test_merge_runtime_traces_missing_fields_backward_compat(tmp_path) -> None:
    """旧版 runtime_report.json 无 jsbridge/sensitive/antidetect 字段 → 不崩、零统计。"""
    p = tmp_path / "runtime_report.json"
    p.write_text(json.dumps({"endpoints": [], "messages": []}), encoding="utf-8")
    report = _make_report()
    stats = merge.merge_runtime_traces(report, str(p))
    assert stats == {"jsbridge_leads": 0, "api_confirmed": 0, "antidetect_probes": 0}


def test_merge_recipe_meta_varying_live_iv_preserves_static_fixed_iv() -> None:
    """不变量 #7：实测 varying-iv（live 无 iv 键）绝不覆盖静态 fixed iv_value。"""
    static = {
        "algo": "AES",
        "mode": "CFB",
        "key": "wrong",
        "iv_derive": "fixed",
        "iv_value": "1234567890abcdef",
    }
    live = {"key": "realkey", "key_encoding": "utf8"}  # varying iv → 无 iv 键
    merged = merge._merge_recipe_meta(static, live)
    assert merged is not None
    assert merged["key"] == "realkey"  # 实测 key 覆盖
    assert merged["iv_derive"] == "fixed"  # 静态 fixed 存活
    assert merged["iv_value"] == "1234567890abcdef"  # iv_value 不被清掉


def _c5b_encrypt_fixed_iv(plaintext: str, key: str, iv_ascii: str) -> str:
    """用固定 iv（非 md5(key+ts)）加密，返回信封 data（base64）。"""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

    try:
        from cryptography.hazmat.decrepit.ciphers.modes import CFB
    except ImportError:
        from cryptography.hazmat.primitives.ciphers.modes import CFB

    kb = key.encode("utf-8")
    iv = iv_ascii.encode("utf-8")
    pb = plaintext.encode("utf-8")
    pad = 16 - (len(pb) % 16)
    padded = pb + bytes([pad]) * pad
    with _warnings.catch_warnings():
        _warnings.simplefilter("ignore")
        enc = Cipher(algorithms.AES(kb), CFB(iv)).encryptor()
        ct = enc.update(padded) + enc.finalize()
    return _b64.b64encode(ct).decode("ascii")


def test_decrypt_uses_runtime_fixed_iv(tmp_path) -> None:
    """不变量 #7 正路：实测 iv 恒定 → fixed，用该恒定 iv（非 md5）解出信封。"""
    iv_ascii = "abcdefghijklmnop"  # 16B 可见 ASCII
    iv_hex = iv_ascii.encode("utf-8").hex()
    data = _c5b_encrypt_fixed_iv(_C5B_PLAINTEXT, _C5B_KEY, iv_ascii)
    env = json.dumps({"data": data, "timestamp": _C5B_TS})
    crypto_events = [
        {"src": "cipher", "event": "init", "transformation": "AES/CFB/PKCS5Padding",
         "key_hex": _C5B_KEY_HEX, "iv_hex": iv_hex},
        {"src": "cipher", "event": "init", "transformation": "AES/CFB/PKCS5Padding",
         "key_hex": _C5B_KEY_HEX, "iv_hex": iv_hex},  # 同一 iv 恒定
    ]
    rr_path = _write_rr(
        tmp_path,
        messages=[{"url": "https://api.synthetic-c2a.vip/post", "response_body": env}],
        crypto_events=crypto_events,
    )
    report = _make_report()  # 无静态配方，全靠实测

    stats = merge.decrypt_runtime_messages(report, rr_path)

    assert stats["live_recipe"] == 1
    assert stats["decrypted"] == 1
    assert report.meta["runtime_crypto_recipe"]["iv_derive"] == "fixed"
    assert report.meta["runtime_crypto_recipe"]["iv_value"] == iv_ascii
    values = {ep.value for ep in report.endpoints}
    assert "https://gw.synthetic-c2a.vip/config" in values


def test_decrypt_falls_back_to_static_when_live_recipe_fails(tmp_path) -> None:
    """fix A：实测拿到二进制 key（hex，与静态 md5(key+ts) 口径不兼容）解不出 → 回退纯静态成功。"""
    data = _c5b_encrypt(_C5B_PLAINTEXT)  # 用真 utf8 key（静态）加密
    env = json.dumps({"data": data, "timestamp": _C5B_TS})
    # 实测抓到一个二进制 key（hex 编码）——单用它 + 静态 md5 推导会解错。
    crypto_events = [
        {"src": "cipher", "event": "init", "transformation": "AES/CFB/PKCS5Padding",
         "key_hex": "aa" * 16, "iv_hex": None},
    ]
    rr_path = _write_rr(
        tmp_path,
        messages=[{"url": "https://api.synthetic-c2a.vip/post", "response_body": env}],
        crypto_events=crypto_events,
    )
    report = _make_report(meta={"crypto_recipe": _c5b_recipe_meta()})  # 正确静态 key

    stats = merge.decrypt_runtime_messages(report, rr_path)

    assert stats["live_recipe"] == 1  # 实测配方存在并被优先尝试
    assert stats["decrypted"] == 1  # 但靠回退纯静态配方解出（不回归）
    assert stats["failed"] == 0
    values = {ep.value for ep in report.endpoints}
    assert "https://gw.synthetic-c2a.vip/config" in values


def test_decrypt_runtime_brand_hints_only_when_match(tmp_path) -> None:
    """无品牌词 → 不写 runtime_brand_hints；且无 key 事件 → 不写 runtime_crypto_recipe。"""
    plain = json.dumps({"foo": "bar", "n": 1}, ensure_ascii=False).encode("utf-8")
    crypto_events = [
        {"src": "cipher", "event": "doFinal", "opmode": 2,
         "plaintext_b64": _b64.b64encode(plain).decode("ascii")}
    ]
    rr_path = _write_rr(tmp_path, crypto_events=crypto_events)
    report = _make_report()
    merge.decrypt_runtime_messages(report, rr_path)
    assert "runtime_brand_hints" not in report.meta
    assert "runtime_crypto_recipe" not in report.meta  # 无 key 事件 → 无实测配方


# ======================================================================
# 子步骤失败态不塌缩成 0（路线 E3）
# ======================================================================


def test_merge_substep_exception_reports_error_not_zero(tmp_path, monkeypatch) -> None:
    """★「样本没有凭据」与「凭据解析器崩了」不得都是 count=0。

    此前编排层 `stats[dest] = sub.get(src, 0)`：某个子步骤崩掉时，各 step 函数自身
    「绝不抛」的契约会让它返回空统计，与「跑完了确实没结果」完全同形。而两者的正确处置
    相反——前者结案、后者重跑。

    突变：把编排层的 try/except 去掉（或不写 step_status）→ 无从分辨 → 本测试红。
    """
    runtime_report = tmp_path / "runtime_report.json"
    _write_runtime_report(runtime_report, [])
    report = _make_report()

    # 让第一条子步骤抛异常（模拟解析器崩溃，而非"跑完没结果"）
    victim = merge._RUNTIME_MERGE_STEPS[0]
    boom_name = getattr(victim.func, "__name__", "")
    assert boom_name, "前置：子步骤函数应有 __name__ 供账本记名"

    def _boom(*_a, **_k):
        raise RuntimeError("合成的解析器崩溃")

    monkeypatch.setattr(merge, "_RUNTIME_MERGE_STEPS",
                        (victim._replace(func=_boom),) + merge._RUNTIME_MERGE_STEPS[1:])

    merge.merge_and_rerender(
        report, [], str(tmp_path), formats=["json"], runtime_report_path=str(runtime_report)
    )

    steps = report.meta.get("runtime_merge_steps")
    assert isinstance(steps, dict), "子步骤结局没进 meta，下游无从分辨崩溃与空结果"
    entry = steps.get("_boom") or steps.get(boom_name)
    assert entry, f"崩掉的子步骤没被记名（现有：{sorted(steps)}）"
    assert entry["status"] == "error", "解析器崩溃被记成了正常完成"
    assert entry["error_type"] == "RuntimeError", "错误类型没留下，排查时无从下手"

    # 其余步骤照常跑完（一步崩不阻断全局），且它们标 ok 而非 error。
    others = [v for k, v in steps.items() if k not in ("_boom", boom_name)]
    assert others and all(v["status"] == "ok" for v in others), "一步崩掉不该污染其余步骤的结局"


def test_merge_refresh_preserves_confirmed_visibility_gap_after_metadata_trim(
    tmp_path,
) -> None:
    """运行时合并重算不能把旧报告已确认的 DEX 盲区抹成 complete。"""
    snapshot = visibility.assess({"meta": {"is_hardened": True, "packed": "某壳"}})
    report = _make_report(
        meta={
            # 模拟工具体外裁剪：只留下派生快照和运行时合并所需的质量信号。
            "visibility": snapshot,
            "capture_quality": {"dynamic_status": "partial"},
        }
    )
    runtime_report = tmp_path / "runtime_report.json"
    _write_runtime_report(runtime_report, [])

    merge.merge_and_rerender(
        report,
        [],
        str(tmp_path),
        formats=["json"],
        runtime_report_path=str(runtime_report),
    )

    current = report.meta["visibility"]
    assert current["sources"]["dex"]["visibility"] == visibility.VIS_STUB_ONLY
    assert "static_endpoint_exhaustive" in current["blocked_claims"]
    assert any("沿用先前快照" in w for w in current["sources"]["dex"]["why"])


def test_merge_runtime_databases_distinguishes_plain_sqlite_from_sqlcipher(tmp_path) -> None:  # noqa: ANN001
    """平台明文 SQLiteDatabase：已回拉则抠值；未回拉产“明文库未回拉”而非 SQLCipher 加密库线索。"""
    from tests.test_victim_db import _build_plain_db, _dump_db, _make_report, _write_runtime_report

    plain_where = "android.database.sqlite.SQLiteDatabase.openDatabase"
    pulled = _dump_db(tmp_path) / "chat.db"
    _build_plain_db(pulled)
    rr = _write_runtime_report(
        tmp_path,
        sqlcipher_events=[
            {"event": "key_only", "db_path": "/data/data/com.test.app/databases/chat.db",
             "plain_path": None, "where": plain_where},
            {"event": "key_only", "db_path": "/data/data/com.test.app/databases/cache.db",
             "plain_path": None, "where": plain_where},
            {"event": "key_only", "db_path": "/data/data/com.test.app/databases/secure.db",
             "plain_path": None, "key": "s3c\u20263456",
             "where": "net.sqlcipher.database.SQLiteDatabase.openOrCreateDatabase"},
        ],
    )
    rep = _make_report()
    merge.merge_runtime_databases(rep, rr)
    values = [lead.value for lead in rep.leads if lead.category == LeadCategory.VICTIM_DATA]
    assert any(v.startswith("DB:chat.db/") for v in values)
    assert "DB(\u660e\u6587\u5e93\u672a\u56de\u62c9):cache.db" in values
    assert "DB(\u52a0\u5bc6\u672a\u5bfc\u51fa):cache.db" not in values
    assert "DB(\u52a0\u5bc6\u672a\u5bfc\u51fa):chat.db" not in values
    assert "DB(\u52a0\u5bc6\u672a\u5bfc\u51fa):secure.db" in values


def test_merge_plain_sqlite_fallback_only_for_primary_user_storage(tmp_path) -> None:  # noqa: ANN001
    """工作资料/设备加密存储的同名库不得回退误读主用户副本，降级为明文库未回拉。"""
    from tests.test_victim_db import _build_plain_db, _dump_db, _make_report, _write_runtime_report

    _build_plain_db(_dump_db(tmp_path) / "chat.db")
    plain_where = "android.database.sqlite.SQLiteDatabase.openDatabase"
    rr = _write_runtime_report(
        tmp_path,
        sqlcipher_events=[
            {"event": "key_only", "db_path": "/data/user/10/com.test.app/databases/chat.db",
             "plain_path": None, "where": plain_where},
        ],
    )
    rep = _make_report()
    merge.merge_runtime_databases(rep, rr)
    values = [lead.value for lead in rep.leads if lead.category == LeadCategory.VICTIM_DATA]
    assert values == ["DB(\u660e\u6587\u5e93\u672a\u56de\u62c9):chat.db"]

    # 反向撞名：主用户普通存储 de0_chat.db 未绑定时，不得裸名误读 DE 存储回拉的 de0_chat.db。
    _build_plain_db(_dump_db(tmp_path) / "de0_chat.db")
    rr2 = _write_runtime_report(
        tmp_path,
        sqlcipher_events=[
            {"event": "key_only", "db_path": "/data/data/com.test.app/databases/de0_chat.db",
             "plain_path": None, "where": plain_where},
        ],
    )
    rep2 = _make_report()
    merge.merge_runtime_databases(rep2, rr2)
    values2 = [lead.value for lead in rep2.leads if lead.category == LeadCategory.VICTIM_DATA]
    assert values2 == ["DB(\u660e\u6587\u5e93\u672a\u56de\u62c9):de0_chat.db"]


def test_merge_plain_sqlite_respects_capture_unbound_conclusion(tmp_path) -> None:  # noqa: ANN001
    """capture 已判定未绑定（plain_bound=False）时，预置的同名无关文件不得被裸名回退采信。"""
    from tests.test_victim_db import _build_plain_db, _dump_db, _make_report, _write_runtime_report

    _build_plain_db(_dump_db(tmp_path) / "chat.db")
    plain_where = "android.database.sqlite.SQLiteDatabase.openDatabase"
    event = {"event": "key_only", "db_path": "/data/data/com.test.app/databases/chat.db",
             "plain_path": None, "where": plain_where}
    rr = _write_runtime_report(tmp_path, sqlcipher_events=[{**event, "plain_bound": False}])
    rep = _make_report()
    merge.merge_runtime_databases(rep, rr)
    values = [lead.value for lead in rep.leads if lead.category == LeadCategory.VICTIM_DATA]
    assert values == ["DB(\u660e\u6587\u5e93\u672a\u56de\u62c9):chat.db"]

    # plain_bound=False 但设备侧 plain_path 指向本 run dump_db/chat.db：仍不得采信。
    rr_forged = _write_runtime_report(tmp_path, sqlcipher_events=[
        {**event, "plain_bound": False, "plain_path": str(_dump_db(tmp_path) / "chat.db")}])
    rep_forged = _make_report()
    merge.merge_runtime_databases(rep_forged, rr_forged)
    forged = [lead.value for lead in rep_forged.leads if lead.category == LeadCategory.VICTIM_DATA]
    assert forged == ["DB(\u660e\u6587\u5e93\u672a\u56de\u62c9):chat.db"]

    # plain_bound=True 且 plain_path 为本 run 绑定副本：正常只读抠值。
    rr_bound = _write_runtime_report(tmp_path, sqlcipher_events=[
        {**event, "plain_bound": True, "plain_path": str(_dump_db(tmp_path) / "chat.db")}])
    rep_bound = _make_report()
    merge.merge_runtime_databases(rep_bound, rr_bound)
    bound = [lead.value for lead in rep_bound.leads if lead.category == LeadCategory.VICTIM_DATA]
    assert any(v.startswith("DB:chat.db/") for v in bound)

    # 无 plain_bound 字段的旧版报告仍保留主用户裸名回退。
    rr_legacy = _write_runtime_report(tmp_path, sqlcipher_events=[event])
    rep_legacy = _make_report()
    merge.merge_runtime_databases(rep_legacy, rr_legacy)
    legacy = [lead.value for lead in rep_legacy.leads if lead.category == LeadCategory.VICTIM_DATA]
    assert any(v.startswith("DB:chat.db/") for v in legacy)

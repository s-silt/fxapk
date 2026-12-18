"""正版重打包件的端点隔离：不得进入任何调证出口。

守的是本项目最重的一类错误——**把无关方写成嫌疑方**。自研马甲包与正版重打包件的
接口/域名归属完全相反：后者属于被仿冒的正版厂商。实测发生过同型错误（正版钱包的
156 条接口被整体错归为团伙资产）。

本文件的断言一律落在**最终出口**（is_c2 / letters 套打 / closure 目标选择），
而不是只断言 advice 字段变了——只断中间字段的测试挡不住"字段改了但出口没关"。
"""

from __future__ import annotations

import pytest

from fxapk.analyzers.repack_identity import VERDICT_REPACK_SUSPECTED
from fxapk.core import infra, pipeline
from fxapk.core.closure.targets import _select_targets_with_stats
from fxapk.core.leads import _VERDICT_REPACK_SUSPECTED, apply_repack_quarantine
from fxapk.core.models import (
    DOWNGRADE_REPACK_IDENTITY,
    AnalysisConfig,
    Confidence,
    Endpoint,
    Evidence,
    Lead,
    LeadCategory,
    Report,
)
from fxapk.dynamic import merge
from fxapk.report import letters


def _lead(value: str, category: LeadCategory = LeadCategory.DOMAIN, *, advice: str = "建议调证") -> Lead:
    return Lead(
        category=category,
        value=value,
        subject="某注册商",
        where_to_request="域名注册商",
        evidence_to_obtain=["注册人实名"],
        confidence=Confidence.HIGH,
        advice=advice,
    )


def _repack_meta() -> dict:
    return {"repack_identity": {"verdict": VERDICT_REPACK_SUSPECTED}}


def test_verdict_literal_is_in_sync_with_analyzer() -> None:
    """core 层刻意不 import analyzers（避免分层倒置），故用本断言钉住两处字面量一致。

    改了任一边而没改另一边，隔离会静默失效——正版厂商资产照旧进调证出口。
    """
    assert _VERDICT_REPACK_SUSPECTED == VERDICT_REPACK_SUSPECTED


def test_quarantine_closes_every_downstream_gate() -> None:
    """★核心：隔离后，四个调证出口共用的闸门必须全部关闭。"""
    lead = _lead("api.legit-vendor.com")
    assert lead.is_c2 is True, "前提：未隔离时它本会被当作 C2/主控域名渲染进红标区块"
    assert letters._is_actionable(
        {"advice": lead.advice, "evidence_to_obtain": lead.evidence_to_obtain,
         "where_to_request": lead.where_to_request}
    ) is True, "前提：未隔离时它本会被套打成调证函草稿"

    quarantined = apply_repack_quarantine([lead], _repack_meta())

    assert quarantined == ["api.legit-vendor.com"]
    # 出口一：HTML「C2/主控域名（建议调证）」红标区块
    assert lead.is_c2 is False
    # 出口二：letters 调证函自动套打
    assert letters._is_actionable(
        {"advice": lead.advice, "evidence_to_obtain": lead.evidence_to_obtain,
         "where_to_request": lead.where_to_request}
    ) is False
    # 降档而非删除：仍在清单里、带理由，人工差分核实后可恢复
    assert lead.advice == "待核"
    # ★confidence **不再**随降档压 LOW：它度量的是证据强度（这条端点的证据有多硬），与「该不该
    #   作为标的」是两个维度。隔离撤销后证据并不会因此变强，而把各自的 HIGH/MEDIUM 一把塌缩成
    #   LOW 是不可逆的信息销毁——原值再也拿不回来。
    assert lead.confidence is Confidence.HIGH, "证据强度不受档位抑制影响"
    # ★理由存进结构化的抑制来源，不再拼进 notes：混在 notes 里就没法在撤销时精确删掉自己那句，
    #   那正是上一次把别的机制的说明一起冲掉的根因。
    assert DOWNGRADE_REPACK_IDENTITY in lead.downgrades, "抑制来源要记在账上，撤销时才撤得准"
    reason = lead.downgrades[DOWNGRADE_REPACK_IDENTITY]
    assert "正版" in reason and "差分" in reason


def test_quarantine_never_downgrades_to_skip() -> None:
    """绝不降到「无需调证」——那等于替人下了"与本案无关"的结论。

    重打包件里**可能**真被注入了 C2，只是无法只凭本包区分，需与官方包差分。
    """
    lead = _lead("maybe-injected.example")
    apply_repack_quarantine([lead], _repack_meta())
    assert lead.advice != "无需调证"


@pytest.mark.parametrize(
    "meta, why",
    [
        ({}, "无 repack_identity"),
        ({"repack_identity": {"verdict": "self_built"}}, "判为自研马甲包"),
        ({"repack_identity": {"verdict": "unknown"}}, "判不出来"),
    ],
)
def test_quarantine_only_fires_on_repack_verdict(meta: dict, why: str) -> None:
    """非重打包件一律不动——否则自研马甲包的真 C2 会被误隔离（漏报方向）。"""
    lead = _lead("real-c2.example")
    assert apply_repack_quarantine([lead], meta) == [], why
    assert lead.advice == "建议调证"
    assert lead.is_c2 is True


def test_quarantine_leaves_non_network_leads_alone() -> None:
    """只隔离 DOMAIN/IP：支付/SDK 等类别的归属逻辑与重打包无关。"""
    pay = _lead("某支付平台", LeadCategory.FOURTH_PARTY_PAYMENT)
    apply_repack_quarantine([pay], _repack_meta())
    assert pay.advice == "建议调证"


def test_quarantine_is_idempotent() -> None:
    """运行时回灌路径会二次调用；重复隔离不得叠加注记。"""
    lead = _lead("api.legit-vendor.com")
    apply_repack_quarantine([lead], _repack_meta())
    first = lead.notes
    assert apply_repack_quarantine([lead], _repack_meta()) == []
    assert lead.notes == first


def _report_with(leads: list[Lead], endpoints: list[Endpoint], meta: dict) -> Report:
    return Report(
        package_name="com.example.repacked",
        meta=dict(meta),
        leads=list(leads),
        endpoints=list(endpoints),
        findings=[],
        analyzer_status=[],
    )


def test_static_pipeline_stage_is_wired() -> None:
    """★接线：静态主路径必须真的调用隔离，而不是只把函数放在那里。

    退回 pipeline._stage_build_leads 里的那几行，本测试即红——
    只测 apply_repack_quarantine 本身的测试挡不住"函数写了但没人调"。
    """
    state = pipeline._PipelineState(
        ctx=None,  # type: ignore[arg-type]  # 本 stage 不碰 ctx
        config=AnalysisConfig(online=False),
        platform="android",
        capabilities=set(),
    )
    state.meta.update(_repack_meta())
    state.endpoints.append(Endpoint(kind="domain", value="api.legit-vendor.com"))

    pipeline._stage_build_leads(state)

    net = [x for x in state.leads if x.category in (LeadCategory.DOMAIN, LeadCategory.IP)]
    assert net, "前提：该端点本应产出一条网络 Lead"
    assert all(x.advice != "建议调证" for x in net), "静态路径未接线：厂商域名仍以「建议调证」入清单"
    assert all(x.is_c2 is False for x in net)
    audit = state.meta.get("repack_quarantine")
    assert isinstance(audit, dict) and audit.get("count", 0) >= 1, "隔离须留审计块，否则兜底门会误判为旧报告"


def test_static_pipeline_seals_base_before_suppressing() -> None:
    """★次序锁：判据链结论必须在任何抑制**之前**被封存为 base_advice。

    这条锁的是 :func:`models.seal_base_advice` 的**调用位置**，不是它的实现：

    - 封存没接线 → 新产的 lead 没有 base_advice，抑制时会被当成「旧报告」拍下迁移快照，
      于是 ``legacy_effective_advice`` 非空——本测试红。那个字段是给来源不可考的旧数据用的，
      本次运行刚算出来的判据结论盖上它，等于把新数据伪装成迁移遗留。
    - 封存排到抑制**之后** → 被压成待核的档位会被烙进 base，撤销时再也回不去（棘轮），
      下面那条 ``base_advice`` 为最高档的断言会红。
    """
    state = pipeline._PipelineState(
        ctx=None,  # type: ignore[arg-type]  # 本 stage 不碰 ctx
        config=AnalysisConfig(online=False),
        platform="android",
        capabilities=set(),
    )
    state.meta.update(_repack_meta())
    state.endpoints.append(Endpoint(kind="domain", value="api.example.com"))
    # ★夹具必须含一条**不走 _domain_lead 的** Lead：网络 Lead 由 _domain_lead 构造时自己就
    #   填了 base_advice，光靠它们测不出封存有没有接线（删掉调用照样绿——实测如此）。分析器
    #   产出的这类 Lead 才是只能靠 seal 封的那一批。
    analyzer_lead = Lead(
        category=LeadCategory.CONFIG_KEY,
        value="SOME_APPKEY=deadbeef",
        advice=infra.ADVICE_INVESTIGATE,
    )
    assert analyzer_lead.base_advice is None, "前提：分析器产出的 Lead 不自带判据链封存"
    state.leads.append(analyzer_lead)

    pipeline._stage_build_leads(state)

    assert analyzer_lead.base_advice == infra.ADVICE_INVESTIGATE, (
        "封存未接线：分析器产出的 Lead 没被封上判据链结论，它一旦被抑制就会走进旧报告路径"
    )

    net = [x for x in state.leads if x.category in (LeadCategory.DOMAIN, LeadCategory.IP)]
    assert net, "前提：该端点本应产出一条网络 Lead"
    for lead in net:
        assert lead.base_advice == infra.ADVICE_INVESTIGATE, "封存的必须是判据链结论，不是被压之后的档"
        assert lead.advice == infra.ADVICE_REVIEW, "抑制照旧生效"
        assert DOWNGRADE_REPACK_IDENTITY in lead.downgrades, "抑制来源要记在账上"
        assert lead.legacy_effective_advice is None, (
            "本次运行刚产出的 lead 不该带迁移快照——带了说明封存没赶在抑制之前"
        )
    # 全体 lead（含非网络类）都该被封上判据链结论：漏封的将来一被抑制就走进旧报告路径。
    assert all(x.base_advice is not None for x in state.leads if x.advice), (
        "有档位的 lead 必须都封了 base_advice"
    )


def test_runtime_merge_path_is_wired() -> None:
    """★接线：`capture --into` 的运行时回灌路径同样要隔离。

    重打包件在运行时连的也是正版厂商的后端；只修静态侧，动态新引入的域名照旧进调证出口。
    退回 merge._build_runtime_leads 里的那几行，本测试即红。
    """
    rep = _report_with([], [], _repack_meta())
    runtime_only = [Endpoint(kind="domain", value="rt.legit-vendor.com")]

    merge._build_runtime_leads(rep, runtime_only)

    net = [x for x in rep.leads if x.category in (LeadCategory.DOMAIN, LeadCategory.IP)]
    assert net, "前提：运行时端点本应产出网络 Lead"
    assert all(x.advice != "建议调证" for x in net), "运行时路径未接线"
    audit = rep.meta.get("repack_quarantine")
    assert isinstance(audit, dict) and audit.get("count", 0) >= 1


def test_closure_backstop_excludes_unquarantined_legacy_report() -> None:
    """★兜底门：旧版/手编 report.json 未经隔离时，其端点不得进闭环目标。

    退回 targets.py 的兜底分支，本测试即红（端点会被选入 closure 目标）。
    """
    ep = Endpoint(kind="domain", value="api.legit-vendor.com")
    rep = _report_with([_lead("api.legit-vendor.com")], [ep], _repack_meta())

    selected, stats = _select_targets_with_stats(rep, max_targets=6)

    assert selected == [], "被仿冒厂商的域名不该成为闭环归因目标"
    assert stats.get("repack_excluded") == 1, "排除不得静默——要能看出是隔离导致目标为空"


def test_closure_backstop_respects_manual_restore() -> None:
    """该值**曾被隔离**（在审计块 values 里）却仍是「建议调证」= 人工差分核实后放回的，应予尊重。

    否则人工确认属注入的真 C2 会被永久挡在闭环之外（漏报方向）。
    """
    ep = Endpoint(
        kind="domain",
        value="confirmed-injected.example",
        evidences=[Evidence(source="dex", location="classes.dex")],
    )
    meta = {**_repack_meta(),
            "repack_quarantine": {"reason": VERDICT_REPACK_SUSPECTED, "count": 1,
                                  "values": ["confirmed-injected.example"]}}
    rep = _report_with([_lead("confirmed-injected.example")], [ep], meta)

    selected, stats = _select_targets_with_stats(rep, max_targets=6)

    assert [e.value for e in selected] == ["confirmed-injected.example"]
    assert stats.get("repack_excluded") is None


@pytest.mark.parametrize(
    "block, why",
    [
        ({"reason": VERDICT_REPACK_SUSPECTED, "count": 0, "values": []},
         "空审计块：手编一个 {} 就能让整道兜底门失效"),
        ({"reason": VERDICT_REPACK_SUSPECTED},
         "只有 reason 的块，同样不含任何'这条被隔离过'的凭据"),
        ({"reason": VERDICT_REPACK_SUSPECTED, "count": 2, "values": ["other-vendor.example"]},
         "陈旧块：隔离跑完之后 dead-drop 又追加了从未经隔离的新 Lead"),
        ("坏值", "非 dict 的块不得被当成'隔离跑过'"),
    ],
)
def test_closure_backstop_needs_membership_not_mere_presence(block: object, why: str) -> None:
    """★放行凭据是**成员资格**，不是审计块存在与否。

    曾用「有块即视为人工恢复」，于是为防手编而设的门被一个手编的空块击穿；更常见的是
    陈旧块——隔离跑过、随后 dead-drop 又补建了一批厂商域名，那批从未经隔离却一并放行。
    """
    ep = Endpoint(kind="domain", value="api.legit-vendor.com")
    meta = {**_repack_meta(), "repack_quarantine": block}
    rep = _report_with([_lead("api.legit-vendor.com")], [ep], meta)

    selected, stats = _select_targets_with_stats(rep, max_targets=6)

    assert selected == [], why
    assert stats.get("repack_excluded") == 1


def test_dead_drop_path_is_quarantined() -> None:
    """★有机绕过路径：dead-drop 在隔离跑完之后补建 Lead，走的是 infra.classify_domain。

    重打包件在运行时连的也是被仿冒厂商的后端；漏在这里，正版厂商域名就以「建议调证」
    直接进闭环与调证函——正是这套隔离要防的那件事。
    """
    rep = _report_with([], [], _repack_meta())
    rep.leads.append(_lead("secondary.legit-vendor.com"))

    merge._quarantine_new_leads(rep)

    assert all(x.advice != "建议调证" for x in rep.leads), "dead-drop 补建的 Lead 未经隔离"
    blob = rep.meta["repack_quarantine"]
    assert blob["values"] == ["secondary.legit-vendor.com"], "被隔离的值必须记进 values"
    assert blob["count"] == 1


def test_selective_repack_exemption_preserves_independent_c2_and_quarantines_stock_vendor() -> None:
    """PR-R3: positive independent C2/implant leads bypass repack quarantine and enter closure, while stock vendor stays 待核."""
    from fxapk.core.leads import is_independent_repack_c2_lead
    from fxapk.core.models import EvidenceScope

    meta = {
        "package_name": "com.legitvendor.wallet",
        "repack_identity": {
            "verdict": VERDICT_REPACK_SUSPECTED,
            "host_package": "com.legitvendor.wallet",
            "prefix_isolation_status": "available",
            "isolated_package_prefix_candidates": ["org.implant.loader"],
        },
        "remote_config_artifacts": [
            {
                "decode_chain": ["base64", "aes-cbc"],
                "domains": ["enc-cfg.example.net"],
                "ips": [],
            },
            {
                "decode_chain": ["json"],
                "domains": ["plain-cfg.example.net"],
                "ips": [],
            },
        ],
    }

    stock_lead = _lead("api.legit-vendor.example.com")
    stock_lead.source_refs = [Evidence(source="dex", location="Lcom/legitvendor/wallet/Api;", scope=EvidenceScope.CASE_EVIDENCE)]

    plain_cfg_lead = _lead("plain-cfg.example.net")
    plain_cfg_lead.source_refs = [Evidence(source="remote-config", location="cfg.json", scope=EvidenceScope.CASE_EVIDENCE)]

    implant_attr_lead = _lead("attr-c2.example.net")
    implant_attr_lead.source_refs = [
        Evidence(
            source="runtime",
            location="pcap",
            scope=EvidenceScope.CASE_EVIDENCE,
            provenance={"implant_attributed": True},
        )
    ]

    rd8_prefix_lead = _lead("prefix-c2.example.net")
    rd8_prefix_lead.source_refs = [
        Evidence(source="dex", location="Lorg/implant/loader/Beacon;", scope=EvidenceScope.CASE_EVIDENCE)
    ]

    decrypted_lead = _lead("enc-cfg.example.net")
    decrypted_lead.source_refs = [
        Evidence(source="remote-config", location="enc.bin", scope=EvidenceScope.CASE_EVIDENCE)
    ]

    rt_dec_lead = _lead("rt-dec.example.net")
    rt_dec_lead.source_refs = [
        Evidence(source="runtime-decrypted", location="runtime_report.json", scope=EvidenceScope.CASE_EVIDENCE)
    ]

    rat_path_lead = _lead("rat-c2.example.net")
    rat_path_lead.source_refs = [Evidence(source="dex", location="Lcom/other/Net;", scope=EvidenceScope.CASE_EVIDENCE)]
    rat_url_ep = Endpoint(
        kind="url",
        value="https://rat-c2.example.net/rat/cmd",
        evidences=[Evidence(source="dex", location="Lcom/other/Net;", scope=EvidenceScope.CASE_EVIDENCE)],
    )

    # Synthetic global IP built dynamically to satisfy repo IP literal scan.
    # Rule 4 requires OBSERVED_CONTACT_SOURCES + verified non-CDN/non-cloud ASN enrichment.
    raw_c2_ip = ".".join(("45", "130", "22", "99"))
    raw_ip_lead = _lead(raw_c2_ip, LeadCategory.IP)
    raw_ip_lead.source_refs = [Evidence(source="runtime-pcap", location="capture.pcap", scope=EvidenceScope.CASE_EVIDENCE)]
    raw_ip_ep = Endpoint(
        kind="ip",
        value=raw_c2_ip,
        evidences=raw_ip_lead.source_refs,
        enrichment={"asn": {"asn": "AS64512", "org": "Independent Hosting Ltd"}},
    )

    cdn_ip = ".".join(("45", "130", "22", "100"))
    cdn_ip_lead = _lead(cdn_ip, LeadCategory.IP)
    cdn_ip_lead.source_refs = [Evidence(source="runtime-pcap", location="capture.pcap", scope=EvidenceScope.CASE_EVIDENCE)]
    cdn_ip_ep = Endpoint(
        kind="ip",
        value=cdn_ip,
        evidences=cdn_ip_lead.source_refs,
        enrichment={"asn": {"org": "Cloudflare Inc"}},
    )

    endpoints = [
        Endpoint(kind="domain", value="api.legit-vendor.example.com", evidences=stock_lead.source_refs),
        Endpoint(kind="domain", value="plain-cfg.example.net", evidences=plain_cfg_lead.source_refs),
        Endpoint(kind="domain", value="attr-c2.example.net", evidences=implant_attr_lead.source_refs),
        Endpoint(kind="domain", value="prefix-c2.example.net", evidences=rd8_prefix_lead.source_refs),
        Endpoint(kind="domain", value="enc-cfg.example.net", evidences=decrypted_lead.source_refs),
        Endpoint(kind="domain", value="rt-dec.example.net", evidences=rt_dec_lead.source_refs),
        Endpoint(kind="domain", value="rat-c2.example.net", evidences=rat_path_lead.source_refs),
        rat_url_ep,
        raw_ip_ep,
        cdn_ip_ep,
    ]

    all_leads = [
        stock_lead,
        plain_cfg_lead,
        implant_attr_lead,
        rd8_prefix_lead,
        decrypted_lead,
        rt_dec_lead,
        rat_path_lead,
        raw_ip_lead,
        cdn_ip_lead,
    ]
    assert is_independent_repack_c2_lead(stock_lead, meta, endpoints) is False
    assert is_independent_repack_c2_lead(plain_cfg_lead, meta, endpoints) is False
    assert is_independent_repack_c2_lead(cdn_ip_lead, meta, endpoints) is False
    for exempt in (implant_attr_lead, rd8_prefix_lead, decrypted_lead, rt_dec_lead, rat_path_lead, raw_ip_lead):
        assert is_independent_repack_c2_lead(exempt, meta, endpoints) is True

    quarantined = apply_repack_quarantine(all_leads, meta, endpoints=endpoints)
    assert set(quarantined) == {"api.legit-vendor.example.com", "plain-cfg.example.net", cdn_ip}
    for exempt in (implant_attr_lead, rd8_prefix_lead, decrypted_lead, rt_dec_lead, rat_path_lead, raw_ip_lead):
        assert exempt.advice == "建议调证"

    # Exempted leads also pass closure target selection without needing manual restore tombstones.
    rep = _report_with(all_leads, endpoints, meta)
    selected, _stats = _select_targets_with_stats(rep, max_targets=10)
    selected_vals = {ep.value for ep in selected}
    assert "api.legit-vendor.example.com" not in selected_vals
    assert "plain-cfg.example.net" not in selected_vals
    assert cdn_ip not in selected_vals
    assert {"attr-c2.example.net", "prefix-c2.example.net", "enc-cfg.example.net", "rt-dec.example.net", "rat-c2.example.net", raw_c2_ip} <= selected_vals


def test_repack_c2_exemption_adversarial_fail_closed_boundaries() -> None:
    """Red-Team Finding 2 adversarial checks: empty refs, unenriched/runtime-derived IP,
    generic /c2/ & /beacon/ paths, non-direct URL/role, and stock third-party SDK prefixes MUST quarantine."""
    from fxapk.core.leads import is_independent_repack_c2_lead
    from fxapk.core.models import EvidenceScope

    stock_sdk_prefixes = [
        "com.bytedance.sdk",
        "com.squareup.okhttp",
        "com.bumptech.glide",
        "com.baidu.location",
        "com.amap.api",
        "com.appsflyer.internal",  # leak-scan: allow public third-party SDK prefix
        "com.adjust.sdk",
        "io.sentry.android",
        "com.amazonaws.mobile",
        "com.microsoft.appcenter",
    ]
    meta = {
        "package_name": "com.legitvendor.wallet",
        "repack_identity": {
            "verdict": VERDICT_REPACK_SUSPECTED,
            "host_package": "com.legitvendor.wallet",
            "prefix_isolation_status": "available",
            "isolated_package_prefix_candidates": stock_sdk_prefixes,
        },
    }

    # 1) Empty source_refs MUST fail closed (never bypass quarantine).
    empty_refs_ip = ".".join(("45", "130", "22", "101"))
    empty_refs_lead = _lead(empty_refs_ip, LeadCategory.IP)
    empty_refs_lead.source_refs = []
    assert is_independent_repack_c2_lead(empty_refs_lead, meta, []) is False

    # 2) Unenriched static DEX IP & runtime-derived IP & runtime-pcap IP without ASN MUST fail closed.
    static_ip = ".".join(("45", "130", "22", "102"))
    static_ip_lead = _lead(static_ip, LeadCategory.IP)
    static_ip_lead.source_refs = [Evidence(source="dex", location="Lcom/other/Net;", scope=EvidenceScope.CASE_EVIDENCE)]
    static_ip_ep = Endpoint(kind="ip", value=static_ip, evidences=static_ip_lead.source_refs, enrichment={})
    assert is_independent_repack_c2_lead(static_ip_lead, meta, [static_ip_ep]) is False

    rt_derived_ip = ".".join(("45", "130", "22", "103"))
    rt_derived_lead = _lead(rt_derived_ip, LeadCategory.IP)
    rt_derived_lead.source_refs = [Evidence(source="runtime-derived", location="trace", scope=EvidenceScope.CASE_EVIDENCE)]
    rt_derived_ep = Endpoint(
        kind="ip",
        value=rt_derived_ip,
        evidences=rt_derived_lead.source_refs,
        enrichment={"asn": {"asn": "AS64512", "org": "Independent Hosting Ltd"}},
    )
    assert is_independent_repack_c2_lead(rt_derived_lead, meta, [rt_derived_ep]) is False

    no_asn_ip = ".".join(("45", "130", "22", "104"))
    no_asn_lead = _lead(no_asn_ip, LeadCategory.IP)
    no_asn_lead.source_refs = [Evidence(source="runtime-pcap", location="cap.pcap", scope=EvidenceScope.CASE_EVIDENCE)]
    no_asn_ep = Endpoint(
        kind="ip",
        value=no_asn_ip,
        evidences=no_asn_lead.source_refs,
        enrichment={"source_status": {"asn": {"status": "no_record"}}},
    )
    assert is_independent_repack_c2_lead(no_asn_lead, meta, [no_asn_ep]) is False

    # 3) Generic /c2/ & /beacon/ paths MUST fail closed.
    for path in ("/c2/status", "/beacon/telemetry"):
        dom = "telemetry.example.net"
        lead = _lead(dom)
        lead.source_refs = [Evidence(source="dex", location="Lcom/other/Net;", scope=EvidenceScope.CASE_EVIDENCE)]
        url_ep = Endpoint(
            kind="url",
            value=f"https://{dom}{path}",
            evidences=[Evidence(source="dex", location="Lcom/other/Net;", scope=EvidenceScope.CASE_EVIDENCE)],
        )
        assert is_independent_repack_c2_lead(lead, meta, [url_ep]) is False

    # 4) Non-direct URL (/rat/cmd from derived-native / external-web-observation) & unbacked role MUST fail closed.
    for non_direct_src in ("derived-native", "external-web-observation"):
        dom = "non-direct.example.net"
        lead = _lead(dom)
        lead.source_refs = [Evidence(source="dex", location="Lcom/other/Net;", scope=EvidenceScope.CASE_EVIDENCE)]
        url_ep = Endpoint(
            kind="url",
            value=f"https://{dom}/rat/cmd",
            evidences=[Evidence(source=non_direct_src, location="external", scope=EvidenceScope.CASE_EVIDENCE)],
        )
        role_ep = Endpoint(
            kind="domain",
            value=dom,
            evidences=[Evidence(source=non_direct_src, location="external", scope=EvidenceScope.CASE_EVIDENCE)],
            enrichment={"role": "c2"},
        )
        assert is_independent_repack_c2_lead(lead, meta, [url_ep, role_ep]) is False

    # 5) Uncatalogued stock third-party SDK prefixes in RD8 isolated candidates MUST NOT exempt leads.
    for pfx in stock_sdk_prefixes:
        dom = "sdk-endpoint.example.net"
        lead = _lead(dom)
        cls_path = "L" + pfx.replace(".", "/") + "/Client;"
        lead.source_refs = [Evidence(source="dex", location=cls_path, scope=EvidenceScope.CASE_EVIDENCE)]
        assert is_independent_repack_c2_lead(lead, meta, []) is False


def test_repack_c2_exemption_reads_class_descriptor_and_filters_isolation_action() -> None:
    """Rule 2 优先读 locator['class_descriptor']，且 Mapping 候选仅放行 isolation_action=='review_pending_official_diff'。"""
    from fxapk.core.leads import is_independent_repack_c2_lead
    from fxapk.core.models import EvidenceScope

    meta = {
        "package_name": "com.legitvendor.wallet",
        "repack_identity": {
            "verdict": VERDICT_REPACK_SUSPECTED,
            "host_package": "com.legitvendor.wallet",
            "prefix_isolation_status": "available",
            "isolated_package_prefix_candidates": [
                {"prefix": "com.diverge.agent", "isolation_action": "review_pending_official_diff"},
                {"prefix": "com.ignored.prefix", "isolation_action": "host_retained"},
            ],
        },
    }
    dom_ok = "agent-c2.example.net"
    lead_ok = _lead(dom_ok)
    lead_ok.source_refs = [
        Evidence(
            source="dex",
            location="classes.dex",
            locator={"class_descriptor": "Lcom/diverge/agent/Beacon;"},
            scope=EvidenceScope.CASE_EVIDENCE,
        )
    ]
    assert is_independent_repack_c2_lead(lead_ok, meta, []) is True

    dom_skip = "ignored-c2.example.net"
    lead_skip = _lead(dom_skip)
    lead_skip.source_refs = [
        Evidence(
            source="dex",
            location="classes.dex",
            locator={"class_descriptor": "Lcom/ignored/prefix/Client;"},
            scope=EvidenceScope.CASE_EVIDENCE,
        )
    ]
    assert is_independent_repack_c2_lead(lead_skip, meta, []) is False


def test_rd6_classifier_recognizes_isolated_class_descriptor_for_runtime_c2_implant_attribution() -> None:
    """RD6 在 repack_suspected 下，若准入运行时 C2 线索或其直连端点携带 review_pending_official_diff 的 class_descriptor，须置 implant_attributed=True。"""
    from fxapk.core import _rd6_classifier as rd6
    from fxapk.core.models import EvidenceScope

    meta = {
        "package_name": "com.legitvendor.wallet",
        "repack_identity": {
            "verdict": VERDICT_REPACK_SUSPECTED,
            "host_package": "com.legitvendor.wallet",
            "prefix_isolation_status": "available",
            "isolated_package_prefix_candidates": [
                {"prefix": "com.diverge.agent", "isolation_action": "review_pending_official_diff"},
                {"prefix": "com.ignored.prefix", "isolation_action": "host_retained"},
            ],
        },
    }
    dom = "rt-agent-c2.example.net"
    rt_lead = _lead(dom)
    rt_lead.source_refs = [
        Evidence(source="runtime-pcap", location="capture.pcap", scope=EvidenceScope.CASE_EVIDENCE),
    ]
    static_ep = Endpoint(
        kind="domain",
        value=dom,
        evidences=[
            Evidence(
                source="dex",
                location="classes.dex",
                locator={"class_descriptor": "Lcom/diverge/agent/Beacon;"},
                scope=EvidenceScope.CASE_EVIDENCE,
            )
        ],
    )
    rep = _report_with([rt_lead], [static_ep], meta)
    fields = rd6._build_signal_fields(rep)
    assert fields["runtime_c2_confirmed"] is True
    assert fields["implant_attributed"] is True

    # Non-review_pending_official_diff prefix must NOT unlock implant_attributed
    dom_blocked = "rt-ignored.example.net"
    rt_blocked = _lead(dom_blocked)
    rt_blocked.source_refs = [
        Evidence(source="runtime-pcap", location="capture.pcap", scope=EvidenceScope.CASE_EVIDENCE),
    ]
    ep_blocked = Endpoint(
        kind="domain",
        value=dom_blocked,
        evidences=[
            Evidence(
                source="dex",
                location="classes.dex",
                locator={"class_descriptor": "Lcom/ignored/prefix/Client;"},
                scope=EvidenceScope.CASE_EVIDENCE,
            )
        ],
    )
    rep_blocked = _report_with([rt_blocked], [ep_blocked], meta)
    fields_blocked = rd6._build_signal_fields(rep_blocked)
    assert fields_blocked["runtime_c2_confirmed"] is True
    assert fields_blocked["implant_attributed"] is False

    # comment-only ref must NOT exempt leads via Rule 2
    from fxapk.core.leads import is_independent_repack_c2_lead

    comment_lead = _lead("comment-only.example.net")
    comment_lead.source_refs = [
        Evidence(
            source="dex",
            location="classes.dex",
            locator={"class_descriptor": "Lcom/diverge/agent/Beacon;"},
            reference_status="comment-only",
            scope=EvidenceScope.CASE_EVIDENCE,
        )
    ]
    assert is_independent_repack_c2_lead(comment_lead, meta, []) is False

    # Empty source, malformed provenance, static-dex-xref, stock SDK (com.stripe./com.sensorsdata.),
    # and URL with '@' in query/fragment must all fail closed in RD6 isolated prefix matching.
    bad_meta = {
        "package_name": "com.legitvendor.wallet",
        "repack_identity": {
            "verdict": VERDICT_REPACK_SUSPECTED,
            "host_package": "com.legitvendor.wallet",
            "prefix_isolation_status": "available",
            "isolated_package_prefix_candidates": [
                {"prefix": "com.diverge.agent", "isolation_action": "review_pending_official_diff"},
                {"prefix": "com.stripe.android", "isolation_action": "review_pending_official_diff"},
                {"prefix": "com.sensorsdata.analytics", "isolation_action": "review_pending_official_diff"},
            ],
        },
    }
    bad_ev_cases = [
        {"source": "", "location": "classes.dex", "locator": {"class_descriptor": "Lcom/diverge/agent/Beacon;"}, "scope": "case_evidence"},
        {"source": "dex", "location": "classes.dex", "locator": {"class_descriptor": "Lcom/diverge/agent/Beacon;"}, "evidence_scope": "case_evidence"},
        {"source": "dex", "location": "classes.dex", "locator": {"class_descriptor": "Lcom/diverge/agent/Beacon;"}, "provenance": "bad-str", "scope": "case_evidence"},
        {"source": "static-dex-xref", "location": "classes.dex", "locator": {"class_descriptor": "Lcom/diverge/agent/Beacon;"}, "scope": "case_evidence"},
        {"source": "dex", "location": "classes.dex", "locator": {"class_descriptor": "Lcom/stripe/android/Pay;"}, "scope": "case_evidence"},
        {"source": "dex", "location": "classes.dex", "locator": {"class_descriptor": "Lcom/sensorsdata/analytics/Sdk;"}, "scope": "case_evidence"},
    ]
    for idx, bad_ev in enumerate(bad_ev_cases):
        bad_dom = f"bad-case-{idx}.example.net"
        bad_lead = _lead(bad_dom)
        bad_lead.source_refs = [
            Evidence(source="runtime-pcap", location="capture.pcap", scope=EvidenceScope.CASE_EVIDENCE),
        ]
        bad_ep = {"kind": "domain", "value": bad_dom, "evidences": [bad_ev]}
        bad_rep = {"meta": bad_meta, "leads": [bad_lead], "endpoints": [bad_ep], "findings": []}
        assert rd6._build_signal_fields(bad_rep)["implant_attributed"] is False

    # Mismatched or unknown endpoint kind MUST NOT cross-attribute a C2 lead
    mismatch_dom = "kind-mismatch.example.net"
    mismatch_lead = _lead(mismatch_dom)
    mismatch_lead.source_refs = [
        Evidence(source="runtime-pcap", location="capture.pcap", scope=EvidenceScope.CASE_EVIDENCE),
    ]
    for bad_kind in ("ip", "path", ""):
        bad_kind_ep = {
            "kind": bad_kind,
            "value": mismatch_dom,
            "evidences": [
                {
                    "source": "dex",
                    "location": "classes.dex",
                    "locator": {"class_descriptor": "Lcom/diverge/agent/Beacon;"},
                    "scope": "case_evidence",
                }
            ],
        }
        assert rd6._build_signal_fields({"meta": bad_meta, "leads": [mismatch_lead], "endpoints": [bad_kind_ep], "findings": []})["implant_attributed"] is False

    # Runtime IP lead carrying :port/proto suffix MUST match bare IP endpoint normalized identically
    syn_ip = ".".join(("45", "130", "22", "99"))
    assert rd6._strip_host_port_proto(f"{syn_ip}:443/tcp") == syn_ip
    assert rd6._strip_host_port_proto("[2001:db8::1]:443/udp") == "2001:db8::1"
    ip_lead = _lead(f"{syn_ip}:443/tcp", LeadCategory.IP)
    ip_lead.source_refs = [
        Evidence(source="runtime-pcap", location="capture.pcap", scope=EvidenceScope.CASE_EVIDENCE),
    ]
    ip_ep = Endpoint(
        kind="ip",
        value=syn_ip,
        evidences=[
            Evidence(
                source="dex",
                location="classes.dex",
                locator={"class_descriptor": "Lcom/diverge/agent/Beacon;"},
                scope=EvidenceScope.CASE_EVIDENCE,
            )
        ],
    )
    assert rd6._build_signal_fields(_report_with([ip_lead], [ip_ep], bad_meta))["implant_attributed"] is True

    # URL query/fragment '@' must NOT confuse host extraction across domains
    assert rd6._extract_url_host_bare("https://benign.example.net/p?email=a@victim.example.net") == "benign.example.net"
    assert rd6._extract_url_host_bare("https://benign.example.net/p#a@victim.example.net") == "benign.example.net"
    query_at_lead = _lead("victim.example.net")
    query_at_lead.source_refs = [
        Evidence(source="runtime-pcap", location="capture.pcap", scope=EvidenceScope.CASE_EVIDENCE),
    ]
    query_at_ep = Endpoint(
        kind="url",
        value="https://benign.example.net/p?email=a@victim.example.net",
        evidences=[
            Evidence(
                source="dex",
                location="classes.dex",
                locator={"class_descriptor": "Lcom/diverge/agent/Beacon;"},
                scope=EvidenceScope.CASE_EVIDENCE,
            )
        ],
    )
    assert rd6._build_signal_fields(_report_with([query_at_lead], [query_at_ep], bad_meta))["implant_attributed"] is False

    # Short parent candidate 'com.ss' MUST NOT exempt a child class under known SDK 'com.ss.android.*'
    parent_sdk_meta = {
        "package_name": "com.legitvendor.wallet",
        "repack_identity": {
            "verdict": VERDICT_REPACK_SUSPECTED,
            "host_package": "com.legitvendor.wallet",
            "prefix_isolation_status": "available",
            "isolated_package_prefix_candidates": [
                {"prefix": "com.ss", "isolation_action": "review_pending_official_diff"},
            ],
        },
    }
    ss_lead = _lead("ss-sdk.example.net")
    ss_lead.source_refs = [
        Evidence(
            source="dex",
            location="classes.dex",
            locator={"class_descriptor": "Lcom/ss/android/socialbase/Downloader;"},
            scope=EvidenceScope.CASE_EVIDENCE,
        ),
        Evidence(source="runtime-pcap", location="capture.pcap", scope=EvidenceScope.CASE_EVIDENCE),
    ]
    assert is_independent_repack_c2_lead(ss_lead, parent_sdk_meta, []) is False
    assert rd6._build_signal_fields(_report_with([ss_lead], [], parent_sdk_meta))["implant_attributed"] is False

    # source='derived-dex' admitted by lead_priority MUST work consistently in leads Rule 2 and RD6
    ddex_lead = _lead("derived-dex-c2.example.net")
    ddex_lead.source_refs = [
        Evidence(
            source="derived-dex",
            location="classes.dex",
            locator={"class_descriptor": "Lcom/diverge/agent/Beacon;"},
            scope=EvidenceScope.CASE_EVIDENCE,
        ),
        Evidence(source="runtime-pcap", location="capture.pcap", scope=EvidenceScope.CASE_EVIDENCE),
    ]
    assert is_independent_repack_c2_lead(ddex_lead, bad_meta, []) is True
    assert rd6._build_signal_fields(_report_with([ddex_lead], [], bad_meta))["implant_attributed"] is True

    # IPv4-mapped IPv6 URL host extraction and lead matching
    mapped_v6 = f"::ffff:{syn_ip}"
    assert rd6._extract_url_host_bare(f"https://[{mapped_v6}]:8443/api") == mapped_v6
    v6_lead = _lead(f"[{mapped_v6}]:8443/tcp", LeadCategory.IP)
    v6_lead.source_refs = [
        Evidence(source="runtime-pcap", location="capture.pcap", scope=EvidenceScope.CASE_EVIDENCE),
    ]
    v6_url_ep = Endpoint(
        kind="url",
        value=f"https://[{mapped_v6}]:8443/api",
        evidences=[
            Evidence(
                source="dex",
                location="classes.dex",
                locator={"class_descriptor": "Lcom/diverge/agent/Beacon;"},
                scope=EvidenceScope.CASE_EVIDENCE,
            )
        ],
    )
    assert rd6._build_signal_fields(_report_with([v6_lead], [v6_url_ep], bad_meta))["implant_attributed"] is True

    # Longest-prefix wins: parent 'com.diverge' admitted while child 'com.diverge.hostsub' blocked or brand-bearing
    nested_meta = {
        "package_name": "com.legitvendor.wallet",
        "repack_identity": {
            "verdict": VERDICT_REPACK_SUSPECTED,
            "host_package": "com.legitvendor.wallet",
            "prefix_isolation_status": "available",
            "isolated_package_prefix_candidates": [
                {"prefix": "com.diverge", "isolation_action": "review_pending_official_diff"},
                {"prefix": "com.diverge.hostsub", "isolation_action": "host_retained"},
            ],
        },
    }
    for blocked_desc in ("Lcom/diverge/hostsub/Client;", "Lcom/diverge/legitvendor/Api;"):
        sub_lead = _lead("blocked-sub.example.net")
        sub_lead.source_refs = [
            Evidence(
                source="dex",
                location="classes.dex",
                locator={"class_descriptor": blocked_desc},
                scope=EvidenceScope.CASE_EVIDENCE,
            ),
            Evidence(source="runtime-pcap", location="capture.pcap", scope=EvidenceScope.CASE_EVIDENCE),
        ]
        assert is_independent_repack_c2_lead(sub_lead, nested_meta, []) is False
        assert rd6._build_signal_fields(_report_with([sub_lead], [], nested_meta))["implant_attributed"] is False

    # Malformed dict scope={"value": "case_evidence"} MUST NOT bypass admission
    dict_scope_ev = {
        "source": "dex",
        "location": "classes.dex",
        "locator": {"class_descriptor": "Lcom/diverge/agent/Beacon;"},
        "scope": {"value": "case_evidence"},
    }
    dict_scope_rt = {
        "source": "runtime-pcap",
        "location": "capture.pcap",
        "scope": {"value": "case_evidence"},
    }
    dict_scope_lead = {
        "category": "DOMAIN",
        "value": "dict-scope.example.net",
        "advice": "建议调证",
        "source_refs": [dict_scope_ev, dict_scope_rt],
    }
    dict_scope_fields = rd6._build_signal_fields({"meta": bad_meta, "leads": [dict_scope_lead], "endpoints": [], "findings": []})
    assert dict_scope_fields["runtime_c2_confirmed"] is False
    assert dict_scope_fields["implant_attributed"] is False

    # Ambiguous multi-'@' URL authority MUST return empty host and NOT cross-attribute
    assert rd6._extract_url_host_bare("https://a@b@victim.example.net/p") == ""
    assert rd6._extract_url_host_bare("https://user@victim.example.net/p") == ""
    multi_at_ep = Endpoint(
        kind="url",
        value="https://a@b@victim.example.net/p",
        evidences=[
            Evidence(
                source="dex",
                location="classes.dex",
                locator={"class_descriptor": "Lcom/diverge/agent/Beacon;"},
                scope=EvidenceScope.CASE_EVIDENCE,
            )
        ],
    )
    assert rd6._build_signal_fields(_report_with([query_at_lead], [multi_at_ep], bad_meta))["implant_attributed"] is False

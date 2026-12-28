"""classify_app 聚合分类器的契约测试。

直接 new 合成 Report（meta/leads/endpoints/findings 填信号）喂 classify_app，
断言：
1) 命中类型写入 meta["app_classification"]（type/score/signals/runner_up）；
2) ★ 分类必须伴随产出「针对性调证 Lead」（带 where_to_request + evidence_to_obtain），
   把"一摞域名/SDK"翻译成"该向谁调什么证据"——只打标签不产 Lead 视为不合格；
3) 证据不足显式标"未定"且不产硬判 Lead；
4) 多类竞争取高分 + runner_up 非空；
5) classify_app 绝不抛（喂坏 report 也不崩）。
"""

from __future__ import annotations

import pytest

from fxapk.analyzers.classify import classify_app
from fxapk.core.models import (
    Endpoint,
    Evidence,
    Lead,
    LeadCategory,
    Report,
)


def _blank_report(**meta: object) -> Report:
    """构造一个最小空 Report，meta 用关键字填充。"""
    return Report(
        package_name="com.test.app",
        meta=dict(meta),
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status=[],
    )


def _classify_lead(report: Report) -> Lead | None:
    """取出 classify_app 追加的「涉诈类型研判」调证 Lead（按 notes/value 前缀识别）。"""
    for lead in report.leads:
        if lead.category == LeadCategory.CONFIG_KEY and "涉诈类型研判" in (lead.value or ""):
            return lead
    return None


# --------------------------------------------------------------------------
# 1) 贷款盘：通讯录 + 短信权限 + /loan 路径 + 放款文案
# --------------------------------------------------------------------------


def test_loan_classification_emits_investigation_lead() -> None:
    report = _blank_report(
        permissions=[
            "android.permission.READ_CONTACTS",
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
        ],
        dangerous_matched=["READ_CONTACTS", "READ_SMS"],
    )
    report.endpoints = [
        Endpoint(value="https://api.daikuan-x.com/loan/apply", kind="url"),
    ]
    report.leads = [
        Lead(category=LeadCategory.CONTACT, value="客服微信 daikuan88"),
    ]
    # 文案信号通过 finding 描述带入（不重新扫 dex）。
    from fxapk.core.models import Finding, Severity

    report.findings = [
        Finding(
            id="X1",
            title="放款额度页面",
            severity=Severity.INFO,
            category="text",
            description="立即放款，提升额度，下款秒到",
        )
    ]

    classify_app(report)

    cls = report.meta.get("app_classification")
    assert cls is not None
    assert cls["type"] == "贷款盘"
    assert cls["score"] > 0
    assert cls["signals"]  # 命中信号非空，可追溯

    lead = _classify_lead(report)
    assert lead is not None, "贷款盘必须产出针对性调证 Lead，而非只打标签"
    assert lead.where_to_request
    assert lead.evidence_to_obtain  # 非空：要调什么证据
    assert lead.source_refs
    assert all(ref.scope.value == "case_evidence" for ref in lead.source_refs)
    # 指向运营商 / 被害人范围
    assert "运营商" in lead.where_to_request or "平台" in lead.where_to_request
    joined = "".join(lead.evidence_to_obtain)
    assert "通讯录" in joined or "短信" in joined


# --------------------------------------------------------------------------
# 2) 杀猪盘：USDT/收款地址 + is_c2 入金接口 + 客服 IM
# --------------------------------------------------------------------------


def test_pig_butchering_classification_emits_investigation_lead() -> None:
    report = _blank_report(
        crypto_addresses=["TXxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"],
        payment_keywords=["USDT 收款", "充值 recharge"],
    )
    # is_c2 入金接口：DOMAIN Lead + advice=建议调证 → is_c2 为 True
    report.leads = [
        Lead(
            category=LeadCategory.DOMAIN,
            value="gw.touzi-pay.com",
            advice="建议调证",
        ),
        Lead(category=LeadCategory.CONTACT, value="客服 Telegram @kefu888"),  # leak-scan: allow classify 的 CONTACT Lead 夹具，Telegram 账号为合成值
    ]
    report.endpoints = [
        Endpoint(value="https://gw.touzi-pay.com/recharge", kind="url"),
        Endpoint(value="https://gw.touzi-pay.com/withdraw", kind="url"),
    ]

    classify_app(report)

    cls = report.meta.get("app_classification")
    assert cls is not None
    assert cls["type"] == "杀猪盘"

    lead = _classify_lead(report)
    assert lead is not None, "杀猪盘必须产出针对性调证 Lead"
    assert lead.where_to_request
    assert lead.evidence_to_obtain
    joined = "".join(lead.evidence_to_obtain)
    # 指向入金接口商户号 / 客服 IM / 收款地址
    assert "商户号" in joined or "收款" in joined or "IM" in joined


# --------------------------------------------------------------------------
# 3) 证据不足 → 未定，不产硬判 Lead
# --------------------------------------------------------------------------


def test_insufficient_signal_yields_undetermined_no_hard_lead() -> None:
    report = _blank_report(
        permissions=["android.permission.INTERNET"],
        sdks=["极光推送 JPush"],
    )

    classify_app(report)

    cls = report.meta.get("app_classification")
    assert cls is not None
    assert cls["type"] == "未定"

    # 不产生硬判 Lead（贷款盘/杀猪盘等指向具体类型的调证 Lead 不应出现）。
    for lead in report.leads:
        if lead.category == LeadCategory.CONFIG_KEY and "涉诈类型研判" in (lead.value or ""):
            # 若产出，只能是"未定·建议人工研判"，不得是某硬判类型。
            assert "未定" in lead.value


# --------------------------------------------------------------------------
# 4) 多类竞争 → 取高分 + runner_up 非空
# --------------------------------------------------------------------------


def test_competing_types_keeps_runner_up() -> None:
    report = _blank_report(
        # 赌博信号（强）：下注路径 + USDT
        crypto_addresses=["TXyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy"],
        payment_keywords=["聚合支付", "USDT"],
        # 同时带一点贷款信号（弱）
        permissions=["android.permission.READ_CONTACTS"],
    )
    report.endpoints = [
        Endpoint(value="https://api.dubo-x.com/bet/place", kind="url"),
        Endpoint(value="https://api.dubo-x.com/game/lottery", kind="url"),
    ]
    report.leads = [
        Lead(category=LeadCategory.DOMAIN, value="api.dubo-x.com", advice="建议调证"),
    ]

    classify_app(report)

    cls = report.meta.get("app_classification")
    assert cls is not None
    assert cls["type"] == "赌博"
    assert cls["runner_up"], "多类竞争时 runner_up 必须非空"
    assert cls["runner_up"]["type"] != cls["type"]


# --------------------------------------------------------------------------
# 5) classify_app 绝不抛
# --------------------------------------------------------------------------


def test_classify_never_raises_on_broken_report() -> None:
    # meta 里塞非预期类型，endpoints/leads 是脏数据，也不能崩。
    report = _blank_report(
        permissions="not-a-list",  # 类型错
        sdks=123,
        crypto_addresses=None,
    )
    report.endpoints = [Endpoint(value="", kind="url")]
    report.leads = [Lead(category=LeadCategory.DOMAIN, value="")]

    # 不抛即通过。
    classify_app(report)
    # report 仍可用（至少 meta 是 dict）。
    assert isinstance(report.meta, dict)


def test_classify_handles_completely_bogus_object() -> None:
    class _Bogus:
        pass

    # 整个 report 是个不符合契约的对象，也只能吞掉异常不抛。
    classify_app(_Bogus())  # type: ignore[arg-type]


# --------------------------------------------------------------------------
# 6) 不破坏既有 Lead：只追加，不改既有
# --------------------------------------------------------------------------


def test_classify_only_appends_does_not_mutate_existing_leads() -> None:
    existing = Lead(
        category=LeadCategory.DOMAIN,
        value="gw.touzi-pay.com",
        advice="建议调证",
        notes="原始备注",
        source_refs=[Evidence(source="dex", location="X", snippet="y")],
    )
    report = _blank_report(crypto_addresses=["TXzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"])
    report.leads = [existing]
    report.endpoints = [Endpoint(value="https://gw.touzi-pay.com/recharge", kind="url")]

    before_count = len(report.leads)
    before_notes = existing.notes

    classify_app(report)

    # 既有 Lead 对象未被改动。
    assert existing.notes == before_notes
    assert existing.advice == "建议调证"
    # 只新增（>= 原数量）。
    assert len(report.leads) >= before_count


def test_classify_attributes_each_hit_to_actual_contributing_source() -> None:
    """Finding 8: per-hit attribution separates Hermes, Flutter/native, and direct evidence."""
    from fxapk.core.models import (
        ADVICE_INVESTIGATE,
        ADVICE_REVIEW,
        DOWNGRADE_EVIDENCE_SCOPE,
        Confidence,
        EvidenceScope,
        Finding,
        Severity,
        has_case_evidence,
    )

    # Case A: unrelated Hermes cue ("CodePush") alongside Flutter loan signals must attribute
    # every winning loan hit to derived-native (never derived-hermes).
    flutter_loan = _blank_report(
        hermes_analysis={"status": "ok", "feature_candidates": ["CodePush"]},
        flutter_analysis={"status": "partial", "business_terms": ["个人借款额度"]},
    )
    flutter_loan.endpoints = [
        Endpoint(
            value="https://api.benign-bank.test/loan/apply",
            kind="url",
            evidences=[Evidence(source="derived-native", location="libapp.so", snippet="static")],
        )
    ]
    classify_app(flutter_loan)
    lead_a = _classify_lead(flutter_loan)
    assert lead_a is not None
    assert lead_a.advice == ADVICE_REVIEW
    assert lead_a.confidence is Confidence.LOW
    assert DOWNGRADE_EVIDENCE_SCOPE in lead_a.downgrades
    assert has_case_evidence(lead_a.source_refs) is False
    assert lead_a.source_refs
    assert {ref.source for ref in lead_a.source_refs} == {"derived-native"}
    assert all(ref.scope is EvidenceScope.BATCH_REFERENCE for ref in lead_a.source_refs)

    # Case B: direct evidence already passes threshold (>= 3.0), while an extra hit comes ONLY
    # from derived-hermes -> direct hits keep analysis-derived, extra hit stays derived-hermes.
    direct_plus_hermes = _blank_report(
        permissions=["android.permission.READ_CONTACTS", "android.permission.READ_SMS"],
        dangerous_matched=["READ_CONTACTS", "READ_SMS"],
    )
    direct_plus_hermes.endpoints = [
        Endpoint(
            value="https://api.extra-hermes.test/loan/apply",
            kind="url",
            evidences=[Evidence(source="derived-hermes", location="hermes:assets/index.android.bundle")],
        )
    ]
    classify_app(direct_plus_hermes)
    lead_b = _classify_lead(direct_plus_hermes)
    assert lead_b is not None
    assert lead_b.advice == ADVICE_INVESTIGATE
    assert has_case_evidence(lead_b.source_refs) is True
    by_snippet = {ref.snippet: ref for ref in lead_b.source_refs}
    hermes_ref = next(ref for snippet, ref in by_snippet.items() if "/loan" in snippet)
    assert hermes_ref.source == "derived-hermes"
    assert hermes_ref.scope is EvidenceScope.BATCH_REFERENCE
    direct_refs = [ref for snippet, ref in by_snippet.items() if "/loan" not in snippet]
    assert direct_refs and all(
        ref.source == "analysis-derived" and ref.scope is EvidenceScope.CASE_EVIDENCE
        for ref in direct_refs
    )

    # Case C: sub-threshold direct hit (1.5) + derived-hermes hit (2.0) -> quarantined,
    # has_case_evidence(lead.source_refs) stays False while preserving per-hit sources.
    mixed_sub = _blank_report()
    mixed_sub.findings = [
        Finding(id="F1", title="彩票活动", severity=Severity.INFO, category="text", description="彩票说明")
    ]
    mixed_sub.endpoints = [
        Endpoint(
            value="https://api.hermes-only.test/bet/draw",
            kind="url",
            evidences=[Evidence(source="derived-hermes", location="hermes:assets/index.android.bundle")],
        )
    ]
    classify_app(mixed_sub)
    lead_c = _classify_lead(mixed_sub)
    assert lead_c is not None
    assert lead_c.advice == ADVICE_REVIEW
    assert lead_c.confidence is Confidence.LOW
    assert DOWNGRADE_EVIDENCE_SCOPE in lead_c.downgrades
    assert has_case_evidence(lead_c.source_refs) is False
    assert any(ref.source == "derived-hermes" for ref in lead_c.source_refs)
    assert all(ref.scope is EvidenceScope.BATCH_REFERENCE for ref in lead_c.source_refs)
    assert any(
        ref.source == "analysis-derived" and ref.scope is EvidenceScope.BATCH_REFERENCE
        for ref in lead_c.source_refs
    )


@pytest.mark.parametrize(("extra_status", "expected"), [("ok", "赌博"), ("partial", "赌博"), ("failed", "未定")])
def test_hermes_feature_seen_only_in_a_later_split_counts_when_that_split_decoded(
    extra_status: str, expected: str,
) -> None:
    from fxapk.core._rd6_classifier import extract_signal_features

    report = _blank_report(hermes_analysis={
        "status": "partial", "feature_candidates": [],
        "additional_split_members": [{"status": extra_status, "feature_candidates": ["彩票下注"]}],
    })
    without = _blank_report(hermes_analysis={"status": "partial", "feature_candidates": []})
    report.endpoints = without.endpoints = [
        Endpoint(
            value="https://api.benign-game.test/bet/draw",
            kind="url",
            evidences=[Evidence(source="derived-hermes", location="hermes:assets/index.android.bundle")],
        )
    ]
    assert (extract_signal_features(report) != extract_signal_features(without)) is (expected != "未定")
    classify_app(report)
    cls = report.meta["app_classification"]
    assert cls["type"] == expected
    assert cls["evidence_sources"] == ["derived-hermes"]


def test_classify_derived_only_metadata_digest_and_corpus_qualification() -> None:
    """Finding 5: derived-only classification carries review-only qualification into meta, digest, and corpus."""
    from fxapk.core import corpus
    from fxapk.report import digest as digest_mod
    from fxapk.report import json as report_json

    hermes_only = _blank_report(
        hermes_analysis={"status": "ok", "feature_candidates": ["彩票下注"]},
    )
    hermes_only.endpoints = [
        Endpoint(
            value="https://api.benign-game.test/bet/draw",
            kind="url",
            evidences=[Evidence(source="derived-hermes", location="hermes:assets/index.android.bundle")],
        )
    ]
    classify_app(hermes_only)
    cls = hermes_only.meta["app_classification"]
    assert cls["type"] == "赌博"
    assert cls["advisory_only"] is True
    assert cls["derived_only"] is True
    assert cls["qualification"] == "review_only"
    assert cls["direct_score"] == 0.0
    assert cls["evidence_sources"] == ["derived-hermes"]
    assert cls["note"]
    assert cls["signals"] and all(
        row.get("derived") is True and row.get("provenance") == "derived-hermes"
        for row in cls["signals"]
    )

    serialized = report_json.to_dict(hermes_only)
    dig = digest_mod.build_digest(serialized)
    assert dig["app_classification"]["advisory_only"] is True
    assert dig["app_classification"]["derived_only"] is True
    assert dig["app_classification"]["qualification"] == "review_only"
    assert dig["app_classification"]["evidence_sources"] == ["derived-hermes"]

    entry = corpus.manifest_entry(serialized)
    assert entry["app_type"] == "未定"
    assert entry["app_score"] == 0.0

    # Positive control: direct-supported classification keeps its corpus app_type and omits derived_only.
    direct_report = _blank_report(
        permissions=["android.permission.READ_CONTACTS", "android.permission.READ_SMS"],
        dangerous_matched=["READ_CONTACTS", "READ_SMS"],
    )
    direct_report.endpoints = [
        Endpoint(
            value="https://api.direct-loan.test/loan/apply",
            kind="url",
            evidences=[Evidence(source="dex", location="Lcom/example/Api;")],
        )
    ]
    classify_app(direct_report)
    direct_cls = direct_report.meta["app_classification"]
    assert direct_cls["type"] == "贷款盘"
    assert "derived_only" not in direct_cls
    direct_entry = corpus.manifest_entry(report_json.to_dict(direct_report))
    assert direct_entry["app_type"] == "贷款盘"
    assert direct_entry["app_score"] == direct_cls["score"]


def test_classify_preserves_qualifying_direct_winner_against_stronger_derived_rival() -> None:
    """Finding 5: a stronger derived-only rival never displaces a qualifying direct classification."""
    from fxapk.analyzers.classify import _LEAD_VALUE_PREFIX
    from fxapk.core import corpus
    from fxapk.core.models import (
        ADVICE_INVESTIGATE,
        ADVICE_REVIEW,
        DOWNGRADE_EVIDENCE_SCOPE,
        Confidence,
        has_case_evidence,
    )
    from fxapk.report import json as report_json

    report = _blank_report(
        permissions=["android.permission.READ_CONTACTS", "android.permission.READ_SMS"],
        dangerous_matched=["READ_CONTACTS", "READ_SMS"],
        hermes_analysis={"status": "ok", "feature_candidates": ["彩票下注"]},
    )
    report.endpoints = [
        Endpoint(
            value="https://api.hermes-rival.test/bet/draw",
            kind="url",
            evidences=[Evidence(source="derived-hermes", location="hermes:assets/index.android.bundle")],
        )
    ]
    classify_app(report)

    cls = report.meta["app_classification"]
    assert cls["type"] == "贷款盘"
    assert cls["score"] >= 3.0
    assert "derived_only" not in cls

    rival = cls["derived_candidate"]
    assert rival["type"] == "赌博"
    assert rival["score"] >= 3.5
    assert rival["direct_score"] == 0.0
    assert rival["advisory_only"] is True
    assert rival["derived_only"] is True
    assert rival["qualification"] == "review_only"
    assert rival["evidence_sources"] == ["derived-hermes"]
    assert all(row["source"] == "derived-hermes" and row["derived"] is True for row in rival["signals"])

    cls_leads = [
        lead
        for lead in report.leads
        if lead.category == LeadCategory.CONFIG_KEY and _LEAD_VALUE_PREFIX in (lead.value or "")
    ]
    assert len(cls_leads) == 2
    by_type = {lead.value.split("：", 1)[1]: lead for lead in cls_leads}
    assert by_type["贷款盘"].advice == ADVICE_INVESTIGATE
    assert has_case_evidence(by_type["贷款盘"].source_refs) is True
    assert by_type["赌博"].advice == ADVICE_REVIEW
    assert by_type["赌博"].confidence is Confidence.LOW
    assert DOWNGRADE_EVIDENCE_SCOPE in by_type["赌博"].downgrades
    assert has_case_evidence(by_type["赌博"].source_refs) is False

    entry = corpus.manifest_entry(report_json.to_dict(report))
    assert entry["app_type"] == "贷款盘"
    assert entry["app_score"] == cls["score"]


def test_classify_attributes_derived_signals_below_threshold() -> None:
    """Finding 6: below-threshold derived cues carry derived provenance and zero direct_score in corpus."""
    from fxapk.core import corpus
    from fxapk.report import json as report_json

    report = _blank_report(
        hermes_analysis={"status": "ok", "feature_candidates": ["彩票下注"]},
    )
    classify_app(report)

    cls = report.meta["app_classification"]
    assert cls["type"] == "未定"
    assert cls["score"] == 1.5
    assert cls["direct_score"] == 0.0
    assert cls["derived_only"] is True
    assert cls["advisory_only"] is True
    assert cls["qualification"] == "review_only"
    assert cls["evidence_sources"] == ["derived-hermes"]
    assert len(cls["signals"]) == 1
    assert cls["signals"][0]["source"] == "derived-hermes"
    assert cls["signals"][0]["derived"] is True
    assert cls["signals"][0]["provenance"] == "derived-hermes"

    entry = corpus.manifest_entry(report_json.to_dict(report))
    assert entry["app_type"] == "未定"
    assert entry["app_score"] == 0.0


def test_classify_keeps_direct_ranking_and_corpus_score_when_two_rules_qualify_directly() -> None:
    """P2-6: unverified derived cues never reverse qualifying direct ranking or inflate persisted corpus score."""
    from fxapk.analyzers.classify import _LEAD_VALUE_PREFIX
    from fxapk.core import corpus
    from fxapk.core.models import (
        ADVICE_INVESTIGATE,
        ADVICE_REVIEW,
        DOWNGRADE_EVIDENCE_SCOPE,
        Confidence,
        Finding,
        Severity,
        has_case_evidence,
    )
    from fxapk.report import json as report_json

    # Direct gambling = 3.5 (/bet path 2.0 + 彩票 text 1.5), direct loan = 3.0 (READ_CONTACTS + READ_SMS),
    # while unverified Hermes cue "借款" boosts combined loan to 4.5 > 3.5.
    report = _blank_report(
        permissions=["android.permission.READ_CONTACTS", "android.permission.READ_SMS"],
        dangerous_matched=["READ_CONTACTS", "READ_SMS"],
        hermes_analysis={"status": "ok", "feature_candidates": ["借款额度"]},
    )
    report.endpoints = [
        Endpoint(
            value="https://api.direct-bet.test/bet/place",
            kind="url",
            evidences=[Evidence(source="dex", location="Lcom/example/Bet;")],
        )
    ]
    report.findings = [
        Finding(id="B1", title="彩票大厅", severity=Severity.INFO, category="text", description="彩票下注")
    ]
    classify_app(report)

    cls = report.meta["app_classification"]
    assert cls["type"] == "赌博"
    assert cls["score"] == 3.5
    assert "derived_only" not in cls

    rival = cls["derived_candidate"]
    assert rival["type"] == "贷款盘"
    assert rival["score"] == 4.5
    assert rival["direct_score"] == 3.0
    assert rival["advisory_only"] is True
    assert rival["derived_only"] is False
    assert rival["qualification"] == "review_only"
    assert rival["evidence_sources"] == ["derived-hermes"]

    cls_leads = [
        lead
        for lead in report.leads
        if lead.category == LeadCategory.CONFIG_KEY and _LEAD_VALUE_PREFIX in (lead.value or "")
    ]
    assert len(cls_leads) == 2
    by_type = {lead.value.split("：", 1)[1]: lead for lead in cls_leads}
    assert by_type["赌博"].advice == ADVICE_INVESTIGATE
    assert has_case_evidence(by_type["赌博"].source_refs) is True
    assert by_type["贷款盘"].advice == ADVICE_REVIEW
    assert by_type["贷款盘"].confidence is Confidence.LOW
    assert DOWNGRADE_EVIDENCE_SCOPE in by_type["贷款盘"].downgrades
    assert has_case_evidence(by_type["贷款盘"].source_refs) is False

    entry = corpus.manifest_entry(report_json.to_dict(report))
    assert entry["app_type"] == "赌博"
    assert entry["app_score"] == 3.5

    # Same-winner boost: direct loan=3.0 + Hermes /loan/apply (+2.0 -> 5.0) must still persist corpus app_score=3.0.
    boosted = _blank_report(
        permissions=["android.permission.READ_CONTACTS", "android.permission.READ_SMS"],
        dangerous_matched=["READ_CONTACTS", "READ_SMS"],
    )
    boosted.endpoints = [
        Endpoint(
            value="https://api.hermes-loan.test/loan/apply",
            kind="url",
            evidences=[Evidence(source="derived-hermes", location="hermes:assets/index.android.bundle")],
        )
    ]
    classify_app(boosted)
    assert boosted.meta["app_classification"]["type"] == "贷款盘"
    assert boosted.meta["app_classification"]["direct_score"] == 3.0
    boosted_entry = corpus.manifest_entry(report_json.to_dict(boosted))
    assert boosted_entry["app_type"] == "贷款盘"
    assert boosted_entry["app_score"] == 3.0


def test_rd6_calibrated_direct_and_derived_only_classification_and_digest() -> None:
    from fxapk.core.models import (
        ADVICE_INVESTIGATE,
        ADVICE_REVIEW,
        DOWNGRADE_EVIDENCE_SCOPE,
        Confidence,
        EvidenceScope,
        Finding,
        Severity,
    )
    from fxapk.report import digest as digest_mod
    from fxapk.report import json as report_json

    # Direct RD6 hit (no YAML hit): promotes calibrated classification + actionable Lead + digest rd6 ok.
    direct = _blank_report(
        permissions=[
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.MEDIA_PROJECTION",
        ],
    )
    direct.endpoints = [
        Endpoint(
            value="https://ctrl.example.net/rat/cmd",
            kind="url",
            evidences=[Evidence(source="dex", location="Lcom/example/Rat;", scope=EvidenceScope.CASE_EVIDENCE)],
        )
    ]
    direct.findings = [
        Finding(
            id="R1",
            title="远控木马行为",
            severity=Severity.HIGH,
            category="behavior",
            description="无障碍静默劫持与黑屏保活控屏",
            evidences=[Evidence(source="dex", location="Lcom/example/Rat;", scope=EvidenceScope.CASE_EVIDENCE)],
        )
    ]
    classify_app(direct)
    cls = direct.meta["app_classification"]
    assert cls["type"] == "远程控制"
    assert cls["engine"] == "rd6_calibrated"
    assert cls["advisory_only"] is False
    assert cls["calibrated"]["decision_kind"] == "calibrated_classification"
    assert cls["calibrated"]["advisory_only"] is False
    assert cls["calibrated"]["produce_investigation_lead"] is True
    cal_lead = next(
        row for row in direct.leads
        if row.category == LeadCategory.CONFIG_KEY and row.value == "应用类型研判：远程控制"
    )
    assert cal_lead.advice == ADVICE_INVESTIGATE
    assert cal_lead.base_advice == ADVICE_INVESTIGATE

    dig = digest_mod.build_digest(report_json.to_dict(direct))
    assert dig["offline_model_review"]["rd6"] == {"status": "ok"}

    # Derived-only RD6 hit (direct abstains, combined hits): downgraded review_only Lead.
    derived = _blank_report()
    derived.endpoints = [
        Endpoint(
            value="https://ctrl.example.net/rat/cmd",
            kind="url",
            evidences=[Evidence(source="derived-native", location="libfoo.so", scope=EvidenceScope.CASE_EVIDENCE)],
        )
    ]
    derived.findings = [
        Finding(
            id="R2",
            title="远控木马行为",
            severity=Severity.HIGH,
            category="behavior",
            description="无障碍静默劫持与黑屏保活控屏",
            evidences=[Evidence(source="derived-native", location="libfoo.so", scope=EvidenceScope.CASE_EVIDENCE)],
        )
    ]
    classify_app(derived)
    d_cls = derived.meta["app_classification"]
    if d_cls["type"] != "未定":
        assert d_cls["derived_only"] is True
        assert d_cls["advisory_only"] is True
        d_lead = next(
            row for row in derived.leads
            if row.category == LeadCategory.CONFIG_KEY and "应用类型研判：" in row.value
        )
        assert d_lead.advice == ADVICE_REVIEW
        assert d_lead.confidence is Confidence.LOW
        assert DOWNGRADE_EVIDENCE_SCOPE in d_lead.downgrades


def test_classify_app_is_idempotent_no_self_reinforcement_and_repack_guard_abstains_calibrated() -> None:
    """Red-Team Finding 4 adversarial checks:
    1) Repeated classify_app(report) calls produce ZERO duplicate classifier leads and ZERO score drift
       (including stripping both 命中信号 and 命中特征).
    2) When repack_guard_blocks_vector fires, calibrated metadata is explicitly abstained."""
    from fxapk.core import _rd6_classifier as rd6
    from fxapk.core.models import Evidence, EvidenceScope, Finding, Severity

    # 1) Repeated classify_app calls on a direct RD6 hit must remain idempotent.
    direct = _blank_report(
        permissions=[
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.MEDIA_PROJECTION",
        ],
    )
    direct.endpoints = [
        Endpoint(
            value="https://ctrl.example.net/rat/cmd",
            kind="url",
            evidences=[Evidence(source="dex", location="Lcom/example/Rat;", scope=EvidenceScope.CASE_EVIDENCE)],
        )
    ]
    direct.findings = [
        Finding(
            id="R-IDEM",
            title="远控行为",
            severity=Severity.HIGH,
            category="behavior",
            description="无障碍静默劫持与黑屏保活控屏",
            evidences=[Evidence(source="dex", location="Lcom/example/Rat;", scope=EvidenceScope.CASE_EVIDENCE)],
        )
    ]
    classify_app(direct)
    first_cls = dict(direct.meta["app_classification"])
    first_leads = [row for row in direct.leads if row.category == LeadCategory.CONFIG_KEY]
    assert len(first_leads) == 1
    assert "命中特征" in (first_leads[0].notes or "")

    # Run a second time: no duplicate leads, identical score/type, and RD6 strips 命中特征.
    classify_app(direct)
    second_cls = dict(direct.meta["app_classification"])
    second_leads = [row for row in direct.leads if row.category == LeadCategory.CONFIG_KEY]
    assert len(second_leads) == 1
    assert second_cls["type"] == first_cls["type"]
    assert second_cls["score"] == first_cls["score"]

    cleaned = rd6._strip_prior_classifier_corpus(
        "应用类型研判：远程控制（命中特征：perm_accessibility_overlay、text_remote_control） 命中特征：path_gambling_bet"
    )
    assert "perm_accessibility_overlay" not in cleaned
    assert "path_gambling_bet" not in cleaned

    # 2) Repack guard firing MUST abstain calibrated dict inside meta["app_classification"].
    repacked = _blank_report(
        permissions=["android.permission.READ_CONTACTS"],
        repack_identity={"verdict": "repack_suspected", "host_package": "com.legit.wallet"},
    )
    repacked.findings = [
        Finding(
            id="F-INVEST",
            title="理财平台页面",
            severity=Severity.MEDIUM,
            category="ui",
            description="充值 提现 收益率 钱包余额 合约交易 导师带单",
            evidences=[Evidence(source="dex", location="Lcom/legit/wallet/Ui;", scope=EvidenceScope.CASE_EVIDENCE)],
        )
    ]
    classify_app(repacked)
    r_cls = repacked.meta["app_classification"]
    assert r_cls["type"] == "未定"
    assert r_cls["engine"] == "rd6_repack_guard"
    cal = r_cls["calibrated"]
    assert cal["type"] == "未定"
    assert cal["produce_investigation_lead"] is False
    assert cal["advisory_only"] is True
    assert cal["decision_kind"] == "heuristic_candidate"
    assert cal["investigation"] is None
    assert not any(row.category == LeadCategory.CONFIG_KEY for row in repacked.leads)


def test_b1_7_derived_attributions_and_investigation_lead_enforce_batch_reference() -> None:
    """B1-7: non-direct derived refs stay BATCH_REFERENCE and _append_investigation_lead normalizes scopes."""
    from fxapk.analyzers import classify as classify_mod
    from fxapk.core.models import EvidenceScope

    mixed = _blank_report(
        permissions=["android.permission.READ_CONTACTS", "android.permission.READ_SMS"],
        dangerous_matched=["READ_CONTACTS", "READ_SMS"],
    )
    mixed.endpoints = [
        Endpoint(
            value="https://api.web-obs.test/loan/apply",
            kind="url",
            evidences=[
                Evidence(
                    source="external-web-observation",
                    location="web:index.html",
                    scope=EvidenceScope.BATCH_REFERENCE,
                )
            ],
        )
    ]
    classify_app(mixed)
    lead = _classify_lead(mixed)
    assert lead is not None
    web_refs = [ref for ref in lead.source_refs if ref.source == "external-web-observation"]
    assert web_refs and all(ref.scope is EvidenceScope.BATCH_REFERENCE for ref in web_refs)

    rules, _ = classify_mod._load_rules()
    assert rules
    hit = classify_mod._Hit(desc="synthetic-signal", weight=2.0, source="endpoint:url")
    score = classify_mod._Score(rule=rules[0], score=2.0, hits=[hit])

    rep_supplied = _blank_report()
    classify_mod._append_investigation_lead(
        rep_supplied,
        score,
        source_refs=[
            Evidence(
                source="dex",
                location="Lcom/example/Synthetic;",
                snippet="signal",
                scope=EvidenceScope.CASE_EVIDENCE,
            )
        ],
        direct_supported=False,
    )
    assert rep_supplied.leads[-1].source_refs
    assert all(
        ref.scope is EvidenceScope.BATCH_REFERENCE for ref in rep_supplied.leads[-1].source_refs
    )

    rep_fallback = _blank_report()
    classify_mod._append_investigation_lead(
        rep_fallback,
        score,
        source_refs=None,
        direct_supported=False,
    )
    assert rep_fallback.leads[-1].source_refs
    assert all(
        ref.scope is EvidenceScope.BATCH_REFERENCE for ref in rep_fallback.leads[-1].source_refs
    )

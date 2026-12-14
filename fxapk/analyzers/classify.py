"""App 类型自动分类器（聚合函数，非普通 BaseAnalyzer）。

★ 设计要点
- **不是 BaseAnalyzer**：普通分析器彼此无依赖、顺序不定；而分类需要**聚合其它分析器
  已产出的 meta/leads/endpoints/findings**，故实现为聚合函数 ``classify_app(report)``，
  由 pipeline.run() 在「所有分析器跑完 + build_endpoint_leads 之后」调用一次。
- **铁律：明确出线索，而非检测告警**。只写 ``app_type`` 标签 = 不合格。本模块在定类后
  **据类型产出针对性调证 Lead**（带 where_to_request + evidence_to_obtain），把「一摞
  域名/SDK」翻译成「这是哪类盘 → 该向谁调什么证据」。
- **零重复抠取**：信号全部从 report 现成的 ``meta``（permissions/dangerous_matched、
  sdks、payment_keywords/crypto_addresses、contacts 等）、``leads``（is_c2）、
  ``endpoints``（路径特征）、``findings``（文案）里取，绝不重新扫 dex。
- **误判对冲**：加权累计过阈值才定类；多类竞争取最高分 + 保留 runner_up；证据不足显式
  标「未定」，绝不硬判（马甲包文案混淆 / 多业务混合是真实风险，宁标未定勿硬判）。
- **绝不抛 / 绝不 print**：整体 try/except 兜底，分类失败时 report 原样返回。
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fxapk.analyzers._common import (
    as_str_list as _as_str_list,
)
from fxapk.analyzers._common import (
    str_or_empty as _str_or_empty,
)
from fxapk.core._rd6_classifier import (
    FEATURE_NAMES,
    CalibratedModel,
    CalibratedModelError,
    ClassificationResult,
    classify_feature_vector,
    extract_signal_features,
    load_calibrated_weights,
    load_default_calibrated_weights,
    repack_guard_blocks_vector,
)
from fxapk.core.models import (
    ADVICE_INVESTIGATE,
    ADVICE_REVIEW,
    DOWNGRADE_EVIDENCE_SCOPE,
    Confidence,
    Evidence,
    EvidenceScope,
    Lead,
    LeadCategory,
    apply_downgrade,
    has_case_evidence,
)
from fxapk.core.registry import load_rules

if TYPE_CHECKING:
    from fxapk.core.models import Report

logger = logging.getLogger(__name__)

_RULES_NAME = "app_types"
# 兜底过线分（YAML 未给 threshold 时用）。
_DEFAULT_THRESHOLD = 3.0
# 写入 Lead.value 的前缀，便于报告/测试识别这是「分类研判」Lead。
_LEAD_VALUE_PREFIX = "涉诈类型研判"
_CLASSIFIER_LEAD_PREFIXES: tuple[str, ...] = (
    f"{_LEAD_VALUE_PREFIX}：",
    f"{_LEAD_VALUE_PREFIX}:",
    "应用类型研判：",
    "应用类型研判:",
)
_USABLE_DERIVED_STATUSES = frozenset({"ok", "partial"})
_DERIVED_CLASSIFY_NOTE = (
    "该类型研判依赖未核静态派生候选（derived-hermes/derived-native 或非直接参考），"
    "独立当前案件直接证据未达阈值；仅作复核线索，不得直接作为调证或闭环依据"
)


@dataclass
class _Signal:
    """一条带权重的信号（数据化自 YAML）。一条信号只用一种匹配源。"""

    weight: float
    desc: str
    permission_all: list[str] = field(default_factory=list)
    permission_any: list[str] = field(default_factory=list)
    path_any: list[str] = field(default_factory=list)
    text_any: list[str] = field(default_factory=list)
    sdk_any: list[str] = field(default_factory=list)
    payment_kw_any: list[str] = field(default_factory=list)
    contact_any: list[str] = field(default_factory=list)
    crypto_present: bool = False
    c2_present: bool = False


@dataclass
class _Investigation:
    """某类型的调证指向（命中后写入新建 Lead）。"""

    where_to_request: str = ""
    evidence_to_obtain: list[str] = field(default_factory=list)
    notes: str = ""


@dataclass
class _TypeRule:
    """一个 App 类型的规则：名称 + 调证指向 + 一组带权重信号。"""

    name: str
    investigation: _Investigation
    signals: list[_Signal] = field(default_factory=list)


@dataclass
class _Hit:
    """某信号命中：权重 + 描述 + 来源（便于追溯）。"""

    weight: float
    desc: str
    source: str
    signal: _Signal | None = None


@dataclass
class _Score:
    """某类型的累计得分与命中信号清单。"""

    rule: _TypeRule
    score: float = 0.0
    hits: list[_Hit] = field(default_factory=list)


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------


def _is_admitted_flag(value: object) -> bool:
    """Strictly accept only omitted (None) or boolean True; reject False, 0, 1, strings."""
    return value is None or value is True


def _run_rd6_calibrated(
    features: list[int],
    *,
    weights_path: Path | None = None,
    direct_supported: bool = True,
    expected_direct_type: str | None = None,
) -> tuple[ClassificationResult | None, dict[str, Any]]:
    """Run canonical-verified RD6 int64 classifier; fail closed to fallback metadata on error."""
    try:
        model: CalibratedModel = (
            load_calibrated_weights(weights_path)
            if weights_path is not None
            else load_default_calibrated_weights()
        )
    except CalibratedModelError as exc:
        logger.warning("[classify] RD6 校准权重不可用，回退 app_types.yaml：%s", exc.code)
        return None, {
            "status": "unavailable",
            "reason": exc.code,
            "fallback": "app_types.yaml",
            "heuristic_kind": "weak_offline_calibrated_model",
            "advisory_only": True,
        }

    cal_result = classify_feature_vector(features, model)
    type_agrees = expected_direct_type is None or cal_result.type == expected_direct_type
    is_calibrated_decision = bool(
        cal_result.produce_investigation_lead and direct_supported and type_agrees
    )
    meta = {
        **cal_result.to_dict(include_diagnostics=False),
        "decision_kind": "calibrated_classification" if is_calibrated_decision else "heuristic_candidate",
        "status": "ok",
        "model_version": model.model_version,
        "artifact_sha256": model.artifact_sha256,
        "scale": model.scale,
        "heuristic_kind": "weak_offline_calibrated_model",
        "advisory_only": not is_calibrated_decision,
    }
    return cal_result, meta


def _is_classifier_lead(lead: object) -> bool:
    """Return True when ``lead`` was emitted by a prior ``classify_app`` run."""
    if getattr(lead, "category", None) != LeadCategory.CONFIG_KEY:
        return False
    val = str(getattr(lead, "value", "") or "").strip()
    if any(val.startswith(pfx) for pfx in _CLASSIFIER_LEAD_PREFIXES):
        return True
    refs = getattr(lead, "source_refs", None)
    if isinstance(refs, list) and refs and all(
        isinstance(r, Evidence)
        and str(r.source or "").strip().casefold() == "analysis-derived"
        and str(r.location or "").strip() in {"rd6_calibrated", "app_classification"}
        for r in refs
    ):
        return True
    return False


def _remove_prior_classifier_leads(report: "Report") -> None:
    leads = getattr(report, "leads", None)
    if isinstance(leads, list):
        leads[:] = [lead for lead in leads if not _is_classifier_lead(lead)]


def _build_direct_report(report: "Report") -> Any:
    """Build a lightweight direct-evidence-only view of ``report`` for RD6 scoring."""
    from types import SimpleNamespace

    meta_raw = _safe_dict(getattr(report, "meta", None))
    direct_meta = {
        k: v
        for k, v in meta_raw.items()
        if k not in ("hermes_analysis", "flutter_analysis")
    }
    direct_endpoints = [
        ep
        for ep in (getattr(report, "endpoints", None) or [])
        if _endpoint_selected(ep, include_direct=True, derived_sources=frozenset())
    ]
    direct_leads = [
        lead
        for lead in (getattr(report, "leads", None) or [])
        if not _is_classifier_lead(lead)
        and _lead_selected(lead, include_direct=True, derived_sources=frozenset())
    ]
    direct_findings = [
        finding
        for finding in (getattr(report, "findings", None) or [])
        if _finding_selected(finding, include_direct=True, derived_sources=frozenset())
    ]
    return SimpleNamespace(
        meta=direct_meta,
        endpoints=direct_endpoints,
        leads=direct_leads,
        findings=direct_findings,
    )


def _collect_report_derived_refs(
    report: "Report",
    label: str,
    *,
    features: list[int] | None = None,
    direct_features: list[int] | None = None,
    direct_report: Any | None = None,
    matched_signals: tuple[str, ...] | None = None,
) -> tuple[list[Evidence], list[str]]:
    from types import SimpleNamespace

    meta = _safe_dict(getattr(report, "meta", None))
    direct_rep = direct_report if direct_report is not None else _build_direct_report(report)
    full_vec = features if features is not None else extract_signal_features(report)
    direct_vec = direct_features if direct_features is not None else extract_signal_features(direct_rep)
    diff_indices = [
        idx for idx, (full_v, dir_v) in enumerate(zip(full_vec, direct_vec)) if full_v != dir_v
    ]
    if matched_signals is not None:
        matched_set = set(matched_signals)
        matched_diff = [idx for idx in diff_indices if FEATURE_NAMES[idx] in matched_set]
        target_indices = matched_diff if matched_diff else diff_indices
    else:
        target_indices = diff_indices

    all_eps = list(getattr(report, "endpoints", None) or [])
    all_leads = [
        lead
        for lead in (getattr(report, "leads", None) or [])
        if not _is_classifier_lead(lead)
    ]
    all_findings = list(getattr(report, "findings", None) or [])
    direct_meta = _safe_dict(getattr(direct_rep, "meta", None))
    direct_eps = list(getattr(direct_rep, "endpoints", None) or [])
    direct_leads = list(getattr(direct_rep, "leads", None) or [])
    direct_findings = list(getattr(direct_rep, "findings", None) or [])

    def _item_has_source(item: Any, attr: str, target_src: str) -> bool:
        refs = getattr(item, attr, None)
        if not isinstance(refs, list) or _refs_are_direct(refs):
            return False
        return any(
            isinstance(ref, Evidence)
            and isinstance(ref.source, str)
            and ref.source.strip().casefold() == target_src
            for ref in refs
        )

    def _source_contributed_items(target_src: str) -> bool:
        if not target_indices:
            return False
        add_rep = SimpleNamespace(
            meta=direct_meta,
            endpoints=[
                ep
                for ep in all_eps
                if _endpoint_selected(ep, include_direct=True, derived_sources=frozenset())
                or _item_has_source(ep, "evidences", target_src)
            ],
            leads=[
                lead
                for lead in all_leads
                if _lead_selected(lead, include_direct=True, derived_sources=frozenset())
                or _item_has_source(lead, "source_refs", target_src)
            ],
            findings=[
                f
                for f in all_findings
                if _finding_selected(f, include_direct=True, derived_sources=frozenset())
                or _item_has_source(f, "evidences", target_src)
            ],
        )
        add_vec = extract_signal_features(add_rep)
        if any(add_vec[idx] != direct_vec[idx] for idx in target_indices):
            return True
        sub_rep = SimpleNamespace(
            meta=meta,
            endpoints=[ep for ep in all_eps if not _item_has_source(ep, "evidences", target_src)],
            leads=[lead for lead in all_leads if not _item_has_source(lead, "source_refs", target_src)],
            findings=[f for f in all_findings if not _item_has_source(f, "evidences", target_src)],
        )
        sub_vec = extract_signal_features(sub_rep)
        return any(sub_vec[idx] != full_vec[idx] for idx in target_indices)

    def _source_contributed_meta(meta_key: str, meta_val: dict[str, Any]) -> bool:
        if not target_indices:
            return False
        add_rep = SimpleNamespace(
            meta={**direct_meta, meta_key: meta_val},
            endpoints=direct_eps,
            leads=direct_leads,
            findings=direct_findings,
        )
        add_vec = extract_signal_features(add_rep)
        if any(add_vec[idx] != direct_vec[idx] for idx in target_indices):
            return True
        sub_rep = SimpleNamespace(
            meta={k: v for k, v in meta.items() if k != meta_key},
            endpoints=all_eps,
            leads=all_leads,
            findings=all_findings,
        )
        sub_vec = extract_signal_features(sub_rep)
        return any(sub_vec[idx] != full_vec[idx] for idx in target_indices)

    sources: list[str] = []
    seen: set[str] = set()
    candidate_item_sources: list[str] = []
    seen_item_candidates: set[str] = set()
    for collection, attr in (
        (all_eps, "evidences"),
        (all_leads, "source_refs"),
        (all_findings, "evidences"),
    ):
        for item in collection:
            refs = getattr(item, attr, None)
            if not isinstance(refs, list) or _refs_are_direct(refs):
                continue
            for ref in refs:
                if not isinstance(ref, Evidence) or not isinstance(ref.source, str):
                    continue
                src = ref.source.strip().casefold()
                if src and src not in seen_item_candidates:
                    seen_item_candidates.add(src)
                    candidate_item_sources.append(src)
    for src in candidate_item_sources:
        if src not in seen and _source_contributed_items(src):
            seen.add(src)
            sources.append(src)

    hermes_meta = meta.get("hermes_analysis")
    if (
        isinstance(hermes_meta, dict)
        and hermes_meta.get("status") in _USABLE_DERIVED_STATUSES
        and _is_admitted_flag(hermes_meta.get("admitted"))
        and _as_str_list(hermes_meta.get("feature_candidates"))
        and "derived-hermes" not in seen
        and _source_contributed_meta("hermes_analysis", hermes_meta)
    ):
        seen.add("derived-hermes")
        sources.append("derived-hermes")
    flutter_meta = meta.get("flutter_analysis")
    if (
        isinstance(flutter_meta, dict)
        and flutter_meta.get("status") in _USABLE_DERIVED_STATUSES
        and _is_admitted_flag(flutter_meta.get("admitted"))
        and _as_str_list(flutter_meta.get("business_terms"))
        and "derived-native" not in seen
        and _source_contributed_meta("flutter_analysis", flutter_meta)
    ):
        seen.add("derived-native")
        sources.append("derived-native")
    if sources:
        return [
            Evidence(
                source=src,
                location="rd6_calibrated",
                snippet=label,
                scope=EvidenceScope.BATCH_REFERENCE,
            )
            for src in sources
        ], sources
    return [
        Evidence(
            source="analysis-derived",
            location="rd6_calibrated",
            snippet=label,
            scope=EvidenceScope.BATCH_REFERENCE,
        )
    ], ["non-direct-reference"]


def _write_calibrated_classification(
    report: "Report",
    cal_result: ClassificationResult,
    calibrated_meta: dict[str, Any],
    *,
    direct_supported: bool,
    derived_sources: list[str] | None = None,
) -> None:
    scale = calibrated_meta.get("scale")
    divisor = float(scale) if isinstance(scale, (int, float)) and scale > 0 else 10000.0
    score_val = round(cal_result.score_bp / divisor, 4)
    runner_raw = cal_result.runner_up
    runner_brief: dict[str, Any] | None = None
    if isinstance(runner_raw, dict) and isinstance(runner_raw.get("type"), str):
        r_score_bp = runner_raw.get("score_bp")
        r_score = round(float(r_score_bp) / divisor, 4) if isinstance(r_score_bp, (int, float)) else 0.0
        runner_brief = {"type": runner_raw["type"], "score": r_score}
    signals = [
        {"desc": sig, "weight": 1.0, "source": "rd6_calibrated"}
        for sig in cal_result.signals_matched
    ]
    payload: dict[str, Any] = {
        "type": cal_result.type,
        "score": score_val,
        "signals": signals,
        "runner_up": runner_brief,
        "engine": "rd6_calibrated",
        "heuristic_kind": "weak_offline_calibrated_model",
        "advisory_only": not direct_supported,
        "calibrated": calibrated_meta,
    }
    if not direct_supported:
        payload["derived_only"] = True
        payload["qualification"] = "review_only"
        payload["direct_score"] = 0.0
        payload["evidence_sources"] = list(derived_sources or [])
        payload["note"] = _DERIVED_CLASSIFY_NOTE
    report.meta["app_classification"] = payload


def _append_calibrated_lead(
    report: "Report",
    cal_result: ClassificationResult,
    *,
    direct_supported: bool,
    source_refs: list[Evidence] | None = None,
) -> None:
    inv = cal_result.investigation if isinstance(cal_result.investigation, dict) else {}
    where = _str_or_empty(inv.get("where_to_request"))
    obtain = _as_str_list(inv.get("evidence_to_obtain"))
    base_notes = _str_or_empty(inv.get("notes"))
    hits_desc = "、".join(cal_result.signals_matched)
    notes = f"{base_notes}（命中特征：{hits_desc}）" if (base_notes and hits_desc) else (
        f"命中特征：{hits_desc}" if hits_desc else base_notes
    )
    if direct_supported:
        refs = (
            list(source_refs)
            if source_refs is not None
            else [
                Evidence(
                    source="analysis-derived",
                    location="rd6_calibrated",
                    snippet=cal_result.type,
                    scope=EvidenceScope.CASE_EVIDENCE,
                )
            ]
        )
        lead = Lead(
            category=LeadCategory.CONFIG_KEY,
            value=f"应用类型研判：{cal_result.type}",
            subject=f"应用类型：{cal_result.type}",
            where_to_request=where,
            evidence_to_obtain=obtain,
            notes=notes,
            advice=ADVICE_INVESTIGATE,
            base_advice=ADVICE_INVESTIGATE,
            source_refs=refs,
        )
    else:
        if source_refs:
            refs = [
                ref
                if ref.scope is EvidenceScope.BATCH_REFERENCE
                else Evidence(
                    source=ref.source,
                    location=ref.location,
                    snippet=ref.snippet,
                    scope=EvidenceScope.BATCH_REFERENCE,
                )
                for ref in source_refs
            ]
        else:
            refs = [
                Evidence(
                    source="analysis-derived",
                    location="rd6_calibrated",
                    snippet=cal_result.type,
                    scope=EvidenceScope.BATCH_REFERENCE,
                )
            ]
        lead = Lead(
            category=LeadCategory.CONFIG_KEY,
            value=f"应用类型研判：{cal_result.type}",
            subject=f"应用类型：{cal_result.type}",
            where_to_request=where,
            evidence_to_obtain=obtain,
            notes=notes,
            confidence=Confidence.LOW,
            advice=ADVICE_REVIEW,
            base_advice=ADVICE_REVIEW,
            source_refs=refs,
        )
        apply_downgrade(lead, DOWNGRADE_EVIDENCE_SCOPE, _DERIVED_CLASSIFY_NOTE)
    report.leads.append(lead)


def classify_app(report: "Report", *, weights_path: Path | None = None) -> None:
    """聚合 report 现成信号定类，就地写 meta + 追加调证 Lead。绝不抛。

    流程：
    1) 从 report 现成字段抽取有界 RD6 特征（零重扫 DEX），运行经规范 SHA-256 校验的
       RD6 定点校准模型（区分直证特征与合并派生特征）；权重缺失或篡改时 fail-closed 回退 ``app_types.yaml``；
    2) 强制执行重打包安全闸：``repack_suspected`` 且无独立 C2/窃密证据时一律标「未定」，
       Repack suspicion is not evidence of the app category.
    3) 结合 ``app_types.yaml`` 规则与 RD6 校准结果写 ``report.meta["app_classification"]``
       并按需追加针对性调证 Lead（只追加、不改已有 Lead，不改 closure/评级上限）。
    """
    try:
        if not isinstance(getattr(report, "meta", None), dict):
            return

        features = extract_signal_features(report)
        direct_report = _build_direct_report(report)
        direct_features = extract_signal_features(direct_report)
        direct_cal_result, direct_calibrated_meta = _run_rd6_calibrated(
            direct_features, weights_path=weights_path, direct_supported=True
        )
        direct_cal_hit = (
            direct_cal_result is not None
            and direct_cal_result.produce_investigation_lead
            and not repack_guard_blocks_vector(direct_features)
        )
        cal_result, calibrated_meta = _run_rd6_calibrated(
            features,
            weights_path=weights_path,
            direct_supported=direct_cal_hit,
            expected_direct_type=(
                direct_cal_result.type
                if (direct_cal_hit and direct_cal_result is not None)
                else None
            ),
        )

        # Repack suspicion alone must not drive a category.
        if repack_guard_blocks_vector(features):
            blocked_calibrated = (
                {
                    **calibrated_meta,
                    "type": "未定",
                    "produce_investigation_lead": False,
                    "investigation": None,
                    "all_scores_bp": None,
                    "decision_kind": "heuristic_candidate",
                    "advisory_only": True,
                    "reason": "repack_suspected_without_independent_c2_or_stealer",
                }
                if calibrated_meta.get("status") == "ok"
                else calibrated_meta
            )
            _remove_prior_classifier_leads(report)
            _write_undetermined(
                report,
                reason="repack_suspected_without_independent_c2_or_stealer",
                calibrated=blocked_calibrated,
                engine="rd6_repack_guard",
            )
            return

        rules, threshold = _load_rules()
        best: _Score | None = None
        runner: _Score | None = None
        scores: list[_Score] = []
        direct_view: _SignalView | None = None
        direct_best: _Score | None = None
        direct_runner: _Score | None = None
        if rules:
            view = _build_signal_view(report)
            scores = _score_types(rules, view)
            if scores:
                # 取最高分；同分时保持 YAML 顺序（sorted 稳定）。
                scores.sort(key=lambda s: s.score, reverse=True)
                best = scores[0]
                runner = scores[1] if len(scores) > 1 and scores[1].score > 0 else None
            direct_view = _build_signal_view(
                report, include_direct=True, derived_sources=frozenset()
            )
            direct_scores = _score_types(rules, direct_view)
            if direct_scores:
                direct_scores.sort(key=lambda s: s.score, reverse=True)
                direct_best = direct_scores[0]
                direct_runner = (
                    direct_scores[1] if len(direct_scores) > 1 and direct_scores[1].score > 0 else None
                )

        yaml_hit = best is not None and best.score >= threshold
        direct_yaml_hit = direct_best is not None and direct_best.score >= threshold
        cal_hit = cal_result is not None and cal_result.produce_investigation_lead
        advisory = (
            direct_calibrated_meta
            if (direct_cal_hit or weights_path is not None)
            else (calibrated_meta if cal_hit else None)
        )

        if yaml_hit and best is not None:
            assert direct_view is not None
            best_direct = _score_rule(best.rule, direct_view)
            direct_supported = best_direct.score >= threshold
            engine = "rd6_calibrated+app_types_yaml" if (direct_cal_hit or cal_hit) else "app_types_yaml_fallback"
            if direct_yaml_hit and direct_best is not None and best.rule.name != direct_best.rule.name:
                # Direct evidence already qualifies a primary winner; never let unverified derived
                # evidence reverse the direct primary ranking or inflate the persisted corpus score.
                primary = direct_best
                primary_refs, primary_signals = _build_classification_attributions(
                    report,
                    primary,
                    direct_view=direct_view,
                    direct_supported=True,
                )
                rival_refs, rival_signals = _build_classification_attributions(
                    report,
                    best,
                    direct_view=direct_view,
                    direct_supported=False,
                )
                derived_candidate = {
                    "type": best.rule.name,
                    "score": round(best.score, 2),
                    "direct_score": round(best_direct.score, 2),
                    "signals": rival_signals,
                    "advisory_only": True,
                    "derived_only": best_direct.score < threshold,
                    "qualification": "review_only",
                    "evidence_sources": _collect_derived_sources(rival_signals),
                    "note": _DERIVED_CLASSIFY_NOTE,
                }
                _write_classification(
                    report,
                    primary,
                    direct_runner,
                    calibrated=advisory,
                    engine=engine,
                    direct_supported=True,
                    direct_score=direct_best.score,
                    signal_rows=primary_signals,
                    derived_candidate=derived_candidate,
                )
                _remove_prior_classifier_leads(report)
                _append_investigation_lead(
                    report,
                    primary,
                    source_refs=primary_refs,
                    direct_supported=True,
                )
                _append_investigation_lead(
                    report,
                    best,
                    source_refs=rival_refs,
                    direct_supported=False,
                )
                return

            source_refs, signal_rows = _build_classification_attributions(
                report,
                best,
                direct_view=direct_view,
                direct_supported=direct_supported,
            )
            _write_classification(
                report,
                best,
                runner,
                calibrated=advisory,
                engine=engine,
                direct_supported=direct_supported,
                direct_score=best_direct.score,
                signal_rows=signal_rows,
            )
            _remove_prior_classifier_leads(report)
            _append_investigation_lead(
                report,
                best,
                source_refs=source_refs,
                direct_supported=direct_supported,
            )
            return

        if direct_cal_hit and direct_cal_result is not None:
            _write_calibrated_classification(
                report,
                direct_cal_result,
                direct_calibrated_meta,
                direct_supported=True,
            )
            _remove_prior_classifier_leads(report)
            _append_calibrated_lead(
                report,
                direct_cal_result,
                direct_supported=True,
            )
            return

        if cal_hit and cal_result is not None:
            derived_refs, derived_sources = _collect_report_derived_refs(
                report,
                cal_result.type,
                features=features,
                direct_features=direct_features,
                direct_report=direct_report,
                matched_signals=cal_result.signals_matched,
            )
            _write_calibrated_classification(
                report,
                cal_result,
                calibrated_meta,
                direct_supported=False,
                derived_sources=derived_sources,
            )
            _remove_prior_classifier_leads(report)
            _append_calibrated_lead(
                report,
                cal_result,
                direct_supported=False,
                source_refs=derived_refs,
            )
            return

        if not rules and cal_result is None:
            logger.info("[classify] 无可用类型规则与校准权重，跳过分类")
            return

        undetermined_signals: list[dict[str, Any]] | None = None
        undetermined_direct_score: float | None = None
        if best is not None and best.hits and direct_view is not None:
            best_direct = _score_rule(best.rule, direct_view)
            _, undetermined_signals = _build_classification_attributions(
                report,
                best,
                direct_view=direct_view,
                direct_supported=False,
            )
            undetermined_direct_score = best_direct.score

        if best is not None:
            reason = f"最高分 {best.score:.1f} 未过阈值 {threshold:.1f}"
        elif cal_result is not None:
            reason = cal_result.reason
        else:
            reason = "无任何类型规则命中信号"
        _remove_prior_classifier_leads(report)
        _write_undetermined(
            report,
            reason=reason,
            best=best,
            runner=runner,
            calibrated=advisory,
            engine="rd6_calibrated" if cal_result is not None else "app_types_yaml_fallback",
            signal_rows=undetermined_signals,
            direct_score=undetermined_direct_score,
        )
    except Exception:  # noqa: BLE001 — 分类失败绝不炸 pipeline，report 原样返回
        logger.exception("[classify] App 类型分类异常，report 原样返回（不影响其余结果）")


# ---------------------------------------------------------------------------
# 信号视图：把 report 现成产出归一成易匹配的小结构（零重复抠取）
# ---------------------------------------------------------------------------


@dataclass
class _SignalView:
    """report 现成信号的归一视图——所有匹配都基于它，绝不回头扫 dex。"""

    perms: set[str] = field(default_factory=set)  # 权限短名（大写）
    paths_text: str = ""  # endpoint.value 拼接（小写），供 path 子串匹配
    corpus: str = ""  # 文案语料（finding 标题+描述 / lead.value / version_name / contacts 文本）
    sdks_text: str = ""  # sdks 列表拼接（小写）
    payment_kw_text: str = ""  # payment_keywords 拼接（小写）
    contact_kinds: set[str] = field(default_factory=set)  # contacts 命中的 kind
    crypto_present: bool = False  # crypto_addresses 非空
    c2_present: bool = False  # report.leads 含 is_c2


def _refs_are_direct(refs: object) -> bool:
    """Return False when explicit Evidence refs carry no direct current-case evidence."""
    if not isinstance(refs, list) or not refs:
        return True
    evidences = [item for item in refs if isinstance(item, Evidence)]
    if not evidences:
        return True
    return has_case_evidence(evidences)


def _refs_match_derived_sources(refs: object, derived_sources: frozenset[str]) -> bool:
    """Return True when non-direct refs carry at least one source in ``derived_sources``."""
    if _refs_are_direct(refs) or not derived_sources or not isinstance(refs, list):
        return False
    for item in refs:
        if not isinstance(item, Evidence):
            continue
        src = item.source.strip().casefold() if isinstance(item.source, str) else ""
        if src in derived_sources:
            return True
    return False


def _item_selected(
    refs: object,
    *,
    include_direct: bool,
    derived_sources: frozenset[str] | None,
) -> bool:
    if derived_sources is None:
        return True
    if _refs_are_direct(refs):
        return include_direct
    return _refs_match_derived_sources(refs, derived_sources)


def _endpoint_selected(
    ep: object,
    *,
    include_direct: bool,
    derived_sources: frozenset[str] | None,
) -> bool:
    return _item_selected(
        getattr(ep, "evidences", None),
        include_direct=include_direct,
        derived_sources=derived_sources,
    )


def _lead_selected(
    lead: object,
    *,
    include_direct: bool,
    derived_sources: frozenset[str] | None,
) -> bool:
    return _item_selected(
        getattr(lead, "source_refs", None),
        include_direct=include_direct,
        derived_sources=derived_sources,
    )


def _finding_selected(
    finding: object,
    *,
    include_direct: bool,
    derived_sources: frozenset[str] | None,
) -> bool:
    return _item_selected(
        getattr(finding, "evidences", None),
        include_direct=include_direct,
        derived_sources=derived_sources,
    )


def _build_classification_attributions(
    report: "Report",
    best: _Score,
    *,
    direct_view: _SignalView,
    direct_supported: bool,
) -> tuple[list[Evidence], list[dict[str, Any]]]:
    """Attribute each matched classification hit to its actual contributing source(s)."""
    derived_views: list[tuple[str, _SignalView]] | None = None
    refs: list[Evidence] = []
    signal_rows: list[dict[str, Any]] = []
    for hit in best.hits:
        sig = hit.signal
        if sig is not None and _match_signal(sig, direct_view) is not None:
            refs.append(
                Evidence(
                    source="analysis-derived",
                    location=hit.source,
                    snippet=hit.desc,
                    scope=(
                        EvidenceScope.CASE_EVIDENCE
                        if direct_supported
                        else EvidenceScope.BATCH_REFERENCE
                    ),
                )
            )
            signal_rows.append({"desc": hit.desc, "weight": hit.weight, "source": hit.source})
            continue
        if derived_views is None:
            derived_views = [
                (
                    src,
                    _build_signal_view(
                        report,
                        include_direct=False,
                        derived_sources=frozenset({src}),
                    ),
                )
                for src in ("derived-hermes", "derived-native", "external-web-observation")
            ]
        matched_sources: list[str] = []
        if sig is not None:
            for src, sub_view in derived_views:
                if _match_signal(sig, sub_view) is not None:
                    refs.append(
                        Evidence(
                            source=src,
                            location="app_classification",
                            snippet=hit.desc,
                            scope=EvidenceScope.CASE_EVIDENCE,
                        )
                    )
                    matched_sources.append(src)
        if not matched_sources:
            refs.append(
                Evidence(
                    source="analysis-derived",
                    location="app_classification",
                    snippet=hit.desc,
                    scope=EvidenceScope.BATCH_REFERENCE,
                )
            )
            provenance: str | list[str] = "non-direct-reference"
        elif len(matched_sources) == 1:
            provenance = matched_sources[0]
        else:
            provenance = matched_sources
        signal_source = provenance if isinstance(provenance, str) else ",".join(provenance)
        signal_rows.append({
            "desc": hit.desc,
            "weight": hit.weight,
            "source": signal_source,
            "derived": True,
            "provenance": provenance,
        })
    return refs, signal_rows


def _collect_derived_sources(signal_rows: list[dict[str, Any]]) -> list[str]:
    derived_sources: list[str] = []
    for row in signal_rows:
        if not row.get("derived"):
            continue
        prov = row.get("provenance")
        if isinstance(prov, str):
            derived_sources.append(prov)
        elif isinstance(prov, list):
            derived_sources.extend(str(item) for item in prov if isinstance(item, str))
    return sorted(dict.fromkeys(derived_sources))


def _build_signal_view(
    report: "Report",
    *,
    include_direct: bool = True,
    derived_sources: frozenset[str] | None = None,
) -> _SignalView:
    """从 report 抽取信号视图。每个子提取独立 try/except，单源坏不影响其余。"""
    view = _SignalView()
    meta = _safe_dict(getattr(report, "meta", None))

    # 1) 权限：短名集合（兼容 dangerous_matched 短名 与 permissions 全名）。
    if include_direct:
        try:
            view.perms = _collect_perms(meta)
        except Exception:
            logger.exception("[classify] 权限信号抽取失败，按空处理")

    # 2) 端点路径文本：endpoint.value 拼接（小写）。
    try:
        eps = getattr(report, "endpoints", None) or []
        eps = [
            ep
            for ep in eps
            if _endpoint_selected(
                ep, include_direct=include_direct, derived_sources=derived_sources
            )
        ]
        view.paths_text = " ".join(
            str(getattr(ep, "value", "") or "") for ep in eps
        ).lower()
    except Exception:
        logger.exception("[classify] 端点路径信号抽取失败，按空处理")

    # 3) 文案语料：finding 标题/描述 + lead.value + version_name + 端点 value。
    try:
        view.corpus = _build_corpus(
            report,
            meta,
            include_direct=include_direct,
            derived_sources=derived_sources,
        )
    except Exception:
        logger.exception("[classify] 文案语料抽取失败，按空处理")

    # 4) SDK 文本。
    if include_direct:
        try:
            sdks = _as_str_list(meta.get("sdks"))
            view.sdks_text = " ".join(sdks).lower()
        except Exception:
            logger.exception("[classify] SDK 信号抽取失败，按空处理")

        # 5) 支付关键字文本。
        try:
            kws = _as_str_list(meta.get("payment_keywords"))
            view.payment_kw_text = " ".join(kws).lower()
        except Exception:
            logger.exception("[classify] 支付关键字信号抽取失败，按空处理")

        # 6) contacts kind 集合（meta["contacts"] 是 dict[kind, count]）。
        try:
            contacts = meta.get("contacts")
            if isinstance(contacts, dict):
                view.contact_kinds = {
                    str(k).lower() for k, v in contacts.items() if _truthy_count(v)
                }
        except Exception:
            logger.exception("[classify] contacts 信号抽取失败，按空处理")

        # 7) 链上收款地址是否存在。
        try:
            view.crypto_present = bool(_as_str_list(meta.get("crypto_addresses")))
        except Exception:
            logger.exception("[classify] crypto_addresses 信号抽取失败，按空处理")

    # 8) is_c2：report.leads 里有「建议调证的 DOMAIN/IP」即为 True。
    try:
        leads = getattr(report, "leads", None) or []
        leads = [
            lead
            for lead in leads
            if _lead_selected(
                lead, include_direct=include_direct, derived_sources=derived_sources
            )
        ]
        view.c2_present = any(_lead_is_c2(lead) for lead in leads)
    except Exception:
        logger.exception("[classify] is_c2 信号抽取失败，按空处理")

    return view


def _collect_perms(meta: dict[str, Any]) -> set[str]:
    """归一权限为短名大写集合。

    优先用 ``dangerous_matched``（本就是短名）；同时把 ``permissions``（全名如
    android.permission.READ_SMS）取末段并入，兼容两种喂法。
    """
    perms: set[str] = set()
    for short in _as_str_list(meta.get("dangerous_matched")):
        perms.add(short.upper())
    for full in _as_str_list(meta.get("permissions")):
        # 取 . 后末段作短名（无 . 则整体）。
        short = full.rsplit(".", 1)[-1]
        if short:
            perms.add(short.upper())
    return perms


def _build_corpus(
    report: "Report",
    meta: dict[str, Any],
    *,
    include_direct: bool = True,
    derived_sources: frozenset[str] | None = None,
) -> str:
    """拼文案语料（小写）：finding 标题/描述 + lead.value + version_name + 端点 value。

    全部来自 report 现成产出，绝不重新扫 dex。
    """
    parts: list[str] = []

    for finding in getattr(report, "findings", None) or []:
        if not _finding_selected(
            finding, include_direct=include_direct, derived_sources=derived_sources
        ):
            continue
        parts.append(str(getattr(finding, "title", "") or ""))
        parts.append(str(getattr(finding, "description", "") or ""))

    for lead in getattr(report, "leads", None) or []:
        if _is_classifier_lead(lead):
            continue
        if not _lead_selected(
            lead, include_direct=include_direct, derived_sources=derived_sources
        ):
            continue
        parts.append(str(getattr(lead, "value", "") or ""))
        parts.append(str(getattr(lead, "notes", "") or ""))

    # 弱资金关键词（提现/充值/收银台/钱包余额等 strong=false）命中后只记入
    # meta["payment_keywords"]（规则名）、不再产 Lead，但其规则名仍是分类 text_any
    # （如投资理财/杀猪盘的 提现/充值/钱包）的有效文案信号源——并入语料，避免「砍弱 Lead」
    # 连带砍掉分类的文案信号导致漏判。
    if include_direct:
        for kw in _as_str_list(meta.get("payment_keywords")):
            parts.append(kw)

        vname = meta.get("version_name")
        if isinstance(vname, str):
            parts.append(vname)
        aname = meta.get("uni_app_name")
        if isinstance(aname, str):
            parts.append(aname)

    if derived_sources is None or "derived-hermes" in derived_sources:
        hermes = meta.get("hermes_analysis")
        if (
            isinstance(hermes, dict)
            and hermes.get("status") in _USABLE_DERIVED_STATUSES
            and _is_admitted_flag(hermes.get("admitted"))
        ):
            for cue in _as_str_list(hermes.get("feature_candidates")):
                parts.append(cue)
    if derived_sources is None or "derived-native" in derived_sources:
        flutter = meta.get("flutter_analysis")
        if (
            isinstance(flutter, dict)
            and flutter.get("status") in _USABLE_DERIVED_STATUSES
            and _is_admitted_flag(flutter.get("admitted"))
        ):
            for term in _as_str_list(flutter.get("business_terms"))[:128]:
                parts.append(term)

    for ep in getattr(report, "endpoints", None) or []:
        if not _endpoint_selected(
            ep, include_direct=include_direct, derived_sources=derived_sources
        ):
            continue
        parts.append(str(getattr(ep, "value", "") or ""))

    return " ".join(parts).lower()


# ---------------------------------------------------------------------------
# 打分
# ---------------------------------------------------------------------------


def _score_rule(rule: _TypeRule, view: _SignalView) -> _Score:
    """对单条类型规则累加所有命中信号。"""
    sc = _Score(rule=rule)
    for sig in rule.signals:
        hit = _match_signal(sig, view)
        if hit is not None:
            hit.signal = sig
            sc.score += hit.weight
            sc.hits.append(hit)
    return sc


def _score_types(rules: list[_TypeRule], view: _SignalView) -> list[_Score]:
    """逐类型逐信号加权累计，返回每类型一个 _Score（含命中明细）。"""
    return [_score_rule(rule, view) for rule in rules]


def _match_signal(sig: _Signal, view: _SignalView) -> _Hit | None:
    """判断一条信号是否命中。命中返回 _Hit（带来源），否则 None。

    一条信号只用一种匹配源（YAML 约定），逐种检查，命中即返回。
    """
    if sig.permission_all:
        need = {p.upper() for p in sig.permission_all}
        if need and need.issubset(view.perms):
            return _Hit(sig.weight, sig.desc, source="permissions")
        return None
    if sig.permission_any:
        if any(p.upper() in view.perms for p in sig.permission_any):
            return _Hit(sig.weight, sig.desc, source="permissions")
        return None
    if sig.path_any:
        if _contains_any(view.paths_text, sig.path_any):
            return _Hit(sig.weight, sig.desc, source="endpoints")
        return None
    if sig.text_any:
        if _contains_any(view.corpus, sig.text_any):
            return _Hit(sig.weight, sig.desc, source="findings/leads")
        return None
    if sig.sdk_any:
        if _contains_any(view.sdks_text, sig.sdk_any):
            return _Hit(sig.weight, sig.desc, source="meta.sdks")
        return None
    if sig.payment_kw_any:
        if _contains_any(view.payment_kw_text, sig.payment_kw_any):
            return _Hit(sig.weight, sig.desc, source="meta.payment_keywords")
        return None
    if sig.contact_any:
        if any(k.lower() in view.contact_kinds for k in sig.contact_any):
            return _Hit(sig.weight, sig.desc, source="meta.contacts")
        return None
    if sig.crypto_present:
        if view.crypto_present:
            return _Hit(sig.weight, sig.desc, source="meta.crypto_addresses")
        return None
    if sig.c2_present:
        if view.c2_present:
            return _Hit(sig.weight, sig.desc, source="leads.is_c2")
        return None
    return None


# ---------------------------------------------------------------------------
# 写结果
# ---------------------------------------------------------------------------


def _write_classification(
    report: "Report",
    best: _Score,
    runner: _Score | None,
    *,
    calibrated: dict[str, Any] | None = None,
    engine: str = "app_types_yaml_fallback",
    direct_supported: bool = True,
    direct_score: float | None = None,
    signal_rows: list[dict[str, Any]] | None = None,
    derived_candidate: dict[str, Any] | None = None,
) -> None:
    """写 report.meta["app_classification"]（type/score/signals/runner_up/calibrated）。"""
    resolved_signals = (
        list(signal_rows)
        if signal_rows is not None
        else [{"desc": h.desc, "weight": h.weight, "source": h.source} for h in best.hits]
    )
    payload: dict[str, Any] = {
        "type": best.rule.name,
        "score": round(best.score, 2),
        "signals": resolved_signals,
        "runner_up": _runner_up_brief(runner),
        "engine": engine,
        "heuristic_kind": "weak_yaml_rule_fallback"
        if engine == "app_types_yaml_fallback"
        else "weak_offline_calibrated_model",
        "advisory_only": not direct_supported,
    }
    if calibrated is not None:
        payload["calibrated"] = calibrated
    else:
        for key in ("engine", "heuristic_kind", "advisory_only"):
            payload.pop(key, None)
    if not direct_supported:
        payload["advisory_only"] = True
        payload["derived_only"] = True
        payload["qualification"] = "review_only"
        payload["direct_score"] = round(direct_score if direct_score is not None else 0.0, 2)
        payload["evidence_sources"] = _collect_derived_sources(resolved_signals)
        payload["note"] = _DERIVED_CLASSIFY_NOTE
    elif direct_score is not None and round(direct_score, 2) < round(best.score, 2):
        payload["direct_score"] = round(direct_score, 2)
    if derived_candidate is not None:
        payload["derived_candidate"] = derived_candidate
    report.meta["app_classification"] = payload


def _write_undetermined(
    report: "Report",
    *,
    reason: str,
    best: _Score | None = None,
    runner: _Score | None = None,
    calibrated: dict[str, Any] | None = None,
    engine: str = "app_types_yaml_fallback",
    signal_rows: list[dict[str, Any]] | None = None,
    direct_score: float | None = None,
) -> None:
    """证据不足或安全闸阻断 → 显式标「未定」，**不产硬判 Lead**。"""
    if signal_rows is not None:
        signals = list(signal_rows)
    elif best is not None:
        signals = [{"desc": h.desc, "weight": h.weight, "source": h.source} for h in best.hits]
    else:
        signals = []
    payload: dict[str, Any] = {
        "type": "未定",
        "score": round(best.score, 2) if best is not None else 0.0,
        "signals": signals,
        "runner_up": _runner_up_brief(runner),
        "reason": reason,
        # 最有可能但未过线的类型（仅供人工参考，非定论；重打包阻断时不暴露候选）。
        "top_candidate": best.rule.name if best is not None else None,
        "engine": engine,
        "heuristic_kind": "weak_offline_calibrated_model",
        "advisory_only": True,
    }
    if calibrated is not None:
        payload["calibrated"] = calibrated
    else:
        for key in ("engine", "heuristic_kind", "advisory_only"):
            payload.pop(key, None)
    derived_sources = _collect_derived_sources(signals)
    if derived_sources:
        resolved_direct = round(direct_score if direct_score is not None else 0.0, 2)
        payload["advisory_only"] = True
        payload["qualification"] = "review_only"
        payload["direct_score"] = resolved_direct
        payload["evidence_sources"] = derived_sources
        if resolved_direct <= 0.0:
            payload["derived_only"] = True
            payload["note"] = _DERIVED_CLASSIFY_NOTE
    report.meta["app_classification"] = payload


def _runner_up_brief(runner: _Score | None) -> dict[str, Any] | None:
    """次高分类型的简要（type + score），无则 None。"""
    if runner is None or runner.score <= 0:
        return None
    return {"type": runner.rule.name, "score": round(runner.score, 2)}


def _append_investigation_lead(
    report: "Report",
    best: _Score,
    *,
    source_refs: list[Evidence] | None = None,
    direct_supported: bool = True,
) -> None:
    """据类型追加针对性调证 Lead（CONFIG_KEY，带 where_to_request + evidence_to_obtain）。

    ★ 这是本模块的核心交付：不只打标签，而是产出「该向谁调什么证据」的可落地线索。
    category 复用现有最贴近的 CONFIG_KEY（不新增 LeadCategory 枚举，避免涟漪到渲染）。
    **只追加新 Lead，绝不改动已有 Lead。**
    """
    inv = best.rule.investigation
    hits_desc = "、".join(h.desc for h in best.hits)
    notes = inv.notes
    if hits_desc:
        notes = f"{notes}（命中信号：{hits_desc}）" if notes else f"命中信号：{hits_desc}"

    resolved_refs = (
        list(source_refs)
        if source_refs is not None
        else [
            Evidence(
                source="analysis-derived",
                location=hit.source,
                snippet=hit.desc,
                scope=EvidenceScope.CASE_EVIDENCE,
            )
            for hit in best.hits
        ]
    )
    lead = Lead(
        category=LeadCategory.CONFIG_KEY,
        value=f"{_LEAD_VALUE_PREFIX}：{best.rule.name}",
        subject=f"涉诈 App 类型：{best.rule.name}",
        where_to_request=inv.where_to_request,
        evidence_to_obtain=list(inv.evidence_to_obtain),
        notes=notes,
        advice=ADVICE_INVESTIGATE,
        # 分类结论是本案现有分析信号的聚合推导，不是批次参考。
        # 显式保留每条命中及其来源，使 report round-trip 后的 scope
        # 闸不会把一个正常 producer 产出的调证 Lead 当成 legacy 无证据。
        source_refs=resolved_refs,
    )
    if not direct_supported:
        lead.confidence = Confidence.LOW
        lead.advice = ADVICE_REVIEW
        lead.base_advice = ADVICE_REVIEW
        apply_downgrade(lead, DOWNGRADE_EVIDENCE_SCOPE, _DERIVED_CLASSIFY_NOTE)
    report.leads.append(lead)


# ---------------------------------------------------------------------------
# 规则加载
# ---------------------------------------------------------------------------


def _load_rules() -> tuple[list[_TypeRule], float]:
    """读 app_types.yaml → (类型规则列表, 阈值)。解析失败返回 ([], 默认阈值)。"""
    data = load_rules(_RULES_NAME)
    if not isinstance(data, dict):
        logger.warning(
            "[classify] 规则顶层应为 dict，实际 %s；无规则可用", type(data).__name__
        )
        return [], _DEFAULT_THRESHOLD

    threshold = _DEFAULT_THRESHOLD
    raw_threshold = data.get("threshold")
    if isinstance(raw_threshold, (int, float)) and not isinstance(raw_threshold, bool):
        threshold = float(raw_threshold)

    rules = _parse_types(data.get("types"))
    return rules, threshold


def _parse_types(raw: object) -> list[_TypeRule]:
    """解析 types 段为 _TypeRule 列表，跳过非法条目（记 warning，不抛）。"""
    if not isinstance(raw, list):
        if raw is not None:
            logger.warning("[classify] types 字段应为 list，实际 %s", type(raw).__name__)
        return []
    rules: list[_TypeRule] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        if not isinstance(name, str) or not name.strip():
            logger.warning("[classify] 跳过缺少 name 的类型规则：%r", entry)
            continue
        inv = _parse_investigation(entry.get("investigation"))
        signals = _parse_signals(entry.get("signals"))
        if not signals:
            logger.warning("[classify] 类型 %s 无有效信号，跳过", name)
            continue
        rules.append(_TypeRule(name=name.strip(), investigation=inv, signals=signals))
    return rules


def _parse_investigation(raw: object) -> _Investigation:
    """解析调证指向；缺失则返回空 _Investigation（Lead 字段会为空但仍产出标签 Lead）。"""
    if not isinstance(raw, dict):
        return _Investigation()
    return _Investigation(
        where_to_request=_str_or_empty(raw.get("where_to_request")),
        evidence_to_obtain=_as_str_list(raw.get("evidence_to_obtain")),
        notes=_str_or_empty(raw.get("notes")),
    )


def _parse_signals(raw: object) -> list[_Signal]:
    """解析 signals 段为 _Signal 列表，跳过无权重/无匹配源的条目。"""
    if not isinstance(raw, list):
        if raw is not None:
            logger.warning("[classify] signals 字段应为 list，实际 %s", type(raw).__name__)
        return []
    signals: list[_Signal] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        weight = entry.get("weight")
        if not isinstance(weight, (int, float)) or isinstance(weight, bool):
            continue
        sig = _Signal(
            weight=float(weight),
            desc=_str_or_empty(entry.get("desc")),
            permission_all=_as_str_list(entry.get("permission_all")),
            permission_any=_as_str_list(entry.get("permission_any")),
            path_any=_as_str_list(entry.get("path_any")),
            text_any=_as_str_list(entry.get("text_any")),
            sdk_any=_as_str_list(entry.get("sdk_any")),
            payment_kw_any=_as_str_list(entry.get("payment_kw_any")),
            contact_any=_as_str_list(entry.get("contact_any")),
            crypto_present=bool(entry.get("crypto_present", False)),
            c2_present=bool(entry.get("c2_present", False)),
        )
        # 至少一种匹配源才算有效信号。
        if _signal_has_source(sig):
            signals.append(sig)
    return signals


def _signal_has_source(sig: _Signal) -> bool:
    """信号是否声明了至少一种匹配源。"""
    return bool(
        sig.permission_all
        or sig.permission_any
        or sig.path_any
        or sig.text_any
        or sig.sdk_any
        or sig.payment_kw_any
        or sig.contact_any
        or sig.crypto_present
        or sig.c2_present
    )


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------


def _safe_dict(obj: object) -> dict[str, Any]:
    """obj 是 dict 则返回之，否则返回空 dict（兼容坏 report）。"""
    return obj if isinstance(obj, dict) else {}


def _contains_any(haystack: str, needles: list[str]) -> bool:
    """haystack（已小写）是否含 needles 任一（needle 转小写后子串匹配）。"""
    if not haystack:
        return False
    return any(n.lower() in haystack for n in needles if n)


def _truthy_count(value: object) -> bool:
    """contacts 计数是否为真（>0 的 int 或非空）。"""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value > 0
    return bool(value)


def _lead_is_c2(lead: object) -> bool:
    """安全读取 lead.is_c2（坏对象 / 无属性 → False）。"""
    try:
        return bool(getattr(lead, "is_c2", False))
    except Exception:
        return False

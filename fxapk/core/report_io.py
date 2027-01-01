"""Shared report.json loading and atomic persistence helpers."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Mapping

from fxapk.core.atomic import atomic_write_text
from fxapk.core.models import (
    ANALYSIS_STATUS_COMPLETE,
    REPORT_SCHEMA_VERSION,
    VALID_ADVICE,
    Confidence,
    Endpoint,
    Evidence,
    EvidenceScope,
    Finding,
    Lead,
    LeadAnnotations,
    LeadCategory,
    Report,
    Severity,
    endpoint_value_matches_kind,
)
from fxapk.core.evidence_scope import project_serialized_closure
from fxapk.core.json_contract import (
    parse_finite_json_float,
    reject_nonfinite_json_constant,
)
from fxapk.core.json_io import REPORT_JSON_MAX_BYTES, load_json_file
from fxapk.core.report_schema import (
    ensure_writable_report_version,
    migrate_report_payload,
)
from fxapk.core.source_status import canonicalize_report_source_status
from fxapk.report import json as report_json

logger = logging.getLogger(__name__)

_EXTENSIONS_META_KEY = "_report_top_level_extensions"

_REPORT_FIELDS = frozenset(field.name for field in fields(Report))


def _evidence_from_dict(value: object) -> Evidence:
    if not isinstance(value, Mapping):
        return Evidence(source="", location="")
    observed = value.get("observed_at")
    try:
        scope = EvidenceScope(str(value.get("scope", EvidenceScope.LEGACY_UNSPECIFIED.value)))
    except ValueError:
        scope = EvidenceScope.LEGACY_UNSPECIFIED
    provenance: dict[str, object] = {}
    raw_provenance = value.get("provenance")
    if isinstance(raw_provenance, Mapping):
        provenance = {str(key): deepcopy(item) for key, item in raw_provenance.items()}
    locator: dict[str, object] = {}
    raw_locator = value.get("locator")
    if isinstance(raw_locator, Mapping):
        locator = {str(key): deepcopy(item) for key, item in raw_locator.items()}
    status_fields = ("structure_status", "reference_status", "reachability")
    statuses: dict[str, str] = {}
    for name in status_fields:
        status_value = value.get(name)
        statuses[name] = status_value if isinstance(status_value, str) else "unknown"
    raw_suspicions = value.get("suspicions")
    if isinstance(raw_suspicions, list):
        suspicions: list[dict[str, object]] = [
            {str(key): deepcopy(item) for key, item in suspicion.items()}
            for suspicion in raw_suspicions if isinstance(suspicion, Mapping)
        ]
        if len(suspicions) != len(raw_suspicions):
            suspicions.append({"kind": "malformed_suspicion"})
    elif raw_suspicions is None or (
        isinstance(raw_suspicions, str) and not raw_suspicions
    ):
        suspicions = []
    else:
        suspicions = [{"kind": "malformed_suspicion"}]
    for name in status_fields:
        if name in value and not isinstance(value[name], str):
            suspicions.append({"kind": "malformed_evidence_fact", "field": name})
    for name in ("provenance", "locator"):
        if name in value and not isinstance(value[name], Mapping):
            suspicions.append({"kind": "malformed_evidence_fact", "field": name})
    return Evidence(
        source=str(value.get("source", "")),
        location=str(value.get("location", "")),
        snippet=str(value.get("snippet", "")),
        observed_at=observed if isinstance(observed, (int, float)) else None,
        scope=scope,
        provenance=provenance,
        locator=locator,
        **statuses,
        suspicions=suspicions,
    )


def _string_list(value: object) -> list[str]:
    return [str(item) for item in value] if isinstance(value, list) else []


def _advice_or_none(value: object, field_name: str) -> str | None:
    """读一个**档位锚点字段**：只认合法取值，其余（含缺失 / null / 乱码）一律 ``None``。

    ``base_advice`` 与 ``legacy_effective_advice`` 共用——两者取值域相同，坏数据的后果也相同。

    ★保留「没有」这个状态：``None`` 表示这个锚点不可考（旧报告），与「锚点恰好是空串」不是
      一回事，也不该被悄悄抹平成后者。

    ★只收白名单里的取值、**不做 ``str()`` 硬转**：这份数据来自磁盘，可能被手改或被别的工具
      写坏。放一个 ``"{'bad': 1}"`` 进来，它会被 :func:`models.recompute_advice` 当成锚点
      写进 ``advice``，而一致性校验还判它自洽——凭空造出一个没人认识的档位。
      非法值当作「不可考」处理：档位原样沿用报告里的 advice，行为等同旧报告，安全。
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text not in VALID_ADVICE:
        if text:
            logger.warning("report.json 里的 %s 取值非法，按不可考处理（原值不写日志）", field_name)
        return None
    return text


def _str_mapping(value: object) -> dict[str, str]:
    """读一个 ``{str: str}`` 映射；非映射 / 非字符串键值一律丢弃，绝不抛。

    ★值也必须是真字符串、不做 ``str()`` 硬转：嵌套对象被转成 ``"{'a': 1}"`` 这种字面后，
      看着像一条正常的抑制说明，实则是坏数据混进了判定输入。
    """
    if not isinstance(value, Mapping):
        return {}
    out: dict[str, str] = {}
    for key, item in value.items():
        if not (isinstance(key, str) and key.strip()):
            continue
        if not isinstance(item, str):
            continue
        out[key.strip()] = item
    return out


def _evidences(value: object) -> list[Evidence]:
    return [_evidence_from_dict(item) for item in value] if isinstance(value, list) else []


def _confidence(value: object) -> Confidence:
    try:
        return Confidence(str(value or Confidence.MEDIUM.value))
    except ValueError:
        return Confidence.MEDIUM


def _severity(value: object) -> Severity:
    try:
        return Severity(str(value or Severity.INFO.value))
    except ValueError:
        return Severity.INFO


def report_from_dict(payload: Mapping[str, object]) -> Report:
    """Reconstruct a :class:`Report` without dropping health or extension data."""
    payload = migrate_report_payload(payload)
    leads: list[Lead] = []
    raw_leads = payload.get("leads")
    for item in raw_leads if isinstance(raw_leads, list) else []:
        if not isinstance(item, Mapping):
            continue
        raw_category: str | None = None
        try:
            category = LeadCategory(str(item.get("category", "")))
        except ValueError:
            # ★不 skip：丢弃会让三个 raw 读出口（digest/letters/ioc）看得见这条 Lead、
            #   typed 重渲的出口（HTML）看不见。归入 UNKNOWN + 保留原始串，序列化写回原始串。
            raw_category = str(item.get("category", ""))
            logger.warning(
                "Unknown LeadCategory in report.json; preserved as UNKNOWN (value omitted)",
            )
            category = LeadCategory.UNKNOWN
        subject = item.get("subject")
        where = item.get("where_to_request")
        base_advice = _advice_or_none(item.get("base_advice"), "base_advice")
        legacy_advice = _advice_or_none(item.get("legacy_effective_advice"), "legacy_effective_advice")
        if base_advice is not None and legacy_advice is not None:
            # 眼下两者互斥：有判据结论就不会去拍迁移快照，所以同时出现说明这条被手改过、或
            # 经过了某个我们还不知道的写路径。**不丢弃任何一个**：计算上由
            # models.effective_advice 让 base 优先，快照原样往返留档，供人事后核对。
            #
            # ★下一刀要重审这段文案：一旦开始给旧 lead **补算** base_advice，「两个锚点并存」
            #   就成了迁移期的正常过渡态，那时再说「被手改」就不对了，得按当时的迁移策略改写。
            logger.warning(
                "report.json 的 lead 同时带 base_advice 与 legacy_effective_advice；"
                "按 base_advice 计算档位，快照原样保留（线索原值不写日志）",
            )
        leads.append(
            Lead(
                category=category,
                value=str(item.get("value", "")),
                subject=str(subject) if subject is not None else None,
                where_to_request=str(where) if where is not None else None,
                evidence_to_obtain=_string_list(item.get("evidence_to_obtain")),
                confidence=_confidence(item.get("confidence")),
                source_refs=_evidences(item.get("source_refs")),
                notes=str(item.get("notes", "")),
                advice=str(item.get("advice", "")),
                # ★必须往返：closure/letters 都从磁盘上的 report.json 走，丢了这个字段
                #   等于形态存疑的保留意见在 `case close` / `letters` 那一步凭空消失。
                shape_uncertain=bool(item.get("shape_uncertain", False)),
                # 同上：letters 靠它渲染「别发给被冒用的那家公司」的警示，丢了警示就消失。
                sni_masquerade=_string_list(item.get("sni_masquerade")),
                # ★档位的可撤销来源。旧报告没有这三个字段：两个锚点保持 None（如实表达「不可
                #   考」），``downgrades`` 为空。此时 advice 原样沿用，行为与改动前逐字一致；
                #   也不会有人据此自动解除抑制——两个锚点都没有时 models.effective_advice 返回
                #   空串，算不出该恢复到哪一档。要等它被 apply_downgrade 碰过、拍下迁移快照，
                #   才具备撤销能力。
                base_advice=base_advice,
                downgrades=_str_mapping(item.get("downgrades")),
                legacy_effective_advice=legacy_advice,
                raw_category=raw_category,
            ).with_report_annotations(LeadAnnotations.from_row(item))
        )

    endpoints: list[Endpoint] = []
    raw_endpoints = payload.get("endpoints")
    mismatched_endpoints = 0
    for item in raw_endpoints if isinstance(raw_endpoints, list) else []:
        if not isinstance(item, Mapping):
            continue
        value = str(item.get("value", ""))
        kind = str(item.get("kind", ""))
        if not endpoint_value_matches_kind(value, kind):
            mismatched_endpoints += 1
        enrichment = item.get("enrichment")
        endpoints.append(
            Endpoint(
                value=value,
                kind=kind,
                evidences=_evidences(item.get("evidences")),
                is_cleartext=bool(item.get("is_cleartext", False)),
                is_private=bool(item.get("is_private", False)),
                is_suspicious=bool(item.get("is_suspicious", False)),
                enrichment=dict(enrichment) if isinstance(enrichment, Mapping) else {},
            )
        )
    if mismatched_endpoints > 0:
        logger.warning(
            "report 中有 %d 个 ip/domain 端点的值不符合其 kind，已保留但富化时将跳过",
            mismatched_endpoints,
        )

    findings: list[Finding] = []
    raw_findings = payload.get("findings")
    for item in raw_findings if isinstance(raw_findings, list) else []:
        if not isinstance(item, Mapping):
            continue
        findings.append(
            Finding(
                id=str(item.get("id", "")),
                title=str(item.get("title", "")),
                severity=_severity(item.get("severity")),
                category=str(item.get("category", "")),
                description=str(item.get("description", "")),
                recommendation=str(item.get("recommendation", "")),
                evidences=_evidences(item.get("evidences")),
                references=_string_list(item.get("references")),
                analyzer=str(item.get("analyzer", "")),
                confidence=_confidence(item.get("confidence")),
                kind=str(item.get("kind", "inference")),
            )
        )

    raw_meta = payload.get("meta")
    meta = dict(raw_meta) if isinstance(raw_meta, Mapping) else {}
    if isinstance(raw_meta, Mapping) and isinstance(raw_meta.get("closure"), Mapping):
        meta["closure"] = project_serialized_closure(payload)
    extensions = {str(key): value for key, value in payload.items() if key not in _REPORT_FIELDS}
    if extensions:
        existing = meta.get(_EXTENSIONS_META_KEY)
        merged = dict(existing) if isinstance(existing, Mapping) else {}
        merged.update(extensions)
        meta[_EXTENSIONS_META_KEY] = merged

    raw_analyzers = payload.get("analyzer_status")
    raw_enrichers = payload.get("enricher_status")
    # An explicit null marks unknown health; only omission uses legacy defaults.
    analysis_status = payload.get("analysis_status", ANALYSIS_STATUS_COMPLETE)
    raw_completeness = payload.get("completeness", 1.0)
    completeness = None if raw_completeness is None else 1.0
    if isinstance(raw_completeness, (int, float)):
        completeness = float(raw_completeness)
    report = Report(
        package_name=str(payload.get("package_name", "")),
        meta=meta,
        leads=leads,
        endpoints=endpoints,
        findings=findings,
        analyzer_status=[dict(item) for item in raw_analyzers if isinstance(item, Mapping)]
        if isinstance(raw_analyzers, list)
        else [],
        enricher_status=[dict(item) for item in raw_enrichers if isinstance(item, Mapping)]
        if isinstance(raw_enrichers, list)
        else [],
        schema_version=str(payload.get("schema_version", REPORT_SCHEMA_VERSION)),
        analysis_status=str(analysis_status) if analysis_status is not None else None,
        completeness=completeness,
        critical_failures=_string_list(payload.get("critical_failures")),
        skipped_analyzers=_string_list(payload.get("skipped_analyzers")),
    )
    # External consumers see one canonical five-state provider contract even
    # when the persisted input was written by an older string-valued writer.
    # Canonicalize every endpoint (including resolved-IP children) at the load
    # boundary so no typed consumer can accidentally materialize the legacy
    # shape again.
    canonicalize_report_source_status(report)
    # 旧版/外部报告可能已有“建议调证”物化档位；scope 迁移后立即按直接证据资格重算，
    # 避免 typed load → case close 这条路径继续沿用批次参考升级出来的旧档位。
    from fxapk.core.leads import quarantine_reference_only_leads

    quarantine_reference_only_leads(report.leads, report.endpoints)
    return report


def load_report_payload(path: str | Path) -> dict[str, object]:
    """Read report JSON without applying the typed model's legacy defaults."""
    payload = load_json_file(
        Path(path),
        limit=REPORT_JSON_MAX_BYTES,
        parse_constant=reject_nonfinite_json_constant,
        parse_float=parse_finite_json_float,
    )
    if not isinstance(payload, dict):
        raise ValueError("report root must be an object")
    return payload


def load_report(path: str | Path) -> Report:
    """Load a UTF-8 report JSON object and reconstruct its typed model."""
    return report_from_dict(load_report_payload(path))


@dataclass(frozen=True, slots=True)
class _NullAnalysisHealth:
    analysis_status: bool
    completeness: bool


def load_report_for_update(path: str | Path) -> tuple[Report, _NullAnalysisHealth]:
    """Read a report and remember explicit unknowns for an in-place rewrite."""
    payload = load_report_payload(path)
    null_health = _NullAnalysisHealth(
        analysis_status="analysis_status" in payload and payload["analysis_status"] is None,
        completeness="completeness" in payload and payload["completeness"] is None,
    )
    return report_from_dict(payload), null_health


def write_report(
    report: Report,
    path: str | Path,
    *,
    render_existing_html: bool = True,
    atomic_html_refresh: bool = False,
    on_json_written: Callable[[Path], None] | None = None,
    on_html_written: Callable[[Path], None] | None = None,
    preserve_null_health: _NullAnalysisHealth | None = None,
) -> list[str]:
    """Atomically replace JSON, acknowledge it, then refresh an existing sibling HTML."""
    ensure_writable_report_version(report.schema_version)
    report.schema_version = REPORT_SCHEMA_VERSION
    canonicalize_report_source_status(report)
    payload = report_json.to_dict(report)
    if preserve_null_health is not None:
        # Compatibility defaults in the model are not observed analysis health.
        if preserve_null_health.analysis_status:
            payload["analysis_status"] = None
        if preserve_null_health.completeness:
            payload["completeness"] = None
    meta = payload.get("meta")
    extensions = meta.pop(_EXTENSIONS_META_KEY, {}) if isinstance(meta, dict) else {}
    if isinstance(extensions, Mapping):
        payload.update({str(key): value for key, value in extensions.items() if key not in payload})
    raw = json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False)

    target = Path(path)
    atomic_write_text(target, raw)
    if on_json_written is not None:
        on_json_written(target)

    written = [str(target)]
    html_path = target.with_suffix(".html")
    if render_existing_html and html_path.is_file():
        from fxapk.report import html as report_html

        if atomic_html_refresh:
            # Keep HTML's existing platform newline convention. Replace only
            # this output entry; do not stream new bytes through an alias.
            atomic_write_text(
                html_path, report_html.render_to_string(report), newline=None, on_replaced=on_html_written,
            )
        else:
            report_html.render(report, str(html_path))
            if on_html_written is not None:
                on_html_written(html_path)
        written.append(str(html_path))
    return written


__all__ = ["load_report", "load_report_for_update", "load_report_payload", "report_from_dict", "write_report"]

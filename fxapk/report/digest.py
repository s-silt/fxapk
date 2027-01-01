"""把 report.json 压成 **AI agent（agent-agnostic）/ 程序友好** 的紧凑摘要（compact digest）。

report.json 完整但冗长（端点全表 / 技术附录 / 富化原始数据），AI agent（Codex）逐字解析既费
token 又难抓重点。本模块抽出按优先级排序的候选线索与计数摘要，键名稳定、结构扁平，供低 token
摘要分流与回查定位。digest 不替代 canonical report 或原始 evidence；正式结论与调证动作必须回查。
纯函数（report dict → digest dict），绝不抛。
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

from fxapk.core.coverage import collect_coverage
from fxapk.core.visibility import (
    _CLAIM_LABELS,
    PERSISTED_VISIBILITY_INVALID_NOTE,
    VIS_UNKNOWN,
    java_recovery_summary,
    java_scan_counts,
    normalize_saved_visibility_level,
    persisted_visibility_containers_valid,
    project_persisted_visibility,
)
from fxapk.core.admission import evaluate_usage
from fxapk.core.evidence_scope import (
    lead_evidence_context,
    project_serialized_closure,
    project_serialized_leads,
    serialized_lead_case_evidence_refs,
)
from fxapk.core.secrets import is_secret_config_value
from fxapk.core.leads import (
    _overseas_target_coverage,
    _project_overseas_profiles,
    is_redacted_cloud_provider_credential_value,
    order_admitted_lead_reviews,
    parse_cloud_provider_hit_value,
)
from fxapk.core.web_observations import digest_web_observations
from fxapk.core.native_handoff import project_native_handoff
from fxapk.core.web_observation_plan import project_plan_for_digest
from fxapk.core.web_supplement import project_for_digest
from fxapk.core.appframework import project_static_detection
from fxapk.core.models import (
    ANALYSIS_STATUS_COMPLETE,
    ANALYSIS_STATUS_FAILED,
    ANALYSIS_STATUS_PARTIAL,
    OBSERVED_CONTACT_SOURCES,
    EvidenceScope,
    display_lead_category,
)
from fxapk.core.redact import _URL_SCHEME_RE, redact_url, redact_value, scrub_pii, scrub_urls
from fxapk.core.restore import restore_index, restored_sources_for
from fxapk.report.diagnostics import (
    closure_status_for_display,
    compact_capture_safety,
    compact_request_targets,
)

# 排序优先级：建议调证 > 待核 > 无需调证；同档高可信在前；C2 在前。
_ADVICE_RANK = {"建议调证": 0, "待核": 1, "无需调证": 2}
_CONF_RANK = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2}
_UI_OBSERVATION_STATUSES = frozenset({"complete", "partial", "failed", "unavailable", "skipped", "unknown"})
_WIN_USER_PATH_PREFIX_RE = re.compile(
    r"""(?i)(?:[a-z]:[\\/]+users[\\/]+|\\\\[^\\/\s"']+\\+(?:[a-z]\$\\+)?users\\+|/(?:home|users)/)"""
)
_WIN_USER_TRAIL_RE = re.compile(
    r"""[\\/\r\n"<>|;:]|'(?=$|[\s,;)\]])|(?<!\s)\s+(?:--?|/|[a-zA-Z]:[\\/]|\\\\|[a-zA-Z][a-zA-Z0-9+.-]*://)"""
)
_HEX_FP_RE = re.compile(r"^[0-9a-fA-F]+$")
_SKIP_SAFE_RE = re.compile(r"[A-Za-z0-9_.:+\-\u4e00-\u9fff]{1,160}")
_SKIP_HASH_FORM_RE = re.compile(
    r"(?i:md5:)?[0-9a-fA-F]{32}|(?i:sha-?1:)?[0-9a-fA-F]{40}|(?i:sha-?256:)?[0-9a-fA-F]{64}"
    r"|(?i:sha-?384:)?[0-9a-fA-F]{96}|(?i:sha-?512:)?[0-9a-fA-F]{128}"
)
_SKIP_PII_VALUE_RE = re.compile(
    r"(?<!\d)(?:(?:00)?86)?1[3-9]\d{9}(?!\d)"
    r"|(?<!\d)(?:\d{17}[\dXx]|\d{16,19})(?!\d)"
)
_OBJECT_STORE_URL_RE = re.compile(r'(?i)(?<![A-Za-z0-9_])(?:s3|gs|oss|cos|obs)://[^\s"<>\`]+')
_OTP_KEY_NAMES = frozenset({
    "otp", "sms_code", "smscode", "verify_code", "verifycode", "vcode", "passcode",
})
_OTP_DIGITS_RE = re.compile(r"^\s*\d{4,8}\s*$")
_OTP_KV_RE = re.compile(
    r"""(?i)((?:["']?(?<![A-Za-z0-9_])(?:otp|sms_code|smscode|verify_code|verifycode|vcode|passcode)(?![A-Za-z0-9_])["']?\s*[:=]\s*["']?"""
    r"""|验证码["']?\s*[:：=]?\s*["']?))\d{4,8}(?!\d)"""
)
_TELEGRAM_BOT_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])((?i:bot))?\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"
)
_URL_TOK_DELIMS = frozenset(" \t\r\n\"'<>(){}=,")
_MAX_SCRUB_DEPTH = 64
_SCRUB_SKIP_KEYS = frozenset({
    "sha256",
    "source_sha256",
    "claims_sha256",
    "certificate_sha256",
    "artifact_sha256",
    "manifest_sha256",
    "check_id",
    "digest",
    "attempted_digest",
    "imphash",
    "cdhash",
    "chain_hash",
    "prev_hash",
    "status",
    "kind",
    "role",
    "provider_role",
    "cert_type",
    "source",
    "claim",
    "id",
    "severity",
    "query_time_status",
    "legal_request_channel_status",
    "incident_time_correlation",
    "license_no",
    "return_id",
})


def _redact_user_paths(text: str) -> str:
    """Redact full user-directory segments (including spaces/apostrophes) while keeping trailing flags."""
    low = text.lower()
    if "users" not in low and "/home/" not in low:
        return text
    out: list[str] = []
    pos = 0
    scan_i = 0
    tok_start = 0
    tok_cached = -1
    tok_is_scrubbed_url = False
    for match in _WIN_USER_PATH_PREFIX_RE.finditer(text):
        start, end = match.span()
        if start < pos:
            continue
        if text[start] == "/":
            for idx in range(start - 1, scan_i - 1, -1):
                if text[idx] in _URL_TOK_DELIMS:
                    tok_start = idx + 1
                    break
            scan_i = start
            if tok_cached != tok_start:
                tok_cached = tok_start
                tok_is_scrubbed_url = _URL_SCHEME_RE.match(text, tok_start) is not None
            if tok_is_scrubbed_url:
                continue
        quote_before = text[start - 1] if start > 0 and text[start - 1] in {"'", '"'} else ""
        stop_m = _WIN_USER_TRAIL_RE.search(text, end)
        seg_end = stop_m.start() if stop_m is not None else len(text)
        if quote_before == "'":
            q_idx = text.find("'", end, seg_end)
            if q_idx != -1:
                seg_end = q_idx
        if seg_end <= end:
            continue
        out.append(text[pos:end])
        out.append("[REDACTED]")
        pos = seg_end
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


def _dedup_strs(items: list[str]) -> list[str]:
    """保序去重非空字符串，仅压掉完全重复项、不删减不同条目。"""
    return list(dict.fromkeys(item for item in items if item.strip()))


def _lead_sort_key(lead: dict[str, Any]) -> tuple[int, int, int, str]:
    return (
        _ADVICE_RANK.get(str(lead.get("advice") or ""), 3),
        _CONF_RANK.get(str(lead.get("confidence") or ""), 3),
        0 if lead.get("is_c2") else 1,
        str(lead.get("category") or ""),
    )


def _redact_object_store_urls(text: str) -> str:
    """Redact object-store URIs without truncating on interior apostrophes unless single-quoted."""
    out: list[str] = []
    pos = 0
    for m in _OBJECT_STORE_URL_RE.finditer(text):
        start, end = m.span()
        if start > 0 and text[start - 1] == "'":
            q_idx = text.find("'", start, end)
            if q_idx != -1:
                end = q_idx
        out.append(text[pos:start])
        out.append(redact_url(text[start:end]))
        pos = end
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


def _scrub_text_value(
    text: str,
    pii_flag: list[bool] | None = None,
    *,
    scrub_url: bool = True,
    scrub_user_path: bool = True,
) -> str:
    """Apply ``scrub_urls`` first, then OTP/``scrub_pii``, then user-directory path redaction."""
    cleaned = text
    if scrub_url and "://" in cleaned:
        cleaned, _ = scrub_urls(cleaned)
        if _OBJECT_STORE_URL_RE.search(cleaned) is not None:
            cleaned = _redact_object_store_urls(cleaned)
    cleaned = _TELEGRAM_BOT_TOKEN_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned, otp_hits = _OTP_KV_RE.subn(r"\1[REDACTED]", cleaned)
    if otp_hits and pii_flag is not None:
        pii_flag[0] = True
    cleaned, hit = scrub_pii(cleaned)
    if hit and pii_flag is not None:
        pii_flag[0] = True
    if scrub_user_path:
        cleaned = _redact_user_paths(cleaned)
    return cleaned


def _is_url_like(text: str) -> bool:
    return "://" in text or text.lstrip().startswith("//")


def _redact_url_like(text: str) -> str:
    """含 ``?``/``#``/``@``/``;`` 的 URL（含协议相对 URL）经 ``redact_url``；其余原样。"""
    stripped = text.strip()
    if any(ch in stripped for ch in "?#@;"):
        if stripped.startswith("//"):
            rendered = redact_url("https:" + stripped)
            return rendered[len("https:"):] if rendered.startswith("https://") else rendered
        if "://" in stripped:
            return redact_url(stripped)
    return text


def _scrub_url_like_value(text: str, pii_flag: list[bool] | None) -> str:
    """线索 value：URL 先经 ``_redact_url_like``，再做除 URL 外的同一套清洗。"""
    return _scrub_text_value(_redact_url_like(text), pii_flag, scrub_url=False)


def _strip_invalid_service_operators(raw_closure: object, scrubbed_closure: object) -> None:
    """Drop ``actual_service_operator`` from a scrubbed target if the raw evidence failed validation."""
    from fxapk.core.attribution import validate_verified_service_operator

    if not isinstance(raw_closure, dict) or not isinstance(scrubbed_closure, dict):
        return
    raw_targets = raw_closure.get("targets")
    sc_targets = scrubbed_closure.get("targets")
    if not isinstance(raw_targets, list) or not isinstance(sc_targets, list):
        return
    stack: list[tuple[object, object]] = list(zip(raw_targets, sc_targets))
    while stack:
        raw_t, sc_t = stack.pop()
        if not isinstance(raw_t, dict) or not isinstance(sc_t, dict):
            continue
        raw_op = raw_t.get("actual_service_operator")
        raw_ev = raw_op.get("evidence") if isinstance(raw_op, dict) else None
        if validate_verified_service_operator(raw_ev) is None:
            sc_t.pop("actual_service_operator", None)
        raw_children = raw_t.get("resolved_ip_targets")
        sc_children = sc_t.get("resolved_ip_targets")
        if isinstance(raw_children, list) and isinstance(sc_children, list):
            stack.extend(zip(raw_children, sc_children))


def _is_structured_otp_value(value: object) -> bool:
    if isinstance(value, str):
        return _OTP_DIGITS_RE.fullmatch(value) is not None
    if type(value) is int:
        return 1000 <= value <= 99_999_999
    return False


def _scrub_structure(
    obj: Any,
    pii_flag: list[bool] | None = None,
    *,
    _depth: int = 0,
    _seen: set[int] | None = None,
) -> Any:
    """Recursively scrub strings inside digest projection blocks while preserving digests/enums."""
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    if isinstance(obj, str):
        if len(obj) in (32, 40, 64) and _HEX_FP_RE.fullmatch(obj) is not None:
            return obj
        return _scrub_text_value(obj, pii_flag)
    if _depth >= _MAX_SCRUB_DEPTH:
        return "[REDACTED]"
    seen = _seen if _seen is not None else set()
    obj_id = id(obj)
    if obj_id in seen:
        return "[REDACTED]"
    if isinstance(obj, dict):
        seen.add(obj_id)
        try:
            out: dict[Any, Any] = {}
            for k, v in obj.items():
                otp_value = (
                    isinstance(k, str)
                    and (k.strip().lower() in _OTP_KEY_NAMES or k.strip().endswith("验证码"))
                    and _is_structured_otp_value(v)
                )
                if otp_value and pii_flag is not None:
                    pii_flag[0] = True
                if (
                    not otp_value
                    and isinstance(k, str)
                    and k in _SCRUB_SKIP_KEYS
                    and isinstance(v, str)
                    and _SKIP_SAFE_RE.fullmatch(v) is not None
                    and (_SKIP_HASH_FORM_RE.fullmatch(v) is not None or _SKIP_PII_VALUE_RE.search(v) is None)
                    and _TELEGRAM_BOT_TOKEN_RE.search(v) is None
                    and _OTP_KV_RE.search(v) is None
                ):
                    out[k] = v
                else:
                    clean_k = _scrub_text_value(k, pii_flag) if isinstance(k, str) else k
                    if isinstance(clean_k, str) and clean_k in out:
                        # 脱敏后不同原键可能收敛为同一显示键（如不同宿主机目录被抹成同一占位）。
                        # 加确定性后缀避免后写覆盖前写，保住计数条目数量与合计。
                        suffix = 2
                        candidate = f"{clean_k}#{suffix}"
                        while candidate in out:
                            suffix += 1
                            candidate = f"{clean_k}#{suffix}"
                        clean_k = candidate
                    out[clean_k] = (
                        "[REDACTED]" if otp_value else _scrub_structure(v, pii_flag, _depth=_depth + 1, _seen=seen)
                    )
            return out
        finally:
            seen.discard(obj_id)
    if isinstance(obj, list):
        seen.add(obj_id)
        try:
            return [
                _scrub_structure(item, pii_flag, _depth=_depth + 1, _seen=seen)
                for item in obj
            ]
        finally:
            seen.discard(obj_id)
    if isinstance(obj, tuple):
        seen.add(obj_id)
        try:
            return [
                _scrub_structure(item, pii_flag, _depth=_depth + 1, _seen=seen)
                for item in obj
            ]
        finally:
            seen.discard(obj_id)
    return _scrub_text_value(str(obj), pii_flag)


def _scrub_field(text: object, flag: list[bool]) -> object:
    """redact 模式下对单个自由文本字段先抹嵌入式 URL 敏感段，再抹结构化 PII 与用户目录路径；PII 命中即置 flag。None 保持 None。"""
    if text is None:
        return None
    return _scrub_text_value(str(text), flag)


def _runtime_flags(lead: dict[str, Any]) -> tuple[bool, bool]:
    refs = lead.get("source_refs")
    direct_sources: list[str] = []
    if isinstance(refs, list):
        for ref in refs:
            if not isinstance(ref, dict):
                continue
            if (
                str(ref.get("scope", EvidenceScope.LEGACY_UNSPECIFIED.value))
                != EvidenceScope.CASE_EVIDENCE.value
            ):
                continue
            direct_sources.append(str(ref.get("source", "")))
    return (
        any(source.startswith("runtime") for source in direct_sources),
        any(source in OBSERVED_CONTACT_SOURCES for source in direct_sources),
    )


def _compact_lead(
    lead: dict[str, Any],
    redact: bool,
    pii_flag: list[bool],
    restored_sources: set[str] | None = None,
) -> dict[str, Any]:
    """单条线索压成扁平稳定字段（去掉 source_refs 等冗长内部结构）。

    ``redact=True``（``build_digest`` 的默认值，由调用方传入——本函数自己没有默认参数）：
    高敏类别（钱包私钥/凭据/个人隐私数据/加密配方）的 value 按类别脱敏；并对 subject / notes /
    where_to_request / evidence_to_obtain 等**本条 lead 自己的自由文本**兜底抹结构化 PII
    （不依赖类别标注是否正确，防个人手机号/证件号绕过脱敏进云端 agent）。

    ★本函数处理单条 lead 字段；``build_digest(..., redact=True)`` 还会同步对 ``findings``、
      ``visibility``、``closure``、``overseas_targets``、``control_chains`` 等投影段的
      URL/PII/宿主机用户目录路径执行统一脱敏（先 ``scrub_urls`` 后 ``scrub_pii``）。
    """
    restored_sources = restored_sources or set()
    category = lead.get("category")
    value = lead.get("value")
    subject = lead.get("subject")
    where = lead.get("where_to_request")
    notes = lead.get("notes") or ""
    if isinstance(notes, str) and "\n" in notes:
        notes = "\n".join(dict.fromkeys(line for line in notes.splitlines() if line.strip()))
    evidence: list[Any] = []
    seen_evidence: set[str] = set()
    for item in _list(lead.get("evidence_to_obtain")):
        if isinstance(item, str):
            if not item.strip() or item in seen_evidence:
                continue
            seen_evidence.add(item)
        evidence.append(item)
    raw_downgrades = lead.get("downgrades")
    downgrades: dict[str, Any] = {
        str(k): str(v) for k, v in sorted(raw_downgrades.items(), key=lambda pair: str(pair[0]))
    } if isinstance(raw_downgrades, dict) else {}
    if redact:
        cat_upper = category.strip().upper() if isinstance(category, str) else ""
        if cat_upper == "BACKEND_CREDENTIAL" and isinstance(value, str):
            parsed_cloud = parse_cloud_provider_hit_value(value)
            if parsed_cloud is not None:
                provider_id, cfg_key, _raw = parsed_cloud
                value = f"{provider_id}:{cfg_key}=[REDACTED]"
            elif is_redacted_cloud_provider_credential_value(value):
                value = value.strip()
            else:
                value = redact_value(cat_upper, value)
        elif cat_upper == "CONFIG_KEY" and isinstance(value, str):
            cfg_key, sep, cfg_val = value.partition("=")
            if sep and not _is_url_like(cfg_key):
                if is_secret_config_value(cfg_key, cfg_val):
                    value = f"{_scrub_text_value(cfg_key, pii_flag)}=[REDACTED]"
                else:
                    value = _scrub_text_value(f"{cfg_key}={_redact_url_like(cfg_val)}", pii_flag, scrub_url=False)
            else:
                value = _scrub_url_like_value(value, pii_flag)
        elif cat_upper == "PAYMENT" and isinstance(value, str):
            value = _scrub_url_like_value(value, pii_flag) if _is_url_like(value) else _scrub_text_value(value, pii_flag)
        else:
            value = redact_value(cat_upper, value)
            if isinstance(value, str) and _is_url_like(value):
                value = _scrub_url_like_value(value, pii_flag)
        if isinstance(value, str) and _TELEGRAM_BOT_TOKEN_RE.search(value) is not None:
            value = _TELEGRAM_BOT_TOKEN_RE.sub(r"\1[REDACTED]", value)
        if isinstance(value, str):
            value, otp_hits = _OTP_KV_RE.subn(r"\1[REDACTED]", value)
            if otp_hits:
                pii_flag[0] = True
        subject = _scrub_field(subject, pii_flag)
        where = _scrub_field(where, pii_flag)
        notes = _scrub_field(notes, pii_flag)
        evidence = [_scrub_field(item, pii_flag) for item in evidence]
        downgrades = {k: _scrub_field(v, pii_flag) or "" for k, v in downgrades.items()}
    runtime_seen, runtime_contact = _runtime_flags(lead)
    return {
        # 未识别类别显式标注（raw_category 见 Lead.raw_category）；已知类别原样。
        "category": display_lead_category(category, lead.get("raw_category")),
        "value": value,
        "subject": subject,
        "advice": lead.get("advice"),
        "confidence": lead.get("confidence"),
        "is_c2": bool(lead.get("is_c2")),
        # 宽口径「动态侧出现」；严一档的「observed-contact 真接触」另给 is_runtime_contact，
        # 供下游筛选/研判分层——勿把仅 is_runtime_seen（含手编 runtime-derived）当「实连/确认 C2」。
        "is_runtime_seen": runtime_seen,
        "is_runtime_contact": runtime_contact,
        "evidence_admission": lead.get("evidence_admission"),
        "model_summary_admission": lead.get("model_summary_admission"),
        "where_to_request": where,
        "evidence_to_obtain": evidence,
        "notes": notes,
        # ★档位的抑制来源（{来源 id: 原因}）。降档原因不再拼进 notes——digest 的主要读者按
        #   工作流是 AI，它要判断「这条为什么被压着、能不能放回」，靠的就是这个字段；漏了它，
        #   压档在 AI 眼里就成了无来由的档位。
        "downgrades": downgrades,
        # ★这条档位是不是**被人放行**过（而不是判据说它干净）。必须显式呈现：手改 advice 会被
        #   closure 的一致性守卫挡下，手塞一条墓碑则不会——不呈现就等于给绕过守卫留了一条更
        #   安静的路。墓碑不做真伪校验，可见性是这里唯一站得住的保证。
        "manually_restored": sorted(restored_sources),
    }


#: role display order for the network_attribution digest block (behavioral-deception
#: and origin findings first; edge last as it is closest to a mere resource fact).
_ROLE_RANK = {
    "cloaking_edge_node": 0,
    "origin_candidate": 1,
    "domestic_relay_candidate": 2,
    "edge_candidate": 3,
}


def _list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def project_offline_model_review(report: dict[str, Any]) -> dict[str, Any]:
    """Project bounded advisory summaries from saved reports."""
    review: dict[str, Any] = {}
    raw_meta = report.get("meta")
    meta = raw_meta if isinstance(raw_meta, dict) else {}
    classification = meta.get("app_classification")
    calibrated = classification.get("calibrated") if isinstance(classification, dict) else None
    if (
        isinstance(calibrated, dict)
        and isinstance(calibrated.get("advisory_only"), bool)
        and calibrated.get("heuristic_kind") == "weak_offline_calibrated_model"
        and calibrated.get("status") in ("ok", "unavailable")
    ):
        review["rd6"] = {"status": calibrated["status"]}

    certificates = _list(meta.get("certificates"))
    certificate_scan_limit = 128
    hint_count = 0
    for certificate in certificates[:certificate_scan_limit]:
        if not isinstance(certificate, dict):
            continue
        hint = certificate.get("template_review_hint")
        if isinstance(hint, dict) and hint.get("advisory_only") is True:
            label = hint.get("predicted_label")
            if isinstance(label, str) and label.strip():
                hint_count += 1
    if hint_count:
        review["rd11"] = {
            "recorded_hint_count": hint_count,
            "scan_truncated": len(certificates) > certificate_scan_limit,
            "advisory_only": True,
            "establishes_identity": False,
        }

    endpoints = _list(report.get("endpoints"))
    endpoint_scan_limit = 2000
    candidates = exemptions = 0
    for endpoint in endpoints[:endpoint_scan_limit]:
        if not isinstance(endpoint, dict) or endpoint.get("kind") != "domain":
            continue
        enrichment = endpoint.get("enrichment")
        if not isinstance(enrichment, dict):
            continue
        morphology = enrichment.get("algo_domain_morphology")
        if isinstance(morphology, dict):
            candidates += morphology.get("is_algo_subdomain") is True
            exemptions += morphology.get("cloud_or_dynamic_exempt") is True
    if candidates or exemptions:
        review["rd9"] = {
            "recorded_candidate_count": candidates,
            "recorded_exemption_count": exemptions,
            "scan_truncated": len(endpoints) > endpoint_scan_limit,
        }

    repack = meta.get("repack_identity")
    if isinstance(repack, dict):
        status = repack.get("prefix_isolation_status")
        if status in ("available", "unavailable_dex_blind", "unavailable_prefix_scan") or (
            status == "no_prefixes" and review
        ):
            rd8: dict[str, Any] = {"status": status}
            if status == "available":
                prefixes = repack.get("isolated_package_prefix_candidates")
                if isinstance(prefixes, list):
                    rd8["recorded_candidate_count"] = min(len(prefixes), 32)
                    rd8["count_capped"] = len(prefixes) > 32
            review["rd8"] = rd8

    if review:
        review["decision_kind"] = "heuristic_candidate"
        review["review_only"] = True
    return review


#: 完整性红旗阈值（低于即在 digest 顶部告警）。取值是判断权衡：
#:  · 分析完整度 <0.8 = 超两成分析器报错，结论基础明显残缺；
#:  · 富化命中率 <0.5 = 过半富化尝试失败（限速/源没跑全），AGENTS.md 明言此时勿据残缺证据下结论。
_COMPLETENESS_WARN = 0.8
_ENRICH_WARN = 0.5


def _finite_num_or_none(value: object) -> float | None:
    """有限实数 → float；bool / 非数 / NaN / inf → None（codex P1：NaN 不得绕过阈值伪装可靠）。"""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        f = float(value)
    except OverflowError:
        # Valid JSON integers can exceed the representable float range.
        return None
    return f if math.isfinite(f) else None


def _nonneg_count(value: object) -> int | None:
    """非负有限整数计数；bool / 负 / 非有限 / 非整 / 脏类型（如 "bad"）→ None（跳过，绝不 int() 抛，codex P0）。"""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float):
        if not math.isfinite(value) or value < 0 or value != int(value):
            return None
        return int(value)
    return None  # 字符串等脏类型：跳过而非 int() 抛（守 build_digest「绝不抛」契约）


def _integrity(report: dict[str, Any]) -> dict[str, Any]:
    """run 级完整性红旗（codex #4）：聚合分析完整度 / 关键分析器失败 / 富化命中率，低于阈值即出 warnings。

    ★把此前只散在 analyzer_status/enricher_status 里、靠人肉判断的「本次结果是否可信」升为**工具级主动告警**——
    ``reliable=False`` + ``warnings`` 让消费方（Agent/研判）不再据残缺证据下结论。纯读既有 status，不新增采集。
    ★绝不抛（codex P0/P1）：脏报告（``attempted:"bad"`` / NaN completeness / ``ok>attempted``）降低可靠性并告警，
      而非崩溃或伪装可靠。
    """
    warnings: list[str] = []
    status = report.get("analysis_status")
    if not isinstance(status, str) or status not in (
        ANALYSIS_STATUS_COMPLETE, ANALYSIS_STATUS_PARTIAL, ANALYSIS_STATUS_FAILED, "unknown"
    ):
        status = None
    raw_completeness = report.get("completeness")
    completeness = _finite_num_or_none(raw_completeness)
    if completeness is not None:
        if not (0.0 <= completeness <= 1.0):
            warnings.append(f"分析完整度 {completeness} 越界（应在 [0,1]）：报告数据异常，结果不可信")
        elif completeness < _COMPLETENESS_WARN:
            warnings.append(f"分析完整度 {completeness} 低于 {_COMPLETENESS_WARN}：部分分析器失败，结论基础可能残缺")
    elif raw_completeness is None:
        warnings.append("缺少分析完整度：无法确认结论基础完整")
    else:
        warnings.append("分析完整度字段异常（非有限数）：报告数据异常，结果不可信")
    crit = _dedup_strs([str(c) for c in _list(report.get("critical_failures")) if str(c)])
    if crit:
        warnings.append(f"关键分析器失败：{'、'.join(crit)}")

    # ★analysis_status 必须被**消费**而不只是透传：报告自称 partial/failed 时，即使
    #   completeness=1.0 且无 critical_failures（如仅 pipeline 阶段崩溃降的档），摘要也不得
    #   自称 reliable——否则"部分完成"在唯一被下游读取的出口上消失。
    if status in (None, "unknown"):
        warnings.append("分析状态缺失或无法识别：无法确认结论基础完整")
    elif status in (ANALYSIS_STATUS_PARTIAL, ANALYSIS_STATUS_FAILED):
        # 存盘形状：stage_status 由 pipeline 写在 meta 下（pipeline._run_stage →
        # meta["stage_status"]）；根级仅容错手工/合成报告。缺失/坏形状只丢细节，不丢主告警。
        stages = report.get("stage_status")
        if not isinstance(stages, list):
            meta_block = report.get("meta")
            stages = meta_block.get("stage_status") if isinstance(meta_block, dict) else None
        bad = _dedup_strs([
            str(s.get("name")) for s in (stages if isinstance(stages, list) else [])
            if isinstance(s, dict) and s.get("status") in ("error", "failed") and s.get("name")
        ])
        detail = f"（失败阶段：{'、'.join(bad)}）" if bad else ""
        warnings.append(f"分析状态为 {status}{detail}：结论基础不完整，勿据此下确定性结论")

    raw_enricher_status = report.get("enricher_status")
    # A legacy omission is not evidence of malformed statistics. An explicitly
    # invalid value, or a dropped row, must not look like a clean run.
    meta_block = report.get("meta")
    dirty = ("enricher_status" in report and not isinstance(raw_enricher_status, list)) or (
        isinstance(meta_block, dict) and meta_block.get("offline_review_enricher_status_incomplete") is True
    )
    attempted = terminal_ok = 0
    for s in _list(raw_enricher_status):
        if not isinstance(s, dict):
            dirty = True
            continue
        a = _nonneg_count(s.get("attempted"))
        o = _nonneg_count(s.get("ok"))
        no_record = _nonneg_count(s.get("no_record")) if "no_record" in s else 0
        if (
            a is None
            or o is None
            or no_record is None
            or o + no_record > a
        ):  # 脏条目 / 成功终态数超过 attempted 无意义
            dirty = True
            continue
        attempted += a
        terminal_ok += o + no_record
    enrich_rate = round(terminal_ok / attempted, 4) if attempted else None
    if dirty:
        warnings.append("富化统计含异常条目（记录结构或计数非法）：命中率仅据可解析条目，结果可能不可信")
    if enrich_rate is not None and enrich_rate < _ENRICH_WARN:
        warnings.append(
            f"富化成功终态率 {enrich_rate} 低于 {_ENRICH_WARN}：富化源可能未跑全（限速/密钥/网络），勿据残缺证据下结论"
        )
    if isinstance(meta_block, dict):
        plan = meta_block.get("enrichment_plan")
        execution = meta_block.get("enrichment_execution")
        plan_status = plan.get("status") if isinstance(plan, dict) else None
        if plan_status == "deferred_high_cardinality":
            warnings.append("联网富化整轮未执行：候选超过普通 analyze 安全上限，须缩小目标或转有预算批量入口")
        elif plan_status == "dry_run":
            warnings.append("联网富化处于 dry-run：仅生成计划，未执行任何供应商查询")
        if isinstance(execution, dict) and execution.get("status") == "completed_with_gaps":
            warnings.append("联网富化已运行但存在失败、缺凭据、模式拦截或供应商预算延后，不能视为全源覆盖")
    deduped_warnings = _dedup_strs(warnings)
    return {
        "analysis_status": status,
        "completeness": completeness,
        "critical_failures": crit,
        "enrichment_ok_rate": enrich_rate,
        "reliable": not deduped_warnings,
        "warnings": deduped_warnings,
    }


def _compact_enrichment(meta: dict[str, Any]) -> dict[str, Any]:
    """把联网计划/执行审计压成 digest 可见的小结构，不带端点原值。"""
    raw_plan = meta.get("enrichment_plan")
    raw_execution = meta.get("enrichment_execution")
    if not isinstance(raw_plan, dict) and not isinstance(raw_execution, dict):
        return {}
    plan = raw_plan if isinstance(raw_plan, dict) else {}
    execution = raw_execution if isinstance(raw_execution, dict) else {}
    compact: dict[str, Any] = {
        "status": plan.get("status"),
        "candidate_total": _nonneg_count(plan.get("candidate_total")),
        "static_ip_candidate_total": _nonneg_count(plan.get("static_ip_candidate_total")),
        "low_tier_static_excluded": _nonneg_count(plan.get("low_tier_static_excluded")),
        "target_limit": _nonneg_count(plan.get("target_limit")),
        "static_ip_limit": _nonneg_count(plan.get("static_ip_limit")),
        "limit_clamped": bool(plan.get("limit_clamped")),
        "execution_status": execution.get("status"),
        "execution_reason": execution.get("reason"),
        "attempted_total": _nonneg_count(execution.get("attempted_total")),
    }
    raw_skipped = execution.get("skipped_by_reason")
    if isinstance(raw_skipped, dict):
        compact["skipped_by_reason"] = {
            str(reason): count
            for reason, raw_count in raw_skipped.items()
            if (count := _nonneg_count(raw_count)) is not None and count
        }
    raw_provider_plan = plan.get("provider_plan")
    if isinstance(raw_provider_plan, dict):
        provider_plan: dict[str, dict[str, Any]] = {}
        for provider, value in raw_provider_plan.items():
            if not isinstance(value, dict):
                continue
            item: dict[str, Any] = {
                key: count
                for key in ("applicable", "selected", "deferred", "disabled", "skipped")
                if (count := _nonneg_count(value.get(key))) is not None
            }
            for key in ("configured", "mode_allowed"):
                if isinstance(value.get(key), bool):
                    item[key] = value[key]
            for key in ("status", "reason"):
                if isinstance(value.get(key), str) and value[key]:
                    item[key] = value[key]
            provider_plan[str(provider)] = item
        compact["provider_plan"] = provider_plan
    raw_estimates = plan.get("estimated_provider_invocations")
    if isinstance(raw_estimates, dict):
        compact["estimated_provider_invocations"] = {
            str(provider): count
            for provider, raw_count in raw_estimates.items()
            if (count := _nonneg_count(raw_count)) is not None
        }
    return {key: value for key, value in compact.items() if value is not None}


def _neg_score(value: object) -> float:
    """Negated score for a descending sort. A non-numeric / bool score (only
    reachable from a hand-edited or version-skewed report.json) sorts as 0 so the
    digest degrades rather than raising on the one arithmetic use of the field."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    return -float(value)


def _compact_network_attribution(raw: Any) -> dict[str, Any] | None:
    """Low-token projection of meta['network_attribution']: graph counts + the
    ELIGIBLE role candidates only (ineligible are counted, not listed). Defensive
    — any malformed shape degrades to an empty block; never raises, never the raw graph."""
    if not isinstance(raw, dict):
        return None
    graph = raw.get("graph")
    graph = graph if isinstance(graph, dict) else {}

    candidates: list[dict[str, Any]] = []
    eligible = ineligible = 0
    by_role: Counter = Counter()
    for endpoint in _list(raw.get("endpoints")):
        if not isinstance(endpoint, dict):
            continue
        for ipv in _list(endpoint.get("ips")):
            if not isinstance(ipv, dict):
                continue
            for role in _list(ipv.get("roles")):
                if not isinstance(role, dict):
                    continue
                if role.get("eligible"):
                    eligible += 1
                    by_role[str(role.get("role"))] += 1
                    candidates.append({
                        "endpoint": endpoint.get("endpoint"),
                        "kind": endpoint.get("kind"),  # domain / ip（对齐设计 schema role_candidates 字段）
                        "ip": ipv.get("ip"),
                        "role": role.get("role"),
                        "score": role.get("score"),
                        "confidence": role.get("confidence"),
                    })
                else:
                    ineligible += 1
    candidates.sort(
        key=lambda c: (_ROLE_RANK.get(str(c.get("role")), 99), _neg_score(c.get("score")), str(c.get("ip")))
    )
    return {
        "counts": {
            "nodes": len(_list(graph.get("nodes"))),
            "edges": len(_list(graph.get("edges"))),
            "issues": len(_list(graph.get("issues"))),
            "eligible": eligible,
            "ineligible": ineligible,
            "by_role": dict(by_role),
        },
        "role_candidates": candidates[:10],
    }


#: digest 里 network_topology 段最多带几个条目（直接 IP 与域名解析子 IP 合计）。
_TOPOLOGY_ENDPOINT_CAP = 20
#: 每个域名最多扫描的已记录解析 IP 个数。
_TOPOLOGY_CHILD_SCAN = 8


def _topology_payload_if_hit(enrichment: object) -> dict[str, Any]:
    """仅当 bgp_topology 明确命中且未被隔离到 supplemental_source_status 非命中态时返回 payload。"""
    from fxapk.core.source_status import provider_payload_if_hit, source_status_value

    if isinstance(enrichment, dict):
        sup = enrichment.get("supplemental_source_status")
        if isinstance(sup, dict) and "bgp_topology" in sup:
            if source_status_value(sup.get("bgp_topology")) != "hit":
                return {}
    return provider_payload_if_hit(enrichment, "bgp_topology")


def _resolved_topology_children(enrichment: dict) -> list[tuple[str, dict]]:
    """域名端点已记录的子 IP bgp_topology（命中）→ [(ip, payload)]；只取与已记录 DNS 解析匹配的子 IP，有界扫描。"""
    from fxapk.core.source_status import provider_payload_if_hit

    resolved = enrichment.get("resolved_ip_enrichment")
    ips = provider_payload_if_hit(enrichment, "dns").get("ips")
    if not isinstance(resolved, dict) or not isinstance(ips, list):
        return []
    children: list[tuple[str, dict]] = []
    seen: set[str] = set()
    for ip in ips[:_TOPOLOGY_CHILD_SCAN]:
        if not isinstance(ip, str) or ip in seen:
            continue
        seen.add(ip)
        child = resolved.get(ip)
        if not isinstance(child, dict):
            continue
        payload = _topology_payload_if_hit(child)
        if isinstance(payload.get("network_topology"), dict):
            children.append((ip, payload))
    return children


def _compact_network_topology(endpoints: object) -> dict[str, Any] | None:
    """bgp_topology 富化 → 独立有界的路由拓扑段。复用归因层的类型化投影；不带端点原值，不参与归属/结案/排序。

    域名端点只渲染已记录的解析子 IP 富化（不发新请求），用父/子序号标识，不回显域名或 IP。
    """
    from fxapk.attribution.models import TOPOLOGY_CAVEAT, project_network_topology

    rows: list[dict[str, Any]] = []
    total = rejected = 0
    for parent, endpoint in enumerate(_list(endpoints)):
        enrichment = endpoint.get("enrichment") if isinstance(endpoint, dict) else None
        if isinstance(enrichment, dict) and endpoint.get("kind") == "domain":
            for child, (ip, payload) in enumerate(_resolved_topology_children(enrichment)):
                total += 1
                if len(rows) >= _TOPOLOGY_ENDPOINT_CAP:
                    continue
                projected = project_network_topology(payload, ip=ip)
                if projected is None:
                    rejected += 1
                    continue
                projected.update({"scope": "resolved_ip", "parent_ordinal": parent, "child_ordinal": child})
                rows.append(projected)
        payload = _topology_payload_if_hit(enrichment)
        if not isinstance(payload.get("network_topology"), dict):
            continue
        total += 1
        if len(rows) >= _TOPOLOGY_ENDPOINT_CAP:
            continue
        value = endpoint.get("value")
        # 必须是显式类型化的 IP 端点，才能做前缀绑定；缺失/域名输入不投影。
        if endpoint.get("kind") != "ip" or not isinstance(value, str) or not value.strip():
            rejected += 1
            continue
        projected = project_network_topology(payload, ip=value)
        if projected is None:
            rejected += 1
            continue
        rows.append(projected)
    if not total:
        return None
    return {
        "count": total,
        "rejected": rejected,
        "truncated": total > len(rows) + rejected,
        "entries": rows,
        "caveat": TOPOLOGY_CAVEAT,
    }


def _compact_rtc_screen_share(raw: object) -> dict[str, Any] | None:
    """投影无敏感明文的 RTC / 屏幕共享计数摘要，供 digest 消费。"""
    if not isinstance(raw, dict) or not raw:
        return None
    providers = [
        p for p in _list(raw.get("providers"))[:16]
        if isinstance(p, str) and re.fullmatch(r"[a-z0-9_]{1,32}", p)
    ]
    out: dict[str, Any] = {"providers": providers}
    for key in (
        "commercial_key_count",
        "private_ice_relay_count",
        "turn_credential_count",
        "public_stun_filtered_count",
    ):
        count = _nonneg_count(raw.get(key))
        if count is not None:
            out[key] = count
    for key in (
        "has_screen_capture",
        "has_wireless_debug_cue",
        "takeover_finding_emitted",
        "official_signer_suppressed",
    ):
        if isinstance(raw.get(key), bool):
            out[key] = raw[key]
    return out if len(out) > 1 or providers else None


def _claim_field(claims: dict, claim: str, key: str, fallback: Any) -> Any:
    """从 claims 表里取某条主张的字段；结构不合预期 → fallback（不抛）。"""
    entry = claims.get(claim)
    return entry.get(key, fallback) if isinstance(entry, dict) else fallback


#: 进 digest 的 Finding 严重度（按分析器实际使用的取值大小写不敏感匹配）。
#: LOW/INFO 不进——digest 的立身之本是低 token，几十条信息级条目会把它撑成第二份报告。
_DIGEST_FINDING_SEVERITIES = frozenset({"critical", "high", "medium"})

#: 省略条目最多列多少个 ID。有上限是因为 digest 的立身之本是低 token；
#: 但**必须有下限意义上的可见性**——超过上限时 counts.omitted 仍如实计数，
#: 两者一起读才知道「列出来的是不是全部」。
_OMITTED_ID_CAP = 40


def _compact_findings(
    report: dict,
    *,
    redact: bool = False,
    pii_flag: list[bool] | None = None,
) -> dict[str, Any]:
    """Finding → digest 紧凑段：只带 id / 严重度 / 标题，不带证据明细。

    ★为什么必须有这一段：digest 是喂 AI agent 的消费面，而 Finding 承载的是 **leads 不表达的
    事实判断**——"后端有通讯录窃取接口"「疑似正版重打包，接口不能直接作线索」「未知壳、DEX 只剩
    壳桩」。此前 digest 完全不透 findings，实测一个样本 31 条 Finding 对 AI 全部不可见，
    其中包括 HIGH 级结论。这就是"提取出来却在最后一环沉默"。

    ★省略必须说出来：只带 CRITICAL/HIGH/MEDIUM，但把省略数与分布写进 counts。静默丢弃会被
    读成"只有这些"——与本项目反复要防的"缺失被当不存在"是同一个错。
    """
    raw = report.get("findings")
    items = [f for f in raw if isinstance(f, dict)] if isinstance(raw, list) else []
    kept: list[dict[str, Any]] = []
    by_sev: Counter[str] = Counter()
    for f in items:
        sev = _severity_name(f.get("severity"))
        by_sev[sev] += 1
        if sev.lower() in _DIGEST_FINDING_SEVERITIES:
            raw_title = str(f.get("title") or "")
            if redact:
                raw_title = _scrub_text_value(raw_title, pii_flag)
            kept.append({
                "id": str(f.get("id") or ""),
                "severity": sev,
                "title": raw_title[:160],
            })
    kept.sort(key=lambda x: (_SEV_RANK.get(x["severity"].lower(), 9), x["id"]))
    kept_ids = {item["id"] for item in kept}
    # ★「省略必须说出来」不能只说**数量**：只给一个 omitted=3，读的人知道有东西被丢了，
    #   却不知道被丢的是什么、也无从去 report.json 里定位——等于知道自己瞎但不知道瞎在哪。
    #   带上 ID（不带标题/证据，token 仍然便宜）才能按图索骥。
    #   实证：本轮补的三条 LOW 出口（版本标记词、绝对路径条目的落盘解压风险、
    #   未知远控目标）在默认 digest 里只体现为 omitted 计数，操作提示会从摘要分流面完全消失。
    omitted_ids = sorted(
        {str(f.get("id") or "") for f in items} - kept_ids - {""}
    )[:_OMITTED_ID_CAP]
    return {
        "items": kept,
        "counts": {
            "total": len(items),
            "shown": len(kept),
            "omitted": len(items) - len(kept),
            "by_severity": dict(by_sev),
        },
        "omitted_ids": omitted_ids,
        "note": (
            "只列 CRITICAL/HIGH/MEDIUM 的条目；低于该档的仅列 ID（见 omitted_ids）。"
            "完整条目与证据见 report.json 的 findings"
        ),
    }


def _severity_name(value: object) -> str:
    """把 Severity 取出成字符串——报告可能是 Enum、dict（序列化后）或裸字符串。

    ★不能只 str()：Enum 经 json 往返后是 ``{"_name_": "HIGH", ...}`` 这类 dict，
    直接 str 会得到一大坨对象文本，既污染 digest 又让严重度筛选全部失效。
    """
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        for key in ("_name_", "name", "_value_", "value"):
            got = value.get(key)
            if isinstance(got, str):
                return got
        return "UNKNOWN"
    name = getattr(value, "name", None)
    if isinstance(name, str):
        return name
    got = getattr(value, "value", None)
    return got if isinstance(got, str) else "UNKNOWN"


def _compact_control_chains(
    raw: object,
    *,
    redact: bool,
    pii_flag: list[bool] | None = None,
) -> list[dict[str, Any]]:
    """控制链 → digest 紧凑段：远程配置对象 → 解密配方 → 后端 → 落地归因。

    ★为什么必须有这个出口：``build_control_chains`` 的存在理由就是「报告输出的不再是孤立
      IOC，而是一条可读的控制链」（见 config/chain.py 模块头），可它只写进
      ``meta["control_chains"]``，没有任何出口呈现——**组成节点各自可见，不等于这条关系可见**。
      拿到报告的人看得到域名、看得到配方、看得到 IDC，却看不出它们是一条链上的。

    ★摘要必须保住**关系**：把 source_url / recipe / backends 拆成三个平铺列表就退回孤立 IOC
      了，等于没接。所以逐链成条，链内保留次序与归属。
    """
    from fxapk.core.redact import redact_url

    if not isinstance(raw, list) or not raw:
        return []
    out: list[dict[str, Any]] = []
    for chain in raw:
        if not isinstance(chain, dict):
            continue
        backends = [
            {
                "kind": b.get("kind"),
                "value": b.get("value"),
                "field_paths": sorted({p for p in (b.get("field_paths") or []) if isinstance(p, str)}),
                "consumer_candidates": [
                    {k: c.get(k) for k in ("status", "binding", "field_path", "method", "source_path", "source_sha256", "sinks")}
                    for c in b.get("consumer_candidates", []) if isinstance(c, dict)
                ],
                "consumer_gaps": sorted({g for g in b.get("consumer_gaps", []) if isinstance(g, str)}),
                "runtime_correlations": [
                    {k: c.get(k) for k in ("field_path", "capture_ref", "runtime_variant", "consumption", "gaps", "evidence_event_ids",
                                          "protocol", "port", "host_status", "sni_status", "peer_ip")}
                    for c in b.get("runtime_correlations", []) if isinstance(c, dict)
                ],
                "runtime_gaps": _compact_runtime_gaps(b.get("runtime_gaps")),
                "material_comparisons": b.get("material_comparisons", []),
                "suspicions": b.get("suspicions", []),
                # 落地归因只取可读标签，链条视图不重复整份五层结构（那在 enrichment 里）。
                "landing": _dedup_landing(b.get("attribution")),
            }
            for b in (chain.get("backends") or [])
            if isinstance(b, dict)
        ]
        raw_source_url = chain.get("source_url")
        source_url: Any = raw_source_url
        if redact and raw_source_url is not None and raw_source_url != "":
            cleaned_url = str(redact_url(raw_source_url, include_fingerprint=False))
            source_url = _scrub_text_value(cleaned_url, pii_flag, scrub_url=False)
        gaps = sorted({g for g in (chain.get("gaps") or []) if isinstance(g, str)})
        transforms = [{"step": t.get("step")} for t in (chain.get("transforms") or []) if isinstance(t, dict)]
        decode_chain = [str(s) for s in (chain.get("decode_chain") or [])]
        crypto_recipe = chain.get("crypto_recipe")
        artifact_sha256 = chain.get("artifact_sha256")
        material = {"complete": (chain.get("material") or {}).get("complete", "unknown")}
        if redact:
            backends = _scrub_structure(backends, pii_flag)
            gaps = _scrub_structure(gaps, pii_flag)
            transforms = _scrub_structure(transforms, pii_flag)
            decode_chain = _scrub_structure(decode_chain, pii_flag)
            crypto_recipe = _scrub_structure(crypto_recipe, pii_flag)
            artifact_sha256 = _scrub_structure({"artifact_sha256": artifact_sha256}, pii_flag)["artifact_sha256"]
            material = _scrub_structure(material, pii_flag)
        out.append({
            "source_url": source_url,
            "artifact_sha256": artifact_sha256,
            "gaps": gaps,
            "material": material,
            "transforms": transforms,
            "decoded": bool(chain.get("decoded")),
            "decode_chain": decode_chain,
            # 配方只带形态摘要（算法/模式/编码），chain.py 已保证不含 key 明文。
            "crypto_recipe": crypto_recipe,
            "backends": backends,
        })
    return out


_LANDING_HASHABLE_TYPES = (str, int, float, bool, type(None))


def _compact_runtime_gaps(raw: object) -> list[str]:
    """控制链运行时缺口：有效字符串列表排序去重，缺失或坏形状回落保守默认值，不滤成伪空列表。"""
    if isinstance(raw, list) and all(isinstance(g, str) and g.strip() for g in raw):
        return sorted(set(raw))
    return ["runtime_binding_unavailable"]


def _dedup_landing(raw_attribution: object) -> list[dict[str, Any]]:
    """保序去重控制链落地归因标签（ip/country/hosting）；非可哈希值容错不抛、不改形态。"""
    out: list[dict[str, Any]] = []
    seen: set[tuple[tuple[type, Any], tuple[type, Any], tuple[type, Any]]] = set()
    for rec in _list(raw_attribution):
        if not isinstance(rec, dict):
            continue
        ip = rec.get("ip")
        country = rec.get("country")
        hosting = rec.get("hosting_provider")
        if (
            type(ip) in _LANDING_HASHABLE_TYPES
            and type(country) in _LANDING_HASHABLE_TYPES
            and type(hosting) in _LANDING_HASHABLE_TYPES
        ):
            typed_key = ((type(ip), ip), (type(country), country), (type(hosting), hosting))
            if typed_key in seen:
                continue
            seen.add(typed_key)
        out.append({"ip": ip, "country": country, "hosting": hosting})
    return out


def _claim_sources(claims: dict, claim: str, key: str) -> list[str]:
    """取出某条主张的来源列表（非 list/非字符串容错降空并保序去重）。"""
    raw = _claim_field(claims, claim, key, [])
    if not isinstance(raw, list):
        return []
    return _dedup_strs([s for s in raw if isinstance(s, str)])


def _compact_visibility(
    raw: object,
    *,
    redact: bool = False,
    pii_flag: list[bool] | None = None,
) -> dict[str, Any]:
    """可见性求值 → digest 紧凑段。缺失（旧报告）→ unknown 而非"完整"。

    ★对旧报告的降级方向必须是 unknown：把"没有这个字段"当成"输入都看得见"，正是本段要防的
    那类误读——缺失被读成不存在。
    """
    if not isinstance(raw, dict):
        return {"available": False, "note": "本报告无可见性求值（旧版本产出）；输入完整性未知"}
    if not persisted_visibility_containers_valid(raw):
        return {"available": False, "note": PERSISTED_VISIBILITY_INVALID_NOTE}
    sources = raw.get("sources", {})
    blocked_claims = raw.get("blocked_claims", [])
    notes = raw.get("notes", [])
    next_actions = raw.get("next_actions", [])
    blocked = _dedup_strs([c for c in blocked_claims if isinstance(c, str)])
    raw_claims = raw.get("claims")
    claims: dict = raw_claims if isinstance(raw_claims, dict) else {}
    levels: dict[str, str] = {}
    invalid_level = False
    for name, entry in sources.items():
        if isinstance(entry, (str, dict)):
            level, invalid = normalize_saved_visibility_level(
                entry.get("visibility") if isinstance(entry, dict) else entry,
            )
        else:
            level, invalid = VIS_UNKNOWN, True
        levels[name] = level
        invalid_level |= invalid
    projected_blocked: list[dict[str, Any]] = []
    for c in blocked:
        raw_label = _claim_field(claims, c, "label", None)
        label = raw_label if isinstance(raw_label, str) and raw_label else _CLAIM_LABELS.get(c, c)
        missing = _claim_sources(claims, c, "missing_sources")
        # 「未评估」与「查过、看不见」分开给：消费方补法不同，不能并成一个缺口列表；
        # 即使历史坏记录两表有重叠也各自保留、仅表内去重。
        unassessed = _claim_sources(claims, c, "unassessed_sources")
        if redact:
            missing = _dedup_strs([_scrub_text_value(item, pii_flag) for item in missing])
            unassessed = _dedup_strs([_scrub_text_value(item, pii_flag) for item in unassessed])
        projected_blocked.append({
            "claim": c,
            "label": _scrub_text_value(label, pii_flag) if redact else label,
            "missing_sources": missing,
            "unassessed_sources": unassessed,
        })
    remediation = raw.get("remediation")
    if redact:
        remediation = _scrub_structure(remediation, pii_flag)
        vis_notes = _dedup_strs([_scrub_text_value(str(n), pii_flag) for n in notes])
        vis_actions = _dedup_strs([_scrub_text_value(str(a), pii_flag) for a in next_actions])
    else:
        vis_notes = _dedup_strs([str(n) for n in notes])
        vis_actions = _dedup_strs([str(a) for a in next_actions])
    return {
        "available": True,
        "degraded": bool(raw.get("degraded")),
        "sources": levels,
        **({"note": PERSISTED_VISIBILITY_INVALID_NOTE} if invalid_level else {}),
        "remediation": remediation,
        # 无资格下的结论：AI 读到这些名字时，不得把对应的"未发现"当成"不存在"
        "blocked_claims": projected_blocked,
        "notes": vis_notes,
        # 只说"哪里瞎了"是半截活：消费方还需要知道怎么补，否则拿到 degraded 报告也只能干看着。
        "next_actions": vis_actions,
    }


def rank_projected_leads(
    leads: list[dict[str, Any]], meta: dict[str, Any], closure: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    ordered = sorted(leads, key=_lead_sort_key)
    coverage = collect_coverage(meta)
    capture = meta.get("web_capture_visibility")
    if isinstance(capture, dict) and capture:
        coverage["web_capture"] = {
            key: capture.get(key) for key in (
                "status", "bound_files", "truncated_files", "unloaded_files", "blocked_claims",
            )
        }
    if (meta.get("runtime_variant") == "original-runtime" and not coverage
            and not meta.get("capture_safety_comparison") and not meta.get("repack_identity")):
        ordered = order_admitted_lead_reviews(ordered, closure, band=_lead_sort_key)
    return ordered, coverage


def build_digest(report: object, *, redact: bool = True) -> dict[str, Any]:
    """report.json 解析出的对象 → 紧凑摘要 dict（线索按优先级排序）。绝不抛。

    本摘要只用于初筛、分流和定位须回查的字段，不能替代 canonical report 或原始 evidence，亦不能
    独立支撑正式结论、调证动作或报告发布。

    ``redact=True``（**默认**）：钱包私钥 / 助记词、后端凭据、个人隐私数据、加密配方等高敏类别的
    value 按类别脱敏，自由文本里的结构化 PII 一并抹掉。明文原值只留在本地完整报告里。

    ``redact=False``（`fxapk digest --no-redact`）：原样输出。

    ★默认值曾是 ``False``（明文），已翻转。理由是这个出口的实际用法：本工具的主推路径就是把
      digest 喂给 AI，默认明文等于「按最省事的方式用」就把高敏原值交了出去，而想要安全反倒得
      额外记得加参数。两类失误的后果也不对称——忘了关脱敏只是少看见几个值、回头补跑即可；
      忘了开脱敏则是原值已经出去了、收不回来。
    """
    if not isinstance(report, dict):
        return {"error": "report 非 dict", "leads": []}
    raw_meta = report.get("meta")
    meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
    from fxapk.core.upload_config.presentation import (
        compact_upload,
        filter_serialized_upload_report,
        project_findings,
        project_upload,
    )

    upload = project_upload(meta)
    report = filter_serialized_upload_report(report, upload)
    if isinstance(report.get("meta"), dict):
        meta = report["meta"]
    if isinstance(report.get("findings"), list):
        report = {**report, "findings": project_findings(report["findings"], upload, serialized=True)}
    # digest intentionally consumes raw JSON for tolerance.  Project scope
    # before *any* count/sort/render decision so stale or forged materialized
    # booleans/advice cannot let batch/legacy evidence outrank current-case
    # evidence.  The projection is copy-on-write and leaves report untouched.
    leads = project_serialized_leads(report)
    raw_leads = report.get("leads")
    if isinstance(raw_leads, list):
        valid_raw_leads = [lead for lead in raw_leads if isinstance(lead, dict)]
        lead_context = lead_evidence_context(report)
        for projected, raw_lead in zip(leads, valid_raw_leads, strict=True):
            projected["model_summary_admission"] = evaluate_usage(
                serialized_lead_case_evidence_refs(lead_context, raw_lead),
                "model_summary",
            )
    pii_flag = [False]  # 单元素可变标记：任一 lead 自由文本抹掉 PII 即置 True（见 _compact_lead）
    # 人工放行凭据：让「这条是被人放行的」在 digest（AI 的主消费面）上直接可见。
    restored_index = restore_index(meta)

    by_advice = Counter(str(lead.get("advice") or "未研判") for lead in leads)
    by_category = Counter(str(lead.get("category") or "?") for lead in leads)

    # 结构化境外基础设施画像段：IP/ASN/开放端口/服务 banner/技术栈/关联子域按主机聚合。
    # 它是 Shodan/CT 命中的 profile-only 投影，不是境外/辖区未知候选全表。候选分母及
    # ASN-only 等未画像缺口由 overseas_target_coverage 单列，避免把列表长度 0 读成没有候选。
    raw_overseas_targets = meta.get("overseas_targets")
    raw_overseas_targets = (
        raw_overseas_targets if isinstance(raw_overseas_targets, list) else []
    )
    final_leads_for_scope: object = leads if isinstance(report.get("leads"), list) else None
    overseas_targets = _project_overseas_profiles(
        raw_overseas_targets, final_leads_for_scope
    )
    if redact:
        overseas_targets = _scrub_structure(overseas_targets, pii_flag)
    overseas_target_coverage = _overseas_target_coverage(
        report.get("endpoints"), raw_overseas_targets, final_leads_for_scope
    )

    closure = project_serialized_closure(report)
    leads_sorted, _coverage = rank_projected_leads(leads, meta, closure)
    closure_targets = closure.get("targets")
    compact_closure = {
        "status": closure_status_for_display(closure.get("status")),
        "target_count": len(closure_targets) if isinstance(closure_targets, list) else 0,
        "gaps": _dedup_strs([str(item) for item in closure.get("gaps", [])])
        if isinstance(closure.get("gaps"), list)
        else [],
        "next_actions": _dedup_strs([str(item) for item in closure.get("next_actions", [])])
        if isinstance(closure.get("next_actions"), list)
        else [],
        "source_summary": closure.get("source_summary")
        if isinstance(closure.get("source_summary"), dict)
        else {},
        # ★逐项检查的结论原样带出：warn 级的保留意见（"目标集可能不全"、"静态输入未评估"）
        #   此前只存在于 report.json 的 closure.checks 里，digest 与人读出口都看不到——
        #   于是一份 complete 报告的读者不知道它带着什么保留。
        "checks": [c for c in (closure.get("checks") or []) if isinstance(c, dict)]
        if isinstance(closure.get("checks"), list)
        else [],
        # ★目标为何被排除：repack 隔离 / advice 不一致 / 范围外 / 人工恢复。这些计数器此前
        #   只写进 closure.target_selection、零消费方——读者只看到"没有调证目标"，
        #   会理解成"样本真没有端点"，而那正是这些计数器立项要防的误读。
    }
    _selection = {
        key: value
        for key, value in (closure.get("target_selection") or {}).items()
        if value and key in (
            "truncated", "repack_excluded", "inconsistent_excluded",
            "manually_restored", "source_deferred", "scope_excluded", "admission_excluded",
        )
    } if isinstance(closure.get("target_selection"), dict) else {}
    # 与 coverage 同口径：没有排除事件就整键不出现（缺失=无事件），空字典占位是噪音。
    if _selection:
        compact_closure["target_selection"] = (
            _scrub_structure(_selection, pii_flag) if redact else _selection
        )
    if redact:
        compact_closure["gaps"] = _dedup_strs(
            [_scrub_text_value(item, pii_flag) for item in compact_closure["gaps"]]
        )
        compact_closure["next_actions"] = _dedup_strs(
            [_scrub_text_value(item, pii_flag) for item in compact_closure["next_actions"]]
        )
        compact_closure["source_summary"] = _scrub_structure(
            compact_closure["source_summary"], pii_flag
        )
        compact_closure["checks"] = _scrub_structure(
            compact_closure["checks"], pii_flag
        )
    closure_for_targets = (
        _scrub_structure(closure, pii_flag)
        if redact and isinstance(closure, dict)
        else closure
    )
    if redact:
        _strip_invalid_service_operators(closure, closure_for_targets)
    compact_closure.update(compact_request_targets(closure_for_targets, redact=redact))

    network_attribution = _compact_network_attribution(meta.get("network_attribution"))
    role_candidate_count = (
        network_attribution["counts"].get("eligible", 0)
        if isinstance(network_attribution, dict)
        else 0
    )

    raw_package = meta.get("package_name") or report.get("package_name")
    if redact and isinstance(raw_package, str):
        raw_package = _scrub_text_value(raw_package, pii_flag)

    digest: dict[str, Any] = {
        "package": raw_package,
        "sha256": meta.get("sample_sha256"),
        "app_classification": meta.get("app_classification"),
        "summary": {
            "total_leads": len(leads),
            "by_advice": dict(by_advice),
            "by_category": dict(by_category),
            "comm_sessions": len(meta.get("comm_sessions") or []),
            # 兼容键：它的真实语义是「已画像主机数」，不是全部候选数。
            "overseas_target_hosts": len(overseas_targets),
            "overseas_candidate_hosts_total": overseas_target_coverage[
                "candidate_hosts_total"
            ],
            "overseas_profiled_hosts": overseas_target_coverage["profiled_hosts"],
            "overseas_unprofiled_hosts": overseas_target_coverage["unprofiled_hosts"],
            "attributed_role_candidates": role_candidate_count,
        },
        "integrity": _integrity(report),  # run 级完整性红旗（reliable=False 时结果可能不可信）
        "sample_text_policy": {
            "role": "untrusted-observation",
            "may_control_commands": False,
            "may_trigger_retry_install_or_privilege_change": False,
        },
        # ★证据可见性放在 leads **之前**：消费方（尤其是 AI）必须先知道「哪些输入没看见」，
        #   否则会把一份壳桩样本的空线索列表读成「该样本干净」。见 core/visibility.py。
        "visibility": _compact_visibility(
            project_persisted_visibility(meta), redact=redact, pii_flag=pii_flag
        ),
        # ★控制链紧接 visibility：先知道哪里没看见，再看「看见的这些是怎么串起来的」。
        #   原先只写 meta、无出口——组成节点各自可见 ≠ 这条关系可见。
        "control_chains": _compact_control_chains(
            meta.get("control_chains"), redact=redact, pii_flag=pii_flag
        ),
        # ★三段的顺序即研判次序：哪里没看见 → 看见了什么事实 → 该向谁调证。
        #   findings 承载 leads 不表达的判断（重打包警示、通讯录窃取接口、未知壳…），
        #   此前完全不透出，对 AI 等于不存在。
        "findings": _compact_findings(report, redact=redact, pii_flag=pii_flag),
        "leads": [
            _compact_lead(lead, redact, pii_flag, restored_sources_for(lead, restored_index))
            for lead in leads_sorted
        ],
        "overseas_targets": overseas_targets,
        "overseas_target_coverage": overseas_target_coverage,
        "closure": compact_closure,
    }
    if model_review := project_offline_model_review(report):
        digest["offline_model_review"] = model_review
    native_handoff = project_native_handoff(report)
    from fxapk.core.offline_review.runner import projection as project_offline_review

    if offline_review := project_offline_review(meta.get("offline_evidence_review")):
        digest["offline_evidence_review"] = offline_review
    from fxapk.core.evidence_archive import storage_projection

    if static_detection := project_static_detection(
        meta.get("unity_il2cpp"), meta.get("hybrid_container"), meta.get("cloaking_fence"),
    ):
        digest["static_detection"] = static_detection

    manifest = meta.get("evidence_manifest")
    if isinstance(manifest, dict) and (storage := storage_projection(manifest.get("archive_storage"))):
        digest["archive_storage"] = storage
    if upload is not None:
        digest["upload_config"] = compact_upload(upload)
    elif meta.get("upload_config_skip_reason") in ("disabled", "not_applicable_or_unbound"):
        digest["upload_config"] = {"status": "skipped", "reason": meta["upload_config_skip_reason"]}
    flutter = meta.get("flutter_analysis")
    if isinstance(flutter, dict):
        coverage = flutter.get("coverage")
        coverage = coverage if isinstance(coverage, dict) else {}
        compatibility = flutter.get("compatibility")
        compatibility = compatibility if isinstance(compatibility, dict) else {}
        flutter_view: dict[str, Any] = {
            "status": flutter.get("status"), "reason": flutter.get("reason"),
            "dart_version": compatibility.get("dart_version"), "abi": compatibility.get("abi"),
            "functions": coverage.get("functions"), "direct_calls": coverage.get("direct_calls"),
            "raw_call_mismatches": coverage.get("raw_call_mismatches"),
            "unresolved_indirect_calls": coverage.get("unresolved_indirect_calls"),
            "runtime_observed": False,
        }
        aot_static = flutter.get("aot_static")
        if isinstance(aot_static, dict):
            mode = flutter.get("mode")
            if isinstance(mode, str) and mode:
                flutter_view["mode"] = mode
            url_count = flutter.get("extracted_url_count")
            if not (isinstance(url_count, int) and not isinstance(url_count, bool)):
                raw_uc = aot_static.get("url_count")
                url_count = raw_uc if isinstance(raw_uc, int) and not isinstance(raw_uc, bool) else None
            url_total = aot_static.get("url_total_matched")
            if not (isinstance(url_total, int) and not isinstance(url_total, bool)):
                raw_ut = flutter.get("url_total_matched")
                url_total = raw_ut if isinstance(raw_ut, int) and not isinstance(raw_ut, bool) else None
            url_truncated = bool(
                aot_static.get("url_budget_truncated") or flutter.get("url_budget_truncated")
            )
            term_count = flutter.get("business_term_count")
            if not (isinstance(term_count, int) and not isinstance(term_count, bool)):
                raw_tc = aot_static.get("business_term_count")
                term_count = raw_tc if isinstance(raw_tc, int) and not isinstance(raw_tc, bool) else None
            term_total = aot_static.get("business_term_total_matched")
            if not (isinstance(term_total, int) and not isinstance(term_total, bool)):
                raw_tt = flutter.get("business_term_total_matched")
                term_total = raw_tt if isinstance(raw_tt, int) and not isinstance(raw_tt, bool) else None
            term_truncated = bool(
                aot_static.get("business_term_budget_truncated")
                or flutter.get("business_term_budget_truncated")
            )
            flutter_view["aot_static"] = {
                "available": aot_static.get("available"),
                "status": aot_static.get("status"),
                "reason": aot_static.get("reason"),
                "url_count": url_count,
                "url_total_matched": url_total,
                "url_budget_truncated": url_truncated,
                "business_term_count": term_count,
                "business_term_total_matched": term_total,
                "business_term_budget_truncated": term_truncated,
            }
            flutter_view["url_budget_truncated"] = url_truncated
            flutter_view["business_term_budget_truncated"] = term_truncated
            raw_gaps = flutter.get("coverage_gaps")
            if isinstance(raw_gaps, list):
                flutter_view["coverage_gaps"] = [g for g in raw_gaps if isinstance(g, str) and g]
        digest["flutter_analysis"] = flutter_view
    from fxapk.commands.hermes_bridge import project_hermes_for_digest

    if (hermes_view := project_hermes_for_digest(meta.get("hermes_analysis"))) is not None:
        digest["hermes_analysis"] = hermes_view
    ios_raw = meta.get("ios_bundle")
    if isinstance(ios_raw, dict) and ios_raw:
        ios_view: dict[str, Any] = {}

        def _scrub_ios_text(text: str, limit: int) -> str:
            if not redact:
                return text[:limit]
            return _scrub_text_value(text, pii_flag)[:limit]

        for key in (
            "kind", "bundle_id", "app_name", "version_name", "version_code",
            "min_os_version", "selected_arch", "provision_type", "provision_verification",
            "profile_verification", "team_id", "profile_team_id", "executable_team_id", "team_name", "cdhash",
        ):
            val = ios_raw.get(key)
            if isinstance(val, str):
                if key == "cdhash" and len(val) in (40, 64) and _HEX_FP_RE.match(val):
                    ios_view[key] = val.lower()
                else:
                    ios_view[key] = _scrub_ios_text(val, 512)
        for key in (
            "is_encrypted", "has_mapped_segments", "provision_signed",
            "profile_signed", "ats_arbitrary_loads", "flutter_detected",
        ):
            val = ios_raw.get(key)
            if isinstance(val, bool):
                ios_view[key] = val
        for key in (
            "provisioned_device_count", "profile_count", "webclip_count",
            "mdm_count", "custom_ca_count", "encrypted_dns_count",
            "dylib_count", "embedded_framework_count", "plugin_count", "hermes_member_count",
        ):
            val = ios_raw.get(key)
            if type(val) is int and val >= 0:
                ios_view[key] = val
        for key in ("architectures", "url_schemes", "associated_domains", "profile_associated_domains", "suspicious_dylibs", "coverage_gaps"):
            val = ios_raw.get(key)
            if isinstance(val, list):
                ios_view[key] = [
                    _scrub_ios_text(item, 256)
                    for item in val[:64]
                    if isinstance(item, str)
                ]
        if not redact:
            if "mobileconfigs" in ios_raw:
                ios_view["mobileconfigs"] = ios_raw["mobileconfigs"]
            if "mobileprovision" in ios_raw:
                ios_view["mobileprovision"] = ios_raw["mobileprovision"]
        digest["ios_bundle"] = ios_view
    win_raw = meta.get("windows_pe")
    if isinstance(win_raw, dict) and win_raw:
        win_view: dict[str, Any] = {}

        def _scrub_win_text(text: str, limit: int, *, scrub_user_path: bool = True) -> str:
            if not redact:
                return text[:limit]
            return _scrub_text_value(text, pii_flag, scrub_user_path=scrub_user_path)[:limit]

        for key in (
            "kind", "primary_member", "arch", "subsystem_name", "imphash",
            "authenticode_status", "msi_authenticode_status", "pe_authenticode_status",
            "dotnet_runtime_version", "dotnet_mvid",
            "go_version", "packager", "requested_execution_level",
        ):
            val = win_raw.get(key)
            if isinstance(val, str):
                if key == "imphash" and len(val) == 32 and _HEX_FP_RE.match(val):
                    win_view[key] = val.lower()
                else:
                    win_view[key] = _scrub_win_text(val, 512)
        for key in (
            "is_64", "is_dll", "is_signed", "msi_is_signed", "is_packed",
            "is_dotnet", "is_go", "is_rust", "ui_access",
        ):
            val = win_raw.get(key)
            if isinstance(val, bool):
                win_view[key] = val
        for key in (
            "timestamp", "overlay_offset", "overlay_size", "mapped_section_count",
            "section_count", "import_dll_count", "import_count", "export_count", "secondary_pe_count",
            "zip_encrypted_count", "zip_excluded_count",
        ):
            val = win_raw.get(key)
            if type(val) is int and val >= 0:
                win_view[key] = val
        for key in ("pdb_paths", "pdb_guids", "suspicious_imports", "signer_subjects", "signer_sha256s", "coverage_gaps"):
            val = win_raw.get(key)
            if isinstance(val, list):
                win_view[key] = [
                    item.lower()
                    if (key == "signer_sha256s" and len(item) == 64 and _HEX_FP_RE.match(item))
                    else _scrub_win_text(item, 256)
                    for item in val[:64]
                    if isinstance(item, str)
                ]
        vi_raw = win_raw.get("version_info")
        if isinstance(vi_raw, dict):
            vi_out: dict[str, str] = {}
            for k, v in list(vi_raw.items())[:32]:
                if isinstance(k, str) and isinstance(v, str):
                    if not redact:
                        vi_out.setdefault(k[:64], v[:256])
                    elif is_secret_config_value(k, v):
                        vi_out.setdefault(_scrub_win_text(k, 64), "[REDACTED]")
                    else:
                        vi_out.setdefault(_scrub_win_text(k, 64), _scrub_win_text(v, 256))
            win_view["version_info"] = vi_out

        def _scrub_kv(raw_map: object, max_items: int, *, hidden_keys: frozenset[str] = frozenset()) -> dict[str, str]:
            out_map: dict[str, str] = {}
            if not isinstance(raw_map, dict):
                return out_map
            for k, v in list(raw_map.items())[:max_items]:
                if isinstance(k, str) and isinstance(v, str):
                    if not redact:
                        out_map.setdefault(k[:64], v[:256])
                    elif k.strip().casefold() in hidden_keys or is_secret_config_value(k, v):
                        out_map.setdefault(_scrub_win_text(k, 64), "[REDACTED]")
                    else:
                        out_map.setdefault(_scrub_win_text(k, 64), _scrub_win_text(v, 256))
            return out_map

        msi_raw = win_raw.get("msi")
        if isinstance(msi_raw, dict):
            msi_view: dict[str, Any] = {}
            for key in ("ok", "is_signed", "truncated"):
                val = msi_raw.get(key)
                if isinstance(val, bool):
                    msi_view[key] = val
            for key in ("cfb_version", "codepage", "cab_file_count", "binary_stream_count", "custom_action_count"):
                val = msi_raw.get(key)
                if type(val) is int and val >= 0:
                    msi_view[key] = val
            if isinstance(msi_auth := msi_raw.get("authenticode_status"), str):
                msi_view["authenticode_status"] = _scrub_win_text(msi_auth, 128)
            for key in ("cab_names", "cab_compression_types", "external_cabinets", "signer_subjects", "signer_sha256s"):
                val = msi_raw.get(key)
                if isinstance(val, list):
                    msi_view[key] = [
                        item.lower()
                        if (key == "signer_sha256s" and len(item) == 64 and _HEX_FP_RE.match(item))
                        else _scrub_win_text(item, 256)
                        for item in val[:32]
                        if isinstance(item, str)
                    ]
            raw_props = msi_raw.get("properties")
            hidden_raw = raw_props.get("MsiHiddenProperties", "") if isinstance(raw_props, dict) else ""
            hidden_keys = frozenset(
                part.strip().casefold() for part in str(hidden_raw).split(";") if part.strip()
            )
            msi_view["summary_info"] = _scrub_kv(msi_raw.get("summary_info"), 32)
            msi_view["properties"] = _scrub_kv(raw_props, 32, hidden_keys=hidden_keys)
            cas_raw = msi_raw.get("custom_actions")
            if isinstance(cas_raw, list):
                ca_out: list[dict[str, Any]] = []
                for ca in cas_raw[:32]:
                    if not isinstance(ca, dict):
                        continue
                    act = str(ca.get("action") or "")
                    tgt = str(ca.get("target") or "")
                    src = str(ca.get("source") or "")
                    is_ca_secret = redact and (
                        src.strip().casefold() in hidden_keys
                        or is_secret_config_value(act, tgt)
                        or is_secret_config_value(src, tgt)
                    )
                    ca_out.append({
                        "action": _scrub_win_text(act, 128),
                        "action_type": ca.get("action_type") if type(ca.get("action_type")) is int else 0,
                        "source": _scrub_win_text(src, 256),
                        "target": "[REDACTED]" if is_ca_secret else _scrub_win_text(tgt, 256),
                    })
                msi_view["custom_actions"] = ca_out
            win_view["msi"] = msi_view

        sl_raw = win_raw.get("sideload_candidates")
        if isinstance(sl_raw, list) and sl_raw:
            sl_out: list[dict[str, Any]] = []
            for item in sl_raw[:16]:
                if not isinstance(item, dict):
                    continue
                sha = str(item.get("sha256") or "")
                sl_out.append({
                    "member": _scrub_win_text(str(item.get("member") or ""), 256),
                    "dll": _scrub_win_text(str(item.get("dll") or ""), 128),
                    "is_signed": item.get("is_signed") if isinstance(item.get("is_signed"), bool) else None,
                    "authenticode_status": _scrub_win_text(str(item.get("authenticode_status") or ""), 64),
                    "sha256": sha.lower() if len(sha) == 64 and _HEX_FP_RE.match(sha) else "",
                })
            win_view["sideload_candidates"] = sl_out

        lnk_raw = win_raw.get("lnk_files")
        if isinstance(lnk_raw, list) and lnk_raw:
            lnk_out: list[dict[str, str]] = []
            for item in lnk_raw[:32]:
                if not isinstance(item, dict):
                    continue
                lnk_out.append({
                    fk: _scrub_win_text(str(item.get(fk) or ""), 256)
                    for fk in ("member", "target_path", "arguments", "network_share", "icon_location")
                    if item.get(fk)
                })
            win_view["lnk_files"] = lnk_out

        url_raw = win_raw.get("url_shortcuts")
        if isinstance(url_raw, list) and url_raw:
            url_out: list[dict[str, str]] = []
            for item in url_raw[:32]:
                if not isinstance(item, dict):
                    continue
                url_out.append({
                    fk: _scrub_win_text(str(item.get(fk) or ""), 256)
                    for fk in ("member", "URL", "IconFile", "WorkingDirectory")
                    if item.get(fk)
                })
            win_view["url_shortcuts"] = url_out
        digest["windows_pe"] = win_view
    if native_handoff:
        digest["native_recovery"] = native_handoff
    if "web_observations" in meta:
        digest["web_observations"] = digest_web_observations(meta.get("web_observations"))
    if "web_supplement" in meta or "web_observation_plan" in meta:
        digest["web_supplement"] = project_for_digest(meta.get("web_supplement"))
        digest["web_observation_plan"] = project_plan_for_digest(
            meta.get("web_observation_plan"),
            meta.get("web_supplement"),
            meta.get("web_supplement_runtime"),
        )
    sideload_raw = meta.get("sideload_assessment")
    if isinstance(sideload_raw, dict) and sideload_raw:
        digest["sideload_assessment"] = {
            key: sideload_raw[key]
            for key in (
                "schema_version",
                "model_version",
                "exemption",
                "attribution",
                "active_planes",
                "primary",
                "review",
            )
            if key in sideload_raw
        }
    ui_observations = meta.get("ui_observations")
    if isinstance(ui_observations, list):
        clean_ui_observations = [item for item in ui_observations if isinstance(item, dict)]
        digest["ui"] = {
            "observation_count": len(clean_ui_observations),
            "statuses": [
                status if isinstance(status := item.get("status"), str)
                and status in _UI_OBSERVATION_STATUSES else "unknown"
                for item in clean_ui_observations
            ],
        }
    enrichment = _compact_enrichment(meta)
    if enrichment:
        digest["enrichment"] = enrichment
    # ★扫描覆盖缺口（core/coverage.py 协议）：哪些分析器没扫全。仅非零项，且**无缺口时整键不出现**
    #   （缺失=无事件）。没有这一段，各 count=0 分不清「样本确实没有」与「这一面根本没扫到」。
    java_scan = java_scan_counts(meta)
    if java_scan is not None:
        digest["visibility"]["java_scan"] = java_scan
    java_recovery = java_recovery_summary(meta)
    if java_recovery is not None:
        digest["visibility"]["java_recovery"] = java_recovery
    if _coverage:
        digest["coverage"] = _coverage
    parser_execution = meta.get("parser_execution")
    if isinstance(parser_execution, dict) and parser_execution:
        digest["parser_execution"] = parser_execution
    if safety := compact_capture_safety(meta.get("capture_safety_comparison")):
        digest["capture_safety"] = safety
    # jadx 持久索引状态透出（消费面之一：不透出等于没接）。兼容旧报告：只有 meta
    # 明确带 jadx_index_status 时才输出整段；key 按 hex64 语法校验后才带（绝非路径）。
    if "jadx_index_status" in meta:
        jadx_index: dict[str, Any] = {"status": meta.get("jadx_index_status")}
        index_key = meta.get("jadx_index_key")
        if isinstance(index_key, str) and re.fullmatch(r"[0-9a-f]{64}", index_key):
            jadx_index["key"] = index_key
        # ownership 比较小节（P2-C）：只有明确的 compared 摘要才投影——unavailable、
        # 缺失/未知状态一律不建 comparison（不许归零冒充合法结果）。不输出 ownership
        # 枚举值，带"非鉴真"caveat——INHERITED_OFFICIAL 绝不能被排版成鉴真结论。
        raw_summary = meta.get("jadx_ownership_summary")
        if isinstance(raw_summary, dict) and raw_summary.get("status") == "compared":
            comparison_counts: dict[str, int | None] = {}
            for bucket in ("matches", "modified", "absent", "unattributed"):
                value = raw_summary.get(bucket)
                comparison_counts[bucket] = value if type(value) is int and value >= 0 else None
            known_counts = [count for count in comparison_counts.values() if count is not None]
            # 缺失/无效不等于观察到 0。只有四桶都已记录时才复算总数，不信任上游总数。
            jadx_index["comparison"] = {
                **comparison_counts,
                "total_regions": sum(known_counts) if len(known_counts) == len(comparison_counts) else None,
                "authenticity_asserted": raw_summary.get("authenticity_asserted") is True,
                "caveat": (
                    "此处仅表示 JADX 结构匹配/差异，不是来源真实性或官方身份鉴真；"
                    "与调用方断言的 baseline 结构匹配不构成鉴真结论。"
                ),
            }
        # 查询账本 sidecar 引用锚（P2-D2）：只投影绑定所需四字段；sidecar 内容由
        # locator 指向，reason 保留在原始 meta 审计面。
        raw_ledger = meta.get("jadx_judgment_ledger")
        if isinstance(raw_ledger, dict):
            # 白名单透传、源字段存在才输出：失败锚的 attempted_*/reason/published 一并
            # 可见——digest 消费者必须能分清"已验证磁盘摘要"与"本次拟发布字节摘要"。
            jadx_index["ledger"] = {
                key: raw_ledger[key]
                for key in (
                    "locator", "digest", "attempted_digest", "event_count",
                    "attempted_event_count", "replay_ok", "reason", "published",
                    "observation_surface_only", "actual_usage_query_count",
                )
                if key in raw_ledger
            }
        digest["jadx_index"] = jadx_index

    origin_checks = meta.get("origin_checks")
    if isinstance(origin_checks, list):
        digest["origin_checks"] = [{key: row.get(key) for key in
            ("check_id", "status", "origin_status", "evidence_status", "enrichment_status", "source_outcomes")}
            for row in origin_checks if isinstance(row, dict)]
    if network_attribution is not None:
        digest["network_attribution"] = network_attribution
    if (topology := _compact_network_topology(report.get("endpoints"))) is not None:
        digest["network_topology"] = topology
    # ★告警（codex C1）：redact 模式下自由文本命中并抹掉了结构化 PII → 显式标记，不静默
    #   （提醒操作者上游把受害人 PII 写进了 subject/notes 等自由文本，脱敏虽已兜底但源头应修）。
    if redact and pii_flag[0]:
        digest["redaction_warning"] = "自由文本字段命中并抹除了结构化 PII（手机号/证件号/邮箱/卡号）；上游不应把受害人 PII 写入自由文本"
    from fxapk.core.dex_query import project_dex_handoff, project_dex_query

    dex_view = project_dex_query(meta)
    if dex_view is not None:
        digest["dex_query"] = dex_view
    dex_handoff = project_dex_handoff(meta)
    if dex_handoff is not None:
        digest["dex_query_handoff"] = dex_handoff
    from fxapk.core.runtime_diagnostics import project_runtime_diagnostics

    diagnostics = project_runtime_diagnostics(meta)
    if diagnostics is not None:
        digest["runtime_diagnostics"] = diagnostics
    if (rtc_view := _compact_rtc_screen_share(meta.get("rtc_screen_share"))) is not None:
        digest["rtc_screen_share"] = rtc_view
    from fxapk.core.lead_review import review_leads, summary

    review = review_leads(report)
    if review["items"]:
        digest["lead_review"] = summary(review)
    return digest


_CASE_OVERVIEW_CLOSURE = {
    "complete": "报告标记为完整，仍需回查原始证据",
    "partial": "证据链有缺口",
    "failed": "证据链未通过",
    "not_run": "未执行",
    "interrupted": "执行中断",
}


def render_case_review_overview(digest: object, provider_plan: object = None) -> str:
    """Render a local, display-only overview from already-produced artifacts.

    The two inputs are independent: this does not check that they refer to
    the same report. Only fixed labels and bounded counts leave this view.
    Do not feed it back into target selection, authorization or attribution.
    """
    closure = digest.get("closure") if isinstance(digest, dict) else None
    state = closure.get("status") if isinstance(closure, dict) else None
    label = _CASE_OVERVIEW_CLOSURE.get(state) if isinstance(state, str) else None
    lines = [
        "案件复核概览",
        f"证据闭环：{label or '未知或未记录'}",
    ]
    visibility = digest.get("visibility") if isinstance(digest, dict) else None
    visibility_label = "未知或未记录"
    if isinstance(visibility, dict) and visibility.get("available") is True:
        blocked = visibility.get("blocked_claims")
        if visibility.get("degraded") is True or (isinstance(blocked, list) and blocked):
            visibility_label = "存在覆盖限制，不能据未发现判定不存在"
        else:
            visibility_label = "报告含可见性记录，请回查逐来源覆盖"
    lines.append(f"输入可见性：{visibility_label}")

    from fxapk.core.provider_review import MAX_TARGETS, SCHEMA_VERSION

    plan_label = "未知或未记录"
    if (
        isinstance(provider_plan, dict)
        and provider_plan.get("kind") == "pre_report_provider_review"
        and provider_plan.get("schema_version") == SCHEMA_VERSION
    ):
        rows = provider_plan.get("targets")
        count = provider_plan.get("selected_target_count")
        status = provider_plan.get("status")
        truncated = provider_plan.get("truncated")
        if (
            type(count) is int
            and 0 <= count <= MAX_TARGETS
            and isinstance(rows, list)
            and len(rows) == count
            and all(isinstance(row, dict) for row in rows)
            and type(truncated) is bool
        ):
            if status == "needs_review" and count:
                plan_label = f"{count} 个已列目标待核"
                if truncated:
                    plan_label += "（已截断，非全部目标）"
            elif status == "insufficient_input" and count == 0:
                plan_label = "本清单未列出目标，不代表没有目标"
                if truncated:
                    plan_label += "（已截断，非全部目标）"
    lines.extend((
        f"服务商核验清单：{plan_label}",
        "两份输入分别展示，未核对来源是否一致；不确认服务商或运营者身份。",
    ))
    return "\n".join(lines)

"""证据可见性求值：这份报告**看到了什么、没看到什么**，因而哪些「未发现」不可解读为「不存在」。

## 为什么需要这一层

各分析器已经各自记录了自己的可见性事实——``dex_available``（DEX 能否解析）、``is_hardened`` /
``hardening_structural``（加壳）、``dex_string_pool``（字符串池不透明度）、``native_obfuscation``
（原生层混淆）、``artifact_lineage``（脱壳结果是否已回灌）——但**没有任何下游消费它们**。
于是一份「壳桩样本」的报告会平静地写着「未发现网络端点」，读的人（尤其是 AI）无从知道那是
「扫过了确实没有」还是「压根看不见」。

本模块把这些散落事实归一成一个可消费的视图，回答一个问题：
**基于本次实际看到的输入，哪些结论有资格下、哪些没有。**

## 三条设计纪律

1. **不重载 ``analysis_status`` / ``completeness``**。那两个字段的既定语义是「分析器执行健康度」
   （成功数 ÷ 成功+报错数），``--strict`` 的退出码依赖它。样本加固是**样本**的属性，不是
   工具跑挂了；混进去会让正常跑完的加固样本表现成「分析失败」，并冲击既有指标基线。
   可见性是**正交的第三个维度**。

2. **落到「主张」而非「分析器」**。``endpoints`` 同时扫 DEX、manifest、资源、native——DEX 不可见时
   不能把它的全部产出标成不可信：manifest 里声明的域名照样可用，运行时 pcap 实测的连接照样是硬证据。
   不可下的只是「端点已穷尽」这类**需要完整可见性**的主张。

3. **只标注，不封顶**。本模块不改 closure、不改退出码，只提供求值结果；由消费方按自己的主张
   相关性决定要不要被某条 blocker 影响。全局一刀切封顶会把真实可办案的动态证据一起降级掉。

纯函数、可离线、绝不联网、绝不抛。
"""
from __future__ import annotations

import logging
import re
from collections.abc import Callable, Mapping
from typing import Any

from fxapk.core.coverage import collect_coverage, iter_coverage_meta_keys
from fxapk.core.coverage_lattice import (
    INPUT_GAP_RANK, STEP_GAP_RANK, VISIBILITY_GAP_RANK, OrderedVisibilityRule,
    evaluate_ordered_rules, join_receipts,
)

logger = logging.getLogger(__name__)

# --- 来源可见性取值 -------------------------------------------------------
VIS_COMPLETE = "complete"        # 该来源完整可见
VIS_PARTIAL = "partial"          # 可见但有截断/部分不可读
VIS_STUB_ONLY = "stub_only"      # 只看得到壳桩，真实内容被加密/隐藏
VIS_OPAQUE = "opaque"            # 可读到字节，但内容被混淆/加密（如字符串池不透明）
VIS_UNAVAILABLE = "unavailable"  # 完全不可见（解析失败 / 缺失）
VIS_UNKNOWN = "unknown"          # 无从判断
#: java（JADX 反编译面）专用两档：外部进程有「超时被终止」与「启动/执行失败」两种**确证的**
#: 中断形态，都不是 partial（partial 意味着扫了一部分并知道扫了多少），也不是 unavailable
#: （那是「这条路没走/没得走」）。其他维度不产这两个值。
VIS_TIMEOUT = "timeout"          # 外部工具在自身 deadline 内未完成，被终止
VIS_FAILED = "failed"            # 外部工具启动失败 / 执行失败 / 调度器故障

VISIBILITY_LEVELS = frozenset({
    VIS_COMPLETE, VIS_PARTIAL, VIS_STUB_ONLY, VIS_OPAQUE,
    VIS_UNAVAILABLE, VIS_UNKNOWN, VIS_TIMEOUT, VIS_FAILED,
})


def normalize_saved_visibility_level(status: object) -> tuple[str, bool]:
    """Return a known level and whether a supplied value was invalid."""
    if isinstance(status, str) and status in VISIBILITY_LEVELS:
        return status, False
    return VIS_UNKNOWN, status is not None


#: 补救状态：脱壳这类动作**做成功**与**结果已成为当前报告的输入**是两回事，必须分开。
REM_NOT_ATTEMPTED = "not_attempted"
REM_FAILED = "failed"
REM_REANALYZED = "reanalyzed_with_extra_dex"

#: 需要「该来源完整可见」才有资格下的主张 → 依赖的来源。
#: ★只列**穷尽性/否定性**主张。肯定性主张（"发现了 X"）不受可见性影响——看见了就是看见了。
#: ★java 只挂在**依赖反编译 Java 穷尽性**的主张上：jadx 从 Java 字面量抽端点与硬编码凭据，
#: 「静态端点已穷尽」「未发现硬编码凭据」必须 Java 面完整才有资格下。其他主张（通讯录/短信/
#: 远程配置）由 DEX/资源面独立支撑，不因 JADX 失败被无关阻断。
_CLAIM_REQUIREMENTS: dict[str, tuple[str, ...]] = {
    "static_endpoint_exhaustive": ("manifest", "dex", "java", "native", "resource"),
    "no_contact_harvesting": ("dex",),
    "no_sms_interception": ("dex",),
    "no_remote_config": ("dex", "resource"),
    "config_chain_complete": ("dex", "resource"),
    "no_hardcoded_credential": ("dex", "java", "native", "resource"),
    # ★动态独有：静态再完整也证不了「跑起来到底连了谁」。加固样本尤其如此——真实后端往往
    #   只在运行时由配置下发，静态里根本不存在。没做运行时观测就下这个结论是空口。
    "runtime_contact_observed": ("runtime",),
}

#: 主张的人读名（进报告/digest 给人看）。
_CLAIM_LABELS: dict[str, str] = {
    "static_endpoint_exhaustive": "静态端点已穷尽",
    "no_contact_harvesting": "未发现通讯录窃取",
    "no_sms_interception": "未发现短信拦截/转发",
    "no_remote_config": "未发现远程配置下发",
    "config_chain_complete": "配置链已追全",
    "no_hardcoded_credential": "未发现硬编码凭据",
    "runtime_contact_observed": "已掌握运行时实连去向",
}

#: 视为「不足以支撑穷尽性主张」的可见性取值。
#: ★``partial``（扫描被截断）也在内：本表里的主张**全部是穷尽性/否定性**的，"扫了一半"支撑不了
#: "已穷尽"。这条最容易被放过——分析器跑成功、状态全绿，只是没扫完。
#: ``timeout``/``failed``（java 面外部工具中断）同列：都是**本次实测到的确证缺口**，
#: 与 partial 一样支撑不了穷尽性主张，且必须与「未评估」（unknown）分开——前者封顶，后者豁免。
_INSUFFICIENT = frozenset(
    {VIS_PARTIAL, VIS_STUB_ONLY, VIS_OPAQUE, VIS_UNAVAILABLE, VIS_TIMEOUT, VIS_FAILED}
)
#: 公开别名：closure 判断「这一维是不是**确证盲区**」时用同一份定义，别各写各的。
INSUFFICIENT = _INSUFFICIENT

#: ``runtime_report_input.reason``：抓包结果为 done/degraded 却没有列出本次写出的 runtime_report.json。
#: 运行时这一维是「跑了、但没有可读输入」，既不是纯静态，也不是「看过、无行为」。
RUNTIME_REPORT_NOT_LISTED = "runtime_report_not_listed"

_DEX_COVERAGE_KEYS: tuple[str, ...] = (
    "dex_build_provenance_items_truncated",
    "dex_obfuscation_budget_exhausted",
)
_NATIVE_COVERAGE_ANALYZERS: list[str] = [
    "api_surface_native",
    "build_provenance",
    "dns_bypass",
    "native_config_channel",
    "native_obfuscation",
    "native_struct",
]
_RESOURCE_COVERAGE_ANALYZERS: list[str] = [
    "upload_config",
    "admin_panel",
    "api_surface_asset",
    "backend_credential",
    "card_merchant",
    "config_keys",
    "crypto",
    "crypto_recipe",
    "fourth_party_payment",
    "js_bundle",
    "json_endpoints",
    "remote_config",
    "rtc_screen_share",
    "self_hosted_im",
    "sms_forwarding",
    "uniapp",
    "wallet_secret",
    "web_har",
    "web_inline_config",
    "web_redirect_chain",
    "web_request_recipe",
    "web_sideload_surface",
    "webview_jsbridge",
]
_NATIVE_COVERAGE_PREFIXES: tuple[str, ...] = tuple(f"{a}_" for a in _NATIVE_COVERAGE_ANALYZERS)
_RESOURCE_COVERAGE_PREFIXES: tuple[str, ...] = tuple(f"{a}_" for a in _RESOURCE_COVERAGE_ANALYZERS)

#: 每个可见性维度实际消费的 ``report.meta`` 原始信号键。快照会记录本轮见到的键集合，
#: 让后续刷新能区分「合法新增信号」与「旧报告被裁掉了部分输入」。
_INPUT_KEYS_BY_SOURCE: dict[str, tuple[str, ...]] = {
    "manifest": ("platform", "apk_validation_ok", "manifest_analysis_failed", "manifest_parse_reason", "package_name"),
    "dex": (
        "platform", "dex_available", "dex_parse_failed", "dex_scanned", "dex_strings_truncated", "dex_string_pool",
        "is_hardened", "hardening_structural", "extra_dex_visibility", "artifact_lineage", "unpacked",
        "main_dex_visibility", "dex_decode_visibility", "parser_execution",
        *_DEX_COVERAGE_KEYS,
    ),
    "java": ("analyzer_receipts", "jadx_receipt", "jadx_scan_truncated", "jadx_status"),
    "native": (
        "upload_config",
        "native_obfuscation", "native_files_scanned", "file_read_visibility", "flutter_analysis", "ios_bundle", "windows_pe",
        *sorted(k for k in iter_coverage_meta_keys(_NATIVE_COVERAGE_ANALYZERS) if not k.startswith("dex_")),
    ),
    "resource": (
        "upload_config",
        "uni_encrypted", "crypto_recipe", "resource_files_scanned",
        "resource_files_read_failed", "resource_listing_failed",
        "remote_config_fetch_capped",
        *sorted(iter_coverage_meta_keys(_RESOURCE_COVERAGE_ANALYZERS)),
        "file_read_visibility", "web_capture_visibility",
    ),
    "runtime": (
        "runtime_merged", "capture_quality", "capture_signals", "runtime_report_input", "runtime_merge_steps",
    ),
}


#: 纯上下文路由键：仅用于多平台语义分支与快照溯源回执，本身不构成任何扫描证据——
#: 哪怕整份报告只含 ``{"platform": "android"}``（无 ``source`` 限定），也不得触发刷新凭空造快照。
_CONTEXT_ONLY_INPUT_KEYS = frozenset({"platform"})

#: 弱正向输入：可记入快照溯源/回执，但不构成旧快照（无 ``inputs_seen``）的维度在场判据——
#: 仅凭它不能冲掉原始扫描/失败信号已丢失的确证盲区。
_WEAK_INPUT_KEYS = frozenset({"package_name"}) | _CONTEXT_ONLY_INPUT_KEYS


def input_keys_seen(
    meta: Mapping[str, object], source: str | None = None, *, receipt: bool = False
) -> tuple[str, ...]:
    """返回本轮求值实际可见的输入键（稳定排序）；``source=None`` 时覆盖全部维度。

    ``receipt=True``：如实枚举全部输入（快照 ``inputs_seen`` 溯源用）。
    指定 ``source`` 且非 receipt：旧快照兼容的逐维在场判据，排除弱正向键。
    未指定 ``source`` 且非 receipt：排除纯上下文路由键（如 ``platform``），避免无扫描证据的旧报告被造出快照。
    """
    names = (
        _INPUT_KEYS_BY_SOURCE.get(source, ())
        if source is not None
        else tuple(key for keys in _INPUT_KEYS_BY_SOURCE.values() for key in keys)
    )
    if receipt:
        weak: frozenset[str] = frozenset()
    elif source is not None:
        weak = _WEAK_INPUT_KEYS
    else:
        weak = _CONTEXT_ONLY_INPUT_KEYS
    return tuple(sorted(key for key in names if key in meta and key not in weak))


def _meta(report: Any) -> dict:
    if not isinstance(report, dict):
        return {}
    m = report.get("meta")
    return m if isinstance(m, dict) else {}


def _join_visibility(entries: list[dict]) -> tuple[str, list[str]]:
    """Monotone worst-gap reduction of declarative visibility receipts.

    ``None`` (no receipts at all) means unobserved → ``unknown``; ``unknown`` is never
    mistaken for confirmed completeness — ``complete`` requires an explicit positive
    receipt. On equal rank the earlier (higher-priority) receipt's reasons win.
    """
    receipt = join_receipts(entries, VISIBILITY_GAP_RANK)
    if receipt is None or receipt.status is None or receipt.rank == 0:
        return VIS_UNKNOWN, ["该来源无任何扫描信号（旧报告，或扫描未运行）——完整性未评估，不得按已确认完整解读"]
    status = receipt.status if receipt.status in VISIBILITY_LEVELS else VIS_UNKNOWN
    reason = receipt.reason
    why = [str(reason)] if isinstance(reason, str) and reason else []
    return status, why



# Supplemental inspection is deliberately not in _SOURCE_EVALUATORS or
# _CLAIM_REQUIREMENTS. A Hermes result describes only the inspected HBC surface.
_HERMES_RECEIPT_LEVELS = {
    "ok": VIS_COMPLETE,
    "partial": VIS_PARTIAL,
    "failed": VIS_FAILED,
    "skipped": VIS_UNAVAILABLE,
    "unavailable": VIS_UNAVAILABLE,
}


def _hermes_visibility_receipt(raw: object) -> dict[str, str]:
    if (
        not isinstance(raw, dict)
        or raw.get("provenance") != "derived-hermes"
        or raw.get("host_only") is not True
        or raw.get("runtime_observed") is not False
        or raw.get("closure_evidence") is not False
    ):
        return {"status": VIS_UNKNOWN, "reason": "hermes_receipt_untrusted"}

    status = raw.get("status")
    level = _HERMES_RECEIPT_LEVELS.get(status) if isinstance(status, str) else None
    if level is None:
        return {"status": VIS_UNKNOWN, "reason": "hermes_receipt_unrecognized"}
    if level == VIS_COMPLETE:
        gaps, skipped, members = (
            raw.get("coverage_gaps"), raw.get("skipped_members"), raw.get("inspected_members")
        )
        count = raw.get("member_count")
        if (
            not isinstance(count, int)
            or isinstance(count, bool)
            or not 1 <= count <= 4
            or not isinstance(members, list)
            or len(members) != count
            or not isinstance(gaps, list)
            or not isinstance(skipped, list)
        ):
            return {"status": VIS_UNKNOWN, "reason": "hermes_receipt_unrecognized"}
        identities: set[str] = set()
        member_gap = False
        for member in members:
            if not isinstance(member, dict) or member.get("status") != "ok":
                return {"status": VIS_UNKNOWN, "reason": "hermes_receipt_unrecognized"}
            identity = member.get("member")
            if not isinstance(identity, str) or not identity.strip() or identity in identities:
                return {"status": VIS_UNKNOWN, "reason": "hermes_receipt_unrecognized"}
            if "coverage_gap" not in member:
                return {"status": VIS_UNKNOWN, "reason": "hermes_receipt_unrecognized"}
            identities.add(identity)
            member_gap = member_gap or member["coverage_gap"] is not None
        if gaps or skipped or member_gap:
            return {"status": VIS_PARTIAL, "reason": "hermes_coverage_gap"}

    # Only fixed codes are copied. The receipt's reason/member values may be untrusted.
    return {"status": level, "reason": f"hermes_{status}"}


def with_hermes_coverage(assessment: dict[str, Any], receipt: object) -> dict[str, Any]:
    """Attach a monotone, HBC-only coverage observation without changing claim eligibility."""
    existing = assessment.get("supplemental")
    supplemental = dict(existing) if isinstance(existing, dict) else {}
    raw_prior = supplemental.get("hermes")
    prior_status = raw_prior.get("visibility") if isinstance(raw_prior, dict) else None
    # Saved gaps are conservative context, not fresh proof of completeness.
    prior_gap = prior_status if isinstance(prior_status, str) and prior_status in _INSUFFICIENT else None
    status, _ = _join_visibility([
        {"status": prior_gap},
        _hermes_visibility_receipt(receipt),
    ])
    supplemental["hermes"] = {"visibility": status}
    return {**assessment, "supplemental": supplemental}


def _hit(status: str, *why: str) -> dict[str, Any]:
    """Terminal ordered-rule entry."""
    return {"status": status, "why": list(why)}


def _ordered_visibility(
    meta: dict, rules: tuple[OrderedVisibilityRule, ...], default: tuple[str, str | None]
) -> tuple[str, list[str]]:
    """Shared precedence reducer: first terminal rule wins; earlier context notes prefix its reasons.

    No terminal rule → the source's own default (unobserved sources default to ``unknown``).
    """
    hit, notes = evaluate_ordered_rules(meta, rules)
    if hit is None:
        status, reason = default
        return status, [*notes, *([reason] if reason else [])]
    why = hit.get("why")
    return hit["status"], [*notes, *(why if isinstance(why, list) else [])]


def _signal_status(value: object) -> str:
    """Classify a coverage signal count: absent (unobserved) / zero (no coverage) / positive."""
    if value is None:
        return "unobserved"
    if isinstance(value, int) and not isinstance(value, bool):
        return "positive" if value > 0 else "zero"
    return "malformed"


def _manifest_visibility(meta: dict) -> tuple[str, list[str]]:
    """区分 APK 校验拒绝和清单分析失败；无任何信号 = 未评估（unknown），不得按完整论。

    声明式归约：确证失败（unavailable）在格点上恒压过观察信号；只有显式正向信号
    （清单面字段已写出）才构成 complete 凭据——「没记录失败」不等于「清单面看全了」。
    """
    entries: list[dict] = []
    if meta.get("apk_validation_ok") is False:
        entries.append({
            "status": VIS_UNAVAILABLE,
            "reason": "APK 合法性校验未通过（apk_validation_ok=False）："
                      "Manifest/包名/组件/权限面不可信，相关『未发现』不构成完整结论",
        })
    if meta.get("manifest_analysis_failed") is True:
        reason = meta.get("manifest_parse_reason")
        if not isinstance(reason, str) or reason not in ("manifest_xml_empty", "manifest_xml_malformed"):
            reason = "manifest_analyzer_error"
        entries.append({
            "status": VIS_UNAVAILABLE,
            "reason": f"Manifest 分析未成功完成（{reason}）：清单面不能作穷尽性结论",
        })
    platform = _norm_platform(meta)
    if platform == "android" and isinstance(meta.get("package_name"), str) and meta["package_name"]:
        entries.append({"status": VIS_COMPLETE, "reason": None})
    if platform not in {"android", "web"} and not entries:
        return VIS_UNKNOWN, ["该非 Android 样本不具备 AndroidManifest 清单面"]
    return _join_visibility(entries)


def manifest_observation_unavailable(meta: dict) -> bool:
    """Share authoritative Manifest coverage failures with report consumers."""
    return _manifest_visibility(meta)[0] == VIS_UNAVAILABLE


def _dex_extra_loaded(meta: Mapping[str, Any]) -> int:
    extra = meta.get("extra_dex_visibility")
    return int(extra.get("loaded") or 0) if isinstance(extra, dict) else 0


def _dex_hardening(meta: Mapping[str, Any]) -> tuple[bool, object]:
    """``packed`` 为空不等于未加固：结构判据命中时 ``packed`` 仍是 None 而 ``is_hardened`` 为 True。"""
    structural = meta.get("hardening_structural")
    structural_reason = structural.get("reason") if isinstance(structural, dict) else None
    return bool(structural_reason) or bool(meta.get("is_hardened")), structural_reason


def _dex_stub_rule(meta: dict) -> dict | None:
    # ★加固结论描述的是**原包**。一旦有脱壳 dump 的额外 DEX 并入本次分析（loaded>0），真实代码
    #   已重新可见，不再等同「只剩壳桩」；手动 `analyze --extra-dex` 回灌不设 remediation，
    #   所以必须看 loaded，否则 stub_only 永远抢先命中，抵消回灌收益。
    hardened, structural_reason = _dex_hardening(meta)
    if not hardened or _dex_extra_loaded(meta) > 0 or _remediation(meta)[0] == REM_REANALYZED:
        return None
    if structural_reason:
        return _hit(VIS_STUB_ONLY, f"结构判据命中加固：{structural_reason}")
    return _hit(VIS_STUB_ONLY, f"加固判定 is_hardened=True（厂商：{meta.get('packed') or '未识别'}）")


def _dex_hardened_note(meta: dict) -> dict | None:
    """Context only: reached when the stub rule did not match."""
    if not _dex_hardening(meta)[0]:
        return None
    loaded = _dex_extra_loaded(meta)
    if loaded > 0:
        return {"note": f"原包加固，但已并入 {loaded} 个脱壳回灌 DEX——按并入完整度评估 DEX 可见性，不再按壳桩论"}
    # 回灌只撤销原包的壳桩判定；当前输入仍须逐项检查，不是完整扫描的凭据。
    return {"note": "原包加固；当前输入为脱壳回灌产物，按本次实际扫描评估"}


def _dex_extra_failed_rule(meta: dict) -> dict | None:
    # ★脱壳产物没全并进来同样是 DEX 面缺口（实测 33 个 dump 只解析成 10 个而分析器 error=0）；
    #   先于截断判定，因为"两成输入没进来"比"字符串扫到一半"缺得更多。
    extra = meta.get("extra_dex_visibility")
    if not isinstance(extra, dict) or int(extra.get("failed") or 0) <= 0:
        return None
    by_error = extra.get("failures_by_error")
    kinds = (
        "，".join(f"{k}×{v}" for k, v in list(by_error.items())[:3])
        if isinstance(by_error, dict) and by_error
        else ""
    )
    return _hit(
        VIS_PARTIAL,
        f"额外 DEX 请求 {extra.get('requested')} 个、仅并入 {extra.get('loaded')} 个，"
        f"{extra.get('failed')} 个解析失败（{kinds}）——脱壳产物未全部进入分析",
    )


def _dex_truncated_rule(meta: dict) -> dict | None:
    # ★扫描截断是最隐蔽的缺口：分析器"跑成功了"，只是没扫完；截断的**事实**必须传下去。
    if not meta.get("dex_strings_truncated"):
        return None
    by = meta.get("dex_strings_truncated_by")
    who = f"（{', '.join(str(x) for x in by[:6])}）" if isinstance(by, list) and by else ""
    return _hit(VIS_PARTIAL, f"DEX 字符串数超上限被截断，后段未扫（分析器成功但未扫全）{who}")


def _dex_main_partial(meta: dict) -> dict | None:
    main = meta.get("main_dex_visibility")
    if isinstance(main, dict) and main.get("complete") is False:
        return _hit(VIS_PARTIAL, "主 DEX 部分失败、枚举中断或重复成员名无法唯一解析；见 main_dex_visibility")
    return None


_DEX_DEOBF_PARTIAL_REASON = (
    "DEX 静态字节码反混淆预算触发（部分方法未完成扫描）；原始字符串池与已还原证据保留，见 dex_decode_visibility"
)


def _dex_decode_partial(meta: dict) -> dict | None:
    decoded = meta.get("dex_decode_visibility")
    if isinstance(decoded, dict) and decoded.get("status") == "partial":
        return _hit(VIS_PARTIAL, "DEX 字符串解码预算触发或解码中断；已读证据保留，见 dex_decode_visibility")
    return None


_DEX_DEOBF_GAP_PREFIX = "DEX 静态反混淆覆盖缺口："
_DEOBF_GAP_REASONS = {
    "code_units_over_limit": "超出单方法代码单元上限未扫描",
    "wall_clock": "墙钟预算截断",
    "method_cap": "方法数上限截断",
    "recovered_cap": "还原条数上限截断",
    "inline_candidate_cap": "单方法内联候选超过 64 组截断",
    "tracked_array_budget": "单方法数组跟踪预算截断",
    "class_data_limit": "类数据条目上限截断",
    "class_data_unreadable": "类数据不可读",
    "code_unreadable": "方法代码不可读",
    "method_ref_unresolved": "方法引用不可解析",
    "unsupported_format": "DEX 格式不受支持",
    "internal_error": "异常中止",
    "decode_limit": "超出 DecodeLimits 未并入",
}
_DEOBF_GAP_UNITS = {"dex": "个 DEX", "classes": "个类", "methods": "个方法", "budget": "次 DEX 调用", "records": "条已还原记录"}
_DEOBF_METHOD_COUNTS = (
    ("deobf_methods_attempted", "尝试"),
    ("deobf_methods_completed", "完成"),
    ("deobf_methods_skipped", "跳过"),
    ("deobf_methods_interrupted", "中途中断"),
    ("deobf_methods_truncated", "资源截断"),
    ("deobf_methods_not_reached", "未到达"),
)


def _dex_deobf_gap_detail(decoded: dict) -> list[str]:
    gaps = decoded.get("deobf_coverage_gaps")
    parts: list[str] = []
    for scope, reasons in sorted(gaps.items()) if isinstance(gaps, dict) else ():
        for reason, count in sorted(reasons.items()) if isinstance(reasons, dict) else ():
            if type(count) is int and count > 0:
                text = f"{_DEOBF_GAP_REASONS.get(reason, reason)} {count} {_DEOBF_GAP_UNITS.get(scope, scope)}"
                largest = decoded.get("deobf_largest_skipped_code_units")
                if reason == "code_units_over_limit" and type(largest) is int and largest > 0:
                    text += f"（最长 {largest} 代码单元）"
                parts.append(text)
    counts = [(label, decoded.get(key)) for key, label in _DEOBF_METHOD_COUNTS]
    if parts and all(type(n) is int for _, n in counts):
        parts.append("方法" + "、".join(f"{label} {n}" for label, n in counts))
    return [_DEX_DEOBF_GAP_PREFIX + "；".join(parts)] if parts else []


def _dex_deobf_partial(meta: dict) -> dict | None:
    decoded = meta.get("dex_decode_visibility")
    if isinstance(decoded, dict) and decoded.get("deobf_budget_exhausted") is True:
        return _hit(VIS_PARTIAL, _DEX_DEOBF_PARTIAL_REASON, *_dex_deobf_gap_detail(decoded))
    return None


def _dex_coverage_gap_rule(meta: dict) -> dict | None:
    gaps = {k: v for k, v in collect_coverage(meta).items() if k in _DEX_COVERAGE_KEYS}
    if not gaps:
        return None
    detail = "、".join(f"{k}={v}" for k, v in sorted(gaps.items()))
    return _hit(VIS_PARTIAL, f"DEX 分析器扫描覆盖未穷尽（{detail}）：后段字符或条目未完整参与评估")


def _dex_opaque_pool(meta: dict) -> dict | None:
    pool = meta.get("dex_string_pool")
    if isinstance(pool, dict) and pool.get("suspicious"):
        return _hit(VIS_OPAQUE, "字符串池不透明度超阈（编译期字符串混淆）")
    return None


def _norm_platform(meta: Mapping[str, object]) -> str:
    raw = meta.get("platform")
    return (raw.strip().lower() if isinstance(raw, str) else "") or "android"


def _dex_unavailable_rule(meta: dict) -> dict | None:
    if meta.get("dex_available") is not False:
        return None
    if _norm_platform(meta) not in {"android", "web"}:
        return None
    return _hit(VIS_UNAVAILABLE, "DEX 解析失败（dex_available=False）")


def _dex_not_scanned_rule(meta: dict) -> dict | None:
    if meta.get("dex_scanned") is not False:
        return None
    if _norm_platform(meta) not in {"android", "web"}:
        return None
    return _hit(VIS_UNAVAILABLE, "有分析器未完成 DEX 扫描（dex_scanned=False）")


_DEX_RULES: tuple[OrderedVisibilityRule, ...] = (
    OrderedVisibilityRule("dex_parse_failed", lambda m: _hit(
        VIS_UNAVAILABLE, "未取得可解析的 DEX（dex_parse_failed=True）"
    ) if m.get("dex_parse_failed") is True else None),
    OrderedVisibilityRule("dex_unavailable", _dex_unavailable_rule),
    OrderedVisibilityRule("main_dex_partial", _dex_main_partial),
    OrderedVisibilityRule("dex_decode_partial", _dex_decode_partial),
    OrderedVisibilityRule("stub_only", _dex_stub_rule),
    OrderedVisibilityRule("hardened_context", _dex_hardened_note),
    OrderedVisibilityRule("string_pool_opaque", _dex_opaque_pool),
    OrderedVisibilityRule("extra_dex_failed", _dex_extra_failed_rule),
    OrderedVisibilityRule("strings_truncated", _dex_truncated_rule),
    OrderedVisibilityRule("dex_not_scanned", _dex_not_scanned_rule),
    OrderedVisibilityRule("dex_deobf_partial", _dex_deobf_partial),
    OrderedVisibilityRule("dex_coverage_gaps", _dex_coverage_gap_rule),
)


def _dex_visibility(meta: dict) -> tuple[str, list[str]]:
    """DEX 层可见性 + 判定依据：``_DEX_RULES`` 按优先级首个命中定档；全未命中 = 已扫描完整。

    定档只看首个命中；判定依据另外按规则顺序追加其余命中规则的原因（去重），高优先级档位不遮蔽其他缺口。
    """
    if _norm_platform(meta) not in {"android", "web"}:
        default: tuple[str, str | None] = (
            VIS_UNKNOWN,
            "该非 Android 样本不具备 Android DEX 行为扫描面，不支撑基于 DEX 的否定性行为主张",
        )
    else:
        default = (VIS_COMPLETE, None)
    status, why = _ordered_visibility(meta, _DEX_RULES, default)
    for rule in _DEX_RULES:
        produced = rule.evaluate(meta)
        if isinstance(produced, Mapping) and isinstance(produced.get("status"), str):
            why.extend(w for w in produced.get("why") or () if isinstance(w, str) and w not in why)
    return status, why


def _java_complete_conflicts(receipt: Mapping[str, object]) -> bool:
    """Reject explicit contradictions without requiring fields omitted by old receipts."""
    if receipt.get("status") != "ok" or receipt.get("reason_codes", []) != []:
        return True
    if "cleanup" in receipt:
        cleanup = receipt["cleanup"]
        if not isinstance(cleanup, Mapping) or cleanup.get("complete") is not True:
            return True
    if "scan" not in receipt:
        return False
    scan = receipt["scan"]
    if not isinstance(scan, Mapping):
        return True
    if scan.get("scan_limit_hit", False) is not False or scan.get("discovery_failed", False) is not False:
        return True
    for key in ("read_failed", "truncated_files", "scan_exceptions"):
        count = scan.get(key, 0)
        if type(count) is not int or count != 0:
            return True
    counts = [scan[key] for key in ("files_scanned", "files_selected", "files_total") if key in scan]
    # A missing counterpart is not a contradiction; ratios still require both.
    return any(type(count) is not int or count < 0 or count != counts[0] for count in counts)


def _java_scheduler_rule(meta: dict) -> dict | None:
    """调度层 scheduler_timeout/scheduler_error 比 analyzer 自报状态更外层，优先定档。"""
    receipts = meta.get("analyzer_receipts")
    sched = receipts.get("jadx") if isinstance(receipts, dict) else None
    if not isinstance(sched, dict):
        return None
    execution = str(sched.get("execution") or "")
    if execution == "scheduler_timeout":
        return _hit(VIS_TIMEOUT, "JADX 在调度预算内未完成、被调度器终止（scheduler_timeout）")
    if execution in ("analyzer_error", "scheduler_error"):
        return _hit(VIS_FAILED, f"JADX 执行失败（{execution}）——Java 面本次未有效覆盖")
    return None


def _java_receipt_rule(meta: dict) -> dict | None:
    """coverage receipt 存在即终局：``complete=True`` 是 complete 档的**唯一**凭据。"""
    receipt = meta.get("jadx_receipt")
    if not isinstance(receipt, dict):
        return None
    status = str(receipt.get("status") or "")
    if status == "timeout":
        return _hit(VIS_TIMEOUT, "JADX 反编译超时被终止，Java 面未穷尽；已读取文件数以扫描回执为准")
    if status == "failed":
        return _hit(VIS_FAILED, "jadx 反编译失败——Java 面本次未有效覆盖")
    if status == "no_apk_path":
        return _hit(VIS_UNAVAILABLE, "无 apk_path，jadx 未执行")
    if receipt.get("complete") is True:
        if _java_complete_conflicts(receipt):
            return _hit(VIS_PARTIAL, "Java 覆盖回执的完整标记与扫描记录冲突，不能判为完整")
        return _hit(VIS_COMPLETE)
    reasons = receipt.get("reason_codes")
    detail = (
        "、".join(str(r) for r in reasons[:6])
        if isinstance(reasons, list) and reasons
        else "receipt 契约不满足"
    )
    return _hit(VIS_PARTIAL, f"Java 覆盖不完整（{detail}）——穷尽性主张无资格，阳性发现不受影响")


def _java_legacy_rule(meta: dict) -> dict | None:
    """旧报告（无 receipt）：只认确证失败态，绝不由旧 ok 虚构 complete。"""
    status = str(meta.get("jadx_status") or "")
    if status == "timeout":
        return _hit(VIS_TIMEOUT, "jadx 反编译超时（旧报告口径）——Java 面未穷尽")
    if status == "failed":
        return _hit(VIS_FAILED, "jadx 反编译失败（旧报告口径）")
    if status == "no_apk_path":
        return _hit(VIS_UNAVAILABLE, "无 apk_path，jadx 未执行（旧报告口径）")
    if status == "partial" or meta.get("jadx_scan_truncated"):
        return _hit(VIS_PARTIAL, "jadx 产出部分缺失或扫描被截断（旧报告口径）")
    if status == "ok":
        return _hit(VIS_UNKNOWN, "旧报告：jadx_status=ok 但无 coverage receipt，读失败/截断/清理无从核对，完整性未评估")
    return None


_JAVA_RULES: tuple[OrderedVisibilityRule, ...] = (
    OrderedVisibilityRule("scheduler_receipt", _java_scheduler_rule),
    OrderedVisibilityRule("coverage_receipt", _java_receipt_rule),
    OrderedVisibilityRule("legacy_status", _java_legacy_rule),
)


def _java_visibility(meta: dict) -> tuple[str, list[str]]:
    """java（JADX 反编译）面可见性——**独立于** ``dex`` 通道，绝不反向降级 Androguard 的观察。

    权威链（新→旧）见 ``_JAVA_RULES``：调度器 receipt → coverage receipt → 旧报告 jadx_status。
    旧 ``jadx_status=ok`` 只说 CLI 退出码 0，记 unknown，宁可未评估也不虚构完整。
    """
    return _ordered_visibility(meta, _JAVA_RULES, (VIS_UNKNOWN, "Java 面无扫描信号（jadx 未运行，或旧报告）"))


_JAVA_PRODUCER_INPUT_GAP = "producer_dex_input_read_error"
_JAVA_PRODUCER_SAVE_GAP = "producer_java_save_error"
_JAVA_CLEANUP_GAP = "cleanup_incomplete"


def _java_cleanup_gap(receipt: object) -> bool:
    """Recognize an explicit cleanup conflict or a recorded cleanup gap."""
    if not isinstance(receipt, dict) or receipt.get("status") != "ok":
        return False
    cleanup = receipt.get("cleanup")
    if not isinstance(cleanup, dict) or cleanup.get("complete") is not False:
        return False
    if receipt.get("complete") is True:
        return True
    schema, reasons = receipt.get("schema"), receipt.get("reason_codes")
    return (
        type(schema) is int
        and schema == 1
        and receipt.get("complete") is False
        and isinstance(reasons, list)
        and all(isinstance(reason, str) for reason in reasons)
        and _JAVA_CLEANUP_GAP in reasons
    )


def _java_producer_gap(receipt: object, reason: str) -> bool:
    """Require corroboration in an owned producer run, not just a saved reason."""
    if not isinstance(receipt, dict) or receipt.get("complete") is not False:
        return False
    schema = receipt.get("schema")
    if type(schema) is not int or schema != 1:
        return False
    status = receipt.get("status")
    if status not in (VIS_PARTIAL, VIS_TIMEOUT):
        return False
    reasons, runs = receipt.get("reason_codes"), receipt.get("runs")
    if not isinstance(reasons, list) or not isinstance(runs, list):
        return False
    status_reason = "producer_partial" if status == VIS_PARTIAL else "producer_timeout"
    return reason in reasons and status_reason in reasons and any(
        isinstance(run, dict)
        and run.get("status") in (VIS_PARTIAL, VIS_TIMEOUT)
        and run.get("ownership_complete") is True
        and isinstance(run.get("reason_codes"), list)
        and reason in run["reason_codes"]
        for run in runs
    )


def _java_file_gap_codes(meta: dict, receipt: object) -> list[str]:
    """Only project file-level causes corroborated by a current scan receipt."""
    if not isinstance(receipt, dict) or receipt.get("complete") is not False:
        return []
    schema = receipt.get("schema")
    if type(schema) is not int or schema != 1 or receipt.get("status") not in ("ok", VIS_PARTIAL):
        return []
    reasons, scan = receipt.get("reason_codes"), receipt.get("scan")
    counts = java_scan_counts(meta)
    if not isinstance(reasons, list) or not isinstance(scan, dict) or counts is None:
        return []
    read, total = counts["files_scanned"], counts["files_total"]
    selected, failed, truncated = (scan.get(k) for k in ("files_selected", "read_failed", "truncated_files"))
    if (
        type(selected) is not int or type(failed) is not int or type(truncated) is not int
        or not read <= selected <= total
        or failed != selected - read
        or not 0 <= truncated <= read
    ):
        return []
    return [
        reason
        for count, reason in ((failed, "read_failed"), (truncated, "source_file_truncated"))
        if count > 0 and reason in reasons
    ]


def java_coverage_observation(report: object) -> dict[str, str | list[str]]:
    """Project Java coverage without emitting report-supplied diagnostic text."""
    meta = _meta(report)
    state, _ = _java_visibility(meta)
    receipt = meta.get("jadx_receipt")
    raw = receipt.get("reason_codes") if isinstance(receipt, dict) else None
    allowed = ("producer_partial", "scan_limit_hit")
    codes = (
        sorted({code for code in raw if isinstance(code, str) and code in allowed})
        if state == VIS_PARTIAL and isinstance(raw, list) else []
    )
    if state == VIS_PARTIAL:
        codes = sorted([*codes, *_java_file_gap_codes(meta, receipt)])
    if state in (VIS_PARTIAL, VIS_TIMEOUT) and _java_producer_gap(receipt, _JAVA_PRODUCER_INPUT_GAP):
        codes = sorted([*codes, _JAVA_PRODUCER_INPUT_GAP])
    if state in (VIS_PARTIAL, VIS_TIMEOUT) and _java_producer_gap(receipt, _JAVA_PRODUCER_SAVE_GAP):
        codes = sorted([*codes, _JAVA_PRODUCER_SAVE_GAP])
    if state in (VIS_PARTIAL, VIS_TIMEOUT) and _java_cleanup_gap(receipt):
        codes = sorted([*codes, _JAVA_CLEANUP_GAP])
    return {"state": state, "reason_codes": codes}


RESTORED_SOURCE_NOTE = "★沿用先前快照：支撑该判定的原始信号已不在 meta 中（报告疑经裁剪）"
PERSISTED_VISIBILITY_INVALID_NOTE = "可见性字段结构异常；输入完整性未知"


def persisted_visibility_containers_valid(raw: object) -> bool:
    """Check persisted section containers without inferring visibility or reviewing their contents."""
    return (
        isinstance(raw, dict)
        and isinstance(raw.get("sources", {}), dict)
        and isinstance(raw.get("blocked_claims", []), list)
        and isinstance(raw.get("notes", []), list)
        and isinstance(raw.get("next_actions", []), list)
    )


def java_scan_counts(meta: object) -> dict[str, int] | None:
    """Return observed reads and enumerated files from a valid JADX scan pair."""
    receipt = meta.get("jadx_receipt") if isinstance(meta, Mapping) else None
    scan = receipt.get("scan") if isinstance(receipt, Mapping) else None
    if not isinstance(scan, Mapping):
        return None
    scanned, total = scan.get("files_scanned"), scan.get("files_total")
    if type(scanned) is not int or type(total) is not int or not 0 <= scanned <= total:
        return None
    return {"files_scanned": scanned, "files_total": total}


def java_recovery_summary(meta: object) -> dict[str, Any] | None:
    """A second process never overwrites a nonzero primary exit or Java coverage."""
    from .java_method_evidence import verified_methods

    r = meta.get("jadx_receipt") if isinstance(meta, Mapping) else None
    if not isinstance(r, Mapping) or "supplement" not in r:
        return None
    invalid = {"status": "unverified"}
    extra, scan, runs = r["supplement"], r.get("scan"), r.get("runs")
    if not isinstance(extra, Mapping) or not isinstance(scan, Mapping):
        return invalid
    if not isinstance(runs, list) or not runs or not isinstance(runs[0], Mapping):
        return invalid
    primary = runs[0]
    code = primary.get("returncode")
    if type(code) is not int or code == 0 or r.get("complete") is not False:
        return invalid
    errors = primary.get("producer_error_count")
    if errors is not None and (type(errors) is not int or not 0 <= errors <= 10**9):
        return invalid
    counts = scan.get("decompilation_diagnostics")
    if not isinstance(counts, Mapping) or extra.get("mode") != "fallback":
        return invalid
    fields = ("target_methods", "matched_methods", "unresolved_methods", "instruction_lines",
              "files_scanned", "files_total", "read_failed", "truncated_files", "scan_exceptions")
    n: dict[str, int] = {}
    for source, keys in ((extra, fields), (counts, ("error_markers", "affected_files", "method_stubs"))):
        for k in keys:
            v = source.get(k)
            if type(v) is not int or not 0 <= v <= 2**32:
                return invalid
            n[k] = v
    status, rc = extra.get("status"), extra.get("returncode")
    if status not in ("ok", "partial", "failed", "timeout", "skipped", "unavailable"):
        return invalid
    if rc is not None and type(rc) is not int:
        return invalid
    if (
        n["matched_methods"] + n["unresolved_methods"] != n["target_methods"]
        or n["target_methods"] != n["method_stubs"]
        or n["files_scanned"] > n["files_total"]
        or n["instruction_lines"] < n["matched_methods"]
        or (n["matched_methods"] and not n["files_scanned"])
        or (status == "skipped" and (rc is not None or n["matched_methods"]))
    ):
        return invalid
    if n["matched_methods"] or status == "ok":
        job = extra.get("run")
        if not isinstance(job, Mapping) or rc != 0 or type(job.get("returncode")) is not int:
            return invalid
        if job.get("returncode") != 0 or job.get("status") != "ok" or job.get("producer_error_count", 0):
            return invalid
        if any(job.get(k) is not True for k in ("ownership_complete", "termination_complete")):
            return invalid
        if any(job.get(k) is not False for k in ("forced_tree_kill", "timed_out")):
            return invalid
    if status == "ok" and (
        n["unresolved_methods"] or n["read_failed"] or n["truncated_files"] or n["scan_exceptions"]
        or extra.get("scan_limit_hit") is not False or extra.get("discovery_failed") is not False
    ):
        return invalid
    try:
        methods = verified_methods(extra, n, meta.get("sample_sha256") if isinstance(meta, Mapping) else None)
    except (ValueError, TypeError, KeyError, IndexError, OverflowError):
        return invalid
    return {
        "status": status, "first_returncode": code, "producer_errors": errors,
        "returncode": rc, "mode": "fallback", "scope": "instruction_only", **n, **methods,
    }


_JAVA_SAVED_CONFLICT_NOTE = "Java 可见性快照的完整状态与截断扫描记录冲突，不能判为完整"
_JAVA_SAVED_FILE_LIMIT_NOTE = "Java 可见性快照的完整状态与文件数量上限记录冲突（scan_limit_hit），不能判为完整"
#: 由 ``_CLAIM_REQUIREMENTS`` 派生：依赖 java 面的主张（保持表内顺序）。
_JAVA_SAVED_CONFLICT_CLAIMS = tuple(
    claim for claim, required in _CLAIM_REQUIREMENTS.items() if "java" in required
)


def project_persisted_visibility(meta: dict[str, Any]) -> object:
    """Project saved evidence without reassessing legacy coverage."""
    saved = project_saved_java_visibility(meta)
    if isinstance(saved, dict) and persisted_visibility_containers_valid(saved):
        return _with_read_budget_notes(saved, meta)
    return saved


def project_saved_java_visibility(meta: dict[str, Any]) -> object:
    """Downgrade only a saved complete Java view contradicted by a verified receipt."""
    saved = meta.get("visibility")
    if not isinstance(saved, dict) or not persisted_visibility_containers_valid(saved):
        return saved
    sources = saved.get("sources", {})
    java = sources.get("java")
    if java == VIS_COMPLETE:  # Legacy scalar accepted by HTML's existing display contract.
        java = {"visibility": VIS_COMPLETE}
    if not isinstance(java, dict) or java.get("visibility") != VIS_COMPLETE:
        return saved
    why = java.get("why", [])
    if why is None or why is False or why == "":
        why = []
    # Preserve mixed legacy reasons so renderers can still flag invalid entries.
    if not isinstance(why, list):
        return saved

    receipt = meta.get("jadx_receipt")
    state = VIS_PARTIAL
    if _java_producer_gap(receipt, _JAVA_PRODUCER_INPUT_GAP):
        state, _ = _java_visibility(meta)
        # Scheduler status still overrides the producer, just as for a fresh report.
        conflict_note = "JADX 本轮记录了输入读取失败，保存的 Java 可见性不能判为完整"
    elif _java_producer_gap(receipt, _JAVA_PRODUCER_SAVE_GAP):
        state, _ = _java_visibility(meta)
        conflict_note = "JADX 本轮记录了源码保存失败，保存的 Java 可见性不能判为完整"
    elif (scan_note := _saved_java_scan_conflict(meta)) is not None:
        conflict_note = scan_note
    elif _java_cleanup_gap(receipt):
        state, _ = _java_visibility(meta)
        conflict_note = "JADX 清理未完成（cleanup_incomplete），保存的 Java 可见性不能判为完整"
    else:
        return saved

    raw_claims = saved.get("claims")
    claims = dict(raw_claims) if isinstance(raw_claims, dict) else {}
    blocked = list(saved.get("blocked_claims", []))
    for claim in _JAVA_SAVED_CONFLICT_CLAIMS:
        prior = claims.get(claim)
        claim_view = dict(prior) if isinstance(prior, dict) else {}
        missing = claim_view.get("missing_sources")
        missing_sources = list(missing) if isinstance(missing, list) else []
        if "java" not in missing_sources:
            missing_sources.append("java")
        unknown = claim_view.get("unassessed_sources")
        if isinstance(unknown, list) and "java" in unknown:
            claim_view["unassessed_sources"] = [source for source in unknown if source != "java"]
        claims[claim] = {
            **claim_view,
            "label": _CLAIM_LABELS[claim],
            "eligible": False,
            "missing_sources": missing_sources,
        }
        if claim not in blocked:
            blocked.append(claim)

    notes = list(saved.get("notes", []))
    note = f"[java] {conflict_note}"
    if note not in notes:
        notes.append(note)
    return {
        **saved,
        "sources": {
            **sources,
            "java": {
                **java,
                "visibility": state,
                "why": why if conflict_note in why else [*why, conflict_note],
            },
        },
        "claims": claims,
        "blocked_claims": blocked,
        "notes": notes,
        "degraded": True,
    }


def _saved_java_scan_conflict(meta: dict[str, Any]) -> str | None:
    """Validate the established file-count and byte-truncation projections."""
    receipt = meta.get("jadx_receipt")
    if not isinstance(receipt, dict) or receipt.get("status") != "ok" or type(receipt.get("complete")) is not bool:
        return None
    scan = receipt.get("scan")
    counts = java_scan_counts(meta)
    if not isinstance(scan, dict) or counts is None:
        return None
    truncated = scan.get("truncated_files")
    if type(truncated) is not int or not 0 <= truncated <= counts["files_scanned"]:
        return None
    if any(type(scan.get(key, False)) is not bool for key in ("scan_limit_hit", "discovery_failed")):
        return None
    if any(type(scan.get(key, 0)) is not int or scan.get(key, 0) < 0 for key in ("read_failed", "scan_exceptions")):
        return None
    selected = scan.get("files_selected", counts["files_total"])
    if type(selected) is not int or not counts["files_scanned"] <= selected <= counts["files_total"]:
        return None

    conflict_note = _JAVA_SAVED_CONFLICT_NOTE
    if truncated == 0:
        # A native count-limited scan has a positive selection. Each selected file
        # is read or counted as a read failure; cleanup can fail independently.
        cleanup = receipt.get("cleanup")
        read_failed = scan.get("read_failed")
        if (
            receipt["complete"] is not False
            or scan.get("scan_limit_hit") is not True
            or not 0 < selected < counts["files_total"]
            or read_failed != selected - counts["files_scanned"]
            or scan.get("discovery_failed") is not False
            or scan.get("scan_exceptions") != 0
            or not isinstance(cleanup, dict)
            or type(cleanup.get("complete")) is not bool
        ):
            return None
        expected_reasons = ["scan_limit_hit"]
        if read_failed:
            expected_reasons.append("read_failed")
        if cleanup["complete"] is False:
            expected_reasons.append("cleanup_incomplete")
        if receipt.get("reason_codes") != sorted(expected_reasons):
            return None
        conflict_note = _JAVA_SAVED_FILE_LIMIT_NOTE
    return conflict_note


def _flutter_native_gap_reason(meta: dict) -> str | None:
    """将 Flutter 免 Docker 静态回退 / 覆盖缺口归一到 native 面的部分可见性说明。"""
    fa = meta.get("flutter_analysis")
    if not isinstance(fa, dict):
        return None
    status = fa.get("status")
    if status == "skipped":
        return None
    mode = fa.get("mode")
    raw_aot_static = fa.get("aot_static")
    aot_static = raw_aot_static if isinstance(raw_aot_static, dict) else {}
    raw_gaps = fa.get("coverage_gaps")
    gaps = [g for g in raw_gaps if isinstance(g, str) and g] if isinstance(raw_gaps, list) else []
    url_trunc = bool(fa.get("url_budget_truncated") or aot_static.get("url_budget_truncated"))
    term_trunc = bool(
        fa.get("business_term_budget_truncated") or aot_static.get("business_term_budget_truncated")
    )
    if status == "partial" or mode == "aot_static_only" or gaps or url_trunc or term_trunc:
        details: list[str] = []
        is_ios_heuristic = (
            aot_static.get("reason") == "ios_isolate_heuristic_scan"
            or "ios_isolate_heuristic_scan" in gaps
            or aot_static.get("platform") == "ios"
        )
        if (
            status == "partial"
            or mode == "aot_static_only"
            or "canonical_isolate_only" in gaps
            or "ios_isolate_heuristic_scan" in gaps
        ):
            if is_ios_heuristic:
                details.append("仅对 iOS Dart AOT isolate 快照执行启发式边界字符串扫描，未解析规范对象池或反编译函数体")
            else:
                details.append("仅覆盖 Dart AOT canonical isolate 静态字符串池，未反编译完整对象池与函数体")
        if url_trunc or "url_budget_truncated" in gaps:
            details.append("URL 候选达到上限已截断")
        if term_trunc or "business_term_budget_truncated" in gaps:
            details.append("业务词候选达到上限已截断")
        other_gaps = sorted(
            {
                g
                for g in gaps
                if g
                not in {
                    "canonical_isolate_only",
                    "ios_isolate_heuristic_scan",
                    "url_budget_truncated",
                    "business_term_budget_truncated",
                }
            }
        )
        if other_gaps:
            details.append("其他覆盖缺口：" + "、".join(other_gaps))
        return "Flutter AOT 静态分析覆盖不完整（" + "；".join(details) + "）"
    if status in {"unavailable", "failed"}:
        return f"Flutter AOT 静态分析未完成（status={status}）：Dart 代码与对象池未覆盖"
    return None


def _upload_gap(meta: dict, layer: str) -> bool:
    """Unmatched external events never downgrade native or resource coverage."""
    receipt = meta.get("upload_config")
    if not isinstance(receipt, dict):
        return False
    if receipt.get("status") == "failed":
        return True
    gaps = receipt.get("gaps")
    if not isinstance(gaps, list):
        return False
    for reason in gaps:
        if not isinstance(reason, str):
            continue
        if reason in {"member_unreadable", "member_or_total_limit", "target_limit", "size_mismatch"}:
            return True
        if reason == "bad_info_plist" or layer == "native" and reason in {
            "main_image_unavailable", "encrypted_main_not_run", "missing_ipa_identity",
            "additional_initializers_not_run", "incomplete_destination_slots", "initializer_incomplete",
        }:
            return True
        if layer == "resource" and reason.startswith(("config_", "invalid_config_", "resource_")):
            return True
        if layer == "native" and ("native" in reason or reason.startswith(("request_", "library_"))):
            return True
    libraries = receipt.get("libraries")
    return layer == "native" and isinstance(libraries, list) and any(
        isinstance(lib, dict) and lib.get("status") == "incomplete" for lib in libraries
    )


def _native_visibility(meta: dict) -> tuple[str, list[str]]:
    """native 层可见性——声明式信号的单调格点归约。

    ★``meta["native_obfuscation"]`` 是 **list**（``native_obfuscation`` 分析器写的疑似库明细，
      无命中时为空列表），不是 dict。该键存在（哪怕空列表）= 分析器跑过，是**显式正向观察**；
      键不存在 = 未观测（unknown）——「没看到 native 信号」绝不等于「native 已确认完整」。
    ★``native_files_scanned`` >0 也是正向观察；其零值口径混杂（管线未见 .so 时也写 0），
      不作任何凭据——无 .so 是纯 Java 样本的常态，不是缺口。
    """
    entries: list[dict] = []
    read_reason: str | None = None
    read_gaps = _file_read_gaps(meta, native=True)
    if read_gaps:
        failed_paths = {item["path"] for item in read_gaps}
        read_reason = _NATIVE_READ_FAILED_NOTE.format(count=len(failed_paths))
        entries.append({"status": VIS_PARTIAL, "reason": read_reason})

    native_cov_reason: str | None = None
    native_cov_gaps = {
        k: v for k, v in collect_coverage(meta).items() if k.startswith(_NATIVE_COVERAGE_PREFIXES)
    }
    if native_cov_gaps:
        cov_detail = "、".join(f"{k}={v}" for k, v in sorted(native_cov_gaps.items()))
        native_cov_reason = f"部分分析器的 native 面未扫全（{cov_detail}）：未覆盖的 .so 不代表样本无特征"
        entries.append({"status": VIS_PARTIAL, "reason": native_cov_reason})

    flutter_reason = _flutter_native_gap_reason(meta)
    upload_reason = "上传配置所涉原生库检查不完整，不能排除尚未观察到的地址"
    upload_gap = _upload_gap(meta, "native")
    if upload_gap:
        entries.append({"status": VIS_PARTIAL, "reason": upload_reason})
    if flutter_reason is not None:
        entries.append({"status": VIS_PARTIAL, "reason": flutter_reason})

    ios_info = meta.get("ios_bundle")
    if isinstance(ios_info, dict):
        ios_gaps = {g for g in (ios_info.get("coverage_gaps") or []) if isinstance(g, str)}
        macho_partial_keys = (
            "macho_parse_incomplete",
            "macho_no_mapped_segments",
            "macho_string_budget_reached",
            "macho_section_scan_budget_reached",
            "macho_overlong_strings_skipped",
            "macho_cfstring_unresolved",
            "macho_entitlements_incomplete",
            "main_executable_unavailable",
            "directory_native_members_excluded",
            "directory_enumeration_incomplete",
            "bundle_omitted:macho",
            "bundle_omitted:macho.dylibs",
            "bundle_omitted:macho.segments",
            "bundle_omitted:frameworks",
            "bundle_omitted:plugins",
            "bundle_json_cap",
        )
        matched_macho_gaps = sorted(k for k in macho_partial_keys if k in ios_gaps)
        if ios_info.get("is_encrypted") is True or "encrypted_macho_payload" in ios_gaps:
            entries.append({
                "status": VIS_OPAQUE,
                "reason": "iOS 主 Mach-O 含 FairPlay 加密段（cryptid != 0），加密区间静态内容不可读",
            })
        elif matched_macho_gaps:
            entries.append({
                "status": VIS_PARTIAL,
                "reason": "iOS Mach-O 静态扫描覆盖不完整：" + "、".join(matched_macho_gaps),
            })
        elif ios_info.get("is_encrypted") is False and ios_info.get("architectures"):
            if ios_info.get("has_mapped_segments") is False:
                entries.append({
                    "status": VIS_PARTIAL,
                    "reason": "iOS Mach-O 未包含任何文件映射段（mapped_segment_count=0），无可扫描代码/常量内容",
                })
            else:
                unexamined: list[str] = []
                fw_cnt = ios_info.get("embedded_framework_count")
                if isinstance(fw_cnt, int) and not isinstance(fw_cnt, bool) and fw_cnt > 0:
                    unexamined.append(f"{fw_cnt} 个内嵌 Frameworks 动态库")
                plugin_cnt = ios_info.get("plugin_count")
                if isinstance(plugin_cnt, int) and not isinstance(plugin_cnt, bool) and plugin_cnt > 0:
                    unexamined.append(f"{plugin_cnt} 个 PlugIns 应用扩展")
                archs = ios_info.get("architectures")
                if isinstance(archs, list) and len(archs) > 1:
                    unexamined.append(f"多架构通用二进制其余 {len(archs) - 1} 个切片")
                if unexamined:
                    entries.append({
                        "status": VIS_PARTIAL,
                        "reason": "iOS 主 Mach-O 已静态扫描，但" + "、".join(unexamined) + "未逐一解构字符串",
                    })
                else:
                    entries.append({"status": VIS_COMPLETE, "reason": None})

    win_info = meta.get("windows_pe")
    if isinstance(win_info, dict):
        win_gaps = {g for g in (win_info.get("coverage_gaps") or []) if isinstance(g, str)}
        win_partial_keys = (
            "pe_parse_incomplete",
            "pe_no_mapped_segments",
            "pe_string_budget_reached",
            "pe_section_scan_budget_reached",
            "pe_overlong_strings_skipped",
            "pe_unrecognized_overlay",
            "pe_installer_overlay_unextracted",
            "windows_script_scan_incomplete",
            "pyinstaller_truncated",
            "pyinstaller_parse_failed",
            "pyinstaller_entries_skipped",
            "asar_parse_failed",
            "asar_too_large",
            "asar_truncated",
            "secondary_pe_uninspected",
            "archived_native_uninspected",
            "directory_native_members_excluded",
            "directory_enumeration_incomplete",
            "msi_parse_incomplete",
            "msi_tables_missing",
            "msi_truncated",
            "msi_custom_actions_truncated",
            "msi_external_cab_missing",
            "msi_cab_compression_unsupported",
            "zip_encrypted_members",
            "zip_unsupported_compression",
            "zip_unsafe_members_excluded",
            "zip_members_excluded",
            "bundle_omitted:pe",
            "bundle_omitted:pe.imports",
            "bundle_omitted:pe.exports",
            "bundle_omitted:msi",
            "bundle_json_cap",
        )
        matched_win_gaps = sorted(k for k in win_partial_keys if k in win_gaps)
        if win_info.get("is_packed") is True or "pe_packed_or_high_entropy" in win_gaps:
            entries.append({
                "status": VIS_OPAQUE,
                "reason": "Windows PE 命中加壳或高熵可执行节区，静态字符串与导入表可能不可读",
            })
        elif matched_win_gaps:
            entries.append({
                "status": VIS_PARTIAL,
                "reason": "Windows PE 静态扫描覆盖不完整：" + "、".join(matched_win_gaps),
            })
        else:
            msc = win_info.get("mapped_section_count")
            if type(msc) is int and msc > 0 and win_info.get("arch"):
                entries.append({"status": VIS_COMPLETE, "reason": None})
            elif type(msc) is int and msc == 0:
                entries.append({
                    "status": VIS_PARTIAL,
                    "reason": "Windows PE 未包含任何文件映射节区（mapped_section_count=0），无可扫描内容",
                })

    obf = meta.get("native_obfuscation")
    if isinstance(obf, list):
        if obf:
            entries.append({
                "status": VIS_OPAQUE,
                "reason": f"{len(obf)} 个 .so 疑加密/虚拟化，其中字符串不可读",
            })
        else:
            entries.append({"status": VIS_COMPLETE, "reason": None})
    elif isinstance(obf, dict):
        # 兼容曾出现过的 dict 形态（旧报告 / 手编）：取任一已知明细键。
        libs = obf.get("suspected") or obf.get("libraries") or []
        if libs:
            entries.append({
                "status": VIS_OPAQUE,
                "reason": f"{len(libs)} 个 .so 疑加密/虚拟化，其中字符串不可读",
            })
        else:
            entries.append({"status": VIS_COMPLETE, "reason": None})

    # 无 .so 是纯 Java 样本的常态，不是缺口：扫描器运行过且未发现可疑库即 complete。
    # ``native_files_scanned`` 的零值不携带「运行过」信息（历史口径混杂），不作凭据。
    scanned = meta.get("native_files_scanned")
    if _signal_status(scanned) == "positive":
        entries.append({"status": VIS_COMPLETE, "reason": None})

    status, why = _join_visibility(entries)
    if status == VIS_UNKNOWN:
        return status, ["native 面无扫描信号（旧报告，或 native 扫描未运行）——完整性未评估"]
    # opaque 在格点上压过 partial，但两者可能来自不同文件：读取失败与 Flutter 回退缺口均为
    # 独立确证的缺口，保持当前档位的同时追加其理由（档位理由在前，独立缺口在后，顺序确定）。
    if status == VIS_OPAQUE and read_reason is not None and read_reason not in why:
        why = [*why, read_reason]
    if status in (VIS_PARTIAL, VIS_OPAQUE) and native_cov_reason is not None and native_cov_reason not in why:
        why = [*why, native_cov_reason]
    if status in (VIS_PARTIAL, VIS_OPAQUE) and flutter_reason is not None and flutter_reason not in why:
        why = [*why, flutter_reason]
    if status in (VIS_PARTIAL, VIS_OPAQUE) and upload_gap and upload_reason not in why:
        why = [*why, upload_reason]
    return status, why


# 缺口只证明相应分析器的读取失败，不证明其他分析器也未读到内容。
_NATIVE_READ_FAILED_NOTE = "有分析器读取 native 文件失败（涉及 {count} 个路径）"
_NATIVE_READ_FAILED_PATTERN = re.compile("|".join(
    re.escape(note).replace(r"\{count\}", r"[1-9][0-9]*")
    for note in (_NATIVE_READ_FAILED_NOTE, "{count} 个 native 文件读取失败（.so 内容未进入本次分析）")
))


def _attribution_caveat(meta: dict) -> list[str]:
    """归属层的告警：本样本的端点/域名到底归不归得到嫌疑方。

    ★这不是"可见性"问题而是"归属"问题，但后果同样是方向性的，且同样此前无人消费：
    正版应用被重打包时，它的接口与域名属于**被仿冒的正版厂商**，照单列进调证清单会向无关企业
    发函。仅凭样本自身只能确定"被重签名"，确定注入物必须与官方同版本包做差分。
    """
    notes: list[str] = []
    rid = meta.get("repack_identity")
    if not isinstance(rid, dict):
        return notes
    verdict = rid.get("verdict")
    if verdict == "repack_suspected":
        notes.append(
            "⚠ 疑似正版应用重打包：本样本的接口/域名可能属于被仿冒的正版厂商，"
            "作为调证线索前须与官方同版本包差分核实（仅凭样本自身只能确定被重签名）"
        )
        return notes

    # ★判不出重打包 ≠ 排除重打包。调试证书在场时尤其要提醒：它只证"非原厂正式发布签名"，
    #   自研批量打包与第三方 apktool 重签正版都会留下它；再叠加 v2/v3-only 包没有签名别名
    #   （别名只能从 v1 签名块的文件名取），判据这时候是**结构性缺失**而非"查过没有"。
    #   此前这两种 verdict 下归属告警完全缺席，报告里没有任何东西把人往差分核实上拉。
    signature = rid.get("signature")
    has_debug = isinstance(signature, dict) and bool(signature.get("debug_cert"))
    if has_debug and verdict in ("self_built", "unknown"):
        notes.append(
            "⚠ 本样本以调试证书签名：该特征对「自研批量打包」与「第三方重签正版应用」同样常见，"
            "不指示归属方向；若样本外观与某正版应用相似，作为调证线索前须与官方同版本包差分核实"
        )
    return notes


def _resource_visibility(meta: dict) -> tuple[str, list[str]]:
    """资源层（assets/res 里的配置、JS、加密配置文件）看到了多少。

    ★此前这一维是**硬编码 unknown**，注释写着"没有信号不等于已确认完整"，
      但资格判定只拦 ``_INSUFFICIENT``、不拦 unknown——于是「从未评估过资源面」
      照样能签发「静态端点已穷尽」「未发现远程配置」。本域最典型的手法之一正是
      把接口藏在加密资源里，那恰恰是这一维该说话的地方。

    判据按保守优先级排：确证不可读 > 部分不可读 > 扫过了 > 没信号。

    ★"扫过了"必须是"全扫过了"。此前只看成功计数 ``resource_files_scanned > 0``，于是
      「命中 100 个资源目标、99 个因坏 CRC 读不出、只读成 1 个」与「100 个全读成」在数据上
      完全一样，都判 complete。畸形 zip 条目是本域在用的反分析手法，不是偶发噪声——把被
      跳读的那个 assets 当成"看过了"，正是"未发现"被读成"已穷尽"。
    """
    return _ordered_visibility(meta, _RESOURCE_RULES, (VIS_UNKNOWN, "资源层无扫描信号（旧报告，或资源扫描未运行）"))


def _resource_read_gap_rule(meta: dict) -> dict | None:
    read_gaps = _file_read_gaps(meta, native=False)
    if not read_gaps:
        return None
    failed_paths = {item["path"] for item in read_gaps}
    return _hit(VIS_PARTIAL, f"有分析器读取资源文件失败（涉及 {len(failed_paths)} 个路径）")


def _resource_read_failed_rule(meta: dict) -> dict | None:
    read_failed = meta.get("resource_files_read_failed")
    if not (isinstance(read_failed, int) and read_failed > 0):
        return None
    return _hit(
        VIS_PARTIAL,
        f"文本资源扫描中有 {read_failed} 个目标读取失败",
    )


def _resource_coverage_gap_rule(meta: dict) -> dict | None:
    # ★正向白名单匹配资源分析器覆盖缺口，严防非资源源覆盖度键跨源污染 resource 可见性。
    # 白名单必须覆盖全部已声明的覆盖度协议键族（见测试），漏一个族等于把它的缺口静默丢掉。
    gaps = {k: v for k, v in collect_coverage(meta).items() if k.startswith(_RESOURCE_COVERAGE_PREFIXES)}
    if not gaps:
        return None
    detail = "、".join(f"{key}={value}" for key, value in sorted(gaps.items()))
    return _hit(VIS_PARTIAL, f"部分分析器的资源面未扫全（{detail}）：这些分析器的 count=0 不代表样本没有")


def _resource_remote_config_capped_rule(meta: dict) -> dict | None:
    capped = meta.get("remote_config_fetch_capped")
    if not (isinstance(capped, int) and not isinstance(capped, bool) and capped > 0):
        return None
    return _hit(
        VIS_PARTIAL,
        f"远程配置对象抓取达条数上限，跳过 {capped} 个候选（remote_config_fetch_capped={capped}）：配置链未穷尽",
    )


def _resource_scanned_rule(meta: dict) -> dict | None:
    scanned = meta.get("resource_files_scanned")
    if not (isinstance(scanned, int) and scanned > 0):
        return None
    # 措辞只认领**文本**资源：二进制资产不在文本扫描面内。
    return _hit(VIS_COMPLETE, f"文本资源文件已扫描 {scanned} 个（二进制资产不在文本扫描面内）")


_RESOURCE_RULES: tuple[OrderedVisibilityRule, ...] = (
    OrderedVisibilityRule("uni_encrypted", lambda m: _hit(
        VIS_OPAQUE, "uni-app 代码加密（confusion）：业务 JS 与接口在资源层不可读"
    ) if m.get("uni_encrypted") else None),
    OrderedVisibilityRule("web_capture", lambda m: _hit(
        VIS_PARTIAL, "网页采集范围有限；截断、未投影观察及附件未分析状态见 web_capture_visibility"
    ) if m.get("web_capture_visibility") else None),
    # ★列举整体失败是本次实测到的故障，必须落进 _INSUFFICIENT 封顶，不得混进 unknown 豁免通道。
    OrderedVisibilityRule("listing_failed", lambda m: _hit(
        VIS_UNAVAILABLE, "资源列举失败：本次分析未能枚举包内资源，该层完全未看"
    ) if m.get("resource_listing_failed") else None),
    OrderedVisibilityRule("file_read_gaps", _resource_read_gap_rule),
    OrderedVisibilityRule("upload_config", lambda m: _hit(
        VIS_PARTIAL, "部分上传配置资源未能完整解析"
    ) if _upload_gap(m, "resource") else None),
    OrderedVisibilityRule("crypto_recipe", lambda m: _hit(
        VIS_PARTIAL, "资源层存在已识别的加密配置文件；在解密并入之前该部分不可读"
    ) if isinstance(m.get("crypto_recipe"), dict) and m.get("crypto_recipe") else None),
    OrderedVisibilityRule("remote_config_fetch_capped", _resource_remote_config_capped_rule),
    OrderedVisibilityRule("files_read_failed", _resource_read_failed_rule),
    OrderedVisibilityRule("analyzer_coverage_gaps", _resource_coverage_gap_rule),
    OrderedVisibilityRule("files_scanned", _resource_scanned_rule),
)


def _file_read_gaps(meta: dict, *, native: bool) -> list[dict]:
    raw = meta.get("file_read_visibility")
    if not isinstance(raw, list):
        return []
    gaps = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        path = item.get("path")
        if not isinstance(path, str):
            continue
        is_native = path.lower().endswith(".so")
        if is_native is native:
            gaps.append(item)
    return gaps


_READ_BUDGET_NOTE = "其中 {count} 个文件因累计解压预算耗尽未读取"
_READ_BUDGET_PATTERN = re.compile(re.escape(_READ_BUDGET_NOTE).replace(r"\{count\}", r"[1-9][0-9]*"))


def _with_read_budget_notes(visibility: dict[str, Any], meta: dict) -> dict[str, Any]:
    """Add only deduplicated counts, retaining the already evaluated source states."""
    raw = meta.get("file_read_visibility")
    if not isinstance(raw, list):
        return visibility
    paths: dict[str, set[str]] = {"native": set(), "resource": set()}
    for row in raw:
        if not isinstance(row, dict) or row.get("reason") != "decompression_budget":
            continue
        path, producer = row.get("path"), row.get("source")
        if isinstance(path, str) and path and isinstance(producer, str) and producer:
            source = "native" if path.lower().endswith(".so") else "resource"
            paths[source].add(path)
    sources = visibility.get("sources", {})
    notes = list(visibility.get("notes", []))
    updated = {}
    for source, files in paths.items():
        entry = sources.get(source)
        if not files or not isinstance(entry, dict):
            continue
        level = entry.get("visibility")
        seen, why = entry.get("inputs_seen"), entry.get("why")
        if not isinstance(seen, list) or "file_read_visibility" not in seen or not isinstance(why, list):
            continue
        # native opaque 可与独立确证的读取失败并存：仅当 why 已携带该读取失败理由时才补预算说明，
        # 不给只有混淆理由的旧快照凭空添加读取缺口。
        native_opaque_with_read_gap = (
            source == "native" and level == VIS_OPAQUE
            and any(isinstance(w, str) and _NATIVE_READ_FAILED_PATTERN.fullmatch(w) for w in why)
        )
        if level != VIS_PARTIAL and not native_opaque_with_read_gap:
            continue
        # When closure had to restore a historical source, its current rows
        # are not a reliable basis for adding a second, potentially conflicting count.
        if RESTORED_SOURCE_NOTE in why:
            continue
        detail = _READ_BUDGET_NOTE.format(count=len(files))
        # Read-only views may augment a legacy snapshot that has no budget note,
        # but must not mix a saved count with one derived from different raw rows.
        prefix = f"[{source}] "
        previous = [*why, *(n.removeprefix(prefix) for n in notes if isinstance(n, str) and n.startswith(prefix))]
        if any(isinstance(n, str) and n != detail and _READ_BUDGET_PATTERN.fullmatch(n) for n in previous):
            continue
        if detail not in why:
            updated[source] = {**entry, "why": [*why, detail]}
        note = prefix + detail
        if note not in notes:
            notes.append(note)
    if not updated and notes == visibility.get("notes", []):
        return visibility
    return {**visibility, "sources": {**sources, **updated}, "notes": notes}


def _runtime_visibility(meta: dict) -> tuple[str, list[str]]:
    """运行时观测这条路走到哪一步 —— 它是静态盲区的**独立补救渠道**。

    ★为什么要单列这一维：静态看不见时，唯一还能拿到真实后端的路子就是运行时观测（字符串在
    被使用的那一刻必然以明文存在于内存、连接必然出现在网络上）。若不记录"动态跑了没有、
    拿到了什么"，一份壳桩样本的报告只会说"静态瞎了"，读的人无从判断**这个缺口补没补**。

    与 DEX/native 那两维不同，这里 ``unavailable`` 不代表出错，而是"这条路没走"——
    纯静态分析本就没有运行时证据，那是选择不是故障。
    """
    status, why = _ordered_visibility(meta, _RUNTIME_RULES, (VIS_PARTIAL, "已并入运行时数据，但采集质量未评估"))
    diag = _runtime_window_diagnostic(meta)
    if diag is not None and diag not in why:
        why = [*why, diag]
    return status, why


def _runtime_input_rule(meta: dict) -> dict | None:
    runtime_input = meta.get("runtime_report_input")
    if not (isinstance(runtime_input, dict) and runtime_input.get("status") in INPUT_GAP_RANK):
        return None
    if runtime_input.get("reason") == RUNTIME_REPORT_NOT_LISTED:
        return _hit(
            VIS_PARTIAL,
            "抓包已执行，但本次结果未列出 runtime_report.json；运行时输入不可用，不能将缺失解释为无行为",
        )
    return _hit(VIS_PARTIAL, "运行时报告读取失败或有无效事件；不能将缺失解释为无行为")


def _runtime_merge_rule(meta: dict) -> dict | None:
    merge_steps = meta.get("runtime_merge_steps")
    if not isinstance(merge_steps, dict):
        return None
    gaps = sorted(
        str(name) for name, entry in merge_steps.items()
        if isinstance(entry, dict) and entry.get("status") in STEP_GAP_RANK
    )
    if not gaps:
        return None
    return _hit(
        VIS_PARTIAL,
        f"运行时并回子步骤失败或未执行（{'、'.join(gaps)}）；对应结果不可用，不能将缺失解释为无行为",
    )


def _runtime_quality_rule(meta: dict) -> dict | None:
    quality = meta.get("capture_quality")
    if not isinstance(quality, dict):
        return None
    status = str(quality.get("dynamic_status") or "")
    if status == "complete":
        return _hit(VIS_COMPLETE, "运行时采集完整且有目标归因的业务候选")
    if status:
        return _hit(VIS_PARTIAL, f"运行时采集质量：{status}（{quality.get('reason') or '无说明'}）")
    return None


_SNAPSHOT_GAP_STATUSES = frozenset({"unavailable", "target_uid_unknown", "target_match_unobserved"})
_FRIDA_GAP_STATUSES = frozenset({"not_ready", "unobserved"})
_FRIDA_FINAL_STATUSES = frozenset({"not_requested", "ready", "not_ready", "unobserved"})
_FRIDA_PRE_STATUSES = frozenset({"not_requested", "unobserved", "session_alive", "not_ready"})
_FRIDA_PRE_HOOK_STATUSES = frozenset({"not_requested", "confirmed", "not_ready", "unobserved"})
_FRIDA_LAYER_NAMES = ("function_level_call", "business_plaintext")


def _enum(value: Any, allowed: frozenset[str]) -> str | None:
    """仅当值是字符串且属于既定枚举时返回；畸形（dict/list/数字）不抛、不转述。"""
    return value if isinstance(value, str) and value in allowed else None


def _layer_list(raw: Any) -> list[str]:
    return [x for x in _FRIDA_LAYER_NAMES if isinstance(raw, list) and x in raw]


def _runtime_window_diagnostic(meta: dict) -> str | None:
    """窗口诊断：只转述既有 socket_snapshot / frida_readiness 的枚举状态，不读自由文本。

    作为附注追加到运行时 why，不改变基础质量判定（不覆盖、不一刀切降级独立的完整证据）。
    """
    signals = meta.get("capture_signals")
    if not isinstance(signals, dict):
        return None
    gaps: list[str] = []
    snap = signals.get("socket_snapshot")
    snap_s = _enum(snap.get("status"), _SNAPSHOT_GAP_STATUSES) if isinstance(snap, dict) else None
    if snap_s is not None:
        gaps.append(f"socket_snapshot={snap_s}")
    frida = signals.get("frida_readiness")
    if isinstance(frida, dict):
        final_s = _enum(frida.get("status"), _FRIDA_FINAL_STATUSES)
        pre_s = _enum(frida.get("pre_window_status"), _FRIDA_PRE_STATUSES)
        pre_hook = _enum(frida.get("pre_window_hook_readiness"), _FRIDA_PRE_HOOK_STATUSES)
        pre_layers = _layer_list(frida.get("pre_window_affected_evidence_layers"))
        if final_s in _FRIDA_GAP_STATUSES or pre_layers:
            layers = _layer_list(frida.get("affected_evidence_layers"))
            gaps.append(
                f"frida={final_s or 'unknown'}(pre_window={pre_s or 'unknown'}; "
                f"pre_window_hook={pre_hook or 'unknown'}; "
                f"pre_window_layers={','.join(pre_layers) or '无'}; layers={','.join(layers) or '无'})"
            )
    if not gaps:
        return None
    return f"运行时窗口诊断：{'；'.join(gaps)}；对应证据层未观测，不能将缺失解释为无行为"


_RUNTIME_RULES: tuple[OrderedVisibilityRule, ...] = (
    OrderedVisibilityRule("report_input_gap", _runtime_input_rule),
    OrderedVisibilityRule("merge_step_gap", _runtime_merge_rule),
    OrderedVisibilityRule("not_observed", lambda m: None if (
        m.get("runtime_merged") or m.get("capture_quality") or m.get("capture_signals")
    ) else _hit(VIS_UNAVAILABLE, "未做运行时观测（纯静态分析）")),
    OrderedVisibilityRule("capture_quality", _runtime_quality_rule),
)


def _remediation(meta: dict) -> tuple[str, list[str]]:
    """脱壳补救到了哪一步。

    ★区分「脱壳成功」与「脱壳结果已成为当前报告的输入」：前者只说 DEX dump 出来了，后者才说明
    这份报告看到了那些 DEX。二者混同时，「步骤显示脱壳成功、报告却还是壳桩」从数据上看不出来。
    """
    lineage = meta.get("artifact_lineage")
    if isinstance(lineage, dict) and lineage.get("active_input") == "unpacked":
        n = lineage.get("unpacked_dex_count") or 0
        return REM_REANALYZED, [f"脱壳回灌已生效（{n} 个 DEX 进入本次分析）"]
    if meta.get("unpacked"):
        return REM_REANALYZED, ["报告自身即脱壳回灌产物"]
    return REM_NOT_ATTEMPTED, []


def _receipt_visibility(sources: dict, source: str) -> str:
    receipt = sources.get(source)
    raw_level = receipt.get("visibility") if isinstance(receipt, dict) else None
    level, _invalid = normalize_saved_visibility_level(raw_level)
    return level


def _next_actions(sources: dict, remediation: str, meta: dict) -> list[str]:
    """针对每个盲区给出**可执行的**补法。

    ★只说"这里瞎了"是半截活：读的人（尤其是 AI）拿到一份 degraded 报告，需要知道下一步该做
    什么才能把缺口补上。补法按缺口类型分——静态看不见就转运行时，配置链断了就去取配置。
    """
    actions: list[str] = []
    dex = _receipt_visibility(sources, "dex")
    runtime = _receipt_visibility(sources, "runtime")

    if _receipt_visibility(sources, "manifest") == VIS_UNAVAILABLE:
        if meta.get("apk_validation_ok") is False:
            actions.append(
                "Manifest 校验失败：重新取得原始 APK，并用 Android 安装/解析工具交叉核验包名、组件与权限；"
                "在核验前保留 DEX/JADX 阳性发现，但不得把 Manifest 面的『未发现』当成不存在"
            )
        else:
            actions.append(
                "Manifest 覆盖不足：核对清单格式与分析日志，保留其他来源的阳性发现；"
                "未核实前不得把清单面的『未发现』当成不存在"
            )

    if dex in (VIS_STUB_ONLY, VIS_UNAVAILABLE) and remediation != REM_REANALYZED:
        actions.append(
            "DEX 不可见且未脱壳回灌：跑 `fxapk unpack <apk>`（真机 + frida-dexdump）后重新分析——"
            "字符串在被使用时必然以明文存在于内存，这是静态看不见时唯一能拿到真实后端的路"
        )
    if dex == VIS_PARTIAL:
        dex_receipt = sources.get("dex")
        dex_why = dex_receipt.get("why") if isinstance(dex_receipt, dict) else None
        decoded = meta.get("dex_decode_visibility")
        main_vis = meta.get("main_dex_visibility")
        extra_vis = meta.get("extra_dex_visibility")
        deobf_hit = isinstance(dex_why, list) and _DEX_DEOBF_PARTIAL_REASON in dex_why
        other_partial = (
            not deobf_hit
            or any(
                isinstance(w, str)
                and w not in (_DEX_DEOBF_PARTIAL_REASON, RESTORED_SOURCE_NOTE)
                and not w.startswith(("原包加固", _DEX_DEOBF_GAP_PREFIX))
                for w in (dex_why if isinstance(dex_why, list) else ())
            )
            or bool(meta.get("dex_strings_truncated"))
            or (isinstance(decoded, dict) and decoded.get("status") == "partial")
            or (isinstance(main_vis, dict) and main_vis.get("complete") is False)
            or (isinstance(extra_vis, dict) and int(extra_vis.get("failed") or 0) > 0)
        )
        if deobf_hit:
            if isinstance(decoded, dict) and decoded.get("status") == "complete":
                actions.append(
                    "DEX 静态字节码反混淆触发预算上限（DeobfBudget，原始字符串池已完整读取）："
                    "部分方法未完成静态反混淆扫描，可针对目标 DEX 单独提高 DeobfBudget 离线复核，或结合 JADX/运行时采集补全"
                )
            else:
                actions.append(
                    "DEX 静态字节码反混淆触发预算上限（部分方法未完成扫描）；调大 DeobfBudget 或配合动态/JADX 复核"
                )
        if other_partial:
            actions.append("DEX 字符串被截断：调高扫描上限或分片重跑，确认截断段内无遗漏端点")
    if dex in _INSUFFICIENT and runtime == VIS_UNAVAILABLE:
        actions.append(
            "静态受限且未做运行时观测：跑 `fxapk capture <包名>` 抓包——"
            "真实后端往往只在运行时由配置下发，静态里根本不存在"
        )
    runtime_input = meta.get("runtime_report_input")
    if isinstance(runtime_input, dict) and runtime_input.get("reason") == RUNTIME_REPORT_NOT_LISTED:
        actions.append(
            "抓包结果未列出本次 runtime_report.json：核对抓包输出目录与日志，确认原始产物写出后重抓；"
            "不要用目录里已有的同名旧文件代替本次证据"
        )
    plan = meta.get("config_probe_plan")
    if isinstance(plan, dict) and plan.get("candidates"):
        # ★这里必须指 `fxapk config-probe`，不能说"重跑 analyze"：analyze 的下载阶段只收
        #   REMOTE_CONFIG 类 Lead，预案里的合成 URL 不是 Lead，且那个阶段排在 asset_score
        #   之前——预案本身还没生成。指错路径的补法建议比没有更糟：人照做了、什么也没取到，
        #   反而更相信"确实没有"。
        actions.append(
            f"已生成 {len(plan['candidates'])} 条配置接口候选 URL（meta.config_probe_plan）："
            "确认授权后跑 `fxapk config-probe <report.json> --authorized-active --into <report.json>` "
            "可下载解码并回灌，取回下发的域名/IP 池（不加 --authorized-active 只列候选、不发请求）"
        )

    # native 控制面：地址是按算法逐日算出来的，静态端点集里本来就不会有它。
    # 缺运行时输入时这条是**最有价值的补法**——比继续挖静态划算得多。
    channel = meta.get("native_config_channel")
    if isinstance(channel, dict) and channel.get("templates"):
        missing = channel.get("missing_inputs") or []
        if missing:
            actions.append(
                f"native 侧发现控制面通道（{len(channel['templates'])} 条对象存储模板），"
                f"但当日地址算不出来：缺 {'、'.join(str(m) for m in missing)}——"
                "这些值由宿主运行时注入，须动态取或从 DEX 常量补齐"
                "（详见 meta.native_config_channel.next_actions）"
            )
        else:
            actions.append(
                "native 控制面模板与输入齐备：授权后可按算法推出当日对象地址并取回配置"
            )
    return actions


def _derive_claims(sources: dict) -> tuple[dict[str, dict], list[str]]:
    """由各源的可见性档位推出每条主张的资格。返回 ``(claims, blocked)``。

    单列出来是因为它有两个调用方：:func:`assess` 正算，以及 closure 重算后回填了源值时的
    重推——主张资格是 sources 的**派生值**，改了源不重推就会出现「dex 记着 stub_only、
    却仍宣称静态端点已穷尽」这种自相矛盾的快照。
    """
    claims: dict[str, dict] = {}
    blocked: list[str] = []
    for claim, needs in _CLAIM_REQUIREMENTS.items():
        levels = {source: _receipt_visibility(sources, source) for source in needs}

        # Missing and malformed saved observations are unassessed, not absence
        # evidence. Only an explicit complete receipt may support a claim.
        missing = [source for source in needs if levels[source] in _INSUFFICIENT]
        unassessed = [source for source in needs if levels[source] == VIS_UNKNOWN]
        eligible = all(level == VIS_COMPLETE for level in levels.values())
        claims[claim] = {
            "label": _CLAIM_LABELS.get(claim, claim),
            "eligible": eligible,
            "missing_sources": missing,
            "unassessed_sources": unassessed,
        }
        if not eligible:
            blocked.append(claim)
    return claims, blocked


def reassess_claims(assessment: dict) -> dict:
    """按当前 ``sources`` 重推 claims / blocked_claims / degraded，返回新的 assessment。

    供 closure 在回填了源值之后调用（见 ``closure._preserve_confirmed_gaps``）。
    ``notes`` 里的人读结论一并按新的 blocked 集重写，免得措辞与结构化字段各说各话。
    """
    sources = assessment.get("sources")
    if not isinstance(sources, dict):
        return assessment
    claims, blocked = _derive_claims(sources)
    notes = [n for n in (assessment.get("notes") or []) if not str(n).startswith("★以下结论")]
    if blocked:
        labels = "、".join(_CLAIM_LABELS.get(c, c) for c in blocked)
        notes.append(
            f"★以下结论**无资格下**（相关输入不可见）：{labels}。"
            "此处的「未发现」只说明本次没看到，不能解读为不存在。"
        )
    return {
        **assessment,
        "claims": claims,
        "blocked_claims": sorted(blocked),
        "notes": notes,
        "degraded": bool(blocked),
    }


def reassess_derived(assessment: dict, meta: dict) -> dict:
    """按当前 ``sources`` 与原始 ``meta`` 重建全部派生展示字段。

    closure 可能把裁剪报告中丢失的确证盲区从旧快照回填进 ``sources``。此时不仅
    ``claims``，连逐源说明和补救动作也必须同步，否则机器字段与人读建议会各说各话。
    """
    raw_sources = assessment.get("sources")
    if not isinstance(raw_sources, dict):
        return assessment
    sources = dict(raw_sources)
    if "manifest" not in sources:
        manifest_vis, manifest_why = _manifest_visibility(meta)
        sources["manifest"] = {
            "visibility": manifest_vis,
            "why": manifest_why,
            "inputs_seen": list(input_keys_seen(meta, "manifest", receipt=True)),
        }

    claims, blocked = _derive_claims(sources)
    remediation = str(assessment.get("remediation") or REM_NOT_ATTEMPTED)
    _current_remediation, remediation_why = _remediation(meta)
    notes: list[str] = []
    for src, info in sources.items():
        if not isinstance(info, dict):
            continue
        for why in info.get("why") or []:
            notes.append(f"[{src}] {why}")
    notes.extend(remediation_why)
    notes.extend(_attribution_caveat(meta))
    if blocked:
        labels = "、".join(_CLAIM_LABELS.get(c, c) for c in blocked)
        notes.append(
            f"★以下结论**无资格下**（相关输入不可见）：{labels}。"
            "此处的「未发现」只说明本次没看到，不能解读为不存在。"
        )
    return {
        **assessment,
        "sources": sources,
        "claims": claims,
        "blocked_claims": sorted(blocked),
        "notes": notes,
        "next_actions": _next_actions(sources, remediation, meta),
        "degraded": bool(blocked),
    }


#: 来源注册表：键顺序即 ``sources`` 输出顺序。
_SOURCE_EVALUATORS: tuple[tuple[str, Callable[[dict], tuple[str, list[str]]]], ...] = (
    ("manifest", _manifest_visibility),
    ("dex", _dex_visibility),
    # ★java 与 dex 是两个独立通道：JADX 超时/失败只降 java，绝不连坐 dex。
    ("java", _java_visibility),
    ("native", _native_visibility),
    ("resource", _resource_visibility),
    ("runtime", _runtime_visibility),
)


def assess(report: Any) -> dict[str, Any]:
    """求值一份报告的证据可见性与主张资格。绝不抛；坏输入 → 全 unknown 的保守结果。

    Returns:
        ``{"sources": {...}, "claims": {...}, "blocked_claims": [...], "remediation": ...,
        "notes": [...], "degraded": bool}``
    """
    try:
        meta = _meta(report)
        rem, rem_why = _remediation(meta)
        sources: dict[str, dict[str, Any]] = {}
        for name, evaluate in _SOURCE_EVALUATORS:
            vis, why = evaluate(meta)
            sources[name] = {
                "visibility": vis,
                "why": why,
                "inputs_seen": list(input_keys_seen(meta, name, receipt=True)),
            }

        claims, blocked = _derive_claims(sources)

        notes: list[str] = []
        for src, info in sources.items():
            for w in info["why"]:
                notes.append(f"[{src}] {w}")
        notes.extend(rem_why)
        notes.extend(_attribution_caveat(meta))
        next_actions = _next_actions(sources, rem, meta)
        if blocked:
            labels = "、".join(_CLAIM_LABELS.get(c, c) for c in blocked)
            notes.append(
                f"★以下结论**无资格下**（相关输入不可见）：{labels}。"
                "此处的「未发现」只说明本次没看到，不能解读为不存在。"
            )

        assessment = _with_read_budget_notes({
            "schema_version": "1.1",
            "sources": sources,
            "claims": claims,
            "blocked_claims": sorted(blocked),
            "remediation": rem,
            "notes": notes,
            "next_actions": next_actions,
            "degraded": bool(blocked),
        }, meta)
        if "hermes_analysis" in meta:
            saved = meta.get("visibility")
            if isinstance(saved, dict):
                supplemental = saved.get("supplemental")
                if isinstance(supplemental, dict) and "hermes" in supplemental:
                    assessment["supplemental"] = {"hermes": supplemental["hermes"]}
            return with_hermes_coverage(assessment, meta["hermes_analysis"])
        return assessment
    except Exception:  # noqa: BLE001 — 求值失败不得影响主流程；返回保守的"全未知"
        logger.exception("[visibility] 可见性求值异常，返回保守结果")
        return {
            "schema_version": "1.1",
            "sources": {
                k: {"visibility": VIS_UNKNOWN, "why": [], "inputs_seen": []}
                for k, _ in _SOURCE_EVALUATORS
            },
            "claims": {}, "blocked_claims": sorted(_CLAIM_REQUIREMENTS),
            "remediation": REM_NOT_ATTEMPTED,
            "notes": ["可见性求值异常，全部穷尽性结论按无资格处理"],
            "next_actions": [],
            "degraded": True,
        }


def blocks_claim(assessment: Any, claim: str) -> bool:
    """某条主张是否被可见性阻断。消费方（closure/digest/preflight）用这个问，而不是自己读一堆 meta 键。

    ★这是"按主张相关性"消费的入口：与当前结论无关的 blocker 不该影响它。例如 DEX 不可见时，
    「pcap 实测连接过某 IP」照样成立——那条主张不依赖 DEX。
    """
    if not isinstance(assessment, dict):
        return False
    return claim in (assessment.get("blocked_claims") or [])


__all__ = [
    "INSUFFICIENT",
    "REM_FAILED",
    "REM_NOT_ATTEMPTED",
    "REM_REANALYZED",
    "RUNTIME_REPORT_NOT_LISTED",
    "VISIBILITY_LEVELS",
    "VIS_COMPLETE",
    "VIS_OPAQUE",
    "VIS_PARTIAL",
    "VIS_STUB_ONLY",
    "VIS_UNAVAILABLE",
    "VIS_UNKNOWN",
    "assess",
    "blocks_claim",
    "input_keys_seen",
    "with_hermes_coverage",
]

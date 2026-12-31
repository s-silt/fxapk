"""分析流水线：跑分析器 → 富化端点 → 聚合 → 生成 Lead → 组装 Report。

错误处理铁律：单分析器/富化器异常一律 try/except 记录到结果 + logging.exception，
绝不裸 pass、绝不让单点故障中断整条流水线。
"""

from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fxapk.analyzers.classify import classify_app
from fxapk.config.asset_score import rank_assets
from fxapk.config.chain import build_control_chains, control_chain_extra_gaps
from fxapk.config.decode import decode_config_blob
from fxapk.config.fetch import fetch_config_object
from fxapk.core import appframework, config_probe_run
from fxapk.core.appcrypto import CryptoRecipe
from fxapk.core.attribution import build_domain_control, build_endpoint_attribution, cluster_fronting
from fxapk.core.container_time import container_entry_time
from fxapk.core.coverage_lattice import STEP_GAP_RANK, StageReceipt
from fxapk.core.dex_records import DecodeLimits
from fxapk.core.models import (
    ANALYSIS_MODE_AUTHORIZED_ACTIVE,
    ANALYSIS_MODE_PASSIVE,
    ANALYSIS_STATUS_COMPLETE,
    ANALYSIS_STATUS_FAILED,
    ANALYSIS_STATUS_PARTIAL,
    MAX_ANALYZE_ENRICH_TARGETS,
    MAX_ANALYZE_STATIC_IP_TARGETS,
    AnalysisConfig,
    AnalyzerResult,
    Endpoint,
    Lead,
    LeadCategory,
    Report,
    seal_base_advice,
)
from fxapk.core.meta_contract import (
    MERGE_BOOLEAN_AND,
    MERGE_BOOLEAN_OR,
    MISSING_ANALYZERS_KEY,
    META_KEY_REGISTRY,
    PIPELINE_OWNER,
    allowed_meta_keys,
    validate_registry_owners,
)
from fxapk.core.hub import StageHub, StageRegistry, StageSpec
from fxapk.core.registry import (
    deferred_to_case_close,
    detect_capabilities,
    discover_analyzers,
    discover_enrichers,
    normalize_platform,
    platform_capabilities,
    ruleset_digest,
)
from fxapk.core.stage_preservation import (
    dedup_endpoints as _preserve_endpoints,
    dedup_leads as _preserve_leads,
)

# 端点 → Lead 生成已物理拆到 fxapk/core/leads.py（纯搬移）；在此 re-export 供 stage 调用，
# 并保持既有 `pipeline.build_endpoint_leads` 等测试访问路径不变。
from fxapk.core.leads import (
    _VERDICT_REPACK_SUSPECTED,
    _apply_default_advice,
    _build_overseas_targets,
    apply_repack_quarantine,
    build_endpoint_leads,
    enrichment_was_online,
    rebuild_after_evidence_removal,
)

# 联网富化执行已物理拆到 fxapk/core/enrichment.py（纯搬移）；在此 re-export 供 _stage_enrich 调用，
# 并保持既有 `pipeline._run_enrichment` / `pipeline.ENRICH_MAX_WORKERS` 等测试访问路径不变。
from fxapk.core.enrichment import (
    DEFAULT_ANALYZE_PROVIDER_LIMITS,
    ENRICH_MAX_WORKERS,  # noqa: F401 — re-export：保 pipeline.ENRICH_MAX_WORKERS 测试访问路径
    _endpoint_runtime_observed,
    _enrich_endpoints,  # noqa: F401 — re-export：保 pipeline._enrich_endpoints 测试访问路径
    _enrichment_targets,
    _low_tier_static_suppressed,
    _mode_gate,  # noqa: F401 - compatibility re-export
    _provider_configured,
    _run_enrichment,  # noqa: F401 - compatibility re-export
    enrich_selected_targets,
    has_configured_deep_enrich_keys,
    mark_admission_excluded,
    mark_enrichment_skipped,
    mark_enrichment_unexecuted,
)

# 分析器进程池并行 + 内存封顶决策已物理拆到 fxapk/core/parallel.py（纯搬移）；_stage_run_analyzers
# 经 _analyze_eligible 调用本簇。并行/内存机器的 monkeypatch 测试现打补丁到 parallel.* 命名空间。
from fxapk.core.parallel import _analyze_eligible

META_WRITE_OWNER = "core.pipeline"
META_WRITE_CATEGORIES = {
    'active_enrichers_enabled': 'record',
    'active_enrichers_skipped_passive_mode': 'coverage',
    'analysis_environment': 'coverage',
    'analysis_started_at': 'record',
    'analyzer_receipts': 'coverage',
    'manifest_analysis_failed': 'coverage',
    'apk_validation_ok': 'signal',
    'apk_validation_warning': 'signal',
    'asset_scores': 'signal',
    'config_probe_plan': 'signal',
    'control_chains': 'signal',
    'decode_provenance': 'coverage',
    'dependency_versions': 'record',
    'dex_parse_failed': 'coverage',
    'dex_strings_truncated': 'coverage',
    'dex_strings_truncated_by': 'coverage',
    'enriched_target_count': 'record',
    'enrichment_execution': 'coverage',
    'enrichment_plan': 'coverage',
    'enrichment_skipped_offline': 'coverage',
    'extra_dex_visibility': 'coverage',
    'file_read_visibility': 'coverage',
    'hermes_analysis': 'coverage',
    'web_capture_visibility': 'coverage',
    'main_dex_visibility': 'coverage',
    'dex_decode_visibility': 'coverage',
    'container_entry_time': 'record',
    'jadx_judgment_ledger': 'coverage',
    'missing_analyzers': 'coverage',
    'mode': 'signal',
    'network_attribution': 'signal',
    'overseas_targets': 'signal',
    'parser_execution': 'coverage',
    'remote_config_archived': 'record',
    'remote_config_artifacts': 'signal',
    'remote_config_fetch_capped': 'coverage',
    'remote_config_fetch_skipped': 'coverage',
    'remote_config_fetch_skipped_passive_mode': 'coverage',
    'remote_config_fetched': 'record',
    'repack_quarantine': 'signal',
    'ruleset_digest': 'record',
    'sample_sha256': 'record',
    'stage_status': 'coverage',
    'tool_version': 'record',
    'upload_config': 'coverage',
    'upload_config_oversize_skipped': 'coverage',
    'upload_config_skip_reason': 'coverage',
    'tool_version_provenance': 'record',
    'visibility': 'signal',
}
META_WRITE_KEYS = frozenset(META_WRITE_CATEGORIES)

if TYPE_CHECKING:
    from collections.abc import Callable

    from fxapk.core.context import AnalysisContext

logger = logging.getLogger(__name__)



#: DEX 字符串扫描截断的标记键与"谁截断了"清单键。
#: 前者与 analyzers/_common.DEX_TRUNCATED_META_KEY 同名——它是分析器与 pipeline 之间的约定，
#: 此处不 import 那个常量以免核心模块反向依赖 analyzers 包。
_DEX_TRUNCATED_KEY = "dex_strings_truncated"
_DEX_TRUNCATED_BY_KEY = "dex_strings_truncated_by"

#: **关键**分析器：其失败即报告核心不可信（身份 + 网络调证线索）。--strict 据此非零退出。
#: 保守取最小集——manifest（包名/权限/SDK/加固）与 endpoints（域名/IP 调证线索的核心提取）；
#: 其余是特性分析器，失败只降级、不使整份报告无效。按需增删。
_CRITICAL_ANALYZERS: frozenset[str] = frozenset({"manifest", "endpoints"})


def _tool_version() -> str:
    """当前 fxapk 版本（写进 report.meta，供审计 / 可复现）。取不到 → "unknown"（不抛）。"""
    try:
        from fxapk import __version__

        return __version__
    except Exception:  # noqa: BLE001 — 版本读取绝不得影响主流程
        logger.debug("读取 __version__ 失败", exc_info=True)
        return "unknown"


#: 写进 report.meta 复现锚点的关键依赖（解析/富化结果与其版本强相关）。名字按分发名（importlib 会归一）。
_TRACKED_DEPS = (
    "androguard", "requests", "pyyaml", "typer", "jinja2", "python-whois", "psutil",
    "backports.zstd", "certifi", "urllib3", "cryptography", "tree-sitter", "tree-sitter-java",
    "pyelftools", "capstone", "unicorn", "scikit-learn",
)


def _dependency_versions() -> dict[str, str]:
    """关键依赖的已安装版本 → report.meta 复现锚点。

    tool_version + ruleset_digest 之外还须记依赖版本：androguard 大版本变更（axml/dex 解析）会改解析
    结果甚至崩，两台机装同版 fxapk 但 androguard 小版本不同可能产出不同报告，而原锚点看不出差异。
    取不到某依赖（未安装/元数据缺失）→ 跳过，绝不抛。
    """
    from importlib.metadata import PackageNotFoundError
    from importlib.metadata import version as _pkg_version

    out: dict[str, str] = {}
    for dep in _TRACKED_DEPS:
        try:
            out[dep] = _pkg_version(dep)
        except PackageNotFoundError:
            continue
        except Exception:  # noqa: BLE001 — 版本读取绝不影响主流程
            logger.debug("读取依赖版本失败：%s", dep, exc_info=True)
    return out


#: 运行环境快照里**允许**出现的字段。用白名单而非黑名单：报告会随案流转、会进 PDF 发出去，
#: 而 ``platform`` 里顺手能拿到的 ``node()``（主机名）与登录用户名都是 PII——写进去就收不回来了。
#: 白名单意味着新增字段必须有人显式加，而不是某天换个 API 就把机器身份带了进来。
_RUN_ENV_FIELDS = ("os", "os_release", "machine", "python", "python_implementation")


def _run_machine() -> str:
    import platform
    import sys

    reported = platform.machine()
    if sys.platform != "win32" or not reported:
        return reported

    try:
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        current = kernel.GetCurrentProcess
        current.argtypes = []
        current.restype = wintypes.HANDLE
        query = kernel.IsWow64Process2
        machine_ptr = ctypes.POINTER(wintypes.USHORT)
        query.argtypes = [wintypes.HANDLE, machine_ptr, machine_ptr]
        query.restype = wintypes.BOOL
        process = wintypes.USHORT()
        native = wintypes.USHORT()
        if not query(current(), ctypes.byref(process), ctypes.byref(native)):
            logger.debug("IsWow64Process2 未返回宿主架构，沿用 platform.machine()")
            return reported
    except (AttributeError, ImportError, OSError):
        logger.debug("无法查询 Windows 宿主架构，沿用 platform.machine()", exc_info=True)
        return reported

    return {0x014C: "x86", 0x01C4: "ARM", 0x8664: "AMD64", 0xAA64: "ARM64"}.get(
        native.value, reported
    )


def _run_environment() -> dict[str, str]:
    """跑这次分析的运行环境 → report.meta 复现锚点。

    与 :func:`_dependency_versions` 互补：那个记"装了哪些库"，这个记"在什么系统/解释器上跑的"。
    同样本同版本仍可能因 OS/解释器差异产出不同结果（路径与编码处理、并行 worker 数、
    native 解析走的分支），只记依赖版本看不出这一层。

    ★只收 :data:`_RUN_ENV_FIELDS` 白名单里的字段，**绝不含主机名与用户名**。取不到 → 跳过，绝不抛。
    """
    import platform as _platform

    getters = {
        "os": _platform.system,
        "os_release": _platform.release,
        "machine": _run_machine,
        "python": _platform.python_version,
        "python_implementation": _platform.python_implementation,
    }
    out: dict[str, str] = {}
    for name in _RUN_ENV_FIELDS:
        try:
            value = str(getters[name]() or "").strip()
        except Exception:  # noqa: BLE001 — 环境探测绝不影响主流程
            logger.debug("读取运行环境失败：%s", name, exc_info=True)
            continue
        if value:
            out[name] = value
    return out


def _now_local_iso() -> str:
    """当前时刻，本地时区 + 明确偏移的 ISO-8601（秒精度）。

    ★带偏移而非裸本地时间：报告跨机跨时区流转，``2026-07-30T16:12:03`` 这种写法在别处读到时
    无法判断是哪个时刻；``+08:00`` 让它自证。
    """
    from datetime import datetime

    return datetime.now().astimezone().isoformat(timespec="seconds")


def _analysis_health(analyzer_status: list[dict]) -> tuple[str, float, list[str], list[str]]:
    """据 analyzer_status 聚合分析完整度，返回 (status, completeness, critical_failures, skipped)。

    - completeness = 成功跑完 ÷ (成功 + 报错)（能力/平台跳过的**不计入分母**——环境门控非故障，
      否则装了越多可选工具分母越大、completeness 越低，误导）。无任何可跑分析器 → 1.0。
    - status：无报错=complete；有报错但仍有成功=partial；有报错且零成功=failed。
    - critical_failures：报错分析器 ∩ _CRITICAL_ANALYZERS。
    - skipped：被跳过的分析器名（仅信息性）。
    """
    errored = [s.get("name", "") for s in analyzer_status if s.get("status") == "error"]
    ran = [s.get("name", "") for s in analyzer_status if s.get("status") == "ran"]
    skipped = [s.get("name", "") for s in analyzer_status if s.get("status") == "skipped"]
    eligible = len(ran) + len(errored)
    completeness = 1.0 if eligible == 0 else round(len(ran) / eligible, 4)
    if not errored:
        status = ANALYSIS_STATUS_COMPLETE
    elif ran:
        status = ANALYSIS_STATUS_PARTIAL
    else:
        status = ANALYSIS_STATUS_FAILED
    critical = sorted(n for n in errored if n in _CRITICAL_ANALYZERS)
    return status, completeness, critical, skipped


@dataclass
class _PipelineState:
    """一次 pipeline 运行的可变累积态：各 ``_stage_*`` 就地读写，run() 末尾据此组装 Report。

    引入它是为把原先 run() 里一长串内联阶段拆成命名清晰的 stage 函数（**纯结构、行为逐字不变**），
    让阶段边界显式、并为后续「每阶段状态/指标/超时」留骨架。字段与 Report 的对应产出一一对应。
    """

    ctx: "AnalysisContext"
    config: AnalysisConfig
    platform: str
    capabilities: set[str]
    meta: dict = field(default_factory=dict)
    leads: list = field(default_factory=list)
    endpoints: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    analyzer_status: list[dict] = field(default_factory=list)
    enricher_status: list[dict] = field(default_factory=list)
    #: 每个 pipeline 阶段的执行状态：{name, status: ran|error, error?}。阶段级故障不中断流水线
    #: （延续「绝不让单点故障中断整条流水线」到阶段粒度），记于此供报告审计 + 反馈 analysis_status。
    stage_status: list[dict] = field(default_factory=list)
    #: 本次运行的阶段执行器（计时、异常隔离、meta 写入核对、取消检查）；不进报告。
    stage_hub: StageHub = field(default_factory=lambda: StageHub(STAGES, logger), repr=False, compare=False)
    analysis_status: str = ANALYSIS_STATUS_COMPLETE
    completeness: float = 1.0
    critical_failures: list = field(default_factory=list)
    skipped_analyzers: list = field(default_factory=list)
    #: 仅含 external-web-observation 证据的端点，富化前暂存，避免低可信候选外发。
    web_only_endpoints: list = field(default_factory=list)


def _canonicalize_ctx_config(ctx: "AnalysisContext", config: AnalysisConfig) -> None:
    """规范化「有效配置」为单一来源：分析器读 ``ctx.config``，而 pipeline 门控 / 报告标注读 ``config``
    参数——二者本应同一对象（load_apk 传入同一 config），但程序化调用方可能传入不一致的两个，导致
    分析器的主动探测门控（如 contacts getMe 读 ctx.config.mode）与报告标注的 mode 分叉，出现「报告
    标 passive 但分析器按 authorized-active 主动探测」的错配。以 pipeline 的 config 为准对齐 ctx。"""
    if getattr(ctx, "config", None) is not config:
        try:
            ctx.config = config  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001 — 只读上下文兜底：无法对齐则不阻断，仅记 debug
            logger.debug("无法规范化 ctx.config（只读上下文？）", exc_info=True)


def _init_pipeline_state(ctx: "AnalysisContext", config: AnalysisConfig) -> _PipelineState:
    """探测能力 + 平台并播种 meta，返回初始累积态。

    平台能力：按 ``ctx.platform`` 注入（``android`` → ``android``/``apk``；``web`` → ``web``），
    供 ``requires=["apk"]`` / ``requires=["web"]`` 的 analyzer 门控用。**平台专属分析器不许跨平台
    空跑**：扫 dex/.so/assets 的分析器碰上网页证据只会白跑一趟，还让 completeness 显得很完整。
    meta 播种 package_name/platform + 网络模式留痕（passive / authorized-active，供报告审计声明
    是否纯被动）。"""
    import inspect

    platform = normalize_platform(getattr(ctx, "platform", "android"))
    if "platform" in inspect.signature(detect_capabilities).parameters:
        capabilities = detect_capabilities(online=config.online, platform=platform)
    else:
        capabilities = detect_capabilities(online=config.online)
    capabilities |= platform_capabilities(platform)
    meta: dict = {"package_name": ctx.package_name, "platform": platform}
    meta["mode"] = getattr(config, "mode", ANALYSIS_MODE_PASSIVE)
    sample_sha = getattr(ctx, "sample_sha256", None)
    if isinstance(sample_sha, str) and re.fullmatch(r"[0-9a-f]{64}", sample_sha):
        meta["sample_sha256"] = sample_sha
    return _PipelineState(
        ctx=ctx, config=config, platform=platform, capabilities=capabilities, meta=meta
    )


#: 非 Android 证据来源回查的子串扫描预算：单个分析器结果内允许的采样记录比对次数，相当于对
#: 2 万条采样记录做 2,000 次全量扫描。精确匹配不占预算；用尽后其余证据按兜底来源标注。
_NON_ANDROID_LOOKUP_SCAN_BUDGET = 40_000_000


def _normalize_non_android_evidence(result: AnalyzerResult, ctx: Any = None) -> None:
    """Rewrite generic ``source='dex'`` labels emitted by shared analyzers on iOS/Windows."""
    from fxapk.analyzers._common import record_evidence_source

    scan_budget = _NON_ANDROID_LOOKUP_SCAN_BUDGET
    scan_budget_exhausted = False
    scan_cache: dict[str, tuple[str, str] | None] = {}
    index_built = False
    fallback_src = "native"
    fallback_loc = "binary_strings"
    exact_map: dict[str, tuple[str, str] | None] = {}
    sample_records: list[tuple[str, str, str]] = []

    def _ensure_index() -> None:
        nonlocal index_built, fallback_src, fallback_loc
        if index_built:
            return
        index_built = True
        if ctx is None:
            return
        rec_fn = getattr(ctx, "dex_string_records", None)
        if not callable(rec_fn):
            return
        seen_srcs: set[str] = set()
        recs: Any = rec_fn()
        cap = DecodeLimits().records
        for idx, rec in enumerate(recs):
            if idx >= cap:
                break
            r_src, r_loc = record_evidence_source(rec, default_source="native", fallback_platform="non-android")
            seen_srcs.add(r_src)
            val = getattr(rec, "value", None)
            if isinstance(val, str) and val:
                if val in exact_map:
                    prev = exact_map[val]
                    if prev is not None and prev[0] != r_src:
                        exact_map[val] = None
                else:
                    exact_map[val] = (r_src, r_loc)
                if len(sample_records) < 20_000:
                    sample_records.append((val, r_src, r_loc))
        if seen_srcs == {"resource"}:
            fallback_src = "resource"
            fallback_loc = "resource_strings"
        elif len(seen_srcs) > 1:
            fallback_src = "static"
            fallback_loc = "unresolved_static_strings"

    def _lookup(text: str) -> tuple[str, str] | None:
        nonlocal scan_budget, scan_budget_exhausted
        cleaned = text.strip()
        if not cleaned:
            return None
        if cleaned in exact_map:
            return exact_map[cleaned]
        if len(cleaned) < 8:
            return None
        if cleaned in scan_cache:
            return scan_cache[cleaned]
        if scan_budget < len(sample_records):
            scan_budget_exhausted = True
            return None
        scan_budget -= len(sample_records)
        matched: tuple[str, str] | None = None
        for val, r_src, r_loc in sample_records:
            if cleaned in val:
                if matched is None:
                    matched = (r_src, r_loc)
                elif matched[0] != r_src:
                    matched = None
                    break
        scan_cache[cleaned] = matched
        return matched

    def _fix(ev: Any) -> None:
        if getattr(ev, "source", None) != "dex":
            return
        prov = getattr(ev, "provenance", None)
        if isinstance(prov, dict) and prov.get("source"):
            new_src, new_loc = record_evidence_source(
                ev,
                default_source="dex",
                default_location=str(getattr(ev, "location", "") or fallback_loc),
                fallback_platform="non-android",
            )
        else:
            _ensure_index()
            hit = _lookup(str(getattr(ev, "snippet", "") or "")) or _lookup(
                str(getattr(ev, "location", "") or "")
            )
            if hit is not None:
                new_src, new_loc = hit
            else:
                new_src, new_loc = fallback_src, fallback_loc
        ev.source = new_src
        loc = str(getattr(ev, "location", "") or "")
        if not loc or loc == "dex_strings" or loc.startswith("dex-string["):
            ev.location = new_loc

    for ep in result.endpoints:
        for ev in ep.evidences:
            _fix(ev)
    for ld in result.leads:
        for ev in ld.source_refs:
            _fix(ev)
    for finding in result.findings:
        for ev in finding.evidences:
            _fix(ev)
    if scan_budget_exhausted:
        logger.warning(
            "非 Android 证据来源回查达到上限（%d 次记录比对），其余证据按兜底来源标注：%s",
            _NON_ANDROID_LOOKUP_SCAN_BUDGET,
            getattr(result, "analyzer", ""),
        )


def _merge_file_read_gaps(meta: dict, raw_gaps: object) -> None:
    if not isinstance(raw_gaps, list):
        return
    from fxapk.core.file_read import merge_worker_diagnostics, normalize_gap

    previous = meta.get("file_read_visibility")
    merged: dict[tuple[str, str, str], str | None] = {}
    for raw in (previous if isinstance(previous, list) else [], raw_gaps):
        for value in raw:
            item = normalize_gap(value)
            if item is None:
                continue
            key = (item["path"], item["source"], item["reason"])
            merged[key] = merge_worker_diagnostics(merged.get(key), item.get("diagnostic"))
    if merged:
        meta["file_read_visibility"] = [
            {
                "path": path, "source": source, "reason": reason,
                **({"diagnostic": detail} if detail is not None else {}),
            }
            for (path, source, reason), detail in sorted(merged.items())
        ]


def _stage_run_analyzers(state: _PipelineState) -> None:
    """跑分析器（android 多核走进程池并行，否则串行；按 requires 门控）→ **按发现顺序聚合**
    endpoints/leads/findings/meta + 记 status + finding 溯源盖章 → 端点按 value 去重。

    去重必须在富化与 build_endpoint_leads 之前，避免重复 DOMAIN/IP Lead 与重复富化查询。
    """
    ctx = state.ctx
    capabilities = state.capabilities
    meta = state.meta
    discovered = discover_analyzers()
    missing_analyzers = validate_registry_owners({
        getattr(analyzer, "name", "") or analyzer.__class__.__name__
        for analyzer in discovered
    })
    if missing_analyzers:
        missing = sorted(missing_analyzers)
        logger.warning("注册表中的分析器本轮未发现：%s", ", ".join(missing))
        meta[MISSING_ANALYZERS_KEY] = missing
    eligible: list[tuple[str, object]] = []  # (name, analyzer)，requires 已满足，发现顺序
    for analyzer in discovered:
        name = getattr(analyzer, "name", "") or analyzer.__class__.__name__
        supp = getattr(analyzer, "supported_platforms", None)
        if isinstance(supp, (set, frozenset)) and state.platform not in supp:
            continue
        missing = [cap for cap in (getattr(analyzer, "requires", []) or []) if cap not in capabilities]
        if not missing:
            eligible.append((name, analyzer))

    # 执行（lane 拆分：短批次并行或串行 + long lane 父进程直跑），得 name → (result, error)。
    from fxapk.core.dex_scan_index import shared_dex_scan

    # 串行路径（含并行回退与 long lane）共享同一 ctx 的一次性 dex 视图；worker 用快照自带视图。
    deferred_crypto = [(name, analyzer) for name, analyzer in eligible if name == "crypto_recipe"] if any(
        name == "jadx" for name, _ in eligible
    ) else []
    first = [(name, analyzer) for name, analyzer in eligible if not deferred_crypto or name != "crypto_recipe"]
    try:
        with shared_dex_scan(ctx):
            rows, receipts = _analyze_eligible(ctx, first)
            if deferred_crypto:
                from fxapk.core.jadx_sources import current_recipe_source_scope, read_verified_recipe_sources

                verified_sources = None
                jadx_run = next((result for name, result, error in rows if name == "jadx" and not error), None)
                if jadx_run is not None:
                    cache = getattr(ctx, "jadx_cache_root", None)
                    sample = getattr(ctx, "sample_sha256", None)
                    index = jadx_run.meta.get("jadx_index_key")
                    source_receipt = jadx_run.meta.get("jadx_query_sources")
                    if cache and isinstance(sample, str) and isinstance(index, str) and isinstance(source_receipt, dict):
                        verified_sources = read_verified_recipe_sources(Path(cache), sample, index, source_receipt)
                with current_recipe_source_scope(ctx, verified_sources):
                    crypto_rows, crypto_receipts = _analyze_eligible(ctx, deferred_crypto)
                rows.extend(crypto_rows)
                receipts.update(crypto_receipts)
    finally:
        closer = getattr(ctx, "close_read_session", None)
        if callable(closer):
            closer()
    results_map = {name: (result, error) for name, result, error in rows}
    # 逐 analyzer 执行 receipt（lane + execution，确定性）：scheduler_timeout/scheduler_error
    # 与 analyzer 自报的 timeout/failed 在这里分得开，visibility 按它给 java 通道定档。
    meta["analyzer_receipts"] = receipts

    # 按发现顺序聚合 + 记 status（与串行行为一致）。
    for analyzer in discovered:
        name = getattr(analyzer, "name", "") or analyzer.__class__.__name__
        supp = getattr(analyzer, "supported_platforms", None)
        if isinstance(supp, (set, frozenset)) and state.platform not in supp:
            reason = f"不支持平台：{state.platform}"
            logger.info("跳过分析器 %s：%s", name, reason)
            state.analyzer_status.append({"name": name, "status": "skipped", "reason": reason})
            continue
        requires = list(getattr(analyzer, "requires", []) or [])
        missing = [cap for cap in requires if cap not in capabilities]
        if missing:
            reason = f"缺少能力：{', '.join(missing)}"
            logger.info("跳过分析器 %s：%s", name, reason)
            state.analyzer_status.append({"name": name, "status": "skipped", "reason": reason})
            continue

        result, error = results_map.get(name, (None, "分析器未返回结果"))
        _merge_file_read_gaps(meta, getattr(result, "input_gaps", None))
        if error is not None:
            logger.warning("分析器执行异常：%s（%s）", name, error)
            state.analyzer_status.append({"name": name, "status": "error", "reason": error})
            continue
        if result is None:
            logger.warning("分析器 %s 返回 None，按空结果处理", name)
            state.analyzer_status.append(
                {"name": name, "status": "error", "reason": "analyze 返回 None"}
            )
            continue

        ctx_platform = str(getattr(ctx, "platform", "android") or "android").strip().lower()
        if ctx_platform == "web":
            from fxapk.core.web_handoff import bind_result

            bind_result(ctx, result)
        elif ctx_platform != "android":
            _normalize_non_android_evidence(result, ctx)
        state.endpoints.extend(result.endpoints)
        state.leads.extend(result.leads)
        # 溯源：集中给每条 finding 盖上产出它的分析器名（此处 analyzer 归属仍在；一旦 extend 进
        # report.findings 就丢了）。分析器已自标更细来源的不覆盖。
        for finding in result.findings:
            if not finding.analyzer:
                finding.analyzer = name
        state.findings.extend(result.findings)
        if result.meta:
            # 必须校验分析器返回的原始 keys；任一越权即原子拒绝整块 meta，不能让合法子集先落地。
            # endpoints/leads/findings 是独立产物，保留；状态改为 error，使整份分析继续但显著降级。
            raw_keys = frozenset(result.meta.keys())
            illegal = sorted(raw_keys - allowed_meta_keys(name))
            if illegal:
                reason = f"meta 契约违规：未登记键 {illegal!r}"
                logger.error("分析器 %s %s；已拒绝该分析器全部 meta", name, reason)
                state.analyzer_status.append({"name": name, "status": "error", "reason": reason})
                continue

            # ★截断标记是**或运算**，不是覆盖：实测一个样本上 11 个分析器同时截断，若按普通
            #   meta 合并，最后一个写 False 的会把前面的 True 抹掉——"没扫全"这件事就此消失。
            #   顺带记下是谁截断的，让人能定位到具体哪块没扫完。
            truncated_contract = META_KEY_REGISTRY[_DEX_TRUNCATED_KEY]
            if truncated_contract.merge != MERGE_BOOLEAN_OR:
                raise RuntimeError("dex_strings_truncated 必须声明 boolean_or 合并策略")
            if result.meta.get(_DEX_TRUNCATED_KEY):
                meta[_DEX_TRUNCATED_KEY] = True
                truncated = meta.setdefault(_DEX_TRUNCATED_BY_KEY, [])
                if isinstance(truncated, list) and name not in truncated:
                    truncated.append(name)
            # 同名 meta key 冲突时记 warning，避免后跑分析器静默覆盖前者的结果。
            for k, v in result.meta.items():
                if k == _DEX_TRUNCATED_KEY:
                    continue                      # 已按或运算处理，不参与覆盖式合并
                if META_KEY_REGISTRY[k].merge == MERGE_BOOLEAN_AND:
                    # 只归并实际上报的布尔值：所有报告者都成功，才算扫过。
                    meta[k] = meta.get(k, True) is True and v is True
                    continue
                if k in meta and meta[k] != v:
                    logger.warning(
                        "meta key 冲突，分析器 %s 覆盖了 %r：%r → %r", name, k, meta[k], v
                    )
                meta[k] = v

        if result.error:
            logger.warning("分析器 %s 自报错误：%s", name, result.error)
            state.analyzer_status.append(
                {"name": name, "status": "error", "reason": result.error}
            )
        else:
            state.analyzer_status.append({"name": name, "status": "ran", "reason": ""})

    ledger = getattr(ctx, "file_read_ledger", None)
    session_failure = (
        ledger.failure_for("<parser_session>")
        if ledger is not None and callable(getattr(ledger, "failure_for", None))
        else None
    )
    existing_vis = meta.get("file_read_visibility")
    has_session_gap = isinstance(existing_vis, list) and any(
        isinstance(item, dict) and item.get("path") == "<parser_session>"
        for item in existing_vis
    )
    if isinstance(session_failure, str) and not has_session_gap:
        _merge_file_read_gaps(
            meta,
            [
                {
                    "path": "<parser_session>",
                    "source": "parser_session",
                    "reason": session_failure,
                    "diagnostic": getattr(ctx, "_last_session_cleanup_diagnostic", None)
                    or "worker_tree_unverified",
                }
            ],
        )

    # Lead 全局去重：不同分析器各产一条同 (category, value) 的 Lead，此前全程无去重、
    # 各出口看到重复记录。★插入点定死在 analyzer 循环结束后、_dedup_endpoints 之前——
    # 此刻 downgrades 为空、seal_base_advice / apply_repack_quarantine 未跑、端点派生的
    # DOMAIN/IP Lead 也还没进来，与 downgrade 账本零交互。挪位置就要处理账本交互。
    state.leads = _dedup_leads(state.leads)
    # 端点按 value 去重合并（不同分析器可能产出同一 value 的 Endpoint）。
    state.endpoints = _dedup_endpoints(state.endpoints)


def _stage_degradation_flags(state: _PipelineState) -> None:
    """把上下文的降级标志显式带入 meta，避免"未采集"被静默当成"采集为空"。"""
    ctx = state.ctx
    meta = state.meta
    if state.platform == "web":
        from fxapk.core.web_handoff import coverage_summary

        if capture := coverage_summary(ctx):
            meta["web_capture_visibility"] = capture
    main_dex_report = getattr(ctx, "main_dex_report", None)
    if isinstance(main_dex_report, dict) and main_dex_report:
        meta["main_dex_visibility"] = main_dex_report
    dex_decode_report = getattr(ctx, "dex_decode_report", None)
    if isinstance(dex_decode_report, dict) and dex_decode_report:
        if "deobf_elapsed_ms" in dex_decode_report:
            logger.info("[dex] 字符串反混淆耗时 %s ms（仅记日志，不入报告）", dex_decode_report["deobf_elapsed_ms"])
        meta["dex_decode_visibility"] = {k: v for k, v in dex_decode_report.items() if k != "deobf_elapsed_ms"}
    apk_path = getattr(ctx, "apk_path", "")
    if (
        state.platform == "android"
        and not getattr(ctx, "_split_container_path", "")
        and isinstance(apk_path, str)
        and apk_path
        and (entry_time := container_entry_time(Path(apk_path))) is not None
    ):
        meta["container_entry_time"] = entry_time
    parser_execution = getattr(ctx, "parser_execution", None)
    if isinstance(parser_execution, dict) and parser_execution:
        meta["parser_execution"] = parser_execution
    if state.platform == "android" and getattr(ctx, "dex_available", True) is False:
        meta["dex_parse_failed"] = True
        logger.warning("DEX 不可用（加固/无 dex），静态端点/SDK/支付线索严重不完整")
    if getattr(ctx, "apk_validation_ok", True) is False:
        # 布尔键是机器可判定状态（codex 复审 P1）：缺失 = 校验通过（「缺失=无事件」契约），
        # 出现且为 False = Manifest/包名/组件/权限面不可信。中文 warning 仅供人读。
        meta["apk_validation_ok"] = False
        meta["apk_validation_warning"] = "APK 合法性校验异常，分析结果可能不可靠（详见日志）"
    # 额外 DEX（脱壳产物）的加载账目：requested/loaded/failed。脱壳 dump 的 DEX 成批
    # 不被 androguard 接受是常态（Android 10+ hidden-api flag），只有把失败数带进 meta，
    # 下游（visibility / 报告 / 读报告的人）才分得清"并入了 N 个"与"请求了 N 个"。
    extra_report = getattr(ctx, "extra_dex_report", None)
    if isinstance(extra_report, dict) and extra_report:
        block = dict(extra_report)
        # hidden-api flag 容错生效过就登记：那些 DEX 是**靠放宽第三方库的枚举校验**才载进来的，
        # 不是本来就没问题。不写下来，"载入 33/33"看着像一次干净的解析。
        from fxapk.core.apk import hiddenapi_relax_report

        # ★只报**本样本**放行的取值：用事件游标切片，既隔离前一个样本，也不会漏掉后一个
        #   样本再次出现的相同 flag。基线在 load_apk 时钉下；手搓 ctx 缺属性则退化为全量。
        captured_relax = getattr(ctx, "hiddenapi_relaxation", None)
        relax = (
            captured_relax if isinstance(captured_relax, dict)
            else hiddenapi_relax_report(getattr(ctx, "hiddenapi_flags_baseline", None))
        )
        if relax.get("unknown_flags"):
            block["hiddenapi_flags_relaxed"] = relax
        meta["extra_dex_visibility"] = block
        failed = int(extra_report.get("failed") or 0)
        if failed:
            logger.warning(
                "额外 DEX：请求 %s 个，成功并入 %s 个，失败 %s 个——静态 DEX 面不完整",
                extra_report.get("requested"), extra_report.get("loaded"), failed,
            )


def _stage_upload_config(state: _PipelineState) -> None:
    """Run once per eligible snapshot and feed verified targets into the endpoint pipeline."""
    from fxapk.core.upload_config.integration import (
        endpoints as upload_endpoints,
        finding,
        run as review_snapshot,
    )

    review = review_snapshot(state.ctx, state.config, state.platform, state.meta.get("sample_sha256"))
    if review is None:
        if state.platform in {"android", "ios"}:
            state.meta["upload_config_skip_reason"] = (
                "disabled" if state.config.upload_config is False else "not_applicable_or_unbound"
            )
        return
    state.meta["upload_config"] = review
    if excluded := review.get("large_resources_excluded"):
        state.meta["upload_config_oversize_skipped"] = excluded
    row = {
        "name": "upload_config", "status": "error" if review["status"] == "failed" else "ran",
        "coverage_status": review["status"], "gaps": list(review["gaps"]),
    }
    if review["status"] == "unsupported":
        row["status"] = "error" if state.config.upload_config is True else "skipped"
        row["reason"] = review["gaps"][0]
    state.analyzer_status.append(row)
    state.endpoints.extend(upload_endpoints(review))
    if item := finding(review):
        state.findings.append(item)


def invalidate_upload_config(report: Report) -> None:
    """A changed/unverifiable original must leave no actionable derived view."""
    if not isinstance(report.meta, dict) or "upload_config" not in report.meta:
        return
    from fxapk.core.upload_config import _failure
    from fxapk.core.upload_config.integration import (
        FINDING_ID,
        UPLOAD_CONFIG_EVIDENCE_SOURCE,
    )
    from fxapk.core import visibility

    report.meta["upload_config"] = _failure("sample_identity_unverified")
    report.meta.pop("upload_config_oversize_skipped", None)
    report.findings = [x for x in report.findings if x.id != FINDING_ID]
    for row in report.analyzer_status:
        if row.get("name") == "upload_config":
            row.update(status="error", coverage_status="failed", gaps=["sample_identity_unverified"])
    if report.analysis_status == ANALYSIS_STATUS_COMPLETE:
        report.analysis_status = ANALYSIS_STATUS_PARTIAL

    def _is_upload_ref(ref: object) -> bool:
        src = getattr(ref, "source", None)
        return isinstance(src, str) and src.strip().casefold() == UPLOAD_CONFIG_EVIDENCE_SOURCE

    _strip_evidence_source_and_reconcile(report, _is_upload_ref, include_saved_refs=True)
    report.meta["visibility"] = visibility.assess({"meta": report.meta})


def _stage_web_supplement(state: _PipelineState) -> None:
    """分析器之后、富化之前接入网页补采候选。无配置也写确定性 plan，不调用插件。"""
    from fxapk.core.web_supplement import apply_static

    apply_static(state)
    state.endpoints = _dedup_endpoints(state.endpoints)


def _stage_remote_config_fetch(state: _PipelineState) -> None:
    """（授权档）下载 REMOTE_CONFIG 候选 → 多层解码 → 把解出的域名/IP 回灌端点集（供后续富化 + 归因）。

    主被动硬隔离：仅 online **且** mode==authorized-active 才下载（fail-closed，复刻 _stage_enrich /
    contacts getMe 口径）；passive（默认）/ offline 只记 meta、保留候选静态线索、绝不联网。放行/跳过写
    meta 审计。★回灌端点标 source='remote-config'（**非 runtime***）：不进 OBSERVED_CONTACT_SOURCES、
    也不 startswith('runtime')，故既非"确认 C2"（is_runtime_contact）也不算"运行时出现"（is_runtime_seen）
    ——它是"配置里出现的动态域名/IP"线索，非运行时实测接触。原始 blob 落在
    ``<out_dir>/remote_config/<sha>.bin``，artifact 里记相对路径（整目录搬走仍可解析）。
    本阶段在 endpoints 去重之后、enrich 之前跑，故回灌端点会吃到完整富化 + 五层归因 + 建线索。
    """
    config = state.config
    meta = state.meta
    candidates = [
        lead for lead in state.leads
        if getattr(lead, "category", None) is LeadCategory.REMOTE_CONFIG
    ]
    if not candidates:
        return
    if not config.online:
        meta["remote_config_fetch_skipped"] = "offline"
        return
    if getattr(config, "mode", ANALYSIS_MODE_PASSIVE) != ANALYSIS_MODE_AUTHORIZED_ACTIVE:
        meta["remote_config_fetch_skipped_passive_mode"] = len(candidates)
        logger.info(
            "passive 模式：%d 个远程配置候选未下载（默认不向目标发流量）；如确需下载请显式 "
            "--mode authorized-active",
            len(candidates),
        )
        return

    logger.warning(
        "authorized-active 模式：将下载 %d 个远程配置对象（向目标发起 live 请求，请确认已获授权）",
        len(candidates),
    )
    recipe = CryptoRecipe.from_meta(meta.get("crypto_recipe"))
    # 原始 blob 落盘目录：输出目录下的 remote_config/（与 report.json 同处，报告可相对引用）。
    out_dir = getattr(config, "out_dir", None)
    archive_dir = Path(out_dir) / _REMOTE_CONFIG_SUBDIR if out_dir else None
    # ★抓取数量硬顶：每个候选最坏要等满下载 deadline，候选无上限会把 authorized-active
    #   阶段拖成无界等待。超出部分只记审计、不下载。
    fetchable = candidates[:_MAX_REMOTE_CONFIG_FETCHES]
    skipped_fetch = len(candidates) - len(fetchable)
    if skipped_fetch:
        meta["remote_config_fetch_capped"] = skipped_fetch
        logger.warning(
            "远程配置候选 %d 个超过单轮抓取上限 %d，剩余 %d 个本轮不下载",
            len(candidates), _MAX_REMOTE_CONFIG_FETCHES, skipped_fetch,
        )
    else:
        meta.pop("remote_config_fetch_capped", None)
    new_endpoints: list[Endpoint] = []
    artifacts = [_fetch_decode_one(getattr(lead, "value", ""), recipe, new_endpoints, archive_dir)
                 for lead in fetchable]
    if skipped_fetch:
        for art in artifacts:
            existing_gaps = [g for g in (art.get("gaps") or []) if isinstance(g, str)]
            art["gaps"] = sorted({*existing_gaps, "budget_exhausted"})
    meta["remote_config_artifacts"] = artifacts
    meta["remote_config_fetched"] = sum(1 for a in artifacts if a.get("decoded"))
    meta["remote_config_archived"] = sum(1 for a in artifacts if a.get("stored_path"))
    if new_endpoints:
        state.endpoints.extend(new_endpoints)
        state.endpoints = _dedup_endpoints(state.endpoints)  # 与已有端点按 value 合并


# 落盘子目录、落盘实现、端点构造三者与 `fxapk config-probe` 共用同一份（见 config_probe_run）：
# 两条路径产出的是同一类证据，各写一份迟早会在 source 标记或 stored_path 形状上分叉。
_REMOTE_CONFIG_SUBDIR = config_probe_run.REMOTE_CONFIG_SUBDIR
_MAX_REMOTE_CONFIG_FETCHES = 8
_archive_blob = config_probe_run.archive_blob
_config_endpoint = config_probe_run.config_endpoint


def _fetch_decode_one(
    url: str, recipe: "CryptoRecipe | None", sink: list[Endpoint], archive_dir: "Path | None"
) -> dict:
    """下载→（落盘原始 blob）→多层解码一个候选，解出的域名/IP 追加进 sink。返回 ConfigArtifact 的 meta dict。"""
    fetched = fetch_config_object(url)
    if not fetched.ok or fetched.raw is None:
        return {"source_url": url, "decoded": False, "error": fetched.error}
    blob = fetched.raw
    sha = hashlib.sha256(blob).hexdigest()
    stored = _archive_blob(archive_dir, sha, blob)  # 抓到即落盘（先于解码，防下游失败丢原始证据）
    # archive_blob 只登记它**实际写入的位置**；「相对 out_dir、正斜杠」是只有本 pipeline
    # 才知道的布局（archive_dir 恒为 out_dir/remote_config，见 _stage_remote_config_fetch）：
    # report.json 与 remote_config/ 同处一目录，整目录搬走后 stored_path 仍可解析，换算
    # 就该发生在这里。从返回值 relative_to 换算而非重拼文件名——落盘命名若再变，这里
    # 不会悄悄指错。★产出必须逐字节保持 ``remote_config/<sha>.bin``：config/chain.py
    # 与 corpus 都按这个形状读它。
    stored_path = None
    if stored is not None and archive_dir is not None:
        try:
            stored_path = Path(stored).relative_to(archive_dir.parent).as_posix()
        except ValueError:
            # 换算不出相对形式（archive_dir 被改成别的布局、符号链接跨盘…）时退回绝对路径：
            # 报告少了「可整目录搬走」这个便利，但**一手件仍指得到**。这里绝不能抛——
            # 落盘只是取证的附带产物，让它炸掉整条下载解码链就本末倒置了。
            logger.warning("[remote_config] stored_path 无法换算成相对形式，改记绝对路径：%s",
                           stored)
            stored_path = stored
    result = decode_config_blob(blob, recipe=recipe)
    material = config_probe_run.artifact_material(len(blob), fetched.declared_length, fetched.content_encoding)
    locator = config_probe_run.artifact_locator(stored_path)
    for domain in result.domains:
        sink.append(_config_endpoint(domain, "domain", url,
                                     provenance=config_probe_run.endpoint_provenance(sha, result.fields, domain),
                                     locator=locator))
    for ip in result.ips:
        sink.append(_config_endpoint(ip, "ip", url,
                                     provenance=config_probe_run.endpoint_provenance(sha, result.fields, ip),
                                     locator=locator))
    return {
        "source_url": url,
        "sha256": sha,
        "size": len(blob),
        "decoded": result.decoded,
        "decode_chain": list(result.decode_chain),
        "domains": list(result.domains),
        "ips": list(result.ips),
        "stored_path": stored_path,
        "fields": result.fields,
        "transforms": result.transforms,
        "material": material,
        "gaps": config_probe_run.artifact_gaps(result.decoded, stored_path, result.fields, result.transforms, material),
    }


def _enrichment_reason_counts(endpoints: list[Endpoint]) -> tuple[dict[str, int], dict[str, int]]:
    """汇总逐端点 source_status 的跳过原因及按供应商预算延后数。"""
    skipped_by_reason: dict[str, int] = {}
    provider_deferred: dict[str, int] = {}
    for endpoint in endpoints:
        statuses = endpoint.enrichment.get("source_status")
        if not isinstance(statuses, dict):
            continue
        for provider, entry in statuses.items():
            if not isinstance(entry, dict):
                continue
            reason = entry.get("reason")
            if not isinstance(reason, str) or not reason:
                continue
            skipped_by_reason[reason] = skipped_by_reason.get(reason, 0) + 1
            if reason == "provider_budget_exhausted":
                provider_name = str(provider)
                provider_deferred[provider_name] = provider_deferred.get(provider_name, 0) + 1
    return skipped_by_reason, provider_deferred


def _stage_enrich(state: _PipelineState) -> None:
    """联网富化（两遍）——**只对"高度可疑"端点（建议调证）查**，不再有一个查一个。

    判据：infra 分级为"建议调证"（疑似 App 自有服务/C2）的域名/IP 才查；已知第三方基础设施/SDK/CDN
    （无需调证）、私网/回环/行情代码（待核）一律跳过。★ 两遍富化（见 _run_enrichment）：①归属定辖区
    → ②境外被动取证仅对【国外+未知】端点跑。主动/被动模式硬隔离：passive（默认）屏蔽会**向目标发
    流量**的主动富化器（active=True），authorized-active 才放行；被屏蔽/放行项记入 meta
    供审计。offline → 仅记跳过标志。"""
    config = state.config
    meta = state.meta
    requested_target_limit = max(1, int(getattr(config, "enrich_max_targets", 32)))
    requested_static_ip_limit = max(
        1, int(getattr(config, "enrich_static_ip_max_targets", 16))
    )
    target_limit = min(requested_target_limit, MAX_ANALYZE_ENRICH_TARGETS)
    static_ip_limit = min(requested_static_ip_limit, MAX_ANALYZE_STATIC_IP_TARGETS)
    limit_clamped = (
        target_limit != requested_target_limit
        or static_ip_limit != requested_static_ip_limit
    )
    targets = _enrichment_targets(state.endpoints)
    admission_excluded = sum(
        1
        for endpoint in state.endpoints
        if endpoint.kind in ("domain", "ip")
        and not (
            isinstance(endpoint.enrichment.get("evidence_admission"), dict)
            and isinstance(
                endpoint.enrichment["evidence_admission"].get("passive_enrichment"),
                dict,
            )
            and endpoint.enrichment["evidence_admission"]["passive_enrichment"].get("state")
            == "allowed"
        )
    )
    enrich_profile = str(getattr(config, "enrich_profile", "all") or "all").strip().lower()
    if not config.online or enrich_profile == "offline":
        from fxapk.enrichers.bgp_topology import attach_offline_snapshot_review

        attach_offline_snapshot_review(
            [endpoint for endpoint in targets if endpoint.kind == "ip"],
            limit=min(static_ip_limit, target_limit),
        )
        meta["enrichment_skipped_offline"] = True
        meta["enrichment_plan"] = {
            "policy_version": "analyze-enrichment-budget/v1",
            "status": "offline",
            "requested_target_limit": requested_target_limit,
            "requested_static_ip_limit": requested_static_ip_limit,
            "target_limit": target_limit,
            "static_ip_limit": static_ip_limit,
            "limit_clamped": limit_clamped,
            "candidate_total": len(targets),
            "candidate_by_kind": {
                kind: sum(endpoint.kind == kind for endpoint in targets)
                for kind in ("domain", "ip")
            },
            "admission_excluded": admission_excluded,
            "estimated_provider_invocations": {},
        }
        meta["enrichment_execution"] = {"status": "not_run", "reason": "offline"}
        logger.info("offline 模式：跳过全部富化器（归属信息未查询，非查无结果）")
        return

    all_discovered = list(discover_enrichers())
    # case_close_strict 源只在 case close / enrich batch 运行；普通解析即便开深度富化也只留 deferred 记录。
    strict_case_close = [e for e in all_discovered if getattr(e, "case_close_strict", False)]
    ordinary_enrichers = [e for e in all_discovered if not getattr(e, "case_close_strict", False)]
    mode = getattr(config, "mode", ANALYSIS_MODE_PASSIVE)
    deep_enrich_cfg = getattr(config, "deep_enrich", None)
    if deep_enrich_cfg is True:
        use_deep_enrich = True
    elif deep_enrich_cfg is False:
        use_deep_enrich = False
    else:
        use_deep_enrich = (
            mode == ANALYSIS_MODE_AUTHORIZED_ACTIVE
            or has_configured_deep_enrich_keys(all_discovered)
        )
    allowed_phases: frozenset[str] | None = (
        frozenset({"attribution"}) if enrich_profile == "attribution-only" else None
    )

    def _phase_allowed(enricher: object) -> bool:
        if allowed_phases is None:
            return True
        return (getattr(enricher, "phase", "attribution") or "attribution") in allowed_phases

    discovered = [
        enricher
        for enricher in ordinary_enrichers
        if (use_deep_enrich or not deferred_to_case_close(enricher))
        and _phase_allowed(enricher)
    ]
    case_close_only = strict_case_close + (
        []
        if use_deep_enrich
        else [enricher for enricher in ordinary_enrichers if deferred_to_case_close(enricher)]
    )
    excluded_endpoints = [
        endpoint
        for endpoint in state.endpoints
        if endpoint.kind in ("domain", "ip")
        and not (
            isinstance(endpoint.enrichment.get("evidence_admission"), dict)
            and isinstance(
                endpoint.enrichment["evidence_admission"].get("passive_enrichment"),
                dict,
            )
            and endpoint.enrichment["evidence_admission"]["passive_enrichment"].get("state")
            == "allowed"
        )
    ]
    mark_admission_excluded(excluded_endpoints, discovered)
    static_ip_targets = [
        endpoint
        for endpoint in targets
        if endpoint.kind == "ip" and not _endpoint_runtime_observed(endpoint)
    ]
    candidate_by_kind = {
        kind: sum(1 for endpoint in targets if endpoint.kind == kind)
        for kind in ("domain", "ip")
    }
    over_cap = len(targets) > target_limit or len(static_ip_targets) > static_ip_limit
    dry_run = bool(getattr(config, "enrichment_dry_run", False))
    provider_plan: dict[str, dict[str, object]] = {}
    estimated_invocations: dict[str, int] = {}
    for enricher in discovered:
        provider = getattr(enricher, "name", "") or type(enricher).__name__
        applicable = sum(
            1
            for endpoint in targets
            if endpoint.kind in (getattr(enricher, "applies_to", []) or [])
        )
        limit = DEFAULT_ANALYZE_PROVIDER_LIMITS.get(provider)
        mode_allowed = mode == ANALYSIS_MODE_AUTHORIZED_ACTIVE or not getattr(
            enricher, "active", False
        )
        configured = _provider_configured(enricher)
        selected = min(applicable, limit) if limit is not None else applicable
        deferred = max(0, applicable - selected)
        disabled = 0
        skipped = 0
        status = "selected" if selected else "not_applicable"
        reason: str | None = None
        if not configured:
            selected = 0
            deferred = 0
            disabled = applicable
            status = "disabled"
            reason = "credential_not_configured"
        elif not mode_allowed:
            selected = 0
            deferred = 0
            skipped = applicable
            status = "skipped"
            reason = "active_mode_blocked"
        elif over_cap:
            selected = 0
            deferred = applicable
            status = "deferred"
            reason = "target_cap"
        elif deferred:
            status = "partially_selected"
            reason = "provider_budget_exhausted"
        provider_plan[provider] = {
            "applicable": applicable,
            "selected": selected,
            "deferred": deferred,
            "disabled": disabled,
            "skipped": skipped,
            "configured": configured,
            "mode_allowed": mode_allowed,
            "status": status,
            **({"reason": reason} if reason else {}),
        }
        estimated_invocations[provider] = selected

    low_tier_static_endpoints = [
        endpoint for endpoint in state.endpoints if _low_tier_static_suppressed(endpoint)
    ]
    mark_enrichment_skipped(
        low_tier_static_endpoints,
        discovered,
        reason="low_trust_static_source",
    )
    plan = {
        "policy_version": "analyze-enrichment-budget/v1",
        "status": "ready",
        "candidate_total": len(targets),
        "candidate_by_kind": candidate_by_kind,
        "static_ip_candidate_total": len(static_ip_targets),
        "admission_excluded": admission_excluded,
        "low_tier_static_excluded": len(low_tier_static_endpoints),
        "requested_target_limit": requested_target_limit,
        "requested_static_ip_limit": requested_static_ip_limit,
        "target_limit": target_limit,
        "static_ip_limit": static_ip_limit,
        "limit_clamped": limit_clamped,
        "provider_limits": dict(DEFAULT_ANALYZE_PROVIDER_LIMITS),
        "provider_plan": provider_plan,
        "estimate_kind": "upper_bound",
        "estimated_provider_invocations": estimated_invocations,
    }
    if over_cap or dry_run:
        reason = "target_cap" if over_cap else "dry_run"
        plan["status"] = "deferred_high_cardinality" if over_cap else "dry_run"
        meta["enrichment_plan"] = plan
        for enricher in discovered:
            if not _provider_configured(enricher):
                mark_enrichment_unexecuted(
                    targets,
                    [enricher],
                    status="disabled",
                    reason="credential_not_configured",
                )
            elif mode != ANALYSIS_MODE_AUTHORIZED_ACTIVE and getattr(enricher, "active", False):
                mark_enrichment_skipped(targets, [enricher], reason="active_mode_blocked")
            else:
                mark_enrichment_skipped(targets, [enricher], reason=reason)
        mark_enrichment_skipped(targets, case_close_only, reason="deferred_case_close")
        skipped_by_reason, provider_deferred = _enrichment_reason_counts(state.endpoints)
        state.enricher_status = []
        meta["enriched_target_count"] = 0
        meta["enrichment_execution"] = {
            "status": "not_run",
            "reason": reason,
            "attempted_total": 0,
            "failed_total": 0,
            "skipped_by_reason": skipped_by_reason,
            "provider_deferred": provider_deferred,
        }
        logger.warning(
            "联网富化未执行：%s（候选=%d/%d，纯静态 IP=%d/%d）；"
            "先审阅 meta.enrichment_plan 后缩小范围或显式调整上限",
            reason,
            len(targets),
            target_limit,
            len(static_ip_targets),
            static_ip_limit,
        )
        return

    meta["enrichment_plan"] = plan
    active_enrichers = [e for e in discovered if getattr(e, "active", False)]
    if mode == ANALYSIS_MODE_AUTHORIZED_ACTIVE:
        if active_enrichers:
            names = [getattr(e, "name", "") or type(e).__name__ for e in active_enrichers]
            meta["active_enrichers_enabled"] = names
            logger.warning(
                "authorized-active 模式：放行 %d 个**主动**富化器（将向目标发起 live 探测，"
                "请确认已获授权）：%s",
                len(names),
                names,
            )
    elif active_enrichers:
        names = [getattr(e, "name", "") or type(e).__name__ for e in active_enrichers]
        meta["active_enrichers_skipped_passive_mode"] = names
        logger.info(
            "passive 模式：已屏蔽 %d 个主动富化器（对目标发流量）：%s；如确需主动探测请显式"
            " --mode authorized-active",
            len(names),
            names,
        )
    mark_enrichment_skipped(targets, strict_case_close, reason="deferred_case_close")
    state.enricher_status = enrich_selected_targets(
        targets,
        ordinary_enrichers,
        mode=mode,
        include_case_close=use_deep_enrich,
        provider_limits=DEFAULT_ANALYZE_PROVIDER_LIMITS,
        two_phase=True,
        phases=allowed_phases,
    )
    if mode == ANALYSIS_MODE_AUTHORIZED_ACTIVE and enrich_profile != "attribution-only" and not dry_run:
        try:
            from fxapk.analyzers.contacts import enrich_telegram_bot_leads

            enrich_telegram_bot_leads(state.leads, config)
        except Exception as exc:  # noqa: BLE001 - Telegram 主动核验失败不得中断端点富化阶段
            from fxapk.core.enrichment import safe_error_type

            logger.warning(
                "授权主动富化阶段 Telegram getMe 核验失败，已保留静态线索：%s",
                safe_error_type(exc),
            )
    meta["enriched_target_count"] = len(targets)
    skipped_by_reason, provider_deferred = _enrichment_reason_counts(state.endpoints)
    failed_total = sum(int(item.get("failed", 0)) for item in state.enricher_status)
    gap_reasons = {
        "provider_budget_exhausted",
        "credential_not_configured",
        "active_mode_blocked",
    }
    has_gaps = failed_total > 0 or any(reason in gap_reasons for reason in skipped_by_reason)
    meta["enrichment_execution"] = {
        "status": "completed_with_gaps" if has_gaps else "completed",
        "attempted_total": sum(
            int(item.get("attempted", 0)) for item in state.enricher_status
        ),
        "failed_total": failed_total,
        "skipped_by_reason": skipped_by_reason,
        "provider_deferred": provider_deferred,
        "providers": state.enricher_status,
    }
    net_eps = sum(1 for ep in state.endpoints if ep.kind in ("domain", "ip"))
    logger.info(
        "联网富化：仅对 %d 个高度可疑端点（建议调证）查归属，跳过其余 %d 个域名/IP（infra/已知/私网）",
        len(targets),
        max(0, net_eps - len(targets)),
    )


def _stage_attribution(state: _PipelineState) -> None:
    """把富化好的 enrichment 映射成**五层不塌缩**基础设施归因，写入 ``endpoint.enrichment['attribution']``。

    ★必须在 enrich 之后（此时 asn/dns 子键已填）、build_leads 之前。域名按解析到的每个 IP 逐条产五层
    （per-IP，不合并）。build_endpoint_attribution 绝不抛；无归属信号的端点不写该键（不塞空归因）。
    """
    for ep in state.endpoints:
        try:
            att = build_endpoint_attribution(ep.kind, ep.value, ep.enrichment)
            domain_control = (
                build_domain_control(ep.value, ep.enrichment) if ep.kind == "domain" else None
            )
        except Exception:  # noqa: BLE001 — 防御纵深：单端点归因失败不得拖累其它端点/整个阶段
            logger.debug("端点归因失败，跳过：%s", ep.value, exc_info=True)
            continue
        if att is not None:
            ep.enrichment["attribution"] = att
        else:
            ep.enrichment.pop("attribution", None)
        if domain_control is not None:
            ep.enrichment["domain_control"] = domain_control
        else:
            ep.enrichment.pop("domain_control", None)
    # ★跨端点：认不出名但带同一高区分度前置指纹的 IP 归因聚成 fronting-cluster-NNNN（B2-b，就地改 edge_provider）。
    try:
        all_ips = [ipv
                   for ep in state.endpoints
                   for ipv in ((ep.enrichment.get("attribution") or {}).get("ips") or [])
                   if isinstance(ipv, dict)]
        cluster_fronting(all_ips)
    except Exception:  # noqa: BLE001 — 聚类失败不得拖累整个阶段（归因已写、纯增强）
        logger.debug("fronting-cluster 跨端点聚类失败，跳过", exc_info=True)


def _stage_build_leads(state: _PipelineState) -> None:
    """端点 → DOMAIN/IP Lead（分析器本身不产 DOMAIN/IP Lead，统一在此生成；advice 已在
    build_endpoint_leads 内按 infra 分级赋值）+ advice 兜底（分析器未自带研判建议时按线索类别给默认值，
    避免报告出现空白"是否调证"列；已自带 advice 的不覆盖）。"""
    # ★框架识别结果从 meta 取出后传给判据：app_framework 分析器在 analyzers 阶段就已写入，
    #   本阶段在其后，所以取得到。它决定哪些 .so 装着本应用自己的代码——判错就会把真后端当
    #   第三方常量降档。取不到（没跑该分析器、或形状不对）时 framework 为未识别，判据退回
    #   宽口径，行为与接线前一致。
    framework = appframework.framework_from_meta(state.meta.get(appframework.META_KEY))
    from fxapk.core.web_supplement import clamp_web_only_leads, restore_held_endpoints

    restore_held_endpoints(state)
    state.endpoints = _dedup_endpoints(state.endpoints)
    state.leads.extend(
        build_endpoint_leads(
            state.endpoints, online=state.config.online, framework=framework
        )
    )
    _apply_default_advice(state.leads)
    clamp_web_only_leads(state.leads)
    # ★接缝：所有判据链生产者都跑完、任何抑制机制动手之前。此刻 advice 恰好就是「判据链的
    #   结论」，封存为 base_advice。位置错一步就毁：放到隔离之后，被压成待核的档位会被烙进
    #   base，撤销时再也回不去（棘轮）。
    seal_base_advice(state.leads)
    # 正版重打包件的端点属被仿冒厂商，不能进调证出口。必须在 advice 定型之后立刻做——
    # 下游的 closure 目标选择 / letters / ioc / HTML 红标区块全以 advice 为闸门。
    quarantined = apply_repack_quarantine(state.leads, state.meta, endpoints=state.endpoints)
    if quarantined:
        state.meta["repack_quarantine"] = {
            "reason": _VERDICT_REPACK_SUSPECTED,
            "count": len(quarantined),
            "values": quarantined,
        }


def _stage_overseas_targets(state: _PipelineState) -> None:
    """结构化境外目标段（按主机聚合 shodan/certs 的被动定位信号，机器可读）：供 digest/HTML/Codex
    直接查询/聚合/交叉比对，免去从 evidence 自然语言串里解析。仅联网富化后有内容。"""
    if state.config.online:
        state.meta["overseas_targets"] = _build_overseas_targets(state.endpoints)


def _stage_credibility(state: _PipelineState) -> None:
    """结果可信度地基：据 analyzer_status 聚合完整度 + 记录工具版本 / 规则摘要（可复现锚点）。"""
    (
        state.analysis_status,
        state.completeness,
        state.critical_failures,
        state.skipped_analyzers,
    ) = _analysis_health(state.analyzer_status)
    review = state.meta.get("upload_config")
    if (isinstance(review, dict) and review.get("status") == "partial"
            and state.analysis_status == ANALYSIS_STATUS_COMPLETE):
        state.analysis_status = ANALYSIS_STATUS_PARTIAL
    state.meta["tool_version"] = _tool_version()
    from fxapk import _FALLBACK_VERSION
    from fxapk._version import resolve_version

    provenance = resolve_version(_FALLBACK_VERSION, effective_version=state.meta["tool_version"])
    state.meta["tool_version_provenance"] = provenance.report_record()
    if provenance.consistency == "conflict":
        # One warning at this report-generation boundary, never per analyzer.
        logger.warning(
            "fxapk version conflict: report identity retained; inspect "
            "meta.tool_version_provenance and run selfcheck before relying on reproducibility"
        )
    state.meta["ruleset_digest"] = ruleset_digest()
    state.meta["dependency_versions"] = _dependency_versions()  # 依赖版本复现锚点（androguard 等）
    state.meta["analysis_environment"] = _run_environment()  # 系统/解释器锚点（白名单，无机器身份）


def _manifest_analysis_error(row: dict) -> bool:
    """仅 manifest 行且状态恰为 ``error``；``skipped`` 等其他状态不算清单分析失败。"""
    if row.get("name") != "manifest":
        return False
    receipt = StageReceipt.from_entry(row, STEP_GAP_RANK)
    return receipt is not None and receipt.rank == STEP_GAP_RANK["error"]


def _stage_visibility(state: _PipelineState) -> None:
    """把各分析器散落的可见性事实归一成「哪些结论有资格下」，写 meta["visibility"]。

    ★这些事实（dex_available / is_hardened / hardening_structural / dex_string_pool /
    native_obfuscation / artifact_lineage）此前**产出了却无人消费**：一份壳桩样本的报告会平静地
    写「未发现网络端点」，读的人无从分辨那是「扫过了确实没有」还是「压根看不见」。

    与 analysis_status 正交：那个字段是**工具执行**健康度，样本加固是**样本**属性，不该混。
    本阶段只标注、不封顶 closure、不改退出码——由消费方按主张相关性各取所需。
    """
    from fxapk.core import visibility

    if any(_manifest_analysis_error(row) for row in state.analyzer_status):
        state.meta["manifest_analysis_failed"] = True
    state.meta["visibility"] = visibility.assess({"meta": state.meta})


def _stage_judgment_ledger(state: _PipelineState) -> None:
    """启用持久 JADX 索引时发布查询账本 sidecar，把引用锚写入 report meta（P2-D2）。

    ledger 是附加消费面：模块内部把构造/发布/replay 故障收敛为 ``replay_ok=False``
    的稳定失败锚，不向本 stage 抛出。未启用索引、无输出目录或样本哈希不可得时
    返回 None、不写 meta 键（绝不发空 subject）。
    """
    cache_root = getattr(state.ctx, "jadx_cache_root", None)
    if not isinstance(cache_root, str) or not cache_root:
        return
    out_dir = state.config.out_dir
    if not isinstance(out_dir, str) or not out_dir:
        return

    from fxapk.core.jadx_run_ledger import build_and_publish

    anchor = build_and_publish(
        ctx=state.ctx, meta=state.meta, cache_root=cache_root, out_dir=out_dir
    )
    if anchor is not None:
        state.meta["jadx_judgment_ledger"] = anchor


def _stage_network_attribution(state: _PipelineState) -> None:
    """附加视图：把**已收集的端点事实**组装成基础设施归因图谱 + 角色候选（PR3-PR8）。纯被动、
    不新增网络/富化/文件 I/O、不反哺闭环/线索/退出码；仅写 meta["network_attribution"]。云/ASN/CDN
    归属只是资源事实、非运营者指控。无可归因端点则省略该键。"""
    from fxapk.attribution.assemble import build_network_attribution

    artifact_id = str(state.meta.get("sample_sha256") or "") or f"pkg:{state.ctx.package_name or 'unknown'}"
    blob = build_network_attribution(state.endpoints, artifact_id=artifact_id, phase="analyze")
    if blob is not None:
        state.meta["network_attribution"] = blob


def _stage_control_chain(state: _PipelineState) -> None:
    """附加视图：把 config-chain 各段拼成**单一控制链对象**写 meta["control_chains"]——远程配置对象 →
    加密配方 → 解码 → 后端域名/IP + 五层归因（→ IDC）。纯从报告已有数据（remote_config_artifacts +
    端点 attribution + crypto_recipe）组装，不改 leads / closure / service_operator。无下载解码产物（passive
    /无候选/未授权下载）则省略该键——候选仍在 REMOTE_CONFIG 线索里。在 attribution 之后跑（后端归因已就绪）。
    """
    from fxapk.config.string_graph import bind_config_consumers
    from fxapk.core.jadx_sources import read_snapshot_sources

    artifacts = state.meta.get("remote_config_artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        return
    sources = {}
    source_gaps: list[str] = []
    cache_root = getattr(state.ctx, "jadx_cache_root", None)
    receipt = state.meta.get("jadx_query_sources")
    index_key = state.meta.get("jadx_index_key")
    if cache_root and isinstance(receipt, dict) and isinstance(index_key, str):
        sources, source_gaps = read_snapshot_sources(Path(cache_root), index_key, receipt)
    bindings = bind_config_consumers(artifacts, sources)
    for binding in bindings:
        binding["gaps"] = sorted(set(binding["gaps"]) | set(source_gaps))
    for endpoint in state.endpoints:
        own = [b for b in bindings if b["value"] == endpoint.value]
        if own or "config_consumer_bindings" in endpoint.enrichment:
            endpoint.enrichment["config_consumer_bindings"] = own
    chains = build_control_chains(
        state.meta.get("remote_config_artifacts"),
        state.meta.get("crypto_recipe"),
        state.endpoints,
        extra_gaps=control_chain_extra_gaps(state.meta),
    )
    if chains:
        state.meta["control_chains"] = chains


def _stage_asset_score(state: _PipelineState) -> None:
    """附加视图：给每个后端域名/IP 打加权 ``asset_score`` 并按分降序写 meta["asset_scores"]——解密后几十个
    域名据此排序，让办案人先看最像 App 自有后端的。纯从端点已有事实（证据来源 / runtime 业务路径 / 五层归因
    / infra 公共域判据）派生、不联网、不改 leads / closure。在 attribution 之后跑（IP 公共边缘判据需归因）。"""
    scores = rank_assets(state.endpoints)
    if scores:
        state.meta["asset_scores"] = [
            {"value": s.value, "kind": s.kind, "score": s.score, "reasons": list(s.reasons)}
            for s in scores
        ]


def _stage_config_probe_plan(state: _PipelineState) -> None:
    """附加视图：把配置接口路径 × 靠前的后端域名拼成候选 URL，写 meta["config_probe_plan"]。

    ★补的是 config-chain 断掉的中间一环：api_surface 提得到配置接口**路径**、
    :func:`_stage_remote_config_fetch` 早就能下载解码，但前者没有 host、拼不成能取的 URL。

    ★时序：本阶段在 asset_score 之后（需要"最像自有后端"的排序），而下载阶段在它之前——
    故**本轮只出预案，取不取要下一轮**。这是有意的：主动请求属不可逆的外部动作，让它跨一轮、
    由人看过预案再决定，比在同一轮里自动打出去稳妥。预案里的 URL 绝大多数并不真实存在。

    纯组装、不联网。passive（默认）模式下这份预案只是给人看的清单。
    """
    from fxapk.core.config_probe import build_plan

    plan = build_plan(state.meta)
    if plan is not None:
        state.meta["config_probe_plan"] = plan


def _strip_evidence_source_and_reconcile(
    report: Report,
    predicate: "Callable[[object], bool]",
    *,
    force_reconcile: bool = False,
    include_saved_refs: bool = False,
) -> bool:
    """Remove matching evidences from endpoints/leads and recompute downstream projections."""
    from fxapk.analyzers.classify import _is_classifier_lead, classify_app
    from fxapk.attribution.assemble import build_network_attribution
    from fxapk.core import infra, visibility
    from fxapk.core.admission import PURPOSES, evaluate_usage
    from fxapk.core.config_probe import build_plan
    from fxapk.core.models import DOWNGRADE_REPACK_IDENTITY

    meta = report.meta
    if not isinstance(meta, dict):
        return False

    stripped = False
    is_web = meta.get("platform") == "web"
    affected: set[tuple[str, str]] | None = set() if include_saved_refs else None
    surviving_endpoints = []
    for ep in report.endpoints:
        evidences = list(getattr(ep, "evidences", []) or [])
        if any(predicate(ev) for ev in evidences):
            stripped = True
            if affected is not None and ep.kind in ("domain", "ip"):
                affected.add((ep.kind, infra.match_key(ep.kind, ep.value)))
            kept = [ev for ev in evidences if not predicate(ev)]
            if not kept:
                continue
            ep.evidences = kept
            if isinstance(ep.enrichment, dict) and "tier" in ep.enrichment:
                restored_tier = infra.recompute_endpoint_tier(kept, is_web=is_web)
                if restored_tier is not None:
                    ep.enrichment["tier"] = restored_tier
        surviving_endpoints.append(ep)
    report.endpoints = surviving_endpoints

    recompute_cls = "app_classification" in meta
    dropped_cls = False
    surviving_leads = []
    for lead in report.leads:
        is_cls_lead = _is_classifier_lead(lead)
        refs = list(getattr(lead, "source_refs", []) or [])
        has_ref = any(predicate(ref) for ref in refs)
        if has_ref:
            stripped = True
            if affected is not None and lead.category in (LeadCategory.DOMAIN, LeadCategory.IP):
                kind = lead.category.value.lower()
                affected.add((kind, infra.match_key(kind, lead.value)))
        if is_cls_lead and ((recompute_cls and (stripped or force_reconcile)) or has_ref):
            if has_ref:
                dropped_cls = True
            continue
        if has_ref:
            kept_refs = [ref for ref in refs if not predicate(ref)]
            if not kept_refs and (affected is None or lead.category not in (LeadCategory.DOMAIN, LeadCategory.IP)):
                continue
            lead.source_refs = kept_refs
        surviving_leads.append(lead)
    report.leads = surviving_leads

    if not stripped and not force_reconcile:
        return False

    had_attribution = False
    for ep in report.endpoints:
        admission = ep.enrichment.get("evidence_admission")
        if isinstance(admission, dict):
            refreshed: dict[str, object] = {}
            for purpose in list(admission.keys()):
                if purpose in PURPOSES:
                    refreshed[purpose] = evaluate_usage(ep.evidences, purpose)
            if refreshed:
                ep.enrichment["evidence_admission"] = refreshed
            else:
                ep.enrichment.pop("evidence_admission", None)
        if "attribution" in ep.enrichment or "domain_control" in ep.enrichment:
            had_attribution = True
            try:
                att = build_endpoint_attribution(ep.kind, ep.value, ep.enrichment)
                domain_control = (
                    build_domain_control(ep.value, ep.enrichment) if ep.kind == "domain" else None
                )
            except Exception:  # noqa: BLE001 — 单端点归因刷新失败不得中断身份失配回收
                logger.debug("身份失配后刷新端点归因失败，跳过：%s", ep.value, exc_info=True)
                continue
            if att is not None:
                ep.enrichment["attribution"] = att
            else:
                ep.enrichment.pop("attribution", None)
            if domain_control is not None:
                ep.enrichment["domain_control"] = domain_control
            else:
                ep.enrichment.pop("domain_control", None)
    if had_attribution:
        try:
            all_ips = [
                ipv
                for ep in report.endpoints
                for ipv in ((ep.enrichment.get("attribution") or {}).get("ips") or [])
                if isinstance(ipv, dict)
            ]
            cluster_fronting(all_ips)
        except Exception:  # noqa: BLE001 — 聚类失败不影响已刷新的单端点归因
            logger.debug("身份失配后刷新 fronting-cluster 失败，跳过", exc_info=True)

    plan_meta = meta.get("enrichment_plan")
    if isinstance(plan_meta, dict):
        targets = _enrichment_targets(report.endpoints)
        admission_excluded = sum(
            1
            for endpoint in report.endpoints
            if endpoint.kind in ("domain", "ip")
            and not (
                isinstance(endpoint.enrichment.get("evidence_admission"), dict)
                and isinstance(
                    endpoint.enrichment["evidence_admission"].get("passive_enrichment"),
                    dict,
                )
                and endpoint.enrichment["evidence_admission"]["passive_enrichment"].get("state")
                == "allowed"
            )
        )
        updated_plan = dict(plan_meta)
        updated_plan["candidate_total"] = len(targets)
        updated_plan["candidate_by_kind"] = {
            kind: sum(1 for endpoint in targets if endpoint.kind == kind)
            for kind in ("domain", "ip")
        }
        updated_plan["admission_excluded"] = admission_excluded
        if "static_ip_candidate_total" in updated_plan:
            updated_plan["static_ip_candidate_total"] = sum(
                1
                for endpoint in targets
                if endpoint.kind == "ip" and not _endpoint_runtime_observed(endpoint)
            )
        if "low_tier_static_excluded" in updated_plan:
            updated_plan["low_tier_static_excluded"] = sum(
                1 for endpoint in report.endpoints if _low_tier_static_suppressed(endpoint)
            )
        raw_provider_plan = updated_plan.get("provider_plan")
        if isinstance(raw_provider_plan, dict):
            applies_by_provider = {
                (getattr(enricher, "name", "") or type(enricher).__name__): set(
                    getattr(enricher, "applies_to", []) or []
                )
                for enricher in discover_enrichers()
            }
            raw_limits = updated_plan.get("provider_limits")
            provider_limits = (
                raw_limits if isinstance(raw_limits, dict) else DEFAULT_ANALYZE_PROVIDER_LIMITS
            )
            raw_target_limit = updated_plan.get("target_limit")
            target_limit = (
                raw_target_limit
                if isinstance(raw_target_limit, int) and not isinstance(raw_target_limit, bool)
                else 32
            )
            raw_static_ip_limit = updated_plan.get("static_ip_limit")
            static_ip_limit = (
                raw_static_ip_limit
                if isinstance(raw_static_ip_limit, int) and not isinstance(raw_static_ip_limit, bool)
                else 16
            )
            static_ip_targets = [
                endpoint
                for endpoint in targets
                if endpoint.kind == "ip" and not _endpoint_runtime_observed(endpoint)
            ]
            over_cap = len(targets) > target_limit or len(static_ip_targets) > static_ip_limit
            new_provider_plan: dict[str, dict[str, object]] = {}
            new_estimated: dict[str, int] = {}
            for provider, prev_row in raw_provider_plan.items():
                if not isinstance(prev_row, dict):
                    continue
                if provider in applies_by_provider:
                    applies_to = applies_by_provider[provider]
                    applicable = sum(1 for endpoint in targets if endpoint.kind in applies_to)
                elif not targets:
                    applicable = 0
                else:
                    prev_applicable = prev_row.get("applicable")
                    applicable = (
                        min(prev_applicable, len(targets))
                        if isinstance(prev_applicable, int) and not isinstance(prev_applicable, bool)
                        else len(targets)
                    )
                raw_limit = provider_limits.get(provider)
                limit = (
                    raw_limit
                    if isinstance(raw_limit, int) and not isinstance(raw_limit, bool)
                    else None
                )
                configured = bool(prev_row.get("configured", True))
                mode_allowed = bool(prev_row.get("mode_allowed", True))
                selected = min(applicable, limit) if limit is not None else applicable
                deferred = max(0, applicable - selected)
                disabled = 0
                skipped = 0
                status = "selected" if selected else "not_applicable"
                reason: str | None = None
                if not configured:
                    selected = 0
                    deferred = 0
                    disabled = applicable
                    status = "disabled"
                    reason = "credential_not_configured"
                elif not mode_allowed:
                    selected = 0
                    deferred = 0
                    skipped = applicable
                    status = "skipped"
                    reason = "active_mode_blocked"
                elif over_cap:
                    selected = 0
                    deferred = applicable
                    status = "deferred"
                    reason = "target_cap"
                elif deferred:
                    status = "partially_selected"
                    reason = "provider_budget_exhausted"
                new_provider_plan[provider] = {
                    "applicable": applicable,
                    "selected": selected,
                    "deferred": deferred,
                    "disabled": disabled,
                    "skipped": skipped,
                    "configured": configured,
                    "mode_allowed": mode_allowed,
                    "status": status,
                    **({"reason": reason} if reason else {}),
                }
                new_estimated[provider] = selected
            updated_plan["provider_plan"] = new_provider_plan
            updated_plan["estimated_provider_invocations"] = new_estimated
        meta["enrichment_plan"] = updated_plan

    exec_meta = meta.get("enrichment_execution")
    if isinstance(exec_meta, dict) and "skipped_by_reason" in exec_meta:
        skipped_by_reason, provider_deferred = _enrichment_reason_counts(report.endpoints)
        updated_exec = dict(exec_meta)
        updated_exec["skipped_by_reason"] = skipped_by_reason
        if "provider_deferred" in updated_exec:
            updated_exec["provider_deferred"] = provider_deferred
        meta["enrichment_execution"] = updated_exec

    report.leads = rebuild_after_evidence_removal(report.endpoints, meta, report.leads, affected)
    all_quarantined: list[str] = []
    seen_quarantined: set[str] = set()
    for lead in report.leads:
        if (
            isinstance(lead.downgrades, dict)
            and DOWNGRADE_REPACK_IDENTITY in lead.downgrades
            and lead.value not in seen_quarantined
        ):
            seen_quarantined.add(lead.value)
            all_quarantined.append(lead.value)
    if all_quarantined:
        meta["repack_quarantine"] = {
            "reason": _VERDICT_REPACK_SUSPECTED,
            "count": len(all_quarantined),
            "values": all_quarantined,
        }
    elif "repack_quarantine" in meta:
        meta.pop("repack_quarantine", None)

    if recompute_cls or dropped_cls:
        classify_app(report)

    if "overseas_targets" in meta:
        if enrichment_was_online(meta):
            meta["overseas_targets"] = _build_overseas_targets(report.endpoints)
        else:
            meta.pop("overseas_targets", None)

    if "control_chains" in meta:
        artifacts = meta.get("remote_config_artifacts")
        if isinstance(artifacts, list) and artifacts:
            chains = build_control_chains(
                artifacts,
                meta.get("crypto_recipe"),
                report.endpoints,
                extra_gaps=control_chain_extra_gaps(meta),
            )
            if chains:
                meta["control_chains"] = chains
            else:
                meta.pop("control_chains", None)
        else:
            meta.pop("control_chains", None)

    if "asset_scores" in meta:
        scores = rank_assets(report.endpoints)
        if scores:
            meta["asset_scores"] = [
                {"value": s.value, "kind": s.kind, "score": s.score, "reasons": list(s.reasons)}
                for s in scores
            ]
        else:
            meta.pop("asset_scores", None)

    if "config_probe_plan" in meta:
        plan = build_plan(meta)
        if plan is not None:
            meta["config_probe_plan"] = plan
        else:
            meta.pop("config_probe_plan", None)

    if "network_attribution" in meta:
        artifact_id = (
            str(meta.get("sample_sha256") or "") or f"pkg:{report.package_name or 'unknown'}"
        )
        blob = build_network_attribution(report.endpoints, artifact_id=artifact_id, phase="analyze")
        if blob is not None:
            meta["network_attribution"] = blob
        else:
            meta.pop("network_attribution", None)

    coverage = meta.get("visibility")
    if isinstance(coverage, dict):
        meta["visibility"] = visibility.reassess_derived(coverage, meta)
    return True


def reconcile_hermes_identity_mismatch(report: Report) -> None:
    """Recompute or drop Hermes-dependent projections after post-analysis APK identity mismatch."""
    from fxapk.core import visibility
    from fxapk.core.hermes_analysis import _base_metadata as _hermes_base_metadata

    meta = report.meta
    if not isinstance(meta, dict):
        return

    def _is_hermes_ref(ref: object) -> bool:
        src = getattr(ref, "source", None)
        return isinstance(src, str) and src.strip().casefold() == "derived-hermes"

    hermes_meta = meta.get("hermes_analysis")
    raw_vis = meta.get("visibility")
    raw_supp = raw_vis.get("supplemental") if isinstance(raw_vis, dict) else None
    raw_dp_trace = meta.get("decode_provenance")
    had_hermes_trace = (
        isinstance(hermes_meta, dict)
        or any(
            _is_hermes_ref(ev)
            for ep in report.endpoints
            for ev in (getattr(ep, "evidences", []) or [])
        )
        or any(
            _is_hermes_ref(ref)
            for lead in report.leads
            for ref in (getattr(lead, "source_refs", []) or [])
        )
        or any(
            isinstance(row, dict) and row.get("name") == "hermes"
            for row in report.analyzer_status
        )
        or (
            isinstance(raw_dp_trace, list)
            and any(
                isinstance(item, dict) and item.get("framework") == "hermes"
                for item in raw_dp_trace
            )
        )
        or (isinstance(raw_supp, dict) and "hermes" in raw_supp)
    )
    if had_hermes_trace and (
        not isinstance(hermes_meta, dict)
        or hermes_meta.get("status") != "failed"
        or hermes_meta.get("reason") != "sample_sha256_mismatch"
    ):
        meta["hermes_analysis"] = _hermes_base_metadata(
            status="failed",
            reason="sample_sha256_mismatch",
            coverage_gaps=["sample_sha256_mismatch"],
        )

    for row in report.analyzer_status:
        if isinstance(row, dict) and row.get("name") == "hermes":
            row["status"] = "error"
            row["reason"] = "sample_sha256_mismatch"

    _strip_evidence_source_and_reconcile(report, _is_hermes_ref, force_reconcile=True)

    raw_dp = meta.get("decode_provenance")
    if isinstance(raw_dp, list):
        kept_dp = [
            item
            for item in raw_dp
            if isinstance(item, dict) and item.get("framework") != "hermes"
        ]
        if kept_dp:
            meta["decode_provenance"] = kept_dp
        else:
            meta.pop("decode_provenance", None)

    coverage = meta.get("visibility")
    if isinstance(coverage, dict) and isinstance(meta.get("hermes_analysis"), dict):
        meta["visibility"] = visibility.with_hermes_coverage(
            coverage, meta["hermes_analysis"]
        )


def _assemble_report(state: _PipelineState) -> Report:
    """据累积态组装 Report（字段一一对应）。"""
    return Report(
        package_name=state.ctx.package_name,
        meta=state.meta,
        leads=state.leads,
        endpoints=state.endpoints,
        findings=state.findings,
        analyzer_status=state.analyzer_status,
        enricher_status=state.enricher_status,
        analysis_status=state.analysis_status,
        completeness=state.completeness,
        critical_failures=state.critical_failures,
        skipped_analyzers=state.skipped_analyzers,
    )


def _run_stage(state: _PipelineState, name: str, fn: "Callable[[_PipelineState], None]") -> None:
    """跑一个 pipeline 阶段并捕获异常：把 ``{name, status, error?}`` 记入 ``state.stage_status``，
    **绝不让单阶段故障中断整条流水线**（把模块「单点故障不中断流水线」的铁律从分析器/富化器粒度
    延伸到阶段粒度：一个阶段崩了，其余阶段照跑、仍产出部分报告，而非整个分析炸掉丢全部产出）。

    执行委托 ``state.stage_hub``（见 :mod:`fxapk.core.hub`）。计时只记 log、**不入报告**（timing
    非确定，入报告会破坏串行==并行逐字节一致的不变量）。阶段内 ``KeyboardInterrupt`` 视为取消：
    不发布条目、原样上抛。
    """
    state.stage_hub.run(state, name, fn)


# 阶段声明：名字与 run() 中 _run_stage 的字面序列一一对应；writes_meta 为该阶段获准写入的顶层
# meta 键（须已登记：分析器声明、本模块或被委托模块的 META_WRITE_KEYS）。被委托模块仍在阶段内
# 延迟导入（导入失败记为该阶段 error，不打断整条流水线），所以它们的键在这里按字面声明，
# 与模块声明逐项一致由 tests/contracts/test_stage_specs.py 锁定。
_FLUTTER_META_KEYS = frozenset({"flutter_analysis"})
_HERMES_META_KEYS = frozenset({"decode_provenance", "hermes_analysis"})
_WEB_SUPPLEMENT_META_KEYS = frozenset({
    "_web_supplement_raws", "sideload_assessment", "web_observation_plan", "web_supplement",
    "web_supplement_runtime",
})
# additive=True 的附加/纯视图阶段：故障只记入 stage_status 供审计，**不反哺 analysis_status /
# --strict 退出码**。network_attribution 是纯被动附加视图（见 _stage_network_attribution docstring 与
# 设计 spec Boundaries：PR9 不 create/mutate 任何 Lead/advice/exit code），其组装故障不该污染 --strict
# 门禁——与 closure.py 里 close 阶段同一视图已自带 guard、不下沉 case closure 的既定语义对齐。
# 故障仍完整记录于 meta.stage_status（保留 error 审计痕迹），仅切断降级传导。
#: analyze 阶段：分析器声明的键（经聚合门合并），加上本阶段自己派生的 4 个 pipeline 键。
_ANALYZER_META_KEYS: frozenset[str] = frozenset(
    key for key, contract in META_KEY_REGISTRY.items() if PIPELINE_OWNER not in contract.owners
)
_ANALYZE_META_KEYS = _ANALYZER_META_KEYS | {
    "analyzer_receipts", MISSING_ANALYZERS_KEY, "dex_strings_truncated_by", "file_read_visibility",
}
_CREDIBILITY_META_KEYS = frozenset({
    "analysis_environment", "dependency_versions", "ruleset_digest", "tool_version", "tool_version_provenance",
})
STAGES = StageRegistry(
    (
        StageSpec("analyze", writes_meta=_ANALYZE_META_KEYS),
        StageSpec("degradation_flags", writes_meta=frozenset({
            "apk_validation_ok", "apk_validation_warning", "container_entry_time", "dex_decode_visibility",
            "dex_parse_failed", "extra_dex_visibility", "main_dex_visibility", "parser_execution", "web_capture_visibility",
        })),
        StageSpec("flutter", writes_meta=_FLUTTER_META_KEYS),
        StageSpec("hermes", writes_meta=_HERMES_META_KEYS),
        StageSpec("upload_config", writes_meta=frozenset({
            "upload_config", "upload_config_oversize_skipped", "upload_config_skip_reason",
        })),
        StageSpec(
            "web_supplement",
            writes_meta=_WEB_SUPPLEMENT_META_KEYS,
            required_outputs=frozenset({"web_observation_plan"}),
        ),
        StageSpec("remote_config_fetch", writes_meta=frozenset({
            "remote_config_archived", "remote_config_artifacts", "remote_config_fetch_capped",
            "remote_config_fetch_skipped", "remote_config_fetch_skipped_passive_mode", "remote_config_fetched",
        })),
        StageSpec(
            "enrich",
            writes_meta=frozenset({
                "active_enrichers_enabled", "active_enrichers_skipped_passive_mode", "enriched_target_count",
                "enrichment_execution", "enrichment_plan", "enrichment_skipped_offline",
            }),
            required_outputs=frozenset({"enrichment_execution", "enrichment_plan"}),
        ),
        StageSpec("attribution"),
        StageSpec("build_leads", writes_meta=frozenset({"repack_quarantine"})),
        StageSpec("overseas_targets", writes_meta=frozenset({"overseas_targets"})),
        StageSpec("credibility", writes_meta=_CREDIBILITY_META_KEYS, required_outputs=_CREDIBILITY_META_KEYS),
        StageSpec("network_attribution", additive=True, writes_meta=frozenset({"network_attribution"})),
        StageSpec("control_chain", additive=True, writes_meta=frozenset({"control_chains"})),
        StageSpec("asset_score", additive=True, writes_meta=frozenset({"asset_scores"})),
        StageSpec("config_probe_plan", writes_meta=frozenset({"config_probe_plan"})),
        StageSpec(
            "visibility",
            writes_meta=frozenset({"manifest_analysis_failed", "visibility"}),
            required_outputs=frozenset({"visibility"}),
        ),
        StageSpec("judgment_ledger", additive=True, writes_meta=frozenset({"jadx_judgment_ledger"})),
    ),
    registered_meta_keys=(
        frozenset(META_KEY_REGISTRY) | META_WRITE_KEYS | _FLUTTER_META_KEYS | _HERMES_META_KEYS
        | _WEB_SUPPLEMENT_META_KEYS
    ),
)


def _apply_stage_failures(state: _PipelineState) -> None:
    """阶段级故障反馈 ``analysis_status`` / ``completeness``，让 --strict / 完整度也能反映阶段崩溃
    （而非只看分析器）：``analyze`` 阶段崩 → failed **且 completeness 归零**（analyze 崩时
    analyzer_status 为空、_analysis_health 会按"无可跑→1.0"算出误导性的满完整度，须校正）；其它阶段崩
    → 至少 partial（分析器已跑完，completeness 仍如实反映分析器层，partial 表征后续阶段故障）。
    ★附加/纯视图阶段（``StageSpec.additive``，如 network_attribution）例外：其故障只记 stage_status、
    不参与降级判定，避免纯被动视图的组装故障污染 analysis_status / --strict 退出码。不上调已判 failed 的结果。"""
    errored = [
        s["name"]
        for s in state.stage_status
        if s.get("status") == "error" and not STAGES.is_additive(s["name"])
    ]
    if not errored:
        return
    if "analyze" in errored:
        state.analysis_status = ANALYSIS_STATUS_FAILED
        state.completeness = 0.0  # analyze 崩 → 无分析器完成，完整度归零（校正 eligible=0 的假 1.0）
    elif state.analysis_status == ANALYSIS_STATUS_COMPLETE:
        state.analysis_status = ANALYSIS_STATUS_PARTIAL


def run(ctx: "AnalysisContext", config: AnalysisConfig) -> Report:
    """执行完整流水线，返回 Report。

    结构为一串按序执行的 stage（见各 ``_stage_*``），共享 ``_PipelineState`` 累积态，每个核心阶段
    经 ``_run_stage`` 执行——**阶段级故障被捕获记入 stage_status、不中断后续**，并反馈 analysis_status。
    各阶段业务逻辑与历史内联实现逐字一致（结构重构），仅新增阶段边界的状态捕获与韧性。
    """
    # ★在**任何**阶段跑之前取时刻：这是"这份报告什么时候做的"，不是"记录这行代码时是几点"。
    #   放到末尾的 credibility 阶段去取，记下的就成了分析结束时间，差着整段分析时长。
    started_at = _now_local_iso()
    _canonicalize_ctx_config(ctx, config)
    state = _init_pipeline_state(ctx, config)
    state.meta["analysis_started_at"] = started_at
    _run_stage(state, "analyze", _stage_run_analyzers)              # 分析器执行 + 聚合 + 端点去重
    _run_stage(state, "degradation_flags", _stage_degradation_flags)  # 降级标志入 meta
    from fxapk.core.flutter_analysis import run_flutter_stage
    from fxapk.core.hermes_analysis import run_hermes_stage

    _run_stage(state, "flutter", run_flutter_stage)                # serial offline optional AOT analysis
    _run_stage(state, "hermes", run_hermes_stage)                  # serial offline isolated HBC analysis
    _run_stage(state, "upload_config", _stage_upload_config)       # file-bound candidates only
    state.endpoints = _dedup_endpoints(state.endpoints)
    _run_stage(state, "web_supplement", _stage_web_supplement)      # 自动网页补采；失败不中断主分析
    _run_stage(state, "remote_config_fetch", _stage_remote_config_fetch)  # 授权档：下载+解码远程配置，回灌端点
    _run_stage(state, "enrich", _stage_enrich)                     # 联网富化（两遍，主动/被动硬隔离）
    _run_stage(state, "attribution", _stage_attribution)           # 五层不塌缩基础设施归因（per-IP）
    _run_stage(state, "build_leads", _stage_build_leads)           # 端点 → Lead + advice 兜底
    _run_stage(state, "overseas_targets", _stage_overseas_targets)  # 境外目标结构化段
    _run_stage(state, "credibility", _stage_credibility)           # 完整度 / 工具版本 / 规则摘要
    _run_stage(state, "network_attribution", _stage_network_attribution)  # 附加：基础设施归因图谱 + 角色候选（被动）
    _run_stage(state, "control_chain", _stage_control_chain)        # 附加：config-chain 控制链对象（组装现有数据）
    _run_stage(state, "asset_score", _stage_asset_score)            # 附加：后端域名/IP 第一方资产加权排序
    _run_stage(state, "config_probe_plan", _stage_config_probe_plan)  # 附加：配置接口 × 后端域名 → 候选 URL 预案
    # ★可见性求值放在**所有事实收集完之后**：它要读遍各阶段写下的信号（含 config_probe_plan，
    #   补法建议要据此告诉人"授权后重跑可取回配置"）。曾排在 config_probe_plan 之前，于是
    #   求值时那份预案还不存在——预案生成了 16 条候选、补法建议却是空的。
    _run_stage(state, "visibility", _stage_visibility)             # 证据可见性 → 哪些「未发现」不可下
    _run_stage(state, "judgment_ledger", _stage_judgment_ledger)   # JADX 查询账本 sidecar；内部 fail-open
    _apply_stage_failures(state)          # 阶段级故障反馈 analysis_status
    state.meta["stage_status"] = state.stage_status
    report = _assemble_report(state)
    # App 类型聚合分类（在所有分析器跑完 + build_endpoint_leads 之后调用一次）：聚合现成
    # meta/leads/endpoints/findings 信号加权定类，并据类型**追加**针对性调证 Lead（只追加、不改已有
    # Lead）。已自带 try/except 兜底、属组装后增强，不纳入核心阶段状态。
    classify_app(report)
    if report.meta.get("jadx_judgment_ledger"):
        from fxapk.core.method_links import attach_index

        attach_index(report, getattr(state.ctx, "jadx_cache_root", None))
    return report


# ---------------------------------------------------------------------------
# 分析器执行：android 多核走进程池并行（绕 GIL），否则/失败串行。结果按发现顺序聚合。
# ---------------------------------------------------------------------------

#: 逃生开关：设 FXAPK_NO_PARALLEL 强制串行（排障 / 兼容）。


def _dedup_leads(leads: list[Lead]) -> list[Lead]:
    """按 (category, 归一化 value) 全局去重合并 Lead（不同分析器可能各产一条同值线索）。

    合并规则（保首条 + note 留痕）：
    - source_refs：证据并集（重复不是伪造，是多来源佐证）。
    - advice：首条为空则用后来者填空；两边都有且不同**不擅自合并成第三种档位**，把冲突
      写进 notes 留痕——既不伪造，也不静默丢。
    - 归一化：DOMAIN/IP 走 :func:`infra.match_key`（IP 剥 :port/proto、域名小写），与
      Lead↔Endpoint 配对同一把钥匙；其余类别只 strip、**不 casefold**（中文人名 / PAYMENT
      字面区分大小写有语义）。

    analyzer 注册顺序稳定 → survivor 稳定 → 输出可复现。
    """
    return _preserve_leads(leads)


def _dedup_endpoints(endpoints: list[Endpoint]) -> list[Endpoint]:
    """按 value 去重合并端点（不同分析器可能产出同一 value 的 Endpoint）。

    合并规则：
    - evidences：按 (source, location, snippet, scope, observed_at) 去重后并集（保持首次出现顺序）。
    - is_cleartext / is_private / is_suspicious：取并集（任一为 True 即 True）。
    - enrichment：浅合并（后者补充先者缺的键，已有键不覆盖）。
    - kind：以首次出现为准（同一 value 一般同 kind）。

    保持端点首次出现的相对顺序，便于报告稳定。
    """
    return _preserve_endpoints(endpoints)

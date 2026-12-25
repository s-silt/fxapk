"""fxapk.dynamic.merge — 把 capture 抓到的运行时端点并回主 Report。

目标：让 ``capture.run`` 抓到的运行时端点（真·C2 / 资金回调 / 配置拉取地址）从游离
的 ``runtime_report.json`` 进入主 ``Report.endpoints`` 与线索清单，并重渲
``report.html`` / ``report.json``，使其与静态端点享受同一套去重 / infra 分级 / 报告渲染，
而不是孤立躺在动态产物里被下游忽略。

放置说明：本模块归 ``dynamic`` 而非 ``report``——它依赖 pipeline 的端点去重与 infra
分级，属"动态补全编排"而非纯渲染；``report/`` 保持纯渲染职责。cli ``analyze --dynamic``
在 capture status==done 后调 :func:`merge_and_rerender`。

设计铁律（与 dynamic.__init__ / capture / pipeline 一致）：
- 纯逻辑、结构化返回（dict），**绝不把异常抛给调用方**（内部 try/except + logging）。
- 不静默吞错：每个 except 必 logging（warning / exception）。
- GUI-ready：耗时 / 分阶段函数接受可选 ``on_progress`` 回调上报进度（None 时 no-op）；
  本模块内**禁** print / typer.* / sys.exit / input。
- exe-ready：重渲时惰性 import ``fxapk.report.{json,html}``，容缺（缺失/异常不致命）。
- 全量 type hints；复用 pipeline 的 ``_dedup_endpoints`` / ``build_endpoint_leads`` /
  ``_apply_default_advice`` 保证与静态侧零行为偏移（由本模块测试锁定）。
"""

from __future__ import annotations

import errno
import json as json
import logging
import math
import os
import re
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Any, NamedTuple
from uuid import uuid4

from fxapk.dynamic.capture_provenance import (
    capture_scope, scoped_evidence, scoped_event_refs, retain_observations, project_observations, validate_ledger, append_capture_ref, sync_endpoint_refs,
)
from fxapk.dynamic.event_origin import RuntimePayload, bind_event as bind_event, bind_evidence, index_events, preserve_origin
from fxapk.dynamic.runtime_input import RuntimeReadFailure, input_receipt, read_runtime_input as read_runtime_input
from fxapk.core.observations import evidence_identity
from fxapk.core import infra, pipeline
from fxapk.core.textutil import host_from_url as host_from_url
from fxapk.core.coverage_lattice import INPUT_GAP_RANK, STEP_GAP_RANK, StageReceipt
from fxapk.core.coverage_lattice import join as coverage_join
from fxapk.core.models import (
    FINDING_KIND_OBSERVATION,
    Confidence,
    Endpoint,
    Evidence,
    OBSERVED_CONTACT_SOURCES,
    EvidenceScope,
    Finding,
    Lead,
    LeadCategory,
    Report,
    Severity,
    seal_base_advice,
)
from fxapk.dynamic._merge_decrypt import _parse_envelope as _parse_envelope
from fxapk.dynamic._merge_envelopes import (
    _load_runtime_messages as _load_runtime_messages,
    _decrypt_with_candidates as _decrypt_with_candidates,
    _load_events_field as _load_events_field,
    _load_crypto_events as _load_crypto_events,
    _merge_recipe_meta as _merge_recipe_meta,
    _endpoints_from_plaintext as _endpoints_from_plaintext,
)
from fxapk.dynamic._merge_dead_drop import (
    _DEAD_DROP_SECONDARY_NOTE as _DEAD_DROP_SECONDARY_NOTE,
    _DEAD_DROP_COMMAND_NOTE as _DEAD_DROP_COMMAND_NOTE,
    _DEAD_DROP_TIMING_NOTE as _DEAD_DROP_TIMING_NOTE,
    _new_domains_in_response as _new_domains_in_response,
    _unique_secondaries as _unique_secondaries,
    _mark_secondary_c2_leads as _mark_secondary_c2_leads,
    _note_command_domains as _note_command_domains,
    _prioritize_secondary_c2 as _prioritize_secondary_c2,
    _WALK_JSON_STRINGS_MAX_DEPTH as _WALK_JSON_STRINGS_MAX_DEPTH,
    _walk_json_strings as _walk_json_strings,
    _host_of_url as _host_of_url,
)
from fxapk.dynamic._merge_databases import (
    _VICTIM_DATA_COMPLIANCE_NOTE as _VICTIM_DATA_COMPLIANCE_NOTE,
    _VICTIM_DATA_TIMING_NOTE as _VICTIM_DATA_TIMING_NOTE,
    _VICTIM_DATA_MANUAL_PLAYBOOK as _VICTIM_DATA_MANUAL_PLAYBOOK,
    _FALLBACK_CARVE_TABLES as _FALLBACK_CARVE_TABLES,
    _FALLBACK_CARVE_COLUMNS as _FALLBACK_CARVE_COLUMNS,
    _DB_SYSTEM_TABLES as _DB_SYSTEM_TABLES,
    _DB_MAX_TABLES as _DB_MAX_TABLES,
    _DB_MAX_ROWS as _DB_MAX_ROWS,
    _DB_MAX_VALUES_PER_COL as _DB_MAX_VALUES_PER_COL,
    _DB_VALUE_MAX as _DB_VALUE_MAX,
    _DB_PHONE_RE as _DB_PHONE_RE,
    _is_carve_table as _is_carve_table,
    _is_carve_column as _is_carve_column,
    _mask_db_value as _mask_db_value,
    _path_log_tag as _path_log_tag,
    _sha256_of_file as _sha256_of_file,
    _trusted_plain_db_path as _trusted_plain_db_path,
    _carve_plain_db as _carve_plain_db,
    _sql_quote_ident as _sql_quote_ident,
    _carve_table as _carve_table,
    _add_victim_data_leads as _add_victim_data_leads,
    _db_where_to_request as _db_where_to_request,
    _PRIMARY_USER_DB_PATH_RE as _PRIMARY_USER_DB_PATH_RE,
    _PREFIXED_LOCAL_DB_RE as _PREFIXED_LOCAL_DB_RE,
    _is_plain_sqlite_event as _is_plain_sqlite_event,
    _add_db_plain_unpulled_lead as _add_db_plain_unpulled_lead,
    _add_db_degraded_lead as _add_db_degraded_lead,
)
from fxapk.dynamic._merge_ebpf import (
    _correlate_ebpf_with_pcap as _correlate_ebpf_with_pcap,
    _carry_ebpf_sticky as _carry_ebpf_sticky,
)

META_WRITE_OWNER = "dynamic.merge"
META_WRITE_CATEGORIES = {
    'capture_capabilities': 'coverage',
    'capture_quality': 'coverage',
    'capture_signals': 'signal',
    'comm_sessions': 'signal',
    'repack_quarantine': 'signal',
    'runtime_antidetect': 'signal',
    'runtime_brand_hints': 'signal',
    'runtime_clipboard': 'signal',
    'runtime_clipboard_address_count': 'record',
    'runtime_credential_count': 'record',
    'runtime_credentials': 'signal',
    'runtime_crypto_event_count': 'record',
    'runtime_crypto_recipe': 'signal',
    'runtime_database_count': 'record',
    'runtime_databases': 'signal',
    'runtime_db_digests': 'record',
    'runtime_dead_drop': 'signal',
    'runtime_dead_drop_relations': 'signal',
    'runtime_decrypt_stats': 'record',
    'runtime_decrypted': 'signal',
    'runtime_ebpf_ingest': 'coverage',
    'runtime_endpoint_count': 'record',
    'runtime_jsbridge': 'signal',
    'runtime_merged': 'signal',
    'runtime_websocket_frames': 'record',
    # 各并回子步骤的结局：ok（跑完了，可能没结果）/ error（崩了）。★没有它，
    # 「样本没有凭据」与「凭据解析器崩了」都是 runtime_credential_count=0，无从分辨。
    'runtime_merge_steps': 'coverage',
    'runtime_report_input': 'coverage',
    'runtime_remote_control': 'signal',
    'runtime_remote_control_targets': 'signal',
    'runtime_remote_control_unknown_packages': 'signal',
    'runtime_sensitive_apis': 'signal',
    'runtime_traced': 'coverage',
    'runtime_variant': 'signal',
    'device_clock_skew_ms': 'record',
    'ui_observations': 'record',
}
META_WRITE_KEYS = frozenset(META_WRITE_CATEGORIES)
# 待定：数据库清单可能只是动态留档，也可能应驱动受害数据取证；先按信号报警。
META_CATEGORY_PENDING = frozenset({'runtime_databases'})

logger = logging.getLogger(__name__)

# 运行时端点 / 证据的来源标记（与 capture._collect_flow_endpoints / models.Evidence 约定一致）。
_RUNTIME_SOURCE = "runtime"
# C5b：运行时解密出的明文端点来源标记（与抓包原始端点 "runtime" 区分，便于报告标注来源）。
_RUNTIME_DECRYPTED_SOURCE = "runtime-decrypted"
# 合成 / 非 runtime* 来源的兜底标记。仍是 runtime*（``startswith("runtime")`` → is_runtime_seen /
# 报告"标运行时"语义不变），但**刻意不叫 "runtime"**：它不在 attribution 的 observed-contact allowlist
# （``assemble._OBSERVED_CONTACT_SOURCES == {"runtime", "runtime-pcap"}``）里。语义边界——它只证明"该值出现在
# runtime 报告里"，不证明"运行时真观测到连去该 peer IP"。故手编 / 回灌的 runtime_report.json（只有
# ``enrichment.runtime`` 标志、无真实 observed-contact 证据）不能凭空过 network_attribution 的运行时行为角色
# （domestic_relay / origin / edge / cloaking——本只需两只布尔就过 cloaking 档）。真 capture 产物本就带
# 正确的 ``source="runtime"``（capture.py 的 _collect_flow_endpoints），不经此兜底、不受影响、无回归。
_RUNTIME_DERIVED_SOURCE = "runtime-derived"

# 重渲支持的报告格式（默认全产出，覆盖 analyze 首次写出的静态报告）。
_DEFAULT_FORMATS = ["html", "json"]


def _emit(on_progress: Callable[[str], None] | None, msg: str) -> None:
    """向可选进度回调上报一条消息（None 时 no-op）。

    回调异常一律吞掉 + logging，防止 GUI 端的回调实现炸穿动态内核。
    """
    if on_progress is None:
        return
    try:
        on_progress(msg)
    except Exception:  # noqa: BLE001 - GUI 回调异常不得影响合并逻辑
        logger.exception("on_progress 回调异常（已忽略）：%s", msg)


# ---------------------------------------------------------------------------
# runtime_report.json 进程内单次解析缓存（去 IO：一次 merge 内同一路径只读+解析一次）
# ---------------------------------------------------------------------------
#
# 历史坑：一次 merge_and_rerender 里 decrypt/traces/credentials/... 各消费者各自
# read_text + json.loads 同一 runtime_report.json，同文件在一次 merge 内被读/解析约
# 11 次。此处以「per-call 缓存」去重：merge_and_rerender 进入时用 _runtime_payload_cache()
# 开一个作用域缓存，各 _load_* 走 _read_runtime_payload 共享同一次解析结果；作用域退出即清空，
# 缓存绝不跨调用泄漏（文件在两次 merge 间可能变），单独调用 loader 时无缓存、行为与旧版一致。

# 「文件缺失 / 读或解析失败」的缓存占位——把负结果也缓存，免得每个消费者都重试一遍读盘。
# 线程本地：每个线程独立的作用域缓存栈顶（None 表示当前无活动作用域，不缓存）。
_runtime_cache_state = threading.local()


@contextmanager
def _runtime_payload_cache() -> Iterator[None]:
    """开一个 per-call 的 runtime_report.json 解析缓存作用域（退出即清空、可安全嵌套）。"""
    prev = getattr(_runtime_cache_state, "cache", None)
    if prev is not None:
        yield
        return
    _runtime_cache_state.cache = {}
    try:
        yield
    finally:
        _runtime_cache_state.cache = prev


def _read_runtime_payload(runtime_report_path: str) -> Any:
    """有界解析 runtime_report.json，返回来源绑定 dict 或结构化读取失败。

    - 文件缺失、超限或解析失败不等于成功但没有观测。
    - 有活动缓存作用域（:func:`_runtime_payload_cache`）时，同一路径只真正读+解析一次，
      后续消费者复用结果（含负结果）。无作用域时每次都真读（行为与旧版一致）。
    """
    cache = getattr(_runtime_cache_state, "cache", None)
    key = str(Path(runtime_report_path))
    if cache is not None and key in cache:
        return cache[key]

    result = read_runtime_input(Path(runtime_report_path))
    if isinstance(result, RuntimeReadFailure):
        logger.warning("[merge] 运行时输入未接受：%s", result.reason)

    if cache is not None:
        cache[key] = result
    return result


def import_runtime_diagnostics_only(report: object, runtime_report_path: str) -> None:
    """把失败轮里已经落盘的诊断并进主报告。不读取端点，也不改闭环。"""
    from fxapk.core.models import Report as ReportModel

    if not isinstance(report, ReportModel):
        return
    try:
        payload = _read_runtime_payload(runtime_report_path)
        if not isinstance(payload, Mapping):
            return
        observations = payload.get("process_observations")
        if not isinstance(observations, list):
            return
        from fxapk.core.runtime_diagnostics import merge_process_observations

        merge_process_observations(
            report, _stamp_process_observations(runtime_report_path, observations),
        )
    except Exception:
        logger.exception("[merge] 失败轮诊断并入失败：%s", runtime_report_path)


def _stamp_process_observations(
    runtime_report_path: str, observations: list[object],
) -> list[object]:
    payload = _read_runtime_payload(runtime_report_path)
    observation_sha = payload.sha256 if isinstance(payload, RuntimePayload) else ""
    try:
        observation_path = str(Path(runtime_report_path).resolve())
    except OSError:
        observation_path = ""
    stamped_observations: list[object] = []
    for raw_observation in observations:
        if isinstance(raw_observation, Mapping):
            stamped = dict(raw_observation)
            if observation_sha:
                stamped["source_report_sha256"] = observation_sha
            if observation_path:
                stamped["source_report_path"] = observation_path
            stamped_observations.append(stamped)
        else:
            stamped_observations.append(raw_observation)
    return stamped_observations


def merge_capture_quality(
    report: Report,
    runtime_report_path: str,
    *,
    strict_unmodified_closure: bool = False,
) -> dict[str, object]:
    """Copy normalized capture-quality evidence into the main report metadata."""
    payload = _read_runtime_payload(runtime_report_path)
    if not isinstance(payload, Mapping):
        return {}
    raw_signals = payload.get("capture_signals")
    if not isinstance(raw_signals, Mapping):
        return {}

    from fxapk.core.closure import evaluate_capture_quality

    signals = dict(raw_signals)
    # ★P0-c：把「本轮运行的 APK 身份是否可确认」带进质量门。auto 在合并前已把 capture_apk_identity
    #   写进 report.meta；身份为 unknown（装原包失败、设备上可能是此前旁路轮遗留的重打包版）时，
    #   这一轮流量未必出自本次样本，不得据以判 complete。**只标注不门控是无效的**——机器消费方只读
    #   quality，HTML 告警约束不了它们。
    identity = report.meta.get("capture_apk_identity")
    if isinstance(identity, Mapping):
        signals["capture_apk_identity_which"] = str(identity.get("which") or "original")
    quality = evaluate_capture_quality(
        signals,
        **({"strict_unmodified_closure": True} if strict_unmodified_closure else {}),
    )
    signals["quality"] = quality
    report.meta["capture_signals"] = signals
    report.meta["capture_quality"] = quality
    return quality


def merge_capture_capabilities(report: Report, runtime_report_path: str) -> dict[str, object]:
    """把 ``runtime_report.json`` 的 ``capture_capabilities``（A1-3 抓包能力计划快照）拷进
    ``report.meta['capture_capabilities']``。

    让"floor 底座就绪没有 / 明文最强可达层 / 为何没明文（缺哪些增强）"成为机器可读的报告字段
    （与只反映抓包**结果**的 ``capture_signals`` 互补：能力计划是抓包**起手**的能力快照）。
    缺失 / 结构异常 / 空 → 不写、返回 ``{}``（不抛）。
    """
    payload = _read_runtime_payload(runtime_report_path)
    if not isinstance(payload, Mapping):
        return {}
    caps = payload.get("capture_capabilities")
    if not isinstance(caps, Mapping) or not caps:
        return {}
    caps_dict = dict(caps)
    report.meta["capture_capabilities"] = caps_dict
    return caps_dict


def merge_runtime_variant(report: Report, runtime_report_path: str) -> str:
    """把 ``runtime_report.json`` 顶层 ``runtime_variant`` 拷进 ``report.meta['runtime_variant']``。

    ``original-runtime``＝本轮未注入行为修改 shim（观测即样本自发行为）；``modified-runtime``＝注入了
    反检测/root 隐藏/Build 伪造 shim，观测**被我方诱导**——报告级标注，供人工与下游据此分档。
    缺失 / 非字符串 / 空 → 不写、返回 ``""``（不抛）。
    """
    payload = _read_runtime_payload(runtime_report_path)
    if not isinstance(payload, Mapping):
        return ""
    variant = payload.get("runtime_variant")
    if not isinstance(variant, str) or not variant:
        return ""
    report.meta["runtime_variant"] = variant
    return variant


def merge_device_clock_skew(report: Report, runtime_report_path: str) -> int | None:
    """把 ``runtime_report.json`` 的 ``device_clock_skew_ms``（设备减宿主机，整数毫秒）拷进报告 meta。

    只作时间对齐注记，不参与任何闭环门控。本轮缺失或不是整数 → 清掉旧值、返回 None：
    上一轮的偏移不能套到本轮的观测上。
    """
    payload = _read_runtime_payload(runtime_report_path)
    skew = payload.get("device_clock_skew_ms") if isinstance(payload, Mapping) else None
    if type(skew) is not int:
        report.meta.pop("device_clock_skew_ms", None)
        return None
    report.meta["device_clock_skew_ms"] = skew
    return skew


def load_runtime_endpoints(runtime_report_path: str) -> list[Endpoint]:
    """从 capture 写出的 ``runtime_report.json`` 重建运行时端点列表。

    capture 仍只返回 DynamicResult 五字段契约（不带 Endpoint 对象），cli 在 capture
    status==done 后调本函数把 ``runtime_report.json`` 的 ``endpoints`` 数组还原为
    ``list[Endpoint]``，再交 :func:`merge_runtime_endpoints` 并入——这样无需改动
    capture 的 DynamicResult 契约即可拿到运行时端点。

    Args:
        runtime_report_path: capture 产出的 runtime_report.json 路径。

    Returns:
        重建出的运行时 Endpoint 列表；文件缺失 / JSON 解析失败 / 结构异常 → ``[]``
        （记 logging，绝不抛）。每个 Endpoint 的 evidences 钉成 runtime* 来源：原 runtime* 子来源
        （runtime / runtime-pcap / runtime-tls-decrypted 等）原样保留，非 runtime* 与合成的钉
        ``runtime-derived``（非 observed-contact，见 :func:`_evidences_from_jsonable`）。
    """
    path = Path(runtime_report_path)
    payload = _read_runtime_payload(runtime_report_path)
    if isinstance(payload, RuntimeReadFailure):
        return []

    raw_endpoints = payload.get("endpoints") if isinstance(payload, dict) else None
    if not isinstance(raw_endpoints, list):
        logger.warning("[merge] runtime 报告无 endpoints 数组或类型异常：%s", path)
        return []

    endpoints: list[Endpoint] = []
    for item in raw_endpoints:
        ep = _endpoint_from_jsonable(item)
        if ep is not None:
            endpoints.append(ep)
    logger.info("[merge] 从 runtime 报告重建运行时端点 %d 个：%s", len(endpoints), path)
    return endpoints


def _endpoint_from_jsonable(item: Any) -> Endpoint | None:
    """把单条序列化端点（dict）还原成 Endpoint；结构异常 → None（不抛）。"""
    if not isinstance(item, dict):
        logger.warning("[merge] 跳过非 dict 的端点条目：%r", type(item).__name__)
        return None
    try:
        value = item.get("value")
        kind = item.get("kind")
        if not isinstance(value, str) or not value:
            logger.warning("[merge] 端点缺少有效 value，跳过")
            return None
        if not isinstance(kind, str) or not kind:
            kind = "url"

        evidences = _evidences_from_jsonable(item.get("evidences"), value)
        enrichment = item.get("enrichment")
        return Endpoint(
            value=value,
            kind=kind,
            evidences=evidences,
            is_cleartext=bool(item.get("is_cleartext", False)),
            is_private=bool(item.get("is_private", False)),
            is_suspicious=bool(item.get("is_suspicious", False)),
            enrichment=dict(enrichment) if isinstance(enrichment, dict) else {},
        )
    except Exception:  # noqa: BLE001 - 单条端点还原失败不应中断整体
        logger.exception("[merge] 还原端点失败，跳过")
        return None


def _evidences_from_jsonable(raw: Any, value: str) -> list[Evidence]:
    """还原 evidences 列表，钉成 runtime* 来源；缺失则合成一条最小 ``runtime-derived`` 证据。

    保留原 JSON 里真实的 runtime* 子来源（runtime / runtime-pcap / runtime-tshark /
    runtime-tls-decrypted / runtime-decrypted）——capture 各语义来源不能被抹平。非 runtime* 的
    （手编 / 写串）与"无 evidences 时合成的"一律钉成 ``runtime-derived`` 而非最强的 ``runtime``：
    仍是 runtime*（下游 is_runtime_seen / 报告"标运行时"不变），但**不是** observed-contact
    （不在 ``assemble._OBSERVED_CONTACT_SOURCES``），故不凭空授予"运行时真接触该 peer IP"的信任，
    守住 network_attribution 运行时行为角色的信任边界（见 ``_RUNTIME_DERIVED_SOURCE``）。
    """
    from fxapk.core.report_io import _evidence_from_dict

    evidences: list[Evidence] = []
    if isinstance(raw, list):
        for ev in raw:
            if not isinstance(ev, Mapping):
                continue
            evidence_data = dict(ev)
            observed_at = evidence_data.get("observed_at")
            sanitized_observed_at: float | None = None
            if isinstance(observed_at, (int, float)) and not isinstance(observed_at, bool):
                candidate_observed_at = float(observed_at)
                if math.isfinite(candidate_observed_at):
                    sanitized_observed_at = candidate_observed_at
            evidence_data["observed_at"] = sanitized_observed_at
            evidence = _evidence_from_dict(evidence_data)
            raw_source = evidence_data.get("source")
            evidence.source = (
                raw_source
                if isinstance(raw_source, str) and raw_source.startswith("runtime")
                else _RUNTIME_DERIVED_SOURCE
            )
            evidences.append(scoped_evidence(**asdict(evidence)))
    if not evidences:
        evidences.append(
            scoped_evidence(
                source=_RUNTIME_DERIVED_SOURCE,
                location="runtime_report.json",
                snippet=value,
                scope=EvidenceScope.LEGACY_UNSPECIFIED,
            )
        )
    return evidences


def _force_runtime_source(endpoints: list[Endpoint]) -> None:
    """就地确保运行时端点的每条 evidence source 为 runtime*（合并语义靠 source 区分来源）。

    任何 ``runtime*`` 子来源（runtime / runtime-pcap / runtime-decrypted / runtime-tshark /
    runtime-tls-decrypted）放行——都属运行时来源，保留更精确的标记便于报告区分"密文抓到 / 明文 HTTP /
    TLS 解密还原"；仅非 runtime* 的（哪怕原 JSON 写串了）才钉成 ``runtime-derived`` 而非最强的 ``runtime``：
    仍 runtime*（is_runtime_seen 不变），但不是 observed-contact（见 ``_RUNTIME_DERIVED_SOURCE``），
    绝不因"写串成 dex → 钉回 runtime"而凭空授予运行时接触信任。
    """
    for ep in endpoints:
        for ev in ep.evidences:
            if not ev.source.startswith("runtime"):
                ev.source = _RUNTIME_DERIVED_SOURCE


def merge_runtime_endpoints(report: Report, endpoints: list[Endpoint]) -> dict[str, int]:
    """把运行时端点去重并入 ``report.endpoints``，对新引入的 domain/ip 生成线索。

    就地修改 ``report``（不重渲——重渲交 :func:`merge_and_rerender`）。合并语义完全复用
    pipeline 的 ``_dedup_endpoints``，与静态侧一致：

    1. 运行时 evidence 钉成 runtime* 来源（``_force_runtime_source``）：真 runtime* 子来源
       原样保留，非 runtime* 的钉成 ``runtime-derived``（非 observed-contact，见
       :func:`_evidences_from_jsonable`）——不再一律钉最强的 ``"runtime"``。
    2. ``_dedup_endpoints(report.endpoints + endpoints)`` 去重合并：evidences 按
       (source, location, snippet) 去重并集、is_cleartext/is_private/is_suspicious 取 OR、
       enrichment 浅合并、kind 首现为准、保持首现顺序；写回 report.endpoints。运行时端点
       value 已被静态端点覆盖时，runtime evidence 并进同一 Endpoint（一端点同时带 dex+runtime）。
    3. 对"仅由运行时引入、静态未覆盖"的 domain/ip 端点调 ``build_endpoint_leads``，advice 由
       ``infra.classify_domain`` 分级（未命中 KNOWN_INFRA 的疑似 App 自有服务 → 建议调证）；
       按已有 leads 的 {(category.value, value)} 去重后 append。
    4. ``_apply_default_advice`` 兜底新 leads 的空 advice。
    5. meta 打标 runtime_merged / runtime_endpoint_count。

    Args:
        report: 主报告（静态产出），就地被修改。
        endpoints: 运行时端点（通常来自 :func:`load_runtime_endpoints`）。

    Returns:
        统计 dict ``{"merged", "new_leads", "total_endpoints"}``。内部 try/except，
        异常时返回零统计 + logging，绝不抛。
    """
    stats = {"merged": 0, "new_leads": 0, "total_endpoints": len(report.endpoints)}
    try:
        runtime_count = len(endpoints)
        _force_runtime_source(endpoints)

        # 合并前快照：用于判定哪些 value 是"仅运行时引入"（静态未覆盖）。
        static_values = {ep.value for ep in report.endpoints}

        retain_observations(report, endpoints)
        before = len(report.endpoints)
        merged_endpoints = pipeline._dedup_endpoints(report.endpoints + endpoints)
        report.endpoints = merged_endpoints
        project_observations(report)
        stats["total_endpoints"] = len(merged_endpoints)
        # "并入"计数：合并后净增的端点数（运行时端点中静态未覆盖、且彼此去重后的新 value）。
        stats["merged"] = max(0, len(merged_endpoints) - before)

        # 仅对"运行时引入且静态未覆盖"的 domain/ip 生成线索，避免与静态线索重复。
        runtime_only = [
            ep for ep in merged_endpoints if ep.value not in static_values
        ]
        new_leads = _build_runtime_leads(report, runtime_only)
        sync_endpoint_refs(report, endpoints)
        stats["new_leads"] = new_leads

        report.meta["runtime_merged"] = True
        report.meta["runtime_endpoint_count"] = runtime_count
        logger.info(
            "[merge] 运行时端点并入完成：merged=%d new_leads=%d total=%d",
            stats["merged"],
            stats["new_leads"],
            stats["total_endpoints"],
        )
    except ValueError as exc:
        if exc.args and exc.args[0] == "runtime_observation_budget_exceeded":
            logger.error("[merge] 运行时观测超出预算，端点合并未继续")
            raise
        logger.exception("[merge] 运行时端点并入异常")
    except Exception:  # noqa: BLE001 - 合并失败不得抛给调用方（不破坏已产出静态报告）
        logger.exception("[merge] 运行时端点并入异常")
    return stats


def _build_runtime_leads(report: Report, runtime_only: list[Endpoint]) -> int:
    """对仅运行时引入的端点生成 DOMAIN/IP 线索并去重 append 进 report.leads，返回新增数。"""
    # 已有 leads 的去重键集合：(category.value, value)。
    existing_keys: set[tuple[str, str]] = {
        (lead.category.value, lead.value) for lead in report.leads
    }
    # ★兄弟池按**全样本**算，不是只按本次新增的运行时端点算：低段位裸 IP 的托管佐证豁免
    #   靠"样本内有没有同形态编号序列"压住版本号，只看增量的话，静态侧已成簇的 1.3.1.1/  # leak-scan: allow 判据说明所举的版本号形态例子，非网络地址
    #   1.3.1.6 拦不住新回灌的 1.4.1.14——它会被判成孤值升进调证出口，理由还写着  # leak-scan: allow 判据说明所举的版本号形态例子，非网络地址
    #   "样本内无同形态编号序列"，与样本事实相反。report.endpoints 此时已是合并后的全量。
    sibling_pool = {
        infra._strip_port_suffix(ep.value)
        for ep in report.endpoints
        if ep.kind == "ip" and infra.is_low_octet_ipv4(ep.value)
    }
    candidate_leads = pipeline.build_endpoint_leads(
        runtime_only, online=report.meta.get("online", True), sibling_pool=sibling_pool
    )
    new_leads: list = []
    for lead in candidate_leads:
        key = (lead.category.value, lead.value)
        if key in existing_keys:
            continue
        existing_keys.add(key)
        new_leads.append(lead)

    # 兜底新 leads 的空 advice（DOMAIN/IP 的 advice 已由 build_endpoint_leads 按 infra 分级）。
    pipeline._apply_default_advice(new_leads)
    # ★与静态主路径同一个接缝：判据链跑完、抑制动手之前，把 advice 封存为 base_advice。
    #   已在 build_endpoint_leads / pcap 直建里显式填过 base 的不受影响（seal 见到非空就跳过）。
    seal_base_advice(new_leads)
    # 与静态主路径同样做重打包隔离：正版重打包件在运行时连的也是**正版厂商的后端**，
    # 若只在静态侧隔离，`capture --into` 新引入的厂商域名仍会以「建议调证」进调证出口。
    _quarantine_leads(report, new_leads)
    report.leads.extend(new_leads)
    return len(new_leads)


def _quarantine_leads(report: Report, leads: list) -> None:
    """对一批 Lead 跑重打包隔离，并把结果并进 ``meta.repack_quarantine`` 审计块。

    审计块的 ``values`` 是闭环兜底门放行的**唯一凭据**（见 ``closure.targets``），所以每一条
    被隔离的值都必须记进去，不能只记个数。
    """
    quarantined = pipeline.apply_repack_quarantine(leads, report.meta, endpoints=report.endpoints)
    if not quarantined:
        return
    blob = report.meta.setdefault(
        "repack_quarantine",
        {"reason": pipeline._VERDICT_REPACK_SUSPECTED, "count": 0, "values": []},
    )
    if not isinstance(blob, dict):
        return
    merged_values = list(dict.fromkeys([*(blob.get("values") or []), *quarantined]))
    blob["values"] = merged_values
    blob["count"] = len(merged_values)


def _quarantine_new_leads(report: Report) -> None:
    """对 report.leads 里**当前全部**网络 Lead 跑一次隔离（幂等）。

    供 dead-drop 那条路径用：它在隔离跑完之后才补建 Lead，只隔离"新增的那批"够不着——
    补建发生在别的函数里、没有增量列表可传。``apply_repack_quarantine`` 只动 advice 仍为
    「建议调证」的条目，重复调用不叠加注记（见 ``test_quarantine_is_idempotent``）。
    """
    _quarantine_leads(report, list(report.leads))


# ---------------------------------------------------------------------------
# C5b：用静态配方解密运行时信封报文 → 明文端点并入主报告
# ---------------------------------------------------------------------------

# 明文 JSON 里抽端点的正则：http(s) URL 与 /api 风格相对路径。
_PLAINTEXT_URL_RE = re.compile(r"""https?://[^\s"'`<>()\[\]{}\\^|,;]+""", re.IGNORECASE)
_PLAINTEXT_PATH_RE = re.compile(
    r"""(?<![\w.])(/(?:api|app|v\d+|gateway|service|interface|open|mobile|client|user|auth|register|login|pay|order|account|member|sys|admin|h5|wap|webconfig|config)
        (?:/[A-Za-z0-9_\-.~%]+)*)""",
    re.VERBOSE | re.IGNORECASE,
)


def _recipe_candidates(appcrypto: Any, static_meta: Any, live_meta: dict[str, Any] | None) -> list[Any]:
    """候选配方（按优先级）：实测合并配方优先、纯静态配方兜底；都没有 → []。"""
    candidates = []
    merged_recipe = appcrypto.CryptoRecipe.from_meta(_merge_recipe_meta(static_meta, live_meta))
    if merged_recipe is not None:
        candidates.append(merged_recipe)
    if live_meta:
        # 静态配方独立兜底：实测配方无效（合并后解析失败）时仍保留可用的静态配方。
        static_recipe = appcrypto.CryptoRecipe.from_meta(static_meta)
        if static_recipe is not None:
            candidates.append(static_recipe)
    return candidates


def decrypt_runtime_messages(report: Report, runtime_report_path: str, *,
                             recipe_events: list[dict[str, Any]] | None = None) -> dict[str, int]:
    """用 ``report.meta["crypto_recipe"]`` 对 runtime_report.json 的信封报文解密，
    把明文里的端点（register/login/webConfig/产品/入金/客服等）并入 ``report``。

    流程（见 §3.4 spec）：
      1. 从 report.meta 取配方；无配方 → 跳过（零统计），保留密文，不崩。
      2. 读 runtime_report.json 的 messages。
      3. 每条 message 的请求/响应体若命中信封（含 data 与 timestamp）→ decrypt_envelope。
      4. 明文是合法 JSON → 抽 URL/路径/webName 关联域名 → Endpoint(source=runtime-decrypted)
         → 走 merge_runtime_endpoints 并入（去重/分级/产线索）。
      5. 解密失败/配方不全/padding 错 → warning + 保留原密文，不并入、不崩。
      6. 统计写 report.meta["runtime_decrypted"]。

    Returns:
        ``{"decrypted", "failed", "plaintext_endpoints"}``。内部 try/except，绝不抛。
    """
    stats = {"decrypted": 0, "failed": 0, "plaintext_endpoints": 0, "live_recipe": 0}
    try:
        from fxapk.core import appcrypto
        from fxapk.dynamic import cryptohook

        # P0：运行时密钥 hook 抓到的活体事件 → 反推「实测配方」，与静态配方浅合并（实测优先）。
        # 实测拿到权威 key（静态可能逆错/逆不到），iv 仅在实测恒定时覆盖、否则交静态推导。
        events = _load_crypto_events(runtime_report_path)
        if recipe_events is not None:
            events = events + recipe_events[:12000]
        live_meta = cryptohook.recipe_from_events(events) if events else None
        if live_meta:
            report.meta["runtime_crypto_recipe"] = dict(live_meta)
            report.meta["runtime_crypto_event_count"] = len(events)
            stats["live_recipe"] = 1
            logger.info("[merge] 采用运行时实测配方（活体 key）解密：%s", _recipe_brief(live_meta))
        # 冒充对象（webName/品牌/行业词）从活体明文抽出，写进 meta 供报告呈现。
        # ★独立 try：品牌线索抽取是锦上添花，任何异常（如畸形/超深明文）绝不能
        #   拖垮后面的信封解密主流程。
        try:
            brand_hints = cryptohook.brand_hints_from_events(events) if events else []
            if brand_hints:
                retained = _retain_brand_hints(report, brand_hints)
                logger.info("[merge] 运行时明文捕获冒充对象线索：%s", "、".join(retained[:5]))
                # 同一份 brand_hints 既留档进 meta、也走 Finding 出口——只写 meta 时
                # 读报告的人看不到它（见 _add_brand_hint_finding 的说明）。
                brand_index = index_events(events, lambda event: cryptohook.brand_hints_from_events([event]))
                _add_brand_hint_finding(report, brand_hints, display=retained, event_index=brand_index)
        except Exception:
            logger.exception("[merge] 运行时品牌线索抽取失败（跳过，不影响信封解密）")

        # 候选配方（按优先级）：实测合并配方优先、纯静态配方兜底。逐信封依次尝试、首个解出即用。
        # 关键：「实测优先但绝不回归静态」——实测拿到二进制 key 覆盖、却与静态 iv 推导口径不兼容
        # （如静态 md5(key+ts) 对 hex key 失效）时，仍能用纯静态配方解出原本能解的信封。
        # 也顺带消解 iv 伪恒定风险：实测 fixed iv 解错其它信封时自动回退静态 md5 推导。
        candidates = _recipe_candidates(appcrypto, report.meta.get("crypto_recipe"), live_meta)
        if not candidates:
            logger.info("[merge] 无静态/运行时 crypto 配方，跳过运行时信封解密")
            return stats

        messages = _load_runtime_messages(runtime_report_path)
        if not messages:
            logger.info("[merge] runtime 报告无 messages，无信封可解密")
            return stats

        plaintext_endpoints: list[Endpoint] = []
        for msg in messages:
            url = str(msg.get("url", "")) if isinstance(msg, dict) else ""
            for body_key in ("response_body", "request_body"):
                body = msg.get(body_key) if isinstance(msg, dict) else None
                env = _parse_envelope(body)
                if env is None:
                    continue
                plain = _decrypt_with_candidates(
                    appcrypto, env["data"], candidates, env["timestamp"]
                )
                if plain is None:
                    stats["failed"] += 1
                    logger.warning(
                        "[merge] 信封解密失败（配方不全/padding 错/缺 crypto），保留密文：%s", url or body_key
                    )
                    continue
                stats["decrypted"] += 1
                eps = _endpoints_from_plaintext(plain, url)
                for endpoint in eps:
                    for evidence in endpoint.evidences:
                        bind_evidence(evidence, msg)
                        evidence.provenance["derivation"] = "runtime_envelope_decryption"
                plaintext_endpoints.extend(eps)

        stats["plaintext_endpoints"] = len(plaintext_endpoints)
        if plaintext_endpoints:
            merge_runtime_endpoints(report, plaintext_endpoints)

        report.meta["runtime_decrypted"] = stats["decrypted"] > 0 or report.meta.get("runtime_decrypted") is True
        report.meta["runtime_decrypt_stats"] = dict(stats)
        logger.info(
            "[merge] 运行时信封解密完成：decrypted=%d failed=%d plaintext_endpoints=%d",
            stats["decrypted"],
            stats["failed"],
            stats["plaintext_endpoints"],
        )
    except Exception:  # noqa: BLE001 - 解密失败不得抛给调用方（不破坏已产出报告）
        logger.exception("[merge] 运行时信封解密异常")
    return stats










def merge_runtime_sessions(report: Report, runtime_report_path: str) -> dict[str, int]:
    """把运行时报文按 flow 时间戳重建为**通信会话时序**，写 ``report.meta['comm_sessions']``。

    每条会话条目 = ``{ts, flow_id, url, host, kind, has_request_body, has_response_body}``，按 ts
    升序（无 ts 排末尾、稳定）。还原 App↔服务器交互时间线，作通信会话物证供办案串起请求/响应
    序列。纯派生（不新增 Lead），绝不抛。
    """
    try:
        messages = _load_runtime_messages(runtime_report_path)
        if not messages:
            return {"sessions": 0}
        sessions: list[dict[str, Any]] = []
        for m in messages:
            if not isinstance(m, dict):
                continue
            url = str(m.get("url") or "")
            ts = m.get("ts")
            sessions.append(
                {
                    "ts": ts if isinstance(ts, (int, float)) else None,
                    "flow_id": str(m.get("flow_id") or ""),
                    "url": url,
                    "host": host_from_url(url),
                    "kind": str(m.get("kind") or "envelope"),
                    "has_request_body": bool(m.get("request_body")),
                    "has_response_body": bool(m.get("response_body")),
                }
            )
        sessions.sort(key=lambda s: (s["ts"] is None, s["ts"] or 0.0))
        report.meta["comm_sessions"] = sessions
        logger.info("[merge] 重建通信会话时序 %d 条", len(sessions))
        return {"sessions": len(sessions)}
    except Exception:
        logger.exception("[merge] 重建通信会话时序异常（已忽略）")
        return {"sessions": 0}


def merge_runtime_traces(report: Report, runtime_report_path: str) -> dict[str, int]:
    """把 P1 运行时追踪（JS-bridge 暴露面/调用、敏感 API 实调）并回主报告。

    - JS-bridge：运行时实际暴露/调用的桥接接口 → Lead(CONFIG_KEY, "JSBridge:<iface>",
      source=runtime → is_runtime_seen=True)，去重并入；写 report.meta["runtime_jsbridge"]。
    - 敏感 API：运行时实测调用的 ``<类>.<方法>`` → 给匹配的静态 sensitive_api Finding 追加
      runtime Evidence（把"静态存在"升级为"活体确认"）；写 report.meta["runtime_sensitive_apis"]。

    Returns:
        ``{"jsbridge_leads", "api_confirmed"}``。内部 try/except，绝不抛。
    """
    stats = {"jsbridge_leads": 0, "api_confirmed": 0, "antidetect_probes": 0}
    try:
        from fxapk.dynamic import cryptohook

        jb_events = _load_events_field(runtime_report_path, "jsbridge_events")
        api_events = _load_events_field(runtime_report_path, "sensitive_api_events")

        jb_hints = cryptohook.jsbridge_hints_from_events(jb_events)
        if jb_hints:
            report.meta["runtime_jsbridge"] = jb_hints
            jb_index = index_events(jb_events, lambda event: cryptohook.jsbridge_hints_from_events([event]))
            stats["jsbridge_leads"] = _add_runtime_jsbridge_leads(report, jb_hints, jb_index)

        api_hints = cryptohook.sensitive_api_hints_from_events(api_events)
        if api_hints:
            report.meta["runtime_sensitive_apis"] = api_hints
            api_index = index_events(api_events, lambda event: (
                hint.rsplit(".", 1)[-1] for hint in cryptohook.sensitive_api_hints_from_events([event])
            ))
            stats["api_confirmed"] = _confirm_sensitive_api_findings(report, api_hints, api_index)

        # P3：样本自我检测（root/模拟器/frida）→ 反取证/反分析行为 Finding + meta。
        ad_events = _load_events_field(runtime_report_path, "antidetect_events")
        ad_kinds = cryptohook.antidetect_kinds_from_events(ad_events)
        if ad_kinds:
            report.meta["runtime_antidetect"] = ad_kinds
            _add_anti_analysis_finding(report, ad_kinds, ad_events)
            stats["antidetect_probes"] = sum(ad_kinds.values())

        if jb_hints or api_hints or ad_kinds:
            report.meta["runtime_traced"] = True
            logger.info(
                "[merge] 运行时追踪并回：jsbridge_leads=%d api_confirmed=%d antidetect=%s",
                stats["jsbridge_leads"],
                stats["api_confirmed"],
                ad_kinds,
            )
    except Exception:  # noqa: BLE001 - 追踪并回失败不得抛给调用方
        logger.exception("[merge] 运行时追踪并回异常")
    return stats


# ---------------------------------------------------------------------------
# 第二波：运行时登录态/明文凭据 → RUNTIME_CREDENTIAL Lead + 明文 host 走 infra
# ---------------------------------------------------------------------------

# Lead.notes / 日志的合规提示（横切硬要求：含高敏个人信息，按办案合规留存处置）。
_CREDENTIAL_COMPLIANCE_NOTE = (
    "运行时实测捕获，含受害人/高敏个人信息（登录态/凭据/账号），已脱敏截断；"
    "按办案合规要求留存处置，不得外泄全文。"
)


def merge_runtime_credentials(report: Report, runtime_report_path: str) -> dict[str, int]:
    """把 P2 运行时凭据（OkHttp 加密前明文 token/手机号、SharedPrefs 落地凭据）并回主报告。

    流程：
      1. 读 runtime_report.json 的 ``credential_events``（缺/旧版报告无该字段 → 跳过，零统计）。
      2. 每条事件经 ``cryptohook.normalize_credential_event`` 再脱敏兜底，产 RUNTIME_CREDENTIAL
         Lead（去重；where_to_request 指向凭 token/手机号向平台/运营商调证；notes 带合规提示）。
      3. OkHttp 事件的明文真实 host：复用 ``_endpoints_from_plaintext`` 从 url 抽 domain/url 端点，
         走 ``merge_runtime_endpoints``（去重 + infra 分级）——务必走 infra，别把 CDN 当 C2。
      4. meta 打标 runtime_credentials。

    Returns:
        ``{"credential_leads", "credential_endpoints"}``。内部 try/except，绝不抛。
    """
    stats = {"credential_leads": 0, "credential_endpoints": 0}
    try:
        from fxapk.dynamic import cryptohook

        raw_events = _load_events_field(runtime_report_path, "credential_events")
        if not raw_events:
            return stats

        # 规范化兜底（capture 侧已规范化，这里再过一遍确保脱敏/形态闸口径统一、向后兼容旧报告）。
        events: list[dict[str, Any]] = []
        for raw in raw_events:
            ev = cryptohook.normalize_credential_event(raw)
            if ev is not None:
                events.append(preserve_origin(raw, ev))
        if not events:
            return stats

        ws_frames = [ev for ev in events if ev.get("source") == cryptohook.WEBSOCKET_CREDENTIAL_SOURCE]
        events = [ev for ev in events if ev.get("source") != cryptohook.WEBSOCKET_CREDENTIAL_SOURCE]
        if ws_frames:
            ws_stats = _merge_websocket_frames(report, ws_frames)
            stats.update(ws_stats)
            report.meta["runtime_websocket_frames"] = {"frames": len(ws_frames), **ws_stats}
        if not events:
            return stats

        stats["credential_leads"] = _add_runtime_credential_leads(report, events)

        # OkHttp 明文真实 host → 端点并入（走 infra 分级，CDN 自动判无需调证）。
        host_endpoints = _credential_host_endpoints(events)
        if host_endpoints:
            merge_runtime_endpoints(report, host_endpoints)
            stats["credential_endpoints"] = len(host_endpoints)

        report.meta["runtime_credentials"] = True
        report.meta["runtime_credential_count"] = len(events)
        logger.info(
            "[merge] 运行时凭据并回：credential_leads=%d credential_endpoints=%d（%s）",
            stats["credential_leads"],
            stats["credential_endpoints"],
            "含高敏个人信息，按办案合规留存处置",
        )
    except Exception:  # noqa: BLE001 - 凭据并回失败不得抛给调用方（不破坏已产出报告）
        logger.exception("[merge] 运行时凭据并回异常")
    return stats


#: 入站 WebSocket 帧 JSON 里的收款账户键（银行卡 / 支付宝 / 收款账号等）。键名命中才取值，不按值形态猜。
_WS_ACCOUNT_KEYS = frozenset({
    "bankcard", "bankcardno", "bankcardnumber", "cardno", "cardnumber", "bankaccount", "bankaccountno",
    "alipay", "alipayaccount", "payeeaccount", "receiveaccount", "receiveraccount", "collectionaccount",
    "收款账号", "收款账户", "收款卡号", "银行卡", "银行卡号", "卡号",
})
_WS_DIRECTION_LABEL = {"in": "入站（服务端下发）", "out": "出站（客户端发送）"}


def _websocket_accounts(body: str) -> list[tuple[str, str]]:
    """入站帧 JSON 里按键名取收款账户值（4–64 字符、非脱敏占位）；非 JSON 不取。"""
    try:
        parsed = json.loads(body)
    except (ValueError, TypeError, RecursionError):
        return []
    pairs, _truncated = _walk_json_strings(parsed)
    return [(k, v.strip()) for k, v in pairs
            if re.sub(r"[_\-\s]", "", k).casefold() in _WS_ACCOUNT_KEYS
            and 4 <= len(v.strip()) <= 64 and "[REDACTED]" not in v and "****" not in v
            and not re.match(r"(?:sub_mch_id|mch_id|alipay_pid)(?:=|$)", v.strip(), re.I)]


def _merge_websocket_frames(report: Report, frames: list[dict[str, Any]]) -> dict[str, int]:
    """WebSocket 帧 → 帧内 URL / 域名端点（走 infra 分级）、链上地址与（入站帧）收款账户 PAYMENT 线索。

    链上地址经 ``chainaddr`` 校验和过滤；全小写 / 全大写 EVM 地址无法校验，降 MEDIUM 并标注。
    """
    from fxapk.core import chainaddr

    found: dict[str, Endpoint] = {}
    for ev in frames:
        url = str(ev.get("url", ""))
        for ep in (*_endpoints_from_plaintext(url, url), *_endpoints_from_plaintext(str(ev.get("body", "")), url)):
            for evidence in ep.evidences:
                bind_evidence(evidence, ev)
                evidence.provenance["derivation"] = "runtime_websocket_frame"
            if ep.value not in found:
                found[ep.value] = ep
            else:
                found[ep.value].evidences.extend(e for e in ep.evidences if e not in found[ep.value].evidences)
    if found:
        merge_runtime_endpoints(report, list(found.values()))
    existing = {(lead.category.value, lead.value) for lead in report.leads}
    chains: set[str] = set()
    for ev in frames:
        body = str(ev.get("body", ""))
        for addr in chainaddr.find_addresses(body):
            chains.add(addr.value)
            evidence = scoped_evidence(source=_RUNTIME_SOURCE, location=str(ev.get("url", "")) or "runtime",
                                       snippet=addr.value, runtime_event=ev)
            if (LeadCategory.PAYMENT.value, addr.value) in existing:
                append_capture_ref(report, LeadCategory.PAYMENT, addr.value, evidence)
                continue
            existing.add((LeadCategory.PAYMENT.value, addr.value))
            report.leads.append(Lead(
                category=LeadCategory.PAYMENT,
                value=addr.value,
                subject=f"{addr.chain} 链上地址（WebSocket {_WS_DIRECTION_LABEL.get(str(ev.get('direction')), '方向未知')}帧）",
                where_to_request="链上回溯交易对手；对接触该地址的交易所调取 KYC 与出入金记录。",
                confidence=Confidence.HIGH if addr.checksum_verified else Confidence.MEDIUM,
                advice="建议调证",
                source_refs=[evidence],
                notes=("运行时 WebSocket 帧里出现的链上地址，长连接传输、静态不可见。"
                       + ("" if addr.checksum_verified else "全小写/全大写未通过大小写校验，低可信、需人工复核。")
                       + "区分收款地址与链 RPC / 官方合约 / SDK 内置地址需人工核实。"),
            ))
    payees: set[str] = set()
    for ev in frames:
        if ev.get("direction") != "in":
            continue
        for key, value in _websocket_accounts(str(ev.get("body", ""))):
            payees.add(value)
            evidence = scoped_evidence(source=_RUNTIME_SOURCE, location=str(ev.get("url", "")) or "runtime",
                                       snippet=f"{key}=[REDACTED]", runtime_event=ev)
            if (LeadCategory.PAYMENT.value, value) in existing:
                append_capture_ref(report, LeadCategory.PAYMENT, value, evidence)
                continue
            existing.add((LeadCategory.PAYMENT.value, value))
            report.leads.append(Lead(
                category=LeadCategory.PAYMENT,
                value=value,
                subject="收款账户（WebSocket 入站帧下发）",
                where_to_request="凭账户向开户行 / 支付机构调取实名、绑定手机号与交易流水。",
                confidence=Confidence.MEDIUM,
                advice="建议调证",
                source_refs=[evidence],
                notes=f"服务端经长连接下发的字段 {key}；按键名识别，账户类型与真伪需人工核实。",
            ))
    return {"websocket_endpoints": len(found), "websocket_chain_addresses": len(chains), "websocket_accounts": len(payees)}


def _add_runtime_credential_leads(report: Report, events: list[dict[str, Any]]) -> int:
    """把规范化凭据事件产成 RUNTIME_CREDENTIAL Lead，去重 append 进 report.leads，返回新增数。"""
    existing = {(lead.category.value, lead.value) for lead in report.leads}
    added = 0
    for ev in events:
        value, snippet, where = _credential_lead_fields(ev)
        if not value:
            continue
        key = (LeadCategory.RUNTIME_CREDENTIAL.value, value)
        if key in existing:
            append_capture_ref(report, LeadCategory.RUNTIME_CREDENTIAL, value,
                               scoped_evidence(source=_RUNTIME_SOURCE, location="runtime", snippet=snippet[:200], runtime_event=ev))
            continue
        existing.add(key)
        report.leads.append(
            Lead(
                category=LeadCategory.RUNTIME_CREDENTIAL,
                value=value,
                where_to_request=where,
                confidence=Confidence.HIGH,
                advice="建议调证",
                source_refs=[
                    scoped_evidence(source=_RUNTIME_SOURCE, location="runtime", snippet=snippet[:200], runtime_event=ev)
                ],
                notes=_CREDENTIAL_COMPLIANCE_NOTE,
            )
        )
        added += 1
    return added


def _credential_lead_fields(ev: dict[str, Any]) -> tuple[str, str, str]:
    """从规范化凭据事件产 (lead_value, evidence_snippet, where_to_request)。

    HTTP 请求（okhttp 明文 / tls-decrypted 解密还原）：value=登录/请求的真实 host + 路径；
      snippet=脱敏 token/body 摘要；where=凭 token 以受害人身份向平台调登录 IP/设备。
    sharedprefs：value=``凭据键名=脱敏值``；where=凭手机号向运营商调号主实名 / 凭 token 向平台调登录态。
    """
    source = str(ev.get("source", ""))
    # HTTP 请求凭据源（url/headers schema）：okhttp 明文 + tls-decrypted 解密还原
    # （权威定义见 cryptohook._HTTP_CREDENTIAL_SOURCES；此处内联避免函数内跨模块导入）。
    if source in ("okhttp", "tls-decrypted"):
        url = str(ev.get("url", ""))
        host = _host_of_url(url) or url
        headers = ev.get("headers") if isinstance(ev.get("headers"), dict) else {}
        auth = ""
        for k, v in headers.items():  # type: ignore[union-attr]
            if str(k).strip().lower() in ("authorization", "token", "cookie"):
                auth = f"{k}={v}"
                break
        label = "TLS解密登录态" if source == "tls-decrypted" else "OkHttp登录态"
        value = f"{label}:{host}"
        body = str(ev.get("body", ""))
        snippet = f"{ev.get('method', '')} {url} | {auth} | body={body[:80]}".strip(" |")
        where = (
            "凭抓到的 token/登录凭据以受害人身份向该平台后台调取登录 IP/设备指纹/操作日志；"
            "凭明文手机号向运营商调取号主实名。"
        )
        return value, snippet, where

    # sharedprefs
    name = str(ev.get("name", ""))
    val = str(ev.get("value", ""))
    file_ = str(ev.get("file", ""))
    value = f"SharedPrefs:{name}={val}"
    snippet = f"{file_} {name}={val}"
    low = name.lower()
    if any(tok in low for tok in ("mobile", "phone")):
        where = "凭手机号向运营商调取号主实名/开户信息与通话记录。"
    elif any(tok in low for tok in ("merchant", "mch")):
        where = "凭商户号向第三方支付/收单机构调取商户实名与结算账户。"
    else:
        where = "凭 token/会话以受害人身份向平台后台调取登录态、绑定信息与操作日志。"
    return value, snippet, where


def _credential_host_endpoints(events: list[dict[str, Any]]) -> list[Endpoint]:
    """从 OkHttp 凭据事件的明文 url 抽 domain/url 端点（复用 _endpoints_from_plaintext）。

    务必复用同一抽取 + 后续走 merge_runtime_endpoints 的 infra 分级，确保真实业务后端 host
    与解密明文 host 同等待遇（CDN/SDK 自动判无需调证，疑似 App 自有 → 建议调证）。
    """
    found: dict[str, Endpoint] = {}
    for ev in events:
        if str(ev.get("source", "")) not in ("okhttp", "tls-decrypted"):  # HTTP 请求凭据源（含解密还原）
            continue
        url = str(ev.get("url", ""))
        if not url:
            continue
        for ep in _endpoints_from_plaintext(url, url):
            for evidence in ep.evidences:
                bind_evidence(evidence, ev)
            if ep.value not in found:
                found[ep.value] = ep
            else:
                for evidence in ep.evidences:
                    if evidence not in found[ep.value].evidences:
                        found[ep.value].evidences.append(evidence)
    return list(found.values())


def _add_runtime_jsbridge_leads(report: Report, jb_hints: list[str], event_index: dict[str, list[dict[str, Any]]] | None = None) -> int:
    """把运行时观测到的桥接接口加成 CONFIG_KEY Lead（source=runtime），去重 append。"""
    existing = {(lead.category.value, lead.value) for lead in report.leads}
    added = 0
    for hint in jb_hints:
        value = f"JSBridge:{hint}"
        key = (LeadCategory.CONFIG_KEY.value, value)
        refs = scoped_event_refs((event_index or {}).get(hint), source=_RUNTIME_SOURCE,
                                 location="runtime", snippet=f"运行时暴露/调用：{hint}")
        if key in existing:
            for ref in refs:
                append_capture_ref(report, LeadCategory.CONFIG_KEY, value, ref)
            continue
        existing.add(key)
        report.leads.append(
            Lead(
                category=LeadCategory.CONFIG_KEY,
                value=value,
                confidence=Confidence.HIGH,
                advice="建议调证",
                source_refs=refs,
                notes="运行时实测：H5 可调用/已调用的原生 JS-bridge 接口（活体确认）。",
            )
        )
        added += 1
    return added


def _add_anti_analysis_finding(
    report: Report, ad_kinds: dict[str, int], ad_events: list[dict[str, Any]]
) -> None:
    """运行时探测到 root/模拟器/frida 检测 → 产「反分析行为」Finding（涉诈/木马研判信号）。

    正经 app 极少探测 su/qemu/frida；运行时实测到这类探测是反取证/反沙箱行为的活体证据。
    """
    kinds_label = "、".join(f"{k}×{v}" for k, v in sorted(ad_kinds.items()))
    # 取每类首个 probe 作为证据样本。
    samples: dict[str, dict[str, Any]] = {}
    for ev in ad_events:
        if not isinstance(ev, dict):
            continue
        kind = str(ev.get("kind", "")).strip()
        probe = str(ev.get("probe", "")).strip()
        if kind and probe and kind not in samples:
            samples[kind] = ev
    evidences = [
        scoped_evidence(source=_RUNTIME_SOURCE, location="runtime", snippet=f"[{k}] {str(event.get('probe', ''))[:160]}", runtime_event=event)
        for k, event in samples.items()
    ]
    severity = Severity.HIGH if ("root" in ad_kinds or "frida" in ad_kinds) else Severity.MEDIUM
    report.findings.append(
        Finding(
            id="RUNTIME-ANTI-ANALYSIS",
            title="运行时反分析行为：探测 root/模拟器/frida",
            severity=severity,
            # 运行时观测合入，无静态分析器归属 → 显式标 runtime-merge（区别于"未归因"的空串）。
            analyzer="runtime-merge",
            kind=FINDING_KIND_OBSERVATION,  # 运行时**实测**行为，非规则推导 → observation
            category="anti_analysis",
            description=(
                f"运行时实测：样本自我检测了 {kinds_label}（已由取证运行时兼容层中和）。"
                "正经应用极少探测 su/qemu/frida——这类反取证/反沙箱行为是涉诈样本/木马规避"
                "动态分析与风控的典型特征，应作为研判加权信号。"
            ),
            recommendation=(
                "研判：结合静态加固/反调试线索综合判断样本的反分析强度；样本越在意被分析，"
                "越可能隐藏涉诈核心逻辑（在检测通过后才解密/拉取真实后台）。"
            ),
            evidences=evidences,
            references=[],
        )
    )


#: ★品牌词与凭据同源——都来自**活体解密明文**，只是抽取判据不同。
#: `brand_hints_from_events` 的取值有两条路：`_BRAND_KEYS` 结构化字段（webName 等），
#: 以及「任何含行业词的字符串值 / 非 JSON 明文前 80 字符」。后一条会把
#: `{"remark": "…卡号尾号…"}` 这类整条收走，**可能混入无关的个人数据**。
#: 所以本条与凭据 Lead 一样必须带合规提示：内容挂在「品牌/行业词」这个看着无害的
#: 标签下，读报告的人不会预期里面有个人数据——**敏感性标注错位比放原文更危险**。
_BRAND_HINT_COMPLIANCE_NOTE = (
    "★合规提示：以上词条截自运行时解密明文，抽取判据为「命中行业词」，"
    "可能连带非品牌内容（含个人数据片段）。按适用的合规要求留存处置，不得外泄全文。"
)


def _add_brand_hint_finding(
    report: Report,
    brand_hints: list[str],
    *,
    display: list[str] | None = None,
    event_index: dict[str, list[dict[str, Any]]] | None = None,
) -> None:
    """运行时明文里出现的品牌/行业词 → 产 observation Finding（冒充对象研判材料）。

    ``brand_hints`` 只为本轮新观察盖证据。``display`` 是累计词表，只进说明，
    不把更早轮次重新盖成本轮来源或位置。缺省时说明与证据使用同一份本轮词表。

    ★为什么必须有这个出口：这批词是从**活体解密明文**里抽出来的（webName / 品牌名 /
      行业词），是判断「这个壳假装成什么」最直接的材料。原实现只写进
      ``meta["runtime_brand_hints"]`` 并打一行日志——写入点的注释写着「供报告呈现」，
      而实际上没有任何出口呈现它，读报告的人看不到（本仓「信号必须接线」纪律）。

    ★措辞守住证据边界：抽到的是**明文里出现的词**，不等于「冒充了某机构」。
      同名可能来自第三方 SDK 文案、行业通用词、甚至被仿冒方自己的接口字段名。
      所以只陈述观察到什么、由人去判断，不替人下「冒充 X」的结论
      （与重打包件不写「植入/注入」同一条纪律）。
    """
    # ★幂等：同一 Report 上重复合并（重跑动态、重渲染）不得堆出同 ID 的多条 Finding。
    #   后一轮只并入新的词条证据；展示句可以摘要，证据和 meta 保留全部已观察词。
    current = [hint for hint in brand_hints if isinstance(hint, str) and hint]
    shown = current if display is None else [hint for hint in display if isinstance(hint, str) and hint]
    refs = [ref for hint in current for ref in scoped_event_refs(
        (event_index or {}).get(hint), source=_RUNTIME_SOURCE, location="runtime", snippet=hint[:160],
    )]
    existing = next((f for f in report.findings if f.id == "RUNTIME-BRAND-HINTS"), None)
    if existing is not None:
        seen = {evidence_identity(ev) for ev in existing.evidences}
        for evidence in refs:
            key = evidence_identity(evidence)
            if key in seen:
                continue
            existing.evidences.append(evidence)
            seen.add(key)
        existing.description = _brand_hint_description(shown)
        return
    report.findings.append(
        Finding(
            id="RUNTIME-BRAND-HINTS",
            title="运行时明文出现品牌/行业词",
            severity=Severity.MEDIUM,
            # 运行时观测合入，无静态分析器归属 → 显式标 runtime-merge（区别于"未归因"的空串）。
            analyzer="runtime-merge",
            kind=FINDING_KIND_OBSERVATION,  # 活体明文里的**观察**，非规则推导
            # ★category 用中性名：叫 brand_impersonation 等于在分类字段上断言了「冒充」，
            #   而 title 却写得克制——两处自相矛盾，且分类会进统计与筛选，
            #   比正文更容易被当成结论。目前能确定的只有「明文出现这些词」。
            category="runtime_plaintext_identity_hint",
            description=_brand_hint_description(shown),
            recommendation=(
                "研判：把这些词与应用图标、界面文案、域名注册信息比对，确认对外呈现的业务身份；"
                "★注意同名不等于冒充——行业通用词、第三方 SDK 文案、被仿冒方自身接口字段"
                "都可能产生同样的词，需另有证据才能认定冒充关系。"
            ),
            evidences=refs,
            references=[],
        )
    )


def _retain_brand_hints(report: Report, brand_hints: list[str]) -> list[str]:
    """保留更早轮次已经观察到的品牌词，再追加本轮新词。"""
    merged: list[str] = []
    prior = report.meta.get("runtime_brand_hints")
    if isinstance(prior, list):
        for item in prior:
            if isinstance(item, str) and item not in merged:
                merged.append(item)
    for item in brand_hints:
        if item not in merged:
            merged.append(item)
    report.meta["runtime_brand_hints"] = merged
    return merged


def _brand_hint_description(brand_hints: list[str]) -> str:
    ordered: list[str] = []
    for hint in brand_hints:
        if hint and hint not in ordered:
            ordered.append(hint)
    shown = ordered[:12]
    more = len(ordered) - len(shown)
    label = "、".join(shown) + (f"（另有 {more} 条）" if more > 0 else "")
    return (
        f"运行时解密明文中出现下列品牌/行业词：{label}。"
        "这类词常见于壳应用向服务端上报的 webName / 站点标题字段，"
        "可作为该样本对外身份呈现的候选材料。"
        f"\n\n{_BRAND_HINT_COMPLIANCE_NOTE}"
    )


def _confirm_sensitive_api_findings(report: Report, api_hints: list[str], event_index: dict[str, list[dict[str, Any]]] | None = None) -> int:
    """给匹配的静态 sensitive_api Finding 追加 runtime Evidence（活体确认）。

    匹配口径：运行时 api 串（如 "TelephonyManager.getDeviceId"）的方法名出现在 Finding 的
    title/description/id 里即视为同一能力，追加一条 runtime 证据。返回确认条数。
    """
    confirmed = 0
    method_names = {h.rsplit(".", 1)[-1] for h in api_hints if h}
    for finding in report.findings:
        if getattr(finding, "category", "") != "sensitive_api":
            continue
        hay = f"{finding.id} {finding.title} {finding.description}"
        matched = sorted(m for m in method_names if m and m in hay)
        if not matched:
            continue
        for method in matched:
            for ref in scoped_event_refs((event_index or {}).get(method), source=_RUNTIME_SOURCE,
                                         location="runtime", snippet=f"运行时实测调用：{method}"):
                if ref not in finding.evidences:
                    finding.evidences.append(ref)
        confirmed += 1
    return confirmed


# ---------------------------------------------------------------------------
# 第二波：运行时 SQLCipher/SQLite 落地库导出 → VICTIM_DATA 受害人物证 Lead
# ---------------------------------------------------------------------------
#
# 物证价值（全工程最高之一）：诈骗 app 本地落地库（SQLCipher 加密）藏 IM 聊天/话术剧本、
# 通讯录、account/会员表、订单/入金缓存——导成明文 = 受害人名单 + 话术 + 上下线对接人。
#
# 流程：capture 把 SQLCipher hook 导出的 .plain.db adb pull 回 out/dump_db/，并在
# runtime_report.json['sqlcipher_events'] 记 {event,db_path,plain_path,key}。本模块用标准库
# sqlite3 **只读**打开 .plain.db，按 rules/db_carve.yaml 的表/列名启发式 + 通用正则抠值，
# 产 VICTIM_DATA Lead（含合规脱敏与 SHA256 留存）。导出失败降级事件（key_only）→ 产带人工
# 解密 playbook 的 Lead，不崩、不假成功。




#: db_carve 启发式规则惰性缓存。
_DB_CARVE_RULES_CACHE: dict[str, Any] | None = None






def _load_db_carve_rules() -> dict[str, Any]:
    """惰性加载 db_carve 启发式规则（rules/db_carve.yaml）；缺失/异常 → 兜底。"""
    global _DB_CARVE_RULES_CACHE
    if _DB_CARVE_RULES_CACHE is not None:
        return _DB_CARVE_RULES_CACHE
    tables: list[str] = list(_FALLBACK_CARVE_TABLES)
    columns: list[str] = list(_FALLBACK_CARVE_COLUMNS)
    try:
        from fxapk.core.registry import load_rules

        data = load_rules("db_carve")
        if isinstance(data, dict):
            tk = data.get("table_keywords")
            if isinstance(tk, list):
                cleaned = [str(t).strip().lower() for t in tk if str(t).strip()]
                if cleaned:
                    tables = cleaned
            ck = data.get("column_keywords")
            if isinstance(ck, list):
                cleaned_c = [str(c).strip().lower() for c in ck if str(c).strip()]
                if cleaned_c:
                    columns = cleaned_c
    except Exception:  # noqa: BLE001 — 规则不可用不阻断，用兜底
        logger.exception("[merge] 加载 db_carve 规则失败，用内置兜底")
    _DB_CARVE_RULES_CACHE = {"tables": tuple(tables), "columns": tuple(columns)}
    return _DB_CARVE_RULES_CACHE














def merge_runtime_databases(report: Report, runtime_report_path: str) -> dict[str, int]:
    """把运行时导出的落地库（SQLCipher .plain.db / 普通 SQLite）抠成 VICTIM_DATA Lead 并回报告。

    流程：
      1. 读 runtime_report.json 的 ``sqlcipher_events``（缺/旧版无该字段 → 跳过，零统计）。
      2. ``exported`` 事件：用标准库 sqlite3 **只读**打开 .plain.db，按 db_carve 启发式抠表/列值
         （手机号脱敏、截断），产 VICTIM_DATA Lead；落盘 .plain.db 算 SHA256 留存（meta 台账）。
      3. ``key_only`` 降级事件：产带人工解密 playbook 的 Lead（不崩、不假成功）。
      4. where_to_request：向 IM 平台调账号实名+注册手机/IP、向支付机构凭商户号调结算主体。
      5. meta 打标 runtime_databases / runtime_db_digests。

    单库读取失败（坏文件/锁/缺文件）只记日志、不影响其它库，绝不抛。

    Returns:
        ``{"victim_leads", "victim_databases"}``。内部 try/except，绝不抛。
    """
    stats = {"victim_leads": 0, "victim_databases": 0}
    try:
        from fxapk.dynamic import cryptohook

        raw_events = _load_events_field(runtime_report_path, "sqlcipher_events")
        if not raw_events:
            return stats

        events: list[dict[str, Any]] = []
        for raw in raw_events:
            ev = cryptohook.normalize_sqlcipher_event(raw)
            if ev is not None:
                # capture 对本 run 明文库事件写入的绑定结论（规范化会丢弃未知键，此处显式保留）。
                if isinstance(raw, dict) and isinstance(raw.get("plain_bound"), bool):
                    ev["plain_bound"] = raw["plain_bound"]
                events.append(preserve_origin(raw, ev))
        if not events:
            return stats

        existing = {(lead.category.value, lead.value) for lead in report.leads}
        digests: dict[str, str] = {}
        seen_db: set[str] = set()
        added = 0
        dbs = 0

        for ev in events:
            db_path = str(ev.get("db_path", ""))
            is_plain_sqlite = _is_plain_sqlite_event(ev)
            if db_path in seen_db:
                if is_plain_sqlite:
                    continue
                if ev.get("event") != "exported" or not ev.get("plain_path"):
                    added += _add_db_degraded_lead(report, db_path, str(ev.get("key", "")), existing, ev)
                continue
            seen_db.add(db_path)
            dbs += 1
            plain_path = str(ev.get("plain_path", ""))
            # ★路径校验：plain_path 是设备侧不可信输入，只认解析进本 run out/dump_db
            #   的常规文件；UNC/穿越/符号链接逃逸一律按降级事件处理，绝不打开。
            trusted_plain = _trusted_plain_db_path(plain_path, runtime_report_path)
            if is_plain_sqlite and ev.get("plain_bound") is not True:
                # 明文库仅采信 capture 本 run 绑定的落地路径；旧版报告走下方主用户裸名回退。
                trusted_plain = None
            if is_plain_sqlite:
                # 平台明文 SQLite：未绑定本地路径时，仅对主用户普通存储路径按原文件名在本 run
                #   dump_db/ 内查找已回拉副本；其余用户或设备加密存储无法确认归属，降级为未回拉。
                if trusted_plain is None:
                    primary = _PRIMARY_USER_DB_PATH_RE.fullmatch(db_path)
                    if (
                        primary is not None
                        and "plain_bound" not in ev
                        and _PREFIXED_LOCAL_DB_RE.match(primary.group(1)) is None
                    ):
                        fallback = Path(runtime_report_path).resolve().parent / "dump_db" / primary.group(1)
                        trusted_plain = _trusted_plain_db_path(str(fallback), runtime_report_path)
                if trusted_plain is None:
                    added += _add_db_plain_unpulled_lead(report, db_path, existing, ev)
                    continue
            if trusted_plain is not None and (is_plain_sqlite or ev.get("event") == "exported"):
                trusted_str = str(trusted_plain)
                digest = _sha256_of_file(trusted_str)
                if digest:
                    digests[trusted_str] = digest
                carved = _carve_plain_db(trusted_str)
                if carved:
                    added += _add_victim_data_leads(report, db_path, carved, existing)
                    continue
                # 导出库存在但抠不出物证（空库/坏库/无敏感表）：不产 Lead（宁缺毋滥）。
                logger.info("[merge] 落地库无可抠物证（空库/无敏感表）：%s", db_path)
                continue
            # key_only 降级 / exported 但 plain_path 缺：产人工解密 playbook Lead。
            added += _add_db_degraded_lead(report, db_path, str(ev.get("key", "")), existing, ev)

        stats["victim_leads"] = added
        stats["victim_databases"] = dbs
        if digests:
            report.meta["runtime_db_digests"] = digests
        report.meta["runtime_databases"] = True
        report.meta["runtime_database_count"] = dbs
        logger.info(
            "[merge] 运行时落地库并回：victim_leads=%d victim_databases=%d（%s）",
            stats["victim_leads"],
            stats["victim_databases"],
            "含受害人高敏个人信息，按办案合规留存处置",
        )
    except Exception:  # noqa: BLE001 - 落地库并回失败不得抛给调用方（不破坏已产出报告）
        logger.exception("[merge] 运行时落地库并回异常")
    return stats




















# ---------------------------------------------------------------------------
# 第二波：运行时剪贴板链上地址 → PAYMENT 类 Lead（资金流起点·运行时确认）
# ---------------------------------------------------------------------------
#
# 资金流价值：杀猪盘/跑分引导受害人「复制这个地址转账」——剪贴板里就是真实收款钱包地址。
# 运行时抓到 = is_runtime_seen 的铁证（比静态硬编码可信度更高，能拿到服务端运行时下发、静态
# 抠不到的地址）。本功能产的剪贴板地址走 PAYMENT 类（与静态链上地址归一、不新增 LeadCategory），
# 但 source 标 runtime（使 Lead.is_runtime_seen=True）。
#
# ★ 隐私护栏在 cryptohook.normalize_clipboard_event 已完成（抽地址、丢全文）；本模块只消费
# 抽出的地址，runtime_report.json['clipboard_events'] 本就不含剪贴板全文。

# 剪贴板地址 Lead 的归属/调证语义（复用 payment 链上地址口径：交易所/链上分析/Tether 冻结）。
_CLIPBOARD_LEAD_SUBJECT = "待核（疑似收款主体）"
_CLIPBOARD_LEAD_WHERE = (
    "凭地址上链做钱包聚类→归集点→落地交易所，对接 TronScan/Etherscan 等链上分析；"
    "向交易所/Tether 申请冻结与调取 KYC（充提记录、绑定身份）。"
)
_CLIPBOARD_LEAD_EVIDENCE: tuple[str, ...] = (
    "链上交易流水（充值/提现/归集路径）",
    "落地交易所 KYC（实名、绑定手机/邮箱、登录 IP）",
    "Tether/交易所冻结与协查",
)


def merge_runtime_clipboard(report: Report, runtime_report_path: str) -> dict[str, int]:
    """把运行时剪贴板抓到的链上地址产成 PAYMENT 类 Lead 并回主报告（资金流起点·运行时确认）。

    流程：
      1. 读 runtime_report.json 的 ``clipboard_events``（缺/旧版无该字段 → 跳过，零统计）。
      2. ``cryptohook.clipboard_addresses_from_events`` 抽出 (value, chain, checksum) 链上地址
         （已过校验和、去重保序；隐私护栏在 normalize 阶段已抽地址丢全文，此处只见地址）。
      3. 每地址产 PAYMENT 类 Lead（value=地址、where_to_request 复用 payment 链上地址语义、
         source 标 runtime → ``Lead.is_runtime_seen=True``、notes 标链 + 「运行时剪贴板抓取，
         受害人复制转账入口」）。
      4. 去重：静态已抠到同地址 PAYMENT Lead → 不产重复，给静态那条**追加** runtime 证据
         （把「静态硬编码」升级为「运行时剪贴板确认」，is_runtime_seen 随之为 True）。
      5. meta 打标 runtime_clipboard / runtime_clipboard_address_count。

    Returns:
        ``{"clipboard_leads"}``（新增 Lead 数；仅追加确认到已有静态 Lead 的不计入新增）。
        内部 try/except，绝不抛。
    """
    stats = {"clipboard_leads": 0}
    try:
        from fxapk.dynamic import cryptohook

        events = _load_events_field(runtime_report_path, "clipboard_events")
        if not events:
            return stats

        addresses = cryptohook.clipboard_addresses_from_events(events)
        if not addresses:
            return stats

        address_index = index_events(events, lambda event: (
            address[0] for address in cryptohook.clipboard_addresses_from_events([event])
        ))
        stats["clipboard_leads"] = _add_runtime_clipboard_leads(report, addresses, address_index)

        report.meta["runtime_clipboard"] = True
        report.meta["runtime_clipboard_address_count"] = len(addresses)
        logger.info(
            "[merge] 运行时剪贴板链上地址并回：clipboard_leads=%d addresses=%d",
            stats["clipboard_leads"],
            len(addresses),
        )
    except Exception:  # noqa: BLE001 - 剪贴板并回失败不得抛给调用方（不破坏已产出报告）
        logger.exception("[merge] 运行时剪贴板链上地址并回异常")
    return stats


def _add_runtime_clipboard_leads(
    report: Report, addresses: list[tuple[str, str, bool]], event_index: dict[str, list[dict[str, Any]]] | None = None
) -> int:
    """把剪贴板抽出的链上地址产成 PAYMENT 类 Lead，去重 append；返回**新增** Lead 数。

    去重：同地址静态已有 PAYMENT Lead → 不重复产，给其追加一条 runtime 证据（升为运行时确认）。
    """
    added = 0
    # 同地址、同类目的已有 Lead 索引（便于追加 runtime 证据）。
    existing: dict[str, Lead] = {
        lead.value: lead
        for lead in report.leads
        if lead.category == LeadCategory.PAYMENT
    }
    for value, chain, checksum_verified in addresses:
        refs = scoped_event_refs(
            (event_index or {}).get(value),
            source=_RUNTIME_SOURCE,
            location="runtime-clipboard",
            snippet=f"运行时剪贴板抓取链上地址（{chain}）：{value}"[:200],
        )
        prior = existing.get(value)
        if prior is not None:
            # 静态已抠到同地址 → 不产重复，追加 runtime 证据使 is_runtime_seen=True。
            for ref in refs:
                if ref not in prior.source_refs:
                    prior.source_refs.append(ref)
            continue
        verified_note = (
            "校验和已通过。" if checksum_verified else "全小写/全大写未通过大小写校验，低可信、需人工复核。"
        )
        lead = Lead(
            category=LeadCategory.PAYMENT,
            value=value,
            subject=_CLIPBOARD_LEAD_SUBJECT,
            where_to_request=_CLIPBOARD_LEAD_WHERE,
            evidence_to_obtain=list(_CLIPBOARD_LEAD_EVIDENCE),
            confidence=Confidence.HIGH if checksum_verified else Confidence.MEDIUM,
            advice="建议调证",
            source_refs=refs,
            notes=(
                f"链上收款地址（{chain}），{verified_note}"
                "运行时剪贴板抓取，受害人复制转账入口（资金流起点）——"
                "运行时确认，比静态硬编码可信度更高。"
            ),
        )
        report.leads.append(lead)
        existing[value] = lead
        added += 1
    return added


# ---------------------------------------------------------------------------
# 第二波（最后）：无障碍远控目标银行清单 → REMOTE_CONTROL Lead + 回传 host 走 infra + 手势 Finding
# ---------------------------------------------------------------------------
#
# 反诈价值：无障碍远控木马劫持银行/支付 app 自动转账。运行时 hook 抓到：被劫持的目标 app 包名
# 清单（针对性盗刷的硬物证、指明向哪些银行调被害人流水）、下发的远控手势/全局动作（远控指令）、
# 屏幕回传 host（操盘端 C2）。
#
# ★ 优先级与边界（务必照做）：无障碍远控逻辑绝大多数要诱导真人操作才走，launch-only 抓不到——
#   降 P2，Lead/Finding.notes 明标「需引导式人工动态，launch-only 抓不到」。三条产出：
#   ① 目标银行/支付包名清单 → 按 rules/bank_packages.yaml 映射机构主体，产 REMOTE_CONTROL Lead
#      （命中已知银行包名才产；未知包名进 Finding/notes，不滥产 Lead）。
#   ② 屏幕/控件树回传 host → 并入端点走 merge_runtime_endpoints（infra 分级，别把 CDN 当 C2）。
#   ③ 远控手势/指令序列 + MediaProjection 开启 → 产 Finding（severity 高，行为定性证据），不 Lead 化。

# launch-only 诚实标注（横切硬要求，写进 REMOTE_CONTROL Lead.notes 与 Finding）。
_REMOTE_CONTROL_TIMING_NOTE = (
    "时序提示：无障碍远控逻辑绝大多数要诱导真人操作才触发，launch-only 抓不到——"
    "需配合引导式人工动态（在被劫持 app 内模拟登录/转账操作）触发后重抓。"
)
# REMOTE_CONTROL Lead 的合规提示（含受害人高敏调证去向）。
_REMOTE_CONTROL_COMPLIANCE_NOTE = (
    "运行时实测：无障碍服务劫持了该目标银行/支付 app（针对性盗刷物证）；"
    "凭目标机构主体向其调取被害人交易流水/异常转账记录，按办案合规留存处置。"
)
# REMOTE_CONTROL Lead 可调取的证据（指明向目标银行/支付机构调被害人流水）。
_REMOTE_CONTROL_EVIDENCE: tuple[str, ...] = (
    "被害账户交易流水",
    "异常转账记录",
    "设备登录指纹",
)
# 屏幕/控件树回传 host 的端点来源标记位置（runtime，走 infra 分级）。

#: bank_packages 规则惰性缓存（包名精确键 dict + 前缀键 list）。
_BANK_PACKAGES_CACHE: dict[str, Any] | None = None

#: bank_packages.yaml 不可用时的内置兜底映射（覆盖主要几家，数据化便于扩）。
_FALLBACK_BANK_PACKAGES: dict[str, str] = {
    "com.icbc": "中国工商银行",
    "com.icbc.": "中国工商银行",
    "com.chinamworld.main": "中国建设银行",
    "com.android.bankabc": "中国农业银行",
    "com.chinamworld.bocmbci": "中国银行",
    "com.bankcomm.Bankcomm": "交通银行",
    "cmb.pb": "招商银行",
    "com.cmbchina.": "招商银行",
    "com.eg.android.AlipayGphone": "支付宝（蚂蚁集团）",
    "com.alipay.": "支付宝（蚂蚁集团）",
    "com.tencent.mm": "微信（财付通）",
}


def _load_bank_packages() -> dict[str, Any]:
    """惰性加载 bank_packages 映射（rules/bank_packages.yaml）；缺失/异常 → 内置兜底。

    返回 ``{"exact": {pkg: subject}, "prefixes": [(prefix, subject), ...]}``：以 ``.`` 结尾的
    键作前缀匹配（覆盖同机构多子包/马甲），其余作精确匹配。前缀按长度降序（更具体优先）。
    """
    global _BANK_PACKAGES_CACHE
    if _BANK_PACKAGES_CACHE is not None:
        return _BANK_PACKAGES_CACHE
    raw: dict[str, str] = dict(_FALLBACK_BANK_PACKAGES)
    try:
        from fxapk.core.registry import load_rules

        data = load_rules("bank_packages")
        if isinstance(data, dict):
            packages = data.get("packages")
            if isinstance(packages, dict):
                cleaned = {
                    str(k).strip().lower(): str(v).strip()
                    for k, v in packages.items()
                    if str(k).strip() and str(v).strip()
                }
                if cleaned:
                    raw = cleaned
    except Exception:  # noqa: BLE001 — 规则不可用不阻断，用兜底
        logger.exception("[merge] 加载 bank_packages 规则失败，用内置兜底")
    exact: dict[str, str] = {}
    prefixes: list[tuple[str, str]] = []
    for key, subject in raw.items():
        if key.endswith("."):
            prefixes.append((key, subject))
        else:
            exact[key] = subject
    # 前缀按长度降序：更具体的前缀优先命中（如 com.cmbchina. 优先于 com.）。
    prefixes.sort(key=lambda kv: -len(kv[0]))
    _BANK_PACKAGES_CACHE = {"exact": exact, "prefixes": prefixes}
    return _BANK_PACKAGES_CACHE


def _bank_subject_of_package(package: str) -> str | None:
    """把目标 app 包名映射回机构主体（精确优先、再前缀）；未命中 → None（不滥产 Lead）。"""
    if not isinstance(package, str) or not package.strip():
        return None
    pkg = package.strip().lower()
    rules = _load_bank_packages()
    exact = rules["exact"]
    if pkg in exact:
        return exact[pkg]
    for prefix, subject in rules["prefixes"]:
        if pkg.startswith(prefix):
            return subject
    return None


def merge_runtime_remote_control(report: Report, runtime_report_path: str) -> dict[str, int]:
    """把无障碍远控事件并回主报告：目标银行包名→机构 Lead / 回传 host 走 infra / 手势序列 Finding。

    流程（见模块顶部 §边界）：
      1. 读 runtime_report.json 的 ``remote_control_events``（缺/旧版无该字段 → 跳过，零统计）。
      2. 每条事件经 ``cryptohook.normalize_remote_control_event`` 再规范化兜底。
      3. 目标包名清单（去重）→ ``_bank_subject_of_package`` 映射机构主体：
         - **命中已知银行/支付包名** → 产 REMOTE_CONTROL Lead（subject=机构主体、where_to_request=
           向目标机构调被害人流水、evidence_to_obtain=[被害账户交易流水/异常转账记录/设备登录指纹]、
           notes 带 launch-only 诚实标注）。去重。
         - **未知包名** → 不产 Lead，收集进 Finding 描述/notes（不滥产 Lead）。
      4. 屏幕/控件树回传 host → 并入端点走 ``merge_runtime_endpoints``（infra 分级，CDN 不升 C2）；
         该 host 是 hook **上报**串（非 pcap dst_ip / mitm upstream）→ 钉 ``runtime-derived``
         （非 observed-contact，见 ``_RUNTIME_DERIVED_SOURCE``），不凭空授予运行时接触信任。
      5. 远控手势/指令序列 + MediaProjection 开启 → 产 Finding（severity 高，描述实测无障碍远控
         行为：下发 N 个自动手势 / 劫持包名 X / 屏幕录制开启），**不 Lead 化**。
      6. meta 打标 runtime_remote_control。

    Returns:
        ``{"rc_leads", "gesture_count", "screencapture", "unknown_packages", "rc_endpoints"}``。
        内部 try/except，绝不抛。
    """
    stats = {
        "rc_leads": 0,
        "gesture_count": 0,
        "screencapture": 0,
        "unknown_packages": 0,
        "rc_endpoints": 0,
    }
    try:
        from fxapk.dynamic import cryptohook

        raw_events = _load_events_field(runtime_report_path, "remote_control_events")
        if not raw_events:
            return stats

        events: list[dict[str, Any]] = []
        for raw in raw_events:
            ev = cryptohook.normalize_remote_control_event(raw)
            if ev is not None:
                events.append(preserve_origin(raw, ev))
        if not events:
            return stats

        # 分流：目标包名清单（去重保序）/ 手势计数 / 屏幕录制 / 回传 host。
        target_packages: list[str] = []
        seen_pkg: set[str] = set()
        gesture_actions: list[str] = []
        screencapture = 0
        hosts: list[str] = []
        seen_host: set[str] = set()
        for ev in events:
            pkg = str(ev.get("target_package", "")).strip()
            if pkg and pkg not in seen_pkg:
                seen_pkg.add(pkg)
                target_packages.append(pkg)
            if ev.get("event") == "gesture":
                action = str(ev.get("action", "")).strip()
                if action:
                    gesture_actions.append(action)
            if ev.get("event") == "screencapture":
                screencapture += 1
            host = str(ev.get("host", "")).strip()
            if host and host not in seen_host:
                seen_host.add(host)
                hosts.append(host)

        # ① 目标银行/支付包名 → 机构主体 Lead（命中才产；未知进 Finding/notes）。
        known_targets: list[tuple[str, str]] = []  # (package, subject)
        unknown_targets: list[str] = []
        for pkg in target_packages:
            subject = _bank_subject_of_package(pkg)
            if subject is not None:
                known_targets.append((pkg, subject))
            else:
                unknown_targets.append(pkg)
        package_index = index_events(events, lambda event: [str(event.get("target_package", "")).strip()])
        host_index = index_events(events, lambda event: [str(event.get("host", "")).strip()])
        action_index = index_events(events, lambda event: [str(event.get("action", "")).strip()]
                                    if event.get("event") == "gesture" else [])
        screen_events = [event for event in events if event.get("event") == "screencapture"]
        stats["rc_leads"] = _add_remote_control_leads(report, known_targets, package_index)
        stats["unknown_packages"] = len(unknown_targets)

        # ② 屏幕/控件树回传 host → 并入端点走 infra 分级（别把 CDN 当 C2）。
        if hosts:
            host_endpoints = [
                Endpoint(
                    value=h,
                    kind="domain",
                    evidences=scoped_event_refs(
                            host_index.get(h),
                            # 回传 host 是 Frida 无障碍 hook **上报**的字符串（经规整），非 pcap dst_ip /
                            # mitm upstream——不是"运行时真观测到连去该 peer IP"的 observed-contact。故钉
                            # runtime-derived（仍 runtime*、is_runtime_seen 不变，但不在 assemble 的
                            # observed-contact allowlist，见 _RUNTIME_DERIVED_SOURCE），与 dead-drop 从
                            # 回包内容推导的二级 C2（commit ad0b762）同法：堵手编 runtime_report 的
                            # remote_control_events[].host 借此路径伪造 source="runtime" 端点，并消除
                            # "仅因 kind==domain 才没漏成 attribution 运行时行为角色"的巧合边界。
                            source=_RUNTIME_DERIVED_SOURCE,
                            location="runtime-remote-control",
                            snippet=f"无障碍远控屏幕/控件树回传 host：{h}",
                    ),
                )
                for h in hosts
            ]
            merge_runtime_endpoints(report, host_endpoints)
            stats["rc_endpoints"] = len(host_endpoints)

        # ③ 远控手势序列 + MediaProjection → Finding（不 Lead 化）。
        stats["gesture_count"] = len(gesture_actions)
        stats["screencapture"] = screencapture
        if gesture_actions or screencapture:
            _add_remote_control_finding(
                report, known_targets, unknown_targets, gesture_actions, screencapture,
                action_index, screen_events,
            )
        elif unknown_targets:
            # ★没抓到手势/录屏，但确实观察到针对未知包的无障碍事件——仍必须有出口。
            #   上面 ① 处注释写着「未知进 Finding/notes」，可那条 Finding 被
            #   `gesture or screencapture` 挡在门外，于是这一支只剩 meta。
            #   ★而下面那行日志自己写着「launch-only 抓不到，多数需引导式人工动态」：
            #     抓包本就常常很浅，**没抓到手势不等于没有能力**——
            #     拿手势当报告前提，正好卡在最容易漏的地方。
            _add_unknown_remote_target_finding(report, unknown_targets, package_index)

        report.meta["runtime_remote_control"] = True
        report.meta["runtime_remote_control_targets"] = [s for _, s in known_targets]
        if unknown_targets:
            report.meta["runtime_remote_control_unknown_packages"] = unknown_targets
        logger.info(
            "[merge] 无障碍远控并回：rc_leads=%d gesture=%d screencapture=%d unknown_pkg=%d host=%d"
            "（launch-only 抓不到，多数需引导式人工动态）",
            stats["rc_leads"],
            stats["gesture_count"],
            stats["screencapture"],
            stats["unknown_packages"],
            stats["rc_endpoints"],
        )
    except Exception:  # noqa: BLE001 - 远控并回失败不得抛给调用方（不破坏已产出报告）
        logger.exception("[merge] 无障碍远控并回异常")
    return stats


def _add_unknown_remote_target_finding(report: Report, unknown_targets: list[str], event_index: dict[str, list[dict[str, Any]]] | None = None) -> None:
    """只观察到「针对未知包的无障碍事件」、无手势/录屏时的出口（LOW observation）。

    ★与 :func:`_add_remote_control_finding` 的分工：那条要求实测到手势或录屏，
      是「已在实施远控」的强证据；本条只说明**监视/控制目标存在**，
      份量低一档，且不替人断言远控已发生。

    ★为什么不能省：无障碍事件的目标包名本身就是取证材料——它指出这个样本在盯哪些
      应用。而 launch-only 抓包常常抓不到手势（见并回日志里那句说明），
      用手势作为报告前提会让浅抓包的样本整批静默。
    """
    shown = unknown_targets[:12]
    refs = [ref for pkg in shown for ref in scoped_event_refs(
        (event_index or {}).get(pkg), source=_RUNTIME_SOURCE,
        location="runtime-remote-control", snippet=f"无障碍事件目标包：{pkg}",
    )]
    existing = next((finding for finding in report.findings if finding.id == "RUNTIME-REMOTE-CONTROL-UNKNOWN-TARGET"), None)
    if existing is not None:
        seen = {evidence_identity(ref) for ref in existing.evidences}
        for ref in refs:
            if evidence_identity(ref) not in seen:
                existing.evidences.append(ref)
                seen.add(evidence_identity(ref))
        return
    more = len(unknown_targets) - len(shown)
    label = "、".join(shown) + (f"（另有 {more} 个）" if more > 0 else "")
    report.findings.append(
        Finding(
            id="RUNTIME-REMOTE-CONTROL-UNKNOWN-TARGET",
            title="无障碍事件指向未知包（未实测到手势/录屏）",
            severity=Severity.LOW,
            analyzer="runtime-merge",
            kind=FINDING_KIND_OBSERVATION,
            category="remote_control",
            description=(
                f"运行时观察到样本对下列包名发出无障碍事件：{label}。"
                "这些包名不在已知银行/支付机构名单内，故未产机构主体线索。"
                "本次未实测到远控手势或屏幕录制——**这不代表不具备该能力**："
                "launch-only 抓包通常触发不到远控行为，多数需引导式人工动态。"
            ),
            recommendation=(
                "研判：先确认这些包名对应什么应用（可能是小众银行、券商、钱包或本地工具）；"
                "若涉及资金类应用，建议补一次引导式动态抓包以确认是否实施手势操控。"
                "★不宜据本条单独认定已发生远控——目前只观察到事件指向。"
            ),
            evidences=refs,
            references=[],
        )
    )


def _add_remote_control_leads(
    report: Report, known_targets: list[tuple[str, str]], event_index: dict[str, list[dict[str, Any]]] | None = None
) -> int:
    """把命中已知银行/支付包名的目标产成 REMOTE_CONTROL Lead，去重 append，返回新增数。"""
    existing = {(lead.category.value, lead.value) for lead in report.leads}
    added = 0
    for package, subject in known_targets:
        lead_value = f"无障碍远控目标:{subject}({package})"
        key = (LeadCategory.REMOTE_CONTROL.value, lead_value)
        refs = scoped_event_refs((event_index or {}).get(package), source=_RUNTIME_SOURCE,
                                 location="runtime-remote-control",
                                 snippet=f"无障碍服务劫持目标 app：{package}（{subject}）"[:200])
        if key in existing:
            for ref in refs:
                append_capture_ref(report, LeadCategory.REMOTE_CONTROL, lead_value, ref)
            continue
        existing.add(key)
        report.leads.append(
            Lead(
                category=LeadCategory.REMOTE_CONTROL,
                value=lead_value,
                subject=subject,
                where_to_request=(
                    f"向 {subject} 调取被害人账户交易流水、异常转账记录与设备登录指纹"
                    "（针对性盗刷物证，凭机构主体落地被害人资金流）。"
                ),
                evidence_to_obtain=list(_REMOTE_CONTROL_EVIDENCE),
                confidence=Confidence.HIGH,
                advice="建议调证",
                source_refs=refs,
                notes=f"{_REMOTE_CONTROL_COMPLIANCE_NOTE} {_REMOTE_CONTROL_TIMING_NOTE}",
            )
        )
        added += 1
    return added


def _add_remote_control_finding(
    report: Report,
    known_targets: list[tuple[str, str]],
    unknown_targets: list[str],
    gesture_actions: list[str],
    screencapture: int,
    action_index: dict[str, list[dict[str, Any]]] | None = None,
    screen_events: list[dict[str, Any]] | None = None,
) -> None:
    """运行时实测无障碍远控行为（手势序列 / 屏幕录制）→ 产高 severity Finding（不 Lead 化）。

    行为定性证据走 Finding（category=runtime）：描述下发 N 个自动手势 / 劫持包名 X / 屏幕录制
    开启。未知包名也在此呈现（不滥产 Lead，但作为劫持面证据保留）。
    """
    target_labels = [f"{subject}({pkg})" for pkg, subject in known_targets]
    target_labels.extend(unknown_targets)
    targets_text = "、".join(target_labels) if target_labels else "（未捕获到具体目标包名）"
    screen_text = "已开启屏幕录制（MediaProjection）" if screencapture else "未观测到屏幕录制"
    evidences: list[Evidence] = []
    # 取每类首个手势动作作为证据样本（限量，避免刷爆）。
    sample_actions: list[str] = []
    for action in gesture_actions:
        if action not in sample_actions:
            sample_actions.append(action)
        if len(sample_actions) >= 5:
            break
    for action in sample_actions:
        evidences.extend(
            scoped_event_refs(
                (action_index or {}).get(action),
                source=_RUNTIME_SOURCE,
                location="runtime-remote-control",
                snippet=f"下发远控指令：{action}",
            )
        )
    if screencapture:
        evidences.extend(
            scoped_event_refs(
                screen_events,
                source=_RUNTIME_SOURCE,
                location="runtime-remote-control",
                snippet="MediaProjection.createVirtualDisplay：屏幕录制开启",
            )
        )
    report.findings.append(
        Finding(
            id="RUNTIME-REMOTE-CONTROL",
            title="运行时无障碍远控行为：自动手势 / 屏幕录制劫持银行支付",
            severity=Severity.HIGH,
            # 运行时观测合入，无静态分析器归属 → 显式标 runtime-merge（区别于"未归因"的空串）。
            analyzer="runtime-merge",
            kind=FINDING_KIND_OBSERVATION,  # 运行时**实测**行为，非规则推导 → observation
            category="runtime",
            description=(
                f"运行时实测无障碍远控行为：下发 {len(gesture_actions)} 个自动手势/全局动作；"
                f"劫持目标 app：{targets_text}；{screen_text}。"
                "无障碍服务被用于劫持银行/支付 app 自动转账（远控盗刷），是涉诈木马的典型远控盗刷手法。"
            ),
            recommendation=(
                f"研判：结合目标机构清单向对应银行/支付机构调取被害人流水；{_REMOTE_CONTROL_TIMING_NOTE}"
            ),
            evidences=evidences,
            references=[],
        )
    )


# ---------------------------------------------------------------------------
# Dead-Drop：二级真实 C2 从回包浮出（命令域名 → 回包 JSON 二段式）
# ---------------------------------------------------------------------------
#
# 很多涉诈盘子是二段式：app 先打一个伪装的「命令域名」（甚至像合规备案域名），回包 JSON 里才带
# 真实交易/后台域名（dead-drop resolver 模式，如 Sophos 记录的 rest.apizza.net→acedealex.xyz）。
# 静态 endpoints 只看到伪装命令域名，真后端只在运行时回包出现。本函数对 capture 保留的 messages
# （信封 + 新增的 config 明文响应）做**回包关系分析**：把响应体里出现的、与请求 host 不同的新域名/IP
# 抽出，走现有 infra 分级兜底——infra 判「建议调证」才作为二级 C2 浮出（标 secondary、调高排序），
# infra 判 CDN/SDK/公共服务 → 不升不标（避免误升 CDN/SDK 回调）。
#
# ★ 设计取向：**只调整优先级排序与 notes，不改 advice 终判**——advice 仍由现有 infra 分级决定，
# 避免误杀/误升。命令域名保留并在 notes 标与二级 C2 的关系。二级 C2 若同时 is_runtime_seen
# （运行时实连）即高可信。
#
# ★ 诚实标注（核验坑）：本功能依赖抓包窗口真触发了命令域名的回包（需人工操作 app 登录/拉配置）；
# launch-only 抓不到登录后接口 → 二级 C2 需配合人工操作触发命令域名回包（写进 Lead.notes）。



def resolve_dead_drop_c2(report: Report, runtime_report_path: str) -> dict[str, int]:
    """对保留的 messages 做回包关系分析，把二级真实 C2 从回包浮出、标高优先级。

    流程：
      1. 读 runtime_report.json 的 messages（信封 + dead-drop config 明文响应）。
      2. 每条 message：抽请求 host（命令域名）+ 响应体里出现的、与请求 host 不同的新域名。
      3. 新域名走 ``infra.classify_domain`` 兜底——判「建议调证」才作为二级 C2 浮出
         （并入端点 + 产/取 DOMAIN Lead，notes 标二级下发、调高排序）；判 CDN/SDK/公共服务
         （无需调证）或私网/无效（待核）→ 不升、不标 C2（避免误升 CDN/SDK 回调）。
      4. 命令域名保留并在 notes 标与二级 C2 的关系。
      5. **只调优先级排序与 notes，不改 advice 终判**（advice 仍由 infra 分级决定）。
      6. 二级 C2 若在 dead-drop 端点**并入之前**就已是运行时端点（真实连过）→ 高可信；仅由本次
         回包内容推导浮出的派生端点（source=runtime-derived），绝不因自身把每个二级 C2 恒升 HIGH。

    Returns:
        ``{"secondary_c2", "command_domains"}``。内部 try/except，绝不抛。
    """
    stats = {"secondary_c2": 0, "command_domains": 0}
    try:
        messages = _load_runtime_messages(runtime_report_path)
        if not messages:
            return stats

        # 云控回包常是加密信封：用同一套候选配方（运行时活体 key 优先、静态 crypto_recipe 兜底）
        # 先解出明文，再做回包关系分析；解不出就按原文分析（与未加密回包同口径）。
        from fxapk.core import appcrypto
        from fxapk.dynamic import cryptohook

        crypto_events = _load_crypto_events(runtime_report_path)
        live_meta = cryptohook.recipe_from_events(crypto_events) if crypto_events else None
        candidates = _recipe_candidates(appcrypto, report.meta.get("crypto_recipe"), live_meta)

        # 回包关系：命令域名 → 其回包里浮出的二级真实 C2 域名集合（去重保序）。
        relations: dict[str, list[str]] = {}
        for msg in messages:
            cmd_host = _host_of_url(str(msg.get("url", "")))
            resp_body = str(msg.get("response_body", ""))
            if not resp_body:
                continue
            env = _parse_envelope(resp_body) if candidates else None
            if env is not None:
                plain = _decrypt_with_candidates(appcrypto, env["data"], candidates, env["timestamp"])
                if plain is not None:
                    resp_body = plain
                    stats["decrypted_responses"] = stats.get("decrypted_responses", 0) + 1
            for domain in _new_domains_in_response(resp_body, cmd_host):
                # infra 兜底：只有「建议调证」才作二级 C2 浮出（CDN/SDK/公共服务/私网不升）。
                advice, _reason = infra.classify_domain(domain)
                if advice != infra.ADVICE_INVESTIGATE:
                    continue
                bucket = relations.setdefault(cmd_host, [])
                if domain not in bucket:
                    bucket.append(domain)

        if not relations:
            return stats

        # 先把二级 C2 域名作为运行时端点并入（去重 + infra 分级产 DOMAIN Lead），再标 secondary。
        secondary_domains = _unique_secondaries(relations)
        # ★升 HIGH 的判据 = 二级 C2 域名在 dead-drop 端点并入**之前**就已是运行时端点（真实连过）。
        #   必须在 merge_runtime_endpoints 之前取快照：dead-drop 自身端点 source 也 startswith("runtime")，
        #   若并入后再算「已见运行时」会把每个二级 C2 都误判成 is_runtime_seen → 恒升 HIGH（时序 bug）。
        runtime_seen_before = {
            ep.value
            for ep in report.endpoints
            if any(
                ev.scope is EvidenceScope.CASE_EVIDENCE
                # 只认真实接触来源：信封解密 / 回包推导出的 runtime-decrypted、runtime-derived 不算实连。
                and str(getattr(ev, "source", "")) in OBSERVED_CONTACT_SOURCES
                for ev in ep.evidences
            )
        }
        endpoints = [
            Endpoint(
                value=d,
                kind="domain",
                evidences=[
                    scoped_evidence(
                        # 二级 C2 是从明文回包 body **推导**出的值（非真实连接的 peer）→ 钉 runtime-derived
                        # （仍 runtime*、不在 observed-contact allowlist），堵手编 messages 伪造运行时真接触。
                        source=_RUNTIME_DERIVED_SOURCE,
                        location="runtime-deaddrop",
                        snippet=f"回包关系分析浮出二级 C2：{d}",
                    )
                ],
            )
            for d in secondary_domains
        ]
        merge_runtime_endpoints(report, endpoints)

        stats["secondary_c2"] = _mark_secondary_c2_leads(report, relations, runtime_seen_before)
        stats["command_domains"] = _note_command_domains(report, relations)
        # ★这两步会为二级 C2 / 命令域名**补建新 Lead**，走的是 infra.classify_domain，不经
        #   _build_runtime_leads 那条隔离。重打包件在运行时连的也是被仿冒厂商的后端，漏在
        #   这里就等于把正版厂商域名以「建议调证」送进闭环与调证函——隔离的整个立意所在。
        _quarantine_new_leads(report)
        _prioritize_secondary_c2(report, secondary_domains)

        report.meta["runtime_dead_drop"] = True
        report.meta["runtime_dead_drop_relations"] = {
            cmd: list(secs) for cmd, secs in relations.items()
        }
        logger.info(
            "[merge] Dead-Drop 二级 C2 浮出：secondary_c2=%d command_domains=%d",
            stats["secondary_c2"],
            stats["command_domains"],
        )
    except Exception:  # noqa: BLE001 - dead-drop 浮出失败不得抛给调用方（不破坏已产出报告）
        logger.exception("[merge] Dead-Drop 二级 C2 浮出异常")
    return stats














def _recipe_brief(meta: dict[str, Any]) -> str:
    """配方一行摘要（日志用，不泄全 key）。"""
    key = str(meta.get("key", ""))
    key_tail = key[:4] + "…" + key[-4:] if len(key) >= 8 else key
    return (
        f"{meta.get('algo', '?')}-{meta.get('mode', '?')}/{meta.get('padding', '?')} "
        f"key({meta.get('key_encoding', '?')})={key_tail} iv={meta.get('iv_derive', '继承静态')}"
    )










def merge_config_addressing(report: Report, runtime_report_path: str) -> dict[str, int]:
    from fxapk.dynamic.addressing import project_addressing

    payload = _read_runtime_payload(runtime_report_path)
    return {"bindings": project_addressing(report, payload) if isinstance(payload, RuntimePayload) else 0}


def _validate_ebpf_report_binding(report: Report, provenance: object) -> str | None:
    """Cross-check caller-supplied eBPF provenance against target Report identity."""
    from fxapk.dynamic.ebpf_ingest import (
        ALLOWED_APK_IDENTITIES,
        ALLOWED_RUNTIME_VARIANTS,
        EbpfCallerProvenance,
        is_valid_package_name,
        is_valid_sha256,
        validate_caller_provenance,
    )

    if not isinstance(report, Report) or not isinstance(report.meta, dict):
        return "invalid_report"
    if not isinstance(provenance, EbpfCallerProvenance):
        return "missing_caller_provenance"

    prov_ok, prov_errors = validate_caller_provenance(provenance)
    if not prov_ok:
        return prov_errors[0] if prov_errors else "invalid_provenance"

    if not isinstance(report.package_name, str) or not report.package_name:
        return "report_package_missing"
    if not is_valid_package_name(report.package_name):
        return "report_package_invalid"
    if report.package_name != provenance.package_name:
        return "report_package_mismatch"

    identity_sha: str | None = None
    if "capture_apk_identity" in report.meta:
        identity = report.meta["capture_apk_identity"]
        if not isinstance(identity, Mapping):
            return "report_apk_identity_invalid"
        which = identity.get("which")
        if which not in ALLOWED_APK_IDENTITIES:
            return "report_apk_identity_not_original"
        if "original" in identity:
            original = identity["original"]
            if not isinstance(original, Mapping):
                return "report_apk_identity_invalid"
            if "sha256" in original:
                raw_orig_sha = original["sha256"]
                if not is_valid_sha256(raw_orig_sha):
                    return "report_sample_sha256_invalid"
                if raw_orig_sha != provenance.sample_sha256:
                    return "report_sample_sha256_mismatch"
                identity_sha = raw_orig_sha

    sample_sha: str | None = None
    if "sample_sha256" in report.meta:
        raw_sample_sha = report.meta["sample_sha256"]
        if not is_valid_sha256(raw_sample_sha):
            return "report_sample_sha256_invalid"
        if raw_sample_sha != provenance.sample_sha256:
            return "report_sample_sha256_mismatch"
        sample_sha = raw_sample_sha

    if sample_sha is None and identity_sha is None:
        return "report_sample_sha256_missing"

    if "runtime_variant" in report.meta:
        variant = report.meta["runtime_variant"]
        if not isinstance(variant, str) or variant not in ALLOWED_RUNTIME_VARIANTS:
            return "report_runtime_variant_not_unmodified"
    return None




_EBPF_STICKY_RANK = {"wrapper": 1, "unknown": 2}


def _prior_ebpf_sticky(report: Report) -> tuple[str, str]:
    """上一份已核验（或已带入）回执留下的粘滞对 ``(身份, 变体)``，没有则为空串。"""
    prior = report.meta.get("runtime_ebpf_ingest")
    if not (
        isinstance(prior, Mapping)
        and (prior.get("provenance_verified") is True or prior.get("sticky_carried") is True)
    ):
        return "", ""
    which = str(prior.get("sticky_capture_apk_identity_which") or "")
    variant = str(prior.get("sticky_runtime_variant") or "")
    return (
        which if which in _EBPF_STICKY_RANK else "",
        variant if variant == "modified-runtime" else "",
    )




def merge_ebpf_events(
    report: Report,
    ebpf_path: str | Path,
    *,
    provenance: Any,
    limits: Any = None,
    pcap_remotes: Any = None,
    base_sockets: Any = None,
    strict_unmodified_closure: bool = False,
) -> dict[str, Any]:
    """合并 ``fxapk.ebpf-events.v1`` JSONL 并可选执行 5-tuple/UID PCAP 关联。

    当且仅当目标 UID 具备独占 5-tuple 双向非私网业务载荷时，才提升为可归因证据并合并端点；
    单向、仅连接或共享 5-tuple 记录保持 ``review_only=True``。严守 ``closure_status_effect="none"``：
    绝不新建或抬高 ``capture_quality``，仅在既有 ``capture_quality`` 上保留向下粘滞的
    ``modified-runtime`` / ``wrapper`` / ``unknown`` 审计边界：粘滞约束落在 eBPF 回执与质量字典的
    显式粘滞键上，由闭环求值按样本绑定向下施加；轮次原始记录不改写。
    绝不修改调用方传入的 ``base_sockets``，绝不保留或输出 TLS 明文/密钥/SNI。绝不抛。
    """
    from copy import deepcopy
    from fxapk.core.closure import evaluate_capture_quality, refresh_visibility_snapshot
    from fxapk.dynamic.capabilities import offline_ebpf_capability_summary
    from fxapk.dynamic.ebpf_ingest import (
        EBPF_EVENTS_SCHEMA,
        endpoints_from_ebpf,
        ingest_ebpf_file,
    )

    stats: dict[str, Any] = {
        "status": "rejected",
        "reason": "",
        "closure_status_effect": "none",
        "review_only": True,
        "merged": 0,
        "new_leads": 0,
        "ebpf_target_events": 0,
        "ebpf_endpoints": 0,
    }
    correlation_requested = pcap_remotes is not None or base_sockets is not None
    prior_sticky_which, prior_sticky_variant = prior_sticky = _prior_ebpf_sticky(report)
    try:
        binding_err = _validate_ebpf_report_binding(report, provenance)
        if binding_err is not None:
            logger.warning(
                "[merge] eBPF 报告身份绑定未通过：reason=%s path=%s",
                binding_err,
                _path_log_tag(ebpf_path),
            )
            gaps = [binding_err]
            receipt: dict[str, Any] = {
                "schema": EBPF_EVENTS_SCHEMA,
                "status": "rejected",
                "reason": binding_err,
                "closure_status_effect": "none",
                "review_only": True,
                "exclusive_uid_ownership_verified": False,
                "provenance_verified": False,
                "unmodified_runtime": False,
                "eligible_for_attribution": False,
                "gaps": gaps,
                "capabilities": offline_ebpf_capability_summary(
                    provenance_verified=False,
                    unmodified_runtime=False,
                ),
            }
            if correlation_requested:
                rej = {
                    "pcap_ebpf_used": False,
                    "pcap_correlation_status": "rejected",
                    "pcap_correlation_reason": binding_err,
                }
                receipt.update(rej)
                stats.update(rej)
            _carry_ebpf_sticky(receipt, prior_sticky)
            report.meta["runtime_ebpf_ingest"] = receipt
            stats["reason"] = binding_err
            return stats

        result = ingest_ebpf_file(ebpf_path, provenance, limits=limits)
        receipt = result.to_receipt()
        stats["status"] = result.status
        stats["reason"] = result.reason
        stats["review_only"] = result.review_only
        stats["ebpf_target_events"] = len(result.target_events)

        if result.eligible_for_attribution:
            ebpf_eps = endpoints_from_ebpf(result)
            if ebpf_eps:
                merged_res = merge_runtime_endpoints(report, ebpf_eps)
                stats["ebpf_endpoints"] = len(ebpf_eps)
                stats["merged"] = int(merged_res.get("merged", 0))
                stats["new_leads"] = int(merged_res.get("new_leads", 0))
                existing_q = report.meta.get("capture_quality")
                q_variant = str(existing_q.get("runtime_variant") or "") if isinstance(existing_q, Mapping) else ""
                q_sticky_variant = (
                    str(existing_q.get("sticky_runtime_variant") or "") if isinstance(existing_q, Mapping) else ""
                )
                existing_variant = str(report.meta.get("runtime_variant") or "")
                prov_variant = str(provenance.runtime_variant or "")
                if "modified-runtime" in (prov_variant, existing_variant, q_variant, q_sticky_variant, prior_sticky_variant):
                    effective_variant = "modified-runtime"
                else:
                    effective_variant = existing_variant or prov_variant or "original-runtime"
                if existing_variant or effective_variant == "modified-runtime" or prov_variant:
                    report.meta["runtime_variant"] = effective_variant
                identity = report.meta.get("capture_apk_identity")
                existing_which = (
                    str(identity.get("which"))
                    if isinstance(identity, Mapping) and identity.get("which")
                    else ""
                )
                q_which = str(existing_q.get("capture_apk_identity_which") or "") if isinstance(existing_q, Mapping) else ""
                q_sticky_which = (
                    str(existing_q.get("sticky_capture_apk_identity_which") or "")
                    if isinstance(existing_q, Mapping)
                    else ""
                )
                prov_which = str(provenance.apk_identity_which or "")
                if "unknown" in (existing_which, q_which, q_sticky_which, prov_which, prior_sticky_which):
                    which = "unknown"
                elif "wrapper" in (existing_which, q_which, q_sticky_which, prov_which, prior_sticky_which):
                    which = "wrapper"
                else:
                    which = existing_which or q_which or prov_which or "original"
                if which in ("unknown", "wrapper"):
                    receipt["sticky_capture_apk_identity_which"] = which
                if effective_variant == "modified-runtime":
                    receipt["sticky_runtime_variant"] = "modified-runtime"
                # A18：轮次原始记录（sequence_rounds/capture_rounds）是历史审计材料，绝不在合并时改写。
                # 粘滞约束落在 eBPF 回执与质量字典的显式粘滞键（sticky_runtime_variant /
                # sticky_capture_apk_identity_which）上，由闭环求值按报告样本绑定向下施加；
                # 其他样本/无样本绑定的轮次永远不会被当前报告采信。
                if isinstance(existing_q, Mapping):
                    updated_q: dict[str, Any] = deepcopy(dict(existing_q))
                    current_sample_sha = str(getattr(provenance, "sample_sha256", "") or "")
                    if len(current_sample_sha) == 64 and all(c in "0123456789abcdef" for c in current_sample_sha):
                        updated_q["sample_sha256"] = current_sample_sha
                    updated_q["runtime_variant"] = effective_variant
                    updated_q["capture_apk_identity_which"] = which
                    if effective_variant == "modified-runtime":
                        updated_q["sticky_runtime_variant"] = "modified-runtime"
                    if which in ("unknown", "wrapper"):
                        updated_q["sticky_capture_apk_identity_which"] = which
                    status_rank = {"failed": 0, "partial": 1, "complete": 2}
                    old_rank = status_rank.get(str(existing_q.get("dynamic_status") or ""))
                    evaluated = evaluate_capture_quality(
                        updated_q,
                        **({"strict_unmodified_closure": True} if strict_unmodified_closure else {}),
                    )
                    new_status = str(evaluated.get("dynamic_status") or "")
                    new_rank = status_rank.get(new_status, 99)
                    if old_rank is not None and new_rank < old_rank:
                        updated_q["dynamic_status"] = new_status
                        updated_q["reason"] = str(evaluated.get("reason") or updated_q.get("reason") or "")
                    if (
                        "sequence_business_evidence_status" in updated_q
                        and status_rank.get(str(evaluated.get("sequence_business_evidence_status") or ""), 99)
                        < status_rank.get(str(updated_q.get("sequence_business_evidence_status") or ""), -1)
                    ):
                        updated_q["sequence_business_evidence_status"] = evaluated[
                            "sequence_business_evidence_status"
                        ]
                    if (
                        "sequence_collection_status" in updated_q
                        and status_rank.get(str(evaluated.get("sequence_collection_status") or ""), 99)
                        < status_rank.get(str(updated_q.get("sequence_collection_status") or ""), -1)
                    ):
                        updated_q["sequence_collection_status"] = evaluated["sequence_collection_status"]
                    # 引用只收紧不放宽：重算口径可能与既有质量不同（如既有为严格口径），
                    # 证明引用取交集、未完成引用取并集，不凭重算多出证明或抹掉缺口。
                    evaluated_proof = evaluated.get("proof_round_refs")
                    if "proof_round_refs" in updated_q:
                        prior_proof = updated_q["proof_round_refs"]
                        # 证明引用与 sequence_rounds 由同一次序列求值成对写入：重算给不出引用
                        # （质量里没有可复核的序列）时，既有引用无从确认，一律清空。
                        updated_q["proof_round_refs"] = (
                            [ref for ref in prior_proof if ref in evaluated_proof]
                            if isinstance(prior_proof, list) and isinstance(evaluated_proof, list)
                            else []
                        )
                        if not updated_q["proof_round_refs"]:
                            # 收紧后已无证明引用：依赖证明的 complete 同步降为 partial（只降不升）。
                            for status_key in ("sequence_business_evidence_status", "dynamic_status"):
                                if updated_q.get(status_key) == "complete":
                                    updated_q[status_key] = "partial"
                    evaluated_gaps = evaluated.get("incomplete_round_refs")
                    if "incomplete_round_refs" in updated_q and isinstance(evaluated_gaps, list):
                        prior_gaps = updated_q["incomplete_round_refs"]
                        updated_q["incomplete_round_refs"] = evaluated_gaps + [
                            ref
                            for ref in (prior_gaps if isinstance(prior_gaps, list) else [])
                            if ref not in evaluated_gaps
                        ]
                    if updated_q.get("dynamic_status") == "complete" and (
                        which == "unknown"
                        or (
                            strict_unmodified_closure
                            and (effective_variant == "modified-runtime" or which == "wrapper")
                        )
                    ):
                        updated_q["dynamic_status"] = "partial"
                    report.meta["capture_quality"] = updated_q
                    refresh_visibility_snapshot(report.meta)

        if correlation_requested:
            if result.status == "rejected":
                corr = {
                    "pcap_ebpf_used": False,
                    "pcap_correlation_status": "rejected",
                    "pcap_correlation_reason": result.reason,
                }
            else:
                corr = _correlate_ebpf_with_pcap(
                    result,
                    provenance,
                    pcap_remotes=pcap_remotes,
                    base_sockets=base_sockets,
                )
                if corr.get("pcap_ebpf_used") and isinstance(receipt.get("capabilities"), dict):
                    receipt["capabilities"]["pcap_correlation_granted"] = True
            receipt.update(corr)
            stats.update(corr)

        _carry_ebpf_sticky(receipt, prior_sticky)
        report.meta["runtime_ebpf_ingest"] = receipt
        logger.info(
            "[merge] eBPF 回执已写入：status=%s reason=%s review_only=%s target_events=%d endpoints=%d",
            stats["status"],
            stats["reason"],
            stats["review_only"],
            stats["ebpf_target_events"],
            stats["ebpf_endpoints"],
        )
    except Exception:  # noqa: BLE001 - eBPF 合并失败不得破坏主报告
        stats["status"] = "rejected"
        stats["reason"] = "ebpf_merge_error"
        logger.exception("[merge] eBPF 合并异常：%s", _path_log_tag(ebpf_path))
    return stats


class _RuntimeMergeStep(NamedTuple):
    """一条运行时并回步骤：进度文案 + 消费者函数 + 子统计→顶层 stats 的键映射。"""

    progress: str
    func: Callable[[Report, str], dict[str, int]]
    # (顶层 stats 键, 子统计键)——子统计缺键按 0 补（与原手写 sub.get(k, 0) 一致）。
    stat_map: tuple[tuple[str, str], ...]


# merge_and_rerender 的运行时并回步骤表（表驱动，替代十几行手写 stats[x]=sub.get(x,0)）。
# 顺序即执行顺序，务必保持不变：端点/解密在前，Dead-Drop 二级 C2 复用已并入端点须在其后跑。
_RUNTIME_MERGE_STEPS: tuple[_RuntimeMergeStep, ...] = (
    _RuntimeMergeStep("复核配置运行时来源关联 ...", merge_config_addressing, (("addressing_bindings", "bindings"),)),
    # C5b：用静态/实测配方解密运行时信封报文，把明文端点并入（在端点并入之后、重渲之前）。
    _RuntimeMergeStep(
        "解密运行时信封报文 ...",
        decrypt_runtime_messages,
        (
            ("decrypted", "decrypted"),
            ("decrypt_failed", "failed"),
            ("plaintext_endpoints", "plaintext_endpoints"),
            ("live_recipe", "live_recipe"),
        ),
    ),
    # P1：运行时追踪（JS-bridge 暴露面/调用、敏感 API 实调）并回 + 确认静态发现。
    _RuntimeMergeStep(
        "并回运行时 JS-bridge / 敏感 API 追踪 ...",
        merge_runtime_traces,
        (("jsbridge_leads", "jsbridge_leads"), ("api_confirmed", "api_confirmed")),
    ),
    # P2：运行时登录态/明文凭据（OkHttp token/手机号、SharedPrefs 落地凭据）并回（含合规脱敏）。
    _RuntimeMergeStep(
        "并回运行时登录态/明文凭据 ...",
        merge_runtime_credentials,
        (
            ("credential_leads", "credential_leads"),
            ("credential_endpoints", "credential_endpoints"),
        ),
    ),
    # P2：运行时落地库（SQLCipher/SQLite）导出 → VICTIM_DATA 受害人物证（含合规脱敏 + SHA256 留存）。
    _RuntimeMergeStep(
        "并回运行时落地库受害人物证 ...",
        merge_runtime_databases,
        (("victim_leads", "victim_leads"), ("victim_databases", "victim_databases")),
    ),
    # 第二波：运行时剪贴板链上地址 → PAYMENT 类 Lead（资金流起点·运行时确认，is_runtime_seen）。
    _RuntimeMergeStep(
        "并回运行时剪贴板链上地址 ...",
        merge_runtime_clipboard,
        (("clipboard_leads", "clipboard_leads"),),
    ),
    # 第二波（最后）：无障碍远控目标银行清单 → REMOTE_CONTROL Lead / 回传 host 走 infra /
    # 手势序列产 Finding（不 Lead 化）。★ launch-only 抓不到，多数需引导式人工动态。
    _RuntimeMergeStep(
        "并回无障碍远控目标银行清单 ...",
        merge_runtime_remote_control,
        (("rc_leads", "rc_leads"), ("rc_gesture_count", "gesture_count")),
    ),
    # 第二波：Dead-Drop 二级真实 C2 从回包浮出（命令域名 → 回包 JSON）。在端点并回之后跑——
    # 复用已并入的端点/Lead，对 config/信封回包做关系分析，把二级 C2 标 secondary、调高优先级。
    _RuntimeMergeStep(
        "浮出 Dead-Drop 二级真实 C2 ...",
        resolve_dead_drop_c2,
        (("secondary_c2", "secondary_c2"),),
    ),
    # 通信会话时序重建：把运行时报文按 flow 时间戳串成会话物证（App↔服务器交互时间线）。
    _RuntimeMergeStep(
        "重建运行时通信会话时序 ...",
        merge_runtime_sessions,
        (("comm_sessions", "sessions"),),
    ),
)


def runtime_scope_verified(report: Report, payload: object, evidence_namespace: str) -> bool:
    """Reuse the APK/round/pass2 identity gate for offline projections."""
    identity = report.meta.get("capture_apk_identity", {})
    original = identity.get("original") if isinstance(identity, Mapping) else None
    sample_hash = original.get("sha256") if isinstance(original, Mapping) else None
    sample_bound = (isinstance(sample_hash, str) and len(sample_hash) == 64
                    and all(c in "0123456789abcdef" for c in sample_hash))
    rounds = report.meta.get("capture_rounds")
    round_bound = isinstance(rounds, list) and any(
        isinstance(row, Mapping) and row.get("sample_sha256") == sample_hash
        and evidence_namespace == "capture:" + str(row.get("runtime_report_sha256") or "")
        for row in rounds)
    pass2_sha = identity.get("pass2_runtime_report_sha256") if isinstance(identity, Mapping) else None
    pass2_bound = (
        isinstance(pass2_sha, str) and len(pass2_sha) == 64
        and all(c in "0123456789abcdef" for c in pass2_sha)
        and evidence_namespace == "capture:" + pass2_sha
    )
    runtime_hash = payload.sha256 if isinstance(payload, RuntimePayload) else ""
    which = identity.get("which") if isinstance(identity, Mapping) else None
    variant = payload.get("runtime_variant") if isinstance(payload, RuntimePayload) else None
    return bool(
        sample_bound and (round_bound or pass2_bound)
        and isinstance(identity, Mapping) and which in ("original", "wrapper")
        and isinstance(payload, RuntimePayload)
        and payload.get("package_name") == report.package_name
        and variant in ("original-runtime", "modified-runtime")
        and evidence_namespace == "capture:" + runtime_hash
    )


# 多轮/重复合并时缺口的严重度：先前轮次记下的缺口不得被后一轮的正常结局覆盖抹掉。
# 序关系与 join 见 fxapk.core.coverage_lattice；此处只做与既有持久化字典的适配。
def _retain_input_receipt(prior: object, current: dict[str, Any]) -> dict[str, Any]:
    """保留更严重（同级则更早）的读取缺口回执；无先前缺口时用本轮回执。"""
    p = StageReceipt.from_entry(prior, INPUT_GAP_RANK)
    kept = coverage_join(p, StageReceipt.from_entry(current, INPUT_GAP_RANK))
    if kept is not None and kept is p:
        return dict(prior)  # type: ignore[arg-type]
    return current


def _retain_merge_steps(prior: object, current: dict[str, dict[str, str]]) -> dict[str, dict[str, str]]:
    """逐子步骤保留更严重（同级则更早）的结局；先前轮次独有的步骤记录原样保留。"""
    merged: dict[str, dict[str, str]] = {
        name: dict(entry) for name, entry in prior.items()
        if isinstance(name, str) and isinstance(entry, Mapping)
    } if isinstance(prior, Mapping) else {}
    for name, entry in current.items():
        p = StageReceipt.from_entry(merged.get(name), STEP_GAP_RANK)
        if coverage_join(p, StageReceipt.from_entry(entry, STEP_GAP_RANK)) is not p or p is None:
            merged[name] = entry
    return merged


def merge_and_rerender(
    report: Report, endpoints: list[Endpoint] | None, out_dir: str, base: str = "report", *,
    formats: list[str] | None = None, on_progress: Callable[[str], None] | None = None,
    runtime_report_path: str | None = None, evidence_namespace: str | None = None,
    ebpf_events_path: str | None = None, ebpf_provenance: Any = None,
    pcap_remotes: Any = None, base_sockets: Any = None,
    strict_unmodified_closure: bool = False,
) -> dict[str, Any]:
    rr_path = runtime_report_path or str(Path(out_dir) / "runtime_report.json")
    with _runtime_payload_cache():
        verified = False
        if evidence_namespace:
            validate_ledger(report)
        payload = _read_runtime_payload(rr_path) if (endpoints is None or evidence_namespace) else None
        if evidence_namespace:
            verified = runtime_scope_verified(report, payload, evidence_namespace)
        with capture_scope(evidence_namespace, verified=verified):
            if endpoints is None:
                endpoints = load_runtime_endpoints(rr_path)
            elif evidence_namespace and not verified:
                for endpoint in endpoints:
                    for evidence in endpoint.evidences:
                        if evidence.source in {"runtime", "runtime-pcap"}:
                            evidence.source = "runtime-derived"
            return _merge_and_rerender(
                report, endpoints, out_dir, base, formats=formats,
                on_progress=on_progress, runtime_report_path=rr_path,
                ebpf_events_path=ebpf_events_path, ebpf_provenance=ebpf_provenance,
                pcap_remotes=pcap_remotes, base_sockets=base_sockets,
                strict_unmodified_closure=strict_unmodified_closure,
            )


def _merge_and_rerender(
    report: Report,
    endpoints: list[Endpoint],
    out_dir: str,
    base: str = "report",
    *,
    formats: list[str] | None = None,
    on_progress: Callable[[str], None] | None = None,
    runtime_report_path: str | None = None,
    ebpf_events_path: str | None = None,
    ebpf_provenance: Any = None,
    pcap_remotes: Any = None,
    base_sockets: Any = None,
    strict_unmodified_closure: bool = False,
) -> dict[str, Any]:
    """并入运行时端点后按 ``formats`` 重渲报告，覆盖 ``out_dir`` 下的首次产出。

    供 cli ``analyze --dynamic`` 在 capture 后调用：先 :func:`merge_runtime_endpoints`
    就地补全 report，再（C5b）用静态配方对 runtime_report.json 的信封报文
    :func:`decrypt_runtime_messages` 解密、把明文端点并入，最后惰性 import
    ``fxapk.report.{json,html}`` 覆盖写 ``out_dir/<base>.{json,html}``，使真·C2 与
    解密还原的接口契约都进入主线索清单与报告。

    Args:
        report: 主报告，就地被修改。
        endpoints: 运行时端点。
        out_dir: 报告输出目录（与 analyze 首次写出一致）。
        base: 报告文件名 base（APK 名去后缀）。**必须与静态首次写出同一 base**，否则静态
            写 ``<apk>.*`` 而重渲写 ``report.*`` 产两套报告。默认 ``"report"`` 仅兜底，
            调用方应显式传同一 base。
        formats: 要重渲的格式，默认 ``["html", "json"]``。
        on_progress: 可选进度回调。
        runtime_report_path: runtime_report.json 路径（含 messages 信封）；默认
            ``out_dir/runtime_report.json``。用于 C5b 解密。

    Returns:
        在 :func:`merge_runtime_endpoints` 统计基础上加 ``"report_paths"``（成功重渲的
        报告路径列表；单格式失败不计入、不致命）与 ``"decrypt_*"`` 解密统计。绝不抛。
    """
    out_path = Path(out_dir)

    _emit(on_progress, "并入运行时端点 ...")
    stats: dict[str, Any] = dict(merge_runtime_endpoints(report, endpoints))

    rr_path = runtime_report_path or str(out_path / "runtime_report.json")
    # per-call 缓存作用域：下面各消费者对同一 runtime_report.json 只读+解析一次（去 11× IO）。
    with _runtime_payload_cache():
        quality = merge_capture_quality(
            report,
            rr_path,
            strict_unmodified_closure=strict_unmodified_closure,
        )
        if quality:
            stats["capture_quality_status"] = quality.get("dynamic_status", "failed")
        caps = merge_capture_capabilities(report, rr_path)  # A1-3：能力计划快照 → report.meta
        if caps:
            stats["capture_capabilities_mode"] = caps.get("mode")
        variant = merge_runtime_variant(report, rr_path)  # P0-a：original/modified 轮标注 → report.meta
        if variant:
            stats["runtime_variant"] = variant
        merge_device_clock_skew(report, rr_path)
        payload = _read_runtime_payload(rr_path)
        report.meta["runtime_report_input"] = _retain_input_receipt(
            report.meta.get("runtime_report_input"), input_receipt(payload),
        )
        ui_observations = payload.get("ui_observations") if isinstance(payload, Mapping) else None
        if isinstance(ui_observations, list):
            existing = report.meta.get("ui_observations")
            merged_observations = [
                dict(item) for item in existing if isinstance(item, Mapping)
            ] if isinstance(existing, list) else []
            current_runtime_sha = payload.sha256 if isinstance(payload, RuntimePayload) else ""
            for observation_index, item in enumerate(ui_observations, 1):
                if not isinstance(item, Mapping):
                    continue
                observation = dict(item)
                observation["runtime_report_path"] = str(Path(rr_path).resolve())
                observation["runtime_report_sha256"] = current_runtime_sha
                if not any(observation.get(field) for field in ("round_id", "observation_id", "receipt_path", "path")):
                    observation["observation_id"] = f"runtime-ui-{observation_index}"
                key = (
                    observation["runtime_report_path"],
                    str(observation.get("round_id") or observation.get("observation_id") or
                        observation.get("receipt_path") or observation.get("path") or
                        len(merged_observations)),
                )
                merged_observations = [
                    prior for prior in merged_observations
                    if (str(prior.get("runtime_report_path") or ""),
                        str(prior.get("round_id") or prior.get("observation_id") or
                            prior.get("receipt_path") or prior.get("path") or -1)) != key
                ]
                merged_observations.append(observation)
            if merged_observations:
                report.meta["ui_observations"] = merged_observations
                stats["ui_observation_count"] = len(merged_observations)
        process_observations = (
            payload.get("process_observations") if isinstance(payload, Mapping) else None
        )
        if isinstance(process_observations, list):
            try:
                from fxapk.core.runtime_diagnostics import merge_process_observations

                merge_process_observations(
                    report, _stamp_process_observations(rr_path, process_observations),
                )
            except Exception:
                logger.exception("[merge] 运行时覆盖诊断并入失败")
        # ★每个子步骤的结局要能被下游分辨：`ok`（跑完了，可能没结果）/ `error`（崩了）。
        #   此前 `stats[dest]=sub.get(src,0)` 把两者压成同一个 0——「样本没有凭据」与
        #   「凭据解析器崩了」在报告里完全同形，而后者的正确处置是重跑而非结案。
        #   各 step 函数自身「绝不抛」的契约不变；这里兜的是它们兜不住的意外。
        step_status: dict[str, dict[str, str]] = {}
        for step in _RUNTIME_MERGE_STEPS:
            _emit(on_progress, step.progress)
            name = getattr(step.func, "__name__", str(step.func))
            try:
                if isinstance(payload, RuntimeReadFailure):
                    sub = {}
                    step_status[name] = {"status": "skipped", "reason": payload.reason}
                else:
                    sub = step.func(report, rr_path)
                    step_status[name] = {"status": "ok", "error_type": ""}
            except Exception as exc:  # noqa: BLE001 —— 一步崩了不阻断其余，但必须留痕
                sub = {}
                step_status[name] = {"status": "error", "error_type": type(exc).__name__}
                logger.exception("[merge] 运行时并回子步骤 %s 失败", name)
            for dest_key, src_key in step.stat_map:
                stats[dest_key] = sub.get(src_key, 0)
        # 落 meta 供出口读：数字仍在，但 status=error 时那些数字**不可用**（不是「零」）。
        report.meta["runtime_merge_steps"] = _retain_merge_steps(
            report.meta.get("runtime_merge_steps"), step_status,
        )

    if ebpf_events_path is not None:
        _emit(on_progress, "合并离线 eBPF 观测与 PCAP 关联回执 ...")
        ebpf_stats = merge_ebpf_events(
            report,
            ebpf_events_path,
            provenance=ebpf_provenance,
            pcap_remotes=pcap_remotes,
            base_sockets=base_sockets,
            strict_unmodified_closure=strict_unmodified_closure,
        )
        stats["ebpf_ingest_status"] = ebpf_stats.get("status", "rejected")
        stats["ebpf_ingest_reason"] = ebpf_stats.get("reason", "")
        stats["ebpf_review_only"] = bool(ebpf_stats.get("review_only", True))
        stats["ebpf_merged"] = ebpf_stats.get("merged", 0)
        stats["ebpf_new_leads"] = ebpf_stats.get("new_leads", 0)
        stats["ebpf_target_events"] = ebpf_stats.get("ebpf_target_events", 0)
        if "pcap_ebpf_used" in ebpf_stats:
            stats["pcap_ebpf_used"] = bool(ebpf_stats["pcap_ebpf_used"])
            stats["pcap_correlation_status"] = ebpf_stats.get("pcap_correlation_status", "")
            stats["pcap_correlation_reason"] = ebpf_stats.get("pcap_correlation_reason", "")

    if report.meta.get("runtime_observations_truncated"):
        raise ValueError("runtime_observation_budget_exceeded")

    _refresh_visibility(report, stats)

    report_paths, delivery = _rerender_reports(report, out_path, base, formats, on_progress)
    stats["report_paths"] = report_paths
    stats["report_delivery"] = delivery
    return stats


def _refresh_visibility(report: Report, stats: dict[str, Any]) -> None:
    # 可见性快照是**派生视图**，不是证据：merge 步骤刚写入 runtime_merged /
    # capture_quality / capture_signals / runtime_report_input，而它们正是 visibility 判定运行时
    # 那一维的输入。不重算，最终报告里就会 meta.runtime_merged=True 却 visibility.runtime='unavailable'
    # —— 同一个文件里自相矛盾，且 next_actions 还在建议"去抓包"。
    # assess 自带兜底、绝不抛，不破坏调用方「异常不外抛」的契约。
    try:
        # Reuse the shared writer so merge cannot erase confirmed visibility gaps from
        # reports whose raw metadata was trimmed outside the tool.
        from fxapk.core.closure import refresh_visibility_snapshot

        refresh_visibility_snapshot(report.meta)
        stats["visibility_refreshed"] = True
    except Exception:  # noqa: BLE001 - 重算失败不得影响已完成的合并
        logger.exception("[merge] 可见性重求值失败，保留分析期快照")


def record_runtime_report_not_listed(
    report: Report,
    out_dir: str,
    base: str = "report",
    *,
    formats: list[str] | None = None,
    on_progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """抓包 done/degraded 却未列出本次 runtime_report.json：记读取缺口回执并重渲主报告。

    不读取输出目录里的任何运行时文件（同名旧文件可能来自上一次运行或别的样本），
    不写端点、采集质量或并入标记；只让可见性如实反映「抓过、但本次没有可读的运行时输入」，
    而不是「纯静态、未做运行时观测」。
    """
    from fxapk.core.visibility import RUNTIME_REPORT_NOT_LISTED

    stats: dict[str, Any] = {}
    report.meta["runtime_report_input"] = _retain_input_receipt(
        report.meta.get("runtime_report_input"),
        {"status": "unavailable", "reason": RUNTIME_REPORT_NOT_LISTED, "scope": "json_ingestion_only"},
    )
    _refresh_visibility(report, stats)
    report_paths, delivery = _rerender_reports(report, Path(out_dir), base, formats, on_progress)
    stats["report_paths"] = report_paths
    stats["report_delivery"] = delivery
    return stats


def _rerender_reports(
    report: Report,
    out_path: Path,
    base: str,
    formats: list[str] | None,
    on_progress: Callable[[str], None] | None,
) -> tuple[list[str], Any]:
    """按 ``formats`` 重渲 json/html；单格式失败记入回执，PDF 不在此重渲（记 skipped）。"""
    fmts = list(formats) if formats else list(_DEFAULT_FORMATS)
    try:
        out_path.mkdir(parents=True, exist_ok=True)
    except OSError:
        logger.exception("[merge] 创建输出目录失败：%s", out_path)

    from fxapk.core.report_delivery import ReportDelivery

    report_paths: list[str] = []
    requested: list[str] = []
    written_formats: list[str] = []
    failed_formats: list[str] = []
    # 固定先 JSON 后 HTML；重复请求只写一次，单格式失败不阻断下一项。
    for fmt in ("json", "html"):
        if fmt not in fmts:
            continue
        requested.append(fmt)
        target = out_path / f"{base}.{fmt}"
        _emit(on_progress, f"重渲 {base}.{fmt} ...")
        try:
            if fmt == "json":
                from fxapk.report import json as report_json

                report_json.dump(report, str(target))
            else:
                publish_html_report(report, target)
        except Exception:  # noqa: BLE001 - 单格式失败只记入本次交付回执
            logger.exception("[merge] 重渲 %s 失败：%s", target.name, target)
            failed_formats.append(fmt)
        else:
            report_paths.append(str(target))
            written_formats.append(fmt)
    if "pdf" in fmts:
        requested.append("pdf")

    delivery = ReportDelivery(
        tuple(requested),
        tuple(written_formats),
        tuple(failed_formats),
        ("pdf",) if "pdf" in fmts else (),
    )
    return report_paths, delivery


def publish_html_report(report: Report, target: Path) -> None:
    """渲染到同目录、本次独占创建的短名私有暂存文件，写完整后再原子替换 ``target``。

    暂存文件名独立于最终文件名（``.fxapk-html-<pid>-<uuid8>.tmp``）：再长的合法
    最终文件名也不会把暂存名顶过文件系统名字长度上限。暂存文件以 O_CREAT|O_EXCL
    配 0o600 从创建即私有（POSIX；Windows 保留独占创建与原子替换，权限隔离以目录
    ACL 为准），替换的是目录项——POSIX 下目标名称指向暂存 inode，权限保持受限。
    渲染或写入中途失败时只删除本次创建的那个暂存文件：``target`` 保持上一次完整
    发布的内容（或仍不存在），旁文件哈希因此只会对应完整产物；``target`` 若是别的
    文件的硬链接/别名，被链接的那份文件不会被改写。
    """
    from fxapk.core import atomic as core_atomic
    from fxapk.report import html as report_html

    target = Path(target)
    core_atomic._ensure_private_directory(target.parent)
    staging: Path | None = None
    descriptor: int | None = None
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        for _attempt in range(16):
            candidate = target.parent / f".fxapk-html-{os.getpid()}-{uuid4().hex[:8]}.tmp"
            try:
                descriptor = os.open(candidate, flags, 0o600)
            except FileExistsError:
                # 名字为随机 uuid8，碰撞几乎总是并发实例或残留文件；诊断只记计数，
                # 不含路径（目录名可能含用户/项目信息），便于排查连续碰撞耗尽重试。
                logger.debug("[merge] HTML 暂存文件名碰撞，重新生成（第 %d 次）", _attempt + 1)
                continue
            staging = candidate
            break
        if staging is None or descriptor is None:
            raise OSError(errno.EEXIST, f"cannot allocate unique HTML staging file: {target}", str(target))
        os.close(descriptor)
        descriptor = None
        # 独占创建完成：名字归本次写出所有，清理时不会误删别人的文件。
        # 渲染管线按 str 路径接口写文本（utf-8 契约与 report/html.render 一致）。
        report_html.render(report, str(staging))
        with open(staging, "rb+") as stream:
            os.fsync(stream.fileno())
        core_atomic._replace_temp(staging, target)
        staging = None
    except BaseException:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                logger.debug("[merge] 关闭 HTML 暂存文件失败", exc_info=True)
        if staging is not None:
            try:
                staging.unlink(missing_ok=True)
            except OSError:
                logger.debug("[merge] 清理 HTML 暂存文件失败：%s", staging, exc_info=True)
        raise


__all__ = [
    "load_runtime_endpoints",
    "merge_capture_capabilities",
    "merge_capture_quality",
    "merge_ebpf_events",
    "merge_runtime_endpoints",
    "decrypt_runtime_messages",
    "merge_runtime_traces",
    "merge_runtime_credentials",
    "merge_runtime_databases",
    "merge_runtime_clipboard",
    "merge_runtime_remote_control",
    "resolve_dead_drop_c2",
    "merge_and_rerender",
    "publish_html_report",
    "record_runtime_report_not_listed",
]

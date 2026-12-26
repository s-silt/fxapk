"""联网富化执行：两遍富化编排、主动/被动门控、富化器→端点调用与统计聚合。

从 pipeline.py 物理拆出（纯搬移、逻辑不变）：这一簇负责挑「建议调证」端点、按端点并发跑富化器、
两遍（归属→定辖区→境外被动取证）编排、以及 --mode 的主动/被动门控。pipeline 在 _stage_enrich
里调用 _enrichment_targets / _run_enrichment / _mode_gate。
"""

from __future__ import annotations

import hashlib
import inspect
import json
import logging
import math
import os
import threading
import time
from contextlib import contextmanager

import psutil
import requests
from collections.abc import Iterable, Mapping
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from typing import TYPE_CHECKING, cast

from fxapk.core import forensic, infra
from fxapk.core.models import (
    ANALYSIS_MODE_AUTHORIZED_ACTIVE,
    ANALYSIS_MODE_PASSIVE,
    Endpoint,
    EnrichmentResult,
    EvidenceScope,
    OBSERVED_CONTACT_SOURCES,
    endpoint_value_matches_kind,
)
from fxapk.core.registry import BaseEnricher, deferred_to_case_close
from fxapk.core.enrichment_budget import EnrichmentBudget
from fxapk.core.source_status import provider_payload_if_hit
from fxapk.core.admission import admitted_refs, evaluate_usage
from fxapk.core.observations import evidence_identity
from fxapk.core.textutil import host_is_private

if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)


#: 富化并发度：按端点并发跑富化器（I/O 密集，瓶颈是 whois/rdap 的 ~30s 超时串行累加）。
#: 默认 8 个 worker。每个端点由单一 worker 串行跑其匹配的全部富化器，故同一 ep.enrichment
#: 无并发写竞争；只有跨端点共享的 provider 统计需加锁聚合。
ENRICH_MAX_WORKERS = 8

#: 普通 ``analyze`` 的按供应商调用预算。HAPI/ICP 是额度型源，单 APK 最多查 20 个；
#: Shodan 另由 ``case_close_only`` 门限制到结案目标集，不在普通静态分析消耗额度。
DEFAULT_ANALYZE_PROVIDER_LIMITS: dict[str, int] = {"icp": 20}


class ProviderResponseError(RuntimeError):
    """Sanitized marker for provider-declared errors in HTTP 200 responses."""


def _endpoint_runtime_observed(endpoint: Endpoint) -> bool:
    """端点是否有 observed-contact 级运行时实连证据。"""
    return any(
        evidence.scope is EvidenceScope.CASE_EVIDENCE
        and str(evidence.source) in OBSERVED_CONTACT_SOURCES
        for evidence in admitted_refs(endpoint.evidences, "passive_enrichment")
    )


def _http_status_code(exc: Exception) -> int | None:
    """取异常携带的 HTTP 状态码；无则 None。

    ``not isinstance(value, bool)``：``bool`` 是 ``int`` 子类，某些 mock 会把
    ``status_code`` 设成 True/False，不排掉会变成 ``http_True``。
    """
    response = getattr(exc, "response", None)
    value = getattr(response, "status_code", None)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def safe_error_type(exc: Exception) -> str:
    """把富化失败归成**稳定、可公开**的分类码。

    富化器的异常来自联网查第三方 API，消息里可能夹带完整 URL（含 API key）、
    响应正文、代理地址。落进 ``EnrichmentResult.error`` 就会进报告 JSON 与
    ``enricher_status``，因此对外只给分类码，异常原文留日志。

    分类顺序有意义，勿调换：``UnicodeError`` 是 ``ValueError`` 子类，但语义是**请求侧**
    编码失败（如非 latin-1 的 key/header 塞进 HTTP 头），不是响应解析失败——放到
    ``ValueError`` 之后会误报成 ``parse_error``，把病根指向错误方向。
    """
    from fxapk.enrichers._rate_limit import RequestThrottled
    if isinstance(exc, RequestThrottled):
        return "local_rate_limit"
    status_code = _http_status_code(exc)
    if status_code is not None:
        return f"http_{status_code}"
    if isinstance(exc, requests.Timeout):
        return "timeout"
    # 内置 TimeoutError（socket.timeout 在 3.10+ 就是它的别名）也归 timeout：
    # 富化器既有走 requests 的，也有走 socket / DoH 的，两条路的超时对调用方是同一件事。
    if isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, ProviderResponseError):
        return "provider_response_error"
    if isinstance(exc, UnicodeError):
        return "request_encoding_error"
    if isinstance(exc, ValueError):
        return "parse_error"
    return type(exc).__name__


def _enrichment_targets(endpoints: list[Endpoint]) -> list[Endpoint]:
    """筛出"高度可疑"端点（域名/IP 且 infra 分级为"建议调证"）作为联网富化目标。

    只对疑似 App 自有服务/C2 的域名/IP 查 WHOIS/ICP/ASN；已知第三方基础设施/SDK/CDN
    （无需调证）、私网/回环 IP / 行情代码伪域名（待核）都不查。这正是"最后只对高度可疑的查、
    而不是有一个查一个"：省时（网络受限不被 infra 域名拖死、不误查 127.0.0.1）+ 聚焦调证。

    ★域名走 :func:`infra.effective_advice` 而不是裸 ``classify_domain``：后者不叠加来源可信度
      档（``tier``），于是「仅见于第三方库文件 / 超大字符串表、终判已被压到待核」的端点在这里
      仍被算成最高档、照样发起联网查询。``effective_advice`` 的 docstring 自己写着「目标筛选
      须与最终 Lead 研判用同一套判据，避免判据漂移」——这一行此前正是它要防的那种漂移。
      tier 由 analyze 阶段的抽取器写进 ``enrichment``、``_dedup_endpoints`` 合并，本函数跑在
      enrich 阶段，读得到。

    ★IP 走 :func:`infra.effective_ip_advice`：保留 IP 自身判据，同时把仅见于第三方库/超大
      字符串表的纯静态 IP 压到待核，避免成千上万公共节点触发 ASN/RDAP/测绘查询。设备上真连过
      的 observed-contact IP 不受该来源档限制。
    """
    targets: list[Endpoint] = []
    for ep in endpoints:
        decision = dict(evaluate_usage(ep.evidences, "passive_enrichment"))
        admission = ep.enrichment.get("evidence_admission")
        if not isinstance(admission, dict):
            admission = {}
            ep.enrichment["evidence_admission"] = admission
        if ep.is_private or (ep.kind == "domain" and host_is_private(ep.value)):
            decision["state"] = "blocked"
            decision["reason_codes"] = sorted(
                {*(decision.get("reason_codes") or ()), "private_or_internal_endpoint"}
            )
            admission["passive_enrichment"] = decision
            continue
        admission["passive_enrichment"] = decision
        if decision["state"] != "allowed":
            continue
        runtime_observed = _endpoint_runtime_observed(ep)
        if ep.kind == "domain":
            advice = (
                infra.classify_domain(ep.value)[0]
                if runtime_observed
                else infra.effective_advice(ep.value, ep.enrichment.get("tier"))
            )
        elif ep.kind == "ip":
            context = " ".join(
                (ev.snippet or "") for ev in admitted_refs(ep.evidences, "passive_enrichment")
            )
            advice = infra.effective_ip_advice(
                ep.value,
                ep.enrichment.get("tier"),
                context=context,
                runtime_observed=runtime_observed,
            )
        else:
            continue  # 非 domain/ip 本就不被 WHOIS/ICP/ASN 路由
        if advice == infra.ADVICE_INVESTIGATE:
            targets.append(ep)
    return sorted(targets, key=lambda ep: (ep.kind, ep.value.casefold(), ep.value))


def _low_tier_static_suppressed(endpoint: Endpoint) -> bool:
    """是否仅因低可信静态来源档而被排除出普通联网目标。"""
    tier = endpoint.enrichment.get("tier")
    if (
        endpoint.kind not in ("domain", "ip")
        or tier not in (infra.TIER_LIBRARY_FILE, infra.TIER_BULK_STRING)
        or _endpoint_runtime_observed(endpoint)
    ):
        return False
    if endpoint.kind == "domain":
        return (
            infra.classify_domain(endpoint.value)[0] == infra.ADVICE_INVESTIGATE
            and infra.effective_advice(endpoint.value, tier) != infra.ADVICE_INVESTIGATE
        )
    context = " ".join((evidence.snippet or "") for evidence in endpoint.evidences)
    base_advice = infra.classify_ip(endpoint.value, context=context)[0]
    return (
        base_advice == infra.ADVICE_INVESTIGATE
        and infra.effective_ip_advice(endpoint.value, tier, context=context)
        != infra.ADVICE_INVESTIGATE
    )


def _enrich_endpoints(
    endpoints: list[Endpoint],
    enrichers: list[BaseEnricher],
    *,
    gate: "Callable[[Endpoint, BaseEnricher], bool] | None" = None,
) -> list[dict]:
    """对每个端点按 applies_to 跑匹配的富化器，结果写入 endpoint.enrichment[provider]。

    ``gate``（可选）：额外的 (端点, 富化器)→bool 谓词，返回 False 则跳过该富化器（不计入统计）。
    不传则对匹配 applies_to 的富化器全跑（向后兼容；本仓当前富化器均不直连目标业务服务，
    但会把目标标识提交给第三方数据源，DNS 查询还可能被解析服务或权威 DNS 观察）。

    按端点并发（``ThreadPoolExecutor``，worker 数 = ``ENRICH_MAX_WORKERS``）：富化是
    I/O 密集（whois/rdap 单次可达 ~30s 超时），串行双重循环单包可达 7 分钟，按端点并发
    把这些超时叠在一起跑而非顺序累加。

    并发不变量：
    - 每个端点由**单一** worker 串行跑其匹配的全部富化器 → 同一 ``ep.enrichment``
      无并发写竞争；端点之间互不共享 enrichment dict。
    - ``endpoints`` 列表**原地不动、顺序不变**（只就地写 ``ep.enrichment``，绝不重排）。
    - 跨端点共享的 provider 统计用锁聚合，``attempted/ok/no_record/failed/typical_error`` 准确。
    - ip-api 免费档限速由 ``_ipinfo`` 内部的进程级线程安全限速器担保（asn 单查走 45/min·1.4s 闸、
      dns 批量走 /batch 15/min·4.0s 独立闸）——并发下仍是全局闸，本层只管并发分发。

    返回每个富化器的聚合状态 [{provider, attempted, ok, no_record, failed, typical_error}]，
    使富化器层的系统性失败（如某 provider 全部失败）在报告里透明可见，
    而非打散进各 endpoint 难以察觉。
    """
    stats: dict[str, dict] = {}
    stats_lock = threading.Lock()

    def enrich_one(ep: Endpoint) -> None:
        _run_enrichers_on_endpoint(ep, enrichers, stats, stats_lock, gate)

    def on_unstarted(pending: list[Endpoint]) -> None:
        _skip_unstarted_endpoints(pending, enrichers)

    _dispatch_bounded(endpoints, enrich_one, on_unstarted)
    return list(stats.values())


_SLEEP_SLICE_SECONDS = 0.05
_real_sleep = time.sleep
_cancel_window_depth = 0
_cancel_window_lock = threading.Lock()
_admission_lock = threading.Lock()
_cancel_sleep = threading.Event()


def _request_cancel() -> None:
    with _admission_lock:
        _cancel_sleep.set()


def wait_interruptible(seconds: float) -> None:
    """富化调度期间可被取消打断的等待，不改写 ``time.sleep``。

    调度窗口内按短片等 ``_cancel_sleep``：Windows 上 ``_thread.interrupt_main`` 不会提前
    结束正在进行的等待，工作线程也收不到这个中断，取消只能靠事件。窗口外、非法时长或
    ``time.sleep`` 已被外部替身替换时，直接调用当前的 ``time.sleep``。
    """
    sleep = time.sleep
    if (
        sleep is not _real_sleep
        or _cancel_window_depth == 0
        or isinstance(seconds, bool)
        or not isinstance(seconds, (int, float))
        or seconds <= 0
    ):
        sleep(seconds)
        return
    deadline = time.monotonic() + float(seconds)
    try:
        while True:
            remaining = deadline - time.monotonic()
            if _cancel_sleep.is_set():
                raise KeyboardInterrupt
            if remaining <= 0:
                return
            _cancel_sleep.wait(min(_SLEEP_SLICE_SECONDS, remaining))
    except KeyboardInterrupt:
        _request_cancel()
        raise


def raise_if_cancelled() -> None:
    """富化调度窗口内已请求取消时抛 ``KeyboardInterrupt``；窗口外不做任何事。"""
    if _cancel_window_depth and _cancel_sleep.is_set():
        raise KeyboardInterrupt


@contextmanager
def _interruptible_sleep():
    """标记富化调度窗口；窗口内 ``wait_interruptible`` 响应取消。不改写 ``time.sleep``。"""
    global _cancel_window_depth
    with _cancel_window_lock:
        _cancel_window_depth += 1
    try:
        yield
    finally:
        with _cancel_window_lock:
            _cancel_window_depth -= 1


def _dispatch_on_caller(
    endpoints: list[Endpoint],
    run_one: "Callable[[Endpoint], None]",
    on_unstarted: "Callable[[list[Endpoint]], None] | None",
) -> None:
    """单 worker 时在调用线程上执行。长 sleep 可被取消，并结束本次新拉起的子进程。"""
    baseline = _live_child_pids()
    pending = list(endpoints)
    try:
        with _interruptible_sleep():
            try:
                while pending:
                    run_one(pending.pop(0))
            except KeyboardInterrupt:
                _request_cancel()
                _terminate_new_children(baseline)
                if on_unstarted is not None:
                    on_unstarted(pending)
                raise
    except KeyboardInterrupt:
        _request_cancel()
        _terminate_new_children(baseline)
        raise


def _wait_bounded(pending: set) -> tuple:
    """真实 wait 带短超时，主线程才能在片间看见 KeyboardInterrupt。测试替身沿用原签名。"""
    if "timeout" in inspect.signature(wait).parameters:
        return wait(pending, timeout=_SLEEP_SLICE_SECONDS, return_when=FIRST_COMPLETED)
    return wait(pending, return_when=FIRST_COMPLETED)


def _dispatch_bounded(
    endpoints: list[Endpoint],
    run_one: "Callable[[Endpoint], None]",
    on_unstarted: "Callable[[list[Endpoint]], None] | None" = None,
) -> None:
    """Share bounded admission across single- and two-phase enrichment."""
    if not endpoints:
        return
    _cancel_sleep.clear()
    workers = max(1, min(ENRICH_MAX_WORKERS, len(endpoints)))
    # 一个端点窗口放在调用线程上。多端点仍用线程池；wait_interruptible 看取消事件，避免退出时一直 join。
    if workers == 1:
        _dispatch_on_caller(endpoints, run_one, on_unstarted)
        return
    baseline = _live_child_pids()
    remaining = iter(endpoints)
    with _interruptible_sleep():
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="enrich") as pool:
            pending: set = set()
            owner: dict = {}
            window = workers * 2
            try:
                while True:
                    while len(pending) < window and not _cancel_sleep.is_set():
                        try:
                            endpoint = next(remaining)
                        except StopIteration:
                            break
                        future = pool.submit(run_one, endpoint)
                        pending.add(future)
                        owner[future] = endpoint
                    if not pending:
                        break
                    done, pending = _wait_bounded(pending)
                    for future in done:
                        owner.pop(future, None)
                        # Unexpected gate/scheduler errors stop further dispatch.
                        # Already admitted work may finish; no automatic retry.
                        future.result()
            except KeyboardInterrupt:
                _request_cancel()
                _terminate_new_children(baseline)
                skipped = list(remaining)
                for future in pending:
                    if future.cancel():
                        endpoint = owner.get(future)
                        if endpoint is not None:
                            skipped.append(endpoint)
                if on_unstarted is not None:
                    on_unstarted(skipped)
                raise


def _stat(stats: dict[str, dict], provider: str) -> dict:
    """取/建某 provider 的统计条目（调用方须持 stats 的锁）。"""
    return stats.setdefault(
        provider,
        {
            "provider": provider,
            "attempted": 0,
            "ok": 0,
            "no_record": 0,
            "failed": 0,
            "typical_error": None,
        },
    )


def _live_child_pids() -> set[int]:
    """当前进程已经拉起的子进程。取消时只结束这次调用新出现的那些。"""
    try:
        return {proc.pid for proc in psutil.Process().children(recursive=True)}
    except psutil.Error:
        return set()


def _terminate_new_children(before: set[int]) -> None:
    """结束本次富化新拉起的子进程并等待退出。不把仍在运行的线程标成已终止。"""
    try:
        procs = [proc for proc in psutil.Process().children(recursive=True) if proc.pid not in before]
    except psutil.Error:
        return
    for proc in procs:
        try:
            proc.kill()
        except psutil.NoSuchProcess:
            continue
        except psutil.Error as exc:
            logger.warning("[enrich] 无法结束富化子进程 pid=%s：%s", proc.pid, type(exc).__name__)
    deadline = time.monotonic() + 2.0
    for proc in procs:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            proc.wait(timeout=remaining)
        except psutil.NoSuchProcess:
            continue
        except (psutil.TimeoutExpired, psutil.Error, KeyboardInterrupt) as exc:
            logger.warning("[enrich] 富化子进程 pid=%s 未确认退出：%s", proc.pid, type(exc).__name__)


def _record_cancel(endpoint: Endpoint, provider: str, status: str) -> None:
    """取消回执改来源状态。已有载荷进入历史，不再留在当前槽位。"""
    _retire_provider_observation(endpoint, provider, reason="cancelled")
    _stamp_latest_retirement(endpoint, provider, "cancelled")
    _record_source_status(endpoint, provider, status)
    raw = endpoint.enrichment.get("source_status")
    if isinstance(raw, dict):
        entry = raw.get(provider)
        if isinstance(entry, dict):
            entry["reason"] = "cancelled"


def _skip_later_enrichers(endpoint: Endpoint, enrichers: list[BaseEnricher], index: int) -> None:
    for later in enrichers[index + 1:]:
        if endpoint.kind not in (getattr(later, "applies_to", []) or []):
            continue
        _record_cancel(endpoint, _provider_name(later), "skipped")


def _skip_unstarted_endpoints(endpoints: list[Endpoint], enrichers: list[BaseEnricher]) -> None:
    for endpoint in endpoints:
        for enricher in enrichers:
            if endpoint.kind not in (getattr(enricher, "applies_to", []) or []):
                continue
            _record_cancel(endpoint, _provider_name(enricher), "skipped")


def _record_source_status(
    endpoint: Endpoint,
    provider: str,
    status: str,
    *,
    error_type: str | None = None,
) -> None:
    raw = endpoint.enrichment.setdefault("source_status", {})
    if not isinstance(raw, dict):
        raw = {}
        endpoint.enrichment["source_status"] = raw
    entry = {"status": status}
    if error_type:
        entry["error_type"] = error_type
    raw[provider] = entry


_HISTORY_KEY = "enrichment_history"


def _copy_json_object(value: object) -> dict[str, object] | None:
    if not isinstance(value, Mapping):
        return None
    try:
        copied = _strict_json_copy(value, set())
    except (TypeError, ValueError):
        return None
    return copied if isinstance(copied, dict) else None


def _history_has_payload(history: list[object], provider: str, payload: dict[str, object]) -> bool:
    for item in history:
        if (
            isinstance(item, dict)
            and item.get("provider") == provider
            and item.get("payload") == payload
        ):
            return True
    return False


def _retire_provider_observation(endpoint: Endpoint, provider: str, *, reason: str) -> None:
    """把当前 provider 载荷移入 enrichment_history。没有旧载荷时不造记录，复制失败则保留原值。"""
    current = endpoint.enrichment.get(provider)
    if not isinstance(current, Mapping):
        endpoint.enrichment.pop(provider, None)
        return
    payload = _copy_json_object(current)
    if payload is None:
        logger.warning("旧观察无法归档，保留当前载荷：provider=%s", provider)
        return
    if not payload:
        endpoint.enrichment.pop(provider, None)
        return
    status_map = endpoint.enrichment.get("source_status")
    outcome: dict[str, object] = {"status": "unknown"}
    if isinstance(status_map, dict):
        copied_outcome = _copy_json_object(status_map.get(provider))
        if copied_outcome:
            outcome = copied_outcome
    observed = payload.get("observed_at")
    if not isinstance(observed, str) or not observed.strip():
        observed = "unknown"
    evidence = None
    raw_evidence = endpoint.enrichment.get("raw_response_evidence")
    if isinstance(raw_evidence, dict):
        evidence = _copy_json_object(raw_evidence.get(provider))
    history = endpoint.enrichment.get(_HISTORY_KEY)
    if not isinstance(history, list):
        history = []
        endpoint.enrichment[_HISTORY_KEY] = history
    if not _history_has_payload(history, provider, payload):
        identity = json.dumps(
            {"provider": provider, "payload": payload, "source_outcome": outcome},
            ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        )
        record: dict[str, object] = {
            "record_type": "retired_provider_observation",
            "provider": provider,
            "endpoint_kind": endpoint.kind,
            "endpoint_value": endpoint.value,
            "payload": payload,
            "source_outcome": outcome,
            "observed_at": observed,
            "invalidated_because": reason,
            "run_identity": "unknown",
            "observation_sha256": hashlib.sha256(identity.encode()).hexdigest(),
        }
        if evidence is not None:
            record["raw_response_evidence"] = evidence
        history.append(record)
    endpoint.enrichment.pop(provider, None)


def _stamp_latest_retirement(endpoint: Endpoint, provider: str, reason: str) -> None:
    """本轮刚归档、原因还是 superseded 的记录，在结果确定后改成实际原因。"""
    history = endpoint.enrichment.get(_HISTORY_KEY)
    if not isinstance(history, list):
        return
    for item in reversed(history):
        if not isinstance(item, dict) or item.get("provider") != provider:
            continue
        if item.get("invalidated_because") == "superseded":
            item["invalidated_because"] = reason
        return


def _record_provider_failure(
    endpoint: Endpoint,
    provider: str,
    *,
    error_type: str,
    message: str,
) -> None:
    # 失败没有可采纳的当前载荷。旧载荷先进入历史，再从当前槽位移除。
    _retire_provider_observation(endpoint, provider, reason="provider_exception")
    _stamp_latest_retirement(endpoint, provider, "provider_exception")
    _record_source_status(endpoint, provider, "failed", error_type=error_type)


def _strict_json_copy(value: object, active: set[int]) -> object:
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("provider payload contains a non-finite number")
        return value
    if isinstance(value, Mapping):
        identity = id(value)
        if identity in active:
            raise ValueError("provider payload contains a reference cycle")
        active.add(identity)
        try:
            copied: dict[str, object] = {}
            for key, item in value.items():
                if not isinstance(key, str):
                    raise TypeError("provider payload object keys must be strings")
                copied[key] = _strict_json_copy(item, active)
            return copied
        finally:
            active.discard(identity)
    if isinstance(value, (list, tuple)):
        identity = id(value)
        if identity in active:
            raise ValueError("provider payload contains a reference cycle")
        active.add(identity)
        try:
            return [_strict_json_copy(item, active) for item in value]
        finally:
            active.discard(identity)
    raise TypeError(f"provider payload contains unsupported {type(value).__name__}")


def _strict_provider_payload(value: Mapping[object, object]) -> dict[str, object]:
    """Return an isolated strict-JSON copy of one provider-owned object.

    The round trip rejects arbitrary nested objects, non-finite floats, and
    reference cycles before provider data enters a report or batch ledger.
    """

    copied = _strict_json_copy(value, set())
    if not isinstance(copied, dict):  # pragma: no cover - Mapping input guarantees this
        raise TypeError("provider payload must encode as a JSON object")
    encoded = json.dumps(
        copied,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    decoded = json.loads(encoded)
    if not isinstance(decoded, dict):  # pragma: no cover - dict input guarantees this
        raise TypeError("provider payload must encode as a JSON object")
    return decoded


def _run_enrichers_on_endpoint(
    ep: Endpoint,
    enrichers: list[BaseEnricher],
    stats: dict[str, dict],
    stats_lock: threading.Lock,
    gate: "Callable[[Endpoint, BaseEnricher], bool] | None" = None,
) -> None:
    """对单个端点**串行**跑匹配的富化器（applies_to + gate 过滤），就地写 ep.enrichment + 聚合 stats。

    在单一 worker 内调用：同一 ep.enrichment 无并发写竞争；跨端点共享的 stats 用锁聚合。
    """
    if not endpoint_value_matches_kind(ep.value, ep.kind):
        logger.debug("跳过富化：端点值不符合 kind=%s", ep.kind)
        return
    for index, enricher in enumerate(enrichers):
        applies_to = list(getattr(enricher, "applies_to", []) or [])
        if ep.kind not in applies_to:
            continue
        if gate is not None and not gate(ep, enricher):
            continue  # 门控谓词返回 False：跳过该富化器，不计统计
        provider = getattr(enricher, "name", "") or enricher.__class__.__name__

        with stats_lock:
            _stat(stats, provider)["attempted"] += 1

        try:
            from fxapk.core.response_evidence import capture_responses

            with capture_responses(getattr(enricher, "raw_response_dir", None)) as raw_responses:
                before_pids = _live_child_pids()
                try:
                    result = enricher.enrich(ep)
                    if _cancel_sleep.is_set():
                        raise KeyboardInterrupt
                except KeyboardInterrupt:
                    _terminate_new_children(before_pids)
                    _record_cancel(ep, provider, "failed")
                    with stats_lock:
                        _note_fail(_stat(stats, provider), "cancelled")
                    _skip_later_enrichers(ep, enrichers, index)
                    raise
                finally:
                    if getattr(enricher, "raw_response_dir", None) is not None:
                        ep.enrichment.setdefault("raw_response_evidence", {})[provider] = {
                            "artifacts": raw_responses,
                            "status": ("retained" if raw_responses and all(
                                item["status"] == "retained" for item in raw_responses
                            ) else "unavailable"),
                        }
        except Exception:  # noqa: BLE001 - 富化失败不阻塞主流程
            logger.exception("富化器执行异常：provider=%s endpoint=%s", provider, ep.value)
            _record_provider_failure(
                ep,
                provider,
                error_type="provider_exception",
                message="富化器异常",
            )
            with stats_lock:
                _note_fail(_stat(stats, provider), "富化器异常")
            continue

        if not isinstance(result, EnrichmentResult):
            logger.warning("富化器 %s 返回非法结果对象：%s", provider, type(result).__name__)
            _record_provider_failure(
                ep,
                provider,
                error_type="invalid_result_shape",
                message="enrich 返回非法结果对象",
            )
            with stats_lock:
                _note_fail(_stat(stats, provider), "invalid_result_shape")
            continue

        if (
            not isinstance(result.ok, bool)
            or not isinstance(result.data, Mapping)
            or (result.error is not None and not isinstance(result.error, str))
        ):
            logger.warning("富化器 %s 返回非对象 data：%s", provider, type(result.data).__name__)
            _record_provider_failure(
                ep,
                provider,
                error_type="invalid_result_data",
                message="invalid_result_data",
            )
            with stats_lock:
                _note_fail(_stat(stats, provider), "invalid_result_data")
            continue

        try:
            data = _strict_provider_payload(result.data)
        except Exception:  # noqa: BLE001 - provider-owned mapping access can raise arbitrarily
            logger.warning("富化器 %s 返回非严格 JSON data", provider)
            _record_provider_failure(
                ep,
                provider,
                error_type="invalid_result_payload",
                message="invalid_result_payload",
            )
            with stats_lock:
                _note_fail(_stat(stats, provider), "invalid_result_payload")
            continue
        explicit_non_hit = "_source_status" in data or bool(result.error or data.get("error"))
        if result.error:
            data.setdefault("error", result.error)
        status, error_type = _source_status_from_payload(data)
        if not result.ok and (status == "hit" or not explicit_non_hit):
            status = "failed"
            error_type = error_type or "provider_reported_failure"
        with _admission_lock:
            if _cancel_sleep.is_set():
                _record_cancel(ep, provider, "failed")
                with stats_lock:
                    _note_fail(_stat(stats, provider), "cancelled")
                _skip_later_enrichers(ep, enrichers, index)
                raise KeyboardInterrupt
            with stats_lock:
                st = _stat(stats, provider)
                if status == "hit":
                    st["ok"] += 1
                elif status == "no_record":
                    # 成功但零信息：显式标注，避免与"查到了"在报告里视觉混淆。
                    data.setdefault("note", "查询无结果")
                    st["no_record"] += 1
                elif status in {"skipped", "disabled"}:
                    st[status] = st.get(status, 0) + 1
                else:
                    _note_fail(st, error_type or result.error or "富化失败")
            if status != "hit":
                _retire_provider_observation(ep, provider, reason=status)
                _stamp_latest_retirement(ep, provider, status)
            else:
                _retire_provider_observation(ep, provider, reason="superseded")
                _stamp_latest_retirement(ep, provider, "replaced_by_hit")
                ep.enrichment[provider] = data
            _record_source_status(ep, provider, status, error_type=error_type)


def _note_fail(st: dict, msg: str) -> None:
    """记一次失败到 provider 统计（调用方须持 stats_lock）。"""
    st["failed"] += 1
    if not st["typical_error"]:
        st["typical_error"] = msg


# overseas 阶段的组内顺序（确定性排序；shodan/certs 均被动、互不依赖，固定序保证串行==并行逐字节一致）。
_OVERSEAS_ORDER = {"shodan": 0, "certs": 1}


def _enricher_phase(enricher: BaseEnricher) -> str:
    """富化器阶段（缺失/空 → 默认 attribution，兼容未标 phase 的旧富化器）。"""
    return getattr(enricher, "phase", "attribution") or "attribution"


def _classify_endpoint_jurisdiction(ep: Endpoint) -> str:
    """据第①遍富化结果判该端点基础设施辖区候选。绝不抛（失败→未知，保守）。"""
    e = ep.enrichment
    try:
        return forensic.classify_jurisdiction(
            ep.value,
            icp=provider_payload_if_hit(e, "icp"),
            rdap=provider_payload_if_hit(e, "rdap"),
            whois=provider_payload_if_hit(e, "whois"),
            dns=provider_payload_if_hit(e, "dns"),
            asn=provider_payload_if_hit(e, "asn"),
        )
    except Exception:  # noqa: BLE001 — 辖区判定失败不得炸主流程；保守判未知（宁可漏归类也不误标辖区）
        logger.debug("辖区判定失败，按未知处理：%s", ep.value, exc_info=True)
        return forensic.JURIS_UNKNOWN


def _mode_gate(mode: str) -> "Callable[[Endpoint, BaseEnricher], bool]":
    """按网络模式生成富化器门控谓词（防御纵深：真正在**调用点**拦，任何富化路径都过此闸）。

    - ``authorized-active``：全放行（含 active=True 的主动富化器）。
    - 其它（含默认 ``passive`` 及任何非法值 → 保守当被动）：只放行被动富化器（active 为假）。
    """
    if mode == ANALYSIS_MODE_AUTHORIZED_ACTIVE:
        return lambda _ep, _e: True
    return lambda _ep, enricher: not getattr(enricher, "active", False)


def _run_enrichment(
    targets: list[Endpoint],
    enrichers: list[BaseEnricher],
    gate: "Callable[[Endpoint, BaseEnricher], bool] | None" = None,
) -> list[dict]:
    """两遍富化编排（**单遍并发·每端点内两阶段**，无跨端点栅栏）：
    每个端点在自己的 worker 里串行跑 ①归属(attribution) → 定基础设施辖区候选 → ②境外候选富化(overseas)，
    端点之间互不等待——慢端点（如 30s WHOIS 超时）不再阻塞其它端点的第②阶段（去掉旧版两遍之间的栅栏）。

    第②遍只对【国外 + 未知】端点跑；overseas 富化器读取 Shodan/crt.sh 等第三方数据，
    不直连目标业务服务，但会向数据源提交目标标识。辖区结果仅为 worker 内局部变量，**绝不写入 ep.enrichment**
    （避免 ``_jurisdiction`` 等内部键泄漏进 report.json）。

    ``gate=None`` **fail-closed**：缺省按 passive 门控（拦 active 富化器）。这样任何调用方（现在或
    将来）漏传 gate 都得到**安全**行为，绝不会静默把主动富化器放进被动运行。要全放行须
    显式传 ``gate=_mode_gate("authorized-active")``。
    """
    if gate is None:
        gate = _mode_gate(ANALYSIS_MODE_PASSIVE)
    attribution = [e for e in enrichers if _enricher_phase(e) == "attribution"]
    overseas = sorted(
        (e for e in enrichers if _enricher_phase(e) == "overseas"),
        key=lambda e: _OVERSEAS_ORDER.get(getattr(e, "name", ""), 0),
    )

    stats: dict[str, dict] = {}
    stats_lock = threading.Lock()

    def _enrich_one_two_phase(ep: Endpoint) -> None:
        # ① 归属富化。
        _run_enrichers_on_endpoint(ep, attribution, stats, stats_lock, gate)
        if not overseas:
            return
        # 定辖区（worker 内局部，绝不写回 ep.enrichment）。
        juris = _classify_endpoint_jurisdiction(ep)
        if juris not in (forensic.JURIS_FOREIGN, forensic.JURIS_UNKNOWN):
            # 境内基础设施信号按现行路由不跑 overseas 源，但必须留下逐源回执；
            # 否则“被辖区门跳过”会在报告里伪装成“源不存在/忘了跑”。
            raw_status = ep.enrichment.setdefault("source_status", {})
            if not isinstance(raw_status, dict):
                raw_status = {}
                ep.enrichment["source_status"] = raw_status
            for enricher in overseas:
                if ep.kind not in (getattr(enricher, "applies_to", []) or []):
                    continue
                provider = _provider_name(enricher)
                _retire_provider_observation(ep, provider, reason="jurisdiction_gate")
                raw_status[provider] = {
                    "status": "skipped",
                    "reason": "jurisdiction_gate",
                }
            return

        # ② 境外被动取证富化（同 worker 内串行，组内顺序由 overseas 排序保证确定性）。
        _run_enrichers_on_endpoint(ep, overseas, stats, stats_lock, gate)

    def on_unstarted(pending: list[Endpoint]) -> None:
        _skip_unstarted_endpoints(pending, enrichers)

    _dispatch_bounded(targets, _enrich_one_two_phase, on_unstarted)

    return list(stats.values())


def _provider_name(enricher: BaseEnricher) -> str:
    return getattr(enricher, "name", "") or type(enricher).__name__


def _authorize_provider_call(budget: EnrichmentBudget | None, provider: str) -> str:
    """取消和预算在同一把锁里决定。取消优先，已拒绝的调用不计入 admitted。"""
    with _admission_lock:
        if _cancel_sleep.is_set():
            return "cancelled"
        if budget is not None and not budget.admit(provider):
            return "budget"
    return "ok"


DEEP_ENRICH_KEY_ENVS: frozenset[str] = frozenset(
    {
        "FXAPK_SHODAN_KEY",
        "SHODAN_API_KEY",
        "FXAPK_FOFA_KEY",
        "FXAPK_QUAKE_KEY",
        "FXAPK_QUAKE_KEY2",
        "FXAPK_HUNTER_KEY",
        "FXAPK_VT_KEY",
        "VT_API_KEY",
        "FXAPK_OTX_KEY",
        "OTX_API_KEY",
        "FXAPK_CENSYS_TOKEN",
        "CENSYS_API_TOKEN",
        "FXAPK_ZOOMEYE_KEY",
        "ZOOMEYE_API_KEY",
        "FXAPK_ABUSEIPDB_KEY",
        "FXAPK_DAYDAYMAP_KEY",
        "FXAPK_DAYDAYMAP_KEY2",
        "FXAPK_URLSCAN_KEY",
        "URLSCAN_API_KEY",
    }
)

_OPTIONAL_DEEP_ENRICH_KEY_BY_PROVIDER: dict[str, tuple[str, ...]] = {
    "urlscan": ("FXAPK_URLSCAN_KEY", "URLSCAN_API_KEY"),
}


def has_configured_deep_enrich_keys(
    enrichers: Iterable[BaseEnricher],
    env: Mapping[str, str] | None = None,
) -> bool:
    """Return True when at least one key-bearing ``case_close_only`` enricher has its API key set.

    Zero-key ``case_close_only`` adapters (e.g. ``ripestat_bgp``, ``dns_records``,
    ``cymru``, ``internetdb``) have empty ``required_env`` and never trigger deep enrich.
    Adapters gated by ``requires_product_check=True`` (unless explicitly selected) do not
    trigger deep enrich either. ``urlscan`` accepts an optional API key
    (``FXAPK_URLSCAN_KEY`` / ``URLSCAN_API_KEY``) and triggers when that key is set.
    """
    source = os.environ if env is None else env
    for enricher in enrichers:
        if not getattr(enricher, "case_close_only", False):
            continue
        if getattr(enricher, "requires_product_check", False) and not getattr(
            enricher, "explicitly_selected", False
        ):
            continue
        raw_required = getattr(enricher, "required_env", ())
        candidates: list[str] = []
        if isinstance(raw_required, (list, tuple)):
            candidates.extend(str(name) for name in raw_required if isinstance(name, str))
        opt_keys = _OPTIONAL_DEEP_ENRICH_KEY_BY_PROVIDER.get(getattr(enricher, "name", ""))
        if opt_keys:
            candidates.extend(opt_keys)
        key_names = [name for name in candidates if name in DEEP_ENRICH_KEY_ENVS]
        if key_names and any((source.get(name) or "").strip() for name in key_names):
            return True
    return False


_SLOTTED_CREDENTIAL_PROVIDERS: frozenset[str] = frozenset(
    {"quake", "daydaymap", "daydaymap_profile"}
)


def provider_is_configured(
    enricher: object,
    env: Mapping[str, str] | None = None,
) -> bool:
    """统一判定富化源凭据与显式启用条件是否满足。"""
    if getattr(enricher, "requires_product_check", False) and not getattr(
        enricher, "explicitly_selected", False
    ):
        return False
    raw_required = getattr(enricher, "required_env", ())
    required = (
        tuple(str(name) for name in raw_required if str(name))
        if isinstance(raw_required, (list, tuple))
        else ()
    )
    source = os.environ if env is None else env
    slot = getattr(enricher, "credential_slot", 0)
    provider = str(getattr(enricher, "name", "") or type(enricher).__name__)
    if provider in _SLOTTED_CREDENTIAL_PROVIDERS:
        if isinstance(slot, bool) or not isinstance(slot, int):
            return False
        if slot != 0:
            return 0 < slot <= len(required) and bool((source.get(required[slot - 1]) or "").strip())
    return not required or any((source.get(name) or "").strip() for name in required)


def _provider_configured(enricher: BaseEnricher) -> bool:
    return provider_is_configured(enricher)


def _source_status_from_payload(payload: object) -> tuple[str, str | None]:
    if not isinstance(payload, dict):
        return "failed", "missing_result"
    marker_missing = object()
    marker = payload.pop("_source_status", marker_missing)
    error_type = payload.pop("_error_type", None)
    # All underscore-prefixed fields are provider control/transport metadata,
    # never evidence that can turn an otherwise empty response into a hit.
    for key in tuple(payload):
        if isinstance(key, str) and key.startswith("_"):
            payload.pop(key, None)
    if marker is not marker_missing:
        if isinstance(marker, str) and marker in {"hit", "no_record", "failed", "skipped", "disabled"}:
            return (
                str(marker),
                error_type.strip()
                if isinstance(error_type, str) and error_type.strip()
                else None,
            )
        return "failed", "invalid_source_status"
    error = str(payload.get("error") or "")
    note = str(payload.get("note") or "")
    folded = f"{error} {note}".lower()
    if error:
        if any(token in folded for token in ("无记录", "无结果", "not found", "no record", "no_record", "404")):
            return "no_record", None
        return "failed", error.split(":", 1)[0][:80] or "provider_error"
    # ``_run_enrichers_on_endpoint`` adds a human-facing note to a successful
    # empty response.  That explanatory metadata is not provider evidence and
    # must not turn a no-record outcome into a hit.
    if not any(
        value not in (None, "", [], {})
        for key, value in payload.items()
        if key != "note"
    ):
        return "no_record", None
    return "hit", None


def _mark_case_close_deferred(
    endpoints: list[Endpoint], enrichers: list[BaseEnricher]
) -> None:
    """给普通解析里被 case-close 门挡下的源记 ``skipped/deferred_case_close``。

    只标**适用于该端点类型**的源（``applies_to`` 匹配），且**不覆盖**已有状态——
    本轮真跑过的结果永远优先。
    """
    deferred = [e for e in enrichers if deferred_to_case_close(e)]
    if not deferred:
        return
    for endpoint in endpoints:
        source_status = endpoint.enrichment.setdefault("source_status", {})
        if not isinstance(source_status, dict):
            source_status = {}
            endpoint.enrichment["source_status"] = source_status
        for enricher in deferred:
            if endpoint.kind not in (getattr(enricher, "applies_to", []) or []):
                continue
            provider = _provider_name(enricher)
            if provider in source_status:
                continue
            source_status[provider] = {
                "status": "skipped",
                "reason": "deferred_case_close",
            }


def _allocation_bucket(endpoint: Endpoint) -> tuple[str, ...]:
    refs = admitted_refs(endpoint.evidences, "passive_enrichment")
    if not refs:
        refs = [
            evidence for evidence in endpoint.evidences
            if not getattr(evidence, "provenance", None)
            and not getattr(evidence, "locator", None)
        ]
    buckets: list[tuple[str, ...]] = []
    for evidence in refs:
        provenance = getattr(evidence, "provenance", None)
        provenance = provenance if isinstance(provenance, Mapping) else {}
        member_sha = provenance.get("member_sha256")
        member_path = provenance.get("member_path")
        if isinstance(member_sha, str) or isinstance(member_path, str):
            buckets.append((
                "member",
                member_sha.lower() if isinstance(member_sha, str) else "",
                member_path if isinstance(member_path, str) else "",
            ))
            continue
        source = getattr(evidence, "source", "")
        location = getattr(evidence, "location", "")
        if source or location:
            buckets.append(("legacy", str(source), str(location)))
    return min(buckets) if buckets else ("unknown",)


def _stable_candidate_key(endpoint: Endpoint) -> tuple:
    try:
        normalized_value = infra.match_key(endpoint.kind, endpoint.value)
    except (TypeError, ValueError):
        normalized_value = endpoint.value.casefold()
    signatures = tuple(sorted(repr(evidence_identity(evidence)) for evidence in endpoint.evidences))
    return endpoint.kind, normalized_value, signatures


def _fair_allocation_order(
    endpoints: list[Endpoint], tier_priority: Mapping[object, int]
) -> list[Endpoint]:
    groups: dict[tuple[bool, int, bool], dict[tuple[str, ...], list[Endpoint]]] = {}
    for endpoint in endpoints:
        priority = (
            not _endpoint_runtime_observed(endpoint),
            tier_priority.get(endpoint.enrichment.get("tier"), 1),
            not bool(endpoint.is_suspicious),
        )
        groups.setdefault(priority, {}).setdefault(
            _allocation_bucket(endpoint), []
        ).append(endpoint)
    ordered: list[Endpoint] = []
    for priority in sorted(groups):
        buckets = groups[priority]
        for queue in buckets.values():
            queue.sort(key=_stable_candidate_key)
        offset = 0
        bucket_keys = sorted(buckets)
        while True:
            added = False
            for bucket in bucket_keys:
                queue = buckets[bucket]
                if offset < len(queue):
                    ordered.append(queue[offset])
                    added = True
            if not added:
                break
            offset += 1
    return ordered


def mark_enrichment_skipped(
    endpoints: list[Endpoint],
    enrichers: list[BaseEnricher],
    *,
    reason: str,
) -> None:
    """为一次明确未执行的联网计划逐端点/供应商记审计状态，不覆盖已有结果。"""
    mark_enrichment_unexecuted(endpoints, enrichers, status="skipped", reason=reason)


def mark_admission_excluded(
    endpoints: list[Endpoint], enrichers: list[BaseEnricher]
) -> None:
    """Mark excluded ordinary candidates so cached provider payloads are not current hits."""
    for endpoint in endpoints:
        source_status = endpoint.enrichment.setdefault("source_status", {})
        if not isinstance(source_status, dict):
            source_status = {}
            endpoint.enrichment["source_status"] = source_status
        for enricher in enrichers:
            if endpoint.kind not in (getattr(enricher, "applies_to", []) or []):
                continue
            provider = _provider_name(enricher)
            source_status[provider] = {
                "status": "skipped",
                "reason": "evidence_admission",
            }


def mark_enrichment_unexecuted(
    endpoints: list[Endpoint],
    enrichers: list[BaseEnricher],
    *,
    status: str,
    reason: str,
) -> None:
    """记录未执行原因；``disabled`` 与调度性 ``skipped`` 保持正交。"""
    if status not in {"disabled", "skipped"}:
        raise ValueError(f"unsupported unexecuted enrichment status: {status}")
    for endpoint in endpoints:
        source_status = endpoint.enrichment.setdefault("source_status", {})
        if not isinstance(source_status, dict):
            source_status = {}
            endpoint.enrichment["source_status"] = source_status
        for enricher in enrichers:
            if endpoint.kind not in (getattr(enricher, "applies_to", []) or []):
                continue
            provider = _provider_name(enricher)
            if provider not in source_status:
                if reason == "provider_budget_exhausted":
                    _retire_provider_observation(endpoint, provider, reason=reason)
                source_status[provider] = {"status": status, "reason": reason}


def enrich_selected_targets(
    endpoints: list[Endpoint],
    enrichers: list[BaseEnricher],
    *,
    mode: str = ANALYSIS_MODE_PASSIVE,
    include_case_close: bool = False,
    provider_limits: Mapping[str, int] | None = None,
    budget: EnrichmentBudget | None = None,
    two_phase: bool = False,
    phases: frozenset[str] | None = None,
) -> list[dict]:
    """Enrich an explicit bounded target set and record per-target source outcomes.

    Ordinary analysis calls this with ``two_phase=True`` so jurisdiction gating
    (``phase="attribution"`` -> ``phase="overseas"``) stays intact even when deep
    enrichers (``case_close_only``) are enabled. Direct callers with
    ``include_case_close=False`` keep ``deferred_case_close`` semantics.
    """
    # A caller-supplied limit is a hard endpoint-invocation ceiling in both paths.
    # It is not an account-wide monetary quota or a bound on adapter subrequests.
    limits: dict[str, int] = {}
    for provider, limit in (provider_limits or {}).items():
        if (not isinstance(provider, str) or not provider or isinstance(limit, bool)
                or not isinstance(limit, int) or limit < 0):
            raise ValueError("invalid_provider_budget")
        limits[provider] = limit
    selected = [
        enricher
        for enricher in enrichers
        if (include_case_close or not deferred_to_case_close(enricher))
        and (phases is None or _enricher_phase(enricher) in phases)
    ]
    if not include_case_close:
        # ★被 case-close 门挡下的源必须留痕：不记的话，报告里"结案才查所以现在没有"
        #   和"查过、没查到"完全无法区分，读的人会把前者读成后者。
        _mark_case_close_deferred(endpoints, enrichers)
    if phases is not None:
        excluded_phase = [
            enricher
            for enricher in enrichers
            if (include_case_close or not deferred_to_case_close(enricher))
            and _enricher_phase(enricher) not in phases
        ]
        if excluded_phase:
            mark_enrichment_skipped(endpoints, excluded_phase, reason="phase_excluded")
    if not selected:
        return []
    allowed_by_mode = _mode_gate(mode)
    allowed_endpoint_ids: dict[str, set[int]] = {}
    for enricher in selected:
        provider = _provider_name(enricher)
        if provider not in limits:
            continue
        if getattr(enricher, "active", False) and mode != ANALYSIS_MODE_AUTHORIZED_ACTIVE:
            continue
        if not _provider_configured(enricher):
            continue
        matching = [
            endpoint
            for endpoint in endpoints
            if endpoint.kind in (getattr(enricher, "applies_to", []) or [])
        ]
        tier_priority = {
            infra.TIER_APP: 0,
            None: 1,
            infra.TIER_LIBRARY_FILE: 2,
            infra.TIER_BULK_STRING: 3,
        }
        matching = _fair_allocation_order(matching, tier_priority)
        allowed_endpoint_ids[provider] = {
            id(endpoint) for endpoint in matching[:limits[provider]]
        }
        mark_enrichment_skipped(
            matching[limits[provider]:],
            [enricher],
            reason="provider_budget_exhausted",
        )


    if not include_case_close or two_phase:
        def ordinary_gate(endpoint: Endpoint, enricher: BaseEnricher) -> bool:
            provider = _provider_name(enricher)
            if not allowed_by_mode(endpoint, enricher):
                _retire_provider_observation(endpoint, provider, reason="active_mode_blocked")
                _record_source_status(endpoint, provider, "skipped")
                endpoint.enrichment["source_status"][provider]["reason"] = "active_mode_blocked"
                return False
            if not _provider_configured(enricher):
                _retire_provider_observation(endpoint, provider, reason="credential_not_configured")
                _record_source_status(endpoint, provider, "disabled")
                endpoint.enrichment["source_status"][provider]["reason"] = (
                    "credential_not_configured"
                )
                return False
            allowed = allowed_endpoint_ids.get(provider)
            if allowed is not None and id(endpoint) not in allowed:
                _retire_provider_observation(endpoint, provider, reason="provider_budget_exhausted")
                _record_source_status(endpoint, provider, "skipped")
                endpoint.enrichment["source_status"][provider]["reason"] = "provider_budget_exhausted"
                return False
            decision = _authorize_provider_call(budget, provider)
            if decision == "cancelled":
                _record_cancel(endpoint, provider, "skipped")
                return False
            if decision == "budget":
                _retire_provider_observation(endpoint, provider, reason="run_source_budget_exhausted")
                _record_source_status(endpoint, provider, "skipped")
                endpoint.enrichment["source_status"][provider]["reason"] = "run_source_budget_exhausted"
                return False
            _retire_provider_observation(endpoint, provider, reason="superseded")
            return True

        return _run_enrichment(endpoints, selected, gate=ordinary_gate)

    allowed_by_mode = _mode_gate(mode)

    def gate(endpoint: Endpoint, enricher: BaseEnricher) -> bool:
        provider = _provider_name(enricher)
        source_status = endpoint.enrichment.setdefault("source_status", {})
        if not isinstance(source_status, dict):
            source_status = {}
            endpoint.enrichment["source_status"] = source_status
        if not allowed_by_mode(endpoint, enricher):
            _retire_provider_observation(endpoint, provider, reason="active_mode_blocked")
            source_status[provider] = {"status": "skipped", "reason": "active_mode_blocked"}
            return False
        if not _provider_configured(enricher):
            _retire_provider_observation(endpoint, provider, reason="credential_not_configured")
            source_status[provider] = {"status": "disabled", "reason": "credential_not_configured"}
            return False
        # 源自身的本地前置条件（如速率策略）不满足时，在预算准入之前记状态，不占用结案预算。
        preflight = getattr(enricher, "preflight_status", None)
        blocked = cast("tuple[str, str] | None", preflight() if callable(preflight) else None)
        if blocked is not None:
            status, error_type = blocked
            _retire_provider_observation(endpoint, provider, reason=error_type)
            # 与富化器自身返回该状态时的记录形状一致（status + error_type）。
            source_status[provider] = {"status": status, "error_type": error_type}
            return False
        allowed = allowed_endpoint_ids.get(provider)
        if allowed is not None and id(endpoint) not in allowed:
            _retire_provider_observation(endpoint, provider, reason="provider_budget_exhausted")
            source_status[provider] = {"status": "skipped", "reason": "provider_budget_exhausted"}
            return False
        decision = _authorize_provider_call(budget, provider)
        if decision == "cancelled":
            _record_cancel(endpoint, provider, "skipped")
            return False
        if decision == "budget":
            _retire_provider_observation(endpoint, provider, reason="run_source_budget_exhausted")
            source_status[provider] = {"status": "skipped", "reason": "run_source_budget_exhausted"}
            return False
        # 先归档旧观察，再清掉缓存状态。本次 hit/失败由新结果决定。
        _retire_provider_observation(endpoint, provider, reason="superseded")
        source_status.pop(provider, None)
        return True

    stats = _enrich_endpoints(endpoints, selected, gate=gate)
    for endpoint in endpoints:
        source_status = endpoint.enrichment.setdefault("source_status", {})
        if not isinstance(source_status, dict):
            source_status = {}
            endpoint.enrichment["source_status"] = source_status
        for enricher in selected:
            if endpoint.kind not in (getattr(enricher, "applies_to", []) or []):
                continue
            provider = _provider_name(enricher)
            if provider in source_status:
                continue
            status, error_type = _source_status_from_payload(endpoint.enrichment.get(provider))
            entry: dict[str, str] = {"status": status}
            if error_type:
                entry["error_type"] = error_type
            source_status[provider] = entry
    return sorted(stats, key=lambda item: str(item.get("provider", "")))

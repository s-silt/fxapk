"""富化源与解析 IP：判断哪些富化源还需要跑（终态/配置/覆盖兜底），域名 DNS 解析出的公网 IP
的筛选与逐 IP 富化，以及端点归因视图的重建入口。

为什么这样切：这是闭环里唯一"发起富化/改写 enrichment"的一侧（layers 只读、gates 只判定）。

★关键不变量：``_normalized_public_ip`` / ``_is_known_intercept_ip`` 与它们唯一的调用方
``_resolved_ips`` 必须同在本模块，且 ``_resolved_ips`` 直接（经本模块命名空间）调用它们——
测试用 ``monkeypatch.setattr(closure.sources, "_normalized_public_ip", ...)`` 打桩，若二者被拆到
不同模块、或调用侧改成 ``from x import`` 后直呼函数对象，patch 会静默失效（测试仍绿但不再测
原来那件事）。再拆分时不得破坏此共置。
"""

from __future__ import annotations

from fxapk.core.enrichment_budget import EnrichmentBudget

import ipaddress
import os
from typing import Mapping, Sequence

from fxapk.core.models import ANALYSIS_MODE_PASSIVE, Endpoint, EvidenceScope
from fxapk.core.source_status import normalize_source_status, provider_payload_if_hit

from fxapk.core.closure._shared import ClosureConfig, _mapping
from fxapk.core.closure.historical import (
    HISTORICAL_DNS_SOURCE,
    predates_registration,
    to_epoch_seconds,
    window_scope,
)
from fxapk.core.closure.layers import _normalize_source_status

_MAX_RESOLVED_IPS_PER_TARGET = 8

#: 路由拓扑是纯信息性被动富化：只在 case close / enrich batch 调度（普通 analyze 记 deferred_case_close），
#: 缺速率策略时在预算准入前记 disabled；它的非 hit 状态隔离到补充状态，不参与结案严格核算。
_TOPOLOGY_PROVIDER = "bgp_topology"


def _source_is_terminal(
    enricher: object,
    item: Mapping[str, object],
    mode: str,
) -> bool:
    status = item.get("status")
    if status in {"hit", "no_record"}:
        return True
    if status == "disabled":
        return not _source_is_configured(enricher)
    if status == "skipped":
        return bool(
            item.get("reason") == "active_mode_blocked"
            and mode == ANALYSIS_MODE_PASSIVE
            and getattr(enricher, "active", False)
        )
    return False


def _enrichers_to_run(
    endpoint: Endpoint,
    enrichers: Sequence[object],
    *,
    mode: str,
    refresh: bool,
) -> list[object]:
    applicable = [
        enricher
        for enricher in enrichers
        if endpoint.kind in (getattr(enricher, "applies_to", []) or [])
    ]
    if refresh:
        return applicable
    statuses = _normalize_source_status(endpoint.enrichment)
    return [
        enricher
        for enricher in applicable
        if not _source_is_terminal(
            enricher,
            statuses.get(str(getattr(enricher, "name", "")), {}),
            mode,
        )
    ]


def _source_is_configured(enricher: object) -> bool:
    from fxapk.core.enrichment import provider_is_configured

    return provider_is_configured(enricher, os.environ)


def _ensure_source_status_coverage(
    endpoint: Endpoint,
    enrichers: Sequence[object],
    config: ClosureConfig,
) -> None:
    raw_statuses = endpoint.enrichment.setdefault("source_status", {})
    if not isinstance(raw_statuses, dict):
        raw_statuses = {}
        endpoint.enrichment["source_status"] = raw_statuses
    # 信息性拓扑：已核实的 hit 留在 source_status 供投影；任何非 hit 观测隔离到补充状态，
    # 不作为结案门控行，也不在下方循环里被合成 missing_outcome。
    if _TOPOLOGY_PROVIDER in raw_statuses:
        topology = normalize_source_status(raw_statuses[_TOPOLOGY_PROVIDER])
        if topology.get("status") == "hit":
            raw_statuses[_TOPOLOGY_PROVIDER] = topology
            # 本轮命中取代此前隔离的非 hit 观测，避免旧补充状态继续遮蔽拓扑投影。
            supplemental = endpoint.enrichment.get("supplemental_source_status")
            if isinstance(supplemental, dict):
                supplemental.pop(_TOPOLOGY_PROVIDER, None)
                if not supplemental:
                    del endpoint.enrichment["supplemental_source_status"]
        else:
            del raw_statuses[_TOPOLOGY_PROVIDER]
            supplemental = endpoint.enrichment.setdefault("supplemental_source_status", {})
            if not isinstance(supplemental, dict):
                supplemental = {}
                endpoint.enrichment["supplemental_source_status"] = supplemental
            supplemental[_TOPOLOGY_PROVIDER] = topology
    for enricher in enrichers:
        if endpoint.kind not in (getattr(enricher, "applies_to", []) or []):
            continue
        provider = str(getattr(enricher, "name", "") or type(enricher).__name__)
        if provider == _TOPOLOGY_PROVIDER:
            continue
        # A missing provider entry is not the same thing as a recorded failure.
        # ``normalize_source_status(None)`` deliberately fails closed for malformed
        # report data, so only normalize when the provider was actually present.
        current = (
            normalize_source_status(raw_statuses[provider])
            if provider in raw_statuses
            else {}
        )
        if current:
            raw_statuses[provider] = current
        if current.get("status") in {"hit", "no_record", "failed"}:
            continue
        if not _source_is_configured(enricher):
            raw_statuses[provider] = {"status": "disabled", "reason": "credential_not_configured"}
        elif config.mode == ANALYSIS_MODE_PASSIVE and getattr(enricher, "active", False):
            raw_statuses[provider] = {
                "status": "skipped",
                "reason": "active_mode_blocked",
            }
        elif not config.online:
            raw_statuses[provider] = {"status": "skipped", "reason": "offline"}
        elif (config.max_source_calls is not None and current.get("status") == "skipped"
              and current.get("reason") == "run_source_budget_exhausted"):
            # Budget admission is an actual recorded outcome, not a missing result.
            continue
        else:
            raw_statuses[provider] = {"status": "failed", "reason": "missing_outcome"}


def _normalized_public_ip(value: object) -> str | None:
    text = str(value).strip()
    if not text or "%" in text:
        return None
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    from fxapk.config.fetch import _ip_is_blocked

    return None if _ip_is_blocked(address) else str(address)


def _is_known_intercept_ip(value: str) -> bool:
    from fxapk.network.fingerprints import is_known_intercept_ip

    return is_known_intercept_ip(value)


def _extract_dns_records_ips(dns_records: Mapping[str, object]) -> list[str]:
    out: list[str] = []
    views = dns_records.get("views")
    if isinstance(views, list) and views:
        for view in views:
            if not isinstance(view, Mapping):
                continue
            v_status = view.get("status")
            if v_status not in (None, "hit"):
                continue
            v_rcode = view.get("rcode", 0)
            if isinstance(v_rcode, bool) or v_rcode != 0:
                continue
            records = view.get("records")
            if not isinstance(records, list):
                continue
            for rec in records:
                if not isinstance(rec, Mapping):
                    continue
                rtype = rec.get("type")
                if isinstance(rtype, bool) or (
                    rtype not in (1, 28)
                    and not (isinstance(rtype, str) and rtype.upper() in ("A", "AAAA"))
                ):
                    continue
                raw_data = rec.get("data")
                raw_val = raw_data if isinstance(raw_data, str) and raw_data.strip() else rec.get("value")
                if isinstance(raw_val, str) and raw_val.strip():
                    out.append(raw_val.strip())
    elif (
        isinstance(dns_records.get("records"), list)
        and dns_records.get("status") in (None, "hit")
        and not isinstance(dns_records.get("rcode", 0), bool)
        and dns_records.get("rcode", 0) == 0
    ):
        for rec in dns_records["records"]:  # type: ignore[index]
            if not isinstance(rec, Mapping):
                continue
            rtype = rec.get("type")
            if isinstance(rtype, bool) or (
                rtype not in (1, 28)
                and not (isinstance(rtype, str) and rtype.upper() in ("A", "AAAA"))
            ):
                continue
            raw_data = rec.get("data")
            raw_val = raw_data if isinstance(raw_data, str) and raw_data.strip() else rec.get("value")
            if isinstance(raw_val, str) and raw_val.strip():
                out.append(raw_val.strip())
    return out


def _canonical_or_raw_ip_text(text: str) -> str:
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text


def _resolved_ips(endpoint: Endpoint) -> list[str]:
    if endpoint.kind != "domain":
        return []
    dns = provider_payload_if_hit(endpoint.enrichment, "dns")
    raw_dns = dns.get("ips") if isinstance(dns.get("ips"), list) else dns.get("addresses")
    dns_records = provider_payload_if_hit(endpoint.enrichment, "dns_records")
    extra_records = _extract_dns_records_ips(dns_records) if dns_records else []
    if not isinstance(raw_dns, list) and not extra_records:
        endpoint.enrichment["resolved_ip_selection"] = {
            "observed": 0,
            "total": 0,
            "selected": 0,
            "limit": _MAX_RESOLVED_IPS_PER_TARGET,
            "truncated": 0,
            "excluded_nonpublic": 0,
            "excluded_intercept": 0,
        }
        return []
    combined: list[str] = []
    if isinstance(raw_dns, list):
        combined.extend(v.strip() for v in raw_dns if isinstance(v, str) and v.strip())
    combined.extend(v.strip() for v in extra_records if isinstance(v, str) and v.strip())
    observed = sorted({_canonical_or_raw_ip_text(v) for v in combined})
    values: set[str] = set()
    excluded_nonpublic = 0
    excluded_intercept = 0
    for value in observed:
        normalized = _normalized_public_ip(value)
        if normalized is None:
            excluded_nonpublic += 1
            continue
        if _is_known_intercept_ip(normalized):
            excluded_intercept += 1
            continue
        values.add(normalized)
    ordered = sorted(values)
    selected = ordered[:_MAX_RESOLVED_IPS_PER_TARGET]
    endpoint.enrichment["resolved_ip_selection"] = {
        "observed": len(observed),
        "total": len(ordered),
        "selected": len(selected),
        "limit": _MAX_RESOLVED_IPS_PER_TARGET,
        "truncated": max(0, len(ordered) - len(selected)),
        "excluded_nonpublic": excluded_nonpublic,
        "excluded_intercept": excluded_intercept,
    }
    return selected


def _set_attribution(endpoint: Endpoint) -> None:
    from fxapk.core.attribution import build_domain_control, build_endpoint_attribution

    attribution = build_endpoint_attribution(endpoint.kind, endpoint.value, endpoint.enrichment)
    if attribution is not None:
        endpoint.enrichment["attribution"] = attribution
    else:
        endpoint.enrichment.pop("attribution", None)
    if endpoint.kind == "domain":
        domain_control = build_domain_control(endpoint.value, endpoint.enrichment)
        if domain_control is not None:
            endpoint.enrichment["domain_control"] = domain_control
        else:
            endpoint.enrichment.pop("domain_control", None)
    else:
        endpoint.enrichment.pop("domain_control", None)


def _run_budget_covers(budget: "EnrichmentBudget | None", planned: Mapping[str, int]) -> bool:
    """运行预算能否容下全部计划调用（容得下时准入结果与调用先后无关）。"""
    if budget is None:
        return True
    snapshot = budget.snapshot()
    total = snapshot.get("total_limit")
    if isinstance(total, int) and total - snapshot.get("admitted", 0) < sum(planned.values()):
        return False
    limits = snapshot.get("provider_limits") or {}
    used = snapshot.get("by_provider") or {}
    return all(
        not isinstance(limits.get(provider), int) or limits[provider] - used.get(provider, 0) >= count
        for provider, count in planned.items()
    )


def _enrich_resolved_ips(
    endpoint: Endpoint,
    enrichers: Sequence[object],
    config: ClosureConfig,
    *, budget: "EnrichmentBudget | None" = None,
) -> None:
    from fxapk.core.enrichment import enrich_selected_targets

    existing = _mapping(endpoint.enrichment.get("resolved_ip_enrichment"))
    runtime = _mapping(endpoint.enrichment.get("runtime"))
    typed_enrichers = [enricher for enricher in enrichers if hasattr(enricher, "enrich")]
    work: list[tuple[Endpoint, list[object]]] = []
    planned: dict[str, int] = {}
    for ip in _resolved_ips(endpoint):
        cached = existing.get(ip)
        enrichment = dict(cached) if isinstance(cached, Mapping) else {}
        if runtime:
            enrichment["runtime"] = runtime
        transient = Endpoint(
            value=ip,
            kind="ip",
            evidences=list(endpoint.evidences),
            is_suspicious=True,
            enrichment=enrichment,
        )
        pending = _enrichers_to_run(
            transient,
            typed_enrichers,
            mode=config.mode,
            refresh=config.refresh,
        ) if config.online else []
        work.append((transient, pending))
        for enricher in pending:
            provider = str(getattr(enricher, "name", "") or type(enricher).__name__)
            planned[provider] = planned.get(provider, 0) + 1
    # 解析 IP 之间互不依赖：待跑富化源相同的地址合成一批，交给富化层并发执行。运行预算容不下
    # 全部计划调用时保持逐地址顺序，预算按地址排序依次准入，哪个地址被预算挡下是确定的。
    if _run_budget_covers(budget, planned):
        batches: dict[tuple[int, ...], tuple[list[object], list[Endpoint]]] = {}
        for transient, pending in work:
            if pending:
                batches.setdefault(tuple(id(e) for e in pending), (pending, []))[1].append(transient)
        calls = list(batches.values())
    else:
        calls = [(pending, [transient]) for transient, pending in work if pending]
    for pending, targets in calls:
        enrich_selected_targets(
            targets,
            pending,  # type: ignore[arg-type]
            mode=config.mode,
            include_case_close=True,
            budget=budget,
        )
    resolved: dict[str, object] = {}
    for transient, _pending in work:
        _ensure_source_status_coverage(transient, typed_enrichers, config)
        _set_attribution(transient)
        transient.enrichment.pop("runtime", None)
        resolved[transient.value] = transient.enrichment
    if resolved:
        endpoint.enrichment["resolved_ip_enrichment"] = resolved
    elif any("%" in str(ip) for ip in existing):
        cleaned = {k: v for k, v in existing.items() if "%" not in str(k)}
        if cleaned:
            endpoint.enrichment["resolved_ip_enrichment"] = cleaned
        else:
            endpoint.enrichment.pop("resolved_ip_enrichment", None)


#: 带被动 DNS 历史的富化源（各自写 ``enrichment[<源>]["passive_dns"]``）。
_HISTORICAL_DNS_PROVIDERS = ("virustotal", "otx")


def _registration_created(enrichment: Mapping[str, object]) -> int | None:
    """域名注册时间（rdap / whois 回退同一键 ``created``）。"""
    return to_epoch_seconds(provider_payload_if_hit(enrichment, "rdap").get("created"))


def _build_historical_resolution_targets(endpoint: Endpoint, incident_at: int | None) -> None:
    """把域名的被动 DNS 历史解析 IP 写进独立槽位 ``historical_resolution_targets``。

    只写这一个键：``dns.ips``、``resolved_ip_enrichment``、``resolved_ips`` 一律不碰，历史 IP 不参与
    当前解析的逐 IP 富化与闭环聚合。逐源逐条判时间窗，不跨源拼区间（VT 只给 ``last_seen``，
    与 OTX 的 ``first_seen`` 拼起来不是任何一方实际观测到的区间）。剔除注册前的前任记录、
    非公网地址与已知拦截节点。
    """
    if endpoint.kind != "domain":
        return
    created = _registration_created(endpoint.enrichment)
    summary = {
        "incident_at": incident_at,
        "created": created,
        "records_seen": 0,
        "excluded_not_ip_or_nonpublic": 0,
        "excluded_intercept": 0,
        "excluded_pre_registration": 0,
        "case_evidence": 0,
        "batch_reference": 0,
    }
    by_ip: dict[str, dict[str, object]] = {}
    for provider in _HISTORICAL_DNS_PROVIDERS:
        rows = provider_payload_if_hit(endpoint.enrichment, provider).get("passive_dns")
        for record in rows if isinstance(rows, list) else ():
            if not isinstance(record, Mapping):
                continue
            summary["records_seen"] += 1
            ip = _normalized_public_ip(record.get("value")) if record.get("kind") == "ip" else None
            if ip is None:
                summary["excluded_not_ip_or_nonpublic"] += 1
                continue
            if _is_known_intercept_ip(ip) or record.get("is_intercept_page") is True:
                summary["excluded_intercept"] += 1
                continue
            first_seen = to_epoch_seconds(record.get("first_seen"))
            last_seen = to_epoch_seconds(record.get("last_seen_utc") or record.get("last_seen"))
            if predates_registration(last_seen, created):
                summary["excluded_pre_registration"] += 1
                continue
            scope, provenance = window_scope(first_seen, last_seen, created, incident_at)
            observation = {
                "provider": provider,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "evidence": {
                    "source": HISTORICAL_DNS_SOURCE,
                    "scope": scope.value,
                    "provenance": {**provenance, "provider": provider},
                },
            }
            target = by_ip.setdefault(ip, {"value": ip, "observations": []})
            target["observations"].append(observation)  # type: ignore[union-attr]
    targets: list[dict[str, object]] = []
    for ip in sorted(by_ip):
        target = by_ip[ip]
        observations = target["observations"]
        covers = any(
            obs["evidence"]["provenance"]["window_covers_incident"] is True  # type: ignore[index]
            for obs in observations  # type: ignore[union-attr]
        )
        summary["case_evidence" if covers else "batch_reference"] += 1
        targets.append({
            **target,
            "scope": (EvidenceScope.CASE_EVIDENCE if covers else EvidenceScope.BATCH_REFERENCE).value,
            "window_covers_incident": covers,
            # 只凭历史解析不能证明当前落点或运营主体：闭环恒封顶 partial，第 5 层不写。
            "closure_status": "partial",
            "gaps": ["historical_resolution_only"],
        })
    if targets or summary["records_seen"]:
        endpoint.enrichment["historical_resolution_targets"] = {"targets": targets, "summary": summary}
    else:
        endpoint.enrichment.pop("historical_resolution_targets", None)

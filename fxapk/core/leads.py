"""端点 → 调证 Lead 生成：DOMAIN/IP Lead 构建、advice 兜底、结构化境外目标聚合。

从 pipeline.py 物理拆出（纯搬移、逻辑不变）：这一簇把（已富化的）端点转成可落地的 DOMAIN/IP
Lead、按类别补默认研判 advice、并把境外被动富化信号聚合成结构化 overseas_targets 段。pipeline 只
在 stage 里调用 build_endpoint_leads / _apply_default_advice / _build_overseas_targets。
"""

from __future__ import annotations

import functools
import hashlib
import ipaddress
import logging
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
from typing import Any
from urllib.parse import urlsplit

from fxapk.core import appframework, exposure, forensic, infra
from fxapk.core.attribution import classify_network, tenant_distribution_edge
from fxapk.core.evidence_scope import shared_endpoints
from fxapk.core.restore import is_restored, restore_index
from fxapk.core.models import (
    ADVICE_INVESTIGATE,
    DOWNGRADE_EVIDENCE_SCOPE,
    DOWNGRADE_REPACK_IDENTITY,
    DOWNGRADE_SNI_MASQUERADE,
    DOWNGRADE_SOURCE_TIER,
    OBSERVED_CONTACT_SOURCES,
    SNI_MASQUERADE_KEY,
    AnnotatedLead,
    Confidence,
    Endpoint,
    Evidence,
    EvidenceScope,
    Lead,
    LeadCategory,
    apply_downgrade,
    has_case_evidence,
    lift_downgrade,
    seal_base_advice,
)
from fxapk.network.categories import CAT_CLOUD, CAT_HOSTING_RESELLER, CAT_IDC
from fxapk.core.source_status import provider_payload_if_hit
from fxapk.core.admission import ADMISSION_NOTE, DOWNGRADE_ADMISSION, admitted_refs, evaluate_usage
from fxapk.core.textutil import host_is_private

logger = logging.getLogger(__name__)

#: 未核 native / Hermes 静态派生重建。external-web-observation 恒不能佐证；其它来源须 CASE_EVIDENCE。
_UNVERIFIED_NATIVE_SOURCE = "derived-native"
_UNVERIFIED_HERMES_SOURCE = "derived-hermes"
_UNVERIFIED_DERIVED_SOURCES = frozenset({_UNVERIFIED_NATIVE_SOURCE, _UNVERIFIED_HERMES_SOURCE})
_EXTERNAL_WEB_SOURCE = "external-web-observation"

_EVIDENCE_SCOPE_NOTE = (
    "仅由批量/跨案参考或旧版未声明作用域的材料支撑；可作复核线索，"
    "但不能单独作为当前案件调证或闭环依据"
)


_REVIEW_MAX_ROWS = 128
_REVIEW_ROLE_FIELDS = {
    "resource_registration": ("org", "netname"),
    "bgp_announcement": ("asn_holder", "asn"),
    "hosting_delivery": ("provider", "category", "role", "matched_signals", "categories", "roles"),
}


def _review_map(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _review_key(kind: object, value: object) -> tuple[str, str] | None:
    # Equality is deliberately stronger than a bare-host join: never borrow
    # priority from a URL sibling, a different port, or a historical cohost.
    if (not isinstance(kind, str) or kind.lower() not in {"domain", "ip"}
            or not isinstance(value, str) or not 0 < len(value) <= 512):
        return None
    return kind.lower(), value


def _bounded_review_entity(value: object) -> bool:
    if isinstance(value, str):
        return 0 < len(value) <= 256
    if isinstance(value, (tuple, list)):
        return 0 < len(value) <= 16 and all(
            isinstance(item, str) and 0 < len(item) <= 256 for item in value
        )
    return type(value) is int and 0 < value <= 2**32 - 1


def _rd5_lead_review_input(
    target: Mapping[str, Any],
    key: tuple[str, str],
    *,
    strict_unmodified_closure: bool = False,
) -> dict[str, Any] | None:
    # Do not rank paths whose current origin/request is unresolved. This never
    # declares an origin or operator: the existing RD5 assessor is review-only.
    origin = _review_map(target.get("origin"))
    if origin.get("required") is True and origin.get("status") != "complete":
        return None
    layers = _review_map(target.get("layers"))
    request = _review_map(layers.get("request_target"))
    runtime = _review_map(layers.get("runtime_evidence"))
    runtime_evidence = _review_map(runtime.get("evidence"))
    is_modified = runtime_evidence.get("variant") == "modified-runtime"
    modified_blocked = is_modified and (
        strict_unmodified_closure or runtime_evidence.get("has_payload") is not True
    )
    if (request.get("status") != "complete" or runtime.get("status") != "complete"
            or runtime_evidence.get("target_attributed") is not True
            or modified_blocked):
        return None
    evidence = _review_map(request.get("evidence"))
    recipient, items = evidence.get("provider"), evidence.get("evidence_fields")
    if (not isinstance(recipient, str) or not 0 < len(recipient) <= 256
            or not isinstance(items, list) or not _bounded_review_entity(items)):
        return None
    # Consume only the small existing scalar summary, never arbitrary endpoint
    # enrichment, saved RD5 scores, per-IP rows, or account/operator fields.
    carried: dict[str, Any] = {}
    for layer_key, fields in _REVIEW_ROLE_FIELDS.items():
        layer = _review_map(layers.get(layer_key))
        if layer.get("status") != "complete":
            continue
        source = _review_map(layer.get("evidence"))
        if any(field in source and not _bounded_review_entity(source[field]) for field in fields):
            continue
        carried[layer_key] = {
            "status": "complete",
            "evidence": {field: source[field] for field in fields if field in source},
        }
    return {
        "kind": key[0], "value": key[1], "layers": carried,
        "where_to_request": recipient, "evidence_to_obtain": items,
    }


def order_admitted_lead_reviews(
    ordered: list[dict[str, Any]], closure: Mapping[str, Any], *,
    band: Callable[[dict[str, Any]], tuple[int, int, int, str]],
    strict_unmodified_closure: bool = False,
) -> list[dict[str, Any]]:
    """RD14 orders existing eligible digest rows in place of rank peers only.

    Input leads already passed the canonical serialized evidence projection.
    Unknown score/identity, duplicates, ambiguous targets, and non-qualified
    leads keep their original slots. No verdict or evidence field is emitted.
    """
    targets = closure.get("targets")
    if (not isinstance(targets, list) or not 2 <= len(targets) <= _REVIEW_MAX_ROWS
            or not 2 <= len(ordered) <= _REVIEW_MAX_ROWS):
        return ordered
    target_by_key: dict[tuple[str, str], Mapping[str, Any]] = {}
    ambiguous: set[tuple[str, str]] = set()
    for raw_target in targets:
        target = _review_map(raw_target)
        key = _review_key(target.get("kind"), target.get("value"))
        if key is None:
            continue
        if key in target_by_key:
            ambiguous.add(key)
        target_by_key[key] = target
    lead_keys = [_review_key(lead.get("category"), lead.get("value")) for lead in ordered]
    counts = Counter(lead_keys)

    from fxapk.core import _rd14_triage as model
    from fxapk.core._rd5_actionability import TIER_STRIDE
    from fxapk.core.provider_review import assess_evidenced_actionability

    groups: dict[tuple[int, int, int, str], list[tuple[int, model.Lead]]] = defaultdict(list)
    for index, (lead, key) in enumerate(zip(ordered, lead_keys, strict=True)):
        if (key is None or key in ambiguous or counts[key] != 1
                or key not in target_by_key or lead.get("advice") != ADVICE_INVESTIGATE
                or lead.get("downgrades")
                or _review_map(lead.get("evidence_admission")).get("state") != "allowed"
                or (key[0] == "domain" and infra.is_known_infra(key[1]))):
            continue
        raw_target = target_by_key[key]
        if lead.get("is_runtime_contact") is not True:
            t_runtime = _review_map(_review_map(raw_target.get("layers")).get("runtime_evidence"))
            t_ev = _review_map(t_runtime.get("evidence"))
            t_sources_raw = t_ev.get("sources")
            t_sources: list[Any] = t_sources_raw if isinstance(t_sources_raw, list) else []
            verified_runtime_unlock = (
                not strict_unmodified_closure
                and t_runtime.get("status") == "complete"
                and t_ev.get("target_attributed") is True
                and t_ev.get("has_payload") is True
                and any(src in {"runtime-modified", "runtime-ebpf"} for src in t_sources)
            )
            if not verified_runtime_unlock:
                continue
        target = _rd5_lead_review_input(
            raw_target, key, strict_unmodified_closure=strict_unmodified_closure
        )
        if target is None:
            continue
        assessment = assess_evidenced_actionability(target)
        priority = _review_map(assessment.get("review_priority"))
        score = priority.get("priority_score")
        if (assessment.get("actionability") != "review_required"
                or priority.get("policy") != "rd5.v1"
                or priority.get("evidence_level") != "heuristic_candidate"
                or type(score) is not int or not TIER_STRIDE <= score < 4 * TIER_STRIDE):
            continue
        # The sealed simulated training source defines this one production
        # mapping exactly: actionability = RD5 score // 100000. Its other
        # ten simulated channels have no justified runtime bucket mapping.
        signals = tuple(
            score // TIER_STRIDE if name == "actionability" else None
            for name in model.SIGNALS
        )
        try:
            identifier = hashlib.sha256(f"{key[0]}:{key[1]}".encode("utf-8")).hexdigest()
        except UnicodeError:
            logger.debug("Retaining lead order: review identity is not valid UTF-8")
            continue
        groups[band(lead)].append((index, model.Lead(identifier, score, signals)))
    if not any(len(group) > 1 for group in groups.values()):
        return ordered
    policy = model.load_policy()
    if policy is None:
        return ordered
    output = list(ordered)
    for group in groups.values():
        if len(group) < 2:
            continue
        # RD14 sealed order can move only already qualified rows in this band.
        # Unmapped, denied, and ambiguous rows keep their original positions.
        by_id = {item.lead_id: ordered[index] for index, item in group}
        try:
            ranked = model.rank(policy, [item for _, item in group])
            for (index, _), receipt in zip(group, ranked, strict=True):
                output[index] = by_id[receipt["lead_id"]]
        except (ValueError, KeyError):
            return ordered
    return output


def _only_unverified_native(evidences: list[Evidence]) -> bool:
    """存在 derived-native 或 derived-hermes，且没有其它来源以 CASE_EVIDENCE 独立佐证。

    external-web-observation 即使 scope 是 CASE_EVIDENCE 也不能佐证。
    其它任意来源的 scope 不是 CASE_EVIDENCE（batch / legacy 等）也不能佐证。
    其它来源确为 CASE_EVIDENCE 时返回 False，沿用原档。没有 derived-native/derived-hermes 时
    返回 False，本闸不启用。
    """
    saw_derived = False
    for ev in evidences:
        source = ev.source if isinstance(ev.source, str) else ""
        if source in _UNVERIFIED_DERIVED_SOURCES:
            saw_derived = True
            continue
        if source == _EXTERNAL_WEB_SOURCE:
            continue
        if ev.scope is EvidenceScope.CASE_EVIDENCE:
            return False
    return saw_derived


def _apply_evidence_scope(lead: Lead, endpoint: Endpoint) -> None:
    """参考材料可见但不升级：无当前案件直接证据时结构化降到待核。"""
    if not has_case_evidence(endpoint.evidences):
        apply_downgrade(lead, DOWNGRADE_EVIDENCE_SCOPE, _EVIDENCE_SCOPE_NOTE)
    elif evaluate_usage(endpoint.evidences, "lead_priority")["state"] != "allowed":
        apply_downgrade(lead, DOWNGRADE_ADMISSION, ADMISSION_NOTE)


def quarantine_reference_only_leads(lead_items: list[Lead], endpoints: list[Endpoint]) -> None:
    """给载入的旧/外部报告补作用域闸；无直接案件证据的 Lead 一律降档。

    所有类别都可由自身 ``source_refs`` 取得资格；仅 DOMAIN/IP 还能由同值 Endpoint
    的直接证据兜底。不能给其它类别套用网络端点的值关联，否则同字面但不同语义的
    PAYMENT/CONTACT 等会被错误升级。
    """
    endpoints = shared_endpoints(lead_items, endpoints)
    direct: set[tuple[str, str]] = {
        (ep.kind, infra.match_key(ep.kind, ep.value))
        for ep in endpoints
        if ep.kind in {"domain", "ip"} and has_case_evidence(ep.evidences)
    }
    endpoint_refs: dict[tuple[str, str], list[Evidence]] = {}
    for ep in endpoints:
        if ep.kind in {"domain", "ip"}:
            endpoint_refs.setdefault((ep.kind, infra.match_key(ep.kind, ep.value)), []).extend(ep.evidences)
    for lead in lead_items:
        refs = list(lead.source_refs)
        if lead.category in {LeadCategory.DOMAIN, LeadCategory.IP}:
            kind = lead.category.value.lower()
            refs.extend(endpoint_refs.get((kind, infra.match_key(kind, lead.value)), []))
        if has_case_evidence(refs) and evaluate_usage(refs, "lead_priority")["state"] != "allowed":
            apply_downgrade(lead, DOWNGRADE_ADMISSION, ADMISSION_NOTE)
        elif evaluate_usage(refs, "lead_priority")["state"] == "allowed":
            lift_downgrade(lead, DOWNGRADE_ADMISSION)
        if has_case_evidence(lead.source_refs):
            continue
        if lead.category in {LeadCategory.DOMAIN, LeadCategory.IP}:
            kind = lead.category.value.lower()
            key = (kind, infra.match_key(kind, lead.value))
            if key in direct:
                continue
        apply_downgrade(lead, DOWNGRADE_EVIDENCE_SCOPE, _EVIDENCE_SCOPE_NOTE)


def build_endpoint_leads(
    endpoints: list[Endpoint],
    online: bool = True,
    *,
    sibling_pool: set[str] | None = None,
    framework: appframework.AppFramework | None = None,
    only_keys: set[tuple[str, str]] | None = None,
) -> list[Lead]:
    """把（已富化的）domain/IP 端点转成 DOMAIN/IP Lead。

    - domain 的归属优先级：icp > rdap（RDAP/whois 兜底）> whois；dns 托管 IP/ASN 入 evidence/notes。
    - IP 的 where_to_request 用 asn 结果。
    URL 端点不直接产 Lead（其归属取决于其 domain/ip 部分）。

    online=False 时在 Lead.notes 标明"离线扫描，归属未查询"，让报告能区分
    "查过查不到" 与 "压根没查"。

    ``framework`` 由调用方从 ``report.meta['app_framework']`` 复原后传入（见
    :func:`fxapk.core.appframework.framework_from_meta`）。给了就按该样本的实际框架
    判断哪个 .so 装着本应用代码；不给则退回全局并集这一宽口径。
    """
    # 样本内的低段位 IPv4 兄弟池：成簇（1.3.1.1 / 1.3.1.6 / 1.4.1.14）是版本号的主要产生形态，  # leak-scan: allow 判据说明所举的版本号/序号形态例子，非网络地址
    # 用来压住 classify_ip 的托管佐证豁免。全样本一次算好，逐端点只做减法。
    #
    # ★``sibling_pool`` 由调用方传入**全样本**的池。动态回灌只把新增端点交给本函数，若就地
    #   从 endpoints 自算，静态侧已成簇的兄弟就不在池里，新回灌的同形态值会被当孤值放行。
    low_octet_pool = sibling_pool if sibling_pool is not None else {
        infra._strip_port_suffix(ep.value)
        for ep in endpoints
        if ep.kind == "ip" and infra.is_low_octet_ipv4(ep.value)
    }
    # 哪些 native 库能被认出是「第三方 SDK 的二进制」——供 IP 侧判断裸地址是不是 SDK 内置常量。
    # ★同样要全样本一次算好：判据要看的是"这个库里还有没有该 SDK 自己的域名"，
    #   而域名端点与 IP 端点是两条独立记录，逐端点看不出来。
    vendor_libs = _vendor_sdk_libraries(endpoints, framework=framework)
    leads: list[Lead] = []
    for ep in endpoints:
        if only_keys is not None and (ep.kind, infra.match_key(ep.kind, ep.value)) not in only_keys:
            continue
        if ep.kind == "domain":
            leads.append(_domain_lead(ep, online))
        elif ep.kind == "ip":
            leads.append(_ip_lead(ep, online, low_octet_pool=low_octet_pool, vendor_libs=vendor_libs))
    return leads


def enrichment_was_online(meta: dict) -> bool:
    if "online" in meta:
        return bool(meta["online"])
    execution = meta.get("enrichment_execution")
    plan = meta.get("enrichment_plan")
    return not (
        meta.get("enrichment_skipped_offline")
        or (isinstance(execution, dict) and execution.get("reason") == "offline")
        or (isinstance(plan, dict) and plan.get("status") == "offline")
    )


def _evidence_removal_key(lead: Lead) -> tuple[str, str]:
    kind = lead.category.value.lower()
    return kind, infra.match_key(kind, lead.value)


def _remaining_endpoint_context(
    endpoints: list[Endpoint],
    meta: dict,
    leads: list[Lead],
    affected: set[tuple[str, str]],
) -> list[Endpoint]:
    from fxapk.core.web_supplement_preservation import union_evidence

    context: list[Endpoint] = []
    targets: dict[tuple[str, str], Endpoint] = {}
    for ep in endpoints:
        key = (ep.kind, infra.match_key(ep.kind, ep.value))
        if key not in affected:
            context.append(ep)
        elif key in targets:
            union_evidence(targets[key].evidences, ep.evidences)
        else:
            targets[key] = replace(ep, evidences=list(ep.evidences), enrichment=dict(ep.enrichment))
            context.append(targets[key])
    for lead in leads:
        key = _evidence_removal_key(lead)
        if key not in affected or not lead.source_refs:
            continue
        if key not in targets:
            targets[key] = Endpoint(kind=key[0], value=key[1])
            context.append(targets[key])
        union_evidence(targets[key].evidences, lead.source_refs)

    for endpoint in targets.values():
        admitted = admitted_refs(endpoint.evidences, "lead_priority")
        tier = infra.recompute_endpoint_tier(admitted or endpoint.evidences, is_web=meta.get("platform") == "web")
        if tier is not None:
            endpoint.enrichment["tier"] = tier
    return [ep for ep in context if ep.evidences or (ep.kind, infra.match_key(ep.kind, ep.value)) not in affected]


def regrade_instances(
    endpoints: list[Endpoint], meta: dict, existing: list[Lead], affected: set[tuple[str, str]] | None,
) -> dict[int, Lead | None]:
    if len(existing) < 2:
        return {}
    groups: dict[tuple[str, str], list[int]] = defaultdict(list)
    for i, lead in enumerate(existing):
        if lead.category in (LeadCategory.DOMAIN, LeadCategory.IP):
            groups[_evidence_removal_key(lead)].append(i)
    if not any(len(group) > 1 for group in groups.values()):
        return {}
    shared = shared_endpoints(existing, endpoints)
    result: dict[int, Lead | None] = {}
    for key, group in groups.items():
        if len(group) < 2:
            continue
        for i in group:
            prior = existing[i]
            if affected is not None and key not in affected:
                result[i] = prior
                continue
            fresh = rebuild_after_evidence_removal(shared, meta, [prior], {key}, only_affected=True)
            if fresh:
                row, = fresh
                row.value = prior.value
                row.where_to_request = prior.where_to_request
                row.evidence_to_obtain = list(prior.evidence_to_obtain)
                row.subject = prior.subject
                result[i] = row
            else:
                result[i] = None
    return result


def rebuild_after_evidence_removal(
    endpoints: list[Endpoint],
    meta: dict,
    existing: list[Lead],
    affected: set[tuple[str, str]] | None,
    *,
    only_affected: bool = False,
) -> list[Lead]:
    from fxapk.core.web_supplement import clamp_web_only_leads

    individual = regrade_instances(endpoints, meta, existing, affected)
    if affected is not None:
        endpoints = _remaining_endpoint_context(endpoints, meta, existing, affected)
    rebuilt = build_endpoint_leads(
        endpoints,
        online=enrichment_was_online(meta),
        framework=appframework.framework_from_meta(meta.get(appframework.META_KEY)),
        only_keys=affected if only_affected else None,
    )
    leads: list[Lead] = []
    if affected is None:
        leads = [lead for lead in existing if lead.category not in (LeadCategory.DOMAIN, LeadCategory.IP)]
    elif not only_affected:
        replaced = affected | {_evidence_removal_key(lead) for lead in rebuilt}
        leads = [lead for lead in existing if _evidence_removal_key(lead) not in replaced]
    if individual:
        separate = {_evidence_removal_key(existing[i]) for i in individual}
        rebuilt = [row for row in rebuilt if _evidence_removal_key(row) not in separate]
        leads = [row for row in leads if _evidence_removal_key(row) not in separate]
        leads.extend(row for row in individual.values() if row is not None and (
            not only_affected or affected is None or _evidence_removal_key(row) in affected
        ))
    previous = {_evidence_removal_key(lead): lead for lead in existing}
    for i, lead in enumerate(rebuilt):
        prior = previous.get(_evidence_removal_key(lead))
        if isinstance(prior, AnnotatedLead):
            rebuilt[i] = lead.with_report_annotations(prior.report_annotations)
    leads.extend(rebuilt)
    _apply_default_advice(leads)
    clamp_web_only_leads(leads)
    seal_base_advice(leads)
    apply_repack_quarantine(leads, meta, endpoints=endpoints)
    if affected is None:
        return leads
    restored = restore_index(meta)
    recalculated = {DOWNGRADE_EVIDENCE_SCOPE, DOWNGRADE_ADMISSION, DOWNGRADE_SOURCE_TIER}
    if "repack_identity" in meta:
        recalculated.add(DOWNGRADE_REPACK_IDENTITY)
    for lead in rebuilt:
        prior = previous.get(_evidence_removal_key(lead))
        if prior is not None:
            lead.sni_masquerade = list(dict.fromkeys([*prior.sni_masquerade, *lead.sni_masquerade]))
            for reason, message in prior.downgrades.items():
                if reason not in recalculated and reason not in lead.downgrades:
                    apply_downgrade(lead, reason, message)
        for reason in tuple(lead.downgrades):
            if is_restored(restored, lead.category.value, lead.value, reason):
                lift_downgrade(lead, reason)
        if prior is not None and prior.advice == lead.advice == ADVICE_INVESTIGATE:
            lead.subject = lead.subject or prior.subject
            lead.where_to_request = prior.where_to_request or lead.where_to_request
            lead.evidence_to_obtain = list(dict.fromkeys([*lead.evidence_to_obtain, *prior.evidence_to_obtain]))
    return leads


#: 一个 native 库里要出现几个**已知第三方基础设施域名**，才算认出它是厂商 SDK 的二进制。
#: 取 2 而不是 1：单个已知域名太容易被自带 .so 的样本顺手写进去（随手塞一个众所周知的
#: 大厂域名就能让同文件里的真后端地址降档），两个以上才构成"这确实是那家 SDK 的库"的形态。
_VENDOR_SDK_MIN_KNOWN_DOMAINS = 2

# 应用**自身**业务代码的编译产物（Flutter 的 libapp.so、Unity 的 libil2cpp.so 等）必须排除在
# 厂商库判定之外：整个应用的业务代码都在这类文件里，引用一堆第三方域名是常态（地图、头像、
# CDN、文档链接都写在业务代码里），"带 ≥2 个已知基础设施域名"这条形态判据必然命中，于是
# **同一文件里本应用的真后端会被一并降成待核**。实测踩过：一份 Flutter 样本的自建服务器与其
# 已确认的 C2 同处业务代码容器，却被判成"疑为该 SDK 内置常量"。
#
# 判据与各框架的产物命名是 :mod:`fxapk.core.appframework` 的单一真源，此处只调用它。


def _native_lib_of(location: object) -> str:
    """证据位置指向 native 库时返回其文件名（小写），否则空串。

    ``lib/arm64-v8a/libDingRtc.so`` 与 ``lib/armeabi-v7a/libDingRtc.so`` 折到同一个名字：
    多 ABI 是同一个库的多份拷贝，不该被当成两个来源。
    """
    loc = str(location or "").replace("\\", "/").lower()
    if not loc.endswith(".so"):
        return ""
    return loc.rsplit("/", 1)[-1]


def _vendor_sdk_libraries(
    endpoints: list[Endpoint], *, framework: appframework.AppFramework | None = None
) -> set[str]:
    """找出「带着 ≥2 个已知第三方基础设施域名」的 native 库文件名集合。

    ★应用自身业务代码的编译产物先行排除：它们必然携带多个第三方域名，不排除就会把
    本 App 的真后端一并降档。给了 ``framework``（该样本实际识别出的框架）就按它精确判，
    否则退回全局并集这一宽口径——两者的差别在于：Unity 样本里一个真叫 ``libapp.so``
    的第三方库，精确口径下不会被当成本应用代码而免检。
    """
    per_lib: dict[str, set[str]] = {}
    for ep in endpoints:
        if ep.kind != "domain" or not infra.is_known_infra(ep.value):
            continue
        for ev in admitted_refs(ep.evidences, "lead_priority"):
            lib = _native_lib_of(ev.location)
            if lib and not appframework.is_app_own_code(lib, framework):
                per_lib.setdefault(lib, set()).add(ep.value.lower())
    return {lib for lib, doms in per_lib.items() if len(doms) >= _VENDOR_SDK_MIN_KNOWN_DOMAINS}


def _vendor_sdk_constant(ep: Endpoint, vendor_libs: set[str]) -> str:
    """该端点是否**只**出现在某一个已认出的厂商 SDK 库内；是则返回库名，否则空串。

    要求"全部合格直接证据同属一个库"：未核的 derived-hermes/derived-native 等非直接来源
    不得把厂商 SDK 常量升格为建议调证 C2；只有存在其它合格来源（dex 串、资源、运行时）时
    判据才不适用。
    """
    eligible = admitted_refs(ep.evidences, "lead_priority")
    libs = {_native_lib_of(ev.location) for ev in eligible}
    if len(libs) != 1:
        return ""
    lib = libs.pop()
    return lib if lib and lib in vendor_libs else ""


# 结构化境外目标聚合的展示上限（防个别巨型主机塞爆 meta；完整原始数据仍在 endpoints[].enrichment）。
_OT_MAX_SUBDOMAINS = 50


def _as_dict(value: object) -> dict:
    """value 是 dict 则返回之，否则空 dict（兼容缺字段 / 坏结构）。"""
    return value if isinstance(value, dict) else {}


def _endpoint_parts(endpoint: object) -> tuple[str, str, dict]:
    """容错取出 Endpoint 或已序列化 endpoint 的分类、值与富化块。"""
    if isinstance(endpoint, Endpoint):
        return endpoint.kind, endpoint.value, _as_dict(endpoint.enrichment)
    if isinstance(endpoint, Mapping):
        return (
            str(endpoint.get("kind") or ""),
            str(endpoint.get("value") or ""),
            _as_dict(endpoint.get("enrichment")),
        )
    return "", "", {}


def _is_overseas_routing_candidate(kind: str, value: str, enrichment: dict) -> bool:
    """是否属于两阶段富化的高价值 domain/IP 候选。

    与 ``core.enrichment._enrichment_targets`` 共用同一组公共判据，但不反向导入该编排模块，
    避免 leads/enrichment 循环依赖。这个门使「未画像数」不会把已知 SDK/CDN 和私网噪音全数进去。
    """
    if kind == "domain":
        return infra.effective_advice(value, enrichment.get("tier")) == infra.ADVICE_INVESTIGATE
    if kind == "ip":
        advice, _reason = infra.classify_ip(value)
        return advice == infra.ADVICE_INVESTIGATE
    return False


def _lead_network_key(lead: object) -> tuple[str, str] | None:
    """取最终 Lead 的 domain/IP 匹配键；非最高档或坏结构返回 None。"""
    if isinstance(lead, Lead):
        category: object = lead.category
        value = lead.value
        advice = lead.advice
    elif isinstance(lead, Mapping):
        category = lead.get("category")
        value = str(lead.get("value") or "")
        advice = lead.get("advice")
    else:
        return None
    if advice != infra.ADVICE_INVESTIGATE or not value:
        return None

    if isinstance(category, LeadCategory):
        category_name = category.value
    elif isinstance(category, Mapping):
        category_name = str(
            category.get("_value_")
            or category.get("value")
            or category.get("_name_")
            or category.get("name")
            or ""
        )
    else:
        category_name = str(category or "")
    category_name = category_name.rsplit(".", 1)[-1].upper()
    if category_name not in {LeadCategory.DOMAIN.value, LeadCategory.IP.value}:
        return None
    kind = category_name.lower()
    normalized = infra.match_key(kind, value).strip().lower().rstrip(".")
    return (kind, normalized) if normalized else None


def _final_network_target_keys(final_leads: object) -> set[tuple[str, str]] | None:
    """最终/安全投影 Lead 中的最高档网络标的；None 表示旧报告未提供 leads。"""
    if not isinstance(final_leads, (list, tuple)):
        return None
    return {
        key
        for lead in final_leads
        if (key := _lead_network_key(lead)) is not None
    }


def _project_overseas_profiles(
    profiled_targets: object,
    final_leads: object,
) -> list[dict]:
    """profile-only 列表按最终 DOMAIN/IP 调证标的做不变更原数据的展示投影。"""
    target_items = profiled_targets if isinstance(profiled_targets, (list, tuple)) else []
    final_keys = _final_network_target_keys(final_leads)
    allowed_values = {value for _kind, value in final_keys} if final_keys is not None else None
    projected: list[dict] = []
    for target in target_items:
        if not isinstance(target, Mapping):
            continue
        host = str(target.get("host") or "").strip().lower().rstrip(".")
        if not host or (allowed_values is not None and host not in allowed_values):
            continue
        projected.append(dict(target))
    return projected


def _supported_jurisdiction(value: str, enrichment: dict) -> str:
    """只用结果协议许可的 DNS/ASN/Shodan hit 判基础设施辖区。"""
    try:
        return forensic.classify_jurisdiction(
            value,
            dns=provider_payload_if_hit(enrichment, "dns"),
            asn=provider_payload_if_hit(enrichment, "asn"),
            shodan=provider_payload_if_hit(enrichment, "shodan"),
        )
    except Exception:  # noqa: BLE001 — 覆盖统计不得中断报告；保守记未知
        logger.debug("[overseas_targets] 辖区判定失败：%s", value, exc_info=True)
        return forensic.JURIS_UNKNOWN


def _overseas_target_coverage(
    endpoints: object,
    profiled_targets: object,
    final_leads: object = None,
) -> dict[str, object]:
    """统计境外/辖区未知候选与 Shodan/CT 画像之间的覆盖缺口。

    ``overseas_targets`` 从设计上就是 **profile-only**：只收 Shodan 或证书透明度
    已返回实质画像的主机。因此候选全集需独立从 endpoint 路由面计算：先以
    最终/安全投影后 ``advice=建议调证`` 的 DOMAIN/IP Lead 值限定分母，再严格只读 ``source_status=hit``
    许可的 DNS/ASN/Shodan payload 判辖区。没有可用归属信号的路由候选保守记为
    「未知」，不会因 Shodan/CT 无记录或失败而从覆盖分母消失。

    返回仅含聚合计数，不增加新的原值导出面。旧报告若只有 profile 列表而缺
    leads/endpoints，profile 主机仍并入分母，保证 ``profiled <= total``。
    """
    candidate_jurisdiction: dict[str, str] = {}
    final_keys = _final_network_target_keys(final_leads)
    endpoint_items = endpoints if isinstance(endpoints, (list, tuple)) else []
    for endpoint in endpoint_items:
        kind, value, enrichment = _endpoint_parts(endpoint)
        endpoint_key = (
            kind,
            infra.match_key(kind, value).strip().lower().rstrip("."),
        )
        if not value:
            continue
        if final_keys is not None:
            if endpoint_key not in final_keys:
                continue
        elif not _is_overseas_routing_candidate(kind, value, enrichment):
            continue
        jurisdiction = _supported_jurisdiction(value, enrichment)
        if jurisdiction == forensic.JURIS_DOMESTIC:
            continue
        candidate_jurisdiction[endpoint_key[1]] = jurisdiction

    profiled_hosts: set[str] = set()
    target_items = _project_overseas_profiles(profiled_targets, final_leads)
    for target in target_items:
        if not isinstance(target, Mapping):
            continue
        host = str(target.get("host") or "").strip().lower().rstrip(".")
        if not host:
            continue
        profiled_hosts.add(host)
        candidate_jurisdiction.setdefault(
            host,
            str(target.get("jurisdiction") or forensic.JURIS_UNKNOWN),
        )

    candidate_hosts = set(candidate_jurisdiction)
    profiled_in_scope = candidate_hosts & profiled_hosts
    by_jurisdiction = {
        forensic.JURIS_FOREIGN: sum(
            value == forensic.JURIS_FOREIGN for value in candidate_jurisdiction.values()
        ),
        forensic.JURIS_UNKNOWN: sum(
            value != forensic.JURIS_FOREIGN for value in candidate_jurisdiction.values()
        ),
    }
    return {
        "scope": "profile-only",
        "candidate_hosts_total": len(candidate_hosts),
        "profiled_hosts": len(profiled_in_scope),
        "unprofiled_hosts": len(candidate_hosts - profiled_in_scope),
        "by_jurisdiction": by_jurisdiction,
        "note": (
            "overseas_targets 只列 Shodan/CT 已返回实质画像的主机，不是境外/"
            "辖区未知候选全表；profiled_hosts=0 不表示没有候选。候选分母只纳入"
            "最终/安全投影后仍为建议调证的 DOMAIN/IP，辖区只读状态许可的 "
            "DNS/ASN/Shodan payload。"
        ),
    }


def _build_overseas_targets(endpoints: list[Endpoint]) -> list[dict]:
    """把各端点已命中的 Shodan/CT 画像聚合成**结构化、按主机**的列表。

    供 digest / HTML / Codex **机器可读**地查询/聚合/交叉比对（候选归属/端口/服务/技术栈/关联子域），
    免去从 evidence_to_obtain 的自然语言串里解析。字段只形成基础设施候选，不能单独确认 Origin、家族
    或运营者。该列表是 **profile-only 投影**，不是境外/辖区未知候选全表；只有
    ASN/DNS 归属或 Shodan/CT 无记录的候选不会入列表，它们由
    :func:`_overseas_target_coverage` 计入未画像分母。辖区门控只收【国外 + 未知】主机。
    绝不抛（坏字段安全跳过）。

    每条结构（契约 D）：{host, ip, jurisdiction, asn, org, country, ports[],
    services[{port, product, version}], tech_stack[], related_subdomains[]}
    ——不含 cves / exposed_paths / active_probed。
    """
    out: list[dict] = []
    for ep in endpoints:
        if ep.kind not in ("domain", "ip"):
            continue
        e = _as_dict(ep.enrichment)
        shodan = provider_payload_if_hit(e, "shodan")
        certs = provider_payload_if_hit(e, "certs")
        asn = provider_payload_if_hit(e, "asn")
        if not (shodan or certs):
            continue

        juris = _supported_jurisdiction(ep.value, e)
        if juris == forensic.JURIS_DOMESTIC:
            continue  # 境内不呈现境外目标（与渲染层一致）

        entry: dict[str, object] = {"host": ep.value, "jurisdiction": juris}

        # 基础设施候选归属（shodan 优先，IP 端点用自身值兜底，asn 富化再兜底）。
        ip = shodan.get("ip") or (ep.value if ep.kind == "ip" else "") or asn.get("ip")
        if ip:
            entry["ip"] = ip
        asn_no = shodan.get("asn") or asn.get("asn")
        if asn_no:
            entry["asn"] = asn_no
        org = shodan.get("org") or shodan.get("isp") or asn.get("org") or asn.get("isp")
        if org:
            entry["org"] = org
        country = shodan.get("country") or asn.get("country")
        if country:
            entry["country"] = country

        # 端口（shodan 被动扫库）。
        ports = sorted({p for p in (shodan.get("ports") or []) if isinstance(p, int)})
        if ports:
            entry["ports"] = ports

        # 服务指纹（shodan：port/product/version）。
        services: list[dict] = []
        for s in shodan.get("services") or []:
            if isinstance(s, dict) and s.get("port") is not None:
                svc: dict[str, object] = {"port": s.get("port")}
                if s.get("product"):
                    svc["product"] = s.get("product")
                if s.get("version"):
                    svc["version"] = s.get("version")
                services.append(svc)
        if services:
            entry["services"] = services

        # 技术栈/后台框架指纹：常见弱候选，须由独立锚点复核。
        tech = exposure.assess_tech_stack(shodan)
        if tech:
            entry["tech_stack"] = tech

        # 关联子域候选（crt.sh CT 日志 + shodan 关联主机名；去重，不代表控制关系）。
        subs = [h for h in (certs.get("related_hostnames") or []) if isinstance(h, str)]
        for h in shodan.get("hostnames") or []:
            if isinstance(h, str) and h not in subs:
                subs.append(h)
        if subs:
            entry["related_subdomains"] = subs[:_OT_MAX_SUBDOMAINS]

        # 仅在确实有实质内容时收（光 host/jurisdiction 无意义）。
        if len(entry) > 2:
            out.append(entry)
    return out


# advice 兜底：未自带研判建议的 Lead 按类别给默认值。
# DOMAIN/IP 不在此表（其 advice 已由 build_endpoint_leads 按 infra 分级赋值）。
_DEFAULT_ADVICE_BY_CATEGORY: dict[LeadCategory, str] = {
    LeadCategory.CRYPTO_RECIPE: infra.ADVICE_INVESTIGATE,
    LeadCategory.SDK_SERVICE: infra.ADVICE_INVESTIGATE,
    LeadCategory.PAYMENT: infra.ADVICE_INVESTIGATE,
    LeadCategory.CONFIG_KEY: infra.ADVICE_INVESTIGATE,
    LeadCategory.PACKER: infra.ADVICE_INVESTIGATE,
    LeadCategory.CONTACT: infra.ADVICE_INVESTIGATE,
    LeadCategory.SIGNING: infra.ADVICE_REVIEW,
    # 以下分析器均按证据档自带 advice；此处仅兜底未研判项（默认待核，绝不默认建议调证）。
    LeadCategory.ADMIN_PANEL: infra.ADVICE_REVIEW,
    LeadCategory.FOURTH_PARTY_PAYMENT: infra.ADVICE_REVIEW,
    LeadCategory.SMS_FORWARDING: infra.ADVICE_REVIEW,
    LeadCategory.CARD_MERCHANT: infra.ADVICE_REVIEW,
    LeadCategory.SELF_HOSTED_IM: infra.ADVICE_REVIEW,
    LeadCategory.WALLET_SECRET: infra.ADVICE_INVESTIGATE,
    LeadCategory.BACKEND_CREDENTIAL: infra.ADVICE_INVESTIGATE,
}


# 静态提取云/SaaS凭据配置（精确厂商上下文键名）。
# 受批厂商前缀的单一真源：analyzers/backend_credential 从这里导入，core 不反向依赖 analyzers。
APPROVED_CLOUD_CREDENTIAL_PREFIXES: dict[str, tuple[str, ...]] = {
    "aliyun": ("aliyun_", "alicloud_"),
    "tencent_cloud": ("tencent_", "qcloud_"),
    "huawei_cloud": ("huawei_", "huaweicloud_"),
    "qiniu": ("qiniu_",),
    "upyun": ("upyun_",),
    "rongcloud": ("rongcloud_", "rong_cloud_"),
    "agora": ("agora_",),
}

_CLOUD_CONFIG_KEY_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{6,96}$")

_CLOUD_PROVIDER_CORPORATE_ROUTING: dict[str, tuple[str, tuple[str, ...]]] = {
    "aliyun": (
        "阿里云计算有限公司（阿里云）",
        (
            "向阿里云计算有限公司（阿里云）调取该凭据所属主账号及 RAM 子账号的实名认证（KYC）主体信息与注册时间",
            "调取该账号绑定的实名手机号、邮箱及支付宝/银行卡等支付结算账户与账单记录",
            "调取该账号名下关联的 OSS Bucket、ECS 实例、域名及云资源绑定清单",
            "调取涉案时间段内该凭据关联的近期 API 访问来源 IP 及操作审计（ActionTrail）日志",
        ),
    ),
    "tencent_cloud": (
        "腾讯云计算（北京）有限责任公司（腾讯云）",
        (
            "向腾讯云计算（北京）有限责任公司（腾讯云）调取该凭据所属主账号及 CAM 子账号的实名认证（KYC）主体信息与注册时间",
            "调取该账号绑定的实名手机号、邮箱及微信支付/银行卡等支付结算账户与账单记录",
            "调取该账号名下关联的 COS 存储桶、CVM 实例、域名及云资源绑定清单",
            "调取涉案时间段内该凭据关联的近期 API 访问来源 IP 及云审计（CloudAudit）日志",
        ),
    ),
    "huawei_cloud": (
        "华为云计算技术有限公司（华为云）",
        (
            "向华为云计算技术有限公司（华为云）调取该凭据所属主账号及 IAM 子账号的实名认证（KYC）主体信息与注册时间",
            "调取该账号绑定的实名手机号、邮箱及支付结算账户与账单记录",
            "调取该账号名下关联的 OBS 存储桶、ECS 实例、域名及云资源绑定清单",
            "调取涉案时间段内该凭据关联的近期 API 访问来源 IP 及云审计（CTS）日志",
        ),
    ),
    "qiniu": (
        "上海七牛信息技术有限公司（七牛云）",
        (
            "向上海七牛信息技术有限公司（七牛云）调取该凭据所属账号的实名认证（KYC）主体信息与注册时间",
            "调取该账号绑定的实名手机号、邮箱及支付结算账户与账单记录",
            "调取该账号名下关联的 Kodo 存储空间、CDN 加速域名及云资源绑定清单",
            "调取涉案时间段内该凭据关联的近期 API 访问来源 IP 及操作审计日志",
        ),
    ),
    "upyun": (
        "杭州又拍云科技有限公司（又拍云）",
        (
            "向杭州又拍云科技有限公司（又拍云）调取该凭据所属主账号及操作员账号的实名认证（KYC）主体信息与注册时间",
            "调取该账号绑定的实名手机号、邮箱及支付结算账户与账单记录",
            "调取该账号名下关联的存储服务空间、加速域名及云资源绑定清单",
            "调取涉案时间段内该凭据关联的近期 API 访问来源 IP 及操作审计日志",
        ),
    ),
    "rongcloud": (
        "北京云中融信网络科技有限公司（融云 RongCloud）",
        (
            "向北京云中融信网络科技有限公司（融云 RongCloud）调取该 AppSecret/AppKey 所属开发者账号的实名认证（KYC）主体信息与注册时间",
            "调取该账号绑定的实名手机号、邮箱及支付结算账户与账单记录",
            "调取该账号名下关联的应用实例、回调配置及服务资源绑定清单",
            "调取涉案时间段内该凭据关联的近期 Server API 访问来源 IP 及操作审计日志",
        ),
    ),
    "agora": (
        "上海兆言网络科技有限公司（声网 Agora）",
        (
            "向上海兆言网络科技有限公司（声网 Agora）调取该 AppCertificate/CustomerSecret 所属开发者账号的实名认证（KYC）主体信息与注册时间",
            "调取该账号绑定的实名手机号、邮箱及支付结算账户与账单记录",
            "调取该账号名下关联的项目 AppID、频道配置及服务资源绑定清单",
            "调取涉案时间段内该凭据关联的近期 API 访问来源 IP 及操作审计日志",
        ),
    ),
}

_CLOUD_PROVIDER_ALIAS_TO_ID: dict[str, str] = {
    "aliyun": "aliyun",
    "aliyun cloud credential": "aliyun",
    "阿里云": "aliyun",
    "阿里云计算有限公司（阿里云）": "aliyun",
    "tencent_cloud": "tencent_cloud",
    "tencent cloud credential": "tencent_cloud",
    "腾讯云": "tencent_cloud",
    "腾讯云计算（北京）有限责任公司（腾讯云）": "tencent_cloud",
    "huawei_cloud": "huawei_cloud",
    "huawei cloud credential": "huawei_cloud",
    "华为云": "huawei_cloud",
    "华为云计算技术有限公司（华为云）": "huawei_cloud",
    "qiniu": "qiniu",
    "qiniu storage credential": "qiniu",
    "七牛云": "qiniu",
    "上海七牛信息技术有限公司（七牛云）": "qiniu",
    "upyun": "upyun",
    "upyun storage credential": "upyun",
    "又拍云": "upyun",
    "杭州又拍云科技有限公司（又拍云）": "upyun",
    "rongcloud": "rongcloud",
    "rongcloud im credential": "rongcloud",
    "融云": "rongcloud",
    "融云 rongcloud": "rongcloud",
    "北京云中融信网络科技有限公司（融云 rongcloud）": "rongcloud",
    "agora": "agora",
    "agora rtc credential": "agora",
    "声网": "agora",
    "声网 agora": "agora",
    "上海兆言网络科技有限公司（声网 agora）": "agora",
}


def cloud_credential_provider_routing(provider_label: str) -> tuple[str, tuple[str, ...]]:
    """按受批厂商 ID 或标签生成真实受文机关与具体取证清单 ``(where_to_request, evidence_to_obtain)``。"""
    cleaned = provider_label.strip()
    pid = _CLOUD_PROVIDER_ALIAS_TO_ID.get(cleaned.lower())
    if pid is not None:
        return _CLOUD_PROVIDER_CORPORATE_ROUTING[pid]
    recipient = cleaned or "待核（云/SaaS服务厂商）"
    evidence = (
        f"向{recipient}调取该凭据所属账号的实名认证（KYC）主体信息与注册时间",
        f"调取该账号在{recipient}绑定的实名手机号、邮箱及支付结算账户记录",
        "调取该账号名下关联的云存储/计算/应用资源绑定清单",
        "调取涉案时间段内该凭据关联的近期 API 访问来源 IP 及操作审计日志",
    )
    return recipient, evidence


def parse_cloud_provider_hit_value(value: object) -> tuple[str, str, str] | None:
    """解析 7 家受批云/SaaS 厂商原始上下文凭据命中值 ``provider_id:config_key=<RAW>``。

    排除旧版固定脱敏标记 ``[REDACTED]``；合法返回 ``(provider_id, config_key, raw_value)``。
    """
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if ":" not in stripped:
        return None
    provider_id, rest = stripped.split(":", 1)
    prefixes = APPROVED_CLOUD_CREDENTIAL_PREFIXES.get(provider_id)
    if not prefixes or "=" not in rest:
        return None
    config_key, raw_value = rest.split("=", 1)
    if not raw_value or not raw_value.strip() or raw_value.strip() == "[REDACTED]":
        return None
    if not _CLOUD_CONFIG_KEY_NAME_RE.fullmatch(config_key):
        return None
    if config_key != config_key.lower() or not config_key.startswith(prefixes):
        return None
    parts = [p for p in re.split(r"[_.-]+", config_key) if p]
    if len(parts) < 2:
        return None
    return provider_id, config_key, raw_value


def is_cloud_provider_hit_value(value: object) -> bool:
    """判断线索值是否为 7 家受批云/SaaS 厂商原始上下文凭据命中值（排除 ``=[REDACTED]``）。"""
    return parse_cloud_provider_hit_value(value) is not None


def is_redacted_cloud_provider_credential_value(value: object) -> bool:
    """判断 BACKEND_CREDENTIAL 线索值是否为 7 家受批云/SaaS 厂商的旧版固定脱敏凭据标记。"""
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if ":" not in stripped or not stripped.endswith("=[REDACTED]"):
        return False
    provider_id, rest = stripped.split(":", 1)
    prefixes = APPROVED_CLOUD_CREDENTIAL_PREFIXES.get(provider_id)
    if not prefixes or "=" not in rest:
        return False
    config_key, marker = rest.split("=", 1)
    return marker == "[REDACTED]" and config_key.startswith(prefixes)

#: 与 ``analyzers/repack_identity.VERDICT_REPACK_SUSPECTED`` 同值。
#: 这里刻意写字面量而不 import：core 层不该反向依赖 analyzers（分层倒置）。
#: 两处一致性由 tests 里的一条断言钉住——改了一边另一边会红。
_VERDICT_REPACK_SUSPECTED = "repack_suspected"

_REPACK_QUARANTINE_NOTE = (
    "疑似正版应用重打包：该端点可能属被仿冒的正版厂商，在与官方同版本包差分核实前"
    "按疑似正版资产隔离（建议调证→待核）；差分确认属注入后可人工恢复"
)

_REPACK_SDK_PREFIXES: tuple[str, ...] = (
    "android.",
    "androidx.",
    "java.",
    "javax.",
    "kotlin.",
    "kotlinx.",
    "dalvik.",
    "com.android.",
    "com.google.",
    "com.firebase.",
    "com.crashlytics.",
    "com.facebook.",
    "com.tencent.",
    "com.tencentcloudapi.",
    "com.trtc.",
    "com.qq.",
    "com.alipay.",
    "com.alibaba.",
    "com.aliyun.",
    "com.taobao.",
    "com.umeng.",
    "com.huawei.",
    "com.honor.",
    "com.xiaomi.",
    "com.heytap.",
    "com.oppo.",
    "com.coloros.",
    "com.vivo.",
    "com.meizu.",
    "com.samsung.",
    "com.bytedance.",
    "com.pangle.",
    "com.ss.android.",
    "com.volcengine.",
    "com.baidu.",
    "com.amap.",
    "com.autonavi.",
    "com.squareup.",
    "com.bumptech.",
    "com.appsflyer.",  # leak-scan: allow public third-party SDK prefix
    "com.adjust.",
    "io.sentry.",
    "com.amazonaws.",
    "com.microsoft.",
    "com.sina.",
    "com.weibo.",
    "com.netease.",
    "com.kuaishou.",
    "com.kwad.",
    "com.meituan.",
    "com.jd.",
    "com.pdd.",
    "com.xunmeng.",
    "com.igexin.",
    "com.getui.",
    "cn.jpush.",
    "cn.jiguang.",
    "com.mob.",
    "com.sharesdk.",
    "com.geetest.",
    "com.shumei.",
    "com.ishumei.",
    "com.talkingdata.",
    "com.sensorsdata.",
    "com.growingio.",
    "com.qiniu.",
    "com.qcloud.",
    "io.agora.",
    "com.agora.",
    "com.zego.",
    "im.zego.",
    "io.rong.",
    "com.hyphenate.",
    "com.easemob.",
    "io.flutter.",
    "io.reactivex.",
    "io.card.",
    "org.opencv.",
    "org.webrtc.",
    "net.sqlcipher.",
    "org.bouncycastle.",
    "org.greenrobot.",
    "org.jetbrains.",
    "okhttp3.",
    "okio.",
    "retrofit2.",
    "retrofit.",
    "rx.",
    "dagger.",
    "butterknife.",
    "timber.",
    "com.airbnb.",
    "com.fasterxml.",
    "com.github.",
    "com.jakewharton.",
    "com.drakeet.",
    "com.blankj.",
    "com.unity3d.",
    "com.flurry.",
    "com.ironsource.",
    "com.applovin.",
    "com.vungle.",
    "com.chartboost.",
    "com.mbridge.",
    "com.anythink.",
    "com.sigmob.",
    "com.stripe.",
    "com.paypal.",
    "com.braintreepayments.",
    "com.twilio.",
    "com.branch.",
    "com.mixpanel.",
    "com.amplitude.",
    "com.segment.",
    "com.onesignal.",
    "com.braze.",
    "com.zendesk.",
    "com.intercom.",
    "com.datadog.",
    "com.newrelic.",
    "com.bugsnag.",
    "com.instabug.",
    "com.mapbox.",
    "com.iflytek.",
    "com.megvii.",
    "com.sensetime.",
    "com.sun.",
    "com.ibm.",
    "com.oracle.",
    "com.apple.",
    "com.mozilla.",
    "org.apache.",
    "org.json.",
    "org.slf4j.",
    "org.chromium.",
)


@functools.lru_cache(maxsize=1)
def _all_repack_sdk_prefixes() -> tuple[str, ...]:
    """Union built-in stock/library prefixes with all ``dex_prefixes`` in ``sdks.yaml``."""
    prefixes: set[str] = set(_REPACK_SDK_PREFIXES)
    try:
        from fxapk.core.registry import load_rules

        data = load_rules("sdks")
    except Exception:
        data = None
    if isinstance(data, Mapping):
        raw_sdks = data.get("sdks")
        if isinstance(raw_sdks, list):
            for entry in raw_sdks:
                if not isinstance(entry, Mapping):
                    continue
                for raw_pfx in entry.get("dex_prefixes") or ():
                    if not isinstance(raw_pfx, str):
                        continue
                    norm = raw_pfx.strip().lstrip("L").rstrip(";").replace("/", ".").strip(".").lower()
                    if "." in norm:
                        prefixes.add(f"{norm}.")
    return tuple(sorted(prefixes))

_REPACK_CIPHER_DECODE_TOKENS: tuple[str, ...] = (
    "aes",
    "des",
    "3des",
    "rc4",
    "xor",
    "chacha",
    "rsa",
    "sm4",
    "decrypt",
    "cipher",
)

_REPACK_CDN_ORG_TOKENS: tuple[str, ...] = (
    "cloudflare",
    "akamai",
    "fastly",
    "cloudfront",
    "cdn",
    "wangsu",
    "chinanetcenter",
    "alibaba",
    "aliyun",
    "tencent",
    "amazon",
    "aws",
    "google",
    "microsoft",
    "azure",
)

_REPACK_IMPLANT_C2_PATHS: tuple[str, ...] = (
    "/rat/cmd",
    "/rat/heartbeat",
    "/rat/exec",
    "/rat/ping",
    "/accessibility/inject",
    "/accessibility/hijack",
    "/hook/sms",
    "/sms/exfil",
    "/sms/upload",
    "/sms/forward",
    "/implant/",
    "/bot/checkin",
)

_REPACK_IMPLANT_ROLES: frozenset[str] = frozenset({"implant_c2", "trojan_c2", "c2"})
_REPACK_JAVA_DEX_SOURCES: frozenset[str] = frozenset({"dex", "java", "derived-dex"})


def _normalize_repack_url(raw: str) -> str:
    """Normalize only scheme/host (plus root dot & default port); preserve path and query case."""
    try:
        parsed = urlsplit(raw.strip())
        scheme = parsed.scheme.lower()
        if not scheme or "@" in parsed.netloc:
            return ""
        host = (parsed.hostname or "").rstrip(".").lower()
        port = parsed.port
    except ValueError:
        return ""
    if not host:
        return ""
    if (scheme in ("http", "ws") and port == 80) or (scheme in ("https", "wss") and port == 443):
        port = None
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{scheme}://{netloc}{path}{query}"


def _normalize_java_location(location: str) -> str:
    raw = str(location or "").strip()
    if not raw:
        return ""
    if raw.startswith("L") and ";" in raw:
        raw = raw[1:].split(";", 1)[0]
    raw = raw.replace("/", ".").replace(":", ".").strip(".")
    return raw.lower()


def _host_brand_tokens(meta: Mapping[str, Any] | None) -> set[str]:
    if not isinstance(meta, Mapping):
        return set()
    tokens: set[str] = set()
    generic = {"com", "net", "org", "cn", "io", "app", "android", "mobile", "client", "wallet", "official", "example", "test"}
    rid = meta.get("repack_identity")
    candidates: list[str] = []
    if isinstance(rid, Mapping):
        for key in ("host_package", "host_package_prefix", "matched_brand", "brand"):
            val = rid.get(key)
            if isinstance(val, str) and val.strip():
                candidates.append(val.strip().lower())
    pkg = meta.get("package_name")
    if isinstance(pkg, str) and pkg.strip():
        candidates.append(pkg.strip().lower())
    for item in candidates:
        for seg in re.split(r"[._\-/]+", item):
            if len(seg) >= 3 and seg not in generic:
                tokens.add(seg)
    return tokens


def _collect_isolated_prefix_rules(
    meta: Mapping[str, Any] | None,
) -> tuple[tuple[str, ...], tuple[str, ...], set[str], tuple[str, ...]]:
    if not isinstance(meta, Mapping):
        return (), (), set(), ()
    rid = meta.get("repack_identity")
    if not isinstance(rid, Mapping):
        return (), (), set(), ()
    status = rid.get("prefix_isolation_status")
    if isinstance(status, str) and status.startswith("unavailable"):
        return (), (), set(), ()
    raw_candidates = rid.get("isolated_package_prefix_candidates")
    if not isinstance(raw_candidates, list):
        return (), (), set(), ()
    brand_tokens = _host_brand_tokens(meta)
    sdk_prefixes = _all_repack_sdk_prefixes()
    allowed: list[str] = []
    blocked: list[str] = []
    for item in raw_candidates:
        is_blocked_action = False
        if isinstance(item, str):
            pref = item.strip().lower().strip(".")
        elif isinstance(item, Mapping):
            if "isolation_action" in item and item.get("isolation_action") != "review_pending_official_diff":
                is_blocked_action = True
            raw_pref = item.get("prefix") or item.get("package_prefix")
            pref = raw_pref.strip().lower().strip(".") if isinstance(raw_pref, str) else ""
        else:
            pref = ""
        if not pref or "." not in pref:
            continue
        pref_dot = f"{pref}."
        if is_blocked_action or any(pref_dot.startswith(sdk) for sdk in sdk_prefixes) or (
            brand_tokens and (set(pref.split(".")) & brand_tokens)
        ):
            if pref not in blocked:
                blocked.append(pref)
            continue
        if pref not in allowed:
            allowed.append(pref)
    return tuple(allowed), tuple(blocked), brand_tokens, sdk_prefixes


def _norm_loc_matches_isolated(
    norm_loc: str,
    allowed_prefixes: tuple[str, ...],
    blocked_prefixes: tuple[str, ...],
    brand_tokens: set[str],
    sdk_prefixes: tuple[str, ...],
) -> bool:
    if not norm_loc or not allowed_prefixes:
        return False
    norm_dot = f"{norm_loc}."
    if any(norm_dot.startswith(sdk) for sdk in sdk_prefixes):
        return False
    if brand_tokens and (set(norm_loc.split(".")) & brand_tokens):
        return False
    best_allowed = max(
        (len(pref) for pref in allowed_prefixes if norm_loc == pref or norm_loc.startswith(f"{pref}.")),
        default=-1,
    )
    if best_allowed < 0:
        return False
    best_blocked = max(
        (len(pref) for pref in blocked_prefixes if norm_loc == pref or norm_loc.startswith(f"{pref}.")),
        default=-1,
    )
    return best_allowed > best_blocked


def _isolated_non_brand_prefixes(meta: Mapping[str, Any] | None) -> list[str]:
    allowed, _blocked, _brand, _sdks = _collect_isolated_prefix_rules(meta)
    return list(allowed)


def _is_direct_repack_ref(ev: Evidence) -> bool:
    if not isinstance(ev, Evidence):
        return False
    source = str(ev.source or "").strip().casefold()
    if source in _UNVERIFIED_DERIVED_SOURCES or source == _EXTERNAL_WEB_SOURCE or source == "sdk":
        return False
    return ev.scope is EvidenceScope.CASE_EVIDENCE


def _host_matches_brand(host: str, brand_tokens: set[str]) -> bool:
    if not brand_tokens or not host:
        return False
    labels = set(re.split(r"[.\-]+", host.lower()))
    return bool(labels & brand_tokens)


def _decode_chain_is_encrypted(chain: object) -> bool:
    if not isinstance(chain, (list, tuple)):
        return False
    for step in chain:
        if not isinstance(step, str):
            continue
        low = step.strip().lower()
        if any(tok in low for tok in _REPACK_CIPHER_DECODE_TOKENS):
            return True
    return False


def _endpoint_is_cdn_or_cloud(ep: Endpoint) -> bool:
    enrichment = ep.enrichment if isinstance(ep.enrichment, Mapping) else {}
    att = enrichment.get("attribution")
    if isinstance(att, Mapping):
        for ip_row in (att.get("ips") or []):
            if not isinstance(ip_row, Mapping):
                continue
            if ip_row.get("edge_provider") or ip_row.get("is_cdn") or ip_row.get("cdn_provider"):
                return True
            text = " ".join(
                str(ip_row.get(field) or "")
                for field in ("org", "as_name", "holder", "isp", "asn_holder", "provider")
            ).lower()
            if any(tok in text for tok in _REPACK_CDN_ORG_TOKENS):
                return True
    for key in ("asn", "ipinfo", "whois", "cymru", "ripestat_bgp"):
        blob = enrichment.get(key)
        if not isinstance(blob, Mapping):
            continue
        text = " ".join(
            str(blob.get(field) or "")
            for field in ("org", "as_name", "holder", "isp", "asn_holder", "registrant")
        ).lower()
        if any(tok in text for tok in _REPACK_CDN_ORG_TOKENS):
            return True
    return False


def _endpoint_has_verified_non_cdn_asn(ep: Endpoint) -> bool:
    """Return True ONLY when verified positive ASN/org enrichment confirms non-CDN/non-cloud hosting."""
    enrichment = ep.enrichment if isinstance(ep.enrichment, Mapping) else {}
    if not enrichment or _endpoint_is_cdn_or_cloud(ep):
        return False
    for provider in ("asn", "ipinfo", "whois", "cymru", "ripestat_bgp"):
        blob = provider_payload_if_hit(enrichment, provider)
        if not isinstance(blob, Mapping):
            continue
        if any(
            str(blob.get(field) or "").strip()
            for field in ("asn", "org", "as_name", "holder", "isp", "asn_holder", "registrant")
        ):
            return True
    att = enrichment.get("attribution")
    if isinstance(att, Mapping):
        for ip_row in (att.get("ips") or []):
            if not isinstance(ip_row, Mapping):
                continue
            if ip_row.get("edge_provider") or ip_row.get("is_cdn") or ip_row.get("cdn_provider"):
                return False
            if any(
                str(ip_row.get(field) or "").strip()
                for field in ("asn", "org", "as_name", "holder", "isp", "asn_holder")
            ):
                return True
    return False


def _index_url_endpoint_refs(endpoints: Iterable[Endpoint] | None) -> dict[str, list[Evidence]]:
    index: dict[str, list[Evidence]] = {}
    for ep in (endpoints or ()):
        if not (isinstance(ep, Endpoint) and ep.kind == "url" and ep.value):
            continue
        direct = [ev for ev in (ep.evidences or []) if isinstance(ev, Evidence) and _is_direct_repack_ref(ev)]
        admitted = admitted_refs(direct, "lead_priority") if direct else []
        if not admitted:
            continue
        norm = _normalize_repack_url(ep.value)
        if norm:
            index.setdefault(norm, []).extend(admitted)
    return index


def is_independent_repack_c2_lead(
    lead: Lead,
    meta: Mapping[str, Any] | None,
    endpoints: Iterable[Endpoint] | None = None,
    *,
    url_ep_refs_by_norm_url: Mapping[str, list[Evidence]] | None = None,
) -> bool:
    """Return True ONLY when a repack sample's network lead shows positive independent C2/implant specificity.

    Inherited stock/vendor/SDK/baseline domains (such as ``api.legit-vendor.example.com``) MUST return False
    so repack quarantine downgrades them to ``待核``.
    """
    if lead.category not in (LeadCategory.DOMAIN, LeadCategory.IP, LeadCategory.REMOTE_CONFIG):
        return False
    value = str(lead.value or "").strip()
    if not value:
        return False
    value_low = value.lower()
    if lead.category is LeadCategory.REMOTE_CONFIG:
        norm_lead_url = _normalize_repack_url(value)
        if not norm_lead_url:
            return False
        rc_refs: list[Evidence] = [
            ev for ev in (lead.source_refs or []) if isinstance(ev, Evidence) and _is_direct_repack_ref(ev)
        ]
        if url_ep_refs_by_norm_url is not None:
            rc_refs.extend(url_ep_refs_by_norm_url.get(norm_lead_url, ()))
        else:
            for ep in (endpoints or ()):
                if (
                    isinstance(ep, Endpoint)
                    and ep.kind == "url"
                    and ep.value
                    and _normalize_repack_url(ep.value) == norm_lead_url
                ):
                    for ev in (ep.evidences or []):
                        if isinstance(ev, Evidence) and _is_direct_repack_ref(ev):
                            rc_refs.append(ev)
        rc_refs = admitted_refs(rc_refs, "lead_priority")
        if not rc_refs:
            return False
        for ev in rc_refs:
            if isinstance(ev.provenance, Mapping) and ev.provenance.get("implant_attributed") is True:
                return True
        allowed_prefixes, blocked_prefixes, rc_brand_tokens, rc_sdk_prefixes = (
            _collect_isolated_prefix_rules(meta)
        )
        if allowed_prefixes:
            for ev in rc_refs:
                if str(ev.source or "").strip().casefold() not in _REPACK_JAVA_DEX_SOURCES:
                    continue
                loc_obj = ev.locator if isinstance(ev.locator, Mapping) else {}
                raw_desc = loc_obj.get("class_descriptor")
                coord = raw_desc if isinstance(raw_desc, str) and raw_desc.strip() else ev.location
                norm_loc = _normalize_java_location(coord)
                if _norm_loc_matches_isolated(
                    norm_loc, allowed_prefixes, blocked_prefixes, rc_brand_tokens, rc_sdk_prefixes
                ):
                    return True
        return False
    bare_value = infra._strip_port_suffix(value_low)

    if lead.category is LeadCategory.DOMAIN:
        if infra.classify_domain(bare_value)[0] != infra.ADVICE_INVESTIGATE:
            return False
    else:
        if infra.classify_ip(bare_value)[0] == infra.ADVICE_SKIP:
            return False

    ep_list = list(endpoints) if endpoints is not None else []
    matched_host_eps: list[Endpoint] = []
    matched_url_eps: list[Endpoint] = []
    for ep in ep_list:
        if not isinstance(ep, Endpoint) or not ep.value:
            continue
        ep_direct_evs = [ev for ev in (ep.evidences or []) if _is_direct_repack_ref(ev)]
        ep_val_low = ep.value.strip().lower()
        if ep.kind == lead.category.value.lower() and (
            ep_val_low == value_low or infra._strip_port_suffix(ep_val_low) == bare_value
        ):
            matched_host_eps.append(ep)
        elif ep.kind == "url" and ep_direct_evs:
            try:
                host = (urlsplit(ep.value).hostname or "").lower()
            except ValueError:
                host = ""
            if host and host == bare_value:
                matched_url_eps.append(ep)

    direct_refs: list[Evidence] = []
    for ev in (lead.source_refs or []):
        if isinstance(ev, Evidence) and _is_direct_repack_ref(ev):
            direct_refs.append(ev)
    for ep in (*matched_host_eps, *matched_url_eps):
        for ev in (ep.evidences or []):
            if isinstance(ev, Evidence) and _is_direct_repack_ref(ev):
                direct_refs.append(ev)

    if not direct_refs:
        return False

    brand_tokens = _host_brand_tokens(meta)

    # 1) Explicit implant-attributed provenance on an admitted direct CASE_EVIDENCE ref.
    for ev in direct_refs:
        prov = ev.provenance
        if isinstance(prov, Mapping) and prov.get("implant_attributed") is True:
            return True

    # 2) RD8 isolated divergent non-brand/non-SDK package prefix matching evidence location.
    allowed_prefixes, blocked_prefixes, rule_brand_tokens, rule_sdk_prefixes = (
        _collect_isolated_prefix_rules(meta)
    )
    admitted_direct_refs = (
        admitted_refs(direct_refs, "lead_priority") if allowed_prefixes and direct_refs else []
    )
    if allowed_prefixes and admitted_direct_refs:
        for ev in admitted_direct_refs:
            loc_obj = ev.locator if isinstance(ev.locator, Mapping) else {}
            raw_desc = loc_obj.get("class_descriptor")
            coord = raw_desc if isinstance(raw_desc, str) and raw_desc.strip() else ev.location
            norm_loc = _normalize_java_location(coord)
            if _norm_loc_matches_isolated(
                norm_loc, allowed_prefixes, blocked_prefixes, rule_brand_tokens, rule_sdk_prefixes
            ):
                return True

    # 3) Decoded encrypted remote-config or runtime-decrypted non-infra host unrelated to brand.
    if not _host_matches_brand(bare_value, brand_tokens):
        for ev in direct_refs:
            src = str(ev.source or "").strip().casefold()
            if src == "runtime-decrypted":
                return True
            if src == "remote-config" and isinstance(ev.provenance, Mapping):
                if _decode_chain_is_encrypted(ev.provenance.get("decode_chain")):
                    return True
        if isinstance(meta, Mapping):
            artifacts = meta.get("remote_config_artifacts")
            if isinstance(artifacts, list):
                for art in artifacts:
                    if not isinstance(art, Mapping):
                        continue
                    if not _decode_chain_is_encrypted(art.get("decode_chain")):
                        continue
                    found_hosts = {
                        str(h).strip().lower()
                        for field in ("domains", "ips")
                        for h in (art.get(field) or [])
                        if isinstance(h, str)
                    }
                    if bare_value in found_hosts or value_low in found_hosts:
                        return True

    # 4) Raw non-private non-CDN public IP C2: fail closed unless observed at runtime
    #    (OBSERVED_CONTACT_SOURCES) AND backed by verified non-CDN/non-cloud ASN enrichment.
    if lead.category is LeadCategory.IP:
        try:
            addr = ipaddress.ip_address(bare_value)
        except ValueError:
            addr = None
        observed_runtime = any(
            str(ev.source or "").strip().casefold() in OBSERVED_CONTACT_SOURCES
            for ev in direct_refs
        )
        admitted_host_eps = [
            ep
            for ep in matched_host_eps
            if not ep.evidences or any(_is_direct_repack_ref(ev) for ev in ep.evidences)
        ]
        if (
            addr is not None
            and addr.is_global
            and observed_runtime
            and not infra.is_public_dns_resolver(bare_value)
            and not infra.is_authoritative_dns_host(bare_value)
            and not infra.is_low_octet_ipv4(bare_value)
            and admitted_host_eps
            and not any(_endpoint_is_cdn_or_cloud(ep) for ep in admitted_host_eps)
            and any(_endpoint_has_verified_non_cdn_asn(ep) for ep in admitted_host_eps)
        ):
            return True

    # 5) Explicit implant/trojan C2 path or role unrelated to host brand (admitted direct evidence only).
    if not _host_matches_brand(bare_value, brand_tokens):
        for ep in matched_url_eps:
            try:
                path = (urlsplit(ep.value).path or "").lower()
            except ValueError:
                path = ""
            if any(tok in path for tok in _REPACK_IMPLANT_C2_PATHS):
                return True
        for ep in (*matched_host_eps, *matched_url_eps):
            if not any(_is_direct_repack_ref(ev) for ev in (ep.evidences or [])):
                continue
            enrichment = ep.enrichment if isinstance(ep.enrichment, Mapping) else {}
            role = str(enrichment.get("role") or "").strip().lower()
            if role in _REPACK_IMPLANT_ROLES:
                return True
        for ev in direct_refs:
            snippet_low = str(ev.snippet or "").lower()
            if any(tok in snippet_low for tok in _REPACK_IMPLANT_C2_PATHS):
                return True

    return False


def apply_repack_quarantine(
    leads: list[Lead],
    meta: dict,
    endpoints: Iterable[Endpoint] | None = None,
) -> list[str]:
    """样本判为「正版重打包」时，把其网络端点从调证出口隔离。返回被隔离的值。

    **为什么必须机制化，而不能只发一条警告**：自研马甲包与正版重打包件的接口 / 域名
    **归属完全相反**——后者属于被仿冒的正版厂商。而 ``advice == "建议调证"`` 是四个输出口
    的共同闸门：closure 目标选择、letters 调证函套打、``ioc --only-investigate`` 导出、
    HTML 的「C2/主控域名」红标区块。只要这一个字段不变，被仿冒厂商的官方域名就会一路走到
    自动生成的调证函草稿里，全靠人工在几十条 finding 中读到一条 MEDIUM 警告才能拦下。
    实测发生过同型错误：正版钱包的 156 条接口被整体错归为团伙资产。

    **选择性放行**：若某条线索满足 :func:`is_independent_repack_c2_lead`（明确的独立植入/C2 特征，
    如 ``implant_attributed`` 溯源、RD8 隔离分叉包前缀、加密远控配置解密或非 CDN 裸公网 IP 等），
    则豁免重打包隔离，保留 ``建议调证``；其余继承自原厂/SDK/基线的域名一律降为 ``待核``。

    幂等：:func:`models.apply_downgrade` 对同一来源 id 只更新说明并返回 ``False``，故运行时
    回灌路径重复调用安全，返回值里也不会出现重复。
    """
    rid = meta.get("repack_identity") if isinstance(meta, dict) else None
    if not (isinstance(rid, dict) and rid.get("verdict") == _VERDICT_REPACK_SUSPECTED):
        return []
    # 人工已核实放行的不再复压。没有这道门，「换版本重跑一次」就把上一次的人工核实抹掉——
    # 而重跑是常态，等于人工恢复永远白做。墓碑按 (类别, 值, 来源) 精确匹配：同一条线索被别的
    # 来源压着的部分不受影响。
    restored = restore_index(meta if isinstance(meta, dict) else None)
    ep_cache = list(endpoints) if endpoints is not None else None
    url_ep_refs: dict[str, list[Evidence]] | None = (
        _index_url_endpoint_refs(ep_cache)
        if any(ld.category is LeadCategory.REMOTE_CONFIG for ld in leads)
        else None
    )
    quarantined: list[str] = []
    for lead in leads:
        if lead.category not in (LeadCategory.DOMAIN, LeadCategory.IP, LeadCategory.REMOTE_CONFIG):
            continue
        base = lead.base_advice if lead.base_advice is not None else lead.advice
        if base != infra.ADVICE_INVESTIGATE:
            continue
        if is_restored(restored, lead.category.value, lead.value, DOWNGRADE_REPACK_IDENTITY):
            continue
        if is_independent_repack_c2_lead(lead, meta, ep_cache, url_ep_refs_by_norm_url=url_ep_refs):
            continue
        if apply_downgrade(lead, DOWNGRADE_REPACK_IDENTITY, _REPACK_QUARANTINE_NOTE):
            quarantined.append(lead.value)
    return quarantined


#: 配置值里取 host 用的形态：``key=<scheme>://host[:port]/...`` 或 ``key=host:port``。
#: 只认这两种；取不出 host 就当"这条配置里没有地址"，行为逐字不变。
_CONFIG_VALUE_HOST_RE = re.compile(
    r"=\s*(?:[a-z][a-z0-9+.\-]*://)?(?P<host>\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._\-]+)(?::\d{1,5})?(?:[/?#]|$)"
)


def _config_value_unroutable_host(value: str) -> str:
    """配置值里的地址是否**不可对外查询**（本机 / 私网 / 保留段）；是则返回那个 host。

    ★为什么要按值分档：``CONFIG_KEY`` 原先不看值一律兜到最高档出口，于是
    ``baseURL=https://localhost:60267`` 这种也进去了——本机地址没有对外查询对象，
    名额却被它占着。

    ★判据刻意只认两种形态：字面 ``localhost``，或**能解析成 IP 且非全球可路由**。
      绝不用"无点即无效"那条口径——渠道 SDK 的 APP_KEY、``AES_KEY=0123…``、
      ``debug=true`` 这些值都是无点单串，那样会把整类真线索一起降掉。
    """
    m = _CONFIG_VALUE_HOST_RE.search(str(value or ""))
    if m is None:
        return ""
    host = m.group("host").strip("[]").rstrip(".").lower()
    if not host:
        return ""
    if host == "localhost" or host.endswith(".localhost"):
        return host
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return ""  # 不是 IP 字面 —— 域名与随机串一律不碰
    return host if not addr.is_global else ""


def _apply_default_advice(leads: list[Lead]) -> None:
    """给未自带 advice 的 Lead 按类别填默认研判建议（就地修改，不覆盖已有值）。"""
    for lead in leads:
        if (
            lead.category == LeadCategory.BACKEND_CREDENTIAL
            and (
                is_cloud_provider_hit_value(lead.value)
                or is_redacted_cloud_provider_credential_value(lead.value)
            )
            and (not lead.where_to_request or not lead.evidence_to_obtain)
        ):
            # 载入的线索不带注册表标签：以受批 provider_id 标识候选服务方。
            where, evidence = cloud_credential_provider_routing(lead.value.split(":", 1)[0])
            if not lead.where_to_request:
                lead.where_to_request = where
            if not lead.evidence_to_obtain:
                lead.evidence_to_obtain = list(evidence)
        if lead.advice:  # 分析器/构造器已研判，尊重之。
            continue
        default = _DEFAULT_ADVICE_BY_CATEGORY.get(lead.category)
        if not default:
            continue
        if lead.category == LeadCategory.CONFIG_KEY and default == infra.ADVICE_INVESTIGATE:
            local = _config_value_unroutable_host(lead.value)
            if local:
                # ★只降待核、绝不判 SKIP：开发者本机调试端口残留本身是构建环境痕迹，
                #   有情报价值，必须留在清单上让人看见。
                lead.advice = infra.ADVICE_REVIEW
                note = f"配置值指向不可对外查询的地址（{local}：本机/私网/保留段）；作构建环境痕迹留待人工核"
                lead.notes = f"{lead.notes}；{note}" if lead.notes else note
                continue
        lead.advice = default


# 离线扫描时附加到归属为空的端点 Lead 的说明。
_OFFLINE_NOTE = "离线扫描：未做 WHOIS/ICP/ASN 归属查询，归属待联网或人工核（非查无结果）"



def _apply_forensic(
    advice: str, host: str, evidence_to_obtain: list[str], notes: str, **enr: object
) -> str:
    """对「建议调证」的后端 Lead 按基础设施辖区候选追加分层取证路径。

    就地向 evidence_to_obtain 追加路径证据，返回带辖区标签的 notes。非建议调证（infra/私网/
    待核）不标——只给真后端分流。绝不抛（forensic 为纯函数）。
    """
    if advice != infra.ADVICE_INVESTIGATE:
        return notes
    juris = forensic.classify_jurisdiction(host, **enr)
    fp = forensic.forensic_path(juris)
    evidence_to_obtain.extend(fp.evidence)

    # CDN/反代边界不因辖区改变：任何边缘都不能写成 Origin，并应列出分发侧依法调证字段。
    evidence_to_obtain.extend(
        forensic.render_origin_hint(enr.get("dns"), enr.get("asn"))
    )

    # ★ 境外候选证据按**最终辖区**门控（与两遍富化同口径，落到渲染层）：仅【国外 + 未知】渲染；
    #   国内（含 shodan country 把国外/未知翻成国内的情形）：一概不渲染——避免一条最终标
    #   「国内·评估依法调证」的 Lead 上挂着境外候选富化痕迹（呈现自相矛盾、不可审计）。
    if juris in (forensic.JURIS_FOREIGN, forensic.JURIS_UNKNOWN):
        # 境外基础设施候选（Shodan）：归属(IP/ASN/geo) + 端口/服务记录 + 关联主机名候选。
        evidence_to_obtain.extend(forensic.render_overseas_targets(enr.get("shodan")))
        # 证书透明度（crt.sh）：CT 日志关联子域候选；共享证书/多租户须排除。
        evidence_to_obtain.extend(forensic.render_related_subdomains(enr.get("certs")))
        # 技术栈/后台框架指纹（Shodan banner）：仅作弱候选，不研判漏洞。
        _tech = exposure.assess_tech_stack(enr.get("shodan"))
        evidence_to_obtain.extend(forensic.render_tech_stack(_tech))
    return f"{notes}；{fp.label}" if notes else fp.label


def _domain_lead(ep: Endpoint, online: bool = True) -> Lead:
    icp = provider_payload_if_hit(ep.enrichment, "icp")
    rdap = provider_payload_if_hit(ep.enrichment, "rdap")
    whois = provider_payload_if_hit(ep.enrichment, "whois")
    dns = provider_payload_if_hit(ep.enrichment, "dns")
    shodan = provider_payload_if_hit(ep.enrichment, "shodan")
    certs = provider_payload_if_hit(ep.enrichment, "certs")

    # 归属优先级：icp（中国备案实名）> rdap（RDAP/whois 兜底）> whois（独立，已基本不再路由）。
    subject = (
        icp.get("subject")
        or rdap.get("registrant")
        or rdap.get("org")
        or whois.get("registrant")
        or whois.get("org")
    )
    where = None
    evidence_to_obtain: list[str] = []
    enriched = bool(icp or rdap or whois or dns)

    rdap_registrar = rdap.get("registrar")
    whois_registrar = whois.get("registrar")

    if icp.get("subject") or icp.get("license_no"):
        where = "工信部 ICP 备案系统 / 备案服务商"
        if icp.get("license_no"):
            evidence_to_obtain.append(
                f"ICP 备案号 {icp.get('license_no')} 的备案主体与接入信息（登记关系，不等于 App 运营关系）"
            )
        else:
            evidence_to_obtain.append("ICP 备案主体与接入信息（登记关系，不等于 App 运营关系）")
    elif rdap_registrar:
        where = f"域名注册商：{rdap_registrar}"
        evidence_to_obtain.append("RDAP/WHOIS 注册人/注册邮箱/注册时间")
    elif whois_registrar:
        where = f"域名注册商：{whois_registrar}"
        evidence_to_obtain.append("WHOIS 注册人/注册邮箱/注册时间")
    else:
        where = "域名注册商 / ICP 备案系统（需人工核）"
        evidence_to_obtain.append("RDAP / WHOIS / ICP 备案主体信息")

    confidence = Confidence.HIGH if subject else Confidence.MEDIUM
    is_private_domain = bool(ep.is_private or host_is_private(ep.value))

    # infra 分级：命中已知基础设施→无需调证；私网/无效→无需调证或待核；否则→建议调证。
    if is_private_domain and not enriched:
        where = "内网/私网保留域名（无公网注册商可调证）"
        evidence_to_obtain = []
        confidence = Confidence.LOW
        advice, cls_reason = infra.ADVICE_SKIP, "私网/本机保留域名，不发起公网注册商调证"
        distribution_edge = None
        cdn = None
    else:
        advice, cls_reason = infra.classify_domain(ep.value)
        distribution_edge = tenant_distribution_edge(ep.value, dns)
        cdn = forensic.cdn_vendor(dns)
    if distribution_edge is not None:
        provider = str(distribution_edge.get("request_target") or "")
        distribution_domain = str(distribution_edge.get("distribution_domain") or "")
        custom_hostname = str(distribution_edge.get("custom_hostname") or "")
        product = infra.tenant_distribution_product(distribution_domain)
        cname_evidence = (
            f"DNS CNAME 将自定义域名 {custom_hostname} 指向完整分发域名 "
            f"{distribution_domain}；"
            if custom_hostname
            else f"根据完整分发域名 {distribution_domain} "
        )
        if product.get("id") == "aws.cloudfront.tenant_distribution":
            where = f"CDN / 分发服务商：{provider}"
            evidence_to_obtain.append(
                f"{cname_evidence}检索对应 CloudFront Distribution；"
                "依法调取 AWS 账号、Distribution ID/配置、Alternate Domain Names、Origin 及 "
                "OAC/OAI、访问日志、CloudTrail 与关联 AWS 资源；边缘地址不得写成 Origin"
            )
        else:
            kind = "Serverless / 函数计算服务商" if product.get("kind") == "serverless" else "边缘 / 网关服务商"
            where = f"{kind}：{provider}（{product.get('product', '')}）"
            evidence_to_obtain.append(
                f"{cname_evidence}检索对应{product.get('lookup', '租户资源')}；"
                "依法调取租户账户实名与付款记录、资源配置及变更、绑定的自定义域名、后端/回源配置、"
                "访问日志与控制面审计日志；网关/边缘地址不得写成源站"
            )
    elif cdn:
        request_provider = (
            "Amazon Web Services, Inc."
            if "cloudfront" in cdn.casefold()
            else f"{cdn}（需核实法定主体）"
        )
        distribution_target = f"CDN / 分发服务商候选：{request_provider}"
        where = f"{where}；{distribution_target}" if where else distribution_target
    notes = _endpoint_notes(ep, online, enriched)
    if subject:
        registration_boundary = "主体字段来自域名备案/注册记录，仅表示登记关系，不等于 App 运营者"
        notes = f"{notes}；{registration_boundary}" if notes else registration_boundary

    # 对象存储桶模板：判据链把它降到待核，而**降档的理由必须跟到线索上**——否则出口只看得到
    # 一条没有来由的「待核」，读的人无从知道「这是个桶名占位符、下一步该去取运行时真桶名」。
    # ★窄门：只搬运这一类的理由，不把全部 REVIEW 域名的 reason 一律拼进 notes——那是另一件
    #   事（爆炸半径大得多），本刀不夹带。IP 侧早有同款先例（降待核的理由跟到线索上）。
    if advice == infra.ADVICE_REVIEW and infra.tenant_bucket_template(ep.value) is not None:
        notes = f"{notes}；{cls_reason}" if notes else cls_reason

    # DNS 富化：把当前解析 IP / 托管 ASN 作为解析时点候选呈现，不直接把解析 IP 当租户落点。
    hosting_note = _dns_hosting_note(dns)
    if hosting_note:
        evidence_to_obtain.append(hosting_note)
        notes = f"{notes}；{hosting_note}" if notes else hosting_note

    # 被动 DNS 历史：与上面的"当前解析"并列。★同时进 evidence_to_obtain 与 notes——
    #   文书渲染读的是前者，notes 在文书全文里不呈现，只写 notes 等于读的人看不到。
    pdns_note = _passive_dns_note(ep.enrichment)
    if pdns_note:
        evidence_to_obtain.append(pdns_note)
        notes = f"{notes}；{pdns_note}" if notes else pdns_note

    # C1：域名来源可信度档降可信。当端点仅见于第三方库文件/超大字符串表（tier=
    #   library-file / bulk-string）且 classify 仍判"建议调证"（即非已知 infra/
    #   library-embedded、非私网）时，把 advice 降为"待核"并标低可信。★ 绝不降为"无需
    #   调证"（避免误杀真 C2）；已是 infra/私网档的不动（app tier 的真 C2 不受影响）。
    #   用 infra.effective_advice 统一判据（与目标筛选同口径，防判据漂移）。
    tier = ep.enrichment.get("tier")
    # ★与 IP 侧（:func:`_ip_lead`）同口径的实连豁免：真连过的域名不因"它也出现在某个
    #   库文件/超大字符串表里"降档。此前只有 IP 侧有这条，域名侧带 runtime-pcap 实连
    #   证据照样被压待核——`is_runtime_contact` 徽标标着实连、advice 却是待核，出口自相
    #   矛盾，且 runtime-first 的闭环候选被 advice 门挡掉。口径同样必须是严格的
    #   OBSERVED_CONTACT_SOURCES（runtime-derived 只证明"出现在 runtime 报告里"，不豁免）。
    eligible_refs = admitted_refs(ep.evidences, "lead_priority")
    rt_meta = ep.enrichment.get("runtime") if isinstance(ep.enrichment, dict) else None
    verified_rt_payload = (
        isinstance(rt_meta, Mapping)
        and rt_meta.get("target_attributed") is True
        and rt_meta.get("has_payload") is True
    )
    domain_runtime_observed = any(
        ev.scope is EvidenceScope.CASE_EVIDENCE
        and (
            str(ev.source) in OBSERVED_CONTACT_SOURCES
            or (verified_rt_payload and str(ev.source) in {"runtime-modified", "runtime-ebpf"})
        )
        for ev in eligible_refs
    )
    tier_suppressed = (
        advice == infra.ADVICE_INVESTIGATE
        and not domain_runtime_observed
        and infra.effective_advice(ep.value, tier) != infra.ADVICE_INVESTIGATE
    )
    tier_note = "仅见于第三方库文件/超大字符串表，疑似库内置，低可信"
    if tier_suppressed:
        # ★这里的 LOW **留在判据链里**（不随降档走）：它编码的是「这条端点的静态出处只有
        #   库文件/超大字符串表」这一**证据强度**事实，撤销降档之后该事实依然成立。其余三个
        #   位点的 LOW 则跟着降档一起去掉——那些是当年没有结构化降档记录时，借 confidence
        #   当可见标记的历史代偿，现在 downgrades 就是那个标记。
        confidence = Confidence.LOW
    # 未核 derived-native：其它来源非 CASE_EVIDENCE，或仅为 external-web-observation 时，
    # 不得升 MEDIUM / 建议调证。其它来源的 CASE_EVIDENCE 仍按原档。
    if _only_unverified_native(ep.evidences):
        confidence = Confidence.LOW
        advice = infra.ADVICE_REVIEW

    # 伪装 SNI：该域名只在**非标准 TLS 端口**上作为 SNI 出现过（判据见
    # ``dynamic.pcap_ingest.sni_camouflage_carriers``，事实随 Endpoint 一起传过来）。
    #
    # ★这是本项目最重的那类误判的入口：非标端口上的 ClientHello 写着谁，证明不了这台机器归谁
    #   运营——自建协议借知名域名的名义混入背景流量是常见手法。此处若照常判
    #   ``ADVICE_INVESTIGATE``，出口就会为被冒用域名套打出一份指向其持有方的文书，把无关第三方
    #   列成了标的。实测（1.4.0）已真的对两个知名服务各生成了一份。
    #
    # ★只降到 ``ADVICE_REVIEW``、不判 ``ADVICE_SKIP``：样本作者完全可以注册一个知名域名的近似域
    #   自用，一律排除会把真 C2 藏起来。降档关掉自动套打，同时留在清单里供人核。
    masq_carriers = _sni_masquerade_carriers(ep)
    masq_note = (
        f"⚠ 该域名仅作为 SNI 出现在非标准 TLS 端口（{'、'.join(masq_carriers)}）上——"
        "标准端口之外，ClientHello 里的 SNI 不构成「该域名运营方即此端点运营方」的证据，"
        "系伪装的可能性高。★标的应是承载它的 IP:端口，**不是**该域名的持有方；"
        "如确需以此域名为标的，须先人工核实证书 / Host 与之一致。"
    ) if masq_carriers else ""

    # ★构造提前到抑制之前：``apply_downgrade`` 要有 Lead 对象才能记账。``advice`` 此刻还是
    #   判据链的结论，正好同时作为 ``base_advice`` 封存；随后的档位一律由 helper 算出。
    lead = Lead(
        category=LeadCategory.DOMAIN,
        value=ep.value,
        subject=subject,
        where_to_request=where,
        evidence_to_obtain=evidence_to_obtain,
        confidence=confidence,
        source_refs=list(ep.evidences),
        notes=notes,
        advice=advice,
        base_advice=advice,
        # 被冒用的域名，其 Lead 的标的**就是**被借用的那个名字——故填自身。方向与 IP 侧
        # （「本连接借用了谁」）相反，字段语义一致：这条线索上出现的这些名字，其持有方与
        # 本案无关，不得作为受文机关。★必须结构化：那段说明在合并与出口两处都会丢。
        sni_masquerade=[ep.value] if masq_carriers else [],
    )
    if tier_suppressed:
        apply_downgrade(lead, DOWNGRADE_SOURCE_TIER, tier_note)
    if masq_carriers:
        apply_downgrade(lead, DOWNGRADE_SNI_MASQUERADE, masq_note)
    _apply_evidence_scope(lead, ep)

    # ★必须读**压完之后**的 lead.advice：_apply_forensic 只对最高档就地追加取证路径，
    #   传压之前的档位会让被抑制的线索多出一段取证路径——与旧行为相反。旧代码此处传的是被
    #   降档语句改写过的局部变量，等价于压完之后的值，这里保持一致。
    #   （evidence_to_obtain 是同一个 list 对象，就地追加对上面构造的 lead 同样可见。）
    lead.notes = _apply_forensic(
        lead.advice, ep.value, evidence_to_obtain, lead.notes,
        icp=icp, rdap=rdap, whois=whois, dns=dns,
        shodan=shodan,
        certs=certs,
    )
    return lead


def _sni_masquerade_carriers(ep: Endpoint) -> list[str]:
    """取端点上「只在非标端口作 SNI 出现」的承载端点列表；没有 / 结构不符 → 空列表。绝不抛。"""
    raw = ep.enrichment.get(SNI_MASQUERADE_KEY)
    if not isinstance(raw, dict):
        return []
    carriers = raw.get("carriers")
    if not isinstance(carriers, list):
        return []
    return [str(c).strip() for c in carriers if str(c).strip()]


#: ASN 归属被判为这几类时，算「这个地址落在租户可查的托管段上」——用作低段位裸 IP 的升级佐证。
#: ★刻意不含 CDN / security_proxy：CDN 边缘本就不该当源站进调证函（见线索清单约定）。
_TENANT_HOSTING_CATEGORIES = frozenset({CAT_CLOUD, CAT_HOSTING_RESELLER, CAT_IDC})


def _is_tenant_hosting_asn(asn: dict) -> bool:
    """ASN 富化结果是否指向「租户可查的托管段」（云 / IDC / 托管转售）。

    只在 :func:`infra.classify_ip` 的低段位豁免里当**佐证之一**用，不单独构成任何结论：
    绝大多数全球 IP 都有 ASN，光"有数据"没有区分度。
    """
    if not isinstance(asn, dict):
        return False
    org = asn.get("org") or asn.get("isp") or ""
    asn_no = str(asn.get("asn") or "") or None
    return classify_network(str(org), asn_no) in _TENANT_HOSTING_CATEGORIES


#: IP 侧 tier 降档的记账说明。与域名侧措辞对齐，但点明「公共节点」这一 IP 特有的实际形态
#: （第三方库硬编码的 RPC/DNS/时间服务节点），让读线索的人知道该核什么。
_IP_TIER_NOTE = "仅见于第三方库文件/超大字符串表，疑似库内置的公共节点，低可信"


def _ip_lead(
    ep: Endpoint,
    online: bool = True,
    *,
    low_octet_pool: set[str] | None = None,
    vendor_libs: set[str] | None = None,
) -> Lead:
    asn = provider_payload_if_hit(ep.enrichment, "asn")
    shodan = provider_payload_if_hit(ep.enrichment, "shodan")
    certs = provider_payload_if_hit(ep.enrichment, "certs")

    subject = asn.get("org") or asn.get("isp") or asn.get("asn")
    where = None
    evidence_to_obtain: list[str] = []
    enriched = bool(asn)

    cdn = forensic.cdn_vendor(None, asn)
    if cdn:
        where = f"CDN / 分发服务商：{subject or cdn}"
        evidence_to_obtain.append(
            "核实该边缘 IP 的分发服务关系，依法调取账户/租户、分发与绑定域名、回源配置、访问日志及控制面审计记录；边缘 IP 不得写成 Origin"
        )
    elif subject:
        where = f"云厂商 / IDC：{subject}"
        evidence_to_obtain.append(
            "核实资源持有与实际承载角色后，依法调取该 IP 在涉案时段的租户/实名/访问日志"
        )
    else:
        where = "云厂商 / IDC（需人工核 ASN 归属）"
        evidence_to_obtain.append("ASN 归属及租户信息")

    confidence = Confidence.HIGH if subject else Confidence.MEDIUM

    # IP 研判：内网/回环（端点已标 is_private）无需调证；其余交 classify_ip 分级——
    # 点分四段字面未必是地址，实测语料里版本号与 ASN.1 OID 大量以 confidence=HIGH
    # 混进"建议调证"，把闭环预算与外部富化额度吃光。判据用得着证据片段来判断
    # 这个字面在样本里是否当地址使用（带端口 / 在 URL 里），故把 snippet 拼给它。
    ip_reason = ""
    # ★用 OBSERVED_CONTACT_SOURCES 而非 startswith("runtime")：后者会把
    #   runtime-derived（手编/回灌，只证明"出现在 runtime 报告里"）与解密派生值
    #   也当成实连证据。豁免形态判据这种事，必须用严格口径，与 attribution 侧同源。
    #   ★提取成变量：classify_ip 与下面的 tier 降档共用同一口径——真连过的 IP 两处都豁免。
    eligible_refs = admitted_refs(ep.evidences, "lead_priority")
    rt_meta = ep.enrichment.get("runtime") if isinstance(ep.enrichment, dict) else None
    verified_rt_payload = (
        isinstance(rt_meta, Mapping)
        and rt_meta.get("target_attributed") is True
        and rt_meta.get("has_payload") is True
    )
    runtime_observed = any(
        ev.scope is EvidenceScope.CASE_EVIDENCE
        and (
            str(ev.source) in OBSERVED_CONTACT_SOURCES
            or (verified_rt_payload and str(ev.source) in {"runtime-modified", "runtime-ebpf"})
        )
        for ev in eligible_refs
    )
    if ep.is_private:
        advice = infra.ADVICE_SKIP
    else:
        # ★全量扫证据、不截前 N 条：带端口/URL 的那条可能排在任何位置，
        #   漏看一条就可能把真实后端降成待核。snippet 有长度上限，全量拼接开销可控。
        context = " ".join((ev.snippet or "") for ev in eligible_refs)
        bare = infra._strip_port_suffix(ep.value)
        advice, ip_reason = infra.classify_ip(
            ep.value,
            context=context,
            runtime_observed=runtime_observed,
            # 低段位裸 IP 的定向豁免佐证：ASN 落托管段 + 样本内无同形态编号序列。
            hosting_attributed=_is_tenant_hosting_asn(asn),
            low_octet_siblings=len((low_octet_pool or set()) - {bare}),
            # 全部证据都在某厂商 SDK 的 .so 内（该文件同时带着该 SDK 自有域名）→ 降待核。
            vendor_sdk_binary=_vendor_sdk_constant(ep, vendor_libs or set()),
        )

    endpoint_notes = _endpoint_notes(ep, online, enriched)
    # 被动 DNS 历史：对 IP 而言是"这台机器上历史挂过哪些域名"——既是落点佐证，也是跨样本
    # 并簇的线索。与域名侧同样两处都写（文书读 evidence_to_obtain，不读 notes）。
    ip_pdns_note = _passive_dns_note(ep.enrichment)
    if ip_pdns_note:
        evidence_to_obtain.append(ip_pdns_note)
        endpoint_notes = f"{endpoint_notes}；{ip_pdns_note}" if endpoint_notes else ip_pdns_note

    # 靠外部佐证把低段位裸 IP 捞回"建议调证"时，保留意见必须**结构化**地跟着走。
    # ★曾只把这句话拼进 notes 并声称"办案人发函前看得到"——实际 letters 全文不渲染 notes，
    #   于是发出去的是一封干净的、HIGH 置信度、指名某云厂商的调证函，没有半点存疑提示。
    shape_uncertain = advice == infra.ADVICE_INVESTIGATE and "四段值偏低" in ip_reason
    if shape_uncertain:
        endpoint_notes = f"{endpoint_notes}；{ip_reason}" if endpoint_notes else ip_reason
        # 形态存疑的值不许以 HIGH 示人：HIGH 是"这确实是个地址"的断言，而此处恰恰不确定。
        # subject（ASN org）非空只说明"这个数字解释成 IP 后落在谁的网段"，不是地址性的证据。
        confidence = Confidence.MEDIUM
    elif advice == infra.ADVICE_REVIEW and ip_reason:
        # 降待核的理由必须跟到线索上。★不写就只剩一个没有出处的"待核"：人既不知道为什么
        #   被降、也不知道该核什么，等于把判据的结论藏起来——降噪的账要算得回来。
        endpoint_notes = f"{endpoint_notes}；{ip_reason}" if endpoint_notes else ip_reason

    # C1（IP 侧）：来源可信度档降可信，与 :func:`_domain_lead` 同口径。第三方库文件里
    #   硬编码的公共节点 IP（如 web3 库自带的以太坊 RPC 节点）此前整类以最高档进调证出口，
    #   把闭环主目标占满、真实站点被挤到候选尾部——实测一次占掉前 6 个目标里的全部 6 个。
    #
    # ★与域名侧的两处**有意差别**：
    #   1. 不走 ``infra.effective_advice``——那是域名接口。IP 的档由 ``classify_ip`` 判，
    #      故这里只读 tier 本身，判据不跨类借用（见 test_pipeline 里那条设计锁）。
    #   2. 只降 Lead 的 advice，**不动 enrichment 侧**（``_enrichment_targets`` 照旧富化
    #      降档后的 IP）。降到待核不是排除，是留给人核；人核时手里得有 ASN/RDAP 结果。
    #      这正是那条设计锁担心的「该核查的 IP 却没有富化结果」，两边由此不再打架。
    #
    # ★``runtime_observed`` 同样豁免：真连过的对端不因"它也出现在某个库文件里"降档。
    #   与 ``classify_ip`` 的形态豁免共用一个口径，故上面提取成了变量。
    tier = ep.enrichment.get("tier")
    ip_tier_suppressed = (
        advice == infra.ADVICE_INVESTIGATE
        and not runtime_observed
        and tier in (infra.TIER_LIBRARY_FILE, infra.TIER_BULK_STRING)
    )
    if ip_tier_suppressed:
        # 与域名侧一致：LOW 编码的是"静态出处只有库文件/超大字符串表"这一证据强度事实，
        # 撤销降档后该事实依然成立，故留在判据链里、不随降档走。
        confidence = Confidence.LOW
    # 未核 derived-native：其它来源非 CASE_EVIDENCE，或仅为 external-web-observation 时，
    # 不得维持原档。其它来源的 CASE_EVIDENCE 仍按原档。
    if _only_unverified_native(ep.evidences):
        confidence = Confidence.LOW
        advice = infra.ADVICE_REVIEW

    # ★Lead 构造提前到降档之前（与 _domain_lead 同）：apply_downgrade 要有 Lead 才能记账，
    #   此刻的 advice 正好同时作为 base_advice 封存，随后的档位一律由 helper 算出。
    lead = Lead(
        category=LeadCategory.IP,
        value=ep.value,
        subject=subject,
        where_to_request=where,
        evidence_to_obtain=evidence_to_obtain,
        confidence=confidence,
        source_refs=list(ep.evidences),
        notes=endpoint_notes,
        advice=advice,
        base_advice=advice,
        shape_uncertain=shape_uncertain,
    )
    if ip_tier_suppressed:
        apply_downgrade(lead, DOWNGRADE_SOURCE_TIER, _IP_TIER_NOTE)
    _apply_evidence_scope(lead, ep)

    # ★必须读**压完之后**的 lead.advice：_apply_forensic 只对最高档就地追加取证路径。
    #   （evidence_to_obtain 是同一个 list 对象，就地追加对上面构造的 lead 同样可见。）
    lead.notes = _apply_forensic(
        lead.advice, ep.value, evidence_to_obtain, lead.notes,
        asn=asn, shodan=shodan,
        certs=certs,
    )
    return lead


#: 被动 DNS 历史的来源富化器（各自把归一后的记录写在 ``enrichment[<name>]["passive_dns"]``）。
_PASSIVE_DNS_SOURCES = ("virustotal", "otx")

#: 一条 note 里最多列几条历史解析。全量可达数十条，写进文书只会把人淹掉；
#: 完整明细仍在 ``endpoints[].enrichment[<源>]["passive_dns"]``。
_PASSIVE_DNS_NOTE_MAX = 8


_NONPUBLIC_LOCAL_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def _is_excluded_passive_dns_ip(value: str) -> bool:
    if "%" in value:
        return True
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    if addr.is_multicast or any(addr in net for net in _NONPUBLIC_LOCAL_NETS):
        return True
    from fxapk.config.fetch import _embedded_ipv4

    for embedded in _embedded_ipv4(addr):
        if embedded.is_multicast or any(embedded in net for net in _NONPUBLIC_LOCAL_NETS):
            return True
    from fxapk.network.fingerprints import is_known_intercept_ip

    return is_known_intercept_ip(str(addr))


def _format_epoch_utc(epoch: int) -> str:
    from datetime import UTC, datetime, timedelta

    dt = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(seconds=epoch)
    return dt.strftime("%Y-%m-%d") if epoch % 86400 == 0 else dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _format_obs_window(first: object, last: object) -> str:
    fs = _format_epoch_utc(first) if type(first) is int else (str(first) if first else "")
    ls = _format_epoch_utc(last) if type(last) is int else (str(last) if last else "")
    if fs and ls and fs != ls:
        return f"{fs}→{ls}"
    return f"至 {ls}" if ls else (f"自 {fs}" if fs else "时间未知")


def _passive_dns_records(enrichment: dict) -> list[dict]:
    """汇总各源的被动 DNS 记录，按对端值去重（多源命中同一值时合并来源）。"""
    from fxapk.core.closure.historical import to_epoch_seconds

    merged: dict[str, dict] = {}
    for source in _PASSIVE_DNS_SOURCES:
        block = provider_payload_if_hit(enrichment, source)
        rows = block.get("passive_dns")
        for record in rows if isinstance(rows, list) else ():
            if not isinstance(record, dict):
                continue
            value = str(record.get("value") or "").strip()
            if not value:
                continue
            existing = merged.get(value)
            if existing is None:
                merged[value] = {**record, "sources": [source]}
            elif source not in existing["sources"]:
                existing["sources"].append(source)
                if not existing.get("record_type") and record.get("record_type"):
                    existing["record_type"] = record["record_type"]
                for key in ("first_seen", "last_seen"):
                    if existing.get(key) or not record.get(key):
                        continue
                    cand_first = record["first_seen"] if key == "first_seen" else existing.get("first_seen")
                    cand_last = record["last_seen"] if key == "last_seen" else existing.get("last_seen")
                    ef, el = to_epoch_seconds(cand_first), to_epoch_seconds(cand_last)
                    if ef is not None and el is not None and ef > el:
                        continue
                    existing[key] = record[key]
    return list(merged.values())


def _obs_int_field(obs: Mapping[str, Any], key: str) -> int:
    raw = obs.get(key)
    return raw if isinstance(raw, int) and not isinstance(raw, bool) else -1


def _passive_dns_note(enrichment: dict) -> str:
    """把被动 DNS 历史压成一句可读的落点说明（无数据 → 空串）。

    ★与 :func:`_dns_hosting_note` 的"当前解析"是**两件事**，必须并列呈现而不是二选一：
      涉案域名换 IP 很快，取证时点解析到的往往已经不是案发时点那台机器——可能是换过的机器，
      也可能是被拦截后指向的拦截页。只写当前解析，等于把发函落点押在一个未必相关的地址上。
    """
    from fxapk.core.closure.historical import predates_registration, to_epoch_seconds

    historical = enrichment.get("historical_resolution_targets")
    if isinstance(historical, Mapping) and isinstance(historical.get("targets"), list):
        raw_summary = historical.get("summary")
        summary: Mapping[str, Any] = raw_summary if isinstance(raw_summary, Mapping) else {}
        targets = [t for t in historical["targets"] if isinstance(t, Mapping) and str(t.get("value") or "").strip()]
        if summary.get("incident_at") is not None:
            parts: list[str] = []
            for target in targets:
                if target.get("scope") != "case_evidence":
                    continue
                ip = str(target["value"]).strip()
                covering = [
                    obs for obs in (target.get("observations") or [])
                    if isinstance(obs, Mapping)
                    and isinstance(obs.get("evidence"), Mapping)
                    and isinstance(obs["evidence"].get("provenance"), Mapping)
                    and obs["evidence"]["provenance"].get("window_covers_incident") is True
                ]
                if covering:
                    best = max(covering, key=lambda o: _obs_int_field(o, "last_seen"))
                    parts.append(f"{ip}({_format_obs_window(best.get('first_seen'), best.get('last_seen'))})")
                else:
                    parts.append(ip)
            shown = parts[:_PASSIVE_DNS_NOTE_MAX]
            more = f"，另有 {len(parts) - len(shown)} 条见报告明细" if len(parts) > len(shown) else ""
            body = f"{'、'.join(shown)}{more}" if shown else "无可核实区间"
            return f"历史解析（被动 DNS，覆盖观测时点）：{body}"
        if targets:
            ordered_targets: list[tuple[int, str, str, set[str]]] = []
            for target in targets:
                ip = str(target["value"]).strip()
                obs_list = [o for o in (target.get("observations") or []) if isinstance(o, Mapping)]
                provs = {str(o["provider"]) for o in obs_list if o.get("provider")}
                if obs_list:
                    best = max(
                        obs_list,
                        key=lambda o: (
                            1 if (_obs_int_field(o, "first_seen") >= 0 and _obs_int_field(o, "last_seen") >= 0) else 0,
                            _obs_int_field(o, "last_seen"),
                        ),
                    )
                    sort_ts = _obs_int_field(best, "last_seen")
                    win = _format_obs_window(best.get("first_seen"), best.get("last_seen"))
                else:
                    sort_ts, win = -1, "时间未知"
                ordered_targets.append((sort_ts, ip, win, provs))
            ordered_targets.sort(key=lambda item: (item[0], item[1]), reverse=True)
            shown_t = ordered_targets[:_PASSIVE_DNS_NOTE_MAX]
            parts_t = [f"{ip}({win})" for _ts, ip, win, _p in shown_t]
            more_t = f"，另有 {len(ordered_targets) - len(shown_t)} 条见报告明细" if len(ordered_targets) > len(shown_t) else ""
            sources_t = sorted({p for _ts, _ip, _win, ps in ordered_targets for p in ps})
            src_label = f"，来源 {'/'.join(sources_t)}" if sources_t else ""
            return (
                f"历史解析（被动 DNS{src_label}）：{'、'.join(parts_t)}{more_t}"
                "——取证时点的解析未必是案发时点的落点，发函前请按案发日核对时间窗"
            )

    created = to_epoch_seconds(provider_payload_if_hit(enrichment, "rdap").get("created"))
    records: list[dict] = []
    for rec in _passive_dns_records(enrichment):
        if rec.get("is_intercept_page") is True:
            continue
        if rec.get("kind") == "ip" and _is_excluded_passive_dns_ip(str(rec.get("value") or "")):
            continue
        last_ep = to_epoch_seconds(rec.get("last_seen_utc") or rec.get("last_seen"))
        if predates_registration(last_ep, created):
            continue
        records.append(rec)
    if not records:
        return ""

    def _window(record: dict) -> str:
        first, last = record.get("first_seen"), record.get("last_seen")
        if first and last and first != last:
            return f"{first}→{last}"
        return f"至 {last}" if last else (f"自 {first}" if first else "时间未知")

    # 有 last_seen 的排前面且倒序：最近的落点通常最相关；无时间的沉底但不丢。
    ordered = sorted(records, key=lambda r: (str(r.get("last_seen") or ""),), reverse=True)
    shown = ordered[:_PASSIVE_DNS_NOTE_MAX]
    parts = [f"{r['value']}({_window(r)})" for r in shown]
    more = f"，另有 {len(ordered) - len(shown)} 条见报告明细" if len(ordered) > len(shown) else ""
    sources = sorted({s for r in records for s in r.get("sources", [])})
    return (
        f"历史解析（被动 DNS，来源 {'/'.join(sources)}）：{'、'.join(parts)}{more}"
        "——取证时点的解析未必是案发时点的落点，发函前请按案发日核对时间窗"
    )


def _dns_hosting_note(dns: dict) -> str:
    """把 DNS 富化的解析 IP / 托管 ASN 压成一句角色中立的候选说明（无数据 → 空串）。

    当前解析只证明解析时点的基础设施关系；必须先区分资源持有、承载、CDN 边缘和 Origin，
    不能直接把共享边缘 IP 当作 App 租户落点。
    """
    ips = dns.get("ips") or []
    hosting = dns.get("hosting") or []
    if not ips and not hosting:
        return ""

    by_ip: dict[str, dict] = {}
    for h in hosting:
        if isinstance(h, dict) and h.get("ip"):
            by_ip[h["ip"]] = h

    parts: list[str] = []
    # 以 hosting 的 IP 优先（带 ASN/org），再补只在 ips 里出现的裸 IP。
    seen: set[str] = set()
    for ip in ips:
        seen.add(ip)
        h = by_ip.get(ip)
        org_or_asn = ""
        if h:
            org_or_asn = h.get("asn") or h.get("org") or ""
        parts.append(f"{ip}({org_or_asn})" if org_or_asn else ip)
    for ip, h in by_ip.items():
        if ip in seen:
            continue
        org_or_asn = h.get("asn") or h.get("org") or ""
        parts.append(f"{ip}({org_or_asn})" if org_or_asn else ip)

    if not parts:
        return ""
    return (
        f"当前解析 IP {', '.join(parts)}，仅为解析时点的基础设施/承载候选；"
        "须先核实资源持有、承载、CDN 边缘与 Origin 角色，再确定相应调证对象和字段"
    )


def _endpoint_notes(ep: Endpoint, online: bool = True, enriched: bool = False) -> str:
    flags: list[str] = []
    if ep.is_cleartext:
        flags.append("明文传输")
    if ep.is_private:
        flags.append("内网/回环")
    if ep.is_suspicious:
        flags.append("可疑")
    # 离线且本端点未做归属富化 → 明确标注，避免"没查"被误读为"查不到"。
    if not online and not enriched:
        flags.append(_OFFLINE_NOTE)
    return "；".join(flags)

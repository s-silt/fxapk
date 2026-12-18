"""PR9: assemble ``report.meta["network_attribution"]`` from existing report facts.

A pure, PASSIVE, deterministic assembler that surfaces the PR7 infrastructure
graph + PR3/4/8 role candidates as an additive report view. It reads ONLY facts
already on the ``Report`` (``endpoint.enrichment`` / ``endpoint.evidences``) — no
network, no enricher / ``build_endpoint_attribution`` re-run, no file I/O, and no
import of ``fxapk.core.enrichment`` / intel providers / ``requests`` / ``socket``.

The bridge is a fact-to-signal COMPILER, not an inference engine: every emitted
``AttributionEvidence`` / ``RoleFeature`` is licensed by one already-collected
fact, one fact licenses at most one signal, and a signal with no observed fact
stays absent. A cloud / ASN / CDN membership is a RESOURCE fact — never an
operator/actor claim; ``service_operator`` is never surfaced.

Determinism: fact-only ``stable_digest`` ids (excluding confidence/timestamp),
a CONSTANT confidence per (source, type) with ``timestamp=None`` (so re-runs over
the same report are byte-identical and never trip the same-id/different-payload
guard), and fully sorted output.
"""

from __future__ import annotations

import logging
import hashlib
import json
import math
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Sequence

from fxapk.attribution.graph import build_infrastructure_graph
from fxapk.attribution.models import AttributionEvidence
from fxapk.attribution.roles import (
    RoleClassifier,
    RoleFeature,
    RoleSignal,
    _ROLE_DEFINITIONS,
)
from fxapk.attribution.scorer import EvidenceScorer
from fxapk.core import infra  # 仅取 split_hostport —— 与 remote_endpoints 写方共用同一个解析器
from fxapk.core.models import OBSERVED_CONTACT_SOURCES, EvidenceScope
from fxapk.core.source_status import provider_payload_if_hit
from fxapk.network import NetworkEntity, NetworkEntityType
from fxapk.network.categories import CAT_CDN, CAT_CLOUD, CAT_IDC, CAT_TELECOM  # 网络类别规范取值（与五层同一份）
from fxapk.network.fingerprints import (
    is_known_intercept_ip,
    normalize_domain,
    normalize_ip,
    parse_asn,
    stable_digest,
)

logger = logging.getLogger(__name__)

__all__ = ["build_network_attribution"]

_NS = "apkscan.attribution/report-bridge"

_DISCLAIMER = (
    "A cloud / ASN / CDN membership is a resource fact, not an operator claim; "
    "roles are multi-evidence forensic candidates, never accusations."
)

#: CONSTANT confidence per (source, evidence_type) — never context-dependent, so
#: the fact-only id and the to_dict payload stay a pure function of the fact.
_CONFIDENCE: MappingProxyType[tuple[str, str], float] = MappingProxyType(
    {
        ("dns", "resolved_ip"): 0.8,
        ("dns", "dns_alias"): 0.8,
        ("dns", "asn"): 0.6,
        ("asn", "asn"): 0.6,
        ("shodan", "asn"): 0.6,
        ("attribution", "asn"): 0.6,
        ("certs", "related_hostname"): 0.7,
        ("shodan", "related_hostname"): 0.6,
        # runtime-observed edges (PCAP/mitm) — the strongest signal: the app
        # actually spoke to this IP / sent this SNI to this IP at capture time.
        ("runtime", "tls_sni"): 0.95,
        ("runtime", "network_flow"): 0.95,
    }
)
#: CONSTANT confidence per role signal for the (provenance-only) licensing evidence.
_SIGNAL_CONFIDENCE: MappingProxyType[RoleSignal, float] = MappingProxyType(
    {
        RoleSignal.DIRECT_CONNECTION: 0.9,
        RoleSignal.DOMESTIC_NETWORK: 0.7,
        RoleSignal.PUBLIC_CDN: 0.8,
        RoleSignal.NON_PUBLIC_CDN: 0.5,
        # 运行时行为信号（P0）：接触该境内 IP 后随后又连境外——中继候选，correlational（非 relay 铁证）。
        RoleSignal.SUBSEQUENT_OVERSEAS_CONNECTION: 0.7,
        # 运行时行为信号（P0-2）：该 IP 被观测服务业务/登录 API 路径——origin_candidate 证据（像真后端源站）。
        RoleSignal.BUSINESS_API: 0.75,
        RoleSignal.LOGIN_ENDPOINT: 0.7,
        # 运行时行为信号（P0-3）：跨 host 重定向 / 挑战 cookie 下发——edge_candidate / cloaking_edge_node 证据。
        RoleSignal.REDIRECT: 0.7,
        RoleSignal.COOKIE_CHALLENGE: 0.75,
    }
)

_CDN_CATEGORIES = frozenset({CAT_CDN})
_NON_PUBLIC_CDN_HOSTING = frozenset({CAT_CLOUD, CAT_IDC})
_CONFIRMED_EDGE_TIERS = frozenset({"confirmed", "probable"})
_SUBSEQUENT_OVERSEAS_WINDOW_SEC = 15.0


# --------------------------------------------------------------------------- #
# Small pure helpers                                                          #
# --------------------------------------------------------------------------- #
def _as_dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _parse_asn(value: object) -> int | None:
    """角色层只要 ASN 数值——复用共享 ``fingerprints.parse_asn`` 契约（与五层同一份、绝不抛），取其 asn_num。
    ★统一后顺带修旧实现的潜在 bug：旧 ``int(head)`` 对超长数字串会触达 CPython 4300 位限制抛异常。"""
    return parse_asn(value)[0]


def _ip_entity(value: object) -> NetworkEntity | None:
    if not isinstance(value, str):
        return None
    try:
        return NetworkEntity(NetworkEntityType.IP, normalize_ip(value.strip()), ())
    except (ValueError, TypeError):
        return None


def _domain_entity(value: object) -> NetworkEntity | None:
    if not isinstance(value, str):
        return None
    try:
        return NetworkEntity(NetworkEntityType.DOMAIN, normalize_domain(value.strip()), ())
    except (ValueError, TypeError):
        return None


def _evidence(
    *, source: str, etype: str, target: NetworkEntity, value: Any, raw_reference: str,
    confidence: float,
) -> AttributionEvidence:
    """A bridged evidence with a fact-only stable id (confidence/timestamp excluded)."""
    evidence_id = stable_digest(
        _NS,
        {
            "source": source,
            "type": etype,
            "target_type": target.kind.value,
            "target_value": target.value,
            "value": value,
        },
    )
    return AttributionEvidence(
        id=evidence_id, source=source, type=etype, target=target, value=value,
        confidence=confidence, timestamp=None, raw_reference=raw_reference,
    )


#: runtime evidence sub-sources that OBSERVED the actual network peer of an IP endpoint:
#: pcap parses the real TCP/UDP dst_ip; mitm records the actual upstream server IP it
#: connected to. Every OTHER runtime sub-source derives the IP endpoint's value from an
#: HTTP Host / :authority header (``runtime-tshark``), a decrypted request/body
#: (``*-decrypted``), a synthetic / non-runtime* fallback (``runtime-derived``), or a
#: tool-initiated probe — none of which prove the app contacted THAT IP — so they license
#: no observed-contact edge/signal. Allowlist, not denylist: a new content-derived source
#: is excluded by default (the safe direction for the no-over-inference contract).
#: Single source of truth lives in ``core.models.OBSERVED_CONTACT_SOURCES`` so the
#: machine-facing role gate here and the case-officer-facing ``Lead.is_runtime_contact``
#: "confirmed C2" badge stay one口径 (never drift apart).
_OBSERVED_CONTACT_SOURCES = OBSERVED_CONTACT_SOURCES


def _runtime_contact_observed(endpoint: Any) -> bool:
    """Whether a runtime source OBSERVED a network flow to this endpoint's own peer IP
    (pcap ``dst_ip`` / mitm upstream), as opposed to deriving the value from a Host /
    :authority header, a decrypted body, or a tool probe — none of which prove a contact."""
    runtime = _as_dict(_as_dict(getattr(endpoint, "enrichment", None)).get("runtime"))
    if runtime.get("sequence_identity_unconfirmed") is True:
        return False
    selected_refs = runtime.get("selected_evidence_refs")
    if "selected_observation_ref" in runtime and (
        not isinstance(runtime["selected_observation_ref"], str)
        or not isinstance(selected_refs, list) or not selected_refs
        or any(not isinstance(ref, str) or not ref.startswith(runtime["selected_observation_ref"] + "::")
               for ref in selected_refs)
    ):
        return False
    return any(
        (selected_refs is None or getattr(ev, "location", "") in selected_refs)
        and getattr(ev, "scope", EvidenceScope.LEGACY_UNSPECIFIED) is EvidenceScope.CASE_EVIDENCE
        and str(getattr(ev, "source", "")) in _OBSERVED_CONTACT_SOURCES
        for ev in getattr(endpoint, "evidences", []) or []
    )


def _ip_from_hostport(value: object) -> str | None:
    """The IP half of a runtime ``remote_endpoints`` entry.

    Delegates to :func:`infra.split_hostport`, the single parser shared with every writer
    of this field. Do NOT re-implement the split here: producers emit IPv6 in the RFC 3986
    bracket form, and a local ``rpartition(":")`` returned ``"[2606:...]"`` — not a valid
    address — so every IPv6 runtime attribution edge was silently dropped."""
    parsed = infra.split_hostport(value)
    return parsed[0] if parsed else None


def _domain_in_observed_sni(domain: NetworkEntity, runtime: dict[str, Any]) -> bool:
    """The endpoint's own domain is among the runtime-observed SNI names, so its
    ``remote_endpoints`` really are IPs THIS domain's TLS was sent to — a guard
    against a hand-edited report pairing a domain with unrelated remote IPs."""
    return any(
        (host := _domain_entity(raw)) is not None and host.value == domain.value
        for raw in _as_list(runtime.get("sni"))
    )


# --------------------------------------------------------------------------- #
# The fact -> AttributionEvidence bridge (edges) + the fact -> signal compiler #
# --------------------------------------------------------------------------- #
def _bridge_endpoint(endpoint: Any) -> tuple[list[AttributionEvidence], list[dict[str, Any]]]:
    """Edge-worthy AttributionEvidence + per-IP resource-context snapshots for one
    domain/ip endpoint. Never raises for a single malformed field (skip it)."""
    kind = getattr(endpoint, "kind", None)
    value = getattr(endpoint, "value", None)
    enrichment = _as_dict(getattr(endpoint, "enrichment", None))
    edges: list[AttributionEvidence] = []
    contexts: list[dict[str, Any]] = []

    domain = _domain_entity(value) if kind == "domain" else None
    ref = f"endpoints[{value}].enrichment"

    dns = provider_payload_if_hit(enrichment, "dns")
    hosting = [_as_dict(h) for h in _as_list(dns.get("hosting"))]
    if domain is not None:
        resolved: list[str] = []
        for raw in list(_as_list(dns.get("ips"))) + [h.get("ip") for h in hosting]:
            ip = _ip_entity(raw)
            if ip is not None and ip.value not in resolved:
                resolved.append(ip.value)
                edges.append(_evidence(
                    source="dns", etype="resolved_ip", target=domain, value=ip.value,
                    raw_reference=f"{ref}.dns", confidence=_CONFIDENCE[("dns", "resolved_ip")]))
        for raw in _as_list(dns.get("cname")):
            hop = _domain_entity(raw)
            if hop is not None and hop.value != domain.value:
                edges.append(_evidence(
                    source="dns", etype="dns_alias", target=domain, value=hop.value,
                    raw_reference=f"{ref}.dns.cname", confidence=_CONFIDENCE[("dns", "dns_alias")]))
        for source_key in ("certs", "shodan"):
            block = provider_payload_if_hit(enrichment, source_key)
            for raw in _as_list(block.get("related_hostnames")) + _as_list(block.get("hostnames")):
                host = _domain_entity(raw)
                if host is not None and host.value != domain.value:
                    edges.append(_evidence(
                        source=source_key, etype="related_hostname", target=domain,
                        value=host.value, raw_reference=f"{ref}.{source_key}",
                        confidence=_CONFIDENCE[(source_key, "related_hostname")]))

    # asn evidence (IP -> ASN) from every source that carries a per-IP ASN.
    for host in hosting:
        ip = _ip_entity(host.get("ip"))
        asn = _parse_asn(host.get("asn"))
        if ip is not None and asn is not None:
            edges.append(_evidence(
                source="dns", etype="asn", target=ip, value=asn,
                raw_reference=f"{ref}.dns.hosting", confidence=_CONFIDENCE[("dns", "asn")]))
    if kind == "ip":
        ip = _ip_entity(value)
        for source_key in ("asn", "shodan"):
            asn = _parse_asn(provider_payload_if_hit(enrichment, source_key).get("asn"))
            if ip is not None and asn is not None:
                edges.append(_evidence(
                    source=source_key, etype="asn", target=ip, value=asn,
                    raw_reference=f"{ref}.{source_key}", confidence=_CONFIDENCE[(source_key, "asn")]))

    # per-IP attribution: asn edge + resource-context snapshot (five-layer, referenced).
    attribution = _as_dict(enrichment.get("attribution"))
    for entry in _as_list(attribution.get("ips")):
        entry = _as_dict(entry)
        ip = _ip_entity(entry.get("ip"))
        if ip is None:
            continue
        origin = _as_dict(entry.get("origin_network"))
        asn = _parse_asn(origin.get("asn"))
        if asn is not None:
            edges.append(_evidence(
                source="attribution", etype="asn", target=ip, value=asn,
                raw_reference=f"{ref}.attribution", confidence=_CONFIDENCE[("attribution", "asn")]))
        hosting_layer = _as_dict(entry.get("hosting_provider"))
        edge_layer = _as_dict(entry.get("edge_provider"))
        contexts.append({
            "ip": ip.value,
            "resource_context": {
                "origin_asn": asn,
                "origin_category": origin.get("category"),
                "hosting_category": hosting_layer.get("category"),
                "edge_provider": edge_layer.get("name"),
                "edge_tier": edge_layer.get("tier"),
            },
            "_entry": entry,  # internal, stripped before serialization
        })

    # runtime-observed edges (the strongest signal — dynamic ground truth). Reads
    # ONLY the structured runtime pairing (capture._annotate_runtime_endpoints); the
    # free-text evidence snippet is never parsed. graph.py already routes these two
    # evidence types (tls_sni -> DOMAIN served_at IP + APK contacted DOMAIN;
    # network_flow -> APK contacted IP), so no frozen-module change is needed. Known
    # anti-fraud interception nodes are excluded — an intercept page is never a
    # domain's serving IP nor a business contact (parity with the pcap ingest drop).
    runtime = _as_dict(enrichment.get("runtime"))
    if (
        domain is not None
        and _runtime_contact_observed(endpoint)
        and _domain_in_observed_sni(domain, runtime)
    ):
        seen_ips: set[str] = set()
        for raw in _as_list(runtime.get("remote_endpoints")):
            ip = _ip_entity(_ip_from_hostport(raw))
            if ip is not None and ip.value not in seen_ips and not is_known_intercept_ip(ip.value):
                seen_ips.add(ip.value)
                edges.append(_evidence(
                    source="runtime", etype="tls_sni", target=domain, value=ip.value,
                    raw_reference=f"{ref}.runtime", confidence=_CONFIDENCE[("runtime", "tls_sni")]))
    if kind == "ip" and _runtime_contact_observed(endpoint):
        ip = _ip_entity(value)
        if ip is not None and not is_known_intercept_ip(ip.value):
            edges.append(_evidence(
                source="runtime", etype="network_flow", target=ip, value=True,
                raw_reference=f"endpoints[{value}].evidences[runtime]",
                confidence=_CONFIDENCE[("runtime", "network_flow")]))

    # A verified active certificate can exist before passive IP enrichment. Its
    # resource context remains unknown; it cannot invent a hosting/CDN fact.
    if kind == "ip" and _as_list(enrichment.get("active_observation")) and not contexts:
        ip = _ip_entity(value)
        if ip is not None:
            contexts.append({"ip": ip.value, "resource_context": {}, "_entry": {}})
    return edges, contexts


@dataclass(frozen=True)
class InfrastructureAttribution:
    """★system-1 五层归属 → system-2 角色层的 typed 契约视图（一 IP 一条）。

    ``RoleFeatureAdapter`` 曾（作为 ``_ip_signal_features``）到处直读 ``entry["origin_network"]["category"]``
    / ``entry["edge_provider"]["tier"]``——五层 dict schema 一变、角色信号逻辑静默失配。这里把"读 system-1
    裸 dict"全收敛进 ``from_entry`` 一处：五层字段改名只改此方法，发射逻辑读 typed 字段不动。值原样透传
    （不清洗），保证与旧逐字段读 byte-identical（畸形值如 ``123`` 仍走 ``== "CN"`` 判 False，行为不变）。
    """

    country: str | None
    origin_category: str | None
    hosting_category: str | None
    edge_tier: str | None
    edge_name: str | None

    @classmethod
    def from_entry(cls, entry: dict[str, Any]) -> InfrastructureAttribution:
        origin = _as_dict(entry.get("origin_network"))
        hosting = _as_dict(entry.get("hosting_provider"))
        edge = _as_dict(entry.get("edge_provider"))
        return cls(
            country=entry.get("country"),
            origin_category=origin.get("category"),
            hosting_category=hosting.get("category"),
            edge_tier=edge.get("tier"),
            edge_name=edge.get("name"),
        )


@dataclass(frozen=True)
class NetworkObservations:
    """★system-2 端点运行时观测的 typed 视图——供角色信号发射消费，与端点 dict/attr 读点解耦。

    只承载"该归属条目 IP 对应端点"的运行时行为事实；端点 ``enrichment`` / ``evidences`` 的读取全收敛进
    ``from_endpoint``，发射逻辑读 typed 字段。跨端点的 ``max_overseas_ts``（报告内任一境外 IP 最晚接触时刻，
    ``build_network_attribution`` 预扫得出）也归入此视图，作 SUBSEQUENT_OVERSEAS_CONNECTION 的时序上界。
    ★运行时**行为**字段仅在 ``is_this_ip`` 时才从端点读取（见 ``from_endpoint``）——与旧惰性求值逐位一致，
    避免对无关端点 eager 求值放大潜在异常的爆炸半径；纯 dict/字符串读的字段（``is_intercept``/``asn_country``）
    绝不抛，恒 eager。
    """

    endpoint_value: str
    is_this_ip: bool          # 该归属条目 IP == 端点自身 IP（旧 endpoint_is_this_ip）
    is_intercept: bool        # ip 是已知反诈拦截节点——绝不产任何运行时行为信号
    contact_observed: bool    # 运行时真观测到到该端点 peer IP 的网络流（非 Host 头/解密体/探针派生）
    asn_country: str | None   # 端点自身 IP 的 enrichment.asn.country
    first_contact_ts: float | None
    business_api_paths: frozenset[str]
    login_paths: frozenset[str]
    has_cloaking_host: bool   # 任一请求 host 同时被重定向 + 挑战（同租户 cloaking 共现，非跨租户拼凑）
    max_overseas_ts: float | None = None
    target_attributed: bool = False
    observation_round: str | None = ""
    overseas_contacts: tuple[tuple[str, float], ...] | None = None

    @classmethod
    def from_endpoint(
        cls,
        ip: NetworkEntity,
        endpoint: Any,
        *,
        max_overseas_ts: float | None = None,
        overseas_contacts: tuple[tuple[str, float], ...] | None = None,
    ) -> NetworkObservations:
        # is_this_ip：端点须是 IP 端点、且其归一化 IP == 本归属条目 IP（与旧 endpoint_is_this_ip 逐位对齐）。
        matched = getattr(endpoint, "kind", None) == "ip" and _ip_entity(getattr(endpoint, "value", None))
        is_this_ip = matched is not None and getattr(matched, "value", None) == ip.value
        enrichment = _as_dict(getattr(endpoint, "enrichment", None))
        # ★运行时**行为**字段（接触/时刻/业务登录路径/cloaking）仅在发射侧 is_this_ip 门内被消费——旧
        #   _ip_signal_features 也只在该门内惰性求值。故这些字段仅当 is_this_ip 才读取：既与旧惰性求值逐位一致，
        #   又不把这些读取（畸形 evidences / 超 float 域 first_contact_ts 等潜在异常）的爆炸半径扩到无关端点
        #   （复审 CONFIRMED：无条件 eager 会让域名端点等的资源信号被 per-endpoint except 连累丢失）。
        if is_this_ip:
            runtime = _as_dict(enrichment.get("runtime"))
            if runtime.get("sequence_identity_unconfirmed") is True or (
                "selected_observation_ref" in runtime and not _runtime_contact_observed(endpoint)
            ):
                runtime = {}
            edge_hosts = _as_dict(runtime.get("edge_hosts"))
            contact_observed = _runtime_contact_observed(endpoint)
            target_attributed = runtime.get("target_attributed") is True and contact_observed
            observation_round = _runtime_observation_round(endpoint) if contact_observed else ""
            first_contact_ts = _runtime_first_contact_ts(endpoint)
            business_api_paths = frozenset(
                p for p in _as_list(runtime.get("business_api_paths")) if isinstance(p, str) and p
            )
            login_paths = frozenset(
                p for p in _as_list(runtime.get("login_paths")) if isinstance(p, str) and p
            )
            has_cloaking_host = any(
                isinstance(h, dict) and h.get("r") and h.get("c") for h in edge_hosts.values()
            )
        else:
            contact_observed = has_cloaking_host = target_attributed = False
            observation_round = ""
            first_contact_ts = None
            business_api_paths = login_paths = frozenset()
        return cls(
            endpoint_value=str(getattr(endpoint, "value", "")),
            is_this_ip=is_this_ip,
            is_intercept=is_known_intercept_ip(ip.value),  # 纯字符串判定、绝不抛
            contact_observed=contact_observed,
            asn_country=provider_payload_if_hit(enrichment, "asn").get("country"),
            first_contact_ts=first_contact_ts,
            business_api_paths=business_api_paths,
            login_paths=login_paths,
            has_cloaking_host=has_cloaking_host,
            max_overseas_ts=max_overseas_ts,
            target_attributed=target_attributed,
            observation_round=observation_round,
            overseas_contacts=overseas_contacts,
        )


class RoleFeatureAdapter:
    """保守的 事实→RoleSignal 编译器（一事实一信号）——只读 typed 归属/观测契约发射角色特征。

    ``InfrastructureAttribution`` 收敛全部 system-1 五层 dict 读点、``NetworkObservations`` 收敛全部端点运行
    时读点；本编译器不再触碰任何裸 dict，五层 / 端点 schema 变更只波及两个 ``from_*``、不波及信号逻辑。
    """

    @classmethod
    def from_attribution(
        cls, ip: NetworkEntity, attribution: InfrastructureAttribution, observations: NetworkObservations
    ) -> list[RoleFeature]:
        ref = f"endpoints[{observations.endpoint_value}].enrichment.attribution"
        features: list[RoleFeature] = []

        def add(signal: RoleSignal, source: str, value: Any, raw_reference: str) -> None:
            features.append(RoleFeature(
                signal=signal,
                evidence=_evidence(source=source, etype=signal.value, target=ip, value=value,
                                   raw_reference=raw_reference, confidence=_SIGNAL_CONFIDENCE[signal]),
            ))

        # ★已知反诈拦截节点的"被接触"是反诈拦截事实、非业务/中继接触——绝不授权任何运行时行为信号
        #   （与 _bridge_endpoint 对 tls_sni/network_flow 边的 is_known_intercept_ip 排除一致；DOMESTIC_NETWORK
        #   是纯资源事实可留、且单独不足以 eligible）。防拦截页被升格为中继候选进线索输出。
        runtime_signal_ok = not observations.is_intercept

        if observations.is_this_ip and observations.contact_observed and runtime_signal_ok:
            add(RoleSignal.DIRECT_CONNECTION, "runtime", True, f"endpoints[{ip.value}].evidences[runtime]")

        # domestic_network is a PER-IP jurisdiction fact: the IP's own attribution country /
        # telecom category, or an IP endpoint's own ASN country. A domain's ICP filing is a
        # domain-registration fact — it does NOT make a resolved edge IP (e.g. a US Cloudflare
        # node) domestic, so it licenses no per-IP signal. The endpoint-level asn.country
        # belongs to the endpoint's OWN IP, so (like direct_connection) it may only license a
        # signal when this attribution entry IS that endpoint IP — never a different listed IP.
        country = attribution.country
        if country == "CN" or (attribution.origin_category == CAT_TELECOM and country == "CN"):
            add(RoleSignal.DOMESTIC_NETWORK, "attribution", "CN", f"{ref}.country")
        elif observations.is_this_ip and observations.asn_country == "CN":
            add(RoleSignal.DOMESTIC_NETWORK, "asn", "CN",
                f"endpoints[{observations.endpoint_value}].enrichment.asn.country")

        # SUBSEQUENT_OVERSEAS_CONNECTION（运行时行为信号，P0）：接触该境内 IP 后随后又连境外 = 中继候选行为。
        #   时序判据：本端点最早接触时刻 t_dom < 报告内任一境外 IP 接触时刻（预扫 max_overseas_ts）。仅对**境内
        #   IP 端点自身**、且该 IP 有运行时接触时成立。correlational（同会话先后，非 relay 铁证）→ 支撑 *_candidate。
        is_domestic = country == "CN" or (observations.is_this_ip and observations.asn_country == "CN")
        if (
            observations.is_this_ip
            and is_domestic
            and observations.contact_observed
            and observations.target_attributed
            and runtime_signal_ok  # 拦截节点不产该运行时行为信号（见上）
        ):
            t_dom = observations.first_contact_ts
            if t_dom is not None:
                if observations.overseas_contacts is not None:
                    matched_overseas = observations.observation_round is not None and any(
                        ov_round == observations.observation_round
                        and 0.0 < (t_ov - t_dom) <= _SUBSEQUENT_OVERSEAS_WINDOW_SEC
                        for ov_round, t_ov in observations.overseas_contacts
                    )
                elif observations.max_overseas_ts is not None:
                    matched_overseas = (
                        0.0
                        < (observations.max_overseas_ts - t_dom)
                        <= _SUBSEQUENT_OVERSEAS_WINDOW_SEC
                    )
                else:
                    matched_overseas = False
                if matched_overseas:
                    add(
                        RoleSignal.SUBSEQUENT_OVERSEAS_CONNECTION,
                        "runtime",
                        True,
                        f"endpoints[{ip.value}].enrichment.runtime.first_contact_ts<overseas_contact",
                    )

        # BUSINESS_API / LOGIN_ENDPOINT（运行时行为信号，P0-2）：该 IP 在运行时被观测服务业务/登录 API 路径
        #   （capture 从 mitm 请求路径 per-IP 累积）→ origin_candidate 证据（app 直连该 IP 打 /api、/login=像真后端
        #   源站）。须真运行时接触（守不变量：手注 path 字典无 runtime 证据不授信）+ 非拦截节点。
        #   ★有任何 edge 指纹（clustered/possible/probable/confirmed=像前置/CDN/防红共享前端）→ 不当源站、不产
        #   origin 信号：confirmed/probable 另有 PUBLIC_CDN 阻断，此处兜住 possible/clustered 的负证据缺口
        #   （防红前置带高区分度指纹产 fronting-cluster=clustered，穿透它的业务/登录流量必落其上，绝不能升为源站）。
        if (
            observations.is_this_ip
            and runtime_signal_ok
            and not attribution.edge_tier
            and observations.contact_observed
        ):
            # ★BUSINESS_API 须有**非登录类**业务路径——防单条 /api/user/login 同授两信号、把"BUSINESS_API+独立佐证"
            #   塌缩成一条请求（origin 第二要件须来自不同事实）。
            if observations.business_api_paths - observations.login_paths:
                add(RoleSignal.BUSINESS_API, "runtime", True,
                    f"endpoints[{ip.value}].enrichment.runtime.business_api_paths")
            if observations.login_paths:
                add(RoleSignal.LOGIN_ENDPOINT, "runtime", True,
                    f"endpoints[{ip.value}].enrichment.runtime.login_paths")

        # REDIRECT / COOKIE_CHALLENGE（运行时行为信号，P0-3）：该 IP 响应观测到跨 host 重定向 / 挑战 cookie 下发
        #   = edge_candidate / cloaking_edge_node 证据（前置/隐匿边缘的主动行为）。须真运行时接触 + 非拦截节点；
        #   ★不加 edge.tier 门——边缘行为信号与"该 IP 是前置/CDN"一致（edge 角色 PUBLIC_CDN 只作 context 不阻断）。
        #   ★同 host 共现才发这对信号（has_cloaking_host）：某单个请求 host 同时被重定向 + 挑战 = 该前置对该 host
        #   的 cloaking；共享边缘上不同租户各出一个信号（A 重定向 / B 挑战）绝不凑成 cloaking（复审 P1：跨租户混淆）。
        #   两信号成对发出——edge_candidate 需 ≥2 edge 信号、cloaking_edge_node 需 ≥2 强行为，均由这对满足。
        if (
            observations.is_this_ip
            and runtime_signal_ok
            and observations.contact_observed
            and observations.has_cloaking_host
        ):
            add(RoleSignal.REDIRECT, "runtime", True,
                f"endpoints[{ip.value}].enrichment.runtime.edge_hosts")
            add(RoleSignal.COOKIE_CHALLENGE, "runtime", True,
                f"endpoints[{ip.value}].enrichment.runtime.edge_hosts")

        tier = attribution.edge_tier
        if (
            tier in _CONFIRMED_EDGE_TIERS
            or attribution.hosting_category in _CDN_CATEGORIES
            or attribution.origin_category in _CDN_CATEGORIES
        ):
            add(RoleSignal.PUBLIC_CDN, "attribution",
                str(attribution.edge_name or attribution.hosting_category or CAT_CDN), f"{ref}.edge_provider")
        elif attribution.hosting_category in _NON_PUBLIC_CDN_HOSTING and tier is None:
            add(RoleSignal.NON_PUBLIC_CDN, "attribution", str(attribution.hosting_category),
                f"{ref}.hosting_provider")

        return features


def _ip_signal_features(
    ip: NetworkEntity,
    entry: dict[str, Any],
    *,
    endpoint: Any,
    max_overseas_ts: float | None = None,
    overseas_contacts: tuple[tuple[str, float], ...] | None = None,
) -> list[RoleFeature]:
    """保守的 事实→RoleSignal 编译器入口（一事实一信号）：把 system-1 五层 ``entry`` 与端点运行时观测各自
    解析成 typed 契约，再由 ``RoleFeatureAdapter`` 从 typed 字段发射角色特征——dict 读点全收敛进两个 ``from_*``。
    """
    attribution = InfrastructureAttribution.from_entry(entry)
    observations = NetworkObservations.from_endpoint(
        ip,
        endpoint,
        max_overseas_ts=max_overseas_ts,
        overseas_contacts=overseas_contacts,
    )
    features = RoleFeatureAdapter.from_attribution(ip, attribution, observations)
    features.extend(_active_certificate_features(ip, endpoint, attribution))
    features.extend(_active_check_features(ip, endpoint, attribution))
    return features


def _active_check_features(ip: NetworkEntity, endpoint: Any, attribution: InfrastructureAttribution) -> list[RoleFeature]:
    """Compile independently reproducible observations, never contact or tenant identity."""
    import base64
    from fxapk.core.probe_checks import compare_http
    from fxapk.core.tls_bindings import bound_tls_domains

    if (getattr(endpoint, "value", None) != ip.value or attribution.edge_tier
            or attribution.hosting_category in _CDN_CATEGORIES or attribution.origin_category in _CDN_CATEGORIES
            or is_known_intercept_ip(ip.value)):
        return []
    features = []
    for row in _as_list(_as_dict(getattr(endpoint, "enrichment", None)).get("active_observation")):
        if not isinstance(row, dict) or row.get("peer_ip") != ip.value:
            continue
        sha = row.get("observation_sha256")
        receipt = {k: v for k, v in row.items() if k not in {"observation_sha256", "locator"}}
        if hashlib.sha256(json.dumps(receipt, sort_keys=True, ensure_ascii=True).encode()).hexdigest() != sha:
            continue
        if not any(e.source == "active-probe" and e.scope is EvidenceScope.CASE_EVIDENCE
                   and e.provenance.get("artifact_sha256") == sha for e in getattr(endpoint, "evidences", [])):
            continue
        if (row.get("check") in {"tls", "tls-no-sni", "tls-random-sni"}
                and row.get("outcome") in {"tls_binding_observed", "certificate_selection_observed"}
                and row.get("chain_verified") is True):
            domains = bound_tls_domains(row.get("independent_tls_bindings"), ip.value,
                                        row.get("certificate_sha256", ""), row.get("observed_at", ""))
            # Conservative producer thresholds: shared >=2; many >=3 independently listed domains.
            signals = ([RoleSignal.SHARED_TLS] if len(domains) >= 2 else []) + ([RoleSignal.MANY_SHARED_DOMAINS] if len(domains) >= 3 else [])
            for signal in signals:
                features.append(RoleFeature(signal=signal, evidence=_evidence(source="active-probe", etype=signal.value, target=ip,
                    value=json.dumps({"domains": domains, "material_sha256": row["independent_tls_bindings"]["material_sha256"]}, sort_keys=True),
                    raw_reference=f"probe-target:{sha}", confidence=0.7)))
        if row.get("check") != "host-compare":
            continue
        requests = row.get("requests")
        if not isinstance(requests, list) or len(requests) != 2 or not all(isinstance(r, dict) and r.get("peer_ip") == ip.value for r in requests):
            continue
        try:
            if any(not isinstance(r.get("body_base64"), str) or len(r["body_base64"]) > 3 * 1024 * 1024
                   or hashlib.sha256(base64.b64decode(r["body_base64"], validate=True)).hexdigest() != r.get("body_sha256") for r in requests):
                continue
        except (ValueError, TypeError):
            continue
        if compare_http("host-compare", requests)["outcome"] != "content_difference_observed":
            continue
        features.append(RoleFeature(signal=RoleSignal.CONTENT_DIFFERENCE, evidence=_evidence(
            source="active-probe", etype=RoleSignal.CONTENT_DIFFERENCE.value, target=ip,
            value="specified Host comparison responses differ", raw_reference=f"probe-target:{sha}", confidence=0.7)))
    return sorted(features, key=lambda f: f.evidence.id)


def _active_certificate_features(ip: NetworkEntity, endpoint: Any, attribution: InfrastructureAttribution) -> list[RoleFeature]:
    """License one certificate fact; tool traffic never licenses DIRECT_CONNECTION."""
    from fxapk.core.certificate_ownership import ownership_is_bound

    if (getattr(endpoint, "value", None) != ip.value or attribution.edge_tier
            or attribution.hosting_category in _CDN_CATEGORIES or attribution.origin_category in _CDN_CATEGORIES
            or is_known_intercept_ip(ip.value)):
        return []
    features = []
    rows = _as_list(_as_dict(getattr(endpoint, "enrichment", None)).get("active_observation"))
    for row in rows:
        if (not isinstance(row, dict) or row.get("check") != "tls" or row.get("outcome") != "tls_binding_observed"
                or row.get("peer_ip") != ip.value or row.get("tls_verified") is not True
                or not isinstance(row.get("certificate_sha256"), str) or not isinstance(row.get("sni"), str)):
            continue
        sha = row.get("observation_sha256")
        receipt = {k: v for k, v in row.items() if k not in {"observation_sha256", "locator"}}
        if hashlib.sha256(json.dumps(receipt, sort_keys=True, ensure_ascii=True).encode()).hexdigest() != sha:
            continue
        if not any(e.source == "active-probe" and e.scope is EvidenceScope.CASE_EVIDENCE
                   and e.provenance.get("artifact_sha256") == sha for e in getattr(endpoint, "evidences", [])):
            continue
        if not ownership_is_bound(row.get("certificate_ownership"), row["certificate_sha256"], row["sni"]):
            continue
        features.append(RoleFeature(signal=RoleSignal.BUSINESS_CERTIFICATE, evidence=_evidence(
            source="active-probe", etype=RoleSignal.BUSINESS_CERTIFICATE.value, target=ip,
            value=json.dumps({"certificate_sha256": row["certificate_sha256"], "business_host": row["sni"],
                              "ownership_material_sha256": row["certificate_ownership"]["material_sha256"]}, sort_keys=True),
            raw_reference=f"probe-target:{sha}", confidence=0.7)))
    return sorted(features, key=lambda f: f.evidence.id)


def _score_ip_roles(ip: NetworkEntity, features: list[RoleFeature]) -> tuple[list[dict[str, Any]], list[Any]]:
    """Assess + score an IP; return (compact role summaries incl. ineligible, eligible RoleScores)."""
    if not features:
        return [], []
    present = {feature.signal for feature in features}
    assessments = RoleClassifier().assess(ip, features)
    scorer = EvidenceScorer()
    summaries: list[dict[str, Any]] = []
    eligible_scores: list[Any] = []
    for definition, assessment in zip(_ROLE_DEFINITIONS, assessments):
        universe = definition.supporting | definition.context | definition.blockers
        if not (present & universe):
            continue  # every signal for this role is merely 'missing' — do not emit
        score = scorer.score(assessment)
        evidence_ids = sorted({
            feature.evidence.id
            for feature in (
                assessment.matched_features + assessment.context_features + assessment.negative_features
            )
        })
        summaries.append({
            "role": assessment.role.value,
            "eligible": assessment.eligible,
            "score": score.score,
            "confidence": score.confidence,
            "matched_signals": [s.value for s in assessment.matched_signals],
            "context_signals": [s.value for s in assessment.context_signals],
            "negative_signals": [s.value for s in assessment.negative_signals],
            "missing_signals": sorted(s.value for s in assessment.missing_evidence),
            "evidence": evidence_ids,
        })
        if assessment.eligible:
            eligible_scores.append(score)
    summaries.sort(key=lambda item: item["role"])
    return summaries, eligible_scores


def _ip_endpoint_country(ep: Any) -> str | None:
    """IP 端点自身的归因国家：attribution 里 ip==端点值（**双侧 _ip_entity 归一化**，与编译器 endpoint_is_this_ip
    对齐）的条目 country——命中但缺/坏 → None（不回落）；无命中条目 → 回落 asn.country。仅采信非空字符串
    （坏值如 True/dict/list → None，别把垃圾当境外）。端点值不可归一化 → None。绝不抛。"""
    enr = _as_dict(getattr(ep, "enrichment", None))
    self_ip = _ip_entity(getattr(ep, "value", None))
    if self_ip is None:
        return None
    for entry in _as_list(_as_dict(enr.get("attribution")).get("ips")):
        e = _as_dict(entry)
        entry_ip = _ip_entity(e.get("ip"))
        if entry_ip is not None and entry_ip.value == self_ip.value:
            c = e.get("country")
            return c if isinstance(c, str) and c else None
    c = provider_payload_if_hit(enr, "asn").get("country")
    return c if isinstance(c, str) and c else None


def _endpoint_asn_country(ep: Any) -> str | None:
    """端点自身 asn 富化里的国家（仅采信非空字符串）。绝不抛。"""
    c = provider_payload_if_hit(_as_dict(getattr(ep, "enrichment", None)), "asn").get("country")
    return c if isinstance(c, str) and c else None


def _runtime_first_contact_ts(ep: Any) -> float | None:
    """端点被运行时最早接触的时刻（capture 写的 runtime.first_contact_ts）。缺/坏/非有限(NaN/±inf)/≤0/bool
    → None（NaN 会让 max() 顺序敏感、inf 会让垃圾值恒产信号，故一并拒）。绝不抛。

    ★超 float 域的巨整数（手编/被投毒 report.json 的任意精度整数字面量，如 10**400）按**越界拒为 None**：
    先受控 float() 吞 OverflowError，再判 isfinite/≤0——否则 math.isfinite(huge_int) 会在内部转 float 时抛
    OverflowError，令本 helper 食言"绝不抛"、把整端点信号连累丢失（复审 CONFIRMED）。"""
    runtime = _as_dict(_as_dict(getattr(ep, "enrichment", None)).get("runtime"))
    if runtime.get("sequence_identity_unconfirmed") is True or (
        "selected_observation_ref" in runtime and not _runtime_contact_observed(ep)
    ):
        return None
    ts = runtime.get("first_contact_ts")
    if isinstance(ts, bool) or not isinstance(ts, (int, float)):
        return None
    try:
        value = float(ts)  # 巨整数（>1024bit）超 float 域 → OverflowError，按越界拒
    except (OverflowError, ValueError):
        return None
    if not math.isfinite(value) or value <= 0:
        return None
    return value


def _runtime_target_attributed(ep: Any) -> bool:
    runtime = _as_dict(_as_dict(getattr(ep, "enrichment", None)).get("runtime"))
    if runtime.get("sequence_identity_unconfirmed") is True:
        return False
    return runtime.get("target_attributed") is True


def _normalize_round_token(raw: str) -> str:
    token = raw.split("::", 1)[0].strip()
    if token.lower().startswith("round:"):
        suffix = token[6:].strip()
        return f"round-{suffix}" if suffix else ""
    return token


def _runtime_observation_round(ep: Any) -> str | None:
    """提取端点运行时观测所属采集轮次标识（单轮无命名空间返回空串，多轮无消歧返回 None）。"""
    runtime = _as_dict(_as_dict(getattr(ep, "enrichment", None)).get("runtime"))
    sel = runtime.get("selected_observation_ref")
    if isinstance(sel, str) and sel.strip():
        return _normalize_round_token(sel)
    cap_ref = runtime.get("capture_ref")
    if isinstance(cap_ref, str) and cap_ref.strip():
        return _normalize_round_token(cap_ref)
    rnd = runtime.get("round")
    if rnd is not None and not isinstance(rnd, bool) and isinstance(rnd, (int, str)):
        text = str(rnd).strip()
        if text:
            norm = _normalize_round_token(text)
            if not norm:
                return ""
            return norm if norm.lower().startswith("round-") else f"round-{norm}"
    prefixes = {
        prefix
        for ev in (getattr(ep, "evidences", []) or [])
        if getattr(ev, "scope", EvidenceScope.LEGACY_UNSPECIFIED) is EvidenceScope.CASE_EVIDENCE
        and str(getattr(ev, "source", "")) in _OBSERVED_CONTACT_SOURCES
        and isinstance((loc := getattr(ev, "location", None)), str)
        and "::" in loc
        and (prefix := _normalize_round_token(loc))
    }
    if len(prefixes) == 1:
        return next(iter(prefixes))
    if len(prefixes) > 1:
        return None
    return ""


def _overseas_contact_windows(endpoints: Sequence[Any]) -> tuple[tuple[str, float], ...]:
    """被目标应用（target_attributed is True）运行时接触过的明确境外 IP 端点 ``(轮次标识, first_contact_ts)`` 列表。"""
    out: list[tuple[str, float]] = []
    for ep in endpoints:
        try:
            if getattr(ep, "kind", None) != "ip" or not _runtime_contact_observed(ep):
                continue
            if not _runtime_target_attributed(ep):
                continue
            if is_known_intercept_ip(str(getattr(ep, "value", ""))):
                continue
            ts = _runtime_first_contact_ts(ep)
            country = _ip_endpoint_country(ep)
            if ts is not None and country and country != "CN" and _endpoint_asn_country(ep) != "CN":
                ov_round = _runtime_observation_round(ep)
                if ov_round is not None:
                    out.append((ov_round, ts))
        except Exception as exc:  # noqa: BLE001 - 一个坏端点不得沉掉时序预扫
            logger.warning(
                "[attribution] 境外接触时序预扫跳过一个端点：%s", type(exc).__name__
            )
            continue
    return tuple(out)


def _overseas_contact_timestamps(endpoints: Sequence[Any]) -> list[float]:
    return [ts for _, ts in _overseas_contact_windows(endpoints)]


# --------------------------------------------------------------------------- #
# The public assembler                                                        #
# --------------------------------------------------------------------------- #
def build_network_attribution(
    endpoints: Sequence[Any], *, artifact_id: str, phase: str
) -> dict[str, Any] | None:
    """Assemble the additive network_attribution view, or None when there is
    nothing to attribute. Pure, passive, deterministic; never raises."""
    edge_evidence: dict[str, AttributionEvidence] = {}
    role_scores: list[Any] = []
    endpoint_views: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []

    overseas_contacts = _overseas_contact_windows(endpoints)
    max_overseas_ts = max((ts for _, ts in overseas_contacts), default=None)

    for endpoint in endpoints:
        if getattr(endpoint, "kind", None) not in ("domain", "ip"):
            continue
        try:
            edges, contexts = _bridge_endpoint(endpoint)
            for evidence in edges:
                existing = edge_evidence.get(evidence.id)
                if existing is None or (evidence.raw_reference or "") < (existing.raw_reference or ""):
                    edge_evidence[evidence.id] = evidence
            ip_views: list[dict[str, Any]] = []
            for context in contexts:
                ip = _ip_entity(context["ip"])
                if ip is None:
                    continue
                features = _ip_signal_features(
                    ip,
                    context["_entry"],
                    endpoint=endpoint,
                    max_overseas_ts=max_overseas_ts,
                    overseas_contacts=overseas_contacts,
                )
                roles, eligible = _score_ip_roles(ip, features)
                role_scores.extend(eligible)
                ip_views.append({
                    "ip": ip.value,
                    "resource_context": context["resource_context"],
                    "roles": roles,
                })
            if edges or any(view["roles"] for view in ip_views):
                endpoint_views.append({
                    "endpoint": str(getattr(endpoint, "value", "")),
                    "kind": getattr(endpoint, "kind"),
                    "ips": sorted(ip_views, key=lambda item: item["ip"]),
                })
        except Exception as exc:  # noqa: BLE001 - one bad endpoint never sinks the view
            logger.debug("network_attribution: skip endpoint %r", getattr(endpoint, "value", None), exc_info=True)
            skipped.append({"endpoint": str(getattr(endpoint, "value", "")), "error": type(exc).__name__})

    if not edge_evidence and not endpoint_views:
        return None

    try:
        graph = build_infrastructure_graph(
            artifact_id=artifact_id,
            extra_evidence=list(edge_evidence.values()),
            role_scores=role_scores,
        )
        graph_dict = graph.to_dict()
    except Exception as exc:  # noqa: BLE001 - degrade to an explainable marker, never raise
        logger.debug("network_attribution: graph build failed", exc_info=True)
        graph_dict = {"error": type(exc).__name__}

    return {
        "version": 1,
        "phase": phase,
        "artifact_id": artifact_id,
        "disclaimer": _DISCLAIMER,
        "graph": graph_dict,
        "evidence": [e.to_dict() for e in sorted(edge_evidence.values(), key=lambda e: e.id)],
        "endpoints": sorted(endpoint_views, key=lambda item: (item["kind"], item["endpoint"])),
        "skipped": sorted(skipped, key=lambda item: item["endpoint"]),
    }

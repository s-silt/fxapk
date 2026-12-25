"""五层组装：把单个目标端点的富化证据组装为五层调证结构（runtime_evidence / resource_registration /
bgp_announcement / hosting_delivery / request_target），域名目标另做逐 IP 聚合。

为什么这样切：这是闭环的证据组装核心——输入是端点 enrichment（已由 sources 填好），输出是
``assemble_target_closure`` 的分层 dict；只读证据、不发起任何富化。依赖方向单向：
_shared（常量）→ targets（``_runtime_info``/``_parse_fofa_row`` 输入侧工具）→ gates（``_non_negative_int``），
不 import sources，也不反向 import closure 包本身。
"""

from __future__ import annotations

import ipaddress
from typing import Any, Mapping, Sequence

from fxapk.core import infra
from fxapk.core.models import Endpoint, EvidenceScope
from fxapk.core.attribution import classify_network, resolve_service_operator
from fxapk.network.categories import CAT_CDN, CAT_SECURITY_PROXY
from fxapk.core.source_status import normalize_source_status_map, provider_payload_if_hit
from fxapk.core.source_semantics import source_contexts

from fxapk.core.closure._shared import (
    CLOSURE_COMPLETE,
    CLOSURE_FAILED,
    CLOSURE_PARTIAL,
    LAYER_NAMES,
    _mapping,
)
from fxapk.core.closure.gates import _non_negative_int
from fxapk.core.closure.targets import _parse_fofa_row, _runtime_info


def _layer(status: str, evidence: Mapping[str, object] | None = None, *, reason: str = "") -> dict[str, object]:
    result: dict[str, object] = {"status": status, "evidence": dict(evidence or {})}
    if reason:
        result["reason"] = reason
    return result


def _provider_payload(
    enrichment: Mapping[str, object], provider: str
) -> dict[str, Any]:
    """Return provider evidence only when its recorded outcome is admissible.

    Legacy reports without a provider outcome remain readable.  Once an
    outcome exists, only ``hit`` may contribute positive layer evidence;
    failed/skipped/disabled/no-record payloads are metadata, not proof.
    """

    return provider_payload_if_hit(enrichment, provider)


def historical_projection(enrichment: Mapping[str, object]) -> dict[str, object]:
    """历史解析独立投影：不进 resolved_ips / 聚合 / 第 5 层；各目标恒 partial。"""
    block = enrichment.get("historical_resolution_targets")
    if not isinstance(block, Mapping):
        return {"targets": [], "summary": {}}
    targets = [dict(t) for t in block.get("targets") or [] if isinstance(t, Mapping)]
    summary = block.get("summary")
    return {"targets": targets, "summary": dict(summary) if isinstance(summary, Mapping) else {}}


def _registration_layer(enrichment: Mapping[str, object]) -> dict[str, object]:
    rdap = _provider_payload(enrichment, "ip_rdap")
    holder = rdap.get("org") or rdap.get("netname")
    start_address = rdap.get("start_address") or rdap.get("startAddress")
    end_address = rdap.get("end_address") or rdap.get("endAddress")
    raw_cidr = rdap.get("cidr")
    if isinstance(raw_cidr, str):
        valid_cidr = raw_cidr if "/" in raw_cidr else None
    elif isinstance(raw_cidr, list):
        valid_cidr = [value for value in raw_cidr if isinstance(value, str) and "/" in value]
    else:
        valid_cidr = None
    network = valid_cidr or (start_address and end_address)
    administrative_ref = rdap.get("handle") or rdap.get("remarks")
    evidence = {
        key: value
        for key, value in {
            "netname": rdap.get("netname"),
            "org": rdap.get("org"),
            "country": rdap.get("country"),
            "handle": rdap.get("handle"),
            "remarks": rdap.get("remarks"),
            "cidr": rdap.get("cidr"),
            "start_address": start_address,
            "end_address": end_address,
        }.items()
        if value not in (None, "", [])
    }
    if holder and network and rdap.get("country") and administrative_ref:
        return _layer(CLOSURE_COMPLETE, evidence)
    if evidence:
        return _layer(CLOSURE_PARTIAL, evidence, reason="IP registration record is incomplete")
    return _layer(CLOSURE_FAILED, reason="IP registration record is missing")


def _bgp_layer(enrichment: Mapping[str, object]) -> dict[str, object]:
    bgp = _provider_payload(enrichment, "ripestat_bgp")
    evidence = {
        key: bgp.get(key)
        for key in ("origin_asn", "asn_holder", "prefix", "upstreams")
        if bgp.get(key) not in (None, "", [])
    }
    required = (
        bgp.get("origin_asn"),
        bgp.get("asn_holder"),
        bgp.get("prefix"),
        bgp.get("upstreams"),
    )
    if all(required):
        return _layer(CLOSURE_COMPLETE, evidence)
    if any(required):
        return _layer(CLOSURE_PARTIAL, evidence, reason="BGP origin record is incomplete")
    return _layer(CLOSURE_FAILED, reason="BGP origin record is missing")


def _attribution_for_endpoint(enrichment: Mapping[str, object]) -> dict[str, Any]:
    attribution = _mapping(enrichment.get("attribution"))
    if "ips" in attribution:
        ips = attribution.get("ips")
        if isinstance(ips, list):
            return next((dict(item) for item in ips if isinstance(item, Mapping)), {})
    return attribution


def _domain_edge_provider(enrichment: Mapping[str, object]) -> dict[str, Any]:
    """取域名级分发服务候选。

    该层描述「完整分发域→分发产品」，不得被折叠成某个解析 IP 的运营者属性。
    """
    attribution = _mapping(enrichment.get("attribution"))
    return _mapping(attribution.get("domain_edge_provider"))


def _edge_details(enrichment: Mapping[str, object]) -> dict[str, Any]:
    """取 edge 结构：域名级租户分发事实优先，再回落现有 per-IP 归因。"""
    domain_edge = _domain_edge_provider(enrichment)
    if domain_edge.get("name"):
        return domain_edge
    attribution = _attribution_for_endpoint(enrichment)
    return _mapping(attribution.get("edge_provider"))


def _edge_provider(enrichment: Mapping[str, object]) -> str | None:
    edge = _edge_details(enrichment)
    name = edge.get("name")
    return str(name) if name else None


def _origin_status(enrichment: Mapping[str, object]) -> dict[str, object]:
    edge_details = _edge_details(enrichment)
    edge = edge_details.get("name")
    if edge_details.get("role") == "serverless_function":
        # 函数计算直接承载业务代码：请求落点就是该函数，没有另需取得的回源地址。
        return {"required": False, "status": "not_applicable", "reason": "serverless function serves the request directly"}
    if not edge:
        shodan = _provider_payload(enrichment, "shodan")
        shodan_org = shodan.get("org")
        if isinstance(shodan_org, str) and classify_network(shodan_org) in {
            CAT_CDN,
            CAT_SECURITY_PROXY,
        }:
            missing = {
                "required": True,
                "status": "missing",
                "edge_candidate": shodan_org,
                "candidate_source": "shodan",
                "reason": "CDN or edge profile is a candidate; Origin remains unverified",
            }
            from fxapk.core.origin_projection import project_origin_candidate_review

            review = project_origin_candidate_review(dict(enrichment))
            if review is not None:
                missing["candidate_review"] = review
            return missing
        return {"required": False, "status": "not_applicable"}
    origin = _mapping(enrichment.get("origin"))
    origin_ips = origin.get("ips")
    has_origin = bool(origin.get("ip")) or (isinstance(origin_ips, list) and bool(origin_ips))
    confirmed = origin.get("confirmed") is True or origin.get("status") == "confirmed"
    if has_origin and confirmed:
        return {"required": True, "status": CLOSURE_COMPLETE, "evidence": origin}
    candidates = origin.get("candidates") or enrichment.get("origin_candidates")
    missing: dict[str, object] = {
        "required": True,
        "status": "missing",
        "edge_provider": str(edge),
    }
    for source_key, target_key in (
        ("product", "edge_product"),
        ("source", "edge_source"),
        ("distribution_domain", "distribution_domain"),
        ("custom_hostname", "custom_hostname"),
        ("request_target", "request_target"),
        ("request_evidence_fields", "request_evidence_fields"),
        ("boundary", "boundary"),
    ):
        value = edge_details.get(source_key)
        if value not in (None, "", [], {}):
            missing[target_key] = value
    if has_origin or (isinstance(candidates, list) and candidates):
        missing["evidence"] = {
            "candidates": origin_ips or candidates or [origin.get("ip")],
            "confirmation_required": True,
        }
    from fxapk.core.origin_projection import project_origin_candidate_review

    review = project_origin_candidate_review(dict(enrichment))
    if review is not None:
        missing["candidate_review"] = review
    return missing


_PROFILE_VIEWS = {"fofa_profile": "fofa", "fofa_host": "fofa", "daydaymap_profile": "daydaymap"}


def _passive_hosting_evidence(
    enrichment: Mapping[str, object],
) -> tuple[list[dict[str, str]], list[dict[str, object]], list[dict[str, object]]]:
    providers: list[dict[str, str]] = []
    services: list[dict[str, object]] = []
    locations: list[dict[str, object]] = []

    def add_provider(source: str, value: object) -> None:
        if not isinstance(value, str) or not value.strip():
            return
        entry = {"source": _PROFILE_VIEWS.get(source, source), "name": value.strip()}
        if source in _PROFILE_VIEWS:
            entry["evidence_scope"] = "profile_candidate"
        if entry not in providers:
            providers.append(entry)

    def add_service(source: str, *records: Mapping[str, object]) -> None:
        fields = (
            "port",
            "protocol",
            "transport",
            "service_name",
            "product",
            "version",
            "server",
            "title",
            "web_title",
            "http_title",
            "module",
            "hostname",
            "hostnames",
            "os", "device", "device_type", "manufacturer", "components", "component", "software",
            "cpe", "cpe23", "observed_at", "timestamp", "time", "time_stamp",
            "update_time", "last_updated_at", "lastupdatetime", "scan_time",
            "cert", "certificate", "certificates", "tls", "ssl",
        )
        summary: dict[str, object] = {"source": source}
        for record in records:
            for field in fields:
                value = record.get(field)
                if field not in summary and value not in (None, "", [], {}):
                    summary[field] = value
        if len(summary) > 1:
            if source in _PROFILE_VIEWS:
                summary["source_family"] = _PROFILE_VIEWS[source]
            if summary not in services:
                services.append(summary)

    def add_location(source: str, record: Mapping[str, object]) -> None:
        summary = {
            key: record.get(key) or record.get(f"{key}.name")
            for key in ("country", "country_code", "region", "province", "city")
            if (record.get(key) or record.get(f"{key}.name")) not in (None, "", [], {})
        }
        if summary:
            entry: dict[str, object] = {"source": source, **summary}
            if entry not in locations:
                locations.append(entry)

    fofa = _provider_payload(enrichment, "fofa")
    raw_fofa_records = fofa.get("records")
    if isinstance(raw_fofa_records, list):
        for row in raw_fofa_records[:20]:
            fields = _parse_fofa_row(row)  # 命名字段解析 + 形状校验（不再按魔数下标取值）
            if fields is None:
                continue
            add_provider("fofa", fields["as_organization"])
            add_service(
                "fofa",
                {
                    "port": fields["port"],
                    "protocol": fields["protocol"],
                    "title": fields["title"],
                    "server": fields["server"],
                },
            )
            add_location(
                "fofa",
                {
                    "country": fields["country"],
                    "region": fields["region"],
                    "city": fields["city"],
                },
            )

    for source in ("quake", "hunter", "zoomeye", "urlscan", "daydaymap", "fofa_profile", "fofa_host", "daydaymap_profile"):
        payload = _provider_payload(enrichment, source)
        raw_records = [payload["profile"]] if source == "fofa_host" and isinstance(payload.get("profile"), dict) else payload.get("records")
        if not isinstance(raw_records, list):
            continue
        for raw_record in raw_records[:20]:
            record = _mapping(raw_record)
            if not record:
                continue
            autonomous_system = _mapping(record.get("autonomous_system"))
            add_provider(
                source,
                record.get("as_organization")
                or record.get("as_org")
                or record.get("organization")
                or record.get("organization.name")
                or record.get("org")
                or record.get("isp")
                or record.get("isp.name")
                or record.get("asn_org")
                or record.get("asnname")
                or autonomous_system.get("organization")
                or autonomous_system.get("org")
                or autonomous_system.get("name"),
            )
            add_service(
                source,
                record,
                _mapping(record.get("service")),
                _mapping(record.get("portinfo")),
            )
            add_location(source, record)
            add_location(source, _mapping(record.get("location") or record.get("geoinfo")))

    censys = _provider_payload(enrichment, "censys")
    censys_asn = _mapping(censys.get("autonomous_system"))
    add_provider(
        "censys",
        censys_asn.get("organization") or censys_asn.get("org") or censys_asn.get("name"),
    )
    raw_censys_services = censys.get("services")
    if isinstance(raw_censys_services, list):
        for raw_service in raw_censys_services[:20]:
            service = _mapping(raw_service)
            if service:
                add_service("censys", service)
    add_location("censys", _mapping(censys.get("location")))

    virustotal = _provider_payload(enrichment, "virustotal")
    add_provider("virustotal", virustotal.get("as_owner"))
    if virustotal.get("country") not in (None, ""):
        add_location("virustotal", {"country": virustotal.get("country")})
    return providers, services, locations


def _hosting_layer(enrichment: Mapping[str, object]) -> dict[str, object]:
    shodan = _provider_payload(enrichment, "shodan")
    asn = _provider_payload(enrichment, "asn")
    attribution = _attribution_for_endpoint(enrichment)
    hosting = _mapping(attribution.get("hosting_provider"))
    passive_providers, passive_services, passive_locations = _passive_hosting_evidence(enrichment)
    passive_names = sorted({item["name"] for item in passive_providers})
    # Shodan 的 org、端口和 banner 是已扫描到的边缘画像，不能证明该 IP 的承载租户或 Origin。
    # 它们保留在候选证据中供人工复核，但不得成为 hosting provider 或 completion signal。
    shodan_candidate: dict[str, object] = {}
    if shodan.get("org") not in (None, ""):
        shodan_candidate["org"] = shodan.get("org")
    for key in ("asn", "country", "ports", "services"):
        value = shodan.get(key)
        if value not in (None, "", [], {}):
            shodan_candidate[key] = value
    # Measurement AS/ISP labels remain network candidates. Record order and
    # generic application banners cannot establish a hosting relationship.
    provider = hosting.get("name") or asn.get("org") or asn.get("isp")
    provider_source = hosting.get("source") or "asn"
    if not provider and len(passive_names) == 1:
        provider = passive_names[0]
        provider_source = "passive_network_candidate"
    conflicts = sorted(set(passive_names) | ({str(provider)} if provider else set()))
    services = list(passive_services)
    raw_ports = shodan.get("ports")
    ports = raw_ports if isinstance(raw_ports, list) else []
    matched_signals = (
        [str(value) for value in hosting.get("matched_signals", [])]
        if isinstance(hosting.get("matched_signals"), list)
        else []
    )
    delivery_detail = any(
        hosting.get(field) not in (None, "", [], {})
        for field in ("facility", "datacenter", "reassignment", "instance")
    )
    evidence = {
        "provider": provider,
        "provider_source": provider_source,
        "provider_candidates": passive_providers,
        "edge_candidates": [shodan_candidate] if shodan_candidate else [],
        "asn": asn.get("asn") or shodan.get("asn"),
        "country": asn.get("country") or shodan.get("country"),
        "ports": ports,
        "services": services,
        "locations": passive_locations,
        "matched_signals": matched_signals,
        "unresolved_provider_candidates": conflicts if len(conflicts) > 1 else [],
    }
    evidence = {key: value for key, value in evidence.items() if value not in (None, "", [])}
    if len(conflicts) > 1:
        return _layer(CLOSURE_PARTIAL, evidence, reason="network/hosting provider candidates disagree; relationship must be verified")
    if provider and hosting.get("name") and delivery_detail:
        return _layer(CLOSURE_COMPLETE, evidence)
    if provider:
        return _layer(
            CLOSURE_PARTIAL,
            evidence,
            reason="provider found without corroborating product, facility, or reassignment evidence",
        )
    return _layer(
        CLOSURE_FAILED,
        evidence,
        reason="hosting or delivery provider is missing",
    )


def _request_target_layer(hosting: Mapping[str, object], origin: Mapping[str, object]) -> dict[str, object]:
    evidence = _mapping(hosting.get("evidence"))
    infrastructure_provider = evidence.get("provider")
    request_evidence = {
        "provider": infrastructure_provider,
        "evidence_fields": [
            "tenant identity",
            "instance binding",
            "payment records",
            "control-plane login logs",
            "access and origin logs",
        ],
    }
    if origin.get("required") is True and origin.get("status") != CLOSURE_COMPLETE:
        edge = origin.get("edge_provider")
        if edge:
            if infrastructure_provider and infrastructure_provider != edge:
                request_evidence["edge_infrastructure_provider"] = infrastructure_provider
            request_evidence["provider"] = origin.get("request_target") or edge
            request_evidence["edge_provider"] = edge
        requested_fields = origin.get("request_evidence_fields")
        if isinstance(requested_fields, list) and requested_fields:
            request_evidence["evidence_fields"] = [
                str(field) for field in requested_fields if str(field).strip()
            ]
        else:
            request_evidence["evidence_fields"] = [
                "customer identity",
                "domain and account binding",
                "payment records",
                "control-plane login logs",
                "origin configuration",
                "access and origin logs",
            ]
        for key in ("edge_product", "distribution_domain", "custom_hostname", "boundary"):
            value = origin.get(key)
            if value not in (None, "", [], {}):
                request_evidence[key] = value
        return _layer(CLOSURE_PARTIAL, request_evidence, reason="Origin must be obtained first")
    if origin.get("required") is True:
        origin_evidence = _mapping(origin.get("evidence"))
        raw_origin_provider = (
            origin_evidence.get("request_target")
            or origin_evidence.get("hosting_provider")
            or origin_evidence.get("provider")
        )
        if isinstance(raw_origin_provider, Mapping):
            origin_provider = (
                raw_origin_provider.get("legal_entity")
                or raw_origin_provider.get("name")
                or raw_origin_provider.get("org")
            )
        else:
            origin_provider = raw_origin_provider
        origin_ips = origin_evidence.get("ips")
        origin_ip = origin_evidence.get("ip")
        if not origin_ip and isinstance(origin_ips, list) and origin_ips:
            origin_ip = origin_ips[0]
        request_evidence = {
            "provider": origin_provider,
            "origin_ip": origin_ip,
            "evidence_fields": [
                "tenant identity",
                "instance binding",
                "payment records",
                "control-plane login logs",
                "access and origin logs",
            ],
        }
        request_evidence = {
            key: value for key, value in request_evidence.items() if value not in (None, "", [])
        }
        if origin_provider:
            return _layer(CLOSURE_COMPLETE, request_evidence)
        return _layer(
            CLOSURE_PARTIAL,
            request_evidence,
            reason="confirmed Origin lacks an executable server-provider request target",
        )
    if infrastructure_provider and hosting.get("status") == CLOSURE_COMPLETE:
        return _layer(CLOSURE_COMPLETE, request_evidence)
    if infrastructure_provider:
        return _layer(CLOSURE_PARTIAL, request_evidence, reason="request target lacks delivery evidence")
    return _layer(CLOSURE_FAILED, reason="no executable provider request target")


def _request_layer(hosting: Mapping[str, object], origin: Mapping[str, object]) -> dict[str, object]:
    result = _request_target_layer(hosting, origin)
    evidence = _mapping(result.get("evidence"))
    edge_first = origin.get("required") is True and origin.get("status") != CLOSURE_COMPLETE
    evidence.update({
        "provider_role": "edge_delivery" if edge_first else "hosting_or_network_provider",
        "relationship_status": (
            "supported_by_layer_evidence" if result["status"] == CLOSURE_COMPLETE
            else "candidate" if evidence.get("provider") else "unknown"
        ),
        "required_identifiers": ["IP/domain", "port/protocol", "event time window with timezone", "App-to-endpoint evidence"],
        "verification_questions": [
            "Did this provider serve the identified resource during the event window?",
            "Was the resource assigned directly or through a reseller; who held the tenant/account binding?",
        ],
        "legal_request_channel_status": "not_verified",
        "incident_time_correlation": "not_established",
        "establishes_business_ownership": False,
    })
    result["evidence"] = evidence
    return result


def _runtime_layer(
    endpoint: Endpoint,
    *,
    strict_unmodified_closure: bool = False,
) -> dict[str, object]:
    runtime = _runtime_info(endpoint, strict_unmodified_closure=strict_unmodified_closure)
    runtime_evidence = [
        ev
        for ev in endpoint.evidences
        if ev.scope is EvidenceScope.CASE_EVIDENCE and ev.source.startswith("runtime")
    ]
    evidence = {
        "sources": sorted({ev.source for ev in runtime_evidence}),
        "locations": sorted({ev.location for ev in runtime_evidence}),
        "target_attributed": runtime.get("target_attributed") is True,
        "has_payload": runtime.get("has_payload") is True,
        "variant": runtime.get("variant"),
    }
    # ★modified-runtime 审计始终保留：strict_unmodified_closure=True 时封顶 PARTIAL；
    #   默认（False）仅当 UID 归属且有双向业务载荷时放行 COMPLETE，否则仍为 PARTIAL。
    if runtime.get("variant") == "modified-runtime":
        if strict_unmodified_closure:
            return _layer(CLOSURE_PARTIAL, evidence, reason="modified-runtime cannot independently close")
        if runtime.get("target_attributed") is True and runtime.get("has_payload") is True:
            return _layer(CLOSURE_COMPLETE, evidence)
        return _layer(
            CLOSURE_PARTIAL,
            evidence,
            reason="modified-runtime requires UID-attributed payload evidence to close",
        )
    if runtime.get("target_attributed") is True:
        return _layer(CLOSURE_COMPLETE, evidence)
    if runtime.get("observed"):
        return _layer(CLOSURE_PARTIAL, evidence, reason="runtime endpoint is not uniquely attributed")
    return _layer(CLOSURE_FAILED, evidence, reason="endpoint is static-only")


def _normalize_source_status(enrichment: Mapping[str, object]) -> dict[str, dict[str, object]]:
    return normalize_source_status_map(enrichment.get("source_status"))


def _actual_service_operator(
    enrichment: Mapping[str, object], *, host: str = ""
) -> dict[str, object]:
    """Assemble ``actual_service_operator`` ONLY from the 3 verified positive sources."""
    op = resolve_service_operator(enrichment, host=host)
    if not op.get("name"):
        return {"status": "unknown", "evidence": {}}
    evidence = {k: v for k, v in op.items() if v is not None}
    status = CLOSURE_COMPLETE if op.get("source") == "subpoena_return" else CLOSURE_PARTIAL
    return {"status": status, "evidence": evidence}


def _single_target_closure(
    endpoint: Endpoint,
    *,
    strict_unmodified_closure: bool = False,
) -> dict[str, object]:
    enrichment = endpoint.enrichment
    origin = _origin_status(enrichment)
    hosting = _hosting_layer(enrichment)
    layers = {
        "runtime_evidence": _runtime_layer(
            endpoint, strict_unmodified_closure=strict_unmodified_closure
        ),
        "resource_registration": _registration_layer(enrichment),
        "bgp_announcement": _bgp_layer(enrichment),
        "hosting_delivery": hosting,
        "request_target": _request_layer(hosting, origin),
    }
    _active_references(layers["request_target"], endpoint)
    statuses = {str(layer.get("status")) for layer in layers.values()}
    status = CLOSURE_COMPLETE if statuses == {CLOSURE_COMPLETE} else CLOSURE_PARTIAL
    gaps = [name for name in LAYER_NAMES if layers[name]["status"] != CLOSURE_COMPLETE]
    if origin.get("required") is True and origin.get("status") != CLOSURE_COMPLETE:
        status = CLOSURE_PARTIAL
        gaps.append("origin")
    return {
        "value": endpoint.value,
        "kind": endpoint.kind,
        "status": status,
        "layers": layers,
        "source_status": _normalize_source_status(enrichment),
        "source_context": source_contexts(enrichment),
        "origin": origin,
        "actual_service_operator": _actual_service_operator(
            enrichment, host=endpoint.value if endpoint.kind == "domain" else ""
        ),
        "gaps": gaps,
    }


def _aggregate_layer(
    layer_name: str,
    resolved: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    items: list[tuple[str, Mapping[str, object]]] = []
    for target in resolved:
        layers = target.get("layers")
        if not isinstance(layers, Mapping):
            continue
        layer = layers.get(layer_name)
        if isinstance(layer, Mapping):
            items.append((str(target.get("value", "")), layer))
    if not items:
        return _layer(CLOSURE_FAILED, reason=f"{layer_name} is missing for resolved IPs")
    statuses = [str(layer.get("status")) for _ip, layer in items]
    if all(status == CLOSURE_COMPLETE for status in statuses):
        status = CLOSURE_COMPLETE
    elif any(status in {CLOSURE_COMPLETE, CLOSURE_PARTIAL} for status in statuses):
        status = CLOSURE_PARTIAL
    else:
        status = CLOSURE_FAILED
    per_ip = {ip: _mapping(layer.get("evidence")) for ip, layer in items}
    evidence: dict[str, object] = {"per_ip": per_ip}
    if layer_name == "request_target":
        providers = {
            str(data.get("provider"))
            for data in per_ip.values()
            if data.get("provider")
        }
        if len(providers) == 1:
            evidence["provider"] = next(iter(providers))
        fields = next(
            (
                data.get("evidence_fields")
                for data in per_ip.values()
                if isinstance(data.get("evidence_fields"), list)
            ),
            [],
        )
        evidence["evidence_fields"] = fields
    return _layer(
        status,
        evidence,
        reason="one or more resolved IP layers are incomplete" if status != CLOSURE_COMPLETE else "",
    )


def _aggregate_source_status(
    parent: Mapping[str, dict[str, object]],
    resolved: Sequence[Mapping[str, object]],
) -> dict[str, dict[str, object]]:
    grouped: dict[str, list[dict[str, object]]] = {
        provider: [dict(item)] for provider, item in parent.items()
    }
    for target in resolved:
        raw = target.get("source_status")
        if not isinstance(raw, Mapping):
            continue
        for provider, item in normalize_source_status_map(raw).items():
            grouped.setdefault(str(provider), []).append(dict(item))
    rank = {"failed": 0, "skipped": 1, "hit": 2, "no_record": 3, "disabled": 4}
    aggregated: dict[str, dict[str, object]] = {}
    for provider in sorted(grouped):
        entries = grouped[provider]
        selected = min(entries, key=lambda item: rank.get(str(item.get("status")), 0))
        aggregated[provider] = selected
    return aggregated


def _active_references(layer: dict, endpoint: Endpoint) -> None:
    refs = sorted({ev.location for ev in endpoint.evidences
                   if ev.source == "active-probe" and ev.scope is EvidenceScope.CASE_EVIDENCE})
    if refs:
        layer.setdefault("evidence", {})["active_evidence"] = refs


def _canonical_ip(value: str) -> str | None:
    text = value.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    if not text or "%" in text:
        return None
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def _runtime_remote_ips(runtime: Mapping[str, object]) -> set[str]:
    """Extract canonical IP literals from ``runtime.remote_endpoints`` via ``infra.split_hostport``."""
    raw_remotes = runtime.get("remote_endpoints")
    if not isinstance(raw_remotes, (list, tuple)):
        return set()
    ips: set[str] = set()
    for entry in raw_remotes:
        parsed = infra.split_hostport(entry)
        if parsed is not None:
            canon = _canonical_ip(parsed[0])
            if canon is not None:
                ips.add(canon)
    return ips


def assemble_target_closure(
    endpoint: Endpoint,
    *,
    strict_unmodified_closure: bool = False,
) -> dict[str, object]:
    """Assemble five investigation layers and retain per-IP evidence for domains."""
    raw_resolved = endpoint.enrichment.get("resolved_ip_enrichment")
    if endpoint.kind != "domain" or not isinstance(raw_resolved, Mapping) or not raw_resolved:
        return _single_target_closure(
            endpoint, strict_unmodified_closure=strict_unmodified_closure
        )

    runtime = _mapping(endpoint.enrichment.get("runtime"))
    runtime_remote_ips = _runtime_remote_ips(runtime) if runtime else set()
    parent_origin_raw = _mapping(endpoint.enrichment.get("origin"))
    parent_origin_ips = parent_origin_raw.get("ips")
    parent_origin_confirmed = bool(
        (parent_origin_raw.get("ip") or (isinstance(parent_origin_ips, list) and parent_origin_ips))
        and (parent_origin_raw.get("confirmed") is True or parent_origin_raw.get("status") == "confirmed")
    )
    resolved_targets: list[dict[str, object]] = []
    for ip in sorted(str(value) for value in raw_resolved):
        enrichment = raw_resolved.get(ip)
        if not isinstance(enrichment, Mapping):
            continue
        merged = dict(enrichment)
        merged.pop("runtime", None)
        canon_ip = _canonical_ip(ip)
        if runtime and canon_ip is not None and canon_ip in runtime_remote_ips:
            merged["runtime"] = runtime
        if parent_origin_confirmed and not _mapping(merged.get("origin")).get("confirmed"):
            merged["origin"] = dict(parent_origin_raw)
        resolved_endpoint = Endpoint(
            value=ip,
            kind="ip",
            evidences=list(endpoint.evidences),
            is_suspicious=True,
            enrichment=merged,
        )
        resolved_targets.append(
            _single_target_closure(
                resolved_endpoint,
                strict_unmodified_closure=strict_unmodified_closure,
            )
        )

    domain_edge = _domain_edge_provider(endpoint.enrichment)
    parent_origin = _origin_status(endpoint.enrichment) if domain_edge else None

    layers = {
        "runtime_evidence": _runtime_layer(
            endpoint, strict_unmodified_closure=strict_unmodified_closure
        )
    }
    for name in LAYER_NAMES[1:]:
        layers[name] = _aggregate_layer(name, resolved_targets)

    if parent_origin is not None and parent_origin.get("required") is True:
        # resolved child 是 IP 视角，它不能自行重建「完整分发域→CloudFront」的域名级事实。
        # 用父域 Origin 门重算受文层，防止聚合时退成普通 AWS 云主机调证。
        origin = parent_origin
        layers["request_target"] = _request_layer(layers["hosting_delivery"], origin)
    else:
        origins = [target.get("origin") for target in resolved_targets]
        required_origins = [
            origin
            for origin in origins
            if isinstance(origin, Mapping) and origin.get("required")
        ]
        if not required_origins:
            origin = {"required": False, "status": "not_applicable"}
        elif all(item.get("status") == CLOSURE_COMPLETE for item in required_origins):
            origin = (
                {"required": True, "status": CLOSURE_COMPLETE, "evidence": dict(parent_origin_raw)}
                if parent_origin_confirmed
                else {"required": True, "status": CLOSURE_COMPLETE}
            )
        else:
            origin = {"required": True, "status": "missing"}
            # 父域自带的复核上下文仅作展示附在父 origin 上；不注入子 IP 证据、不改结论。
            from fxapk.core.origin_projection import project_origin_candidate_review

            review = project_origin_candidate_review(dict(endpoint.enrichment), endpoint_value=endpoint.value)
            if review is not None:
                origin["candidate_review"] = review
    statuses = {str(layer.get("status")) for layer in layers.values()}
    status = CLOSURE_COMPLETE if statuses == {CLOSURE_COMPLETE} else CLOSURE_PARTIAL
    if origin.get("required") is True and origin.get("status") != CLOSURE_COMPLETE:
        status = CLOSURE_PARTIAL
    gaps = [name for name in LAYER_NAMES if layers[name].get("status") != CLOSURE_COMPLETE]
    if origin.get("required") is True and origin.get("status") != CLOSURE_COMPLETE:
        gaps.append("origin")
    resolved_ip_selection = _mapping(endpoint.enrichment.get("resolved_ip_selection"))
    _active_references(layers["request_target"], endpoint)
    if _non_negative_int(resolved_ip_selection.get("truncated")) > 0:
        status = CLOSURE_PARTIAL
        gaps.append("resolved_ip_limit")
    return {
        "value": endpoint.value,
        "kind": endpoint.kind,
        "status": status,
        "layers": layers,
        "source_status": _aggregate_source_status(
            _normalize_source_status(endpoint.enrichment),
            resolved_targets,
        ),
        "origin": origin,
        "resolved_ips": [str(target.get("value")) for target in resolved_targets],
        "resolved_ip_selection": resolved_ip_selection,
        "resolved_ip_targets": resolved_targets,
        "source_context": source_contexts(endpoint.enrichment),
        "actual_service_operator": _actual_service_operator(
            endpoint.enrichment, host=endpoint.value
        ),
        "gaps": gaps,
    }

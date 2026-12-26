"""五类服务商分层核查路由（C4）：按 ① 注册商 → ② 权威 DNS → ③ CDN/边缘与 Serverless 网关 →
④ 对象存储 / 支付 / 三方 SaaS / Apple TeamID / OV-EV CA → ⑤ 上游源站云厂商/IDC 输出精确检索键。

只读投影，不改任何层状态、不参与闭环门控、不推断运营者。第 ⑤ 层只取 ``request_target`` /
``hosting_delivery``，且只收自身不是边缘的 IP，边缘地址不得写成上游承载。
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit

from fxapk.core import infra
from fxapk.core.closure.expansion import _is_edge_view
from fxapk.core.models import Endpoint
from fxapk.core.source_status import provider_payload_if_hit


def _tier(tier: int, layer: str, provider: object, keys: Sequence[str], basis: str) -> dict[str, Any]:
    provider_text = str(provider).strip() if isinstance(provider, str) else ""
    clean = sorted({k for k in keys if isinstance(k, str) and k})
    return {
        "tier": tier,
        "layer": layer,
        "provider": provider_text or None,
        "lookup_keys": clean,
        "basis": basis,
        "status": "candidate" if provider_text and clean else "unknown",
    }


def _layer_provider(layers: object, name: str) -> object:
    layer = layers.get(name) if isinstance(layers, Mapping) else None
    evidence = layer.get("evidence") if isinstance(layer, Mapping) else None
    return evidence.get("provider") if isinstance(evidence, Mapping) else None


def _domain_tiers(endpoint: Endpoint, target: Mapping[str, Any]) -> list[dict[str, Any]]:
    domain = endpoint.value.strip().lower().rstrip(".")
    rdap = provider_payload_if_hit(endpoint.enrichment, "rdap")
    nameservers = [str(n).strip().lower().rstrip(".") for n in rdap.get("nameservers") or [] if isinstance(n, str)]
    tiers = [
        _tier(1, "registrar", rdap.get("registrar"), [domain], "rdap_registrar"),
        _tier(2, "authoritative_dns", ", ".join(sorted(set(nameservers))) or None,
              [domain, *nameservers] if nameservers else [], "rdap_nameservers"),
    ]
    attribution = endpoint.enrichment.get("attribution")
    edge = attribution.get("domain_edge_provider") if isinstance(attribution, Mapping) else None
    ip_edges = _ip_edge_names(endpoint)
    if isinstance(edge, Mapping) and edge.get("name"):
        keys = [str(edge.get(k)) for k in ("distribution_domain", "custom_hostname") if edge.get(k)] or [domain]
        tiers.append(_tier(3, "edge_or_serverless", edge.get("request_target") or edge.get("name"),
                           keys, str(edge.get("source") or "tenant_distribution")))
    elif ip_edges:
        # 逐 IP 归因认出的边缘（如 CNAME 指向具名 CDN）：检索键是加速域名本身。
        tiers.append(_tier(3, "edge_or_serverless", "; ".join(sorted(ip_edges)), [domain], "per_ip_edge_provider"))
    else:
        tiers.append(_tier(3, "edge_or_serverless", None, [], "not_observed"))
    bucket = infra.tenant_bucket(domain)
    if bucket is not None:
        tiers.append(_tier(4, "object_storage", bucket[0], [bucket[1], domain], "tenant_bucket_host"))
    operator = target.get("actual_service_operator")
    evidence = operator.get("evidence") if isinstance(operator, Mapping) else None
    if isinstance(evidence, Mapping) and evidence.get("source") == "tls_certificate_ov_ev":
        # 受文方是签发 CA（核验 OV/EV 申请主体材料），不是证书 Subject。
        tls = provider_payload_if_hit(endpoint.enrichment, "tls")
        cert_sha = str(evidence.get("certificate_sha256") or "").lower()
        # 只用与选中证书同一条记录的签发方；SHA-256 对不上就不猜。
        issuer = tls.get("certificate_issuer") if str(tls.get("certificate_sha256") or "").lower() == cert_sha else None
        issuer_org = issuer.get("organization") or issuer.get("O") if isinstance(issuer, Mapping) else None
        tiers.append(_tier(4, "ov_ev_certificate_ca", issuer_org,
                           [str(evidence.get("certificate_sha256") or "")], "tls_certificate_ov_ev"))
    tiers.extend(_upstream_tiers(endpoint, target))
    return tiers


def _parent_edge_ips(endpoint: Endpoint) -> set[str]:
    """父域归因里被认作边缘（含继承自域名的边缘）的解析 IP。"""
    from fxapk.core.attribution import is_edge_layer

    attribution = endpoint.enrichment.get("attribution")
    if not isinstance(attribution, Mapping):
        return set()
    return {
        str(row.get("ip"))
        for row in attribution.get("ips") or []
        if isinstance(row, Mapping) and row.get("ip") and is_edge_layer(row.get("edge_provider"))
    }


def _ip_edge_names(endpoint: Endpoint) -> set[str]:
    from fxapk.core.attribution import is_edge_layer

    attribution = endpoint.enrichment.get("attribution")
    rows = attribution.get("ips") if isinstance(attribution, Mapping) else None
    return {
        str(row["edge_provider"].get("name"))
        for row in rows or []
        if isinstance(row, Mapping) and is_edge_layer(row.get("edge_provider")) and row["edge_provider"].get("name")
    }


def _upstream_tiers(endpoint: Endpoint, target: Mapping[str, Any]) -> list[dict[str, Any]]:
    """第 ⑤ 层：上游承载，只收非边缘 IP；按承载方分组，各自保留自己的 IP 检索键。"""
    attribution = endpoint.enrichment.get("attribution")
    domain_edge = attribution.get("domain_edge_provider") if isinstance(attribution, Mapping) else None
    if isinstance(domain_edge, Mapping) and domain_edge.get("name") and domain_edge.get("role") != "serverless_function":
        # 域级边缘：当前解析到的全部地址都是边缘，不是上游承载。
        return [_tier(5, "upstream_hosting", None, [], "domain_level_edge")]
    resolved = endpoint.enrichment.get("resolved_ip_enrichment")
    rows: list[tuple[str, Mapping[str, Any], object]] = []
    if endpoint.kind == "ip":
        rows.append((endpoint.value, endpoint.enrichment, target.get("layers")))
    for child in target.get("resolved_ip_targets") or []:
        if not isinstance(child, Mapping):
            continue
        ip = str(child.get("value") or "")
        view = resolved.get(ip) if isinstance(resolved, Mapping) else None
        rows.append((ip, view if isinstance(view, Mapping) else {}, child.get("layers")))
    inherited = _parent_edge_ips(endpoint)
    by_provider: dict[str, list[str]] = {}
    for ip, view, layers in rows:
        if not ip or ip in inherited or _is_edge_view(view):
            continue
        provider = _layer_provider(layers, "request_target") or _layer_provider(layers, "hosting_delivery")
        if isinstance(provider, str) and provider.strip():
            by_provider.setdefault(provider.strip(), []).append(ip)
    if not by_provider:
        return [_tier(5, "upstream_hosting", None, [], "request_target_or_hosting_delivery_non_edge")]
    return [
        _tier(5, "upstream_hosting", provider, ips, "request_target_or_hosting_delivery_non_edge")
        for provider, ips in sorted(by_provider.items())
    ]


def _is_saas_recipient(where: object) -> bool:
    """受文方命中厂商目录里的服务接入方条目（无基础设施角色的 IM / 推送 / RTC / 短信 / 支付服务）。"""
    from fxapk.core.provider_review import match_catalog_providers

    return isinstance(where, str) and any(not m.get("roles") for m in match_catalog_providers(where))


def _url_host(value: str) -> str:
    try:
        return (urlsplit(value).hostname or "").lower()
    except ValueError:
        return ""


def report_level_routes(report_meta: Mapping[str, Any], leads: Sequence[Any]) -> list[dict[str, Any]]:
    """第 ④ 层里与单个网络目标无关的检索键：远程配置对象所在的对象存储桶（虚拟主机式与路径式）、
    支付商户号、三方 SaaS 租户键（CONFIG_KEY）、Apple TeamID。"""
    routes: list[dict[str, Any]] = []
    for lead in leads:
        category = str(getattr(getattr(lead, "category", None), "value", "") or "").upper()
        value = str(getattr(lead, "value", "") or "")
        where = getattr(lead, "where_to_request", "")
        if category == "REMOTE_CONFIG":
            if (hit := infra.path_style_bucket(value)) is not None:
                routes.append(_tier(4, "object_storage", hit[0], [hit[1], hit[2]], "path_style_bucket"))
            elif (bucket := infra.tenant_bucket(host := _url_host(value))) is not None:
                routes.append(_tier(4, "object_storage", bucket[0], [bucket[1], host], "tenant_bucket_host"))
        elif category == "PAYMENT" and value.split("=", 1)[0] in {"mch_id", "sub_mch_id", "alipay_pid"}:
            routes.append(_tier(4, "payment_merchant", where, [value], "payment_merchant_assignment"))
        elif category == "CONFIG_KEY" and "=" in value and _is_saas_recipient(where):
            # 三方 SaaS 的 AppID / AppKey 等租户键（如 GETUI_APPID=…）；受文方须是目录里的服务接入方。
            routes.append(_tier(4, "saas_app_key", where, [value], "config_key_lead"))
    unique: dict[str, dict[str, Any]] = {}
    for route in routes:
        unique.setdefault(f"{route['layer']}|{route['provider']}|{'|'.join(route['lookup_keys'])}", route)
    routes = list(unique.values())
    ios = report_meta.get("ios_bundle")
    if isinstance(ios, Mapping):
        team_ids = {str(ios.get(k)) for k in ("team_id", "profile_team_id", "executable_team_id") if ios.get(k)}
        if team_ids:
            routes.append(_tier(4, "apple_team_id", "Apple Inc.", sorted(team_ids), "ios_bundle_team_identifier"))
    return routes


def build_provider_routing(
    selected: Sequence[Endpoint],
    targets: Sequence[Mapping[str, Any]],
    report_meta: Mapping[str, Any],
    leads: Sequence[Any],
) -> dict[str, Any]:
    per_target = []
    for endpoint, target in zip(selected, targets):
        tiers = _domain_tiers(endpoint, target) if endpoint.kind == "domain" else _upstream_tiers(endpoint, target)
        per_target.append({"value": endpoint.value, "kind": endpoint.kind, "tiers": tiers})
    return {"targets": per_target, "report_level": report_level_routes(report_meta, leads)}

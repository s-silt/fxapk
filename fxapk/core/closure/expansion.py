"""闭环后的只读扩线投影（C3）：注册时长（NRD）、CT 同证关联域名、TLS 成对指纹聚簇、离线源站核查计划。

都是给分析人员的候选与待办，不改任何层状态、不参与闭环门控、不发起连接。
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
import ipaddress
import re
from typing import Any

from fxapk.core._rd11_cert_template import TEMPLATE_FAMILY_ID_RE
from fxapk.core.closure.historical import to_epoch_seconds
from fxapk.core.container_time import container_build_epoch
from fxapk.core.models import ANALYSIS_MODE_AUTHORIZED_ACTIVE, Endpoint
from fxapk.core.source_status import provider_payload_if_hit

#: 短命新注册域名（NRD）的判定窗口：注册时间早于样本签名时间不超过 30 天。
NRD_WINDOW_SECONDS = 30 * 86400
#: 授权模式下源站核查附加的非标端口。
AUTHORIZED_EXTRA_PORTS = (8443, 8080, 2083, 2087, 8888)
ERROR_PAGE_PROBE_PATH = "/fxapk-origin-check-absent"


def signing_reference_epoch(meta: Mapping[str, Any]) -> int | None:
    """样本签名证书 ``not_before`` 的最早值（epoch 秒）。

    这是证书有效期起点，不是签名时刻：APK v2/v3 签名块不带签名时间，报告里也没有可核验的构建
    时间字段。它是检材里能直接核验的最近似基准，字段名如实写成 ``cert_not_before``。
    """
    stamps = [
        epoch
        for cert in meta.get("certificates") or []
        if isinstance(cert, Mapping) and (epoch := to_epoch_seconds(cert.get("not_before"))) is not None
    ]
    return min(stamps) if stamps else None


def registration_age(
    enrichment: Mapping[str, Any], reference: int | None, container_time: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """域名注册时间到签名证书有效期起点的整数秒差值；任一缺失 → ``status=unknown``。

    给出样本容器条目时间摘要且 ``created`` 已知时，另附 ``container_build_time`` 小节：它是 ZIP 条目时间，
    时区未知（按 UTC 换算），只作印证。
    """
    created = to_epoch_seconds(provider_payload_if_hit(enrichment, "rdap").get("created"))
    missing = [name for name, value in (("created", created), ("cert_not_before", reference)) if value is None]
    result: dict[str, Any]
    if missing:
        result = {"status": "unknown", "missing": missing, "created": created, "cert_not_before": reference}
    else:
        assert created is not None and reference is not None
        delta = reference - created
        result = {
            "status": "known",
            "created": created,
            "cert_not_before": reference,
            "reference_basis": "signing_cert_not_before",
            "seconds_registered_before_cert_not_before": delta,
            "short_lived_nrd": 0 <= delta <= NRD_WINDOW_SECONDS,
            "registered_after_cert_not_before": delta < 0,
        }
    build = container_build_epoch(container_time)
    if created is not None and build is not None:
        build_delta = build - created
        result["container_build_time"] = {
            "epoch_assuming_utc": build,
            "basis": "zip_central_directory_mtime",
            "timezone": "unknown",
            "seconds_registered_before": build_delta,
            "short_lived_nrd": 0 <= build_delta <= NRD_WINDOW_SECONDS,
            "registered_after": build_delta < 0,
        }
    return result


_HOSTNAME_RE = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]\Z")


def _ip_literal(name: str) -> str | None:
    """IP 字面量的规范形式；不是 IP → None（主机名、邮箱等走主机名校验）。"""
    if "%" in name:
        return None
    try:
        return str(ipaddress.ip_address(name))
    except ValueError:
        return None


def _parse_endpoint_ip(raw: object) -> str | None:
    from fxapk.core import infra

    s = str(raw).strip()
    if not s or "%" in s:
        return None
    direct = _ip_literal(s)
    if direct is not None:
        return direct
    if re.fullmatch(r"[^/]+:[0-9]{1,5}(?:/(?:tcp|udp))?\Z", s, re.I):
        hp = infra.split_hostport(s.partition("/")[0])
        if hp is not None:
            return _ip_literal(hp[0])
    return None


def _covers(name: str, host: str) -> bool:
    return name == host or (name.startswith("*.") and host.endswith(name[1:]) and host.count(".") == name.count("."))


def _san_groups(endpoint: Endpoint) -> list[list[str]]:
    """同一张证书上的名字分组：crt.sh 逐证书 SAN + 已核验 TLS 叶子证书的 SAN。"""
    groups: list[list[str]] = []
    raw = provider_payload_if_hit(endpoint.enrichment, "certs").get("certificates")
    for group in raw if isinstance(raw, list) else []:
        names = group.get("names") if isinstance(group, Mapping) else None
        groups.append([n for n in names or [] if isinstance(n, str)])
    tls = _tls_payload(endpoint.enrichment)
    sans = tls.get("certificate_san")
    if tls.get("tls_verified") is True and isinstance(sans, list):
        groups.append([str(n).strip().lower().rstrip(".") for n in sans if isinstance(n, str)])
    return groups


def ct_related(endpoint: Endpoint, known_values: frozenset[str]) -> dict[str, list[str]]:
    """与该域名**同一张证书**的其它 SAN：具体主机名与 IP 分列，邮箱、组织名等非主机名丢弃。"""
    own = endpoint.value.strip().lower().rstrip(".")
    domains: set[str] = set()
    ips: set[str] = set()
    for names in _san_groups(endpoint):
        if not any(_covers(name, own) for name in names):
            continue
        for name in names:
            if name == own or name in known_values or name.startswith("*."):
                continue
            ip = _ip_literal(name)
            if ip is not None:
                ips.add(ip)
            elif _HOSTNAME_RE.fullmatch(name):
                domains.add(name)
    return {"domains": sorted(domains), "ips": sorted(ips - known_values)}


def _tls_payload(enrichment: Mapping[str, Any]) -> Mapping[str, Any]:
    """``tls`` 载荷，口径同 ``attribution._licensed_attribution_enrichment``。

    被动 pcap 指纹写在 ``enrichment["tls"]``、没有 ``source_status["tls"]`` 条目；只有 source_status
    明确登记了 ``tls``（主动核验）或格式损坏时，才按 source_status 判定是否可用。
    """
    raw = enrichment.get("tls")
    status = enrichment.get("source_status")
    if "source_status" in enrichment and (not isinstance(status, Mapping) or "tls" in status):
        return provider_payload_if_hit(enrichment, "tls")
    return raw if isinstance(raw, Mapping) else {}


def _tls_identities(enrichment: Mapping[str, Any]) -> set[str]:
    """TLS 叶子证书身份：公钥 SPKI 与证书 SHA-256。"""
    tls = _tls_payload(enrichment)
    found: set[str] = set()
    for prefix, keys in (("spki", ("spki_sha256", "spki")), ("cert", ("certificate_sha256",))):
        for key in keys:
            value = tls.get(key)
            if isinstance(value, str) and value.strip():
                found.add(f"{prefix}:{value.strip().lower()}")
    return found


def _edge_layers(enrichment: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """端点归因里的边缘层：IP 端点在 ``attribution.ips[].edge_provider``。"""
    attribution = enrichment.get("attribution")
    if not isinstance(attribution, Mapping):
        return []
    rows = [attribution, *(r for r in attribution.get("ips") or [] if isinstance(r, Mapping))]
    return [edge for row in rows if isinstance(edge := row.get("edge_provider"), Mapping)]


def _is_edge_view(enrichment: Mapping[str, Any]) -> bool:
    from fxapk.core.attribution import is_edge_layer

    return any(is_edge_layer(edge) for edge in _edge_layers(enrichment))


def _http_titles(enrichment: Mapping[str, Any]) -> set[str]:
    services = provider_payload_if_hit(enrichment, "shodan").get("services")
    rows = services if isinstance(services, list) else []
    return {
        title.strip()
        for svc in rows
        if isinstance(svc, Mapping) and isinstance(title := svc.get("http_title"), str) and title.strip()
    }


def _current_resolution(endpoint: Endpoint | None) -> set[str]:
    """该域名当前解析到的全部 IP：dns.ips / addresses、dns_records 与逐 IP 富化结果的并集。"""
    from fxapk.core.closure.sources import _extract_dns_records_ips

    if endpoint is None:
        return set()
    dns = provider_payload_if_hit(endpoint.enrichment, "dns")
    raw = dns.get("ips") if isinstance(dns.get("ips"), list) else dns.get("addresses")
    values = {v.strip() for v in raw if isinstance(v, str)} if isinstance(raw, list) else set()
    records = provider_payload_if_hit(endpoint.enrichment, "dns_records")
    if records:
        values |= {v.strip() for v in _extract_dns_records_ips(records) if isinstance(v, str)}
    resolved = endpoint.enrichment.get("resolved_ip_enrichment")
    return {
        ip
        for item in values.union(resolved if isinstance(resolved, Mapping) else ())
        if (ip := _parse_endpoint_ip(item)) is not None
    }


def _ip_views(endpoints: Sequence[Endpoint]) -> list[tuple[str, Mapping[str, Any]]]:
    from fxapk.core.closure.sources import _normalized_public_ip

    views: list[tuple[str, Mapping[str, Any]]] = []
    for endpoint in endpoints:
        if endpoint.kind == "ip":
            views.append((endpoint.value, endpoint.enrichment))
        resolved = endpoint.enrichment.get("resolved_ip_enrichment")
        if isinstance(resolved, Mapping):
            views.extend((ip, view) for ip, view in resolved.items() if isinstance(view, Mapping))
    return [
        (ip, view)
        for raw, view in views
        if (parsed := _parse_endpoint_ip(raw)) is not None
        and (ip := _normalized_public_ip(parsed)) is not None
    ]


def _named_edge(enrichment: Mapping[str, Any]) -> bool:
    """已被规则认出名的 CDN/边缘（同一 CDN 节点共享 TLS 栈是常态，不作聚簇成员）。"""
    from fxapk.core.attribution import is_edge_layer

    return any(edge.get("tier") != "clustered" and is_edge_layer(edge) for edge in _edge_layers(enrichment))


def _with_readonly_attribution(ep: Endpoint) -> Endpoint:
    if ep.kind == "domain" and not ep.enrichment.get("attribution"):
        from dataclasses import replace
        from fxapk.core.closure.sources import _set_attribution

        copied = replace(ep, enrichment=dict(ep.enrichment))
        _set_attribution(copied)
        return copied
    return ep


def _domain_level_edge_ips(endpoint: Endpoint) -> set[str]:
    attr = endpoint.enrichment.get("attribution")
    domain_edge = attr.get("domain_edge_provider") if isinstance(attr, Mapping) else None
    if endpoint.kind == "domain" and not (isinstance(domain_edge, Mapping) and domain_edge.get("name")):
        from fxapk.core.attribution import tenant_distribution_edge

        domain_edge = tenant_distribution_edge(endpoint.value, provider_payload_if_hit(endpoint.enrichment, "dns"))
    if isinstance(domain_edge, Mapping) and domain_edge.get("name") and domain_edge.get("role") != "serverless_function":
        return _current_resolution(endpoint)
    return set()


def _named_domain_edge_ips(endpoints: Sequence[Endpoint], *, include_clustered: bool = False) -> set[str]:
    from fxapk.core.closure.routing import _parent_edge_ips

    named: set[str] = {ip for ip, view in _ip_views(endpoints) if _is_edge_view(view)} if include_clustered else set()
    for ep in endpoints:
        ep_view = _with_readonly_attribution(ep)
        if include_clustered or _named_edge(ep_view.enrichment):
            for raw in _parent_edge_ips(ep_view):
                ip = _parse_endpoint_ip(raw)
                if ip is not None:
                    named.add(ip)
        named.update(_domain_level_edge_ips(ep_view))
    return named


def tls_pair_clusters(endpoints: Sequence[Endpoint]) -> list[dict[str, Any]]:
    """按被动 ``(JA4S, JA4X)`` 成对指纹把 ≥2 个不同 IP 聚成待复核簇（每个 IP 须只观测到唯一一对）。
    叶子证书结构模板家族已知时一并作为分组键。

    只是复核线索：同一 Web 服务器栈加同一证书模板会让无关主机也成对相同，故不写进任何
    edge_provider 归因（JA4S/JA4X 单独或成对都不能凭空产生防红前置归属），也不参与闭环。
    """
    groups: dict[tuple[str, str, str], set[str]] = {}
    pairs: list[tuple[str, str, str]] = []
    seen_components: dict[tuple[str, str], str] = {}
    disqualified: set[str] = _named_domain_edge_ips(endpoints)
    for ip, view in _ip_views(endpoints):
        # 只认 source_status 许可的被动观测：失败来源的残留指纹、合入的主动核验 TLS 不进被动聚簇。
        if _named_edge(view):
            disqualified.add(ip)
            continue
        tls = _tls_payload(view)
        if not tls:
            continue
        if tls.get("tls_verified") is True:
            disqualified.add(ip)
            continue
        # 只取该 IP 恰好观测到一个 JA4S、一个 JA4X 的情形：多值时 ``ja4s``/``ja4x`` 各自取排序首值，
        # 拼起来可能是从未在同一握手里出现过的组合。
        ja4s_values = tls.get("ja4s_values") or [tls.get("ja4s")]
        ja4x_values = tls.get("ja4x_values") or [tls.get("ja4x")]
        if len(ja4s_values) > 1 or len(ja4x_values) > 1:
            disqualified.add(ip)
            continue
        if len(ja4s_values) == 1:
            first_s = ja4s_values[0]
            if isinstance(first_s, str) and first_s.strip():
                s_val = first_s.strip()
                if seen_components.setdefault((ip, "s"), s_val) != s_val:
                    disqualified.add(ip)
        if len(ja4x_values) == 1:
            first_x = ja4x_values[0]
            if isinstance(first_x, str) and first_x.strip():
                x_val = first_x.strip()
                if seen_components.setdefault((ip, "x"), x_val) != x_val:
                    disqualified.add(ip)
        if len(ja4s_values) != 1 or len(ja4x_values) != 1:
            continue
        ja4s, ja4x = ja4s_values[0], ja4x_values[0]
        raw_families = tls.get("cert_template_families")
        families = sorted({
            value for value in (raw_families if isinstance(raw_families, list) else [])
            if isinstance(value, str) and TEMPLATE_FAMILY_ID_RE.fullmatch(value)
        })
        if len(families) > 1:
            disqualified.add(ip)
            continue
        family = families[0] if families else ""
        if family and seen_components.setdefault((ip, "t"), family) != family:
            disqualified.add(ip)
        if isinstance(ja4s, str) and ja4s.strip() and isinstance(ja4x, str) and ja4x.strip():
            pairs.append((ip, ja4s.strip(), ja4x.strip()))
    for ip, ja4s, ja4x in pairs:
        groups.setdefault((ja4s, ja4x, seen_components.get((ip, "t"), "")), set()).add(ip)
    counts = Counter(ip for ips in groups.values() for ip in ips)
    clusters: list[dict[str, Any]] = []
    for (ja4s, ja4x, family), members in sorted(groups.items()):
        eligible = {ip for ip in members if counts[ip] == 1 and ip not in disqualified}
        if len(eligible) < 2:
            continue
        cluster: dict[str, Any] = {
            "cluster_id": f"tls-pair-cluster-{len(clusters) + 1:04d}",
            "ja4s": ja4s,
            "ja4x": ja4x,
            "members": sorted(eligible),
            "basis": "passive_ja4s_ja4x_pair_cert_template" if family else "passive_ja4s_ja4x_pair",
            "review_only": True,
        }
        if family:
            cluster["cert_template_family"] = family
        clusters.append(cluster)
    return clusters


def _offline_edge_ip(ip: str) -> bool:
    """离线规则（CIDR 等）能否把该 IP 认成 CDN/边缘。"""
    from fxapk.core.attribution import is_edge_layer, score_edge_provider

    return is_edge_layer(score_edge_provider({"ip": ip}))


def build_origin_check_plan(
    targets: Sequence[Mapping[str, Any]],
    endpoints: Sequence[Endpoint],
    *, mode: str,
) -> dict[str, Any]:
    """为「需要 Origin 但未确认」的目标汇总候选源站 IP，产纯离线核查计划（不执行）。

    候选三类，均排除该域名当前解析到的 IP 与自身是边缘的 IP：历史解析里离线规则不认作边缘的
    IP；与该域名同 TLS 叶子公钥的 IP；与该域名当前解析节点同 HTTP 标题的 IP。授权模式下
    逐个列出非标端口与 ``/favicon.ico`` 的核对命令（favicon 以响应体 SHA-256 比对），以及一个不存在路径的错误页骨架比对。
    """
    from fxapk.core.closure.routing import _parent_edge_ips

    ip_views = _ip_views(endpoints)
    edge_ips = {ip for ip, view in ip_views if _is_edge_view(view)}
    for ep in endpoints:
        ep_view = _with_readonly_attribution(ep)
        for raw in _parent_edge_ips(ep_view):
            canon = _parse_endpoint_ip(raw)
            if canon is not None:
                edge_ips.add(canon)
        edge_ips.update(_domain_level_edge_ips(ep_view))
    by_value = {endpoint.value: endpoint for endpoint in endpoints}
    authorized = mode == ANALYSIS_MODE_AUTHORIZED_ACTIVE
    ports = [443, *AUTHORIZED_EXTRA_PORTS] if authorized else [443]
    entries: list[dict[str, Any]] = []
    for target in targets:
        origin = target.get("origin")
        if not (isinstance(origin, Mapping) and origin.get("required") is True and origin.get("status") != "complete"):
            continue
        value = str(target.get("value") or "")
        endpoint = by_value.get(value)
        resolved_ips = {
            _parse_endpoint_ip(ip) or str(ip)
            for ip in target.get("resolved_ips") or []
        }
        current = _current_resolution(endpoint) | resolved_ips
        candidates: dict[str, dict[str, Any]] = {}

        def add(ip: str, basis: str) -> dict[str, Any]:
            entry = candidates.setdefault(ip, {"basis": [], "historical_window_covers_incident": False})
            if basis not in entry["basis"]:
                entry["basis"].append(basis)
            return entry

        historical = target.get("historical_resolution_targets")
        for row in historical.get("targets") or [] if isinstance(historical, Mapping) else []:
            ip = str(row.get("value") or "") if isinstance(row, Mapping) else ""
            if ip and ip not in current and ip not in edge_ips and not _offline_edge_ip(ip):
                add(ip, "historical_resolution")["historical_window_covers_incident"] |= (
                    row.get("window_covers_incident") is True
                )
        identities = _tls_identities(endpoint.enrichment) if endpoint is not None else set()
        resolved = endpoint.enrichment.get("resolved_ip_enrichment") if endpoint is not None else None
        titles: set[str] = set()
        for view in resolved.values() if isinstance(resolved, Mapping) else []:
            if isinstance(view, Mapping):
                titles |= _http_titles(view)
        for ip, view in ip_views:
            if ip in current or ip in edge_ips or _offline_edge_ip(ip):
                continue
            if identities & _tls_identities(view):
                add(ip, "same_tls_leaf_certificate")
            if titles & _http_titles(view):
                add(ip, "same_http_title")
        for ip in sorted(candidates):
            commands = [
                f"fxapk origin-check --report <report.json> --reference-url https://{value}{path} "
                f"--candidate-url https://{value}{port_part}{path} --candidate-ip {ip} --mode {mode} "
                "--case-id <案件编号> --source-note <候选来源说明> --out <目录>"
                for port in ports
                for port_part in ([""] if port == 443 else [f":{port}"])
                for path in (["/", "/favicon.ico", ERROR_PAGE_PROBE_PATH] if authorized else ["/"])
            ]
            entries.append({
                "target": value,
                "candidate_ip": ip,
                **candidates[ip],
                "ports": ports,
                "checks": ["tls_leaf_fingerprint", "tls_ja4s", "tls_ja4x", "body_sha256"]
                + (["favicon_body_sha256", "error_page_skeleton_sha256"] if authorized else []),
                "executed": False,
                "commands": commands,
            })
    return {"mode": mode, "executed": False, "entries": entries}

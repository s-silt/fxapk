"""BGP 路由拓扑富化器：对**已入选**的 IP 端点查公开路由观测（被动、有界）。

只查固定 HTTPS 数据源，不连被查 IP、不做主动测量、不向外递归：
- RIPEstat network-info：RIS 观测到的覆盖前缀 + 宣告 ASN（可能多个）。
- RIPEstat prefix-routing-consistency：**仅精确前缀**的 BGP 与 IRR route 对象比对（每前缀一次）；
  只保留 prefix 完全相同且 origin 属于观测 origin ASN 的行。这是登记/路由一致性，不是授权或归属。
- RIPEstat asn-neighbours：AS-path 中观测到的相邻 ASN（left=上游侧，uncertain=不确定）。
  观测到的上游邻接**不是**已确认的商业转接合同；uncertain 不进 observed_upstream。
- RIPEstat rpki-validation：只验证 prefix + origin ASN，不验证路径或运营方；畸形响应记 partial。
- PeeringDB netfac / netixlan（官方 v2：顶层 ``{"data": [...]}``）：ASN 自报的设施 / IX 公开存在，
  不是被查端点的物理位置，也不是商业角色。另外对最多 ``MAX_ADJACENT_PRESENCE`` 个观测上游 ASN
  查同样的存在（标为 observed_not_verified，不递归、不扩散）。

结果是独立的 network_topology 层，不参与 service_operator / closure / 排序 / 目标发现。

速率：本源要求 ``FXAPK_HTTP_RATE_LIMITS`` 为两个固定 origin 都显式配置策略；缺失 → disabled，
配置非法 → failed/local_rate_limit，均在任何网络请求之前判定；每次请求前再次确认该 origin 的控制器。
准入由 CappedSession 实际执行（``allow_redirects=False``）。不重试、不递归。
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
from itertools import islice
from pathlib import Path
from typing import Any

from fxapk.core.enrichment import ProviderResponseError, safe_error_type
from fxapk.core.models import Endpoint, EnrichmentResult
from fxapk.core.registry import BaseEnricher
from fxapk.enrichers import _http
from fxapk.enrichers._rate_limit import RequestThrottled, controller_for

logger = logging.getLogger(__name__)

RIPESTAT_ORIGIN = "https://stat.ripe.net"
PEERINGDB_ORIGIN = "https://www.peeringdb.com"
NETWORK_INFO_URL = RIPESTAT_ORIGIN + "/data/network-info/data.json"
ROUTING_CONSISTENCY_URL = RIPESTAT_ORIGIN + "/data/prefix-routing-consistency/data.json"
ASN_NEIGHBOURS_URL = RIPESTAT_ORIGIN + "/data/asn-neighbours/data.json"
RPKI_URL = RIPESTAT_ORIGIN + "/data/rpki-validation/data.json"
NETFAC_URL = PEERINGDB_ORIGIN + "/api/netfac"
NETIXLAN_URL = PEERINGDB_ORIGIN + "/api/netixlan"
REQUIRED_ORIGINS = (RIPESTAT_ORIGIN, PEERINGDB_ORIGIN)

TIMEOUT = 10
#: 单次响应体上限（远小于全局 16MB 硬上限）。
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
#: 进入后续查询的 origin ASN 上限；超出记 truncated，不查。
MAX_ORIGINS = 2
MAX_NEIGHBOURS = 16
MAX_PRESENCE = 16
#: 查 PeeringDB 存在的观测上游 ASN 上限（不递归）；超出记 adjacent_omitted。
MAX_ADJACENT_PRESENCE = 2
MAX_IRR_ROWS = 256
#: 扫描硬上限：超出部分不读取/比较，记截断（partial）。
MAX_ORIGIN_SCAN = 64
MAX_NEIGHBOUR_ROWS = 4096
MAX_PRESENCE_ROWS = 1024
#: 每端点最坏请求数：network-info + IRR + 每 origin 4 个字段 + 每个相邻 ASN 2 个存在查询。
MAX_REQUESTS = 1 + 1 + MAX_ORIGINS * 4 + MAX_ADJACENT_PRESENCE * 2

_ISO_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-]\d{2}:?\d{2})?")
_RPKI_STATES = frozenset({"valid", "invalid", "invalid_asn", "invalid_length", "unknown", "not-found"})
_RESERVED_ASNS = frozenset({0, 23456, 65535, 4294967295})
#: IRR 来源标签白名单；其他标签只计数，不回显。
IRR_SOURCES = frozenset({
    "RIPE", "RIPE-NONAUTH", "ARIN", "ARIN-NONAUTH", "APNIC", "AFRINIC", "LACNIC", "RADB", "NTTCOM",
    "LEVEL3", "ALTDB", "JPIRR", "IDNIC", "BBOI", "BELL", "CANARIE", "TC", "REACH", "WCGDB",
})

CAVEAT = (
    "路由观测拓扑：observed_upstream 是 RIS 采集点看到的 AS-path 邻接，不是已确认的转接合同；"
    "IRR 只是登记与路由比对，不是授权或归属；RPKI 只验证 prefix+origin；"
    "PeeringDB 设施/IX 是 ASN 自报公开存在，不是端点物理位置、商业角色或服务归属。"
)


class _BudgetExceeded(ProviderResponseError):
    pass


def _asn_number(value: object) -> int | None:
    """语法上合法的 ASN 数字（不排除保留段）；无法解析 → None。"""
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        text = value.strip()
        if text[:2].upper() == "AS":
            text = text[2:]
        if not text.isascii() or not text.isdigit() or len(text) > 10:
            return None
        value = int(text)
    if not isinstance(value, int) or not 1 <= value <= 4294967295:
        return None
    return value


def _asn(value: object) -> int | None:
    value = _asn_number(value)
    if value is None or value in _RESERVED_ASNS or 64496 <= value <= 131071 or 4200000000 <= value:
        return None  # documentation / private / reserved ranges
    return value


def _time(raw: object) -> str | None:
    if isinstance(raw, str) and len(raw) <= 40 and _ISO_TIME.fullmatch(raw):
        return raw
    return None


def _observed_at(data: dict[str, Any]) -> str | None:
    """仅供 ASN Neighbours / Routing Consistency 两条腿：先取文档化的 data.query_endtime，
    再取文档化的 data.query_time（5.0 / 1.1）；信封 ``time`` 等其他字段不是路由观测时间。"""
    return _time(data.get("query_endtime")) or _time(data.get("query_time"))


def _origin_of(url: str) -> str:
    return RIPESTAT_ORIGIN if url.startswith(RIPESTAT_ORIGIN + "/") else PEERINGDB_ORIGIN


class BgpTopologyEnricher(BaseEnricher):
    """IP → 覆盖前缀 / origin ASN / IRR / 观测上游邻接 / RPKI / PeeringDB 存在（被动、有界）。"""

    name = "bgp_topology"
    applies_to = ["ip"]
    active = False
    #: 只在 case close / enrich batch 运行（普通解析即便开深度富化也推迟）；缺速率策略仍在请求前记 disabled。
    case_close_only = True
    case_close_strict = True
    #: 最坏情况请求数（批量预算按上界计，不是 1）。
    request_budget = MAX_REQUESTS

    def __init__(self, session: Any = None) -> None:
        self._http = session if session is not None else _http.CappedSession()

    # ------------------------------------------------------------------ 传输
    def _fetch(self, url: str, params: dict[str, str], used: list[int]) -> dict[str, Any]:
        if used[0] >= MAX_REQUESTS:
            raise _BudgetExceeded("request_budget_exhausted")
        # 紧贴请求前再确认固定 origin 的速率控制器；配置被撤销/损坏即不发。
        if controller_for(_origin_of(url)) is None:
            raise RequestThrottled("rate_policy_missing")
        used[0] += 1
        response = self._http.get(url, params=params, timeout=TIMEOUT, allow_redirects=False)
        _http.reject_redirect(response)
        response.raise_for_status()
        if len(response.content or b"") > MAX_RESPONSE_BYTES:
            raise _http.ResponseTooLarge("response_too_large")
        payload = response.json()
        if not isinstance(payload, dict):
            raise ProviderResponseError("unexpected_shape")
        return payload

    def _ripestat(self, url: str, params: dict[str, str], used: list[int]) -> tuple[dict[str, Any], dict[str, Any]]:
        """RIPEstat 信封：``{"status": "ok", "data": {...}, "time": ...}``。"""
        payload = self._fetch(url, params, used)
        if payload.get("status", "ok") != "ok":
            raise ProviderResponseError("provider_status_error")
        data = payload.get("data")
        if not isinstance(data, dict):
            raise ProviderResponseError("unexpected_shape")
        return payload, data

    def _peeringdb(self, url: str, params: dict[str, str], used: list[int]) -> list[Any]:
        """PeeringDB v2 信封：顶层 ``{"data": [...], "meta": {...}}``；空列表是合法的“无记录”。"""
        payload = self._fetch(url, params, used)
        data = payload.get("data")
        if not isinstance(data, list):
            raise ProviderResponseError("unexpected_shape")
        return data

    # ------------------------------------------------------------------ 解析
    def _neighbours(self, asn: int, used: list[int]) -> dict[str, Any]:
        _payload, data = self._ripestat(ASN_NEIGHBOURS_URL, {"resource": f"AS{asn}"}, used)
        raw = data.get("neighbours")
        if not isinstance(raw, list):
            raise ProviderResponseError("unexpected_shape")
        upstream: set[int] = set()
        uncertain = 0
        truncated = len(raw) > MAX_NEIGHBOUR_ROWS
        for item in islice(raw, MAX_NEIGHBOUR_ROWS):
            if not isinstance(item, dict):
                uncertain += 1
                continue
            neighbour = _asn(item.get("asn"))
            # 两种已版本化 schema：type(left/right/uncertain) 或 position(left/right/uncertain)。
            side = item.get("type", item.get("position"))
            if neighbour is None or side not in {"left", "right", "uncertain"}:
                uncertain += 1
            elif side == "uncertain":
                uncertain += 1
            elif side == "left" and neighbour != asn and neighbour not in upstream:
                if len(upstream) >= MAX_NEIGHBOURS:
                    truncated = True  # 不再读取/比较超出上限的部分
                    break
                upstream.add(neighbour)
        return {
            "observed_upstream": sorted(upstream),
            "upstream_truncated": truncated,
            "uncertain_count": min(uncertain, 10000),
            "observed_at": _observed_at(data),
        }

    def _rpki(self, asn: int, prefix: str, used: list[int]) -> str:
        _payload, data = self._ripestat(RPKI_URL, {"resource": f"AS{asn}", "prefix": prefix}, used)
        status = data.get("status")
        if not isinstance(status, str) or status.lower() not in _RPKI_STATES:
            raise ProviderResponseError("unexpected_rpki_status")  # 畸形 → partial，不当作 complete
        return status.lower()

    def _irr(self, prefix: str, origins: list[int], used: list[int]) -> tuple[dict[int, dict[str, Any]], int, bool]:
        """精确前缀 + 观测 origin 的 IRR/BGP 比对（文档字段 prefix/origin/in_bgp/in_whois/irr_sources）。

        返回 (每 origin 结果, 畸形行数, 行被截断)。受畸形行影响或无法确定绑定时，未匹配 origin 记
        ``unknown``（不是 not_listed），已确认的精确匹配保留。
        """
        _payload, data = self._ripestat(ROUTING_CONSISTENCY_URL, {"resource": prefix}, used)
        routes = data.get("routes")
        if not isinstance(routes, list):
            raise ProviderResponseError("unexpected_shape")
        observed_at = _observed_at(data)
        result = {asn: {"state": "not_listed", "in_bgp": None, "in_whois": None, "irr_sources": [],
                        "other_sources": 0, "malformed_rows": 0, "observed_at": observed_at} for asn in origins}
        malformed = 0
        truncated = len(routes) > MAX_IRR_ROWS
        undetermined = truncated  # 未读到的行可能绑定任一 origin
        for row in islice(routes, MAX_IRR_ROWS):
            row_prefix = row.get("prefix") if isinstance(row, dict) else None
            if not isinstance(row_prefix, str):
                malformed += 1
                undetermined = True  # 无法判断是否绑定本前缀
                continue
            if row_prefix != prefix:
                continue  # 非精确前缀（更具体/更宽泛）不绑定
            number = _asn_number(row.get("origin"))
            if number is None:
                malformed += 1
                undetermined = True  # 精确前缀但 origin 无法确定
                continue
            if number not in result:
                continue  # origin 与观测不符（含保留/私有 ASN）：忽略
            asn = number
            entry = result[asn]
            in_bgp, in_whois, sources = row.get("in_bgp"), row.get("in_whois"), row.get("irr_sources")
            if type(in_bgp) is not bool or type(in_whois) is not bool or not isinstance(sources, list):
                malformed += 1
                entry["malformed_rows"] = min(entry["malformed_rows"] + 1, 999)
                continue
            entry["state"] = "matched"
            entry["in_bgp"] = bool(entry["in_bgp"]) or in_bgp
            entry["in_whois"] = bool(entry["in_whois"]) or in_whois
            for source in sources:
                label = source.upper() if isinstance(source, str) else None
                if label in IRR_SOURCES:
                    if label not in entry["irr_sources"]:
                        entry["irr_sources"].append(label)
                else:
                    entry["other_sources"] = min(entry["other_sources"] + 1, 64)
        for entry in result.values():
            entry["irr_sources"].sort()
            if entry["state"] == "not_listed" and (undetermined or entry["malformed_rows"]):
                entry["state"] = "unknown"
        return result, malformed, truncated

    def _presence(self, url: str, asn: int, used: list[int]) -> dict[str, Any]:
        asn_key, id_key = ("local_asn", "fac_id") if url == NETFAC_URL else ("asn", "ix_id")
        rows = self._peeringdb(url, {asn_key: str(asn)}, used)
        ids: set[int] = set()
        truncated = len(rows) > MAX_PRESENCE_ROWS
        for item in islice(rows, MAX_PRESENCE_ROWS):
            # 记录必须绑定到请求的 ASN（文档字段 local_asn / asn）；不符即整体视为畸形。
            if not isinstance(item, dict) or type(item.get(asn_key)) is not int or item[asn_key] != asn:
                raise ProviderResponseError("record_not_bound_to_asn")
            value = item.get(id_key)
            if type(value) is not int or value <= 0:
                raise ProviderResponseError("unexpected_shape")
            if value not in ids:
                if len(ids) >= MAX_PRESENCE:
                    truncated = True  # 不再读取超出上限的部分
                    break
                ids.add(value)
        ordered = sorted(ids)
        return {"ids": ordered, "count": len(ordered), "truncated": truncated,
                "state": "present" if ordered else "empty"}

    # ------------------------------------------------------------------ 入口
    def _fail(self, status: str, error_type: str) -> EnrichmentResult:
        return EnrichmentResult(
            provider=self.name, ok=status != "failed", error=error_type if status == "failed" else None,
            data={"_source_status": status, "_error_type": error_type},
        )

    def preflight_status(self) -> tuple[str, str] | None:
        """本地速率策略前置检查：两个固定 origin 缺策略 → disabled；配置非法 → failed。不发请求。"""
        try:
            if any(controller_for(origin) is None for origin in REQUIRED_ORIGINS):
                return ("disabled", "rate_policy_missing")
        except RequestThrottled:
            return ("failed", "invalid_rate_configuration")
        return None

    def enrich(self, ep: Endpoint) -> EnrichmentResult:
        text = (ep.value or "").strip()
        if "%" in text:
            return self._fail("failed", "invalid_input")  # IPv6 zone-id / scope 不进入任何请求
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            return self._fail("failed", "invalid_input")
        if (ep.kind != "ip" or getattr(ip, "scope_id", None) or not ip.is_global or ip.is_multicast
                or ip.is_unspecified):
            return self._fail("skipped", "ineligible_ip")
        # 在任何网络之前 fail-closed：两个固定 origin 都须有显式速率策略。
        blocked = self.preflight_status()
        if blocked is not None:
            return self._fail(*blocked)

        used = [0]
        try:
            _payload, data = self._ripestat(NETWORK_INFO_URL, {"resource": str(ip)}, used)
            raw_prefix = data.get("prefix")
            raw_asns = data.get("asns")
            if raw_prefix in (None, "") and raw_asns in (None, []):
                return self._fail("no_record", "no_announcement")
            if not isinstance(raw_prefix, str) or not isinstance(raw_asns, list):
                raise ProviderResponseError("unexpected_shape")
            if "%" in raw_prefix:
                raise ProviderResponseError("prefix_not_binding")
            network = ipaddress.ip_network(raw_prefix.strip(), strict=True)
            minimum = 8 if network.version == 4 else 16
            if network.version != ip.version or ip not in network or network.prefixlen < minimum:
                raise ProviderResponseError("prefix_not_binding")
            origins: list[int] = []
            seen: set[int] = set()
            origins_scan_truncated = len(raw_asns) > MAX_ORIGIN_SCAN
            for raw in islice(raw_asns, MAX_ORIGIN_SCAN):
                asn = _asn(raw)
                if asn is None:
                    raise ProviderResponseError("invalid_origin_asn")
                if asn not in seen:
                    seen.add(asn)
                    origins.append(asn)
            if not origins:
                raise ProviderResponseError("invalid_origin_asn")
        except Exception as exc:  # noqa: BLE001 - provider failure must not crash pipeline
            logger.debug("bgp_topology network-info 失败：%s", type(exc).__name__)
            return self._fail("failed", safe_error_type(exc))

        prefix = str(network)
        queried = origins[:MAX_ORIGINS]
        missing: list[str] = []
        # network-info 文档只给出 RISwhois 快照的 prefix/asns，没有路由观测时间：如实记为未知。
        observed_at = None
        missing.append("network_info:observed_at_unknown")
        if origins_scan_truncated:
            missing.append("origins:scan_truncated")
        try:
            irr, irr_malformed, irr_truncated = self._irr(prefix, queried, used)
            if irr_malformed:
                missing.append(f"irr:ignored_malformed_rows:{min(irr_malformed, 999)}")
            if irr_truncated:
                missing.append("irr:rows_truncated")
            if any(entry["observed_at"] is None for entry in irr.values()):
                missing.append("irr:observed_at_unknown")
        except Exception as exc:  # noqa: BLE001
            irr = {}
            missing.append(f"irr:{safe_error_type(exc)}")

        per_origin: list[dict[str, Any]] = []
        for asn in queried:
            row: dict[str, Any] = {"asn": asn, "irr": irr.get(asn)}
            steps = (
                ("upstream_transit", lambda a=asn: self._neighbours(a, used)),
                ("rpki", lambda a=asn: self._rpki(a, prefix, used)),
                ("facilities", lambda a=asn: self._presence(NETFAC_URL, a, used)),
                ("exchanges", lambda a=asn: self._presence(NETIXLAN_URL, a, used)),
            )
            for key, call in steps:
                try:
                    row[key] = call()
                except Exception as exc:  # noqa: BLE001
                    row[key] = None
                    missing.append(f"AS{asn}:{key}:{safe_error_type(exc)}")
                    continue
                value = row[key]
                if key == "upstream_transit":
                    if value["upstream_truncated"]:
                        missing.append(f"AS{asn}:upstream_transit:truncated")
                    if value["observed_at"] is None:
                        missing.append(f"AS{asn}:upstream_transit:observed_at_unknown")
                elif key in ("facilities", "exchanges") and value["truncated"]:
                    missing.append(f"AS{asn}:{key}:truncated")
            per_origin.append(row)

        # 观测上游的公开存在：固定上限、按 ASN 排序取前几个，不再对其邻居递归。
        upstream_all = sorted({
            a for row in per_origin if isinstance(row.get("upstream_transit"), dict)
            for a in row["upstream_transit"]["observed_upstream"] if a not in origins
        })
        adjacent: list[dict[str, Any]] = []
        for asn in upstream_all[:MAX_ADJACENT_PRESENCE]:
            entry: dict[str, Any] = {"asn": asn, "relation": "observed_adjacent_upstream",
                                     "verification": "observed_not_verified"}
            for key, url in (("facilities", NETFAC_URL), ("exchanges", NETIXLAN_URL)):
                try:
                    entry[key] = self._presence(url, asn, used)
                except Exception as exc:  # noqa: BLE001
                    entry[key] = None
                    missing.append(f"AS{asn}:adjacent_{key}:{safe_error_type(exc)}")
                    continue
                if entry[key]["truncated"]:
                    missing.append(f"AS{asn}:adjacent_{key}:truncated")
            adjacent.append(entry)
        adjacent_omitted = max(0, len(upstream_all) - MAX_ADJACENT_PRESENCE)
        if adjacent_omitted:
            missing.append(f"adjacent:omitted:{min(adjacent_omitted, 999)}")

        truncated = len(origins) > MAX_ORIGINS
        complete = not missing and not truncated
        result = {
            "network_topology": {
                "prefix": prefix,
                "origin_asns": origins[:8],
                "multiple_origins": len(origins) > 1,
                "origins_truncated": truncated,
                "origins": per_origin,
                "adjacent_presence": adjacent,
                "adjacent_omitted": adjacent_omitted,
                "completeness": "complete" if complete else "partial",
                "missing": missing[:16],
                "source": "ripestat+peeringdb",
                "observed_at": observed_at,
                "classification": "observed_route",
                "caveat": CAVEAT,
            },
        }
        return EnrichmentResult(provider=self.name, ok=True, data=result)


def offline_snapshot_path() -> Path | None:
    """Return an explicitly configured or present default local snapshot."""
    from fxapk.core._offline_ip_intel import SnapshotError, configured_snapshot_path, local_snapshot_path

    path = configured_snapshot_path()
    if os.environ.get("FXAPK_BGP_SNAPSHOT", "").strip():
        return path
    try:
        local_snapshot_path(path).lstat()
    except FileNotFoundError:
        return None
    except (OSError, SnapshotError):
        return None
    return path


def attach_offline_snapshot_review(endpoints: list[Endpoint], *, limit: int) -> None:
    """Attach routing context separately from network providers and attribution."""
    candidates = [
        endpoint
        for endpoint in islice(endpoints, max(0, limit))
        if endpoint.kind == "ip"
        and is_public_ip_literal(endpoint.value)
    ]
    if not candidates:
        return
    snapshot_path = offline_snapshot_path()
    if snapshot_path is None:
        return
    from fxapk.core._offline_ip_intel import Snapshot, SnapshotError

    try:
        with Snapshot(snapshot_path) as snapshot:
            for endpoint in candidates:
                data = snapshot.lookup(endpoint.value)
                endpoint.enrichment["offline_bgp_snapshot"] = {
                    "source": "offline_bgp_snapshot",
                    "snapshot_date": snapshot.snapshot_date,
                    "advisory_only": True,
                    "status": data.get("_source_status", "hit"),
                    **({key: data[key] for key in ("network_topology", "cloud_product")
                        if key in data}),
                }
    except SnapshotError:
        for endpoint in candidates:
            endpoint.enrichment["offline_bgp_snapshot"] = {
                "source": "offline_bgp_snapshot",
                "advisory_only": True,
                "status": "failed",
                "error": "snapshot_validation_failed",
            }


def is_public_ip_literal(value: str) -> bool:
    if "%" in value:
        return False
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return address.is_global and not address.is_multicast and not address.is_unspecified

"""网络基础设施归因的解释型证据模型。"""

from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass
from typing import Any

from fxapk.network import NetworkEntity


def _clean_identifier(name: str, value: object) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{name} must not be blank")
    return stripped


def _validate_value(value: object) -> str | int | float | bool | None:
    if value is None or isinstance(value, (bool, str, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("value float must be finite")
        return value
    raise TypeError("value must be a JSON scalar")


def _validate_confidence(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError("confidence must be an int or float")
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("confidence must be finite")
    if not 0.0 <= result <= 1.0:
        raise ValueError("confidence must be within [0, 1]")
    return result


def _validate_timestamp(value: object) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError("timestamp must be an int, float, or None")
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("timestamp must be finite")
    if result < 0:
        raise ValueError("timestamp must be non-negative")
    return result


@dataclass(frozen=True, kw_only=True)
class AttributionEvidence:
    """一个以单一网络实体为目标、带置信度的可解释断言。"""

    id: str
    source: str
    type: str
    target: NetworkEntity
    value: str | int | float | bool | None
    confidence: float
    timestamp: float | None = None
    raw_reference: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _clean_identifier("id", self.id))
        object.__setattr__(self, "source", _clean_identifier("source", self.source))
        object.__setattr__(self, "type", _clean_identifier("type", self.type))
        if not isinstance(self.target, NetworkEntity):
            raise TypeError("target must be a NetworkEntity")
        object.__setattr__(self, "value", _validate_value(self.value))
        object.__setattr__(self, "confidence", _validate_confidence(self.confidence))
        object.__setattr__(self, "timestamp", _validate_timestamp(self.timestamp))
        if self.raw_reference is not None and not isinstance(self.raw_reference, str):
            raise TypeError("raw_reference must be a string or None")

    def to_dict(self) -> dict[str, Any]:
        """返回确定且可直接 JSON 序列化的公开表示。"""
        return {
            "id": self.id,
            "source": self.source,
            "type": self.type,
            "target": self.target.to_dict(),
            "value": self.value,
            "confidence": self.confidence,
            "timestamp": self.timestamp,
            "raw_reference": self.raw_reference,
        }


# ---------------------------------------------------------------------- 路由拓扑投影
#: 路由拓扑投影的上限；与 bgp_topology 富化器的上限一致或更紧。
TOPOLOGY_MAX_ORIGINS = 2
TOPOLOGY_MAX_ORIGIN_ASNS = 8
TOPOLOGY_MAX_UPSTREAM = 16
TOPOLOGY_MAX_ADJACENT = 2
TOPOLOGY_MAX_COUNT = 10000
TOPOLOGY_RPKI_STATES = frozenset({"valid", "invalid", "invalid_asn", "invalid_length", "unknown", "not-found"})
TOPOLOGY_IRR_SOURCES = frozenset({
    "RIPE", "RIPE-NONAUTH", "ARIN", "ARIN-NONAUTH", "APNIC", "AFRINIC", "LACNIC", "RADB", "NTTCOM",
    "LEVEL3", "ALTDB", "JPIRR", "IDNIC", "BBOI", "BELL", "CANARIE", "TC", "REACH", "WCGDB",
})
TOPOLOGY_CAVEAT = (
    "observed_upstream 为路由观测邻接，非确认转接合同；IRR 为登记/路由比对，非授权或归属；"
    "设施/IX 为 ASN 公开存在，非端点位置、商业角色或服务归属"
)
_TOPOLOGY_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-]\d{2}:?\d{2})?")


class _Reject(ValueError):
    pass


def _t_asn(value: object) -> int:
    if type(value) is not int or not 1 <= value <= 4294967295:
        raise _Reject("asn")
    return value


def _t_bool(value: object) -> bool:
    if type(value) is not bool:
        raise _Reject("bool")
    return value


def _t_count(value: object) -> int:
    if type(value) is not int or not 0 <= value <= TOPOLOGY_MAX_COUNT:
        raise _Reject("count")
    return value


def _t_asn_list(value: object, cap: int) -> list[int]:
    if not isinstance(value, list) or len(value) > cap:
        raise _Reject("asn_list")
    return [_t_asn(item) for item in value]


def _t_time(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 40 or not _TOPOLOGY_TIME.fullmatch(value):
        raise _Reject("time")
    return value


def _t_presence(value: object) -> int | None:
    """设施/IX 存在 → 只回数量；None 表示该字段缺失（partial）。"""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise _Reject("presence")
    return _t_count(value.get("count"))


def _t_irr(value: object) -> dict[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise _Reject("irr")
    # 先确认精确 str 再做集合成员判断：list/dict 等不可哈希值 → 拒绝，而非 TypeError。
    state = value.get("state")
    if not isinstance(state, str) or state not in {"matched", "not_listed", "unknown"}:
        raise _Reject("irr")
    sources = value.get("irr_sources")
    if not isinstance(sources, list) or len(sources) > len(TOPOLOGY_IRR_SOURCES):
        raise _Reject("irr_sources")
    if any(not isinstance(source, str) or source not in TOPOLOGY_IRR_SOURCES for source in sources):
        raise _Reject("irr_source_label")
    if len(set(sources)) != len(sources):
        raise _Reject("irr_source_duplicate")
    in_bgp, in_whois = value.get("in_bgp"), value.get("in_whois")
    if state == "matched":
        in_bgp, in_whois = _t_bool(in_bgp), _t_bool(in_whois)
    elif in_bgp is not None or in_whois is not None or sources:
        raise _Reject("irr_not_listed")
    other = value.get("other_sources", 0)
    if type(other) is not int or not 0 <= other <= 64:
        raise _Reject("irr_other")
    malformed_rows = value.get("malformed_rows", 0)
    if type(malformed_rows) is not int or not 0 <= malformed_rows <= 999:
        raise _Reject("irr_malformed")
    if state == "not_listed" and malformed_rows:
        raise _Reject("irr_false_absence")
    return {
        "state": state,
        "in_bgp": in_bgp,
        "in_whois": in_whois,
        "irr_sources": sorted(sources),
        "other_sources": other,
        "malformed_rows": malformed_rows,
        "observed_at": _t_time(value.get("observed_at")),
    }


def project_network_topology(payload: object, ip: object = None) -> dict[str, Any] | None:
    """把 ``bgp_topology`` 富化 payload 投影成有界、类型化的路由拓扑层；任何字段不合法 → None。

    调用方必须先经 ``provider_payload_if_hit`` 取 payload。只输出有界整数/布尔/枚举/精确前缀与
    规范时间，不带端点原值、POC、原始字符串或分数；不产生 origin_network / service_operator 结论。
    ``ip`` 给出时要求前缀覆盖它（前缀绑定），但不回显该 IP。
    """
    topo = payload.get("network_topology") if isinstance(payload, dict) else None
    if not isinstance(topo, dict):
        return None
    try:
        raw_prefix = topo.get("prefix")
        if not isinstance(raw_prefix, str) or len(raw_prefix) > 64 or "%" in raw_prefix:
            raise _Reject("prefix")
        try:
            network = ipaddress.ip_network(raw_prefix, strict=True)
        except ValueError as exc:
            raise _Reject("prefix") from exc
        if str(network) != raw_prefix or network.prefixlen < (8 if network.version == 4 else 16):
            raise _Reject("prefix")
        if ip is not None:
            if not isinstance(ip, str) or "%" in ip:
                raise _Reject("ip")
            try:
                address = ipaddress.ip_address(ip.strip())
            except ValueError as exc:
                raise _Reject("ip") from exc
            if address.version != network.version or address not in network:
                raise _Reject("prefix_binding")
        if topo.get("classification") != "observed_route" or topo.get("source") != "ripestat+peeringdb":
            raise _Reject("classification")
        completeness = topo.get("completeness")
        if not isinstance(completeness, str) or completeness not in {"complete", "partial"}:
            raise _Reject("completeness")
        origin_asns = _t_asn_list(topo.get("origin_asns"), TOPOLOGY_MAX_ORIGIN_ASNS)
        if not origin_asns or len(set(origin_asns)) != len(origin_asns):
            raise _Reject("origin_asns")
        multiple = _t_bool(topo.get("multiple_origins"))
        truncated = _t_bool(topo.get("origins_truncated"))
        if multiple != (len(origin_asns) > 1) or truncated != (len(origin_asns) > TOPOLOGY_MAX_ORIGINS):
            raise _Reject("origin_flags")
        raw_origins = topo.get("origins")
        if not isinstance(raw_origins, list) or len(raw_origins) > TOPOLOGY_MAX_ORIGINS:
            raise _Reject("origins")
        origins = []
        for row in raw_origins:
            if not isinstance(row, dict):
                raise _Reject("origin_row")
            asn = _t_asn(row.get("asn"))
            if asn not in origin_asns:
                raise _Reject("origin_unbound")
            transit = row.get("upstream_transit")
            if transit is not None and not isinstance(transit, dict):
                raise _Reject("transit")
            rpki = row.get("rpki")
            if rpki is not None and (not isinstance(rpki, str) or rpki not in TOPOLOGY_RPKI_STATES):
                raise _Reject("rpki")
            origins.append({
                "asn": asn,
                "observed_upstream": (_t_asn_list(transit.get("observed_upstream"), TOPOLOGY_MAX_UPSTREAM)
                                      if transit is not None else None),
                "upstream_truncated": _t_bool(transit.get("upstream_truncated")) if transit is not None else None,
                "uncertain_count": _t_count(transit.get("uncertain_count")) if transit is not None else None,
                "upstream_observed_at": _t_time(transit.get("observed_at")) if transit is not None else None,
                "rpki": rpki,
                "irr": _t_irr(row.get("irr")),
                "facility_count": _t_presence(row.get("facilities")),
                "exchange_count": _t_presence(row.get("exchanges")),
            })
        # 每个查询过的 origin 恰一行，顺序与 origin_asns 前缀一致（与富化器一致）。
        if [row["asn"] for row in origins] != origin_asns[:TOPOLOGY_MAX_ORIGINS]:
            raise _Reject("origin_rows")
        upstream_seen = {
            a for row in origins if row["observed_upstream"] is not None for a in row["observed_upstream"]
        }
        raw_adjacent = topo.get("adjacent_presence", [])
        if not isinstance(raw_adjacent, list) or len(raw_adjacent) > TOPOLOGY_MAX_ADJACENT:
            raise _Reject("adjacent")
        adjacent = []
        for row in raw_adjacent:
            if (not isinstance(row, dict) or row.get("relation") != "observed_adjacent_upstream"
                    or row.get("verification") != "observed_not_verified"):
                raise _Reject("adjacent_row")
            adjacent_asn = _t_asn(row.get("asn"))
            # 必须唯一地来自观测上游列表，且不是 origin 本身；不接受任意自报身份。
            if (adjacent_asn not in upstream_seen or adjacent_asn in origin_asns
                    or any(item["asn"] == adjacent_asn for item in adjacent)):
                raise _Reject("adjacent_unbound")
            adjacent.append({
                "asn": adjacent_asn,
                "relation": "observed_adjacent_upstream",
                "verification": "observed_not_verified",
                "facility_count": _t_presence(row.get("facilities")),
                "exchange_count": _t_presence(row.get("exchanges")),
            })
        missing = topo.get("missing", [])
        if not isinstance(missing, list) or len(missing) > 16:
            raise _Reject("missing")
        adjacent_omitted = _t_count(topo.get("adjacent_omitted", 0))
        observed_at = _t_time(topo.get("observed_at"))
        if completeness == "complete":
            # 自称 complete 但存在缺失/截断/空字段/未知时间/IRR 未知 → 自相矛盾，拒绝。
            if missing or truncated or observed_at is None or any(
                value is None for row in origins for value in row.values()
            ) or any(
                row["irr"]["state"] == "unknown" or row["irr"]["malformed_rows"] or row["irr"]["observed_at"] is None
                for row in origins
            ) or any(row["facility_count"] is None or row["exchange_count"] is None for row in adjacent):
                raise _Reject("impossible_complete")
            # 上游/相邻存在被省略：保守降为 partial。
            if adjacent_omitted or any(row["upstream_truncated"] for row in origins):
                completeness = "partial"
        return {
            "provenance": "bgp_topology",
            "classification": "observed_route",
            "prefix": raw_prefix,
            "origin_asns": origin_asns,
            "multiple_origins": multiple,
            "origins_truncated": truncated,
            "origins": origins,
            "adjacent_presence": adjacent,
            "adjacent_omitted": adjacent_omitted,
            "completeness": completeness,
            "missing_count": len(missing),
            "observed_at": observed_at,
            "caveat": TOPOLOGY_CAVEAT,
        }
    except _Reject:
        return None

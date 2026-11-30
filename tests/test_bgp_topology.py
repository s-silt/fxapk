"""bgp_topology：被动、有界、fail-closed 的路由拓扑富化。传输全部 mock，不发真实请求。"""

from __future__ import annotations

import ipaddress
import json

import pytest
import requests

from fxapk.core.enrichment import _run_enrichers_on_endpoint, mark_enrichment_unexecuted
from fxapk.core.models import Endpoint
from fxapk.enrichers import bgp_topology as bt
from fxapk.enrichers import _rate_limit
from fxapk.report.digest import build_digest

POLICY = {"requests": 100, "period_seconds": 1, "max_wait_seconds": 1}
#: RFC 5737 / RFC 3849 文档地址：唯一允许的字面 IP 测试替身。
_DOC_NETS = tuple(
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)
IP = "192.0.2.8"
OTHER_IP = "198.51.100.1"
PREFIX = "192.0.2.0/24"
LESS_SPECIFIC = str(ipaddress.ip_network(PREFIX).supernet(new_prefix=16))
OVERWIDE = str(ipaddress.ip_network(PREFIX).supernet(new_prefix=4))


def _override(monkeypatch, cls, attr, decide):
    """decide(addr) -> bool | None；None 回落到真实地址属性。"""
    original = getattr(cls, attr).fget

    def prop(self):
        value = decide(self)
        return original(self) if value is None else value

    monkeypatch.setattr(cls, attr, property(prop))


@pytest.fixture(autouse=True)
def _documentation_ips_are_global(monkeypatch):
    """HTTP 下层已全部 mock：文档地址在测试内视为 global；生产判据不变。"""
    def decide(addr):
        return True if any(addr.version == n.version and addr in n for n in _DOC_NETS) else None

    for cls in (ipaddress.IPv4Address, ipaddress.IPv6Address):
        _override(monkeypatch, cls, "is_global", decide)


def _simulate(monkeypatch, value, attr, flag):
    """让某个文档地址呈现指定属性（multicast / unspecified / 非 global）。"""
    target = ipaddress.ip_address(value)
    _override(monkeypatch, type(target), attr, lambda addr: flag if addr == target else None)


def _policy(monkeypatch, origins=bt.REQUIRED_ORIGINS, policy=POLICY):
    monkeypatch.setenv("FXAPK_HTTP_RATE_LIMITS", json.dumps({o: dict(policy) for o in origins}))
    monkeypatch.setattr(_rate_limit, "_controllers", {})


class _Resp:
    def __init__(self, payload, status=200):
        self.status_code = status
        self.headers = {}
        self.content = json.dumps(payload).encode()
        self._payload = payload

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(response=self)


def _netfac(asn, ids=(1, 2)):
    return {"data": [{"id": 900 + i, "local_asn": asn, "fac_id": i, "net_id": 20} for i in ids], "meta": {}}


def _netixlan(asn, ids=(7,)):
    return {"data": [{"id": 800 + i, "asn": asn, "ix_id": i, "net_id": 20} for i in ids], "meta": {}}


def _routes(asns=("AS15169",), prefix=PREFIX, neighbours=None, fail=(), irr_routes=None):
    neighbours = neighbours if neighbours is not None else [
        {"asn": 3356, "type": "left", "power": 9},
        {"asn": 174, "position": "left", "path_count": 3},
        {"asn": 6939, "type": "uncertain"},
        {"asn": 1299, "type": "right"},
    ]
    irr_routes = irr_routes if irr_routes is not None else [
        {"prefix": PREFIX, "origin": 15169, "in_bgp": True, "in_whois": True,
         "irr_sources": ["RADB", "ARIN"], "asn_name": "x"},
        {"prefix": LESS_SPECIFIC, "origin": 15169, "in_bgp": False, "in_whois": True, "irr_sources": ["LEVEL3"]},
        {"prefix": PREFIX, "origin": 64666, "in_bgp": False, "in_whois": True, "irr_sources": ["ALTDB"]},
    ]
    table = {
        bt.NETWORK_INFO_URL: {"status": "ok", "data": {"prefix": prefix, "asns": list(asns)},
                              "time": "2026-11-30T10:00:00"},
        bt.ROUTING_CONSISTENCY_URL: {"status": "ok", "data": {"routes": irr_routes,
                                                              "query_time": "2026-11-30T08:00:00"}},
        bt.ASN_NEIGHBOURS_URL: {"status": "ok", "data": {"neighbours": neighbours,
                                                         "query_endtime": "2026-11-30T09:00:00"}},
        bt.RPKI_URL: {"status": "ok", "data": {"status": "valid"}},
        bt.NETFAC_URL: lambda params: _netfac(int(params["local_asn"])),
        bt.NETIXLAN_URL: lambda params: _netixlan(int(params["asn"])),
    }
    return table, set(fail)


def _answer(table, url, params):
    value = table[url]
    return value(params) if callable(value) else value


class _Session:
    def __init__(self, table, fail=()):
        self.table, self.fail, self.calls = table, set(fail), []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        assert kwargs["allow_redirects"] is False
        if url in self.fail:
            return _Resp({}, status=429)
        return _Resp(_answer(self.table, url, kwargs["params"]))


def _ep(value=IP):
    return Endpoint(value=value, kind="ip")


def test_success_separates_observed_upstream_from_uncertain(monkeypatch):
    _policy(monkeypatch)
    session = _Session(_routes()[0])
    result = bt.BgpTopologyEnricher(session).enrich(_ep())
    topo = result.data["network_topology"]
    assert result.ok and topo["completeness"] == "complete", topo["missing"]
    assert topo["prefix"] == PREFIX and topo["origin_asns"] == [15169]
    row = topo["origins"][0]
    assert row["upstream_transit"]["observed_upstream"] == [174, 3356]
    assert row["upstream_transit"]["uncertain_count"] == 1
    assert row["rpki"] == "valid"
    assert row["facilities"]["count"] == 2 and row["exchanges"]["count"] == 1
    # IRR: exact prefix + observed origin only; less-specific and mismatched origin ignored.
    assert row["irr"]["state"] == "matched" and row["irr"]["irr_sources"] == ["ARIN", "RADB"]
    assert row["irr"]["in_bgp"] is True and row["irr"]["observed_at"] == "2026-11-30T08:00:00"
    # Adjacent presence bounded to MAX_ADJACENT_PRESENCE, labelled observed-not-verified.
    assert [a["asn"] for a in topo["adjacent_presence"]] == [174, 3356]
    assert all(a["verification"] == "observed_not_verified" for a in topo["adjacent_presence"])
    assert topo["adjacent_omitted"] == 0
    assert "service_operator" not in json.dumps(result.data)
    hosts = {url.split("/")[2] for url, _ in session.calls}
    assert hosts == {bt.RIPESTAT_ORIGIN.split("/")[2], bt.PEERINGDB_ORIGIN.split("/")[2]}
    assert all(IP != kw["params"].get("resource") or url == bt.NETWORK_INFO_URL for url, kw in session.calls)
    assert sum(url == bt.ROUTING_CONSISTENCY_URL for url, _ in session.calls) == 1
    assert len(session.calls) <= bt.MAX_REQUESTS == bt.BgpTopologyEnricher.request_budget


def test_request_budget_is_worst_case_upper_bound():
    assert bt.BgpTopologyEnricher.request_budget == 1 + 1 + bt.MAX_ORIGINS * 4 + bt.MAX_ADJACENT_PRESENCE * 2
    from fxapk.core.batch_enrich import budget_total, estimate_budget

    class _T:
        kind, value = "ip", IP

    lines = estimate_budget([_T()], [bt.BgpTopologyEnricher(_Session({}))], {})
    assert budget_total(lines) == bt.MAX_REQUESTS


def test_adjacent_presence_capped_and_omitted_counted(monkeypatch):
    _policy(monkeypatch)
    neighbours = [{"asn": a, "type": "left"} for a in (174, 1299, 3356, 6453)]
    session = _Session(_routes(neighbours=neighbours)[0])
    topo = bt.BgpTopologyEnricher(session).enrich(_ep()).data["network_topology"]
    assert len(topo["adjacent_presence"]) == bt.MAX_ADJACENT_PRESENCE
    assert topo["adjacent_omitted"] == 4 - bt.MAX_ADJACENT_PRESENCE
    asked = {kw["params"].get("asn") or kw["params"].get("local_asn")
             for url, kw in session.calls if url in (bt.NETFAC_URL, bt.NETIXLAN_URL)}
    assert asked == {"15169", "174", "1299"}


def test_peeringdb_valid_empty_vs_mismatched_vs_double_wrapped(monkeypatch):
    _policy(monkeypatch)
    table, _ = _routes(neighbours=[])
    table[bt.NETFAC_URL] = {"data": [], "meta": {}}
    table[bt.NETIXLAN_URL] = {"data": [{"asn": 3356, "ix_id": 7}]}
    topo = bt.BgpTopologyEnricher(_Session(table)).enrich(_ep()).data["network_topology"]
    row = topo["origins"][0]
    assert row["facilities"] == {"ids": [], "count": 0, "truncated": False, "state": "empty"}
    assert row["exchanges"] is None and "AS15169:exchanges:provider_response_error" in topo["missing"]
    table[bt.NETFAC_URL] = {"data": {"data": [{"local_asn": 15169, "fac_id": 1}]}}
    topo = bt.BgpTopologyEnricher(_Session(table)).enrich(_ep()).data["network_topology"]
    assert topo["origins"][0]["facilities"] is None and topo["completeness"] == "partial"


def test_irr_malformed_and_rpki_malformed_are_partial(monkeypatch):
    _policy(monkeypatch)
    table, _ = _routes(irr_routes=[{"prefix": PREFIX, "origin": 15169, "in_bgp": "yes",
                                    "in_whois": True, "irr_sources": ["RADB"]}])
    table[bt.RPKI_URL] = {"status": "ok", "data": {"status": "<script>" * 50}}
    topo = bt.BgpTopologyEnricher(_Session(table)).enrich(_ep()).data["network_topology"]
    row = topo["origins"][0]
    assert row["irr"]["state"] == "not_listed" and row["rpki"] is None
    assert topo["completeness"] == "partial" and "<script>" not in json.dumps(topo)
    table[bt.ROUTING_CONSISTENCY_URL] = {"status": "error", "data": {}}
    topo = bt.BgpTopologyEnricher(_Session(table)).enrich(_ep()).data["network_topology"]
    assert topo["origins"][0]["irr"] is None and "irr:provider_response_error" in topo["missing"]


def test_multiple_origins_bounded_and_partial(monkeypatch):
    _policy(monkeypatch)
    table, _ = _routes(asns=["AS15169", 3356, "174"])
    session = _Session(table, fail={bt.RPKI_URL})
    topo = bt.BgpTopologyEnricher(session).enrich(_ep()).data["network_topology"]
    assert topo["multiple_origins"] and topo["origins_truncated"]
    assert len(topo["origins"]) == bt.MAX_ORIGINS
    assert topo["completeness"] == "partial"
    assert "AS15169:rpki:http_429" in topo["missing"]
    assert len(session.calls) <= bt.MAX_REQUESTS


def test_unknown_route_is_no_record(monkeypatch):
    _policy(monkeypatch)
    table, _ = _routes(asns=[], prefix=None)
    result = bt.BgpTopologyEnricher(_Session(table)).enrich(_ep())
    assert result.data["_source_status"] == "no_record"


@pytest.mark.parametrize("prefix,asns,error", [
    (OTHER_IP.rsplit(".", 1)[0] + ".0/24", ["AS15169"], "provider_response_error"),  # prefix does not contain IP
    (OVERWIDE, ["AS15169"], "provider_response_error"),                    # aligned, contains IP, overly wide
    (PREFIX.replace("/24", "/4"), ["AS15169"], "parse_error"),             # host bits set: malformed prefix
    (PREFIX, ["AS0"], "provider_response_error"),                          # reserved origin
    (PREFIX, ["ASx"], "provider_response_error"),
])
def test_origin_and_prefix_binding_rejected(monkeypatch, prefix, asns, error):
    _policy(monkeypatch)
    table, _ = _routes(asns=asns, prefix=prefix)
    session = _Session(table)
    result = bt.BgpTopologyEnricher(session).enrich(_ep())
    assert not result.ok and result.data["_error_type"] == error
    assert len(session.calls) == 1


def test_policy_revoked_mid_run_stops_requests(monkeypatch):
    _policy(monkeypatch)
    table, _ = _routes()
    session = _Session(table)
    original = session.get

    def get(url, **kwargs):
        response = original(url, **kwargs)
        _policy(monkeypatch, origins=(bt.RIPESTAT_ORIGIN,))  # PeeringDB policy disappears
        return response

    session.get = get
    topo = bt.BgpTopologyEnricher(session).enrich(_ep()).data["network_topology"]
    assert all(not url.startswith(bt.PEERINGDB_ORIGIN) for url, _ in session.calls)
    assert topo["completeness"] == "partial"


@pytest.mark.parametrize("value,attr,flag,status", [
    ("not-an-ip", None, None, "failed"),
    ("192.0.2.10", "is_global", False, "skipped"),      # private / loopback: not global
    ("192.0.2.11", "is_multicast", True, "skipped"),
    ("2001:db8::11", "is_multicast", True, "skipped"),
    ("192.0.2.12", "is_unspecified", True, "skipped"),
    ("2001:db8::12", "is_unspecified", True, "skipped"),
])
def test_wrong_inputs_no_transport(monkeypatch, value, attr, flag, status):
    _policy(monkeypatch)
    if attr:
        _simulate(monkeypatch, value, attr, flag)
    session = _Session({})
    result = bt.BgpTopologyEnricher(session).enrich(_ep(value))
    assert result.data["_source_status"] == status and session.calls == []


@pytest.mark.parametrize("origins", [(), (bt.RIPESTAT_ORIGIN,), (bt.PEERINGDB_ORIGIN,)])
def test_fail_closed_without_full_policy(monkeypatch, origins):
    if origins:
        _policy(monkeypatch, origins)
    else:
        monkeypatch.delenv("FXAPK_HTTP_RATE_LIMITS", raising=False)
    session = _Session(_routes()[0])
    result = bt.BgpTopologyEnricher(session).enrich(_ep())
    assert result.data == {"_source_status": "disabled", "_error_type": "rate_policy_missing"}
    assert session.calls == []


def test_invalid_policy_is_sanitized_failure(monkeypatch):
    monkeypatch.setenv("FXAPK_HTTP_RATE_LIMITS", "{bad json secret-token")
    session = _Session(_routes()[0])
    result = bt.BgpTopologyEnricher(session).enrich(_ep())
    assert result.data["_error_type"] == "invalid_rate_configuration"
    assert "secret" not in json.dumps(result.data) and session.calls == []


def test_disabled_classification_via_pipeline(monkeypatch):
    monkeypatch.delenv("FXAPK_HTTP_RATE_LIMITS", raising=False)
    import threading
    ep, stats = _ep(), {}
    _run_enrichers_on_endpoint(ep, [bt.BgpTopologyEnricher(_Session({}))], stats, threading.Lock())
    assert ep.enrichment["source_status"]["bgp_topology"]["status"] == "disabled"
    assert "bgp_topology" not in ep.enrichment


def test_offline_performs_no_transport(monkeypatch):
    _policy(monkeypatch)
    session = _Session(_routes()[0])
    ep = _ep()
    mark_enrichment_unexecuted([ep], [bt.BgpTopologyEnricher(session)], status="skipped", reason="offline")
    assert session.calls == []


def test_capped_session_admission_and_local_quota(monkeypatch):
    _policy(monkeypatch, policy={"requests": 1, "period_seconds": 3600, "max_wait_seconds": 0.01})
    real = []
    table = _routes()[0]

    def fake_get(self, url, **kwargs):
        real.append(url)
        assert kwargs["allow_redirects"] is False
        return _Resp(_answer(table, url, kwargs["params"]))

    monkeypatch.setattr(bt._http, "_cap_body", lambda resp, _limit: resp)
    monkeypatch.setattr(requests.Session, "get", fake_get)
    topo = bt.BgpTopologyEnricher().enrich(_ep()).data["network_topology"]
    # network-info consumes the one ripestat unit/hour; peeringdb gets its own unit.
    assert real.count(bt.NETWORK_INFO_URL) == 1 and len(real) == 2
    assert topo["completeness"] == "partial"
    assert any(item.endswith("local_rate_limit") for item in topo["missing"])


def test_upstream_quota_429_on_network_info(monkeypatch):
    _policy(monkeypatch)
    session = _Session(_routes()[0], fail={bt.NETWORK_INFO_URL})
    result = bt.BgpTopologyEnricher(session).enrich(_ep())
    assert result.data["_error_type"] == "http_429" and len(session.calls) == 1


def _hit(payload):
    return {"bgp_topology": payload, "source_status": {"bgp_topology": {"status": "hit"}}}


def test_digest_projection_bounded_and_redacted(monkeypatch):
    _policy(monkeypatch)
    payload = bt.BgpTopologyEnricher(_Session(_routes()[0])).enrich(_ep()).data
    payload["network_topology"]["raw"] = "x" * 10000
    bad = json.loads(json.dumps(payload))
    bad["network_topology"]["prefix"] = "evil 13800138000"
    endpoints = [{"value": f"192.0.2.{i}", "kind": "ip", "enrichment": _hit(payload)} for i in range(30)]
    endpoints[0]["enrichment"] = _hit(bad)
    section = build_digest({"meta": {}, "leads": [], "endpoints": endpoints})["network_topology"]
    assert section["count"] == 30 and section["truncated"] and section["rejected"] == 1
    assert len(section["entries"]) == 20
    text = json.dumps(section)
    assert "192.0.2.1\"" not in text and "13800138000" not in text and "xxxx" not in text
    entry = section["entries"][0]
    assert entry["prefix"] == PREFIX and entry["origins"][0]["observed_upstream"] == [174, 3356]
    assert "service_operator" not in text


@pytest.mark.parametrize("mutate", [
    lambda t: t["origins"][0].__setitem__("rpki", "valid" + "A" * 500),
    lambda t: t["origins"][0]["facilities"].__setitem__("count", 10 ** 9),
    lambda t: t.__setitem__("observed_at", {"$gt": "2026"}),
    lambda t: t.__setitem__("observed_at", "yesterday <img src=x>"),
    lambda t: t["origins"][0]["irr"].__setitem__("irr_sources", ["EVIL-DB contact@x"]),
    lambda t: t["origins"][0].__setitem__("asn", 99999999999),
    lambda t: t.__setitem__("prefix", LESS_SPECIFIC + " "),
    lambda t: t["adjacent_presence"][0].__setitem__("verification", "verified"),
    lambda t: t.__setitem__("completeness", "closed"),
    lambda t: t.__setitem__("completeness", ["complete"]),
    lambda t: t.__setitem__("completeness", {"a": 1}),
    lambda t: t["origins"][0].__setitem__("rpki", ["valid"]),
    lambda t: t["origins"][0]["irr"].__setitem__("state", {"x": 1}),
    lambda t: t["origins"][0]["irr"].__setitem__("irr_sources", [["RIPE"]]),
    lambda t: t.__setitem__("missing", ["irr:provider_response_error"]),   # complete with missing
    lambda t: t.__setitem__("origins", []),                                  # complete without rows
    lambda t: t.__setitem__("origin_asns", [15169, 15169]),
    lambda t: t["origins"][0].__setitem__("facilities", None),               # complete with nil leg
    lambda t: t["adjacent_presence"][0].__setitem__("asn", 64500),           # not an observed upstream
    lambda t: t["adjacent_presence"][1].__setitem__("asn", t["adjacent_presence"][0]["asn"]),
])
def test_projection_rejects_hostile_fields(monkeypatch, mutate):
    from fxapk.attribution.models import project_network_topology

    _policy(monkeypatch)
    payload = bt.BgpTopologyEnricher(_Session(_routes()[0])).enrich(_ep()).data
    assert project_network_topology(payload, ip=IP) is not None
    mutate(payload["network_topology"])
    assert project_network_topology(payload, ip=IP) is None


@pytest.mark.parametrize("endpoint", [
    {"value": None, "kind": "ip"},
    {"kind": "ip"},
    {"value": "example.net", "kind": "domain"},
    {"value": IP, "kind": "domain"},
    {"value": IP},
    {"value": OTHER_IP, "kind": "ip"},
])
def test_digest_requires_typed_bound_ip_endpoint(monkeypatch, endpoint):
    _policy(monkeypatch)
    payload = bt.BgpTopologyEnricher(_Session(_routes()[0])).enrich(_ep()).data
    section = build_digest({"meta": {}, "leads": [], "endpoints": [dict(endpoint, enrichment=_hit(payload))]})
    topo = section["network_topology"]
    assert topo["rejected"] == 1 and topo["entries"] == []
    assert "null" not in json.dumps(topo["entries"])


def test_projection_complete_has_no_nil_and_omission_downgrades(monkeypatch):
    from fxapk.attribution.models import project_network_topology

    _policy(monkeypatch)
    payload = bt.BgpTopologyEnricher(_Session(_routes()[0])).enrich(_ep()).data
    projected = project_network_topology(payload, ip=IP)
    assert projected["completeness"] == "complete"
    assert all(v is not None for k, v in projected["origins"][0].items())
    payload["network_topology"]["adjacent_omitted"] = 3
    assert project_network_topology(payload, ip=IP)["completeness"] == "partial"


def test_attribution_topology_only_no_service_operator(monkeypatch):
    from fxapk.core.attribution import build_endpoint_attribution

    _policy(monkeypatch)
    payload = bt.BgpTopologyEnricher(_Session(_routes()[0])).enrich(_ep()).data
    att = build_endpoint_attribution("ip", IP, _hit(payload))
    assert att["ips"] == [] and att["network_topology"]["provenance"] == "bgp_topology"
    text = json.dumps(att["network_topology"])
    assert IP not in text and "service_operator" not in text and "origin_network" not in text
    # Prefix not covering the endpoint, or non-hit status → no projection.
    assert build_endpoint_attribution("ip", OTHER_IP, _hit(payload)) is None
    failed = {"bgp_topology": payload, "source_status": {"bgp_topology": {"status": "failed"}}}
    assert build_endpoint_attribution("ip", IP, failed) is None

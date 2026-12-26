"""DnsEnricher 单测：mock 掉网络层（requests / socket / _ipinfo.lookup_ips_batch），不发真实请求。

DoH 解析 A 记录（国内优先 DoH 链），异常回退 socket.gethostbyname_ex；
对解析出的 IP 列表**一次** lookup_ips_batch 批量拿托管(org/asn/country)。

覆盖：
- 基本属性 name / applies_to。
- DoH 成功：解析多 IP，批量富化托管 → data.ips / data.hosting 聚合。
- DoH 失败 → 回退 socket.gethostbyname_ex。
- 两者都失败 → ok=False。
- 空域名（不触网）。
- 缓存命中（不触网）。
- 离线/失败不缓存。
- 托管查询走 lookup_ips_batch 单次批量（非逐 IP）。
"""

from __future__ import annotations

import ipaddress
import json
import logging
import socket
from pathlib import Path

import pytest

import fxapk.enrichers.dns as dns_mod
from fxapk.core.models import Endpoint, EnrichmentResult
from fxapk.enrichers.dns import DnsEnricher
from tests.doc_addresses import is_documentation_address

_REAL_IP_IS_BLOCKED = dns_mod._ip_is_blocked


@pytest.fixture(autouse=True)
def _allow_doc_fixture_ips(monkeypatch: pytest.MonkeyPatch) -> None:
    """按 doc_addresses 约定放行 RFC 5737/3849 文档保留段夹具，其余地址仍走真实判据。"""
    def _patched(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        if is_documentation_address(str(addr)):
            return False
        return _REAL_IP_IS_BLOCKED(addr)

    monkeypatch.setattr(dns_mod, "_ip_is_blocked", _patched)


@pytest.fixture(autouse=True)
def _isolated_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cache_dir = tmp_path / ".apkscan_cache"
    cache_file = cache_dir / "dns.json"
    monkeypatch.setattr(dns_mod, "CACHE_DIR", cache_dir)
    monkeypatch.setattr(dns_mod, "CACHE_FILE", cache_file)
    return cache_file


class _FakeResponse:
    def __init__(
        self, json_data: object, raise_for_status_exc: Exception | None = None
    ) -> None:
        self._json = json_data
        self._raise_for_status_exc = raise_for_status_exc

    def raise_for_status(self) -> None:
        if self._raise_for_status_exc is not None:
            raise self._raise_for_status_exc

    def json(self) -> object:
        return self._json


class _FakeRequests:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []
        self.post_calls: list[tuple[str, dict]] = []
        self.response: _FakeResponse | None = None
        self.responses_by_type: dict[str, _FakeResponse | Exception] = {}
        # 键为 (提供方 URL, 记录类型)，优先于 responses_by_type。
        self.responses_by_provider: dict[tuple[str, str], _FakeResponse | Exception] = {}
        self.post_response: _FakeResponse | None = None
        self.raises: Exception | None = None

    def get(self, url: str, **kwargs: object) -> _FakeResponse:
        self.calls.append((url, dict(kwargs)))
        params = kwargs.get("params")
        qtype = params.get("type") if isinstance(params, dict) else None
        if isinstance(qtype, str) and (url, qtype) in self.responses_by_provider:
            item = self.responses_by_provider[(url, qtype)]
            if isinstance(item, Exception):
                raise item
            return item
        if isinstance(qtype, str) and qtype in self.responses_by_type:
            item = self.responses_by_type[qtype]
            if isinstance(item, Exception):
                raise item
            return item
        if self.raises is not None:
            raise self.raises
        assert self.response is not None, "测试未配置 response"
        return self.response

    def post(self, url: str, **kwargs: object) -> _FakeResponse:
        self.post_calls.append((url, dict(kwargs)))
        if self.raises is not None:
            raise self.raises
        assert self.post_response is not None, "测试未配置 post_response"
        return self.post_response


@pytest.fixture
def fake_requests(monkeypatch: pytest.MonkeyPatch) -> _FakeRequests:
    fake = _FakeRequests()
    monkeypatch.setattr(dns_mod, "requests", fake)
    return fake


class _FakeBatchLookup:
    """_ipinfo.lookup_ips_batch 的查表打桩（不触网）。

    - ``table[ip] = info`` 由测试填充；调用时仅对 table 里有的 IP 返回（与真实批量跳过
      查不到的 IP 行为一致）。
    - ``calls`` 记录每次调用传入的 ips 列表，供"单次批量"断言（len(calls)==1）。
    """

    def __init__(self) -> None:
        self.table: dict[str, dict] = {}
        self.calls: list[list[str]] = []

    def __call__(self, ips: list[str], **kwargs: object) -> dict[str, dict]:
        self.calls.append(list(ips))
        return {ip: self.table[ip] for ip in ips if ip in self.table}


@pytest.fixture
def fake_lookup(monkeypatch: pytest.MonkeyPatch) -> _FakeBatchLookup:
    """把 _ipinfo.lookup_ips_batch 打桩为查表对象（不触网）。"""
    fake = _FakeBatchLookup()
    monkeypatch.setattr(dns_mod, "lookup_ips_batch", fake)
    return fake


def _ep(value: str = "pay.fraud-gw.com") -> Endpoint:
    return Endpoint(value=value, kind="domain")


def _doh_payload(ips: list[str]) -> dict[str, object]:
    """dns.google /resolve A 记录响应：Status=0，Answer 含 type=1（A）记录。"""
    answers = [{"name": "x.", "type": 1, "TTL": 300, "data": ip} for ip in ips]
    # 掺一条 CNAME（type=5）：不进 A 记录，但会被 _extract_cnames 捞进 data["cname"]。
    answers.insert(0, {"name": "x.", "type": 5, "TTL": 300, "data": "cdn.x."})
    return {"Status": 0, "Answer": answers}


# --- 基本属性 -------------------------------------------------------------


def test_name_and_applies_to() -> None:
    enr = DnsEnricher()
    assert enr.name == "dns"
    assert enr.applies_to == ["domain"]


# --- DoH 成功，多 IP 托管聚合 ----------------------------------------------


def test_doh_success_aggregates_hosting(
    fake_requests: _FakeRequests, fake_lookup: _FakeBatchLookup
) -> None:
    fake_requests.response = _FakeResponse(_doh_payload(["1.1.1.1", "198.51.100.21"]))
    fake_lookup.table["1.1.1.1"] = {
        "isp": "ISP A", "org": "Org A", "asn": "AS111", "country": "US"
    }
    fake_lookup.table["198.51.100.21"] = {
        "isp": "ISP B", "org": "Org B", "asn": "AS222", "country": "CN"
    }

    result = DnsEnricher().enrich(_ep())

    assert isinstance(result, EnrichmentResult)
    assert result.provider == "dns"
    assert result.ok is True
    assert result.error is None
    assert result.data["ips"] == ["1.1.1.1", "198.51.100.21"]

    hosting = {h["ip"]: h for h in result.data["hosting"]}
    assert hosting["1.1.1.1"]["org"] == "Org A"
    assert hosting["1.1.1.1"]["asn"] == "AS111"
    assert hosting["1.1.1.1"]["country"] == "US"
    assert hosting["198.51.100.21"]["org"] == "Org B"

    # DoH 走 HTTPS dns.google。
    assert len(fake_requests.calls) == 2
    url, kwargs = fake_requests.calls[0]
    assert url.startswith("https" + "://")
    assert kwargs["params"]["name"] == "pay.fraud-gw.com"
    assert kwargs["params"]["type"] == "A"
    assert fake_requests.calls[1][1]["params"]["type"] == "AAAA"


def test_doh_fake_ip_is_quarantined_and_resolver_is_recorded(
    fake_requests: _FakeRequests, fake_lookup: _FakeBatchLookup
) -> None:
    """198.18/15 常由代理 Fake-IP 返回，不得进入真实 IP/托管查询。"""
    fake_requests.response = _FakeResponse(_doh_payload(["198.18.0.7", "198.51.100.21"]))
    fake_lookup.table["198.51.100.21"] = {
        "isp": "ISP B", "org": "Org B", "asn": "AS222", "country": "CN"
    }

    result = DnsEnricher().enrich(_ep("fake-ip.example.test"))

    assert result.ok is True
    assert result.data["ips"] == ["198.51.100.21"]
    assert result.data["rejected_answers"] == [
        {"value": "198.18.0.7", "reason": "benchmark_or_proxy_fake_ip"}
    ]
    assert result.data["resolution"]["resolver"].startswith("https://")
    assert isinstance(result.data["resolution"]["queried_at"], (int, float))
    assert result.data["resolution"]["independent_views"] == 1
    assert fake_lookup.calls == [["198.51.100.21"]]


def test_only_fake_ip_is_retained_as_negative_evidence_without_hosting_lookup(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """只有 Fake-IP 时仍是一次有效观测，但不得造公网 IP、托管归属或缓存阴性结果。"""
    fake_requests.response = _FakeResponse(_doh_payload(["198.18.0.7"]))

    def fake_gethostbyname_ex(name: str) -> tuple[str, list, list[str]]:
        pytest.fail("DoH 200 rejected Fake-IP must not fall back to system UDP/53")

    monkeypatch.setattr(dns_mod.socket, "gethostbyname_ex", fake_gethostbyname_ex)

    result = DnsEnricher().enrich(_ep("fake-only.example.test"))

    assert result.ok is True
    assert result.data["ips"] == []
    assert result.data["hosting"] == []
    assert result.data["resolution_status"] == "no_usable_public_a"
    assert result.data["rejected_answers"] == [
        {"value": "198.18.0.7", "reason": "benchmark_or_proxy_fake_ip"},
    ]
    assert fake_lookup.calls == []


def test_doh_failure_falls_back_to_socket(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_requests.raises = TimeoutError("dns.google timed out")
    fake_lookup.table["9.9.9.9"] = {
        "isp": "Q", "org": "Quad9", "asn": "AS999", "country": "US"
    }

    def fake_gethostbyname_ex(name: str) -> tuple[str, list, list[str]]:
        assert name == "pay.fraud-gw.com"
        return ("pay.fraud-gw.com", [], ["9.9.9.9"])

    monkeypatch.setattr(
        dns_mod.socket, "gethostbyname_ex", fake_gethostbyname_ex
    )

    result = DnsEnricher().enrich(_ep())
    assert result.ok is True
    assert result.data["ips"] == ["9.9.9.9"]
    assert result.data["hosting"][0]["org"] == "Quad9"


def test_both_doh_and_socket_fail_returns_not_ok(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_requests.raises = TimeoutError("doh down")

    def boom(name: str) -> tuple[str, list, list[str]]:
        raise socket.gaierror("name resolution failed")

    monkeypatch.setattr(dns_mod.socket, "gethostbyname_ex", boom)

    result = DnsEnricher().enrich(_ep())
    assert result.ok is False
    assert result.error


def test_doh_no_answer_returns_not_ok(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DoH 返回 HTTP 200 Status=3（NXDOMAIN）/ 无 A 记录 → 不回退系统 UDP/53，ok=False 且 no_record。"""
    fake_requests.response = _FakeResponse({"Status": 3, "Answer": []})

    def boom(name: str) -> tuple[str, list, list[str]]:
        pytest.fail("DoH 200 empty answer must not fall back to system UDP/53")

    monkeypatch.setattr(dns_mod.socket, "gethostbyname_ex", boom)

    result = DnsEnricher().enrich(_ep())
    assert result.ok is False
    assert result.error == "no_record"


# --- 空域名（不触网）------------------------------------------------------


def test_empty_domain_short_circuits(
    fake_requests: _FakeRequests, fake_lookup: _FakeBatchLookup
) -> None:
    result = DnsEnricher().enrich(Endpoint(value="   ", kind="domain"))
    assert result.ok is False
    assert result.error
    assert fake_requests.calls == []


# --- 缓存 -----------------------------------------------------------------


def test_dns_result_written_to_cache(
    fake_requests: _FakeRequests, fake_lookup: _FakeBatchLookup, _isolated_cache: Path
) -> None:
    fake_requests.response = _FakeResponse(_doh_payload(["198.51.100.27"]))
    fake_lookup.table["198.51.100.27"] = {
        "isp": "I", "org": "O", "asn": "AS333", "country": "JP"
    }
    DnsEnricher().enrich(_ep("cache-me.example.com"))

    assert _isolated_cache.is_file()
    cache = json.loads(_isolated_cache.read_text(encoding="utf-8"))
    assert "cache-me.example.com" in cache
    assert cache["cache-me.example.com"]["ips"] == ["198.51.100.27"]


def test_dns_cache_hit_skips_network(
    fake_requests: _FakeRequests, fake_lookup: _FakeBatchLookup
) -> None:
    fake_requests.response = _FakeResponse(_doh_payload(["198.51.100.29"]))
    fake_lookup.table["198.51.100.29"] = {
        "isp": "I", "org": "O", "asn": "AS444", "country": "DE"
    }
    enr = DnsEnricher()

    first = enr.enrich(_ep("repeat.com"))
    assert first.ok is True
    assert len(fake_requests.calls) == 2

    fake_requests.response = _FakeResponse(_doh_payload(["198.51.100.47"]))
    second = enr.enrich(_ep("repeat.com"))
    assert second.ok is True
    assert second.data["ips"] == ["198.51.100.29"]  # 仍是首查结果
    assert len(fake_requests.calls) == 2


def test_failed_query_not_cached(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
    _isolated_cache: Path,
) -> None:
    fake_requests.raises = TimeoutError("doh down")

    def boom(name: str) -> tuple[str, list, list[str]]:
        raise socket.gaierror("fail")

    monkeypatch.setattr(dns_mod.socket, "gethostbyname_ex", boom)
    DnsEnricher().enrich(_ep("fail.com"))
    assert not _isolated_cache.exists()


# --- 缓存 TTL：过期触发重查 -----------------------------------------------


def test_cache_entry_carries_cached_at(
    fake_requests: _FakeRequests, fake_lookup: _FakeBatchLookup, _isolated_cache: Path
) -> None:
    """成功缓存条目带 _cached_at 时间戳，供 TTL 过期判断。"""
    fake_requests.response = _FakeResponse(_doh_payload(["198.51.100.50"]))
    fake_lookup.table["198.51.100.50"] = {"isp": "I", "org": "O", "asn": "AS6", "country": "US"}
    DnsEnricher().enrich(_ep("stamp.com"))

    cache = json.loads(_isolated_cache.read_text(encoding="utf-8"))
    assert isinstance(cache["stamp.com"].get("_cached_at"), (int, float))


def test_expired_cache_triggers_requery(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """缓存 _cached_at 超过 TTL → 重新查询（拿到新结果），而非返回陈旧缓存。"""
    fake_requests.response = _FakeResponse(_doh_payload(["198.51.100.52"]))
    fake_lookup.table["198.51.100.52"] = {"isp": "I", "org": "O", "asn": "AS7", "country": "US"}
    fake_lookup.table["8.8.8.8"] = {"isp": "I2", "org": "O2", "asn": "AS8", "country": "DE"}
    enr = DnsEnricher()

    # 冻结时刻 t0 写入缓存。
    now = {"t": 1_000.0}
    monkeypatch.setattr(dns_mod.time, "time", lambda: now["t"])

    first = enr.enrich(_ep("ttl.com"))
    assert first.ok is True
    assert first.data["ips"] == ["198.51.100.52"]

    # 时钟推进超过 TTL → 应重查（返回新 IP）。
    now["t"] = 1_000.0 + dns_mod.CACHE_TTL_SECONDS + 1
    fake_requests.response = _FakeResponse(_doh_payload(["8.8.8.8"]))
    second = enr.enrich(_ep("ttl.com"))
    assert second.ok is True
    assert second.data["ips"] == ["8.8.8.8"]  # 拿到重查后的新结果
    assert len(fake_requests.calls) == 4


def test_fresh_cache_within_ttl_skips_network(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TTL 内的缓存仍命中，不触网。"""
    fake_requests.response = _FakeResponse(_doh_payload(["9.9.9.9"]))
    fake_lookup.table["9.9.9.9"] = {"isp": "I", "org": "O", "asn": "AS9", "country": "US"}
    enr = DnsEnricher()

    now = {"t": 2_000.0}
    monkeypatch.setattr(dns_mod.time, "time", lambda: now["t"])

    enr.enrich(_ep("fresh.com"))
    assert len(fake_requests.calls) == 2

    now["t"] = 2_000.0 + dns_mod.CACHE_TTL_SECONDS - 1  # 仍在 TTL 内
    second = enr.enrich(_ep("fresh.com"))
    assert second.ok is True
    assert len(fake_requests.calls) == 2  # 未重查


# --- 限速/托管失败：不固化空 hosting -------------------------------------


def test_hosting_ratelimit_marks_incomplete_and_not_cached(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
    _isolated_cache: Path,
) -> None:
    """托管批量查询因 429/限速抛错 → hosting 空但标 hosting_incomplete，且不写缓存（不冻结管辖判定）。"""
    fake_requests.response = _FakeResponse(_doh_payload(["1.2.3.4"]))

    def boom_batch(ips: list[str], **kwargs: object) -> dict:
        raise RuntimeError("429 Too Many Requests")

    monkeypatch.setattr(dns_mod, "lookup_ips_batch", boom_batch)

    result = DnsEnricher().enrich(_ep("rl.com"))
    assert result.ok is True
    assert result.data["ips"] == ["1.2.3.4"]  # IP 列表仍在（有价值线索）
    assert result.data["hosting"] == []
    assert result.data.get("hosting_incomplete") is True
    # 不固化：hosting 缺失的结果不写缓存，下次可重查补全归属。
    assert not _isolated_cache.exists()


def test_hosting_success_not_marked_incomplete(
    fake_requests: _FakeRequests, fake_lookup: _FakeBatchLookup, _isolated_cache: Path
) -> None:
    """托管查询成功 → 不标 incomplete，正常写缓存。"""
    fake_requests.response = _FakeResponse(_doh_payload(["1.1.1.1"]))
    fake_lookup.table["1.1.1.1"] = {"isp": "I", "org": "O", "asn": "AS1", "country": "US"}
    result = DnsEnricher().enrich(_ep("ok.com"))
    assert result.ok is True
    assert result.data.get("hosting_incomplete") is not True
    assert _isolated_cache.is_file()


# --- 托管查询走单次批量（非逐 IP）-----------------------------------------


def test_hosting_uses_single_batch_call(
    fake_requests: _FakeRequests, fake_lookup: _FakeBatchLookup
) -> None:
    """多 IP 时托管查询只调一次 lookup_ips_batch（限速/去重集中到 _ipinfo 批量端点）。"""
    fake_requests.response = _FakeResponse(
        _doh_payload(["1.1.1.1", "198.51.100.21", "198.51.100.27"])
    )
    for ip in ("1.1.1.1", "198.51.100.21", "198.51.100.27"):
        fake_lookup.table[ip] = {
            "isp": f"I-{ip}", "org": f"O-{ip}", "asn": f"AS-{ip}", "country": "CN"
        }

    result = DnsEnricher().enrich(_ep("multi.com"))

    assert result.ok is True
    # 关键：只一次批量调用，且传入全部解析出的 IP（而非逐 IP）。
    assert len(fake_lookup.calls) == 1
    assert fake_lookup.calls[0] == ["1.1.1.1", "198.51.100.21", "198.51.100.27"]
    # data 结构不变：hosting 仍逐 IP 一项。
    assert [h["ip"] for h in result.data["hosting"]] == [
        "1.1.1.1", "198.51.100.21", "198.51.100.27"
    ]


def test_hosting_batch_partial_miss_keeps_ips(
    fake_requests: _FakeRequests, fake_lookup: _FakeBatchLookup
) -> None:
    """批量结果缺某 IP（查不到/被跳过）时，IP 列表保留，hosting 仅含查到的项。"""
    fake_requests.response = _FakeResponse(_doh_payload(["1.1.1.1", "198.51.100.21"]))
    fake_lookup.table["1.1.1.1"] = {
        "isp": "I", "org": "O", "asn": "AS1", "country": "US"
    }
    # 198.51.100.21 不在 table → 批量返回里缺它。

    result = DnsEnricher().enrich(_ep("partial.com"))

    assert result.ok is True
    assert result.data["ips"] == ["1.1.1.1", "198.51.100.21"]  # IP 列表完整
    hosting_ips = [h["ip"] for h in result.data["hosting"]]
    assert hosting_ips == ["1.1.1.1"]  # 仅查到的入 hosting


# --- CNAME 链捕获（被动接线，喂 forensic 的 CDN 边缘判定）--------------------


def test_extract_cnames_from_doh_answer() -> None:
    """_extract_cnames 抽 type=5 记录的 data（去 DNS 末点），忽略 A 记录；无 CNAME → 空。"""
    payload = {
        "Status": 0,
        "Answer": [
            {"name": "api.evil.com.", "type": 5, "data": "api.evil.com.w.kunlungr.com."},
            {"name": "x.kunlungr.com.", "type": 1, "data": "1.2.3.4"},
        ],
    }
    assert dns_mod._extract_cnames(payload) == ["api.evil.com.w.kunlungr.com"]
    assert dns_mod._extract_cnames({"Answer": [{"type": 1, "data": "1.2.3.4"}]}) == []


def test_enrich_populates_cname_from_doh(
    fake_requests: _FakeRequests, fake_lookup: _FakeBatchLookup
) -> None:
    """★ 接线（此前是死代码）：DoH 响应里的 CNAME 落进 data["cname"]，CDN 边缘判定才拿得到。"""
    fake_requests.response = _FakeResponse(_doh_payload(["1.1.1.1"]))
    fake_lookup.table["1.1.1.1"] = {"isp": "I", "org": "O", "asn": "AS1", "country": "CN"}

    result = DnsEnricher().enrich(_ep())

    assert result.ok is True
    assert result.data["cname"] == ["cdn.x"]  # _doh_payload 掺的 CNAME "cdn.x." 被捞进来
    # 端到端：这样的 dns dict 现在真能触发 forensic 的 CNAME CDN 判定（曾因永无 cname 而是死代码）。
    from fxapk.core import forensic

    assert forensic._cname_cdn_marker({"cname": ["x.w.kunlungr.com"]}) is not None


def test_enrich_populates_cname_from_socket_aliases(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """socket 回退时 gethostbyname_ex 的 aliases（CNAME）也落进 data["cname"]（纯本地，被动）。"""
    fake_requests.raises = TimeoutError("doh down")
    fake_lookup.table["9.9.9.9"] = {"isp": "Q", "org": "Quad9", "asn": "AS999", "country": "US"}

    def fake_gethostbyname_ex(name: str) -> tuple[str, list, list[str]]:
        return (name, ["edge.alicdn.com"], ["9.9.9.9"])

    monkeypatch.setattr(dns_mod.socket, "gethostbyname_ex", fake_gethostbyname_ex)

    result = DnsEnricher().enrich(_ep())
    assert result.ok is True
    assert result.data["ips"] == ["9.9.9.9"]
    assert result.data["cname"] == ["edge.alicdn.com"]


def test_enrich_captures_canonical_name_from_socket(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """★ 回归（codex review P2）：socket 回退时 CDN 落点常在规范名（gethostbyname_ex 第一元素），
    aliases 可能为空——必须把与查询域不同的规范名也补进 data["cname"]，否则边缘判定漏它。"""
    fake_requests.raises = TimeoutError("doh down")
    fake_lookup.table["9.9.9.9"] = {"isp": "Q", "org": "Q9", "asn": "AS9", "country": "US"}

    def fake_gethostbyname_ex(name: str) -> tuple[str, list, list[str]]:
        # 规范名=CDN 落点，aliases 为空（真实系统解析器的常见形态）。
        return ("pay.fraud-gw.com.w.kunlungr.com", [], ["9.9.9.9"])

    monkeypatch.setattr(dns_mod.socket, "gethostbyname_ex", fake_gethostbyname_ex)

    result = DnsEnricher().enrich(_ep())
    assert result.ok is True
    assert result.data["cname"] == ["pay.fraud-gw.com.w.kunlungr.com"]
    from fxapk.core import forensic

    assert forensic._cname_cdn_marker({"cname": result.data["cname"]}) is not None


# --- 稳定错误码与公开边界 ------------------------------------------------------
#
# 这一组锁的是：DoH / 系统解析器的异常**不进公开面**，只留稳定分类码；
# 排障线索走 safe_exception_diagnostic（有类型与帧位置、无消息）。
# canary 同时含凭据、目标域名、案件路径与响应标记，任一出现即视为泄露。

def test_doh_failure_socket_success_remains_ok(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_requests.raises = TimeoutError(
        "https://user:SECRET@canary.example.test/query?token=TOKEN "
        "/cases/CASE-CANARY"
    )
    fake_lookup.table["9.9.9.9"] = {
        "isp": "Q",
        "org": "Quad9",
        "asn": "AS999",
        "country": "US",
    }

    # 期望值取自被测端点自身，不在新增行里重复硬编码域名字面量。
    expected_domain = _ep().value

    def fake_gethostbyname_ex(name: str) -> tuple[str, list, list[str]]:
        assert name == expected_domain
        return (name, [], ["9.9.9.9"])

    monkeypatch.setattr(
        dns_mod.socket,
        "gethostbyname_ex",
        fake_gethostbyname_ex,
    )

    result = DnsEnricher().enrich(_ep())

    assert result.ok is True
    assert result.error is None
    assert result.data["ips"] == ["9.9.9.9"]


def test_doh_failure_socket_success_records_system_resolution(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_requests.raises = RuntimeError(
        "https://user:SECRET@canary.example.test/query?token=TOKEN "
        "/cases/CASE-CANARY"
    )
    fake_lookup.table["8.8.8.8"] = {
        "isp": "Google",
        "org": "Google",
        "asn": "AS15169",
        "country": "US",
    }

    def fake_gethostbyname_ex(name: str) -> tuple[str, list, list[str]]:
        return (name, ["edge.example.test"], ["8.8.8.8"])

    monkeypatch.setattr(
        dns_mod.socket,
        "gethostbyname_ex",
        fake_gethostbyname_ex,
    )

    result = DnsEnricher().enrich(_ep("fallback.example.test"))

    assert result.ok is True
    assert result.data["resolution"]["method"] == "system"
    assert result.data["resolution"]["resolver"] == "system:gethostbyname_ex"
    assert result.data["resolution"]["independent_views"] == 1
    assert result.data["resolution"]["cross_validated"] is False


def test_both_doh_and_socket_fail_returns_dns_resolution_failed(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_requests.raises = TimeoutError(
        "https://user:SECRET@canary.example.test/query?token=TOKEN "
        "/cases/CASE-CANARY"
    )

    def boom(name: str) -> tuple[str, list, list[str]]:
        raise socket.gaierror(
            "https://user:SECRET@canary.example.test/query?token=TOKEN "
            "/cases/CASE-CANARY"
        )

    monkeypatch.setattr(dns_mod.socket, "gethostbyname_ex", boom)

    result = DnsEnricher().enrich(_ep())

    assert result.ok is False
    assert result.error == "dns_resolution_failed"
    assert fake_lookup.calls == []


def test_dns_double_failure_exposes_no_exception_content(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    canary = (
        "https://user:SECRET@canary.example.test/query?token=TOKEN "
        "/cases/CASE-CANARY response=RESPONSE-CANARY"
    )
    fake_requests.raises = TimeoutError(canary)

    def boom(name: str) -> tuple[str, list, list[str]]:
        raise socket.gaierror(canary)

    monkeypatch.setattr(dns_mod.socket, "gethostbyname_ex", boom)
    caplog.set_level(logging.DEBUG, logger=dns_mod.__name__)

    result = DnsEnricher().enrich(_ep("double-failure.example.test"))

    assert result.ok is False
    assert result.error == "dns_resolution_failed"

    public_and_logs = f"{result.error}\n{caplog.text}"
    for secret in (
        "user:SECRET",
        "canary.example.test",
        "token=TOKEN",
        "/cases/CASE-CANARY",
        "RESPONSE-CANARY",
    ):
        assert secret not in public_and_logs


def test_doh_no_answer_socket_failure_is_not_reported_as_no_record(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DoH 返回 HTTP 异常并回退系统解析器失败时，必须报 dns_resolution_failed 而非 no_record。"""
    fake_requests.response = _FakeResponse(
        {"Status": 2},
        raise_for_status_exc=RuntimeError(
            "https://user:SECRET@canary.example.test/query?token=TOKEN"
        ),
    )

    def boom(name: str) -> tuple[str, list, list[str]]:
        raise socket.gaierror(
            "https://user:SECRET@canary.example.test/query?token=TOKEN "
            "/cases/CASE-CANARY"
        )

    monkeypatch.setattr(dns_mod.socket, "gethostbyname_ex", boom)

    result = DnsEnricher().enrich(_ep("no-answer.example.test"))

    assert result.ok is False
    assert result.error == "dns_resolution_failed"
    assert result.error != "no_record"
    assert fake_lookup.calls == []


@pytest.mark.parametrize("payload", [{"Status": 0, "Answer": []}, {"Status": 3, "Answer": []}])
def test_doh_200_empty_answer_never_queries_system_udp53(
    payload: dict[str, object],
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DoH HTTP 200 空记录（NOERROR/NXDOMAIN）严禁回退 socket.gethostbyname_ex。"""
    fake_requests.response = _FakeResponse(payload)
    socket_calls: list[str] = []

    def _forbid_socket(name: str) -> tuple[str, list, list[str]]:
        socket_calls.append(name)
        raise AssertionError("unexpected system UDP/53 lookup")

    monkeypatch.setattr(dns_mod.socket, "gethostbyname_ex", _forbid_socket)

    result = DnsEnricher().enrich(_ep("empty-doh.example.test"))

    assert socket_calls == []
    assert result.ok is False
    assert result.error == "no_record"
    assert fake_lookup.calls == []


def test_doh_blocks_metadata_and_private_ips_from_hosting_lookup(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """云元数据、私网与文档保留段 IP 经真实 _ip_is_blocked 隔离进 rejected_answers，零外发。"""
    monkeypatch.setattr(dns_mod, "_ip_is_blocked", _REAL_IP_IS_BLOCKED)
    fake_requests.response = _FakeResponse(
        _doh_payload(["169.254.169.254", "10.0.0.1", "198.51.100.21"])
    )

    def _forbid_socket(name: str) -> tuple[str, list, list[str]]:
        pytest.fail("DoH 200 blocked answers must not fall back to system UDP/53")

    monkeypatch.setattr(dns_mod.socket, "gethostbyname_ex", _forbid_socket)

    result = DnsEnricher().enrich(_ep("metadata-a.example.test"))

    assert result.ok is True
    assert result.data["ips"] == []
    assert result.data["hosting"] == []
    assert result.data["resolution_status"] == "no_usable_public_a"
    assert result.data["rejected_answers"] == [
        {"value": "169.254.169.254", "reason": "non_public_or_blocked_ip"},
        {"value": "10.0.0.1", "reason": "non_public_or_blocked_ip"},
        {"value": "198.51.100.21", "reason": "non_public_or_blocked_ip"},
    ]
    assert fake_lookup.calls == []


def test_hosting_failure_log_does_not_include_raw_exception(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    canary = (
        "https://user:SECRET@canary.example.test/query?token=TOKEN "
        "/cases/CASE-CANARY response=RESPONSE-CANARY"
    )
    fake_requests.response = _FakeResponse(_doh_payload(["1.2.3.4"]))

    def boom_batch(ips: list[str], **kwargs: object) -> dict:
        raise RuntimeError(canary)

    monkeypatch.setattr(dns_mod, "lookup_ips_batch", boom_batch)
    caplog.set_level(logging.DEBUG, logger=dns_mod.__name__)

    result = DnsEnricher().enrich(_ep("hosting-failure.example.test"))

    assert result.ok is True
    assert result.data["hosting"] == []
    assert result.data["hosting_incomplete"] is True
    assert "RuntimeError" in caplog.text

    for secret in (
        "user:SECRET",
        "canary.example.test",
        "token=TOKEN",
        "/cases/CASE-CANARY",
        "RESPONSE-CANARY",
    ):
        assert secret not in caplog.text


def test_doh_servfail_rcode_is_failed_and_never_falls_back_to_udp53(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """DoH 返回异常 rcode/非法 Status/缺失 Status 时均不得误记 no_record 或泄露原文。"""
    from fxapk.core.enrichment import _source_status_from_payload

    fake_requests.response = _FakeResponse({"Status": 2, "Answer": []})

    def _forbid_socket(name: str) -> tuple[str, list, list[str]]:
        pytest.fail("DoH 200 SERVFAIL must not fall back to system UDP/53")

    monkeypatch.setattr(dns_mod.socket, "gethostbyname_ex", _forbid_socket)

    result = DnsEnricher().enrich(_ep("servfail.example.test"))

    assert result.ok is False
    assert result.error == "doh_rcode_2"
    assert _source_status_from_payload(dict(result.data)) == ("failed", "doh_rcode_2")
    assert fake_lookup.calls == []

    # 非法/超范围 Status（含 404 或敏感文本）统一映射为 doh_rcode_invalid 且绝不原文回显。
    caplog.set_level(logging.DEBUG, logger=dns_mod.__name__)
    for bad_status in (404, "SECRET-TOKEN-LEAK"):
        fake_requests.response = _FakeResponse({"Status": bad_status, "Answer": []})
        bad_res = DnsEnricher().enrich(_ep("bad-rcode.example.test"))
        assert bad_res.ok is False
        assert bad_res.error == "doh_rcode_invalid"
        assert _source_status_from_payload(dict(bad_res.data)) == ("failed", "doh_rcode_invalid")
    assert "SECRET-TOKEN-LEAK" not in caplog.text

    # 缺失 Status 字段按 _DohRcodeError(None) 处理：不默认按 Status=0 记 no_record，且严禁回退明文 UDP/53。
    fake_requests.response = _FakeResponse({"Answer": []})
    missing_res = DnsEnricher().enrich(_ep("missing-status.example.test"))
    assert missing_res.ok is False
    assert missing_res.error == "doh_rcode_invalid"
    assert _source_status_from_payload(dict(missing_res.data)) == ("failed", "doh_rcode_invalid")


def test_doh_merges_a_and_aaaa_and_supports_ipv6_only_and_quarantines_blocked_v6(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DoH 须同时拉取 A + AAAA，支持纯 IPv6 域名，并拦截链路本地/内嵌私网 IPv6。"""
    fake_requests.responses_by_type["A"] = _FakeResponse({
        "Status": 0,
        "Answer": [{"name": "dual.example.test.", "type": 1, "TTL": 300, "data": "198.51.100.21"}],
    })
    fake_requests.responses_by_type["AAAA"] = _FakeResponse({
        "Status": 0,
        "Answer": [
            {"name": "dual.example.test.", "type": 28, "TTL": 300, "data": "2001:DB8::42"},
            {"name": "dual.example.test.", "type": 28, "TTL": 300, "data": "fe80::1"},
            {"name": "dual.example.test.", "type": 28, "TTL": 300, "data": "::ffff:169.254.169.254"},
        ],
    })
    fake_lookup.table["198.51.100.21"] = {"isp": "I4", "org": "O4", "asn": "AS4", "country": "SG"}
    fake_lookup.table["2001:db8::42"] = {"isp": "I6", "org": "O6", "asn": "AS6", "country": "SG"}

    dual = DnsEnricher().enrich(_ep("dual.example.test"))
    assert dual.ok is True
    assert dual.data["ips"] == ["198.51.100.21", "2001:db8::42"]
    assert [h["ip"] for h in dual.data["hosting"]] == ["198.51.100.21", "2001:db8::42"]
    assert {"value": "fe80::1", "reason": "non_public_or_blocked_ip"} in dual.data["rejected_answers"]
    assert {
        "value": str(ipaddress.ip_address("::ffff:169.254.169.254")),
        "reason": "non_public_or_blocked_ip",
    } in dual.data["rejected_answers"]

    # 纯 IPv6 域名（A 返回 Status=0 空 Answer，AAAA 命中公网 IPv6）：零明文 UDP/53 回退且成功产出 IPv6。
    fake_requests.responses_by_type["A"] = _FakeResponse({"Status": 0, "Answer": []})
    fake_requests.responses_by_type["AAAA"] = _FakeResponse({
        "Status": 0,
        "Answer": [{"name": "v6only.example.test.", "type": 28, "TTL": 120, "data": "2001:db8::99"}],
    })
    monkeypatch.setattr(
        dns_mod.socket,
        "gethostbyname_ex",
        lambda _n: pytest.fail("IPv6-only DoH hit must not fall back to UDP/53"),
    )
    v6_only = DnsEnricher().enrich(_ep("v6only.example.test"))
    assert v6_only.ok is True
    assert v6_only.data["ips"] == ["2001:db8::99"]

    # Sticky A06 guard: once DoH returns HTTP 200 Status=0 empty on A, even if AAAA times out across
    # all DoH providers, enrich() must NEVER fall back to plaintext UDP/53. The AAAA side was never
    # answered, so the outcome is a failed lookup, not no_record.
    from fxapk.core.enrichment import _source_status_from_payload

    udp53_calls = _forbid_system_resolver(monkeypatch)
    fake_requests.responses_by_type["A"] = _FakeResponse({"Status": 0, "Answer": []})
    fake_requests.responses_by_type["AAAA"] = TimeoutError("aaaa timed out")
    fake_requests.calls.clear()
    lookup_calls_before = list(fake_lookup.calls)
    sticky_res = DnsEnricher().enrich(_ep("sticky-doh200.example.test"))
    assert sticky_res.ok is False
    assert sticky_res.error == "dns_resolution_failed"
    assert sticky_res.error != "no_record"
    assert sticky_res.data["_source_status"] == "failed"
    assert _source_status_from_payload(dict(sticky_res.data)) == ("failed", "timeout")
    assert udp53_calls == []
    assert fake_lookup.calls == lookup_calls_before
    # 每个提供方都各查过一次 A 与一次 AAAA 后才判定失败。
    assert _query_log(fake_requests) == [
        (url, qtype) for url in dns_mod.DOH_URLS for qtype in ("A", "AAAA")
    ]
    cache_file = dns_mod.CACHE_FILE
    cached_text = cache_file.read_text(encoding="utf-8") if cache_file.exists() else ""
    assert "sticky-doh200.example.test" not in cached_text


def _forbid_system_resolver(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """把系统解析器的两条入口都替换为“记录后判失败”的桩，返回调用记录。"""
    calls: list[str] = []

    def _gethostbyname_ex(name: str) -> tuple[str, list, list[str]]:
        calls.append(name)
        pytest.fail("unexpected system resolver lookup (gethostbyname_ex)")

    def _getaddrinfo(host: str, *args: object, **kwargs: object) -> list:
        calls.append(host)
        pytest.fail("unexpected system resolver lookup (getaddrinfo)")

    monkeypatch.setattr(dns_mod.socket, "gethostbyname_ex", _gethostbyname_ex)
    monkeypatch.setattr(dns_mod.socket, "getaddrinfo", _getaddrinfo)
    return calls


def _query_log(fake_requests: _FakeRequests) -> list[tuple[str, str]]:
    return [(url, kw["params"]["type"]) for url, kw in fake_requests.calls]


def test_doh_a_servfail_still_queries_aaaa_and_keeps_public_ipv6(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A 返回 SERVFAIL 时仍向同一提供方独立查 AAAA；AAAA 命中公网 IPv6 即成功，零 UDP/53 回退。"""
    fake_requests.responses_by_type["A"] = _FakeResponse({"Status": 2, "Answer": []})
    fake_requests.responses_by_type["AAAA"] = _FakeResponse({
        "Status": 0,
        "Answer": [
            {"name": "v6.example.test.", "type": 5, "TTL": 60, "data": "edge.v6.example.test."},
            {"name": "edge.v6.example.test.", "type": 28, "TTL": 60, "data": "2001:db8::5"},
            {"name": "edge.v6.example.test.", "type": 28, "TTL": 60, "data": "fe80::9"},
        ],
    })
    fake_lookup.table["2001:db8::5"] = {"isp": "I6", "org": "O6", "asn": "AS65", "country": "SG"}
    udp53_calls = _forbid_system_resolver(monkeypatch)

    result = DnsEnricher().enrich(_ep("a-servfail-v6.example.test"))

    assert result.ok is True
    assert result.error is None
    assert result.data["ips"] == ["2001:db8::5"]
    assert result.data["hosting"][0]["org"] == "O6"
    assert result.data["cname"] == ["edge.v6.example.test"]
    assert result.data["rejected_answers"] == [
        {"value": "fe80::9", "reason": "non_public_or_blocked_ip"}
    ]
    assert result.data["resolution"]["method"] == "doh"
    assert result.data["resolution"]["resolver"] == dns_mod.DOH_URLS[0]
    assert udp53_calls == []
    assert _query_log(fake_requests) == [
        (dns_mod.DOH_URLS[0], "A"),
        (dns_mod.DOH_URLS[0], "AAAA"),
    ]


@pytest.mark.parametrize(
    "aaaa_response",
    [
        _FakeResponse({"Status": 0, "Answer": []}),
        _FakeResponse({"Status": 3, "Answer": []}),
        TimeoutError("aaaa timed out"),
    ],
    ids=["aaaa-noerror-empty", "aaaa-nxdomain", "aaaa-timeout"],
)
def test_doh_a_servfail_without_usable_aaaa_stays_failed(
    aaaa_response: _FakeResponse | Exception,
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A 为 SERVFAIL 且 AAAA 未给出任何地址/拒绝项时仍按 A 的响应码报失败，不记 no_record。"""
    from fxapk.core.enrichment import _source_status_from_payload

    fake_requests.responses_by_type["A"] = _FakeResponse({"Status": 2, "Answer": []})
    fake_requests.responses_by_type["AAAA"] = aaaa_response
    udp53_calls = _forbid_system_resolver(monkeypatch)

    result = DnsEnricher().enrich(_ep("a-servfail-no-v6.example.test"))

    assert result.ok is False
    assert result.error == "doh_rcode_2"
    assert _source_status_from_payload(dict(result.data)) == ("failed", "doh_rcode_2")
    assert udp53_calls == []
    assert fake_lookup.calls == []
    assert _query_log(fake_requests) == [
        (url, qtype) for url in dns_mod.DOH_URLS for qtype in ("A", "AAAA")
    ]


def test_doh_a_nxdomain_does_not_query_aaaa(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A 返回 NXDOMAIN 时不发起 AAAA 查询，结果为 no_record。"""
    fake_requests.responses_by_type["A"] = _FakeResponse({"Status": 3, "Answer": []})
    # 若实现误查 AAAA，这条公网 IPv6 应答会把结果翻成成功，从而被下面的断言拦住。
    fake_requests.responses_by_type["AAAA"] = _FakeResponse({
        "Status": 0,
        "Answer": [{"name": "nx.example.test.", "type": 28, "TTL": 60, "data": "2001:db8::6"}],
    })
    udp53_calls = _forbid_system_resolver(monkeypatch)

    result = DnsEnricher().enrich(_ep("nx.example.test"))

    assert _query_log(fake_requests) == [(dns_mod.DOH_URLS[0], "A")]
    assert result.ok is False
    assert result.error == "no_record"
    assert "_source_status" not in result.data
    assert udp53_calls == []
    assert fake_lookup.calls == []


def test_doh_a_and_aaaa_both_noerror_empty_is_no_record(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A 与 AAAA 都得到 Status 0 空 Answer 才是 no_record。"""
    fake_requests.responses_by_type["A"] = _FakeResponse({"Status": 0, "Answer": []})
    fake_requests.responses_by_type["AAAA"] = _FakeResponse({"Status": 0, "Answer": []})
    udp53_calls = _forbid_system_resolver(monkeypatch)

    result = DnsEnricher().enrich(_ep("both-empty.example.test"))

    assert result.ok is False
    assert result.error == "no_record"
    assert "_source_status" not in result.data
    assert udp53_calls == []
    assert fake_lookup.calls == []
    assert _query_log(fake_requests) == [
        (dns_mod.DOH_URLS[0], "A"),
        (dns_mod.DOH_URLS[0], "AAAA"),
    ]


@pytest.mark.parametrize(
    "first_provider_a",
    [
        TimeoutError("a timed out"),
        ConnectionError("connection refused"),
        _FakeResponse({}, raise_for_status_exc=RuntimeError("HTTP 503")),
    ],
    ids=["timeout", "connection-error", "http-error"],
)
def test_doh_a_transport_failure_moves_to_next_provider_which_still_queries_aaaa(
    first_provider_a: _FakeResponse | Exception,
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A 在传输层失败时换下一个提供方并由其查 A 与 AAAA，不向刚失败的提供方追加 AAAA 请求。"""
    first, second = dns_mod.DOH_URLS[0], dns_mod.DOH_URLS[1]
    fake_requests.responses_by_provider[(first, "A")] = first_provider_a
    fake_requests.responses_by_provider[(second, "A")] = _FakeResponse({"Status": 0, "Answer": []})
    fake_requests.responses_by_provider[(second, "AAAA")] = _FakeResponse({
        "Status": 0,
        "Answer": [
            {"name": "next-provider.example.test.", "type": 28, "TTL": 60, "data": "2001:db8::34"}
        ],
    })
    # 未显式配置的 (提供方, 记录类型) 一律按不可达处理：若实现向提供方 1 追加 AAAA，
    # 该请求不改变结果，但会在查询记录里多出一条。
    fake_requests.raises = TimeoutError("provider unreachable")
    fake_lookup.table["2001:db8::34"] = {"isp": "I6", "org": "O6", "asn": "AS66", "country": "SG"}
    udp53_calls = _forbid_system_resolver(monkeypatch)

    result = DnsEnricher().enrich(_ep("next-provider.example.test"))

    assert result.ok is True
    assert result.data["ips"] == ["2001:db8::34"]
    assert result.data["resolution"]["method"] == "doh"
    assert result.data["resolution"]["resolver"] == second
    assert _query_log(fake_requests) == [(first, "A"), (second, "A"), (second, "AAAA")]
    assert udp53_calls == []


def test_socket_fallback_supports_ipv6_only_domain(
    fake_requests: _FakeRequests,
    fake_lookup: _FakeBatchLookup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DoH 全挂时，系统解析器回退须支持纯 IPv6 域名（gethostbyname_ex 抛错但 getaddrinfo AF_INET6 命中）。"""
    fake_requests.raises = TimeoutError("doh unreachable")
    monkeypatch.setattr(
        dns_mod.socket,
        "gethostbyname_ex",
        lambda _n: (_ for _ in ()).throw(socket.gaierror("no ipv4 record")),
    )
    monkeypatch.setattr(
        dns_mod.socket,
        "getaddrinfo",
        lambda host, port, family=0, socktype=0: [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::77", 0, 0, 0)),
        ],
    )
    fake_lookup.table["2001:db8::77"] = {"isp": "ISP6", "org": "Cloud6", "asn": "AS66", "country": "JP"}

    res = DnsEnricher().enrich(_ep("sys-v6.example.test"))
    assert res.ok is True
    assert res.data["ips"] == ["2001:db8::77"]
    assert res.data["hosting"][0]["org"] == "Cloud6"


@pytest.mark.parametrize("cancel_at", ["before", "during_v4"])
def test_cancel_stops_system_resolver_fallback(monkeypatch: pytest.MonkeyPatch, cancel_at: str) -> None:
    from fxapk.core import enrichment

    calls: list[str] = []

    def _v4(name: str) -> tuple[str, list[str], list[str]]:
        calls.append("v4")
        if cancel_at == "during_v4":
            enrichment._request_cancel()
        return name, [], ["192.0.2.10"]

    def _v6(*args: object, **kwargs: object) -> list[object]:
        del args, kwargs
        calls.append("v6")
        return []

    monkeypatch.setattr(dns_mod.socket, "gethostbyname_ex", _v4)
    monkeypatch.setattr(dns_mod.socket, "getaddrinfo", _v6)
    with enrichment._interruptible_sleep():
        if cancel_at == "before":
            enrichment._request_cancel()
        try:
            with pytest.raises(KeyboardInterrupt):
                dns_mod._resolve_socket("node.example.test")
        finally:
            enrichment._cancel_sleep.clear()
    assert calls == ([] if cancel_at == "before" else ["v4"])

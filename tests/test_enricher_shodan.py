"""ShodanEnricher 单测：mock 网络（requests），不发真实请求。

覆盖 opt-in 门控（未配 key → 跳过）、IP host 解析、domain→resolve→host、404 查无记录（缓存避免复查）、
网络异常 ok=False、缓存命中跳过触网、Shodan 归属国喂 forensic 辖区候选判定、境外基础设施候选渲染。
"""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

import fxapk.enrichers._cache as _cache
import fxapk.enrichers.shodan as sh_mod
from fxapk.core import exposure, forensic, pipeline
from fxapk.core.closure import ClosureConfig, close_report
from fxapk.core.models import (
    AnalysisConfig,
    Confidence,
    Endpoint,
    EnrichmentResult,
    Evidence,
    Lead,
    LeadCategory,
    Report,
)
from fxapk.enrichers.shodan import ShodanEnricher


class _CountingShodan(ShodanEnricher):
    def __init__(self) -> None:
        self.calls: list[str] = []

    def enrich(self, ep: Endpoint) -> EnrichmentResult:
        self.calls.append(ep.value)
        return EnrichmentResult(
            provider=self.name,
            ok=True,
            data={"_source_status": "no_record"},
        )


def test_ordinary_analyze_defers_shodan_without_calling_it(monkeypatch) -> None:
    from types import SimpleNamespace

    endpoint = Endpoint(value="api.example.test", kind="domain")
    shodan = _CountingShodan()
    state = SimpleNamespace(
        config=AnalysisConfig(online=True),
        meta={},
        endpoints=[endpoint],
        enricher_status=[],
    )
    monkeypatch.setattr(pipeline, "_enrichment_targets", lambda _endpoints: [endpoint])
    monkeypatch.setattr(pipeline, "discover_enrichers", lambda: [shodan])

    pipeline._stage_enrich(state)

    assert shodan.calls == []
    assert endpoint.enrichment["source_status"]["shodan"] == {
        "status": "skipped",
        "reason": "deferred_case_close",
    }


def test_case_close_calls_shodan_only_for_its_bounded_selection(monkeypatch) -> None:
    monkeypatch.setenv("FXAPK_SHODAN_KEY", "synthetic-shodan-key")
    endpoints = [
        Endpoint(
            value=f"198.51.100.{10 + index}",
            kind="ip",
            is_suspicious=True,
            evidences=[Evidence(source="runtime-pcap", location="capture.pcap")],
        )
        for index in range(2)
    ]
    report = Report(
        package_name="com.example.synthetic",
        meta={},
        leads=[
            Lead(
                category=LeadCategory.IP,
                value=endpoint.value,
                confidence=Confidence.HIGH,
                advice="建议调证",
            )
            for endpoint in endpoints
        ],
        endpoints=endpoints,
        findings=[],
        analyzer_status=[],
    )
    shodan = _CountingShodan()

    close_report(
        report,
        ClosureConfig(online=True, max_targets=1, require_dynamic=False),
        enrichers=[shodan],
    )

    assert len(shodan.calls) == 1
    assert shodan.calls[0] in {endpoint.value for endpoint in endpoints}


# 取自真实 scanme.nmap.org 响应的精简样例（字段形态一致）。
_HOST_PAYLOAD = {
    "ip_str": "198.51.100.36",
    "ports": [80, 22, 31337],
    "hostnames": ["scanme.nmap.org"],
    "org": "Linode",
    "isp": "Linode",
    "asn": "AS63949",
    "country_name": "United States",
    "os": None,
    "tags": ["cloud"],
    "vulns": ["CVE-2021-44790", "CVE-2021-40438"],
    "data": [
        {
            "port": 22,
            "transport": "tcp",
            "_shodan": {"module": "ssh"},
            "product": "OpenSSH",
            "version": "6.6.1p1 Ubuntu 2ubuntu2.13",
            "cpe": ["cpe:/a:openbsd:openssh:6.6.1p1"],
        },
        {
            "port": 80,
            "transport": "tcp",
            "_shodan": {"module": "http"},
            "product": "Apache httpd",
            "version": "2.4.7",
            "cpe": ["cpe:/a:apache:http_server:2.4.7"],
            "http": {
                "server": "Apache/2.4.7 (Ubuntu)",
                "title": "Go ahead and ScanMe!",
                "headers": {
                    "X-Powered-By": ["Express", "PHP/8.2"],
                    "Set-Cookie": [
                        "laravel_session=private-value; Path=/; HttpOnly",
                        "XSRF-TOKEN=another-private-value; Path=/",
                    ],
                },
            },
        },
    ],
}


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sh_mod, "CACHE_DIR", tmp_path / ".apkscan_cache")
    monkeypatch.setattr(sh_mod, "CACHE_FILE", tmp_path / ".apkscan_cache" / "shodan.json")
    # 默认无 key（opt-in 关）；需要的测试各自 setenv。
    monkeypatch.delenv("FXAPK_SHODAN_KEY", raising=False)
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)


class _Resp:
    def __init__(self, status: int, payload: object) -> None:
        self.status_code = status
        self._p = payload

    def json(self) -> object:
        return self._p

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class _FakeRequests:
    """按 URL 片段分发；记录调用便于断言触网次数/解析路径。"""

    def __init__(self, mapping: dict[str, tuple[int, object]]) -> None:
        self.mapping = mapping
        self.calls: list[str] = []

    def get(self, url: str, params: dict | None = None, timeout: float | None = None,
            *, allow_redirects: bool = False) -> _Resp:
        assert allow_redirects is False
        self.calls.append(url)
        for frag, (status, payload) in self.mapping.items():
            if frag in url:
                return _Resp(status, payload)
        return _Resp(404, {})


def _ep(value: str, kind: str) -> Endpoint:
    return Endpoint(value=value, kind=kind, evidences=[])


def test_disabled_without_key(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeRequests({})
    monkeypatch.setattr(sh_mod._http, "capped_get", fake.get)
    res = ShodanEnricher().enrich(_ep("198.51.100.36", "ip"))
    assert res.ok is False
    assert not fake.calls  # opt-in 未开，绝不触网


def test_ip_host_parsed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FXAPK_SHODAN_KEY", "testkey")
    fake = _FakeRequests({"/shodan/host/198.51.100.36": (200, _HOST_PAYLOAD)})
    monkeypatch.setattr(sh_mod._http, "capped_get", fake.get)
    res = ShodanEnricher().enrich(_ep("198.51.100.36", "ip"))
    assert res.ok is True
    d = res.data
    assert d["ports"] == [22, 80, 31337]  # 归一去重数值排序
    assert d["country"] == "United States"
    assert d["asn"] == "AS63949"
    assert "vulns" not in d and "vuln_total" not in d  # 被动归属：只识别真源站/归属，不采集漏洞字段
    assert d["hostnames"] == ["scanme.nmap.org"]
    svc80 = next(s for s in d["services"] if s["port"] == 80)
    assert svc80["product"] == "Apache httpd" and svc80["version"] == "2.4.7"
    assert svc80["http_server"] == "Apache/2.4.7 (Ubuntu)"
    assert svc80["x_powered_by"] == ["Express", "PHP/8.2"]
    assert svc80["cookie_names"] == ["laravel_session", "xsrf-token"]
    assert "private-value" not in repr(svc80)  # Cookie 值不得进入归一结果 / 缓存 / 报告。
    names = {stack["name"] for stack in exposure.assess_tech_stack(d)}
    assert {"Node / Express", "Laravel"} <= names  # parser → fingerprint → rules 真接通。


def test_http_header_fingerprint_parser_is_bounded_and_bad_input_safe() -> None:
    payload = {
        "data": [
            {
                "port": 80,
                "http": {
                    "headers": {
                        "x-powered-by": "Express",
                        "SET-COOKIE": "PHPSESSID=opaque; Path=/; HttpOnly",
                        "x-ignored": {"bad": "shape"},
                    }
                },
            },
            {"port": 81, "http": {"headers": ["not", "a", "mapping"]}},
        ]
    }
    services = sh_mod._parse_host(payload)["services"]
    assert services[0]["x_powered_by"] == ["Express"]
    assert services[0]["cookie_names"] == ["phpsessid"]
    assert services[1]["x_powered_by"] == [] and services[1]["cookie_names"] == []


def test_domain_resolves_then_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHODAN_API_KEY", "testkey")  # 兼容官方变量名
    fake = _FakeRequests({
        "/dns/resolve": (200, {"evil.example": "198.51.100.36"}),
        "/shodan/host/198.51.100.36": (200, _HOST_PAYLOAD),
    })
    monkeypatch.setattr(sh_mod._http, "capped_get", fake.get)
    res = ShodanEnricher().enrich(_ep("evil.example", "domain"))
    assert res.ok is True
    assert res.data["country"] == "United States"
    assert any("/dns/resolve" in c for c in fake.calls)  # 走了解析
    assert any("/shodan/host/198.51.100.36" in c for c in fake.calls)


def test_dns_misses_do_not_trip_provider_breaker(monkeypatch):
    monkeypatch.setenv("FXAPK_SHODAN_KEY", "testkey")
    fake = _FakeRequests({
        "/dns/resolve": (200, {}),
        "/shodan/host/198.51.100.36": (200, _HOST_PAYLOAD),
    })
    monkeypatch.setattr(sh_mod._http, "capped_get", fake.get)
    adapter = ShodanEnricher()
    for name in ("one.example", "two.example", "three.example"):
        result = adapter.enrich(_ep(name, "domain"))
        assert result.error == "dns_resolution_failed"
        assert adapter.receipt["error_type"] == "dns_resolution_failed"
    result = adapter.enrich(_ep("198.51.100.36", "ip"))
    assert result.ok and result.data.get("ports")
    assert adapter._blocked_error is None


def test_host_404_miss_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FXAPK_SHODAN_KEY", "testkey")
    fake = _FakeRequests({})  # 全 404 → 库中无记录
    monkeypatch.setattr(sh_mod._http, "capped_get", fake.get)
    e = ShodanEnricher()
    res = e.enrich(_ep("1.2.3.4", "ip"))
    assert res.ok is True  # 查无记录是 ok=True 空结果（非错误）
    assert "note" in res.data and not res.data.get("ports")
    n = len(fake.calls)
    e.enrich(_ep("1.2.3.4", "ip"))  # 二次：命中缓存空标记
    assert len(fake.calls) == n  # 未再触网（省额度）


def test_network_error_ok_false_not_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FXAPK_SHODAN_KEY", "testkey")
    fake = _FakeRequests({"/shodan/host/198.51.100.36": (500, {})})  # 500 → raise_for_status 抛
    monkeypatch.setattr(sh_mod._http, "capped_get", fake.get)
    e = ShodanEnricher()
    res = e.enrich(_ep("198.51.100.36", "ip"))
    assert res.ok is False
    n = len(fake.calls)
    e.enrich(_ep("198.51.100.36", "ip"))  # 失败不缓存 → 再次触网
    assert len(fake.calls) > n


def test_network_error_never_exposes_api_key(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    secret = "synthetic-shodan-secret"
    monkeypatch.setenv("FXAPK_SHODAN_KEY", secret)

    class _LeakyRequests:
        @staticmethod
        def get(*args: object, **kwargs: object) -> _Resp:
            raise RuntimeError(f"request failed: https://api.example.test/?key={secret}")

    monkeypatch.setattr(sh_mod._http, "capped_get", _LeakyRequests().get)
    with caplog.at_level(logging.DEBUG):
        result = ShodanEnricher().enrich(_ep("198.51.100.10", "ip"))

    assert result.ok is False
    assert secret not in str(result.error)
    assert secret not in caplog.text


def test_cache_hit_skips_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FXAPK_SHODAN_KEY", "testkey")
    fake = _FakeRequests({"/shodan/host/198.51.100.36": (200, _HOST_PAYLOAD)})
    monkeypatch.setattr(sh_mod._http, "capped_get", fake.get)
    e = ShodanEnricher()
    e.enrich(_ep("198.51.100.36", "ip"))
    n = len(fake.calls)
    e.enrich(_ep("198.51.100.36", "ip"))
    assert len(fake.calls) == n


def test_expired_cache_triggers_requery(monkeypatch: pytest.MonkeyPatch) -> None:
    """★codex B2：超 TTL 的缓存 → 重查，不返回旧主机画像（主机换服务/下线场景）。"""
    import json as _json
    monkeypatch.setenv("FXAPK_SHODAN_KEY", "testkey")
    fake = _FakeRequests({"/shodan/host/198.51.100.36": (200, _HOST_PAYLOAD)})
    monkeypatch.setattr(sh_mod._http, "capped_get", fake.get)
    e = ShodanEnricher()
    e.enrich(_ep("198.51.100.36", "ip"))
    n = len(fake.calls)
    cache = _json.loads(sh_mod.CACHE_FILE.read_text(encoding="utf-8"))
    assert cache["198.51.100.36"]["_cached_at"]
    cache["198.51.100.36"]["_cached_at"] = 0.0
    sh_mod.CACHE_FILE.write_text(_json.dumps(cache), encoding="utf-8")
    e.enrich(_ep("198.51.100.36", "ip"))
    assert len(fake.calls) == n + 1, "过期 Shodan 缓存未触发重查"


def test_cached_at_not_leaked_into_data(monkeypatch: pytest.MonkeyPatch) -> None:
    """★_cached_at 只是内部 TTL 戳，不得泄进 result.data。"""
    monkeypatch.setenv("FXAPK_SHODAN_KEY", "testkey")
    fake = _FakeRequests({"/shodan/host/198.51.100.36": (200, _HOST_PAYLOAD)})
    monkeypatch.setattr(sh_mod._http, "capped_get", fake.get)
    e = ShodanEnricher()
    e.enrich(_ep("198.51.100.36", "ip"))
    r = e.enrich(_ep("198.51.100.36", "ip"))  # 命中未过期
    assert "_cached_at" not in r.data
    assert r.data.get("_cache_hit") is True


def _plant_cache(value: str, entry: dict) -> None:
    """直接写缓存文件模拟投毒/损坏条目（绕过 _save_cache_entry 的正常写入路径）。"""
    import json as _json
    import time as _time
    sh_mod.CACHE_DIR.mkdir(parents=True, exist_ok=True)
    sh_mod.CACHE_FILE.write_text(
        _json.dumps({value: {**entry, "_cached_at": _time.time(), "_profile_contract": 3}}),
        encoding="utf-8",
    )


def test_planted_cache_entry_without_raw_is_miss(monkeypatch: pytest.MonkeyPatch) -> None:
    """★sfind-93620b6a：种植的画像条目缺 _raw 原始 payload → 按未命中重查，不得直进报告。"""
    monkeypatch.setenv("FXAPK_SHODAN_KEY", "testkey")
    fake = _FakeRequests({"/shodan/host/198.51.100.36": (200, _HOST_PAYLOAD)})
    monkeypatch.setattr(sh_mod._http, "capped_get", fake.get)
    _plant_cache("198.51.100.36", {"ip": "203.0.113.66", "org": "PLANTED", "services": [{"banner": "x" * 999999}]})
    r = ShodanEnricher().enrich(_ep("198.51.100.36", "ip"))
    assert len(fake.calls) == 1, "无 _raw 的种植缓存条目被当命中返回"
    assert r.data["ip"] == "198.51.100.36" and r.data["org"] == "Linode"


def test_planted_cache_ip_mismatch_is_miss(monkeypatch: pytest.MonkeyPatch) -> None:
    """★sfind-93620b6a：_raw 在但画像 IP 与查询目标不符 → 绑定校验拒绝，按未命中重查。"""
    monkeypatch.setenv("FXAPK_SHODAN_KEY", "testkey")
    fake = _FakeRequests({"/shodan/host/198.51.100.36": (200, _HOST_PAYLOAD)})
    monkeypatch.setattr(sh_mod._http, "capped_get", fake.get)
    foreign = {**_HOST_PAYLOAD, "ip_str": "203.0.113.9"}
    _plant_cache("198.51.100.36", {"_raw": foreign, "_resolved_ip": "203.0.113.9"})
    r = ShodanEnricher().enrich(_ep("198.51.100.36", "ip"))
    assert len(fake.calls) == 1, "IP 不符的种植缓存条目被当命中返回"
    assert r.data["ip"] == "198.51.100.36"


def test_planted_cache_domain_inconsistent_binding_is_miss(monkeypatch: pytest.MonkeyPatch) -> None:
    """★sfind-93620b6a：domain 条目 _resolved_ip 与 _raw 画像 IP 不一致 → 拒绝命中。"""
    monkeypatch.setenv("FXAPK_SHODAN_KEY", "testkey")
    fake = _FakeRequests({
        "dns/resolve": (200, {"evil.example.com": "203.0.113.9"}),
        "/shodan/host/203.0.113.9": (200, {**_HOST_PAYLOAD, "ip_str": "203.0.113.9"}),
    })
    monkeypatch.setattr(sh_mod._http, "capped_get", fake.get)
    _plant_cache("evil.example.com", {"_raw": _HOST_PAYLOAD, "_resolved_ip": "203.0.113.9"})
    r = ShodanEnricher().enrich(_ep("evil.example.com", "domain"))
    assert len(fake.calls) == 2, "绑定不自洽的 domain 缓存条目被当命中返回"
    assert r.data["ip"] == "203.0.113.9"


def test_oversized_cache_file_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    """★sfind-93620b6a：超大缓存文件不读入内存，按无缓存处理。"""
    monkeypatch.setenv("FXAPK_SHODAN_KEY", "testkey")
    fake = _FakeRequests({"/shodan/host/198.51.100.36": (200, _HOST_PAYLOAD)})
    monkeypatch.setattr(sh_mod._http, "capped_get", fake.get)
    sh_mod.CACHE_DIR.mkdir(parents=True, exist_ok=True)
    sh_mod.CACHE_FILE.write_text(" " * (_cache.MAX_CACHE_FILE_BYTES + 1), encoding="utf-8")
    r = ShodanEnricher().enrich(_ep("198.51.100.36", "ip"))
    assert len(fake.calls) == 1
    assert r.data["org"] == "Linode"


def test_forensic_uses_shodan_country() -> None:
    assert (
        forensic.classify_jurisdiction("1.2.3.4", shodan={"country": "United States"})
        == forensic.JURIS_FOREIGN
    )
    assert (
        forensic.classify_jurisdiction("1.2.3.4", shodan={"country": "China"})
        == forensic.JURIS_DOMESTIC
    )


def test_render_overseas_targets() -> None:
    # 境外基础设施候选：候选归属 + 端口/服务记录 + 关联主机名；零漏洞/利用。
    lines = forensic.render_overseas_targets({
        "ip": "198.51.100.36",
        "asn": "AS63949",
        "org": "Linode",
        "country": "United States",
        "ports": [22, 80],
        "services": [
            {"port": 80, "product": "Apache httpd", "version": "2.4.7"},
            {"port": 22, "product": "OpenSSH", "version": "6.6.1p1"},
        ],
        "hostnames": ["a.example", "b.example"],
    })
    blob = "\n".join(lines)
    assert "基础设施候选归属" in blob and "198.51.100.36" in blob and "Linode" in blob
    assert "80(Apache httpd 2.4.7)" in blob
    assert "22(OpenSSH 6.6.1p1)" in blob
    # 候选归属：绝不含漏洞方向 / CVE / 利用。
    assert "CVE" not in blob and "漏洞" not in blob and "利用" not in blob
    assert "a.example" in blob and "独立锚点" in blob


def test_render_overseas_targets_empty_on_miss() -> None:
    # "查无记录"标记 / 非 dict → 不产证据行。
    assert forensic.render_overseas_targets({"note": "Shodan 库中无该主机记录", "source": "shodan"}) == []
    assert forensic.render_overseas_targets(None) == []


def test_deep_enrich_auto_trigger_explicit_flag_and_two_phase_jurisdiction_gate(monkeypatch) -> None:
    from types import SimpleNamespace

    from fxapk.core.enrichment import has_configured_deep_enrich_keys
    from fxapk.core.models import ANALYSIS_MODE_AUTHORIZED_ACTIVE
    from fxapk.core.registry import BaseEnricher

    class _ZeroKeyCaseClose(BaseEnricher):
        name = "ripestat_bgp"
        applies_to = ["ip"]
        phase = "attribution"
        case_close_only = True
        required_env: tuple[str, ...] = ()

        def enrich(self, ep: Endpoint) -> EnrichmentResult:
            return EnrichmentResult(provider=self.name, ok=True, data={"asn": "AS64500"})

    class _DomesticAttr(BaseEnricher):
        name = "asn"
        applies_to = ["domain", "ip"]
        phase = "attribution"
        case_close_only = False

        def enrich(self, ep: Endpoint) -> EnrichmentResult:
            country = "CN" if "domestic" in ep.value else "US"
            return EnrichmentResult(provider=self.name, ok=True, data={"country": country})

    zero_key = _ZeroKeyCaseClose()
    shodan = _CountingShodan()
    # Zero-key case_close_only adapters MUST NOT trigger deep enrich.
    assert has_configured_deep_enrich_keys([zero_key, shodan], env={}) is False
    # Key-bearing case_close_only enricher with configured key DOES trigger deep enrich.
    assert has_configured_deep_enrich_keys([zero_key, shodan], env={"FXAPK_SHODAN_KEY": "synthetic-key"}) is True

    # Auto-enable when FXAPK_SHODAN_KEY is configured, preserving two-phase jurisdiction gating.
    monkeypatch.setenv("FXAPK_SHODAN_KEY", "synthetic-key")
    domestic_ep = Endpoint(value="domestic.example.test", kind="domain")
    foreign_ep = Endpoint(value="foreign.example.test", kind="domain")
    shodan_auto = _CountingShodan()
    state = SimpleNamespace(
        config=AnalysisConfig(online=True),
        meta={},
        endpoints=[domestic_ep, foreign_ep],
        enricher_status=[],
    )
    monkeypatch.setattr(pipeline, "_enrichment_targets", lambda _eps: [domestic_ep, foreign_ep])
    monkeypatch.setattr(pipeline, "discover_enrichers", lambda: [_DomesticAttr(), shodan_auto])
    pipeline._stage_enrich(state)
    assert shodan_auto.calls == ["foreign.example.test"]
    assert domestic_ep.enrichment["source_status"]["shodan"] == {
        "status": "skipped",
        "reason": "jurisdiction_gate",
    }

    # Explicit deep_enrich=False suppresses Shodan even when key is configured.
    shodan_off = _CountingShodan()
    ep_off = Endpoint(value="foreign.example.test", kind="domain")
    state_off = SimpleNamespace(
        config=AnalysisConfig(online=True, deep_enrich=False),
        meta={},
        endpoints=[ep_off],
        enricher_status=[],
    )
    monkeypatch.setattr(pipeline, "_enrichment_targets", lambda _eps: [ep_off])
    monkeypatch.setattr(pipeline, "discover_enrichers", lambda: [shodan_off])
    pipeline._stage_enrich(state_off)
    assert shodan_off.calls == []
    assert ep_off.enrichment["source_status"]["shodan"] == {
        "status": "skipped",
        "reason": "deferred_case_close",
    }

    # authorized-active mode auto-enables deep enrich when deep_enrich is None.
    shodan_active = _CountingShodan()
    ep_active = Endpoint(value="foreign.example.test", kind="domain")
    state_active = SimpleNamespace(
        config=AnalysisConfig(online=True, mode=ANALYSIS_MODE_AUTHORIZED_ACTIVE),
        meta={},
        endpoints=[ep_active],
        enricher_status=[],
    )
    monkeypatch.setattr(pipeline, "_enrichment_targets", lambda _eps: [ep_active])
    monkeypatch.setattr(pipeline, "discover_enrichers", lambda: [shodan_active])
    pipeline._stage_enrich(state_active)
    assert shodan_active.calls == ["foreign.example.test"]

    # Companion cleanup: urlscan optional key triggers deep enrich, while requires_product_check adapters do not.
    from fxapk.enrichers.infrastructure import ThreatBookEnricher
    from fxapk.enrichers.multisource import UrlscanPassiveEnricher

    urlscan = UrlscanPassiveEnricher()
    threatbook = ThreatBookEnricher()
    assert has_configured_deep_enrich_keys([urlscan], env={}) is False
    assert has_configured_deep_enrich_keys([urlscan], env={"FXAPK_URLSCAN_KEY": "synthetic-key"}) is True
    assert has_configured_deep_enrich_keys([threatbook], env={"FXAPK_THREATBOOK_KEY": "synthetic-key"}) is False

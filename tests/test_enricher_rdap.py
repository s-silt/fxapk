"""RdapEnricher 单测：mock 掉网络层（requests / whois），不发任何真实请求。

RDAP 优先（HTTPS，rdap.org），TLD 无 RDAP / 404 时回退 python-whois。

覆盖：
- 基本属性 name / applies_to。
- 成功路径：rdap.org 返回 JSON → 提取 registrar / events / status / nameservers，source=rdap。
- 404 / TLD 无 RDAP → 回退 whois（复用 whois.py 的查询函数），source=whois-fallback。
- whois 兜底也失败 → ok=False。
- 缓存命中（不触网）。
- 空域名（不触网）。
- 离线/失败不缓存。
"""

from __future__ import annotations

import json
import logging
import sys
import types
from datetime import datetime
from pathlib import Path

import pytest
from urllib.parse import urlsplit

import fxapk.enrichers.rdap as rdap_mod
from fxapk.core.models import Endpoint, EnrichmentResult
from fxapk.enrichers.rdap import RdapEnricher


# --- 缓存隔离 -------------------------------------------------------------


@pytest.fixture(autouse=True)
def _isolated_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cache_dir = tmp_path / ".apkscan_cache"
    cache_file = cache_dir / "rdap.json"
    monkeypatch.setattr(rdap_mod, "CACHE_DIR", cache_dir)
    monkeypatch.setattr(rdap_mod, "CACHE_FILE", cache_file)
    return cache_file


# --- 假 requests（RDAP 层）----------------------------------------------


class _FakeResponse:
    def __init__(
        self,
        json_data: object,
        status_code: int = 200,
        raise_for_status_exc: Exception | None = None,
    ) -> None:
        self._json = json_data
        self.status_code = status_code
        self._raise_for_status_exc = raise_for_status_exc

    def raise_for_status(self) -> None:
        if self._raise_for_status_exc is not None:
            raise self._raise_for_status_exc

    def json(self) -> object:
        return self._json


class _FakeRequests:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []
        self.response: _FakeResponse | None = None
        self.raises: Exception | None = None

    def get(self, url: str, **kwargs: object) -> _FakeResponse:
        self.calls.append((url, dict(kwargs)))
        if self.raises is not None:
            raise self.raises
        assert self.response is not None, "测试未配置 response"
        return self.response


@pytest.fixture
def fake_requests(monkeypatch: pytest.MonkeyPatch) -> _FakeRequests:
    fake = _FakeRequests()
    monkeypatch.setattr(rdap_mod, "requests", fake)
    return fake


# --- 假 whois 模块（回退层）----------------------------------------------


class _FakeWhoisModule(types.ModuleType):
    def __init__(self) -> None:
        super().__init__("whois")
        self.calls: list[tuple[str, dict]] = []
        self.return_value: object = {}
        self.raises: Exception | None = None

    def whois(self, domain: str, **kwargs):  # noqa: ANN003
        self.calls.append((domain, kwargs))
        if self.raises is not None:
            raise self.raises
        return self.return_value


@pytest.fixture
def fake_whois(monkeypatch: pytest.MonkeyPatch) -> _FakeWhoisModule:
    mod = _FakeWhoisModule()
    monkeypatch.setitem(sys.modules, "whois", mod)
    return mod


def _ep(value: str = "pay.fraud-gw.com") -> Endpoint:
    return Endpoint(value=value, kind="domain")


def _rdap_payload() -> dict[str, object]:
    """典型 rdap.org 域名响应骨架。"""
    return {
        "objectClassName": "domain",
        "ldhName": "fraud-gw.com",
        "status": ["client transfer prohibited", "active"],
        "events": [
            {"eventAction": "registration", "eventDate": "2021-05-01T12:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2026-05-01T12:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2024-03-02T08:00:00Z"},
        ],
        "nameservers": [
            {"ldhName": "ns1.dnspod.net"},
            {"ldhName": "ns2.dnspod.net"},
        ],
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": [
                    "vcard",
                    [
                        ["version", {}, "text", "4.0"],
                        ["fn", {}, "text", "Example Registrar, LLC"],
                    ],
                ],
            },
            {
                "roles": ["registrant"],
                "vcardArray": [
                    "vcard",
                    [
                        ["version", {}, "text", "4.0"],
                        ["fn", {}, "text", "Fraud Gateway Co"],
                    ],
                ],
            },
        ],
    }


# --- 基本属性 -------------------------------------------------------------


def test_name_and_applies_to() -> None:
    enr = RdapEnricher()
    assert enr.name == "rdap"
    assert enr.applies_to == ["domain"]


# --- RDAP 成功路径 --------------------------------------------------------


def test_rdap_success_extracts_fields(
    fake_requests: _FakeRequests, fake_whois: _FakeWhoisModule
) -> None:
    fake_requests.response = _FakeResponse(_rdap_payload(), status_code=200)
    result = RdapEnricher().enrich(_ep())

    assert isinstance(result, EnrichmentResult)
    assert result.provider == "rdap"
    assert result.ok is True
    assert result.error is None
    assert result.data["source"] == "rdap"
    assert result.data["registrar"] == "Example Registrar, LLC"
    assert result.data["registrant"] == "Fraud Gateway Co"
    assert result.data["created"] == "2021-05-01T12:00:00Z"
    assert result.data["expires"] == "2026-05-01T12:00:00Z"
    assert result.data["updated"] == "2024-03-02T08:00:00Z"
    assert "active" in result.data["status"]
    assert result.data["nameservers"] == ["ns1.dnspod.net", "ns2.dnspod.net"]

    # HTTPS rdap.org，带 domain；whois 未被触发。
    assert len(fake_requests.calls) == 1
    url, _kwargs = fake_requests.calls[0]
    parts = urlsplit(url)
    assert parts.scheme == "https"
    # 断 hostname 与 path 而非子串：子串写法下把 host 换成 <bootstrap>.attacker.invalid
    # 并把目标域名塞进 query，断言照样通过——等于测试认不出「请求发错了主机」。
    # 目标域名取自被测端点自身（_ep 的默认值），不在断言里重复硬编码。
    assert parts.hostname == urlsplit(rdap_mod.RDAP_URL).hostname
    assert parts.path == f"/domain/{_ep().value}"
    assert fake_whois.calls == []


def test_rdap_success_extracts_country_from_adr(
    fake_requests: _FakeRequests, fake_whois: _FakeWhoisModule
) -> None:
    """成功路径下从 registrant vCard 的 adr 提取归属国落库（与 whois 兜底的 country 对齐）。"""
    payload = {
        "entities": [
            {
                "roles": ["registrant"],
                "vcardArray": [
                    "vcard",
                    [
                        ["version", {}, "text", "4.0"],
                        ["fn", {}, "text", "Fraud Gateway Co"],
                        [
                            "adr",
                            {"cc": "CN"},
                            "text",
                            ["", "", "1 Evil St", "Shanghai", "SH", "200000", "China"],
                        ],
                    ],
                ],
            }
        ],
    }
    fake_requests.response = _FakeResponse(payload, status_code=200)
    result = RdapEnricher().enrich(_ep())
    assert result.ok is True
    assert result.data["source"] == "rdap"
    # 归属国从 adr 的国家段（或 cc 参数）提取。
    assert result.data.get("country") in ("China", "CN")


def test_rdap_success_country_from_adr_cc_param(
    fake_requests: _FakeRequests, fake_whois: _FakeWhoisModule
) -> None:
    """adr 无国家段但带 cc 参数时，从参数取归属国。"""
    payload = {
        "entities": [
            {
                "roles": ["registrant"],
                "vcardArray": [
                    "vcard",
                    [
                        ["fn", {}, "text", "Foo Co"],
                        ["adr", {"cc": "US"}, "text", ["", "", "", "", "", "", ""]],
                    ],
                ],
            }
        ],
    }
    fake_requests.response = _FakeResponse(payload, status_code=200)
    result = RdapEnricher().enrich(_ep())
    assert result.ok is True
    assert result.data.get("country") == "US"


def test_rdap_success_no_country_when_no_adr(
    fake_requests: _FakeRequests, fake_whois: _FakeWhoisModule
) -> None:
    """无 adr 的成功响应 → country 为 None，不虚构。"""
    fake_requests.response = _FakeResponse(_rdap_payload(), status_code=200)
    result = RdapEnricher().enrich(_ep())
    assert result.ok is True
    assert result.data.get("country") is None


def test_rdap_org_fallback_for_registrar(
    fake_requests: _FakeRequests, fake_whois: _FakeWhoisModule
) -> None:
    """registrar 实体只有 org（无 fn）时取 org。"""
    payload = {
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": [
                    "vcard",
                    [["org", {}, "text", "Registrar Org Ltd"]],
                ],
            }
        ],
    }
    fake_requests.response = _FakeResponse(payload, status_code=200)
    result = RdapEnricher().enrich(_ep())
    assert result.ok is True
    assert result.data["registrar"] == "Registrar Org Ltd"


# --- 404 / 无 RDAP → 回退 whois ------------------------------------------


def test_rdap_404_falls_back_to_whois(
    fake_requests: _FakeRequests, fake_whois: _FakeWhoisModule
) -> None:
    import requests as real_requests

    fake_requests.response = _FakeResponse(
        {},
        status_code=404,
        raise_for_status_exc=real_requests.HTTPError("404 Not Found"),
    )
    fake_whois.return_value = {
        "registrar": "WhoisFallback Reg",
        "registrant_name": "Zhang San",
        "creation_date": datetime(2020, 1, 2, 0, 0, 0),
        "country": "CN",
    }

    result = RdapEnricher().enrich(_ep())

    assert result.ok is True
    assert result.data["source"] == "whois-fallback"
    assert result.data["registrar"] == "WhoisFallback Reg"
    assert result.data["registrant"] == "Zhang San"
    assert result.data["created"] == "2020-01-02T00:00:00"
    # whois 确实被调用了一次。
    assert len(fake_whois.calls) == 1
    assert fake_whois.calls[0][0] == "pay.fraud-gw.com"


def test_rdap_network_error_falls_back_to_whois(
    fake_requests: _FakeRequests, fake_whois: _FakeWhoisModule
) -> None:
    fake_requests.raises = TimeoutError("rdap.org timed out")
    fake_whois.return_value = {"registrar": "Backup Reg"}
    result = RdapEnricher().enrich(_ep())
    assert result.ok is True
    assert result.data["source"] == "whois-fallback"
    assert result.data["registrar"] == "Backup Reg"


def test_both_rdap_and_whois_fail_returns_not_ok(
    fake_requests: _FakeRequests, fake_whois: _FakeWhoisModule
) -> None:
    fake_requests.raises = TimeoutError("rdap down")
    fake_whois.raises = TimeoutError("whois down")
    result = RdapEnricher().enrich(_ep())
    assert result.ok is False
    assert result.error
    assert result.data == {} or not any(result.data.values())


# --- 空域名（不触网）------------------------------------------------------


def test_empty_domain_short_circuits(
    fake_requests: _FakeRequests, fake_whois: _FakeWhoisModule
) -> None:
    result = RdapEnricher().enrich(Endpoint(value="   ", kind="domain"))
    assert result.ok is False
    assert result.error
    assert fake_requests.calls == []
    assert fake_whois.calls == []


# --- 缓存 -----------------------------------------------------------------


def test_rdap_result_written_to_cache(
    fake_requests: _FakeRequests, fake_whois: _FakeWhoisModule, _isolated_cache: Path
) -> None:
    fake_requests.response = _FakeResponse(_rdap_payload(), status_code=200)
    RdapEnricher().enrich(_ep("cache-me.example.com"))

    assert _isolated_cache.is_file()
    cache = json.loads(_isolated_cache.read_text(encoding="utf-8"))
    assert "cache-me.example.com" in cache
    assert cache["cache-me.example.com"]["registrar"] == "Example Registrar, LLC"
    assert cache["cache-me.example.com"]["source"] == "rdap"


def test_rdap_cache_hit_skips_network(
    fake_requests: _FakeRequests, fake_whois: _FakeWhoisModule
) -> None:
    fake_requests.response = _FakeResponse(_rdap_payload(), status_code=200)
    enr = RdapEnricher()

    first = enr.enrich(_ep("repeat.com"))
    assert first.ok is True
    assert len(fake_requests.calls) == 1

    # 第二次：命中缓存，不再触网。
    fake_requests.response = _FakeResponse(
        {"entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "SHOULD NOT BE USED"]]]}]},
        status_code=200,
    )
    second = enr.enrich(_ep("repeat.com"))
    assert second.ok is True
    assert second.data["registrar"] == "Example Registrar, LLC"
    assert len(fake_requests.calls) == 1


def test_rdap_expired_cache_triggers_requery(
    fake_requests: _FakeRequests, fake_whois: _FakeWhoisModule, _isolated_cache: Path
) -> None:
    """★codex B2：超 TTL 的缓存 → 重查，不永久返回旧注册方（域名易主场景）。"""
    fake_requests.response = _FakeResponse(_rdap_payload(), status_code=200)
    enr = RdapEnricher()
    enr.enrich(_ep("transfer.com"))
    assert len(fake_requests.calls) == 1
    cache = json.loads(_isolated_cache.read_text(encoding="utf-8"))
    assert cache["transfer.com"]["_cached_at"]
    cache["transfer.com"]["_cached_at"] = 0.0
    _isolated_cache.write_text(json.dumps(cache), encoding="utf-8")
    fake_requests.response = _FakeResponse(_rdap_payload(), status_code=200)
    enr.enrich(_ep("transfer.com"))
    assert len(fake_requests.calls) == 2, "过期 RDAP 缓存未触发重查"


def test_rdap_legacy_cache_without_timestamp_is_stale(
    fake_requests: _FakeRequests, fake_whois: _FakeWhoisModule, _isolated_cache: Path
) -> None:
    """★无 _cached_at 的旧缓存 → 判过期 → 重查；且 _cached_at 不泄进 result.data。"""
    _isolated_cache.parent.mkdir(parents=True, exist_ok=True)
    _isolated_cache.write_text(
        json.dumps({"old.com": {"registrar": "OLD-REG", "source": "rdap"}}), encoding="utf-8"
    )
    fake_requests.response = _FakeResponse(_rdap_payload(), status_code=200)
    r = RdapEnricher().enrich(_ep("old.com"))
    assert len(fake_requests.calls) == 1
    assert r.data["registrar"] == "Example Registrar, LLC"
    assert "_cached_at" not in r.data


def test_failed_query_not_cached(
    fake_requests: _FakeRequests, fake_whois: _FakeWhoisModule, _isolated_cache: Path
) -> None:
    fake_requests.raises = TimeoutError("rdap down")
    fake_whois.raises = TimeoutError("whois down")
    RdapEnricher().enrich(_ep("fail.com"))
    assert not _isolated_cache.exists()


def test_rdap_and_whois_errors_sanitize_exception_text(
    fake_requests: _FakeRequests,
    fake_whois: _FakeWhoisModule,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """RDAP 与 whois 异常原文（含 URL 与 token）不得进入 EnrichmentResult.error 或日志。"""
    canary = "https://user:SECRET@canary.example.test/rdap?token=TOKEN"
    fake_requests.raises = RuntimeError(canary)
    fake_whois.raises = TimeoutError(canary)
    caplog.set_level(logging.DEBUG, logger=rdap_mod.__name__)

    result = RdapEnricher().enrich(_ep("rdap-sanitize.example.test"))

    assert result.ok is False
    assert result.error
    combined = f"{result.error}\n{caplog.text}"
    for secret in ("user:SECRET", "canary.example.test", "token=TOKEN", canary):
        assert secret not in combined


@pytest.mark.parametrize("rdap_outcome", ["empty", "error"])
def test_cancel_during_rdap_stops_before_whois_fallback(
    monkeypatch: pytest.MonkeyPatch, fake_whois: _FakeWhoisModule, rdap_outcome: str,
) -> None:
    from fxapk.core import enrichment

    def _query_rdap(self: RdapEnricher, domain: str) -> dict:
        del self, domain
        enrichment._request_cancel()
        if rdap_outcome == "error":
            raise ValueError("rdap payload")
        return {}

    monkeypatch.setattr(RdapEnricher, "_query_rdap", _query_rdap)
    with enrichment._interruptible_sleep():
        try:
            with pytest.raises(KeyboardInterrupt):
                RdapEnricher().enrich(_ep())
        finally:
            enrichment._cancel_sleep.clear()
    assert fake_whois.calls == []


def test_cancel_before_legacy_whois_retry_skips_second_query(
    monkeypatch: pytest.MonkeyPatch, fake_whois: _FakeWhoisModule,
) -> None:
    from fxapk.core import enrichment
    from fxapk.enrichers.whois import query_whois

    def _legacy(domain: str, **kwargs: object) -> object:
        fake_whois.calls.append((domain, dict(kwargs)))
        enrichment._request_cancel()
        raise TypeError("unexpected keyword argument 'ignore_socket_errors'")

    monkeypatch.setattr(fake_whois, "whois", _legacy)
    with enrichment._interruptible_sleep():
        try:
            with pytest.raises(KeyboardInterrupt):
                query_whois("node.example.test")
        finally:
            enrichment._cancel_sleep.clear()
    assert len(fake_whois.calls) == 1

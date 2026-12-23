"""富化器 HTTP 响应体硬上限（codex 全库审计 P1）：防被劫持/异常源返回巨型 JSON 在 .json()/.text 前撑爆内存。"""

from __future__ import annotations

import pytest

from fxapk.enrichers import _http


class _FakeResp:
    """假 requests.Response：iter_content 产出可控字节，close 记录已关闭。"""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks
        self.closed = False

    def iter_content(self, _n: int):  # noqa: ANN201
        yield from self._chunks

    def close(self) -> None:
        self.closed = True


def test_cap_body_rejects_oversized_response() -> None:
    """流式累计超硬帽 → 抛 ResponseTooLarge 并中止连接（下载阶段就拦，不等 .json() 撑爆内存）。"""
    resp = _FakeResp([b"x" * 4] * 5)  # 共 20 字节
    with pytest.raises(_http.ResponseTooLarge):
        _http._cap_body(resp, 10)  # 上限 10 < 20 → 拒绝
    assert resp.closed  # 中止时关闭连接


def test_cap_body_accepts_within_limit_and_backfills_content() -> None:
    """限内响应正常回填 _content，让 resp.json()/.text 照常可用。"""
    resp = _FakeResp([b"hel", b"lo"])
    out = _http._cap_body(resp, 1000)
    assert out._content == b"hello"
    assert resp.closed


def test_capped_session_post_is_capped(monkeypatch) -> None:
    """★codex B1：CappedSession.post 同样流式限体（Quake 走 session.post，此前绕过帽）。"""
    captured: dict[str, object] = {}

    def _fake_super_post(self, url, **kwargs):  # noqa: ANN001, ANN202
        captured["stream"] = kwargs.get("stream")
        return _FakeResp([b"x" * 8] * 3)  # 24 字节

    import requests as _rq
    monkeypatch.setattr(_rq.Session, "post", _fake_super_post)
    monkeypatch.setattr(_http, "_MAX_RESPONSE_BYTES", 10)
    with pytest.raises(_http.ResponseTooLarge):
        _http.CappedSession().post("https://x")
    assert captured["stream"] is True  # 流式下载才能在灌爆前中止


def test_capped_post_helper_is_capped(monkeypatch) -> None:
    """★capped_post（ip-api /batch 等明文 POST 源用）流式限体。"""
    def _fake_post(url, **kwargs):  # noqa: ANN001, ANN202
        assert kwargs.get("stream") is True
        return _FakeResp([b"y" * 16] * 2)  # 32 字节
    monkeypatch.setattr(_http.requests, "post", _fake_post)
    monkeypatch.setattr(_http, "_MAX_RESPONSE_BYTES", 10)
    with pytest.raises(_http.ResponseTooLarge):
        _http.capped_post("http://ip-api.com/batch", json=[])


def test_capped_requests_shim_routes_get_and_post_through_cap() -> None:
    """★shim 的 .get/.post 就是 capped_get/capped_post——绑给富化器 requests 符号即全局限体。"""
    assert _http.capped_requests.get is _http.capped_get
    assert _http.capped_requests.post is _http.capped_post


def test_enricher_modules_bind_capped_requests() -> None:
    """★asn/dns/rdap/icp/_ipinfo 的模块级 requests 符号 = 有界 shim（生产联网即限体）。"""
    from fxapk.enrichers import _ipinfo, asn, dns, icp, rdap

    for mod in (asn, dns, icp, rdap, _ipinfo):
        assert mod.requests is _http.capped_requests, f"{mod.__name__} 未绑有界 shim"


class _RedirectClient:
    """假 client：首个响应给 302→Location，之后给 200。记录实际请求过的 URL。"""

    def __init__(self, location: str) -> None:
        self.location = location
        self.urls: list[str] = []
        self._served_redirect = False

    def get(self, url, **kwargs):  # noqa: ANN001, ANN201
        self.urls.append(url)
        if not self._served_redirect:
            self._served_redirect = True
            return _RedirResp(302, {"Location": self.location})
        return _RedirResp(200, {})


class _RedirResp:
    def __init__(self, status_code: int, headers: dict) -> None:
        self.status_code = status_code
        self.headers = headers


def test_guarded_get_blocks_redirect_to_metadata_endpoint() -> None:
    """★codex B3：重定向到云元数据/链路本地地址（169.254.169.254）被拒（SSRF 防护）。"""
    client = _RedirectClient("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(_http.SSRFBlocked):
        _http.guarded_get(client, "https://rdap.org/domain/example.com")
    # 初始 rdap.org 请求发出、但危险的重定向目标绝不请求
    assert client.urls == ["https://rdap.org/domain/example.com"]


def test_guarded_get_blocks_redirect_to_private_ip() -> None:
    """★重定向到内网私有地址（10.0.0.0/8）同样被拒。"""
    client = _RedirectClient("http://10.0.0.5/admin")
    with pytest.raises(_http.SSRFBlocked):
        _http.guarded_get(client, "https://rdap.org/domain/example.com")


def test_guarded_get_blocks_plain_http_redirect(monkeypatch) -> None:
    """★重定向必须保持 https——http 降级跳（哪怕目标是公网域名）一律拒收，
    防链路攻击者替换响应体。monkeypatch _host_is_public 隔离 scheme 检查，
    不靠 conftest 的 DNS 拦截碰巧抛错。"""
    monkeypatch.setattr(_http, "_host_is_public", lambda host: True)
    client = _RedirectClient("http://public-looking.example.com/x")
    with pytest.raises(_http.SSRFBlocked):
        _http.guarded_get(client, "https://rdap.org/domain/example.com")
    assert client.urls == ["https://rdap.org/domain/example.com"]


def test_guarded_get_returns_non_redirect_without_dns() -> None:
    """★非重定向响应直接返回，不对初始 URL 做 host 校验（离线 fake 不触 DNS）。"""
    client = _RedirectClient("unused")
    client._served_redirect = True  # 首个即 200
    resp = _http.guarded_get(client, "https://rdap.org/domain/example.com")
    assert resp.status_code == 200


def test_host_is_public_rejects_private_and_metadata() -> None:
    """★_host_is_public：字面私网/链路本地 IP 判不安全（无 DNS，字面 IP 直判）。"""
    assert _http._host_is_public("169.254.169.254") is False  # 云元数据
    assert _http._host_is_public("127.0.0.1") is False        # 环回
    assert _http._host_is_public("10.0.0.1") is False         # 私网
    assert _http._host_is_public("192.168.1.1") is False      # 私网
    # ★sfind-4430e03b：共享地址段与 IPv6 内嵌 IPv4 必须拒（is_global 白名单判据）。
    assert _http._host_is_public("100.64.0.1") is False       # CGNAT 100.64.0.0/10
    assert _http._host_is_public("::ffff:127.0.0.1") is False  # IPv4-mapped 环回
    assert _http._host_is_public("64:ff9b::a00:1") is False    # leak-scan: allow NAT64→内网 IPv4 判据测试字面量


def test_multisource_default_session_is_capped() -> None:
    """默认（未注入 session）用有界 CappedSession，生产富化走响应体硬帽。"""
    from fxapk.enrichers.multisource import RipeStatBgpEnricher

    assert isinstance(RipeStatBgpEnricher()._http, _http.CappedSession)


def test_injected_session_is_not_overridden() -> None:
    """注入的假 session 不被换成 CappedSession（测试可控响应，不受帽影响）。"""
    from fxapk.enrichers.multisource import RipeStatBgpEnricher

    sentinel = object()
    assert RipeStatBgpEnricher(session=sentinel)._http is sentinel


def test_guarded_get_pins_real_client_with_trust_env_false(monkeypatch) -> None:  # noqa: ANN001
    """真实 HTTP 客户端走 guarded_get 重定向链时，保留真实 Session.get，逐跳钉定 IP 并拦截超限 302。"""
    import io
    import requests as _rq

    from fxapk.config import fetch as fetchmod

    hops: list[dict[str, object]] = []
    real_build = fetchmod._build_guarded_session

    def _make_raw_resp(status_code: int, headers: dict[str, str], body: bytes) -> _rq.Response:
        resp = _rq.Response()
        resp.status_code = status_code
        resp.headers.update(headers)
        resp.raw = io.BytesIO(body)
        resp.encoding = "utf-8"
        resp._content = False  # type: ignore[assignment]
        resp._content_consumed = False  # type: ignore[attr-defined]
        return resp

    def _spy_build(pinned_hosts=None):  # noqa: ANN001, ANN202
        sess = real_build(pinned_hosts=pinned_hosts)
        assert sess is not None
        adapter = sess.get_adapter("https://rdap.example.test")
        entry: dict[str, object] = {"pinned_hosts": pinned_hosts, "trust_env": sess.trust_env}
        hops.append(entry)

        def _fake_send(request, **kwargs):  # noqa: ANN001, ANN202
            entry["url"] = request.url
            entry["stream"] = kwargs.get("stream")
            entry["proxies"] = kwargs.get("proxies")
            if "rdap.example.test" in (request.url or ""):
                return _make_raw_resp(302, {"Location": "https://reg.example.test/domain/x"}, b"redirect")
            return _make_raw_resp(200, {}, b'{"ok":true}')

        monkeypatch.setattr(adapter, "send", _fake_send)
        return sess

    ip_map = {
        "rdap.example.test": ["8.8.8.8"],
        "reg.example.test": ["8.8.4.4"],
        "big302.example.test": ["8.8.8.8"],
    }
    def _in_memory_request(self, method, url, **kw):  # noqa: ANN001, ANN202
        prep = self.prepare_request(_rq.Request(method, url, headers=kw.get("headers"), params=kw.get("params")))
        settings = self.merge_environment_settings(prep.url, kw.get("proxies") or {}, kw.get("stream"), kw.get("verify"), kw.get("cert"))
        return self.send(prep, timeout=kw.get("timeout"), allow_redirects=kw.get("allow_redirects", True), **settings)

    monkeypatch.setattr(_rq.Session, "request", _in_memory_request)
    monkeypatch.setattr(_http, "_resolve_public_ips", lambda host: list(ip_map.get(host, [])))
    monkeypatch.setattr(_http, "_build_guarded_session", _spy_build)
    resp = _http.guarded_get(
        _http.capped_requests,
        "https://rdap.example.test/domain/x",
        proxies={"https": "http://127.0.0.1:9"},
        stream=False,
    )
    assert resp._content == b'{"ok":true}'
    assert hops == [
        {
            "pinned_hosts": {"rdap.example.test": ("8.8.8.8",)},
            "trust_env": False,
            "url": "https://rdap.example.test/domain/x",
            "stream": True,
            "proxies": {},
        },
        {
            "pinned_hosts": {"reg.example.test": ("8.8.4.4",)},
            "trust_env": False,
            "url": "https://reg.example.test/domain/x",
            "stream": True,
            "proxies": {},
        },
    ]

    # 超限 302 响应体在 _cap_body 前不得被 resolve_redirects 隐式预读进内存。
    class _TrackingRaw(io.BytesIO):
        def __init__(self, data: bytes) -> None:
            super().__init__(data)
            self.reads: list[int] = []

        def read(self, size: int = -1) -> bytes:
            chunk = super().read(size)
            self.reads.append(len(chunk))
            return chunk

    tracked = _TrackingRaw(b"Z" * 100_000)

    def _big302_build(pinned_hosts=None):  # noqa: ANN001, ANN202
        sess = real_build(pinned_hosts=pinned_hosts)
        assert sess is not None
        adapter = sess.get_adapter("https://big302.example.test")

        def _fake_big_send(request, **kwargs):  # noqa: ANN001, ANN202
            r = _make_raw_resp(302, {"Location": "https://reg.example.test/next"}, b"")
            r.raw = tracked
            return r

        monkeypatch.setattr(adapter, "send", _fake_big_send)
        return sess

    monkeypatch.setattr(_http, "_MAX_RESPONSE_BYTES", 16)
    monkeypatch.setattr(_http, "_build_guarded_session", _big302_build)
    with pytest.raises(_http.ResponseTooLarge):
        _http.guarded_get(_http.capped_requests, "https://big302.example.test/r")
    assert sum(tracked.reads) < 100_000


def test_guarded_get_mock_session_spec_triggers_zero_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """Mock(spec=requests.Session) 不得被误判为真实会话，首跳保持零 DNS 解析。"""
    from unittest.mock import Mock

    import requests

    def _forbid_dns(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise AssertionError("offline Mock(spec=Session) must not resolve DNS")

    monkeypatch.setattr(_http.socket, "getaddrinfo", _forbid_dns)
    fake_resp = requests.Response()
    fake_resp.status_code = 200
    fake_resp._content = b"ok"
    mock_session = Mock(spec=requests.Session)
    mock_session.get.return_value = fake_resp
    assert _http._is_real_http_client(mock_session) is False
    with requests.Session() as real_session:
        assert _http._is_real_http_client(real_session) is True
    got = _http.guarded_get(mock_session, "https://offline-mock.example.test/ok")
    assert got is fake_resp


class _CountingResp(_FakeResp):
    """逐块产出时记录已读块数；读出第一块时由回调请求取消。"""

    def __init__(self, chunks: list[bytes], after_first) -> None:  # noqa: ANN001
        super().__init__(chunks)
        self.read = 0
        self._after_first = after_first

    def iter_content(self, _n: int):  # noqa: ANN201
        for chunk in self._chunks:
            self.read += 1
            if self.read == 1:
                self._after_first()
            yield chunk


def test_capped_request_sends_nothing_after_cancel_in_enrichment_window() -> None:
    from fxapk.core import enrichment

    sent: list[object] = []

    def _sender(url, **kwargs):  # noqa: ANN001, ANN202
        sent.append(url)
        return _FakeResp([b"{}"])

    with enrichment._interruptible_sleep():
        enrichment._request_cancel()
        try:
            with pytest.raises(KeyboardInterrupt):
                _http._capped_request(_sender, "https://api.example.test/v1")
        finally:
            enrichment._cancel_sleep.clear()
    assert sent == []


def test_capped_request_ignores_cancel_flag_outside_enrichment_window() -> None:
    from fxapk.core import enrichment

    sent: list[object] = []

    def _sender(url, **kwargs):  # noqa: ANN001, ANN202
        sent.append(url)
        return _FakeResp([b"{}"])

    enrichment._request_cancel()
    try:
        out = _http._capped_request(_sender, "https://api.example.test/v1")
    finally:
        enrichment._cancel_sleep.clear()
    assert sent == ["https://api.example.test/v1"]
    assert out._content == b"{}"


def test_cap_body_stops_reading_chunks_after_cancel_and_closes() -> None:
    from fxapk.core import enrichment

    resp = _CountingResp([b"a" * 4, b"b" * 4, b"c" * 4], enrichment._request_cancel)
    with enrichment._interruptible_sleep():
        try:
            with pytest.raises(KeyboardInterrupt):
                _http._cap_body(resp, 1000)  # type: ignore[arg-type]
        finally:
            enrichment._cancel_sleep.clear()
    assert resp.read == 1
    assert resp.closed


def test_request_error_after_cancel_surfaces_as_cancel_not_provider_error() -> None:
    import requests as _rq

    from fxapk.core import enrichment

    def _sender(url, **kwargs):  # noqa: ANN001, ANN202
        enrichment._request_cancel()
        raise _rq.ConnectionError("connection reset")

    with enrichment._interruptible_sleep():
        try:
            with pytest.raises(KeyboardInterrupt):
                _http._capped_request(_sender, "https://api.example.test/v1")
        finally:
            enrichment._cancel_sleep.clear()


def test_body_read_error_after_cancel_surfaces_as_cancel_and_closes() -> None:
    import requests as _rq

    from fxapk.core import enrichment

    class _BrokenResp(_FakeResp):
        def iter_content(self, _n: int):  # noqa: ANN201
            yield b"a"
            enrichment._request_cancel()
            raise _rq.exceptions.ChunkedEncodingError("truncated")

    resp = _BrokenResp([])
    with enrichment._interruptible_sleep():
        try:
            with pytest.raises(KeyboardInterrupt):
                _http._cap_body(resp, 1000)  # type: ignore[arg-type]
        finally:
            enrichment._cancel_sleep.clear()
    assert resp.closed


@pytest.mark.parametrize("tail", ["eof", "oversized"])
def test_cancel_during_chunk_read_wins_over_eof_and_size_cap(tail: str) -> None:
    from fxapk.core import enrichment

    class _Resp(_FakeResp):
        def iter_content(self, _n: int):  # noqa: ANN201
            yield b"a"
            enrichment._request_cancel()
            if tail == "oversized":
                yield b"x" * 64

    resp = _Resp([])
    with enrichment._interruptible_sleep():
        try:
            with pytest.raises(KeyboardInterrupt):
                _http._cap_body(resp, 16)  # type: ignore[arg-type]
        finally:
            enrichment._cancel_sleep.clear()
    assert resp.closed


def test_guarded_get_cancel_during_dns_preresolution_is_not_reported_as_unresolvable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from fxapk.core import enrichment

    def _resolve(host: str) -> list[str]:
        del host
        enrichment._request_cancel()
        return []

    monkeypatch.setattr(_http, "_resolve_public_ips", _resolve)
    with enrichment._interruptible_sleep():
        try:
            with pytest.raises(KeyboardInterrupt):
                _http.guarded_get(_http.capped_requests, "https://rdap.example.test/domain/x.test", timeout=5)
        finally:
            enrichment._cancel_sleep.clear()


def test_cancel_wins_over_local_rate_limit_rejection(monkeypatch: pytest.MonkeyPatch) -> None:
    from contextlib import contextmanager

    from fxapk.core import enrichment
    from fxapk.enrichers._rate_limit import RequestThrottled

    @contextmanager
    def _rejecting_slot(url, *, allow_redirects):  # noqa: ANN001, ANN202
        del url, allow_redirects
        raise RequestThrottled("local_rate_limit_wait_exceeded")
        yield None

    monkeypatch.setattr(_http, "request_slot", _rejecting_slot)
    with enrichment._interruptible_sleep():
        enrichment._request_cancel()
        try:
            with pytest.raises(KeyboardInterrupt):
                _http._capped_request(lambda url, **kwargs: _FakeResp([b"{}"]), "https://api.example.test/v1")
        finally:
            enrichment._cancel_sleep.clear()


def test_cancel_while_acquiring_rate_slot_sends_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    from contextlib import contextmanager

    from fxapk.core import enrichment

    @contextmanager
    def _slot_then_cancel(url, *, allow_redirects):  # noqa: ANN001, ANN202
        del url, allow_redirects
        enrichment._request_cancel()
        yield None

    sent: list[object] = []

    def _sender(url, **kwargs):  # noqa: ANN001, ANN202
        sent.append(url)
        return _FakeResp([b"{}"])

    monkeypatch.setattr(_http, "request_slot", _slot_then_cancel)
    with enrichment._interruptible_sleep():
        try:
            with pytest.raises(KeyboardInterrupt):
                _http._capped_request(_sender, "https://api.example.test/v1")
        finally:
            enrichment._cancel_sleep.clear()
    assert sent == []


def test_cap_body_reads_nothing_when_already_cancelled() -> None:
    from fxapk.core import enrichment

    resp = _CountingResp([b"a" * 4, b"b" * 4], lambda: None)
    with enrichment._interruptible_sleep():
        enrichment._request_cancel()
        try:
            with pytest.raises(KeyboardInterrupt):
                _http._cap_body(resp, 1000)  # type: ignore[arg-type]
        finally:
            enrichment._cancel_sleep.clear()
    assert resp.read == 0
    assert resp.closed


def test_guarded_get_does_not_resolve_when_already_cancelled(monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.core import enrichment

    resolved: list[str] = []
    monkeypatch.setattr(_http, "_resolve_public_ips", lambda host: resolved.append(host) or [])
    with enrichment._interruptible_sleep():
        enrichment._request_cancel()
        try:
            with pytest.raises(KeyboardInterrupt):
                _http.guarded_get(_http.capped_requests, "https://rdap.example.test/domain/x.test", timeout=5)
        finally:
            enrichment._cancel_sleep.clear()
    assert resolved == []

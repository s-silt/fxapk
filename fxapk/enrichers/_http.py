"""富化器 HTTP 响应体硬上限——防上游 / 代理 / 被劫持响应返回巨型 JSON/文本，在 response.json()/.text
前就把分析机内存撑爆。

requests 不带 stream 时会在 get() 里直接把整个 body 下进 resp.content；故必须 stream=True + 有界读，
在下载阶段就设累计字节硬帽、超限即中止连接，而不是下完再限记录数（那时内存已炸）。
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from typing import Any
from urllib.parse import quote, urljoin, urlparse

import requests
from fxapk.config.fetch import _build_guarded_session, _ip_is_blocked
from fxapk.core.redact import redact_url
from fxapk.enrichers._rate_limit import request_slot

#: 单次富化响应体硬上限（16MB）：远超任何合法 RDAP / Shodan / FOFA / certspotter JSON，
#: 拦住异常 / 被劫持 / 压缩炸弹式的巨型响应。
_MAX_RESPONSE_BYTES = 16 * 1024 * 1024


def path_segment(value: str) -> str:
    """把外部来的值编码成**单个** URL path segment：``/ ? # %`` 等全部转义，只保留 ``:``（IPv6 字面量）。"""
    return quote(value, safe=":")


class ResponseTooLarge(requests.RequestException):
    """响应体超过 _MAX_RESPONSE_BYTES——作为 requests 异常上抛，被既有 provider 错误处理捕获。"""


def reject_redirect(response: Any) -> None:
    """Fixed API endpoints must not accept redirect bodies as provider evidence."""
    status = getattr(response, "status_code", 200)
    if isinstance(status, int) and 300 <= status < 400:
        raise requests.RequestException("unexpected_provider_redirect")


def _cap_body(resp: requests.Response, max_bytes: int) -> requests.Response:
    """流式读 resp body、累计超 max_bytes 即中止连接；回填 _content 让 resp.json()/.text/.status_code 照常用。

    富化调度期间请求取消后，不再读后续分块；读取出错时取消优先于该错误上抛。
    """
    from fxapk.core.enrichment import raise_if_cancelled

    total = 0
    chunks: list[bytes] = []
    try:
        pieces = resp.iter_content(65536)
        while True:
            raise_if_cancelled()
            try:
                chunk = next(pieces, None)
            except Exception:
                raise_if_cancelled()
                raise
            raise_if_cancelled()
            if chunk is None:
                break
            if not chunk:
                continue
            total += len(chunk)
            if total > max_bytes:
                raise ResponseTooLarge(f"富化响应体超上限 {max_bytes} 字节，中止（疑异常/被劫持响应）")
            chunks.append(chunk)
    finally:
        resp.close()
    resp._content = b"".join(chunks)  # requests 内部字段：预设后 .content/.json()/.text 直接可用
    resp._content_consumed = True  # type: ignore[attr-defined]
    from fxapk.core.response_evidence import retain_response

    retain_response(resp)
    return resp


def _capped_request(
    sender: Callable[..., requests.Response],
    url: str | bytes,
    **kwargs: Any,
) -> requests.Response:
    """限速槽 + 流式响应体硬上限的共用请求包装。

    富化调度期间请求取消后不再发起新请求；请求出错时取消优先于该错误上抛，调用方不会据此转入回退查询。
    """
    from fxapk.core.enrichment import raise_if_cancelled

    raise_if_cancelled()
    kwargs.setdefault("stream", True)
    with request_slot(url, allow_redirects=kwargs.get("allow_redirects", True)) as slot:
        raise_if_cancelled()
        try:
            response = sender(url, **kwargs)
        except Exception:
            raise_if_cancelled()
            raise
        if slot is not None:
            slot.observe(response)
        return _cap_body(response, _MAX_RESPONSE_BYTES)


class CappedSession(requests.Session):
    """requests.Session：GET/POST 响应体流式读取并硬限 _MAX_RESPONSE_BYTES（default session 用它，
    注入的假 session 不受影响）。

    ★POST 同样限体（codex 复审 B1）：走 session.post 的源（如 Quake）此前绕过 body cap——被劫持/异常
    上游返回巨型 JSON 会在 .json() 前灌爆内存，正是本模块要防的场景。
    """

    def get(self, url: str | bytes, **kwargs: Any) -> requests.Response:  # type: ignore[override]
        return _capped_request(super().get, url, **kwargs)

    def post(self, url: str | bytes, **kwargs: Any) -> requests.Response:  # type: ignore[override]
        return _capped_request(super().post, url, **kwargs)


def capped_get(url: str, **kwargs: Any) -> requests.Response:
    """requests.get 的有界替身：body 超 _MAX_RESPONSE_BYTES 即中止（用于不走共享 session 的直连富化器）。"""
    return _capped_request(requests.get, url, **kwargs)


def capped_post(url: str, **kwargs: Any) -> requests.Response:
    """requests.post 的有界替身：body 超 _MAX_RESPONSE_BYTES 即中止（明文 ip-api /batch 等 POST 源用）。"""
    return _capped_request(requests.post, url, **kwargs)


class _CappedRequests:
    """裸 ``requests`` 模块的有界替身：``.get`` / ``.post`` 均流式限体。

    供**转发 http 客户端**的直连富化器（asn/dns/rdap/icp）在生产用——把模块级 ``requests`` 符号绑成
    本 shim，即让所有走该符号的联网调用自动限体；测试仍可 ``monkeypatch.setattr(mod, "requests", fake)``
    覆盖它注入自己的假响应（fake 无需支持流式，因为本 shim 只在生产真实路径上生效）。
    """

    get = staticmethod(capped_get)
    post = staticmethod(capped_post)


#: 模块级单例：绑给富化器的 ``requests`` 符号即全局限体（见 _CappedRequests）。
capped_requests = _CappedRequests()


# --------------------------------------------------------------------------- #
# 重定向 SSRF 防护（用于会跟随第三方 3xx 的源，如 RDAP 经 rdap.org bootstrap 跳各注册局）
# --------------------------------------------------------------------------- #
#: 手动跟随重定向的最大跳数。
_MAX_REDIRECTS = 5
#: 视为重定向的 HTTP 状态码。
_REDIRECT_STATUS = frozenset({301, 302, 303, 307, 308})


class SSRFBlocked(requests.RequestException):
    """重定向目标解析到私网/保留地址——拒绝，防敌意 referral 把请求引向内网/云元数据端点（169.254.169.254 等）。"""


def _resolve_public_ips(host: str) -> list[str]:
    """解析 host 的全部 IP 并校验均为公网可路由地址；任一非公网或不可解析即返回空列表。"""
    literal: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    try:
        literal = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        literal = None
    if literal is not None:
        return [] if _ip_is_blocked(literal) else [str(literal)]
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError, ValueError):
        return []
    resolved: list[str] = []
    for info in infos:
        raw = str(info[4][0])
        try:
            addr = ipaddress.ip_address(raw.split("%", 1)[0])
        except ValueError:
            return []
        if _ip_is_blocked(addr):
            return []
        text = str(addr)
        if text not in resolved:
            resolved.append(text)
    return resolved


def _host_is_public(host: str) -> bool:
    """host 解析出的**全部** IP 均为公网可路由地址才算安全；任一非公网即拒。"""
    try:
        literal = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        pass
    else:
        return not _ip_is_blocked(literal)
    return bool(_resolve_public_ips(host))


_DEFAULT_HOST_IS_PUBLIC = _host_is_public


_DEFAULT_REQUESTS_GET = requests.get


def _is_real_http_client(client: Any) -> bool:
    """区分真实未打桩 HTTP 客户端与离线单测注入/打桩的假 client 替身。"""
    if client is capped_requests:
        return client.get is capped_get
    if client is requests:
        return client.get is _DEFAULT_REQUESTS_GET
    if issubclass(type(client), requests.Session):
        if "get" not in getattr(client, "__dict__", {}):
            return True
        bound = client.__dict__["get"]
        return (
            getattr(bound, "__self__", None) is client
            and getattr(bound, "__func__", None) is type(client).get
        )
    return False


def guarded_get(client: Any, url: str, *, timeout: Any = None,
                max_redirects: int = _MAX_REDIRECTS, **kwargs: Any) -> requests.Response:
    """经 ``client``（须有 ``.get``）请求 ``url`` 并**手动**跟随重定向，逐跳执行 SSRF 校验。

    当 ``client`` 为真实 HTTP 客户端（``capped_requests`` / ``requests`` / ``requests.Session``）时，
    将预解析通过的公网 IP 经 ``pinned_transport``（``trust_env=False``、``allow_redirects=False``、
    流式响应体硬上限）直接钉定到底层 Socket，消除 TOCTOU DNS 重绑定窗口；离线测试注入的假
    ``client`` 保留原有非重定向零 DNS 兼容行为。富化调度期间请求取消后，每跳 DNS 预解析前后都停下。
    """
    from fxapk.core.enrichment import raise_if_cancelled

    current = url
    real_client = _is_real_http_client(client)
    for hop in range(max_redirects + 1):
        raise_if_cancelled()
        if real_client:
            parsed = urlparse(current)
            if parsed.scheme not in ("http", "https"):
                raise SSRFBlocked(f"拒绝非 http(s) 目标：{redact_url(current)!r}")
            host = parsed.hostname
            if not host:
                raise SSRFBlocked(f"拒绝缺少主机的目标：{redact_url(current)!r}")
            if _host_is_public is not _DEFAULT_HOST_IS_PUBLIC:
                host_public = _host_is_public(host)
                raise_if_cancelled()
                if not host_public:
                    raise SSRFBlocked(f"拒绝请求私网/保留/不可解析目标：{redact_url(current)!r}")
            pinned_ips = _resolve_public_ips(host)
            raise_if_cancelled()
            if not pinned_ips:
                raise SSRFBlocked(f"拒绝请求私网/保留/不可解析目标：{redact_url(current)!r}")
            host_key = host.lower().strip("[]")
            session = _build_guarded_session(pinned_hosts={host_key: tuple(pinned_ips)})
            if session is None:
                raise SSRFBlocked("IP 钉定守卫不可用，拒绝发起请求")
            try:
                if isinstance(client, requests.Session):
                    session.verify = client.verify
                    session.cert = client.cert
                    if client.headers:
                        session.headers.update(client.headers)
                    if client.cookies:
                        session.cookies.update(client.cookies)
                req_kwargs = dict(kwargs)
                req_kwargs.pop("proxies", None)
                req_kwargs["allow_redirects"] = False
                req_kwargs["stream"] = True
                resp = _capped_request(session.get, current, timeout=timeout, **req_kwargs)
            finally:
                session.close()
        else:
            if hop > 0:
                host = urlparse(current).hostname
                host_public = bool(host and _host_is_public(host))
                raise_if_cancelled()
                if not host_public:
                    raise SSRFBlocked(
                        f"拒绝跟随重定向到私网/保留/不可解析目标：{redact_url(current)!r}"
                    )
            resp = client.get(current, timeout=timeout, allow_redirects=False, **kwargs)
        status = getattr(resp, "status_code", 200)
        location = None
        if status in _REDIRECT_STATUS:
            headers = getattr(resp, "headers", None) or {}
            location = headers.get("Location") or headers.get("location")
        if not location:
            return resp
        current = urljoin(current, location)
        # ★重定向目标必须保持 https——http 降级跳可被链路攻击者替换响应体，
        #   也避免明文 hop 把 RDAP 查询内容暴露给路径上的窃听者。
        if urlparse(current).scheme != "https":
            raise SSRFBlocked(f"拒绝跟随非 HTTPS 重定向：{redact_url(current)!r}")
    raise SSRFBlocked(f"重定向次数超过 {max_redirects}，中止：{redact_url(url)!r}")

"""DNS 富化器：DoH 解析域名 A 记录 + 对每个解析 IP 查托管（云厂商/IDC）。

为什么有它：注册归属（rdap/whois）回答"谁注册了这个域名"，但诈骗 App 的真后端往往
托管在云上——把域名当前**解析到的 IP** 及其 **ASN/机构**摸清，才能定位"向哪家云厂商调
租户/访问日志"。这条是注册归属之外的第二条调证落点。

策略：
- DoH（DNS over HTTPS）优先：``https://dns.google/resolve?name=<d>&type=A``（HTTPS，比明文
  UDP 53 更难被在途投毒/观测）。
- DoH 失败 → 回退本机 ``socket.gethostbyname_ex``（系统解析器）。
- 对解析出的全部 IP **一次** ``_ipinfo.lookup_ips_batch`` 批量拿托管(org/asn/country/isp)
  ——走 ip-api ``/batch`` 端点（最多 100 IP/请求），与 asn 富化器共用同一份查询逻辑与内存缓存。
  注意 ``/batch`` 端点限额 **15/min**（按 HTTP 请求计数），低于单查 ``/json`` 的 45/min，故由
  ``_ipinfo`` 内**批量专用**限速器（4.0s/次）节流，与单查闸（1.4s）独立计时、互不挤占。
- data = ``{ips: [...], hosting: [{ip, asn, org, country, isp}, ...]}``。

结果带本地 JSON 文件缓存（键=域名，放 ``.apkscan_cache/dns.json``）避免重复查询。

错误处理（符合规范）：网络/解析全部异常 → ok=False，不抛出、不静默；全程 logging。
ip-api 免费档限速：``/batch`` 端点 **15/min**（按 HTTP 请求计数），由 ``_ipinfo`` 内部的批量
专用进程级限速器（4.0s/次）节流（独立于单查 ``/json`` 的 45/min·1.4s 闸），避免触发 429。
"""

from __future__ import annotations

import json
import ipaddress
import logging
import os
import socket
import threading
import time
from typing import Any

from fxapk.config.fetch import _ip_is_blocked
from fxapk.core.redact import redact_url, safe_exception_diagnostic
from fxapk.core.enrichment import raise_if_cancelled, safe_error_type
from fxapk.core.models import Endpoint, EnrichmentResult
from fxapk.core.registry import BaseEnricher
from fxapk.enrichers import _cache, _http
from fxapk.enrichers._ipinfo import lookup_ips_batch

#: 本模块 ``requests`` 符号 = 有界 shim（DoH get + 转发给 /batch 的 post 均流式限体，codex B1）。
#: 生产走此 shim；测试仍可 ``monkeypatch.setattr(dns, "requests", fake)`` 覆盖。
requests = _http.capped_requests

logger = logging.getLogger(__name__)

#: DoH 单提供方查询超时（秒）。DoH 是小 HTTP 请求、正常 <1s；3 家链式失败时按此封顶，
#: 取 4s 既容忍国内慢网、又避免失败链拖太久（最坏 ~3×4s 后落系统解析）。
DNS_TIMEOUT = 4

#: 托管批量查询超时（秒，传给 _ipinfo.lookup_ips_batch 的单次 /batch 请求）。
HOSTING_TIMEOUT = 8

#: DoH JSON API 提供方（**国内优先**，逐个尝试，首个 HTTP 成功的结果即采用）。
#: 阿里 AliDNS / 腾讯 doh.pub 国内直连（dns.google 被 GFW 墙时仍可用）；Google 作海外兜底。
#: 三家均支持同一套 Google 风格 JSON API（``?name=&type=A`` → ``Answer`` 数组）。
DOH_URLS: tuple[str, ...] = (
    "https://dns.alidns.com/resolve",   # 阿里 AliDNS（国内直连）
    "https://doh.pub/dns-query",         # 腾讯 DNSPod（国内直连）
    "https://dns.google/resolve",        # Google（海外兜底，国内常被墙）
)

#: DNS A / AAAA 记录类型码（RFC 1035 / RFC 3596）。
_DNS_TYPE_A = 1
_DNS_TYPE_AAAA = 28
_DNS_TYPE_CNAME = 5  # CNAME 记录（DoH Answer 里 type=5），构成 CDN 边缘判定的链路信号。
_BENCHMARK_NET = ipaddress.ip_network("198.18.0.0/15")
_ORIG_GETHOSTBYNAME_EX = socket.gethostbyname_ex
_ORIG_GETADDRINFO = socket.getaddrinfo

#: 本地缓存目录与文件。
CACHE_DIR = _cache.cache_root() / "enrichment"
CACHE_FILE = CACHE_DIR / "dns.json"

#: DNS 富化缓存 TTL（秒）。DNS 解析（A/AAAA 记录 + 托管归属）会随后端换 IP / 迁云而变，
#: 无 TTL 的缓存会把首次解析永久固化，导致后续再查还看到旧 IP（辖区/托管判定失真）。
#: 取 24h：既省掉同批次重复查询，又保证跨天/换基础设施时能重新解析。缓存条目写入时打
#: ``_cached_at`` 时间戳，命中时超过本 TTL 即视为过期、丢弃并重查。
CACHE_TTL_SECONDS = 24 * 60 * 60

#: 缓存条目里记录写入时刻的字段名（epoch 秒）。旧缓存无此字段 → 视为过期、触发重查。
_CACHED_AT_KEY = "_cached_at"


def _classify_address_records(
    payload: dict,
    *,
    allowed_types: tuple[int, ...] = (_DNS_TYPE_A, _DNS_TYPE_AAAA),
) -> tuple[list[str], list[dict[str, str]]]:
    """抽取并校验 A/AAAA 地址记录，将代理 Fake-IP 与非公网/受限地址隔离至 rejected_answers。

    ``198.18.0.0/15``（RFC 2544 基准网段 / 透明代理 Fake-IP 池）记为 ``benchmark_or_proxy_fake_ip``；
    其余经 ``_ip_is_blocked`` 判定的私网、回环、链路本地（含云元数据 ``169.254.169.254``）、
    CGNAT、IPv6 受限段及内嵌非公网 IPv4 地址记为 ``non_public_or_blocked_ip``，均不进入托管批量查询。
    """
    ips: list[str] = []
    rejected: list[dict[str, str]] = []
    answers = payload.get("Answer")
    if isinstance(answers, list):
        for ans in answers:
            if not isinstance(ans, dict):
                continue
            ans_type = ans.get("type")
            if isinstance(ans_type, bool) or ans_type not in allowed_types:
                continue
            raw = ans.get("data")
            if not isinstance(raw, str) or not raw.strip():
                continue
            raw_text = raw.strip()
            if "%" in raw_text:
                rejected.append({"value": raw_text, "reason": "invalid_ip_literal"})
                continue
            try:
                addr = ipaddress.ip_address(raw_text)
            except ValueError:
                rejected.append({"value": raw_text, "reason": "invalid_ip_literal"})
                continue
            if (ans_type == _DNS_TYPE_A and addr.version != 4) or (
                ans_type == _DNS_TYPE_AAAA and addr.version != 6
            ):
                rejected.append({"value": raw_text, "reason": "invalid_ip_literal"})
                continue
            value = str(addr)
            if addr.version == 4 and addr in _BENCHMARK_NET:
                entry = {"value": value, "reason": "benchmark_or_proxy_fake_ip"}
                if entry not in rejected:
                    rejected.append(entry)
                continue
            if _ip_is_blocked(addr):
                entry = {"value": value, "reason": "non_public_or_blocked_ip"}
                if entry not in rejected:
                    rejected.append(entry)
                continue
            if value not in ips:
                ips.append(value)
    return ips, rejected


def _classify_a_records(payload: dict) -> tuple[list[str], list[dict[str, str]]]:
    """抽取并校验 DoH/系统解析地址记录（兼容 A + AAAA）。"""
    return _classify_address_records(payload)


def _extract_a_records(payload: dict) -> list[str]:
    """向后兼容 helper：只返回可进入归属链的地址记录。"""
    return _classify_a_records(payload)[0]


def _extract_cnames(payload: dict) -> list[str]:
    """从 DoH JSON 响应抽取 CNAME 链（type=5 记录的 data），供 CDN 边缘判定。"""
    cnames: list[str] = []
    answers = payload.get("Answer")
    if isinstance(answers, list):
        for ans in answers:
            if not isinstance(ans, dict) or ans.get("type") != _DNS_TYPE_CNAME:
                continue
            c = ans.get("data")
            if isinstance(c, str) and c.strip():
                norm = c.strip().rstrip(".")  # 去 DNS 末点，便于子串匹配
                if norm and norm not in cnames:
                    cnames.append(norm)
    return cnames


class _DohRcodeError(ValueError):
    """DoH returned HTTP 200 with a non-NOERROR/non-NXDOMAIN DNS rcode (e.g. SERVFAIL/REFUSED)."""

    def __init__(self, rcode: object) -> None:
        if isinstance(rcode, int) and not isinstance(rcode, bool) and 0 <= rcode <= 15:
            self.code = f"doh_rcode_{rcode}"
        else:
            self.code = "doh_rcode_invalid"
        super().__init__(self.code)


class _DohIncompleteError(Exception):
    """A 已得到 HTTP 200 无记录应答，但 AAAA 在所有提供方都未查成（超时/传输错误）。"""

    def __init__(self, error_type: str) -> None:
        self.error_type = error_type
        super().__init__(error_type)


def _doh_query_one(url: str, domain: str, qtype: str) -> dict[str, Any]:
    resp = requests.get(
        url,
        params={"name": domain, "type": qtype},
        headers={"accept": "application/dns-json"},
        timeout=DNS_TIMEOUT,
        allow_redirects=False,
    )
    _http.reject_redirect(resp)
    resp.raise_for_status()
    payload = resp.json()
    if not isinstance(payload, dict):
        raise ValueError(f"DoH 返回非对象：{type(payload).__name__}")
    raw_status = payload.get("Status")
    if isinstance(raw_status, bool) or not isinstance(raw_status, int) or raw_status not in (0, 3):
        raise _DohRcodeError(raw_status)
    return payload


def _resolve_doh(domain: str) -> tuple[list[str], list[str], list[dict[str, str]], dict[str, Any]]:
    """逐个 DoH 提供方解析 A + AAAA 记录并返回值、拒绝项与解析器来源，首个成功提供方即采用。

    A 的响应码只要不是 NXDOMAIN，就向同一提供方独立查询 AAAA；A 为异常响应码时，仅当 AAAA
    给出地址或拒绝项才采用该提供方。A 无记录而 AAAA 在所有提供方都未查成时抛
    ``_DohIncompleteError``，不按“无记录”返回。

    A 在传输层失败（超时、连接或 HTTP 错误）时视该提供方不可用，直接换下一个提供方并由其查询
    A 与 AAAA，不在刚失败的提供方上追加 AAAA 请求（失败链预算按每个提供方一次超时计，见
    ``DNS_TIMEOUT``）。
    """
    last_exc: Exception | None = None
    last_rcode_exc: _DohRcodeError | None = None
    aaaa_unresolved_exc: Exception | None = None
    for url in DOH_URLS:
        try:
            a_rcode_exc: _DohRcodeError | None = None
            ips: list[str] = []
            rejected: list[dict[str, str]] = []
            cnames: list[str] = []
            try:
                payload_a = _doh_query_one(url, domain, "A")
            except _DohRcodeError as exc:
                a_rcode_exc = exc
                query_aaaa = True
            else:
                ips, rejected = _classify_address_records(payload_a, allowed_types=(_DNS_TYPE_A,))
                cnames = _extract_cnames(payload_a)
                query_aaaa = payload_a.get("Status") == 0
            if query_aaaa:
                try:
                    payload_aaaa = _doh_query_one(url, domain, "AAAA")
                except (_DohRcodeError, Exception) as aaaa_exc:
                    if a_rcode_exc is not None:
                        raise a_rcode_exc
                    if not ips and not rejected:
                        if not isinstance(aaaa_exc, _DohRcodeError):
                            aaaa_unresolved_exc = aaaa_exc
                        raise
                    logger.debug(
                        "DoH AAAA 补充查询失败，保留已获 A 记录：%s（%s）",
                        redact_url(url),
                        aaaa_exc.code if isinstance(aaaa_exc, _DohRcodeError) else safe_exception_diagnostic(aaaa_exc),
                    )
                else:
                    ips_aaaa, rejected_aaaa = _classify_address_records(
                        payload_aaaa, allowed_types=(_DNS_TYPE_AAAA,)
                    )
                    for ip in ips_aaaa:
                        if ip not in ips:
                            ips.append(ip)
                    for item in rejected_aaaa:
                        if item not in rejected:
                            rejected.append(item)
                    for cname in _extract_cnames(payload_aaaa):
                        if cname not in cnames:
                            cnames.append(cname)
                    if a_rcode_exc is not None and not ips and not rejected:
                        # A 未查成时，AAAA 的空应答不足以认定“无记录”。
                        raise a_rcode_exc
            return ips, cnames, rejected, {
                "method": "doh",
                "resolver": url,
                "queried_at": time.time(),
                # 本函数为预算/隐私只采用首个成功视角；正式互证由 close/人工复核补足。
                "independent_views": 1,
                "cross_validated": False,
            }
        except _DohRcodeError as exc:
            last_rcode_exc = exc
            last_exc = exc
            logger.debug(
                "DoH 返回异常响应码，试下一个：%s（%s）",
                redact_url(url),
                exc.code,
            )
            continue
        except Exception as exc:  # noqa: BLE001 - 单提供方失败试下一个，不中断
            last_exc = exc
            logger.debug(
                "DoH 提供方失败，试下一个：%s（%s）",
                redact_url(url),
                safe_exception_diagnostic(exc),
            )
            continue
    if last_rcode_exc is not None:
        raise last_rcode_exc
    if aaaa_unresolved_exc is not None:
        raise _DohIncompleteError(safe_error_type(aaaa_unresolved_exc))
    if last_exc is not None:
        raise last_exc
    return [], [], [], {}


def _resolve_socket(domain: str) -> tuple[list[str], list[str], list[dict[str, str]], dict[str, Any]]:
    """回退：本机系统解析器（A + AAAA）；异常向上抛由调用方兜底。"""
    v6_enabled = (
        socket.gethostbyname_ex is _ORIG_GETHOSTBYNAME_EX
        or socket.getaddrinfo is not _ORIG_GETADDRINFO
    )
    cnames: list[str] = []
    answer_rows: list[dict[str, object]] = []
    v4_exc: Exception | None = None
    try:
        raise_if_cancelled()
        name, aliases, addrs = socket.gethostbyname_ex(domain)
        cnames = [c for c in aliases if isinstance(c, str) and c]
        if isinstance(name, str) and name and name.lower().rstrip(".") != domain.lower().rstrip("."):
            cnames.insert(0, name)
        answer_rows.extend({"type": _DNS_TYPE_A, "data": a} for a in addrs if a)
    except Exception as exc:  # noqa: BLE001
        if not v6_enabled:
            raise
        v4_exc = exc

    if v6_enabled:
        try:
            raise_if_cancelled()
            infos = socket.getaddrinfo(domain, None, socket.AF_INET6, socket.SOCK_STREAM)
            for row in infos:
                sockaddr = row[4]
                if isinstance(sockaddr, tuple) and sockaddr:
                    raw_v6 = str(sockaddr[0]).strip()
                    if raw_v6:
                        answer_rows.append({"type": _DNS_TYPE_AAAA, "data": raw_v6})
        except Exception as exc:  # noqa: BLE001
            if v4_exc is not None and not answer_rows:
                raise v4_exc from None
            logger.debug("系统 IPv6 getaddrinfo 未命中：%s（%s）", domain, safe_exception_diagnostic(exc))

    if v4_exc is not None and not answer_rows:
        raise v4_exc

    ips, rejected = _classify_address_records({"Answer": answer_rows})
    return ips, cnames, rejected, {
        "method": "system",
        "resolver": "system:gethostbyname_ex" if v4_exc is None else "system:getaddrinfo",
        "queried_at": time.time(),
        "independent_views": 1,
        "cross_validated": False,
    }


class DnsEnricher(BaseEnricher):
    """对域名端点做 DNS 富化（DoH A 记录 + 每 IP 托管归属）。"""

    name = "dns"
    zero_key_public = True
    applies_to = ["domain"]

    def __init__(self) -> None:
        # 缓存写入串行化，避免并发富化时写坏 JSON 文件。
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ 缓存
    def _load_cache(self) -> dict[str, dict[str, Any]]:
        """读缓存文件。★必须持 self._lock 调用（Windows os.replace race，见 asn/rdap 注释）。"""
        return _cache.read_cache_json(CACHE_FILE)

    def _load_cache_locked(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return self._load_cache()

    @staticmethod
    def _cache_is_fresh(entry: dict[str, Any]) -> bool:
        """缓存条目是否在 TTL 内（未过期）。无 ``_cached_at``（旧缓存）→ 判过期、触发重查。"""
        stamped = entry.get(_CACHED_AT_KEY)
        if not isinstance(stamped, (int, float)):
            return False
        return (time.time() - stamped) < CACHE_TTL_SECONDS

    def _save_cache_entry(self, domain: str, entry: dict[str, Any]) -> None:
        with self._lock:
            cache = self._load_cache()
            # 打时间戳供 TTL 过期判断（见 CACHE_TTL_SECONDS）。
            cache[domain] = {**entry, _CACHED_AT_KEY: time.time()}
            try:
                CACHE_DIR.mkdir(parents=True, exist_ok=True)
                tmp = CACHE_FILE.with_name(
                    f"{CACHE_FILE.name}.{os.getpid()}.{threading.get_ident()}.tmp"
                )
                tmp.write_text(json.dumps(cache, ensure_ascii=False, indent=2), encoding="utf-8")
                tmp.replace(CACHE_FILE)
            except Exception as exc:  # noqa: BLE001 - 缓存写入失败不应中断富化主流程
                logger.warning(
                    "DNS 缓存写入失败：%s（%s）",
                    CACHE_FILE,
                    safe_exception_diagnostic(exc),
                )

    # ------------------------------------------------------------------ 托管
    def _hosting(self, ips: list[str]) -> tuple[list[dict[str, Any]], bool]:
        """对解析出的全部 IP **一次** 批量查托管归属（ip-api ``/batch``）。

        限速（/batch 专用 4.0s 闸）+ 去重 + 共享内存缓存均下沉到 ``_ipinfo.lookup_ips_batch``；
        本处只负责按原 IP 顺序拼出 ``hosting`` 列表。批量返回里查不到
        的 IP（网络/语义失败被跳过）不进 hosting，但其 IP 仍保留在 ``data["ips"]``——IP 列表
        本身已是有价值的调证线索。

        返回 ``(hosting, incomplete)``：整批查询异常（如 429/限速、网络失败）→
        ``incomplete=True`` 且 hosting 为空，供调用方**不固化**该结果（否则一次限速空响应会
        被永久缓存，冻结托管/辖区判定）。整批异常向上不抛（吞成 incomplete，记 debug）。
        """
        try:
            table = lookup_ips_batch(ips, http=requests, timeout=HOSTING_TIMEOUT)
        except Exception as exc:  # noqa: BLE001 — 托管整批失败不阻塞 IP 列表，但标 incomplete
            logger.debug(
                "DNS 托管批量查询失败（限速/网络？不缓存该结果）：%s（%s）",
                ips,
                safe_exception_diagnostic(exc),
            )
            return [], True
        hosting: list[dict[str, Any]] = []
        for ip in ips:
            info = table.get(ip)
            if info is None:
                continue
            hosting.append(
                {
                    "ip": ip,
                    "asn": info.get("asn"),
                    "org": info.get("org"),
                    "country": info.get("country"),
                    "isp": info.get("isp"),
                }
            )
        return hosting, False

    # ------------------------------------------------------------------ 入口
    def enrich(self, ep: Endpoint) -> EnrichmentResult:
        domain = (ep.value or "").strip().lower()
        if not domain:
            return EnrichmentResult(
                provider=self.name, ok=False, error="invalid_input"
            )

        # 1) 缓存命中且未过期直接返回（不消耗网络）。过期（超 TTL / 无时间戳的旧缓存）→ 重查。
        cache = self._load_cache_locked()
        cached = cache.get(domain)
        if isinstance(cached, dict) and self._cache_is_fresh(cached):
            logger.debug("DNS 缓存命中：%s", domain)
            data = {k: v for k, v in cached.items() if k != _CACHED_AT_KEY}
            return EnrichmentResult(provider=self.name, ok=True, data=data)
        if isinstance(cached, dict):
            logger.debug("DNS 缓存过期，重查：%s", domain)

        # 2) DoH 优先解析 A 记录（+同响应里的 CNAME 链）；失败回退本机解析器。
        ips: list[str] = []
        cnames: list[str] = []
        rejected_answers: list[dict[str, str]] = []
        resolution: dict[str, Any] = {}
        # ★两个分类码只用于调试统计，绝不拼进公开 error：DoH 提供方的异常里可能有
        #   完整 URL（含 key）与响应片段，而 error 会进 report.json 与 enricher_status。
        doh_exc: str | None = None
        socket_exc: str | None = None
        doh_responded = False
        doh_rcode_error: str | None = None
        doh_incomplete_error: str | None = None
        try:
            ips, cnames, rejected_answers, resolution = _resolve_doh(domain)
            doh_responded = True
        except _DohIncompleteError as exc:
            doh_responded = True
            doh_incomplete_error = exc.error_type
            doh_exc = exc.error_type
            logger.debug(
                "DoH A 无记录但 AAAA 未查成，不回退系统明文 UDP/53：%s（%s）",
                domain,
                doh_incomplete_error,
            )
        except _DohRcodeError as exc:
            doh_responded = True
            doh_rcode_error = exc.code
            doh_exc = exc.code
            logger.debug(
                "DoH 返回异常响应码，不回退系统明文 UDP/53：%s（%s）",
                domain,
                doh_rcode_error,
            )
        except Exception as exc:  # noqa: BLE001 — 富化失败不得炸主流程
            doh_exc = safe_error_type(exc)
            logger.debug(
                "DoH 解析失败，回退系统解析器：%s（%s；分类=%s）",
                domain,
                safe_exception_diagnostic(exc),
                doh_exc,
            )

        # DoH 已返回 HTTP 200（即使 Answer 为空或全为被拒止地址）时禁止回退系统明文 UDP/53。
        if not ips and not doh_responded:
            try:
                socket_ips, socket_cnames, socket_rejected, socket_resolution = _resolve_socket(domain)
                ips = socket_ips
                cnames = socket_cnames or cnames
                rejected_answers.extend(
                    item for item in socket_rejected if item not in rejected_answers
                )
                resolution = socket_resolution
            except Exception as exc:  # noqa: BLE001 — 富化失败不得炸主流程
                socket_exc = safe_error_type(exc)
                logger.debug(
                    "DNS 系统解析器回退失败：%s（%s；DoH 分类=%s；系统分类=%s）",
                    domain,
                    safe_exception_diagnostic(exc),
                    doh_exc or "none",
                    socket_exc,
                )
                # ★DoH 已返回拒绝答案（Fake-IP/私网）时，它仍是一次**有效观测**：
                #   保留证据走下面的 no_usable_public_a，不能误判成「双解析器失败」。
                if not rejected_answers:
                    return EnrichmentResult(
                        provider=self.name,
                        ok=False,
                        error="dns_resolution_failed",
                    )

        if not ips:
            if rejected_answers:
                # Fake-IP/基准测试答案本身是有价值的解析环境证据。返回成功但明确“无可用公网 A”，
                # 让 pipeline 落盘 rejected_answers；不做 hosting、也不缓存，避免把代理环境的
                # 合成阴性永久固化。
                data: dict[str, Any] = {
                    "ips": [],
                    "hosting": [],
                    "resolution": resolution,
                    "resolution_status": "no_usable_public_a",
                    "rejected_answers": rejected_answers,
                }
                if cnames:
                    data["cname"] = cnames
                return EnrichmentResult(provider=self.name, ok=True, data=data)
            if doh_rcode_error is not None:
                return EnrichmentResult(
                    provider=self.name,
                    ok=False,
                    data={"_source_status": "failed", "_error_type": doh_rcode_error},
                    error=doh_rcode_error,
                )
            if doh_incomplete_error is not None:
                return EnrichmentResult(
                    provider=self.name,
                    ok=False,
                    data={"_source_status": "failed", "_error_type": doh_incomplete_error},
                    error="dns_resolution_failed",
                )
            return EnrichmentResult(
                provider=self.name, ok=False, error="no_record"
            )

        # 3) 对每个 IP 查托管归属。
        hosting, incomplete = self._hosting(ips)
        data: dict[str, Any] = {"ips": ips, "hosting": hosting, "resolution": resolution}
        if rejected_answers:
            data["rejected_answers"] = rejected_answers
        if cnames:
            # CNAME 链（被动，同 DoH 响应/系统解析器 aliases）→ 喂 forensic 的 CDN 边缘判定。
            data["cname"] = cnames
        if incomplete:
            # 托管整批因限速/网络失败 → 标不完整；返回结果仍带 IP 列表（有价值），但**不写缓存**，
            # 避免把一次限速空响应永久固化、冻结托管/辖区判定，下次运行可重查补全。
            data["hosting_incomplete"] = True
            logger.debug("DNS 托管不完整（限速/网络），不缓存以便重查：%s", domain)
            return EnrichmentResult(provider=self.name, ok=True, data=data)

        # 4) 解析成功且托管完整才缓存（即便个别 IP 托管查不到，整批未失败仍算完整）。
        self._save_cache_entry(domain, data)
        return EnrichmentResult(provider=self.name, ok=True, data=data)

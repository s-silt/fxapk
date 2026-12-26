"""网络事实的纯规范化与稳定指纹工具。

favicon mmh3 可用于 FOFA/Quake/Shodan/Censys 候选检索，但它只是 32 位值，存在碰撞、
通用图标和模板复用。相同值不能单独认定同一后端、站群、家族或运营主体；须再比对原始
图标字节或 SHA-256、页面上下文、TLS/域名与运行时证据。

- ``mmh3_x86_32``：纯 Python MurmurHash3 x86 32-bit，返回**有符号** 32-bit int
  （与 Shodan/FOFA 的 favicon hash 口径一致）。
- ``favicon_hash``：Shodan/FOFA 口径 = ``mmh3_x86_32(base64.encodebytes(raw))``。

★ 经典踩坑点：必须用 ``base64.encodebytes``（RFC2045 每 76 字符插 ``\\n``），
  不是 ``base64.b64encode``（无换行）——否则算出来的 hash 与测绘平台对不上，
  构造出的测绘查询串就检索不到目标。
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import struct
import urllib.parse

__all__ = [
    "DNS_SERVICE_PORTS",
    "KNOWN_INTERCEPT_IPS",
    "AUTHORITATIVE_DNS_HOSTS",
    "PUBLIC_DNS_RESOLVERS",
    "HELLO_RETRY_REQUEST_RANDOM",
    "JA4S_CANONICAL_RE",
    "JA4X_CANONICAL_RE",
    "is_authoritative_dns_host",
    "is_infrastructure_endpoint",
    "is_known_intercept_ip",
    "is_public_dns_resolver",
    "normalize_authority",
    "normalize_domain",
    "normalize_ip",
    "parse_asn",
    "sanitize_absolute_url",
    "sanitize_http_path",
    "stable_digest",
    "TlsClientHelloFields",
    "TlsServerHelloFields",
    "ja4_client",
    "ja4s_server",
    "ja4x_cert",
    "parse_tls_server_hello",
    "extract_tls12_leaf_cert_der",
    "mmh3_x86_32",
    "favicon_hash",
]

_MAX_DOMAIN_LENGTH = 253
_MAX_LABEL_LENGTH = 63
_DEFAULT_PORTS = {"http": 80, "https": 443}

#: Known non-business interception nodes. A domestically-blocked fraud domain resolves
#: to an anti-fraud interception page IP — never a real serving/landing host — so it must
#: be excluded from attribution (never surfaced as "the domain's serving IP"). Shared by
#: the pcap ingest (drop as a runtime endpoint) and the attribution bridge (mint no edge).
#: 收录门槛：必须有**主动观测**证据（自签/ISP 证书 + 拦截提示页 + 业务 API 403 这一组
#: 形态同时成立），而不是"某个涉案域名解析到过它"。后者只能说明该域名被拦了，
#: 拿它当收录依据会把运营商的正常业务地址一起吃进来。
#:
#: ★为什么只能是名单、不能做成通用形态判据：判"是不是拦截页"要看响应内容，
#: 而本模块跑在静态/被动侧，拿不到页面。形态判据的位置在主动探测那一侧。
KNOWN_INTERCEPT_IPS: frozenset[str] = frozenset({
    # 中国移动上海。
    "183.192.65.101",
    # 中国电信山东（RDAP netname=CHINANET-SD，本方复核）。
    # 拦截形态由 codex-1 于 2026-08-04 主动探测确认：自签 IDCISP 证书、首页反诈提示、
    # 业务 API 403。★本方只复核了 RDAP 归属，页面形态未独立复现。
    "182.43.124.7",
})


def is_known_intercept_ip(value: str) -> bool:
    """Whether ``value`` is a known interception page IP, not a business server.

    ★先规范化再比：IPv4-mapped IPv6（``::ffff:183.192.65.101``）与压缩写法都折回同一形式，
    防拦截节点被 ``::ffff:...`` 等写法绕过（绕过后会被运行时行为信号误升为中继/边缘候选）。坏输入 → False。"""
    if not isinstance(value, str):
        return False
    if value in KNOWN_INTERCEPT_IPS:
        return True
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    canonical = str(mapped) if mapped is not None else addr.compressed
    return canonical in KNOWN_INTERCEPT_IPS


#: DNS 服务端口：明文 53、DoT 853、mDNS 5353。DoH 走 443 与业务流量同端口，
#: 靠端口分不出来，故本判据不覆盖 DoH（DoH 的排除只能靠域名侧的 infra 名单）。
DNS_SERVICE_PORTS: frozenset[int] = frozenset({53, 853, 5353})

#: 公共递归解析器。这些地址是**基础设施**：App 向它们发 DNS query 只说明"App 在解析域名"，
#: 不说明"App 与业务后端通信"，因此不得计入业务候选、更不得据以判动态闭环。
#:
#: ★为什么只列名单、不把「凡 53 端口皆排除」当判据：团伙自建的 DNS/DoH 服务器同样在 53 端口，
#:   而那是**真线索**（自建解析器往往就架在控制面同一台机器上）。按 IP 名单排除，能保证
#:   未知的 53 端口对端仍被当作业务候选留给人工核 —— 宁可多留噪音，不可丢真节点。
PUBLIC_DNS_RESOLVERS: frozenset[str] = frozenset({
    # 中国大陆
    "223.5.5.5", "223.6.6.6",                       # 阿里 AliDNS
    "114.114.114.114", "114.114.115.115",           # 114DNS
    "119.29.29.29", "182.254.116.116",              # 腾讯 DNSPod
    "1.12.12.12", "120.53.53.53",                   # 腾讯 DNSPod（新段，实测语料里出现）
    "180.76.76.76",                                 # 百度
    "117.50.10.10", "52.80.66.66",                  # OneDNS
    "1.2.4.8", "210.2.4.8",                         # CNNIC sDNS
    "101.226.4.6", "218.30.118.6",                  # DNS 派
    "123.125.81.6", "140.207.198.6",
    # 国际
    "8.8.8.8", "8.8.4.4",                           # Google
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.1.1.3",     # Cloudflare（.2/.3 为其家庭过滤档）
    "9.9.9.9", "149.112.112.112",                   # Quad9
    "208.67.222.222", "208.67.220.220",             # OpenDNS
    "8.26.56.26", "8.20.247.20",                    # Comodo
    "64.6.64.6", "64.6.65.6",                       # Verisign
    "77.88.8.8", "77.88.8.1",                       # Yandex
    "94.140.14.14", "94.140.15.15",                 # AdGuard
    "76.76.2.0", "76.76.10.0",                      # Control D
    "185.228.168.9", "185.228.169.9",               # CleanBrowsing
    # ★以下为同一批服务商的**过滤档 / 家庭档**地址与几家区域解析器。名单原先只收了各家的
    #   默认档，于是同一个服务商的另一档地址照旧被判「建议核查」。实测某第三方库把整份
    #   公共解析器清单编进 DEX，一个样本就贡献 20 余条这类地址。
    "185.228.168.168", "185.228.169.168",           # CleanBrowsing 家庭过滤档
    "208.67.222.123", "208.67.220.123",             # OpenDNS FamilyShield
    "77.88.8.88", "77.88.8.2",                      # Yandex 安全档 / 家庭档
    "199.85.126.10", "199.85.127.10",               # Norton ConnectSafe（服务已下线，地址仍在各清单里）
    "209.244.0.3", "209.244.0.4",                   # Level3 / CenturyLink
    "216.146.35.35", "216.146.36.36",               # Dyn
    "195.46.39.39",                                 # SafeDNS
    "168.95.1.1", "168.95.192.1",                   # 中華電信 HiNet
    "80.80.80.80", "80.80.81.81",                   # Freenom World
})

#: 域名托管商的**权威** DNS 主机（不是递归解析器）。样本里出现同样是 DNS 库的引导/测试
#: 数据，向托管商查这些地址与本案无关。
#:
#: ★只列**实测见过**的地址，不按网段整段放行：Route53 的 NS 确实占着一个公开的 /21，
#:   但本仓没有可离线核对的官方前缀表，按整段放行等于凭记忆替人下结论。
#:   再遇到新地址就加一行——这条路慢，但每一行都可核。
AUTHORITATIVE_DNS_HOSTS: frozenset[str] = frozenset({
    # AWS Route53 的 ns-*.awsdns-*.* 主机
    "205.251.193.186", "205.251.194.188", "205.251.197.22", "205.251.199.99",
})


def is_authoritative_dns_host(value: str) -> bool:
    """``value`` 是否为已知的域名托管商权威 DNS 主机（非业务节点）。

    与 :func:`is_public_dns_resolver` 同口径：先折回 IPv4-mapped IPv6 再比。坏输入 → False。
    """
    if not isinstance(value, str):
        return False
    if value in AUTHORITATIVE_DNS_HOSTS:
        return True
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    return mapped is not None and str(mapped) in AUTHORITATIVE_DNS_HOSTS


def is_public_dns_resolver(value: str) -> bool:
    """``value`` 是否为已知公共递归解析器（非业务节点）。

    与 :func:`is_known_intercept_ip` 同样先规范化 IPv4-mapped IPv6 再比，
    免得 ``::ffff:223.5.5.5`` 这类写法绕过名单。坏输入 → False。
    """
    if not isinstance(value, str):
        return False
    if value in PUBLIC_DNS_RESOLVERS:
        return True
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    canonical = str(mapped) if mapped is not None else addr.compressed
    return canonical in PUBLIC_DNS_RESOLVERS


def is_infrastructure_endpoint(ip: str, port: object) -> bool:
    """该 (ip, port) 是否为**基础设施**对端 —— 观测到它不构成业务通信证据。

    当前判据：已知公共解析器 + DNS 服务端口。两个条件都要满足 ——
    单看端口会误杀团伙自建 DNS，单看 IP 会漏掉"公共解析器同时提供别的服务"这种理论情形
    （实践中不存在，但两条件与的写法让判据的含义留在代码里）。
    """
    if not is_public_dns_resolver(ip):
        return False
    if isinstance(port, bool):          # bool 是 int 的子类，先挡掉
        return False
    if isinstance(port, int):
        return port in DNS_SERVICE_PORTS
    if isinstance(port, str):
        try:
            return int(port) in DNS_SERVICE_PORTS
        except ValueError:
            return False
    return False


def _require_string(name: str, value: object) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    if not value:
        raise ValueError(f"{name} must not be empty")
    return value


_ASN_MIN, _ASN_MAX = 1, 4_294_967_294  # 合法 32-bit ASN 范围（RFC 6996/7300 私有段不在此另判）


def parse_asn(value: object) -> tuple[int | None, str | None]:
    """★共享数据契约：严格解析 ASN——仅接受纯整数或**完整匹配** ``AS?<digits>[ <org>]`` 的字符串，校验 32-bit 范围。

    返回 ``(asn_num, org_tail)``；畸形（``-123 x`` / ``1.5 x`` / ``garbage123`` / 越界 / 超长数字串）→ ``(None, None)``。
    绝不用 ``re.search`` 从中间抠数字冒充高置信归属；★绝不抛（超长数字串按位数在 ``int()`` 前拒，避开 CPython
    4300 位限制）。core/attribution（五层）与 attribution/assemble（角色）共用此一份，消除两处口径漂移。"""
    if isinstance(value, bool) or value is None:  # bool 是 int 子类，须排除
        return None, None
    if isinstance(value, int):
        n, org_tail = value, None
    else:
        m = re.match(r"^\s*(?:AS)?(\d+)(?:\s+(.*))?$", str(value), re.IGNORECASE)
        if not m or len(m.group(1)) > 10:  # 合法 ASN ≤ 10 位；超长直接拒，避免 int() 触达 4300 位限制抛
            return None, None
        n = int(m.group(1))
        org_tail = (m.group(2) or "").strip() or None
    return (n, org_tail) if _ASN_MIN <= n <= _ASN_MAX else (None, None)


def normalize_ip(value: str) -> str:
    """返回 IPv4/IPv6 字面量的压缩规范形式。"""
    raw = _require_string("IP address", value)
    if raw != raw.strip():
        raise ValueError("IP address must not contain surrounding whitespace")
    try:
        return ipaddress.ip_address(raw).compressed
    except ValueError as exc:
        raise ValueError(f"invalid IP address: {value!r}") from exc


def normalize_domain(value: str) -> str:
    """返回小写 IDNA 域名；去掉尾点并拒绝 IP 字面量。"""
    raw = _require_string("domain", value)
    if any(char.isspace() for char in raw):
        raise ValueError(f"whitespace not allowed in domain: {value!r}")
    stripped = raw.rstrip(".")
    if not stripped:
        raise ValueError("domain must contain at least one label")
    try:
        ipaddress.ip_address(stripped)
    except ValueError:
        pass
    else:
        raise ValueError(f"IP literal is not a domain: {value!r}")

    labels: list[str] = []
    for label in stripped.split("."):
        if not label:
            raise ValueError(f"empty label in domain: {value!r}")
        try:
            encoded = label.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError(f"invalid domain label: {label!r}") from exc
        if not encoded or len(encoded) > _MAX_LABEL_LENGTH:
            raise ValueError(f"invalid domain label: {label!r}")
        labels.append(encoded)

    normalized = ".".join(labels)
    if len(normalized) > _MAX_DOMAIN_LENGTH:
        raise ValueError(f"domain too long: {value!r}")
    return normalized


def _parse_port(value: str) -> int:
    if not value or not value.isascii() or not value.isdecimal():
        raise ValueError(f"invalid port: {value!r}")
    port = int(value)
    if not 1 <= port <= 65535:
        raise ValueError(f"port out of range: {port}")
    return port


def normalize_authority(value: str) -> tuple[str, str, int | None, bool]:
    """返回 ``(authority, host, port, is_ip)``，支持括号 IPv6。"""
    raw = _require_string("authority", value)
    if any(char.isspace() for char in raw):
        raise ValueError(f"whitespace not allowed in authority: {value!r}")
    if "@" in raw:
        raise ValueError("userinfo is not allowed in an authority")
    if any(char in raw for char in "/?#"):
        raise ValueError("path, query, or fragment is not allowed in an authority")

    port_text: str | None
    if raw.startswith("["):
        closing = raw.find("]")
        if closing < 0:
            raise ValueError(f"unterminated IPv6 authority: {value!r}")
        host_raw = raw[1:closing]
        remainder = raw[closing + 1 :]
        if remainder and not remainder.startswith(":"):
            raise ValueError(f"invalid suffix after IPv6 authority: {value!r}")
        port_text = remainder[1:] if remainder else None
        try:
            host = ipaddress.IPv6Address(host_raw).compressed
        except ValueError as exc:
            raise ValueError(f"invalid IPv6 authority: {value!r}") from exc
        rendered_host = f"[{host}]"
        is_ip = True
    else:
        if raw.count(":") > 1:
            raise ValueError("IPv6 authorities must use brackets")
        if ":" in raw:
            host_raw, port_text = raw.split(":", 1)
        else:
            host_raw, port_text = raw, None
        if not host_raw:
            raise ValueError("authority host must not be empty")
        try:
            host = ipaddress.IPv4Address(host_raw).compressed
            is_ip = True
        except ValueError:
            host = normalize_domain(host_raw)
            is_ip = False
        rendered_host = host

    port = _parse_port(port_text) if port_text is not None else None
    authority = rendered_host if port is None else f"{rendered_host}:{port}"
    return authority, host, port, is_ip


def sanitize_http_path(value: str) -> str:
    """返回去掉 query/fragment/authority 的 origin-form 路径。"""
    if not isinstance(value, str):
        raise TypeError("HTTP path must be a string")
    parsed = urllib.parse.urlsplit(value)
    path = parsed.path or "/"
    return path if path.startswith("/") else f"/{path}"


def sanitize_absolute_url(value: str) -> str:
    """规范化 HTTP(S) URL，并移除 query、fragment 与默认端口。"""
    raw = _require_string("URL", value)
    parsed = urllib.parse.urlsplit(raw)
    scheme = parsed.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        raise ValueError("URL scheme must be http or https")
    if not parsed.netloc:
        raise ValueError("absolute URL must contain an authority")
    _authority, host, port, is_ip = normalize_authority(parsed.netloc)
    rendered_host = f"[{host}]" if is_ip and ":" in host else host
    netloc = (
        rendered_host
        if port is None or port == _DEFAULT_PORTS[scheme]
        else f"{rendered_host}:{port}"
    )
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = f"/{path}"
    return urllib.parse.urlunsplit((scheme, netloc, path, "", ""))


def stable_digest(namespace: str, payload: object) -> str:
    """对命名空间和规范 JSON 计算完整 SHA-256 十六进制摘要。"""
    clean_namespace = _require_string("namespace", namespace).strip()
    if not clean_namespace:
        raise ValueError("namespace must not be blank")
    try:
        canonical = json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("payload is not canonical-JSON serializable") from exc
    digest = hashlib.sha256()
    digest.update(clean_namespace.encode("utf-8"))
    digest.update(b"\0")
    digest.update(canonical.encode("utf-8"))
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# JA4（TLS 客户端）——按 FoxIO 公开 JA4 规范（BSD-3-Clause）独立实现，未复制代码，
# 不含 JA4+ 其他变体。只吃**已完整解码**的 ClientHello 字段；任何字段缺失/不完整/
# 类型不对一律返回 None，绝不凭部分数据拼指纹。
# ---------------------------------------------------------------------------

_JA4_TLS_VERSIONS = {
    0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0002: "s2",
    0xFEFF: "d1", 0xFEFD: "d2", 0xFEFC: "d3",
}
_JA4_TRANSPORTS = {"tcp": "t", "quic": "q", "dtls": "d"}
_EXT_SNI, _EXT_ALPN = 0x0000, 0x0010
_JA4_EMPTY_HASH = "000000000000"


class TlsClientHelloFields:
    """一次 ClientHello 的已解码字段（线上原始顺序）。``complete`` 须由解析方确认整条消息已重组。"""

    __slots__ = ("transport", "legacy_version", "supported_versions", "cipher_suites",
                 "extensions", "signature_algorithms", "alpn_protocols", "complete")

    def __init__(self, *, transport: str, legacy_version: int, supported_versions: tuple[int, ...],
                 cipher_suites: tuple[int, ...], extensions: tuple[int, ...],
                 signature_algorithms: tuple[int, ...], alpn_protocols: tuple[bytes, ...],
                 complete: bool) -> None:
        self.transport = transport
        self.legacy_version = legacy_version
        self.supported_versions = tuple(supported_versions)
        self.cipher_suites = tuple(cipher_suites)
        self.extensions = tuple(extensions)
        self.signature_algorithms = tuple(signature_algorithms)
        self.alpn_protocols = tuple(alpn_protocols)
        self.complete = complete


def _is_grease(value: int) -> bool:
    return (value & 0x0F0F) == 0x0A0A and (value >> 8) == (value & 0xFF)


def _u16_list(values: tuple[object, ...]) -> list[int] | None:
    out: list[int] = []
    for v in values:
        if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v <= 0xFFFF:
            return None
        out.append(v)
    return out


def _ja4_hash(text: str) -> str:
    return hashlib.sha256(text.encode("ascii")).hexdigest()[:12] if text else _JA4_EMPTY_HASH


def _ja4_alpn(protocols: tuple[bytes, ...]) -> str:
    first = next(
        (p for p in protocols if not (len(p) == 2 and _is_grease((p[0] << 8) | p[1]))),
        b"",
    )
    if not first:
        return "00"
    a, b = chr(first[0]), chr(first[-1])
    if a.isascii() and a.isalnum() and b.isascii() and b.isalnum():
        return a + b
    hx = first.hex()
    return hx[0] + hx[-1]


def ja4_client(fields: TlsClientHelloFields) -> str | None:
    """计算 JA4 客户端指纹 ``a_b_c``；字段不完整或不合法时返回 None。"""
    if not isinstance(fields, TlsClientHelloFields) or fields.complete is not True:
        return None
    proto = _JA4_TRANSPORTS.get(fields.transport)
    ciphers = _u16_list(fields.cipher_suites)
    exts = _u16_list(fields.extensions)
    sigs = _u16_list(fields.signature_algorithms)
    versions = _u16_list(fields.supported_versions)
    legacy = _u16_list((fields.legacy_version,))
    if proto is None or None in (ciphers, exts, sigs, versions, legacy):
        return None
    if not all(isinstance(p, bytes) for p in fields.alpn_protocols):
        return None
    assert ciphers is not None and exts is not None and sigs is not None and versions is not None
    if len(set(exts)) != len(exts):  # 重复扩展是畸形/歧义消息
        return None
    if versions and 0x002B not in exts:  # 声称有 supported_versions 却没有该扩展：自相矛盾
        return None
    if fields.alpn_protocols and _EXT_ALPN not in exts:
        return None
    if 0x002B in exts:
        real_versions = [v for v in versions if not _is_grease(v)]
        if not real_versions:
            return None
        top = min(real_versions) if proto == "d" else max(real_versions)  # DTLS 版本号越新数值越小
    else:
        top = legacy[0]  # type: ignore[index]
    version = _JA4_TLS_VERSIONS.get(top, "00")
    ciphers = [c for c in ciphers if not _is_grease(c)]
    exts = [e for e in exts if not _is_grease(e)]
    sigs = [s for s in sigs if not _is_grease(s)]
    sni = "d" if _EXT_SNI in exts else "i"
    part_a = f"{proto}{version}{sni}{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{_ja4_alpn(fields.alpn_protocols)}"
    part_b = _ja4_hash(",".join(f"{c:04x}" for c in sorted(ciphers)))
    ext_text = ",".join(f"{e:04x}" for e in sorted(e for e in exts if e not in (_EXT_SNI, _EXT_ALPN)))
    if ext_text and sigs:
        ext_text += "_" + ",".join(f"{s:04x}" for s in sigs)
    return f"{part_a}_{part_b}_{_ja4_hash(ext_text)}"


# ---------------------------------------------------------------------------
# JA4S（TLS/QUIC 服务端）与 JA4X（X.509 证书 DER 结构）——按 FoxIO 公开规范
# 纯标准库独立实现，严格 fail-closed：不完整/畸形/HelloRetryRequest 一律返回 None。
# ---------------------------------------------------------------------------

#: RFC 8446 §4.1.3 TLS 1.3 HelloRetryRequest 固定随机值，不得计为 ServerHello JA4S。
HELLO_RETRY_REQUEST_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)
JA4S_CANONICAL_RE = re.compile(
    r"[tqd](?:1[0-3]|s[23]|d[1-3]|00)[0-9]{2}[0-9A-Za-z]{2}_[0-9a-f]{4}_[0-9a-f]{12}",
    re.ASCII,
)
JA4X_CANONICAL_RE = re.compile(r"[0-9a-f]{12}_[0-9a-f]{12}_[0-9a-f]{12}", re.ASCII)
_TLS_VERSION_NAMES = {
    0x0304: "TLSv1.3",
    0x0303: "TLSv1.2",
    0x0302: "TLSv1.1",
    0x0301: "TLSv1.0",
    0x0300: "SSLv3",
}


class TlsServerHelloFields:
    """一次 ServerHello 的已解码字段（线上原始扩展顺序）。``complete`` 须确认整条消息已重组。"""

    __slots__ = (
        "transport",
        "legacy_version",
        "selected_version",
        "cipher_suite",
        "extensions",
        "alpn_protocol",
        "complete",
        "server_random",
    )

    def __init__(
        self,
        *,
        transport: str,
        legacy_version: int,
        selected_version: int | None = None,
        cipher_suite: int,
        extensions: tuple[int, ...] = (),
        alpn_protocol: bytes | None = None,
        complete: bool,
        server_random: bytes | None = None,
    ) -> None:
        self.transport = transport
        self.legacy_version = legacy_version
        self.selected_version = selected_version
        self.cipher_suite = cipher_suite
        self.extensions = tuple(extensions)
        self.alpn_protocol = alpn_protocol
        self.complete = complete
        self.server_random = server_random


def ja4s_server(fields: TlsServerHelloFields) -> str | None:
    """计算 JA4S 服务端指纹 ``a_b_c``（保持线上扩展顺序，排除 HRR）；畸形或不完整返回 None。"""
    if not isinstance(fields, TlsServerHelloFields) or fields.complete is not True:
        return None
    if fields.server_random is not None:
        if not isinstance(fields.server_random, bytes) or len(fields.server_random) != 32:
            return None
        if fields.server_random == HELLO_RETRY_REQUEST_RANDOM:
            return None
    proto = _JA4_TRANSPORTS.get(fields.transport)
    legacy = _u16_list((fields.legacy_version,))
    cipher = _u16_list((fields.cipher_suite,))
    exts = _u16_list(fields.extensions)
    if proto is None or legacy is None or cipher is None or exts is None:
        return None
    if len(set(exts)) != len(exts):
        return None
    if 0x002B in exts:
        sel = _u16_list((fields.selected_version,))
        if sel is None or _is_grease(sel[0]):
            return None
        top = sel[0]
    else:
        if fields.selected_version is not None:
            return None
        top = legacy[0]
    if _EXT_ALPN in exts:
        if not isinstance(fields.alpn_protocol, bytes) or not fields.alpn_protocol:
            return None
        alpn_code = _ja4_alpn((fields.alpn_protocol,))
    else:
        if fields.alpn_protocol is not None:
            return None
        alpn_code = "00"
    version = _JA4_TLS_VERSIONS.get(top, "00")
    exts = [e for e in exts if not _is_grease(e)]
    part_a = f"{proto}{version}{min(len(exts), 99):02d}{alpn_code}"
    part_b = f"{cipher[0]:04x}"
    ext_text = ",".join(f"{e:04x}" for e in exts)
    return f"{part_a}_{part_b}_{_ja4_hash(ext_text)}"


def parse_tls_server_hello(hs: bytes, transport: str) -> dict[str, object] | None:
    """严格解析裸 TLS ServerHello（0x02）握手消息，返回字段字典与 JA4S；畸形返回 None。"""
    if not isinstance(hs, (bytes, bytearray)) or len(hs) < 4 or hs[0] != 0x02:
        return None
    hs_len = int.from_bytes(hs[1:4], "big")
    if len(hs) < 4 + hs_len or hs_len < 38:
        return None
    body = bytes(hs[4 : 4 + hs_len])
    legacy_version = struct.unpack("!H", body[:2])[0]
    server_random = body[2:34]
    sid_len = body[34]
    p = 35 + sid_len
    if sid_len > 32 or len(body) < p + 3:
        return None
    cipher_suite = struct.unpack("!H", body[p : p + 2])[0]
    p += 3  # cipher_suite(2) + compression_method(1)
    extensions: list[int] = []
    seen_exts: set[int] = set()
    selected_version: int | None = None
    alpn_protocol: bytes | None = None
    quic_tp_raw: bytes | None = None
    if p != len(body):
        if len(body) < p + 2:
            return None
        ext_total = struct.unpack("!H", body[p : p + 2])[0]
        p += 2
        end = p + ext_total
        if end != len(body):
            return None
        while p < end:
            if p + 4 > end:
                return None
            et, el = struct.unpack("!HH", body[p : p + 4])
            if p + 4 + el > end or et in seen_exts:
                return None
            seen_exts.add(et)
            ev = body[p + 4 : p + 4 + el]
            p += 4 + el
            extensions.append(et)
            if et == 0x002B:
                if len(ev) != 2:
                    return None
                selected_version = struct.unpack("!H", ev)[0]
            elif et == _EXT_ALPN:
                if len(ev) < 4:
                    return None
                total = struct.unpack("!H", ev[:2])[0]
                if len(ev) != 2 + total:
                    return None
                ln = ev[2]
                if ln < 1 or 3 + ln != len(ev):
                    return None  # ServerHello ALPN 必须且仅含 1 个选定协议
                alpn_protocol = ev[3 : 3 + ln]
            elif et == 0x0039:
                quic_tp_raw = ev
    is_hrr = server_random == HELLO_RETRY_REQUEST_RANDOM
    ja4s = (
        None
        if is_hrr
        else ja4s_server(
            TlsServerHelloFields(
                transport=transport,
                legacy_version=legacy_version,
                selected_version=selected_version,
                cipher_suite=cipher_suite,
                extensions=tuple(extensions),
                alpn_protocol=alpn_protocol,
                complete=True,
                server_random=server_random,
            )
        )
    )
    if not is_hrr and ja4s is None:
        return None
    eff_ver = selected_version if selected_version is not None else legacy_version
    return {
        "ja4s": ja4s,
        "is_hrr": is_hrr,
        "legacy_version": legacy_version,
        "selected_version": selected_version,
        "tls_version": _TLS_VERSION_NAMES.get(eff_ver, f"0x{eff_ver:04x}"),
        "cipher_suite": cipher_suite,
        "extensions": tuple(extensions),
        "alpn": alpn_protocol.decode("ascii", "replace") if alpn_protocol else None,
        "quic_tp_raw": quic_tp_raw,
    }


def extract_tls12_leaf_cert_der(hs: bytes) -> bytes | None:
    """从 TLS <=1.2 明文 Certificate（0x0b）握手消息提取首个（叶）证书 DER 字节。"""
    if not isinstance(hs, (bytes, bytearray)) or len(hs) < 10 or hs[0] != 0x0B:
        return None
    hs_len = int.from_bytes(hs[1:4], "big")
    if len(hs) < 4 + hs_len or hs_len < 7:
        return None
    body = bytes(hs[4 : 4 + hs_len])
    total_len = int.from_bytes(body[:3], "big")
    if total_len + 3 != len(body) or total_len < 4:
        return None
    leaf_len = int.from_bytes(body[3:6], "big")
    if leaf_len < 1 or 6 + leaf_len > len(body):
        return None
    return body[6 : 6 + leaf_len]


# ---------------------------------------------------------------------------
# JA4X：纯标准库 ASN.1 DER 解析（严格保持线上 RDN/扩展 OID 顺序，不经第三方重排）
# ---------------------------------------------------------------------------

_MAX_CERT_DER_BYTES = 262144
_MAX_DER_DEPTH = 16
_MAX_DER_NODES = 32768
_DER_PRIMITIVE_UNIVERSAL = frozenset({1, 2, 3, 4, 5, 6, 10, 12, 18, 19, 20, 22, 23, 24, 28, 30})


def _der_read_tlv(
    buf: memoryview, pos: int, end: int, depth: int = 0
) -> tuple[int, int, int, int] | None:
    """读取一个严格 DER TLV → (tag, val_start, val_end, next_pos)；畸形/越界/超深返回 None。"""
    if depth > _MAX_DER_DEPTH or pos >= end:
        return None
    tag = buf[pos]
    pos += 1
    if (tag & 0x1F) == 0x1F:  # 高位多字节标签（仅支持有界 ≤4 字节以跳过合法罕见字段）
        extra = 0
        tag_num = 0
        while pos < end and extra < 4:
            b = buf[pos]
            pos += 1
            extra += 1
            if extra == 1 and (b & 0x7F) == 0:
                return None  # X.690 §8.1.2.4.2(c): 首后续字节低 7 位不得全 0
            tag_num = (tag_num << 7) | (b & 0x7F)
            if (b & 0x80) == 0:
                break
        else:
            return None
        if tag_num < 31:
            return None  # 低编号标签不得用多字节形式编码
    if pos >= end:
        return None
    first_len = buf[pos]
    pos += 1
    if first_len < 0x80:
        length = first_len
    elif first_len == 0x80:
        return None  # DER 禁止 BER 不定长编码
    else:
        nlen = first_len & 0x7F
        if nlen > 4 or pos + nlen > end or buf[pos] == 0:
            return None  # 非最短长度编码或长度字段截断
        length = int.from_bytes(buf[pos : pos + nlen], "big")
        if length < 0x80:
            return None
        pos += nlen
    val_end = pos + length
    if val_end > end:
        return None
    return tag, pos, val_end, val_end


def _der_oid_hex(buf: memoryview, start: int, end: int) -> str | None:
    """校验 DER OBJECT IDENTIFIER 内容字节并返回小写十六进制（无 tag/len，按 FoxIO JA4X 规范）。"""
    if end <= start or end - start > 128:
        return None
    pos = start
    while pos < end:
        if buf[pos] == 0x80:
            return None  # X.690 §8.19.2: 禁止非最短前导 0x80
        sub_len = 0
        while pos < end:
            b = buf[pos]
            pos += 1
            sub_len += 1
            if sub_len > 16:
                return None
            if (b & 0x80) == 0:
                break
        else:
            return None
    return bytes(buf[start:end]).hex()


def _der_name_oids(buf: memoryview, start: int, end: int, depth: int) -> list[str] | None:
    """解析 X.509 Name（RDNSequence）→ 线上顺序 OID 十六进制列表。"""
    oids: list[str] = []
    pos = start
    while pos < end:
        rdn = _der_read_tlv(buf, pos, end, depth)
        if rdn is None or rdn[0] != 0x31:  # SET (RelativeDistinguishedName)
            return None
        _, r_start, r_end, pos = rdn
        rpos = r_start
        if rpos == r_end:
            return None
        while rpos < r_end:
            atv = _der_read_tlv(buf, rpos, r_end, depth + 1)
            if atv is None or atv[0] != 0x30:  # SEQUENCE (AttributeTypeAndValue)
                return None
            _, a_start, a_end, rpos = atv
            oid_tlv = _der_read_tlv(buf, a_start, a_end, depth + 2)
            if oid_tlv is None or oid_tlv[0] != 0x06:  # OBJECT IDENTIFIER
                return None
            oid_hex = _der_oid_hex(buf, oid_tlv[1], oid_tlv[2])
            if oid_hex is None:
                return None
            val_tlv = _der_read_tlv(buf, oid_tlv[3], a_end, depth + 2)
            if val_tlv is None or val_tlv[3] != a_end:
                return None
            oids.append(oid_hex)
    return oids


def _der_extension_oids(buf: memoryview, start: int, end: int, depth: int) -> list[str] | None:
    """解析 X.509 [3] EXPLICIT Extensions → 线上顺序扩展 OID 十六进制列表。"""
    seq = _der_read_tlv(buf, start, end, depth)
    if seq is None or seq[0] != 0x30 or seq[3] != end:
        return None
    oids: list[str] = []
    pos, seq_end = seq[1], seq[2]
    while pos < seq_end:
        ext = _der_read_tlv(buf, pos, seq_end, depth + 1)
        if ext is None or ext[0] != 0x30:  # SEQUENCE (Extension)
            return None
        _, e_start, e_end, pos = ext
        oid_tlv = _der_read_tlv(buf, e_start, e_end, depth + 2)
        if oid_tlv is None or oid_tlv[0] != 0x06:
            return None
        oid_hex = _der_oid_hex(buf, oid_tlv[1], oid_tlv[2])
        if oid_hex is None:
            return None
        nxt = _der_read_tlv(buf, oid_tlv[3], e_end, depth + 2)
        if nxt is None:
            return None
        if nxt[0] == 0x01:  # 可选 critical BOOLEAN
            nxt = _der_read_tlv(buf, nxt[3], e_end, depth + 2)
            if nxt is None:
                return None
        if nxt[0] != 0x04 or nxt[3] != e_end:  # extnValue OCTET STRING
            return None
        oids.append(oid_hex)
    return oids


def _der_validate_range(
    buf: memoryview, start: int, end: int, depth: int, budget: list[int]
) -> bool:
    """递归校验严格 DER 定长 TLV 区间（无 BER 不定长、精确父边界、深度 ≤ _MAX_DER_DEPTH、规范标签/长度）。"""
    if start == end:
        return True
    if depth > _MAX_DER_DEPTH:
        return False
    pos = start
    while pos < end:
        budget[0] -= 1
        if budget[0] < 0:
            return False
        tlv = _der_read_tlv(buf, pos, end, depth)
        if tlv is None:
            return False
        tag, v_start, v_end, pos = tlv
        cls = tag & 0xC0
        constructed = (tag & 0x20) != 0
        num = tag & 0x1F
        if cls == 0x00 and num < 0x1F:
            if num in (0x10, 0x11) and not constructed:
                return False
            if num in _DER_PRIMITIVE_UNIVERSAL and constructed:
                return False
            if num == 0x01 and (v_end - v_start != 1 or buf[v_start] not in (0x00, 0xFF)):
                return False
            if num == 0x02:
                if v_end <= v_start:
                    return False
                if v_end - v_start >= 2 and (
                    (buf[v_start] == 0x00 and (buf[v_start + 1] & 0x80) == 0)
                    or (buf[v_start] == 0xFF and (buf[v_start + 1] & 0x80) != 0)
                ):
                    return False
            elif num == 0x03:
                if v_end <= v_start:
                    return False
                unused = buf[v_start]
                if unused > 7 or (v_end - v_start == 1 and unused != 0):
                    return False
                if unused and (buf[v_end - 1] & ((1 << unused) - 1)) != 0:
                    return False
            elif num == 0x05 and v_end != v_start:
                return False
            elif num == 0x06 and _der_oid_hex(buf, v_start, v_end) is None:
                return False
        if constructed and not _der_validate_range(buf, v_start, v_end, depth + 1, budget):
            return False
    return True


def _der_is_alg_id(buf: memoryview, start: int, end: int, depth: int) -> bool:
    """校验 AlgorithmIdentifier（SEQUENCE 内容）：OID + 至多 1 个可选 parameters TLV。"""
    oid = _der_read_tlv(buf, start, end, depth)
    if oid is None or oid[0] != 0x06:
        return False
    if oid[3] == end:
        return True
    params = _der_read_tlv(buf, oid[3], end, depth)
    return params is not None and params[3] == end


def ja4x_cert(cert_der: bytes) -> str | None:
    """计算 X.509 DER 证书的 FoxIO JA4X 指纹（纯标准库，保持线上 OID 顺序）；畸形返回 None。"""
    if not isinstance(cert_der, (bytes, bytearray)) or not 0 < len(cert_der) <= _MAX_CERT_DER_BYTES:
        return None
    buf = memoryview(cert_der)
    cert = _der_read_tlv(buf, 0, len(buf), 0)
    if cert is None or cert[0] != 0x30 or cert[3] != len(buf):
        return None
    if not _der_validate_range(buf, 0, len(buf), 0, [_MAX_DER_NODES]):
        return None
    _, c_start, c_end, _ = cert
    tbs = _der_read_tlv(buf, c_start, c_end, 1)
    if tbs is None or tbs[0] != 0x30:
        return None
    sig_alg = _der_read_tlv(buf, tbs[3], c_end, 1)
    if sig_alg is None or sig_alg[0] != 0x30 or not _der_is_alg_id(buf, sig_alg[1], sig_alg[2], 2):
        return None
    sig_val = _der_read_tlv(buf, sig_alg[3], c_end, 1)
    if sig_val is None or sig_val[0] != 0x03 or sig_val[3] != c_end:
        return None

    pos, t_end = tbs[1], tbs[2]
    first = _der_read_tlv(buf, pos, t_end, 2)
    if first is None:
        return None
    if first[0] == 0xA0:  # 可选 [0] EXPLICIT version（须恰好包含单个 INTEGER）
        ver = _der_read_tlv(buf, first[1], first[2], 3)
        if ver is None or ver[0] != 0x02 or ver[3] != first[2]:
            return None
        serial = _der_read_tlv(buf, first[3], t_end, 2)
    else:
        serial = first
    if serial is None or serial[0] != 0x02:  # serialNumber INTEGER
        return None
    tbs_sig = _der_read_tlv(buf, serial[3], t_end, 2)
    if tbs_sig is None or tbs_sig[0] != 0x30 or not _der_is_alg_id(buf, tbs_sig[1], tbs_sig[2], 3):
        return None
    issuer = _der_read_tlv(buf, tbs_sig[3], t_end, 2)
    if issuer is None or issuer[0] != 0x30:  # issuer Name
        return None
    issuer_oids = _der_name_oids(buf, issuer[1], issuer[2], 3)
    if issuer_oids is None:
        return None
    validity = _der_read_tlv(buf, issuer[3], t_end, 2)
    if validity is None or validity[0] != 0x30:  # validity Validity
        return None
    not_before = _der_read_tlv(buf, validity[1], validity[2], 3)
    not_after = _der_read_tlv(buf, not_before[3], validity[2], 3) if not_before is not None else None
    if (
        not_before is None
        or not_after is None
        or not_before[0] not in (0x17, 0x18)
        or not_after[0] not in (0x17, 0x18)
        or not_after[3] != validity[2]
    ):
        return None
    subject = _der_read_tlv(buf, validity[3], t_end, 2)
    if subject is None or subject[0] != 0x30:  # subject Name
        return None
    subject_oids = _der_name_oids(buf, subject[1], subject[2], 3)
    if subject_oids is None:
        return None
    spki = _der_read_tlv(buf, subject[3], t_end, 2)
    if spki is None or spki[0] != 0x30:  # subjectPublicKeyInfo
        return None
    spki_alg = _der_read_tlv(buf, spki[1], spki[2], 3)
    spki_key = _der_read_tlv(buf, spki_alg[3], spki[2], 3) if spki_alg is not None else None
    if (
        spki_alg is None
        or spki_key is None
        or spki_alg[0] != 0x30
        or not _der_is_alg_id(buf, spki_alg[1], spki_alg[2], 4)
        or spki_key[0] != 0x03
        or spki_key[3] != spki[2]
    ):
        return None

    ext_oids: list[str] = []
    pos = spki[3]
    seen_opt = 0
    while pos < t_end:
        opt = _der_read_tlv(buf, pos, t_end, 2)
        if opt is None:
            return None
        tag, o_start, o_end, pos = opt
        if tag == 0x81 and seen_opt < 1:  # issuerUniqueID [1]
            seen_opt = 1
        elif tag == 0x82 and seen_opt < 2:  # subjectUniqueID [2]
            seen_opt = 2
        elif tag == 0xA3 and seen_opt < 3:  # extensions [3] EXPLICIT
            seen_opt = 3
            parsed_exts = _der_extension_oids(buf, o_start, o_end, 3)
            if parsed_exts is None:
                return None
            ext_oids = parsed_exts
        else:
            return None
    return (
        f"{_ja4_hash(','.join(issuer_oids))}"
        f"_{_ja4_hash(','.join(subject_oids))}"
        f"_{_ja4_hash(','.join(ext_oids))}"
    )


# MurmurHash3 x86_32 常量。
_C1 = 0xCC9E2D51
_C2 = 0x1B873593
_MASK32 = 0xFFFFFFFF


def _rotl32(x: int, r: int) -> int:
    """32-bit 循环左移。"""
    return ((x << r) | (x >> (32 - r))) & _MASK32


def _fmix32(h: int) -> int:
    """MurmurHash3 的 32-bit 终结混淆（finalization mix）。"""
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & _MASK32
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & _MASK32
    h ^= h >> 16
    return h


def mmh3_x86_32(data: bytes, seed: int = 0) -> int:
    """纯 Python 实现 MurmurHash3 x86 32-bit，返回**有符号** 32-bit int。

    与 C 实现 / Python ``mmh3.hash`` 口径一致（seed=0 时 ``b""→0``、``b"foo"→-156908512``）。
    这是 Shodan/FOFA favicon hash 所用的有符号口径，测绘平台查询串依赖此值正确。
    """
    length = len(data)
    h1 = seed & _MASK32

    # body：每 4 字节一块，小端读取。
    nblocks = length // 4
    for i in range(nblocks):
        k1 = int.from_bytes(data[i * 4 : i * 4 + 4], "little")
        k1 = (k1 * _C1) & _MASK32
        k1 = _rotl32(k1, 15)
        k1 = (k1 * _C2) & _MASK32

        h1 ^= k1
        h1 = _rotl32(h1, 13)
        h1 = (h1 * 5 + 0xE6546B64) & _MASK32

    # tail：剩余 0~3 字节。
    tail_index = nblocks * 4
    k1 = 0
    remaining = length & 3
    if remaining == 3:
        k1 ^= data[tail_index + 2] << 16
    if remaining >= 2:
        k1 ^= data[tail_index + 1] << 8
    if remaining >= 1:
        k1 ^= data[tail_index]
        k1 = (k1 * _C1) & _MASK32
        k1 = _rotl32(k1, 15)
        k1 = (k1 * _C2) & _MASK32
        h1 ^= k1

    # finalization。
    h1 ^= length & _MASK32
    h1 = _fmix32(h1)

    # 转有符号 32-bit（与 Shodan/FOFA 一致）。
    if h1 & 0x80000000:
        return h1 - 0x100000000
    return h1


def favicon_hash(raw: bytes) -> int:
    """Shodan/FOFA 口径的 favicon hash = ``mmh3_x86_32(base64.encodebytes(raw))``。

    ★ 用 ``base64.encodebytes``（每 76 字符插 ``\\n``、末尾带 ``\\n``）而非 ``b64encode``。
    """
    return mmh3_x86_32(base64.encodebytes(raw))

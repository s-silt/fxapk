"""文本 / URL / host / IP 解析与标量工具 —— 端点类分析器共享的纯函数实现。

以 analyzers/endpoints.py 的最完整实现为基准抽出，供 endpoints / js_bundle 等
分析器复用，消除逐字重复的本地副本。这里全部是纯函数（无状态、无副作用），
行为与原 endpoints.py 私有实现逐字一致。

约束：
- 纯标准库，禁止 import androguard / 任何分析器。
- 全程 type hints。
"""

from __future__ import annotations

import ipaddress
import re


def as_str_list(value: object) -> list[str]:
    """把规则字段规整为 str 列表（容忍 None / 非 list / 含非 str 元素）。"""
    if not isinstance(value, list):
        return []
    return [item.strip() for item in value if isinstance(item, str) and item.strip()]


def truncate(text: str, limit: int) -> str:
    """超过 limit 截断并追加省略号；否则原样返回。"""
    if len(text) <= limit:
        return text
    return text[:limit] + "…"


def strip_url_tail(url: str) -> str:
    """去掉 URL 尾部常见标点噪音（句号、逗号、引号、闭合括号等）。"""
    url = url.strip()
    # Keep the original bracket rule, but avoid copying/counting the whole
    # prefix for every trailing character (quadratic on long punctuation).
    end = len(url)
    auth_ipv6_close = -1
    scheme_sep = url.find("://")
    if scheme_sep != -1:
        auth_start = scheme_sep + 3
        auth_stop = end
        for sep in ("/", "?", "#"):
            s_idx = url.find(sep, auth_start)
            if s_idx != -1 and s_idx < auth_stop:
                auth_stop = s_idx
        at_idx = url.rfind("@", auth_start, auth_stop)
        if at_idx != -1:
            auth_start = at_idx + 1
        if auth_start < auth_stop and url[auth_start] == "[":
            rb_idx = url.find("]", auth_start, auth_stop)
            if rb_idx != -1:
                auth_ipv6_close = rb_idx
    bracket_counts: dict[str, tuple[int, int]] = {}
    while end and url[end - 1] in ".,;:'\")]}>" + "”’、，。；":
        tail = url[end - 1]
        if tail == "]" and (end - 1) == auth_ipv6_close:
            break
        if tail in ")]":
            if tail not in bracket_counts:
                opening = "(" if tail == ")" else "["
                bracket_counts[tail] = (url.count(opening), url.count(tail))
            opens, closes = bracket_counts[tail]
            if opens > closes:
                break
            bracket_counts[tail] = (opens, closes - 1)
        end -= 1
    return url if end == len(url) else url[:end]


#: 端口最多 5 位十进制数字（上限 65535）；先限长再 int()，超长数字串不触发整数转换长度上限。
_MAX_PORT_DIGITS = 5


def host_from_url(url: str) -> str:
    """从 URL 取 host（去 scheme / userinfo / port / path）。失败返回空。"""
    try:
        after = url.split("://", 1)[1]
    except IndexError:
        return ""
    # 截到 path/query/fragment 之前
    for sep in ("/", "?", "#"):
        idx = after.find(sep)
        if idx != -1:
            after = after[:idx]
    # 去 userinfo
    if "@" in after:
        after = after.rsplit("@", 1)[1]
    if after.startswith("["):  # IPv6 字面量（保留外层方括号契约）
        end = after.find("]")
        if end == -1:
            return ""
        rest = after[end + 1 :]
        if rest and not (
            rest.startswith(":")
            and 1 <= len(rest) - 1 <= _MAX_PORT_DIGITS
            and rest[1:].isascii()
            and rest[1:].isdigit()
            and 1 <= int(rest[1:]) <= 65535
        ):
            return ""
        return after[: end + 1].lower()
    if ":" in after:
        host_part, port_part = after.split(":", 1)
        if port_part and not (
            len(port_part) <= _MAX_PORT_DIGITS
            and port_part.isascii()
            and port_part.isdigit()
            and 1 <= int(port_part) <= 65535
        ):
            return ""
        after = host_part
    return after.strip().rstrip(".").lower()


def is_noise_bare_ip(ip_str: str) -> bool:
    """裸 IP 是否为版本号/网络地址/保留段噪音（C4 降噪）。

    仅作用于"裸 IP"——URL host 内的 IP 仍走 host 通道不受此限（URL 形式的私网/示例
    IP 仍产端点，与现状一致）。判为噪音的情形：
    - 首段或末段为 0 的四段值（常见于版本串与网络地址，如末段归零的 SDK 版本号）。
    - bogon / 保留 / 示例段（用 ipaddress 判定，比手写段更稳）：私网(RFC1918) /
      回环(127/8) / 链路本地(169.254/16) / 保留 / 多播 / 未指定。这类裸 IP 无调证价值。
    注意：TEST-NET（192.0.2/24 等 RFC5737 文档示例段）不被 ipaddress 判为 is_reserved，
    故由调用方的 noise_ips denylist 或 host 通道处理；本函数不强行覆盖。
    """
    octets = ip_str.split(".")
    if len(octets) != 4:
        return False
    if octets[0] == "0" or octets[-1] == "0":
        return True
    try:
        ip = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def parse_ipv4(ip_str: str) -> ipaddress.IPv4Address | None:
    """严格解析 IPv4（每段 0-255）。非法返回 None。"""
    parts = ip_str.split(".")
    if len(parts) != 4:
        return None
    for p in parts:
        if not p.isdigit() or len(p) > 3:
            return None
        if int(p) > 255:
            return None
    try:
        return ipaddress.IPv4Address(ip_str)
    except ValueError:
        return None


def parse_ipv6(ip_str: str) -> ipaddress.IPv6Address | None:
    """严格解析 IPv6 字面量（兼容可选方括号包裹，拒绝 zone ID）。非法返回 None。"""
    s = ip_str.strip()
    if s.startswith("["):
        if not s.endswith("]"):
            return None
        s = s[1:-1]
    elif s.endswith("]"):
        return None
    if not s or ":" not in s or "%" in s:
        return None
    try:
        return ipaddress.IPv6Address(s)
    except ValueError:
        return None


def parse_ip(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """解析 IPv4 或（可选方括号包裹的）IPv6 字面量。非法返回 None。"""
    ip4 = parse_ipv4(ip_str)
    if ip4 is not None:
        return ip4
    return parse_ipv6(ip_str)


_NAT64_NET = ipaddress.IPv6Network("64:ff9b::/96")  # leak-scan: allow RFC 6052 NAT64 协议前缀常量


def ip_is_private(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """RFC1918 / ULA / 回环 / 链路本地 / 未指定 / 保留 / 多播（含内嵌 IPv4） → 私网。"""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip_is_private(ip.ipv4_mapped)
        if ip in _NAT64_NET:
            return ip_is_private(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        if ip.sixtofour is not None and ip_is_private(ip.sixtofour):
            return True
        if ip.teredo is not None and any(ip_is_private(t) for t in ip.teredo):
            return True
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_reserved
        or ip.is_multicast
    )


def ip_in_noise_list(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    noise_ips: frozenset[str] | set[str] | tuple[str, ...],
) -> bool:
    """检查 IP（及其 IPv4-mapped 内嵌 IPv4）是否命中去噪黑名单。"""
    if str(ip) in noise_ips:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return str(ip.ipv4_mapped) in noise_ips
    return False


_PRIVATE_RESERVED_SUFFIXES: tuple[str, ...] = (
    ".localhost",    # RFC 6761：恒指回环
    ".local",        # RFC 6762：mDNS 链路本地
    ".home.arpa",    # RFC 8375：家庭网络
    ".localdomain",  # 本机后缀，不可路由
    ".internal",     # ICANN SSAC113：私网专用保留顶级域
    ".lan",          # 常见局域网后缀，不可路由
)


def host_is_private(host: str) -> bool:
    """host 本身若是 IPv4/IPv6 字面量（含可选 :port）且私网 → True；否则按本机别名 / 保留私网后缀判定。"""
    bare = host.strip().lower().rstrip(".")
    if bare.startswith("["):
        rb = bare.find("]")
        if rb != -1:
            bare = bare[: rb + 1]
    elif bare.count(":") == 1:
        host_cand, port_cand = bare.split(":", 1)
        if port_cand.isascii() and port_cand.isdigit():
            bare = host_cand.rstrip(".")
    ip = parse_ip(bare)
    if ip is not None:
        return ip_is_private(ip)
    if bare in ("localhost", "localhost.localdomain"):
        return True
    return any(bare == suffix.lstrip(".") or bare.endswith(suffix) for suffix in _PRIVATE_RESERVED_SUFFIXES)


def valid_url_host(host: str) -> bool:
    """URL 的 host 是否像真实主机：IPv4/IPv6 字面量 / 含点且末段合法 / 本机别名。"""
    host = host.strip().rstrip(".")
    if not host:
        return False
    if host.startswith("[") or host.endswith("]"):
        return host.startswith("[") and host.endswith("]") and parse_ipv6(host) is not None
    if parse_ipv4(host) is not None:
        return True
    if ":" in host:
        return parse_ipv6(host) is not None
    if host in ("localhost", "localhost.localdomain"):
        return True
    if "." not in host:
        return False
    last = host.rsplit(".", 1)[-1]
    low_last = last.lower()
    return (last.isalpha() and 2 <= len(last) <= 24) or (low_last.startswith("xn--") and 5 <= len(low_last) <= 63)


def looks_keyish(value: str) -> bool:
    """值是否“像密钥”：纯十六进制 / 含 Base64 特征字符 / 字母数字混合。"""
    if re.fullmatch(r"[0-9a-fA-F]+", value):
        return True
    if any(c in value for c in "+/="):
        return True
    if any(c.isdigit() for c in value) and any(c.isalpha() for c in value):
        return True
    return False

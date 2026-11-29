"""fxapk.dynamic._pcap_wire — 离线 pcap/pcapng 帧迭代 + 链路层/IP/L4 头解析（纯标准库）。

由 :mod:`fxapk.dynamic.pcap_ingest` 拆出并原名再导出；行为与原实现逐字节一致。
本模块不 import 任何兄弟模块（叶子），不会成环。
"""

from __future__ import annotations

import logging
import socket
import struct
from collections.abc import Iterator

# 沿用拆分前的 logger 名，日志过滤/捕获配置不变。
logger = logging.getLogger("fxapk.dynamic.pcap_ingest")


# ---------------------------------------------------------------------------
# 帧迭代：经典 pcap + pcapng（best-effort）
# ---------------------------------------------------------------------------


def _iter_frames(data: bytes, diag: dict[str, object] | None = None) -> Iterator[tuple[float, int, bytes]]:
    if len(data) < 24:
        return
    magic = data[:4]
    # 经典 pcap 有微秒(a1b2c3d4 / d4c3b2a1)与纳秒(a1b23c4d / 4d3cb2a1)两种精度魔数,
    # 小数字段除数不同:µs→1e6、ns→1e9。混用会让 observed_at 偏移最多近千秒。
    if magic == b"\xa1\xb2\xc3\xd4":
        endian, frac_div = ">", 1e6
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, frac_div = ">", 1e9
    elif magic == b"\xd4\xc3\xb2\xa1":
        endian, frac_div = "<", 1e6
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, frac_div = "<", 1e9
    elif magic == b"\x0a\x0d\x0d\x0a":
        yield from _iter_pcapng(data, diag)
        return
    else:
        logger.info("[pcap] 非 pcap/pcapng（magic=%s），跳过", magic.hex())
        return
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    off = 24
    n = len(data)
    while off + 16 <= n:
        ts_sec, ts_usec_or_nsec, incl, _orig = struct.unpack(endian + "IIII", data[off : off + 16])
        off += 16
        if incl < 0 or off + incl > n:
            if diag is not None:  # 记录声明字节数超出实际 = 文件中途截断（有效头、非坏 magic）
                diag["truncated"] = True
            break
        frame = data[off : off + incl]
        off += incl
        yield (float(ts_sec) + ts_usec_or_nsec / frac_div, linktype, frame)


def _pcapng_if_tsresol(idb_body: bytes, endian: str) -> float:
    """从 IDB 选项解析 if_tsresol(code 9) → 时间戳除数。缺省 1e6（微秒）。

    值字节 v：MSB=0 → 10^(v&0x7f) 秒的负幂（如 v=6→µs=1e6、v=9→ns=1e9）；MSB=1 → 2^(v&0x7f)。
    没有它就默认微秒——旧代码对所有 EPB 硬编码 /1e6，遇纳秒(if_tsresol=9)的 pcapng 会把时间戳放大 1000×，
    与 socket 时间线形成假「已知冲突」、把本应 confirmed 的五元组归因误降级。
    """
    # IDB body: linktype(2) reserved(2) snaplen(4) 之后是 options(TLV: code(2) len(2) value 4字节对齐)。
    opt = 8
    while opt + 4 <= len(idb_body):
        code, length = struct.unpack(endian + "HH", idb_body[opt : opt + 4])
        opt += 4
        if code == 0:  # opt_endofopt
            break
        if code == 9 and length >= 1:  # if_tsresol
            v = idb_body[opt]
            return float(2 ** (v & 0x7F)) if (v & 0x80) else float(10 ** (v & 0x7F))
        opt += (length + 3) & ~3  # 4 字节对齐
    return 1e6


def _iter_pcapng(data: bytes, diag: dict[str, object] | None = None) -> Iterator[tuple[float, int, bytes]]:
    """最小 pcapng：按 section 跟踪字节序 + 每接口 linktype/if_tsresol，产出 Enhanced/Simple Packet Block 的帧。"""
    n = len(data)
    if n < 12:
        return
    endian = "<"  # 占位，遇首个 SHB 即按其 byte-order magic 重定
    linktypes: list[int] = []
    tsresols: list[float] = []
    off = 0
    while off + 8 <= n:
        # SHB 的 block type 0x0A0D0D0A 字节序无关（回文）——每遇 SHB 重定本 section 字节序 + 重置接口表
        # （pcapng 允许多 section 用不同字节序；旧代码只在首个 SHB 判一次，后续异序 section 被误解或停止）。
        if data[off : off + 4] == b"\x0a\x0d\x0d\x0a":
            if off + 12 > n:
                if diag is not None:
                    diag["truncated"] = True
                break
            endian = "<" if data[off + 8 : off + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            linktypes = []
            tsresols = []
        btype, blen = struct.unpack(endian + "II", data[off : off + 8])
        if blen < 12 or off + blen > n:
            if diag is not None and off + blen > n:  # 块长越界=中途截断（blen<12 是坏块结构，非截断，不误标）
                diag["truncated"] = True
            break
        body = data[off + 8 : off + blen - 4]
        if btype == 0x00000001:  # IDB: linktype(2) reserved(2) snaplen(4) options...
            if len(body) >= 2:
                linktypes.append(struct.unpack(endian + "H", body[:2])[0])
                tsresols.append(_pcapng_if_tsresol(body, endian))
        elif btype == 0x00000006:  # EPB: interface_id(4) ts_hi(4) ts_lo(4) caplen(4) origlen(4) data
            if len(body) >= 20:
                if_id, ts_hi, ts_lo, caplen, _orig = struct.unpack(endian + "IIIII", body[:20])
                # 非法 interface_id（越界或尚无 IDB）= malformed 块：跳过，不借用接口 0 的 linktype/tsresol 误解。
                # linktypes/tsresols 逐 IDB 成对追加，len 一致，故 if_id 合法即两者都可安全索引。
                if if_id < len(linktypes):
                    frame = body[20 : 20 + caplen]
                    yield (((ts_hi << 32) | ts_lo) / tsresols[if_id], linktypes[if_id], frame)
        elif btype == 0x00000003:  # Simple Packet Block：无时间戳 → 0.0（下游按 <=0 = 未知处理，不当真时刻）
            lt = linktypes[0] if linktypes else 1
            if len(body) >= 4:
                yield (0.0, lt, body[4:])
        off += blen


# ---------------------------------------------------------------------------
# 链路层 → IP → L4
# ---------------------------------------------------------------------------


def _strip_link(linktype: int, frame: bytes) -> tuple[int | None, bytes]:
    """剥链路层，返回 (ethertype, ip_payload)。ethertype 0x0800=IPv4 0x86dd=IPv6。"""
    if linktype == 1:  # Ethernet
        if len(frame) < 14:
            return None, b""
        et = struct.unpack("!H", frame[12:14])[0]
        payload = frame[14:]
        while et == 0x8100 and len(payload) >= 4:  # 802.1Q VLAN
            et = struct.unpack("!H", payload[2:4])[0]
            payload = payload[4:]
        return et, payload
    if linktype in (101, 12, 14):  # RAW IP
        if not frame:
            return None, b""
        ver = frame[0] >> 4
        return (0x0800 if ver == 4 else 0x86DD if ver == 6 else None), frame
    if linktype == 113:  # Linux SLL（v1，16 字节头）
        if len(frame) < 16:
            return None, b""
        return struct.unpack("!H", frame[14:16])[0], frame[16:]
    if linktype == 276:  # Linux SLL2（-i any 在 libpcap>=1.10 / tcpdump>=4.99 下的产物，20 字节头）
        if len(frame) < 20:
            return None, b""
        # SLL2：protocol(EtherType) 在头部 offset 0，IP 载荷从 offset 20 起。
        return struct.unpack("!H", frame[0:2])[0], frame[20:]
    if linktype == 0:  # BSD loopback
        if len(frame) < 4:
            return None, b""
        fam = struct.unpack("=I", frame[:4])[0]
        return (0x0800 if fam == 2 else 0x86DD), frame[4:]
    return None, b""


def _parse_ipv4(b: bytes) -> tuple[int, str, str, bytes] | None:
    """解析 IPv4 头，返回 ``(protocol, src, dst, L4 载荷)``。

    ★载荷必须按头里的 ``total_length`` 截断，不能一路切到帧尾：抓包工具会在 IP 数据之后
    追加自己的元数据（PCAPdroid 的 ``dump_extensions`` 就在帧尾附 UID/包名），那段字节
    若继续喂给 TCP/TLS 解析，碰上 ``0x16`` 开头就会被读成 ClientHello，解出**伪 SNI**。
    实测样本里目标的 30124/30139 后端因此被绑上了 zhihu.com / bilibili.com。  # leak-scan: allow SNI 伪装判据说明：借用的知名域名是被冒用方，非本方资产

    ``total_length`` 不可信（小于头长，或大于实际字节）时退回按实际字节切——宁可少截
    也不能因为一个坏字段把整包丢掉。
    """
    if len(b) < 20:
        return None
    ihl = (b[0] & 0x0F) * 4
    if ihl < 20 or len(b) < ihl:
        return None
    total_length = struct.unpack("!H", b[2:4])[0]
    end = total_length if ihl <= total_length <= len(b) else len(b)
    return b[9], socket.inet_ntoa(b[12:16]), socket.inet_ntoa(b[16:20]), b[ihl:end]


def _parse_ipv6(b: bytes) -> tuple[int, str, str, bytes] | None:
    """解析 IPv6 头，返回 ``(next-header, src, dst, L4 载荷)``；扩展头从简（非 6/17 即跳过）。

    与 IPv4 同理按 ``payload_length`` 截断——见 :func:`_parse_ipv4` 的说明。
    """
    if len(b) < 40:
        return None
    src = socket.inet_ntop(socket.AF_INET6, b[8:24])
    dst = socket.inet_ntop(socket.AF_INET6, b[24:40])
    next_header = b[6]
    payload_length = struct.unpack("!H", b[4:6])[0]
    end = 40 + payload_length
    # ★payload_length==0 只在 next-header 是 Hop-by-Hop(0) 时才可能是 Jumbogram
    #   （RFC 2675：真实长度在逐跳选项里）。普通的零载荷 IPv6 包同样合法且常见，
    #   把它一律当 Jumbogram 退回全帧，等于又把抓包工具的帧尾元数据喂回给 L4 解析。
    if payload_length == 0:
        if next_header == 0:
            end = len(b)          # 可能是 Jumbogram，本层不解扩展头，保守取全部
        else:
            end = 40              # 确实没有载荷
    elif end > len(b):
        end = len(b)              # 抓包截断或字段坏 → 退回实际字节
    return next_header, src, dst, b[40:end]


def _parse_tcp(b: bytes) -> tuple[int, int, int, int, bytes] | None:
    if len(b) < 20:
        return None
    sport, dport = struct.unpack("!HH", b[:4])
    seq = struct.unpack("!I", b[4:8])[0]  # 序列号：跨段 TLS 握手重组用
    flags = b[13]  # TCP 标志字节（FIN/SYN/RST/PSH/ACK…）
    off = (b[12] >> 4) * 4
    if off < 20 or len(b) < off:
        return sport, dport, seq, flags, b""
    return sport, dport, seq, flags, b[off:]


def _parse_udp(b: bytes) -> tuple[int, int, bytes] | None:
    if len(b) < 8:
        return None
    sport, dport = struct.unpack("!HH", b[:4])
    return sport, dport, b[8:]


def ja4_from_observed_client_hello(observed: dict[str, object]) -> str | None:
    """把**已由上游完整解码**的 ClientHello 字段映射为 JA4；缺字段/类型错/未标 complete 返回 None。

    ★集成缺口：本模块不解析 TLS；pcap_ingest 的 TLS 解析器目前并不产出这些字段，
    因此实际 pcap 流程里尚不会自动产生 JA4，需在该解析器所在模块另行接线。
    """
    from fxapk.network.fingerprints import TlsClientHelloFields, ja4_client

    try:
        fields = TlsClientHelloFields(
            transport=str(observed["transport"]),
            legacy_version=observed["legacy_version"],  # type: ignore[arg-type]
            supported_versions=tuple(observed["supported_versions"]),  # type: ignore[arg-type]
            cipher_suites=tuple(observed["cipher_suites"]),  # type: ignore[arg-type]
            extensions=tuple(observed["extensions"]),  # type: ignore[arg-type]
            signature_algorithms=tuple(observed["signature_algorithms"]),  # type: ignore[arg-type]
            alpn_protocols=tuple(observed["alpn_protocols"]),  # type: ignore[arg-type]
            complete=observed.get("complete") is True,
        )
    except (KeyError, TypeError):
        return None
    return ja4_client(fields)

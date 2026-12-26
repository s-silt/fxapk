"""fxapk.dynamic._pcap_wire — 离线 pcap/pcapng 帧迭代 + 链路层/IP/L4 头解析（纯标准库）。

由 :mod:`fxapk.dynamic.pcap_ingest` 拆出并原名再导出；行为与原实现逐字节一致。
本模块不 import 任何兄弟模块（叶子），不会成环。
"""

from __future__ import annotations

import logging
import os
import socket
import stat
import struct
from collections.abc import Iterator
from io import BytesIO
from pathlib import Path
from typing import BinaryIO, Protocol

# 沿用拆分前的 logger 名，日志过滤/捕获配置不变。
logger = logging.getLogger("fxapk.dynamic.pcap_ingest")


# ---------------------------------------------------------------------------
# 帧迭代：经典 pcap + pcapng（best-effort）
# ---------------------------------------------------------------------------


#: 底层流单次 read 上限：与 ``bounded_io.read_limited`` 同为 64 KiB，任何声明长度都不会触发整块预分配。
_READ_CHUNK = 65536
_PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"
_PCAPNG_DSB = 0x0000000A
_DSB_SECRETS_TLSK = 0x544C534B
_MAX_DSB_SCAN_BYTES = 256 * 1024 * 1024
_MAX_DSB_BLOCKS = 2_000_000


class _CaptureBudgetExceeded(Exception):
    """流式累计读取超过字节预算（等价于整读 ``limit+1`` 字节后 ``len > limit``）。"""


class _CaptureReadError(Exception):
    """底层流 read 抛出的 OSError；须穿透逐帧/整体解析的兜底，由入口按读失败处理。"""

    def __init__(self, error: OSError) -> None:
        super().__init__(str(error))
        self.error = error


class _ReadableStream(Protocol):
    """:class:`_BoundedReader` 对底层流的唯一需求：``read(n)`` 返回至多 n 字节，EOF 返回空。"""

    def read(self, n: int, /) -> bytes: ...


class _BoundedReader:
    """有界顺序读：只持有当前帧/块字节，累计读量超 ``limit`` 即抛 :class:`_CaptureBudgetExceeded`。

    ``read(n)`` 只在 EOF 时短读，按 64 KiB 分块向底层流取数——伪造的超大 incl/blen
    最多读到文件尾或预算上限，不会按声明值预分配。
    """

    __slots__ = ("_stream", "_limit", "_consumed", "_pending")

    def __init__(self, stream: _ReadableStream, limit: int) -> None:
        self._stream = stream
        self._limit = limit
        self._consumed = 0
        self._pending = b""

    def unread(self, data: bytes) -> None:
        self._pending = data + self._pending

    def _raw(self, n: int) -> bytes:
        parts: list[bytes] = []
        while n > 0:
            try:
                part = self._stream.read(min(_READ_CHUNK, n, self._limit + 1 - self._consumed))
            except OSError as exc:
                raise _CaptureReadError(exc) from exc
            if not part:
                break
            self._consumed += len(part)
            if self._consumed > self._limit:
                raise _CaptureBudgetExceeded
            parts.append(part)
            n -= len(part)
        return parts[0] if len(parts) == 1 else b"".join(parts)

    def read(self, n: int) -> bytes:
        if n <= 0:
            return b""
        pending = self._pending
        if not pending:
            return self._raw(n)
        if len(pending) >= n:
            self._pending = pending[n:]
            return pending[:n]
        self._pending = b""
        return pending + self._raw(n - len(pending))

    def skip(self, n: int) -> int:
        """丢弃至多 ``n`` 字节（只在 EOF 时少于 n），返回实际丢弃数；预算/OSError 语义同 :meth:`read`，不累积数据。"""
        if n <= 0:
            return 0
        pending = self._pending
        if len(pending) >= n:
            self._pending = pending[n:]
            return n
        self._pending = b""
        done = len(pending)
        while done < n:
            try:
                part = self._stream.read(min(_READ_CHUNK, n - done, self._limit + 1 - self._consumed))
            except OSError as exc:
                raise _CaptureReadError(exc) from exc
            if not part:
                break
            self._consumed += len(part)
            if self._consumed > self._limit:
                raise _CaptureBudgetExceeded
            done += len(part)
        return done

    def drain(self) -> None:
        """读完剩余字节（丢弃）以确认整份输入未超预算。"""
        self._pending = b""
        while self._raw(_READ_CHUNK):
            pass


def _bytes_reader(data: bytes) -> _BoundedReader:
    return _BoundedReader(BytesIO(data), len(data))


def _iter_frames(data: bytes, diag: dict[str, object] | None = None) -> Iterator[tuple[float, int, bytes]]:
    yield from _iter_frames_reader(_bytes_reader(data), diag)


def _iter_frames_reader(reader: _BoundedReader, diag: dict[str, object] | None = None) -> Iterator[tuple[float, int, bytes]]:
    head = reader.read(24)
    if len(head) < 24:
        return
    magic = head[:4]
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
    elif magic == _PCAPNG_SHB:
        reader.unread(head)
        yield from _iter_pcapng_reader(reader, diag)
        return
    else:
        logger.info("[pcap] 非 pcap/pcapng（magic=%s），跳过", magic.hex())
        return
    linktype = struct.unpack(endian + "I", head[20:24])[0]
    rec = struct.Struct(endian + "IIII")
    while True:
        hdr = reader.read(16)
        if len(hdr) < 16:
            break
        ts_sec, ts_usec_or_nsec, incl, _orig = rec.unpack(hdr)
        frame = reader.read(incl)
        if len(frame) < incl:
            if diag is not None:  # 记录声明字节数超出实际 = 文件中途截断（有效头、非坏 magic）
                diag["truncated"] = True
            break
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
    if len(data) < 12:
        return
    yield from _iter_pcapng_reader(_bytes_reader(data), diag)


def _iter_pcapng_reader(reader: _BoundedReader, diag: dict[str, object] | None = None) -> Iterator[tuple[float, int, bytes]]:
    """最小 pcapng：按 section 跟踪字节序 + 每接口 linktype/if_tsresol，产出 Enhanced/Simple Packet Block 的帧。"""
    endian = "<"  # 占位，遇首个 SHB 即按其 byte-order magic 重定
    linktypes: list[int] = []
    tsresols: list[float] = []
    while True:
        head = reader.read(8)
        if len(head) < 8:
            break
        # SHB 的 block type 0x0A0D0D0A 字节序无关（回文）——每遇 SHB 重定本 section 字节序 + 重置接口表
        # （pcapng 允许多 section 用不同字节序；旧代码只在首个 SHB 判一次，后续异序 section 被误解或停止）。
        lead = b""
        if head[:4] == _PCAPNG_SHB:
            lead = reader.read(4)
            if len(lead) < 4:
                if diag is not None:
                    diag["truncated"] = True
                break
            endian = "<" if lead == b"\x4d\x3c\x2b\x1a" else ">"
            linktypes = []
            tsresols = []
        btype, blen = struct.unpack(endian + "II", head)
        need = blen - 8 - len(lead)  # 块内 head(+byte-order magic) 之后尚需的字节
        if blen < 12:
            # 坏块结构，非截断不误标；但块长仍越过文件尾时与原判据一致标截断。
            if need > 0 and reader.skip(need) < need and diag is not None:
                diag["truncated"] = True
            break
        if btype not in (0x00000001, 0x00000006, 0x00000003):
            # SHB（仅需 byte-order magic）与未解析块：按块长丢弃，不持有块体。
            if reader.skip(need) < need:
                if diag is not None:  # 块长越界=中途截断
                    diag["truncated"] = True
                break
            continue
        rest = reader.read(need)
        if len(rest) < need:
            if diag is not None:  # 块长越界=中途截断
                diag["truncated"] = True
            break
        body = rest[:-4]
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


def _open_regular_readonly(path: Path) -> BinaryIO | None:
    """只读打开常规文件，拒绝符号链接、FIFO、目录等非规则文件。"""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    fh: BinaryIO | None = None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            return None
        fh = os.fdopen(fd, "rb")
    except OSError:
        os.close(fd)
        return None
    return fh


def extract_pcapng_dsb_keylog(pcap_path: Path, max_bytes: int = 4 * 1024 * 1024) -> bytes:
    """从 pcapng 提取 Decryption Secrets Block (0x0000000A) 中的 TLSK (0x544C534B) 密钥日志。

    按 section 字节序解析（兼容 LE/BE 与多 section）；拒绝符号链接与非规则文件；
    对块数、单块与总扫描/总提取字节施加硬上限，且所有输出均须通过尾部 blen 核验；
    截断、畸形、非 pcapng 或读错一律安全降级返回已核验部分或空字节，绝不抛异常。
    """
    if max_bytes <= 0:
        return b""
    path = Path(pcap_path)
    scan_limit = max(_MAX_DSB_SCAN_BYTES, max_bytes * 4)
    chunks: list[bytes] = []
    collected = 0
    fh = _open_regular_readonly(path)
    if fh is None:
        return b""
    try:
        with fh:
            reader = _BoundedReader(fh, scan_limit)
            first = reader.read(4)
            if first != _PCAPNG_SHB:
                return b""
            reader.unread(first)
            endian = "<"
            blocks = 0
            while blocks < _MAX_DSB_BLOCKS and collected < max_bytes:
                head = reader.read(8)
                if len(head) < 8:
                    break
                blocks += 1
                lead = b""
                is_shb = head[:4] == _PCAPNG_SHB
                if is_shb:
                    lead = reader.read(4)
                    if len(lead) < 4:
                        break
                    if lead == b"\x4d\x3c\x2b\x1a":
                        endian = "<"
                    elif lead == b"\x1a\x2b\x3c\x4d":
                        endian = ">"
                    else:
                        break
                btype, blen = struct.unpack(endian + "II", head)
                need = blen - 8 - len(lead)
                min_blen = 28 if is_shb else 12
                if blen < min_blen or (blen & 3) != 0 or need < 0:
                    break
                if btype != _PCAPNG_DSB:
                    if reader.skip(need) < need:
                        break
                    continue
                if blen < 20:
                    break
                dsb_hdr = reader.read(8)
                if len(dsb_hdr) < 8:
                    break
                secrets_type, secrets_len = struct.unpack(endian + "II", dsb_hdr)
                rem = blen - 16  # secrets_data + padding + options + 4B trailing blen
                if secrets_len > rem - 4:
                    break
                if secrets_type != _DSB_SECRETS_TLSK or secrets_len == 0:
                    if reader.skip(rem) < rem:
                        break
                    continue
                sep = b"\n" if chunks and not chunks[-1].endswith(b"\n") else b""
                budget_left = max_bytes - collected - len(sep)
                if budget_left <= 0:
                    break
                if secrets_len > budget_left:
                    partial = reader.read(budget_left)
                    if len(partial) < budget_left:
                        break
                    skip_rest = rem - budget_left - 4
                    if skip_rest < 0 or (skip_rest and reader.skip(skip_rest) < skip_rest):
                        break
                    tail = reader.read(4)
                    if len(tail) < 4 or struct.unpack(endian + "I", tail)[0] != blen:
                        break
                    nl = partial.rfind(b"\n")
                    if nl > 0:
                        if sep:
                            chunks.append(sep)
                            collected += len(sep)
                        trimmed = partial[: nl + 1]
                        chunks.append(trimmed)
                        collected += len(trimmed)
                    break
                payload = reader.read(secrets_len)
                if len(payload) < secrets_len:
                    break
                pad_and_opts = rem - secrets_len - 4
                if pad_and_opts and reader.skip(pad_and_opts) < pad_and_opts:
                    break
                tail = reader.read(4)
                if len(tail) < 4 or struct.unpack(endian + "I", tail)[0] != blen:
                    break
                if sep:
                    chunks.append(sep)
                    collected += len(sep)
                chunks.append(payload)
                collected += len(payload)
    except (_CaptureBudgetExceeded, _CaptureReadError, OSError):
        logger.debug("[pcap] 读取 pcapng DSB 密钥块中止（降级返回已核验部分）", exc_info=True)
    return b"".join(chunks)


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


_IPV6_EXT_VAR8 = frozenset({0, 43, 60})  # Hop-by-Hop / Routing / Destination Options
_MAX_IPV6_EXT_HOPS = 6


def _parse_ipv6(b: bytes) -> tuple[int, str, str, bytes] | None:
    """解析 IPv6 头并有界步进扩展头（≤6 跳），返回 ``(next-header, src, dst, L4 载荷)``。

    覆盖 Hop-by-Hop(0)、Routing(43)、Fragment(44，仅首片 offset==0 继续步进上层协议，
    非首片停止在 proto=44 空载荷以免误解 L4 头)、AH(51，长度=(hdr_len+2)*4 且 ≥12B) 与
    Destination Options(60)；按 ``payload_length`` 截断帧尾元数据，截断扩展头返回 None。
    """
    if len(b) < 40:
        return None
    if (b[0] >> 4) != 6:
        return None
    src = socket.inet_ntop(socket.AF_INET6, b[8:24])
    dst = socket.inet_ntop(socket.AF_INET6, b[24:40])
    nh = b[6]
    payload_length = struct.unpack("!H", b[4:6])[0]
    end = 40 + payload_length
    if payload_length == 0:
        if nh == 0:
            end = len(b)
        else:
            end = 40
    elif end > len(b):
        end = len(b)

    offset = 40
    hops = 0
    while hops < _MAX_IPV6_EXT_HOPS:
        if nh in _IPV6_EXT_VAR8:
            if offset + 2 > end:
                return None
            ext_len = (b[offset + 1] + 1) * 8
            if offset + ext_len > end:
                return None
            nh = b[offset]
            offset += ext_len
            hops += 1
        elif nh == 44:  # Fragment Header (8B fixed, RFC 8200 §4.5)
            if offset + 8 > end:
                return None
            next_nh = b[offset]
            frag_offset = struct.unpack("!H", b[offset + 2 : offset + 4])[0] >> 3
            offset += 8
            hops += 1
            if frag_offset != 0:
                return 44, src, dst, b""
            nh = next_nh
        elif nh == 51:  # Authentication Header (RFC 4302 §2.2)
            if offset + 2 > end:
                return None
            ext_len = (b[offset + 1] + 2) * 4
            if ext_len < 12 or offset + ext_len > end:
                return None
            nh = b[offset]
            offset += ext_len
            hops += 1
        else:
            break
    return nh, src, dst, b[offset:end]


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

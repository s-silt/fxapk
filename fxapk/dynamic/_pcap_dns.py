"""DNS：UDP / TCP DNS 报文重组与解析（自 ``fxapk.dynamic.pcap_ingest`` 拆出）。"""

from __future__ import annotations

import importlib
import logging
import struct
from dataclasses import dataclass, field
from ._pcap_attribution import (  # noqa: F401 — re-export
    _SOURCE,
    _UNATTRIBUTED_SOURCE,
    _aggregate_source,
    _endpoint_source,
)
from ._pcap_wire import (  # noqa: F401 — re-export
    _BoundedReader,
    _CaptureBudgetExceeded,
    _CaptureReadError,
    _bytes_reader,
    _iter_frames,
    _iter_frames_reader,
    _iter_pcapng,
    _parse_ipv4,
    _parse_ipv6,
    _parse_tcp,
    _parse_udp,
    _pcapng_if_tsresol,
    _strip_link,
    ja4_from_observed_client_hello,
)
from fxapk.network.fingerprints import (  # noqa: F401 — public re-export (capture/closure/tests use pcap_ingest.is_known_intercept_ip)
    extract_tls12_leaf_cert_der,
    is_infrastructure_endpoint,
    is_known_intercept_ip,
    ja4x_cert,
    parse_tls_server_hello,
)
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from fxapk.dynamic.pcap_ingest import DnsRecord
    import fxapk.dynamic.pcap_ingest as _facade_module

logger = logging.getLogger("fxapk.dynamic.pcap_ingest")


if TYPE_CHECKING:

    def _facade():
        """门面 ``fxapk.dynamic.pcap_ingest``：运行期取属性，对门面打的桩照样生效。"""
        return _facade_module

else:

    def _facade():
        """门面 ``fxapk.dynamic.pcap_ingest``：运行期取属性，对门面打的桩照样生效。"""
        return importlib.import_module("fxapk.dynamic.pcap_ingest")


#: 单个 TCP 段里最多取几条 DNS 消息。流水线查询会把多条塞进一段；封顶防构造出来的
#: 「一段几万条」把解析拖死（与 _MAX_QUIC_CIDS 等上限同一条防线）。
_MAX_TCP_DNS_PER_SEGMENT = 32


_MAX_TCP_DNS_MSG_LEN = 65535  # RFC 1035 §4.2.2 16-bit 无符号报文最大长度（线长 2 + 65535 = 65537）


_MAX_TCP_DNS_BUF = 65537 + 16384  # 单方向跨段重组留存缓冲硬帽（容许最大 64 KiB 报文 + 流水线尾段余量）


_MAX_TCP_DNS_STITCH_PKTS = 128  # 容许 IPv4/IPv6 标准 MTU 下 64 KiB 报文跨 35~60 段及少量重传


_MAX_TCP_DNS_MSGS_PER_FLOW = 256


def _iter_tcp_dns_messages(app: bytes) -> list[bytes]:
    """从单个 TCP 段字节流切出完整 DNS 报文（剥除 RFC 1035 2 字节长度前缀，保留兼容单段入口）。"""
    out: list[bytes] = []
    pos = 0
    while pos + 2 <= len(app) and len(out) < _MAX_TCP_DNS_PER_SEGMENT:
        size = struct.unpack("!H", app[pos:pos + 2])[0]
        if size < 12 or pos + 2 + size > len(app):
            break
        out.append(app[pos + 2:pos + 2 + size])
        pos += 2 + size
    return out


@dataclass
class _TcpDnsState:
    """TCP/53 单方向有界跨段 DNS 重组暂存态（支持 64 KiB 跨段拆分、流水线多报文、乱序与重打包重传）。"""

    first_seq: int
    buf: bytearray
    buf_base: int = 0
    ooo: dict[int, bytes] = field(default_factory=dict)
    ooo_bytes: int = 0
    pkts_since_msg: int = 0
    msgs: int = 0


class _TcpDnsReassembler:
    """按方向四元组有界重组 TCP/53 DNS 报文（单报文上限 65535B，总留存缓冲有界，绝不抛、绝不半解截断报文）。"""

    def __init__(self) -> None:
        self.pending: dict[tuple, _TcpDnsState] = {}
        self.done: dict[tuple, None] = {}
        self.expected_isn: dict[tuple, int] = {}

    def reset(self, key: tuple, *, next_seq: int | None = None) -> None:
        self.pending.pop(key, None)
        self.done.pop(key, None)
        if next_seq is not None:
            if len(self.expected_isn) >= _facade()._MAX_PENDING:
                self.expected_isn.pop(next(iter(self.expected_isn)), None)
            self.expected_isn[key] = next_seq
        else:
            self.expected_isn.pop(key, None)

    def _kill(self, key: tuple) -> None:
        self.pending.pop(key, None)
        self.expected_isn.pop(key, None)
        self.done[key] = None
        if len(self.done) > _facade()._MAX_DONE:
            self.done.pop(next(iter(self.done)), None)

    def feed(self, key: tuple, seq: int, app: bytes) -> list[bytes]:
        if key in self.done or not app:
            return []
        if len(app) > _MAX_TCP_DNS_BUF:
            self._kill(key)
            return []
        try:
            st = self.pending.get(key)
            if st is None:
                if len(self.pending) >= _facade()._MAX_PENDING:
                    self.pending.pop(next(iter(self.pending)), None)
                isn = self.expected_isn.pop(key, None)
                anchor_seq = isn if isn is not None else seq
                st = _TcpDnsState(first_seq=anchor_seq, buf=bytearray())
                self.pending[key] = st
            st.pkts_since_msg += 1
            if st.pkts_since_msg > _MAX_TCP_DNS_STITCH_PKTS:
                self._kill(key)
                return []
            self._place_from_seq(st, seq, app)
            while st.ooo:
                k = min(st.ooo)
                if k > st.buf_base + len(st.buf):
                    break
                seg = st.ooo.pop(k)
                st.ooo_bytes -= len(seg)
                self._place_rel(st, k, seg)
            out = self._drain(key, st)
            if key in self.pending and st.ooo_bytes + len(st.buf) > _MAX_TCP_DNS_BUF:
                self._kill(key)
            return out
        except Exception:  # noqa: BLE001
            logger.debug("[pcap] TCP DNS 重组异常（弃该方向）", exc_info=True)
            self._kill(key)
            return []

    def _place_from_seq(self, st: _TcpDnsState, seq: int, app: bytes) -> None:
        head_seq = (st.first_seq + st.buf_base) & 0xFFFFFFFF
        delta = (seq - head_seq) & 0xFFFFFFFF
        if delta >= 0x80000000:
            back = 0x100000000 - delta
            if back >= len(app):
                return
            app = app[back:]
            delta = 0
        self._place_rel(st, st.buf_base + delta, app)

    def _place_rel(self, st: _TcpDnsState, rel: int, app: bytes) -> None:
        abs_end = st.buf_base + len(st.buf)
        if rel == abs_end:
            st.buf += app
        elif rel < abs_end:
            extra = app[abs_end - rel :]
            if extra:
                st.buf += extra
        elif (rel - st.buf_base) <= _MAX_TCP_DNS_BUF and app:
            prev = st.ooo.get(rel)
            if prev is None:
                if len(st.ooo) < _facade()._MAX_OOO_CHUNKS:
                    st.ooo[rel] = app
                    st.ooo_bytes += len(app)
            elif len(app) > len(prev):
                st.ooo[rel] = app
                st.ooo_bytes += len(app) - len(prev)

    def _drain(self, key: tuple, st: _TcpDnsState) -> list[bytes]:
        out: list[bytes] = []
        while len(st.buf) >= 2:
            if st.msgs >= _MAX_TCP_DNS_MSGS_PER_FLOW:
                self._kill(key)
                break
            size = struct.unpack("!H", bytes(st.buf[:2]))[0]
            if size < 12 or size > _MAX_TCP_DNS_MSG_LEN:
                self._kill(key)
                break
            if len(st.buf) < 2 + size:
                break
            out.append(bytes(st.buf[2 : 2 + size]))
            del st.buf[: 2 + size]
            st.buf_base += 2 + size
            st.msgs += 1
            st.pkts_since_msg = 0
        if out and not st.buf and not st.ooo:
            st.first_seq = (st.first_seq + st.buf_base) & 0xFFFFFFFF
            st.buf_base = 0
        return out


def _parse_dns_qname(b: bytes) -> str | None:
    if len(b) < 13:
        return None
    p = 12
    labels: list[str] = []
    while p < len(b):
        ln = b[p]
        if ln == 0:
            break
        if ln & 0xC0:  # 问题段里出现压缩指针（罕见）→ 放弃
            return None
        p += 1
        labels.append(b[p : p + ln].decode("ascii", "replace"))
        p += ln
        if len(labels) > 127:
            return None
    return ".".join(labels) if labels else None


def _read_name(msg: bytes, p: int) -> tuple[str, int]:
    """读 DNS 域名（支持 0xC0 压缩指针）；返回 (name, 指针后的偏移)。坏则返回 ("", p)。"""
    labels: list[str] = []
    jumped = False
    resume = p
    steps = 0
    while 0 <= p < len(msg):
        ln = msg[p]
        if ln == 0:
            p += 1
            break
        if ln & 0xC0 == 0xC0:  # 压缩指针
            if p + 1 >= len(msg):
                return "", resume
            ptr = ((ln & 0x3F) << 8) | msg[p + 1]
            if not jumped:
                resume = p + 2
            jumped = True
            p = ptr
            steps += 1
            if steps > 128:
                return ".".join(labels), resume
            continue
        p += 1
        labels.append(msg[p : p + ln].decode("ascii", "replace"))
        p += ln
        if len(labels) > 127:
            break
    return ".".join(labels), (resume if jumped else p)


def _decode_rdata(rtype: int, rdata: bytes, msg: bytes, rdata_off: int) -> str:
    """按 RR 类型解码 rdata → 可读值：A/AAAA=IP、CNAME/NS=域名、TXT=文本、其它=hex。绝不抛。"""
    try:
        if rtype == 1 and len(rdata) == 4:  # A
            return _facade().socket.inet_ntoa(rdata)
        if rtype == 28 and len(rdata) == 16:  # AAAA
            return _facade().socket.inet_ntop(_facade().socket.AF_INET6, rdata)
        if rtype in (5, 2, 12):  # CNAME / NS / PTR（可能含压缩指针，须在整包里读）
            name, _ = _read_name(msg, rdata_off)
            return name
        if rtype == 16:  # TXT：一或多段 长度前缀字符串
            out: list[str] = []
            i = 0
            while i < len(rdata):
                ln = rdata[i]
                i += 1
                out.append(rdata[i : i + ln].decode("ascii", "replace"))
                i += ln
            return "".join(out)
    except Exception:  # noqa: BLE001 - 单条 rdata 解码坏不抛
        return rdata.hex()
    return rdata.hex()


def _parse_dns(b: bytes, ts: float = 0.0) -> DnsRecord | None:
    """解析一条 DNS 报文（查询或应答）→ 结构化 DnsRecord（txid/qtype/rcode/answers）。绝不抛。

    保留 QTYPE/RCODE 与每条 answer 的 type/value/TTL——本案 TXT 配置下发通道(ClientCore 经
    DNS TXT 下发动态服务器 IP:端口)须能把 TXT 内容直接进报告，仅留 qname 会丢关键证据。
    """
    try:
        if len(b) < 12:
            return None
        txid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", b[:12])
        if qd < 1:
            return None
        rcode = flags & 0x000F
        qname, p = _read_name(b, 12)
        if p + 4 > len(b):
            return None
        qtype, _qclass = struct.unpack("!HH", b[p : p + 4])
        p += 4
        # 跳过其余问题段（通常 qd==1）。
        for _ in range(qd - 1):
            _n, p = _read_name(b, p)
            p += 4
            if p > len(b):
                return _facade().DnsRecord(qname=qname, qtype=qtype, rcode=rcode, txid=txid, ts=ts)
        answers: list[dict] = []
        for _ in range(an):
            if p >= len(b):
                break
            answer_name, p = _read_name(b, p)
            if p + 10 > len(b):
                break
            rtype, _rclass, ttl, rdlen = struct.unpack("!HHIH", b[p : p + 10])
            p += 10
            rdata = b[p : p + rdlen]
            value = _decode_rdata(rtype, rdata, b, p)
            p += rdlen
            # RR owner name 是还原 CNAME **边**所必需的。只留 value 只能得到一串目标名，
            # 无法证明哪一个名字指向哪一个名字；旧消费方仍可忽略这个纯追加字段。
            answers.append({"name": answer_name, "type": rtype, "value": value, "ttl": ttl})
        return _facade().DnsRecord(qname=qname, qtype=qtype, rcode=rcode, txid=txid, answers=answers, ts=ts)
    except Exception:  # noqa: BLE001 - 坏 DNS 报文不抛
        return None

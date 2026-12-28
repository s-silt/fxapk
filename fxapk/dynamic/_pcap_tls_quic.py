"""TLS / QUIC：ClientHello 与服务端握手重组、JA3 / JA4 指纹、QUIC Initial 解密（自 ``fxapk.dynamic.pcap_ingest`` 拆出）。"""

from __future__ import annotations

import importlib
import hashlib
import ipaddress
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
from fxapk.core.tls_cert_template import template_family_from_der
from fxapk.network.fingerprints import (  # noqa: F401 — public re-export (capture/closure/tests use pcap_ingest.is_known_intercept_ip)
    extract_tls12_leaf_cert_der,
    is_infrastructure_endpoint,
    is_known_intercept_ip,
    ja4x_cert,
    parse_tls_server_hello,
)
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from fxapk.dynamic.pcap_ingest import Flow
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


_MAX_QUIC_CIDS = 8  # 每 Flow 各 QUIC set 上限（防海量连接 ID 撑内存）


#: 已知 QUIC 版本：v1(RFC 9000) / v2(RFC 9369)。★不收 vneg(0)：它由服务端在版本不匹配时回、无 h3 归因
#: 增量（同连接的客户端 Initial 是 v1、照样标 QUIC），且收录 0 会让 NTP 等全零填充协议包假阳（复审 #1/#3）。
_QUIC_KNOWN_VERSIONS = frozenset({0x00000001, 0x6B3343CF})


def _is_quic_version(v: int) -> bool:
    """v 是否像合法 QUIC 版本（挡随机 UDP 假阳）：已知版本 / draft(0xff0000xx) / GREASE(0x?a?a?a?a)。"""
    if v in _QUIC_KNOWN_VERSIONS:
        return True
    if (v & 0xFFFFFF00) == 0xFF000000:  # draft-ietf-quic-transport-xx
        return True
    return (v & 0x0F0F0F0F) == 0x0A0A0A0A  # GREASE（强制版本协商的保留版本）


def _parse_quic_long_header(app: bytes) -> tuple[str, str, str] | None:
    """解析 QUIC 长包头 → (version_hex, dcid_hex, scid_hex)；非 QUIC 长包头 → None。绝不抛。

    只读明文字段（version + 单字节 CID 长度 + CID）——token/length/包号/frame 是解密层的事（本层不碰）。
    """
    try:
        if len(app) < 7:
            return None
        if (app[0] & 0xC0) != 0xC0:  # QUIC 长包头恒 11xxxxxx（长包头位 0x80 + fixed bit 0x40）
            return None
        version = int.from_bytes(app[1:5], "big")
        if not _is_quic_version(version):  # 挡随机 UDP 假阳
            return None
        p = 5
        dcid_len = app[p]
        if dcid_len > 20 or p + 1 + dcid_len > len(app):  # RFC 9000：CID ≤ 20 字节
            return None
        p += 1
        dcid = app[p : p + dcid_len]
        p += dcid_len
        if p >= len(app):
            return None
        scid_len = app[p]
        if scid_len > 20 or p + 1 + scid_len > len(app):
            return None
        p += 1
        scid = app[p : p + scid_len]
        return f"{version:08x}", dcid.hex(), scid.hex()
    except Exception:  # noqa: BLE001 - 坏 QUIC 头不抛
        return None


def _ingest_quic(app: bytes, f: Flow, qdec: "_QuicDecryptor", flow_key: tuple) -> bool:
    """是 QUIC 长包头则抽元数据（+ v1 Initial 尝试解密→SNI/ALPN）填进 Flow、返回 True；否则 False
    （供调用方决定是否再当 DNS 解——内容优先派发）。"""
    meta = _parse_quic_long_header(app)
    if meta is None:
        return False
    version, dcid, scid = meta
    if len(f.quic_versions) < _MAX_QUIC_CIDS:
        f.quic_versions.add(version)
    if dcid and len(f.quic_dcids) < _MAX_QUIC_CIDS:
        f.quic_dcids.add(dcid)
    if scid and len(f.quic_scids) < _MAX_QUIC_CIDS:
        f.quic_scids.add(scid)
    # v1 Initial（type 位 00）且 cryptography 可用 → 解密取 ClientHello 的 SNI/ALPN（QUIC 全密文时唯一
    # 应用层线索，与 TCP「SNI 不丢」对等）。Initial 密钥仅依赖明文 DCID，无需任何会话密钥。
    if version == "00000001" and (app[0] & 0x30) == 0 and qdec.available:
        _ingest_quic_initial(app, f, qdec, flow_key)
    return True


_QUIC_INITIAL_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")  # RFC 9001 §5.2 v1


_MAX_QUIC_CRYPTO = 65536   # 单连接 CRYPTO 重组缓冲上限（真实 ClientHello <16KB，封 64KiB）


_MAX_QUIC_PENDING = 512    # 并发 CRYPTO 重组连接上限（超出 FIFO 淘汰最老）


_MAX_QUIC_DONE = 4096      # tombstone 上限


_MAX_QUIC_KEYS = 4096      # Initial 密钥缓存上限（DCID 明文可随时重派生，FIFO 淘汰无正确性代价；防无界 DoS）


def _quic_crypto_available() -> bool:
    """探 cryptography 是否可用（一次性，缺库则 QUIC 解密静默禁用、只落元数据）。"""
    try:
        import cryptography.hazmat.primitives.ciphers.aead  # noqa: F401
        return True
    except Exception:  # noqa: BLE001
        return False


def _read_quic_varint(b: bytes, p: int) -> tuple[int, int] | None:
    """RFC 9000 §16 变长整数 → (value, new_offset)；越界 → None。"""
    if p >= len(b):
        return None
    ln = 1 << (b[p] >> 6)
    if p + ln > len(b):
        return None
    val = b[p] & 0x3F
    for i in range(1, ln):
        val = (val << 8) | b[p + i]
    return val, p + ln


def _quic_derive_initial_keys(
    dcid: bytes, label: bytes, cache: dict
) -> tuple[bytes, bytes, bytes] | None:
    """RFC 9001 §5.2：由客户端原始 DCID 与标签（client in / server in）派生 Initial (key, iv, hp)。"""
    if dcid in cache:
        return cache[dcid]
    keys: tuple[bytes, bytes, bytes] | None = None
    try:
        from cryptography.hazmat.primitives.hashes import SHA256
        from cryptography.hazmat.primitives.hmac import HMAC
        from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

        def expand(secret: bytes, lbl: bytes, length: int) -> bytes:
            full = b"tls13 " + lbl  # RFC 8446 HKDF-Expand-Label 前缀
            info = struct.pack("!H", length) + bytes([len(full)]) + full + b"\x00"
            return HKDFExpand(algorithm=SHA256(), length=length, info=info).derive(secret)

        h = HMAC(_QUIC_INITIAL_SALT, SHA256())
        h.update(dcid)
        secret = expand(h.finalize(), label, 32)
        keys = (
            expand(secret, b"quic key", 16),
            expand(secret, b"quic iv", 12),
            expand(secret, b"quic hp", 16),
        )
    except Exception:  # noqa: BLE001 - 密钥派生失败静默降级
        keys = None
    if len(cache) >= _MAX_QUIC_KEYS:
        cache.pop(next(iter(cache)), None)  # FIFO 淘汰最老（复审 #B：防唯一 DCID 洪水撑爆缓存）
    cache[dcid] = keys
    return keys


def _quic_client_initial_keys(dcid: bytes, cache: dict) -> tuple[bytes, bytes, bytes] | None:
    """RFC 9001 §5.2：客户端原始 DCID → client Initial (key, iv, hp)。缺 cryptography / 失败 → None。缓存。"""
    return _quic_derive_initial_keys(dcid, b"client in", cache)


def _quic_server_initial_keys(dcid: bytes, cache: dict) -> tuple[bytes, bytes, bytes] | None:
    """RFC 9001 §5.2：客户端原始 DCID → server Initial (key, iv, hp)。缺 cryptography / 失败 → None。缓存。"""
    return _quic_derive_initial_keys(dcid, b"server in", cache)


def _quic_try_decrypt(
    app: bytes, pn_off: int, length: int, keys: tuple[bytes, bytes, bytes]
) -> bytes | None:
    """用给定 (key,iv,hp) 对一个 v1 Initial 去头保护 + AES-128-GCM 解密 → 明文 frames；tag 不符 → None。"""
    try:
        key, iv, hp = keys
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        sample = app[pn_off + 4 : pn_off + 4 + 16]
        # ★AES-ECB 仅用于 RFC 9001 §5.4.1 规定的**头保护掩码**派生（对单个 16B sample 出 5B mask），
        #   非数据加密——QUIC 协议要求，勿按"ECB 泄露结构"误报。
        mask = Cipher(algorithms.AES(hp), modes.ECB()).encryptor().update(sample)[:5]  # noqa: S305
        first = app[0] ^ (mask[0] & 0x0F)
        pnl = (first & 0x03) + 1
        if pn_off + pnl > len(app):
            return None
        pn_bytes = bytes(app[pn_off + i] ^ mask[1 + i] for i in range(pnl))
        header = bytes([first]) + app[1:pn_off] + pn_bytes  # AAD = 去保护后的完整头
        ct = app[pn_off + pnl : pn_off + length]
        nonce = bytes(x ^ y for x, y in zip(iv, b"\x00" * (12 - pnl) + pn_bytes))
        return AESGCM(key).decrypt(nonce, ct, header)  # tag 不符则抛 → None（天然过滤坏包/错密钥）
    except Exception:  # noqa: BLE001
        return None


def _parse_quic_v1_initial_header(app: bytes) -> tuple[bytes, int, int] | None:
    """解析 QUIC v1 Initial 长包头明文段 → (dcid, pn_off, length)；非 Initial 或截断返回 None。"""
    if (
        len(app) < 7
        or (app[0] & 0xF0) != 0xC0  # 长包头(0x80) + fixed(0x40) + type=Initial(0x00)
        or int.from_bytes(app[1:5], "big") != 1
    ):
        return None
    p = 5
    dl = app[p]
    p += 1
    if dl > 20 or p + dl > len(app):
        return None
    dcid = app[p : p + dl]
    p += dl
    if p >= len(app):
        return None
    sl = app[p]
    p += 1
    if sl > 20 or p + sl > len(app):
        return None
    p += sl
    tv = _read_quic_varint(app, p)
    if tv is None:
        return None
    token_len, p = tv
    p += token_len
    lv = _read_quic_varint(app, p)
    if lv is None:
        return None
    length, p = lv
    pn_off = p
    if pn_off + 4 + 16 > len(app) or pn_off + length > len(app) or length < 20:
        return None
    return dcid, pn_off, length


def _decrypt_quic_initial(
    app: bytes, qdec: "_QuicDecryptor", flow_key: tuple
) -> tuple[tuple, bytes] | None:
    """解客户端 v1 Initial → (重组桶键=flow_key, 明文 frames)。AEAD 失败/非 v1/坏包 → None。绝不抛。

    ★RFC 9001 §5.2：整条连接的 Initial 密钥固定由客户端**首个** DCID 派生（DCID 切换后不变，仅 Retry
    重算）。故按候选序试：已记录的连接原始 DCID 优先（覆盖 §7.2 服务端回包后切 DCID 的重传），回退本包
    DCID（覆盖首包 / Retry 重派生）；某候选 AEAD 成功即记住它。重组按 flow_key 分桶（非 per-packet DCID，
    否则切换后同连接被劈成两桶永不凑齐，复审 #A）。
    """
    try:
        parsed = _parse_quic_v1_initial_header(app)
        if parsed is None:
            return None
        dcid, pn_off, length = parsed
        prior = qdec.conn_dcid.get(flow_key)
        seen: set[bytes] = set()
        for cand in (prior, dcid):  # 连接原始 DCID 优先，回退本包 DCID
            if cand is None or cand in seen:
                continue
            seen.add(cand)
            keys = _quic_client_initial_keys(cand, qdec.key_cache)
            if keys is None:
                continue
            plain = _quic_try_decrypt(app, pn_off, length, keys)
            if plain is not None:
                if len(qdec.conn_dcid) >= _MAX_QUIC_PENDING:
                    qdec.conn_dcid.pop(next(iter(qdec.conn_dcid)), None)  # FIFO 有界
                qdec.conn_dcid[flow_key] = cand  # 记住成功的连接 DCID（Retry 回退成功时自动更新）
                return flow_key, plain
        return None
    except Exception:  # noqa: BLE001 - 解密失败（服务端包/非 v1/坏包/无 cryptography）静默 None
        return None


def _decrypt_quic_server_initial(
    app: bytes, qdec: "_QuicDecryptor", flow_key: tuple
) -> tuple[tuple, bytes] | None:
    """解服务端 v1 Initial（按反向 5 元组查客户端原始 DCID 派生 'server in' 密钥）→ ((flow_key, orig_dcid), 明文 frames)。"""
    try:
        if len(flow_key) != 4:
            return None
        rev_key = (flow_key[2], flow_key[3], flow_key[0], flow_key[1])
        orig_dcid = qdec.conn_dcid.get(rev_key)
        if orig_dcid is None:
            return None
        parsed = _parse_quic_v1_initial_header(app)
        if parsed is None:
            return None
        _dcid, pn_off, length = parsed
        keys = _quic_server_initial_keys(orig_dcid, qdec.server_key_cache)
        if keys is None:
            return None
        plain = _quic_try_decrypt(app, pn_off, length, keys)
        if plain is None:
            return None
        return (flow_key, orig_dcid), plain
    except Exception:  # noqa: BLE001 - 解密失败静默 None
        return None


def _collect_crypto_frames(plain: bytes) -> dict[int, bytes]:
    """遍历 QUIC frame 收 CRYPTO(0x06) → {offset: data}。跳 PADDING/PING/ACK；未知 frame 停。绝不抛。"""
    chunks: dict[int, bytes] = {}
    try:
        p = 0
        n = len(plain)
        while p < n and len(chunks) < _facade()._MAX_OOO_CHUNKS:
            ft = plain[p]
            p += 1
            if ft in (0x00, 0x01):  # PADDING / PING
                continue
            if ft in (0x02, 0x03):  # ACK / ACK_ECN (RFC 9000 §19.3)：服务端 Initial 常先发 ACK 再发 CRYPTO
                for _ in range(2):  # largest_acknowledged, ack_delay
                    v = _read_quic_varint(plain, p)
                    if v is None:
                        return chunks
                    _, p = v
                cnt_v = _read_quic_varint(plain, p)
                if cnt_v is None:
                    return chunks
                cnt, p = cnt_v
                if cnt > 1024:
                    return chunks
                first_v = _read_quic_varint(plain, p)
                if first_v is None:
                    return chunks
                _, p = first_v
                for _ in range(cnt):
                    for _ in range(2):  # gap, ack_range_length
                        v = _read_quic_varint(plain, p)
                        if v is None:
                            return chunks
                        _, p = v
                if ft == 0x03:  # ect0, ect1, ecn_ce
                    for _ in range(3):
                        v = _read_quic_varint(plain, p)
                        if v is None:
                            return chunks
                        _, p = v
                continue
            if ft != 0x06:  # 其它复杂 frame → 停
                break
            ov = _read_quic_varint(plain, p)
            if ov is None:
                break
            off, p = ov
            lv = _read_quic_varint(plain, p)
            if lv is None:
                break
            clen, p = lv
            if p + clen > n or clen > _MAX_QUIC_CRYPTO:
                break
            chunks[off] = plain[p : p + clen]
            p += clen
    except Exception:  # noqa: BLE001 - 坏 frame 不抛
        return chunks
    return chunks


@dataclass
class _QuicCryptoState:
    """某 DCID 的 CRYPTO 流重组暂存：自 offset 0 起连续前缀 buf + 乱序段 ooo。"""

    buf: bytearray = field(default_factory=bytearray)
    ooo: dict[int, bytes] = field(default_factory=dict)
    ooo_bytes: int = 0
    needed: int | None = None


class _QuicCryptoReassembler:
    """按流键重组跨 Initial 包/乱序的 CRYPTO 流 → 完整 ClientHello/ServerHello handshake。有界，绝不 OOM。"""

    def __init__(self, expected_hs_type: int = 0x01) -> None:
        self.expected_hs_type = expected_hs_type
        self.pending: dict[object, _QuicCryptoState] = {}
        self.done: dict[object, None] = {}

    def _kill(self, dcid: object) -> None:
        self.pending.pop(dcid, None)
        self.done[dcid] = None
        if len(self.done) > _MAX_QUIC_DONE:
            self.done.pop(next(iter(self.done)), None)

    def feed(self, dcid: object, chunks: dict[int, bytes]) -> bytes | None:
        """喂一个 Initial 解出的 CRYPTO 片段集；凑齐 ClientHello 返回其字节，否则 None。绝不抛。"""
        if not chunks or dcid in self.done:
            return None
        st = self.pending.get(dcid)
        if st is None:
            if len(self.pending) >= _MAX_QUIC_PENDING:
                self.pending.pop(next(iter(self.pending)), None)  # FIFO 淘汰最老
            st = _QuicCryptoState()
            self.pending[dcid] = st
        for off in sorted(chunks):
            self._place(st, off, chunks[off])
            if st.ooo_bytes + len(st.buf) > _MAX_QUIC_CRYPTO:
                self._kill(dcid)
                return None
        return self._try_complete(dcid, st)

    def _place(self, st: _QuicCryptoState, off: int, data: bytes) -> None:
        blen = len(st.buf)
        if off == blen:
            st.buf += data
            while len(st.buf) in st.ooo:  # 补洞
                seg = st.ooo.pop(len(st.buf))
                st.ooo_bytes -= len(seg)
                st.buf += seg
        elif off < blen:  # 重叠：first-writer-wins，掐已覆盖前缀
            extra = data[blen - off :]
            if extra:
                st.buf += extra
        elif off <= _MAX_QUIC_CRYPTO and data:  # 乱序超前段（空段不占坑）
            if off not in st.ooo and len(st.ooo) < _facade()._MAX_OOO_CHUNKS:
                st.ooo[off] = data
                st.ooo_bytes += len(data)

    def _try_complete(self, dcid: object, st: _QuicCryptoState) -> bytes | None:
        if st.needed is None and len(st.buf) >= 4:
            if st.buf[0] != self.expected_hs_type:  # 非目标握手消息 → 弃
                self._kill(dcid)
                return None
            st.needed = 4 + int.from_bytes(bytes(st.buf[1:4]), "big")
            if st.needed > _MAX_QUIC_CRYPTO:
                self._kill(dcid)
                return None
        if st.needed is not None and len(st.buf) >= st.needed:
            hs = bytes(st.buf[: st.needed])
            self._kill(dcid)
            return hs
        return None


class _QuicDecryptor:
    """每份 pcap 一个：QUIC Initial 密钥缓存（客户端+服务端）+ CRYPTO 重组器 + cryptography 可用性（无模块级态）。"""

    def __init__(self) -> None:
        self.key_cache: dict[bytes, tuple[bytes, bytes, bytes] | None] = {}
        self.server_key_cache: dict[bytes, tuple[bytes, bytes, bytes] | None] = {}
        self.conn_dcid: dict[tuple, bytes] = {}  # 客户端→服务端流键 → 连接原始 DCID（RFC 9001 §5.2）
        self.reasm = _QuicCryptoReassembler(0x01)
        self.server_reasm = _QuicCryptoReassembler(0x02)
        self.available = _quic_crypto_available()


def _ingest_quic_initial(app: bytes, f: Flow, qdec: "_QuicDecryptor", flow_key: tuple) -> None:
    """解 v1 Initial → CRYPTO 重组 → 客户端 SNI/ALPN/JA4 或服务端 ServerHello JA4S 填 Flow。任何失败静默降级。"""
    try:
        dec = _decrypt_quic_initial(app, qdec, flow_key)
        if dec is not None:
            bucket, plain = dec
            hs = qdec.reasm.feed(bucket, _collect_crypto_frames(plain))
            if hs is None:
                return
            sni, _ja3v, alpn = _parse_hs_client_hello(hs)
            if sni:
                f.sni.add(sni)
            for a in alpn[:8]:
                f.alpn.add(a)
            ja4v = _facade()._ja4_observed_from_hs(hs, "quic")  # hs 是 CRYPTO 重组出的完整裸 handshake——同一条完整解析路径
            if ja4v:
                f.ja4.add(ja4v)
            return
        sdec = _decrypt_quic_server_initial(app, qdec, flow_key)
        if sdec is None:
            return
        sbucket, splain = sdec
        shs = qdec.server_reasm.feed(sbucket, _collect_crypto_frames(splain))
        if shs is None:
            return
        parsed = parse_tls_server_hello(shs, "quic")
        if parsed is None:
            return
        ja4s_val = parsed.get("ja4s")
        if isinstance(ja4s_val, str) and ja4s_val:
            f.ja4s.add(ja4s_val)
        alpn_val = parsed.get("alpn")
        if isinstance(alpn_val, str) and alpn_val:
            f.alpn.add(alpn_val)
    except Exception:  # noqa: BLE001 - QUIC 解密任何异常不抛
        logger.debug("[pcap] QUIC Initial 处理异常（忽略）", exc_info=True)


def _u16_list(b: bytes) -> list[int]:
    return [struct.unpack("!H", b[i : i + 2])[0] for i in range(0, len(b) - 1, 2)]


def _parse_sni_ext(ev: bytes) -> str | None:
    if len(ev) < 5:
        return None
    p = 2  # 跳 server_name_list 长度
    while p + 3 <= len(ev):
        ntype = ev[p]
        nlen = struct.unpack("!H", ev[p + 1 : p + 3])[0]
        name = ev[p + 3 : p + 3 + nlen]
        p += 3 + nlen
        if ntype == 0:  # host_name
            try:
                return name.decode("ascii")
            except UnicodeDecodeError:
                return name.decode("utf-8", "replace")
    return None


def _ja3(ver: int, ciphers: list[int], exts: list[int], curves: list[int], formats: list[int]) -> str:
    def j(lst: list[int]) -> str:
        return "-".join(str(x) for x in lst if x not in _facade()._GREASE)

    s = f"{ver},{j(ciphers)},{j(exts)},{j(curves)},{j(formats)}"
    return hashlib.md5(s.encode()).hexdigest()  # noqa: S324 - JA3 规范就是 md5，非安全用途


def _parse_alpn_ext(ev: bytes) -> list[str]:
    """解 ALPN 扩展（RFC 7301）ProtocolNameList → 协议名列表（如 ['h3','h2']）。绝不抛。"""
    out: list[str] = []
    try:
        if len(ev) < 2:
            return out
        total = struct.unpack("!H", ev[:2])[0]
        p = 2
        end = min(2 + total, len(ev))
        while p < end:
            ln = ev[p]
            p += 1
            if ln == 0 or p + ln > end:
                break
            name = ev[p : p + ln].decode("ascii", "replace")
            if name:
                out.append(name)
            p += ln
            if len(out) >= 16:
                break
    except Exception:  # noqa: BLE001 - 坏 ALPN 不抛
        return out
    return out


def _parse_hs_client_hello(hs: bytes) -> tuple[str | None, str | None, list[str]]:
    """解析**裸** TLS handshake ClientHello 消息（无 5 字节 record 头）→ (sni, ja3, alpn)。绝不抛。

    QUIC 的 CRYPTO 流里是裸 handshake（无 record 层）；TCP 侧剥掉 record 头后也复用此函数。
    """
    try:
        if len(hs) < 4 or hs[0] != 0x01:  # client_hello
            return None, None, []
        hs_len = int.from_bytes(hs[1:4], "big")
        body = hs[4 : 4 + hs_len]
        p = 0
        client_ver = struct.unpack("!H", body[p : p + 2])[0]
        p += 2 + 32  # version + random
        sid_len = body[p]
        p += 1 + sid_len
        cs_len = struct.unpack("!H", body[p : p + 2])[0]
        p += 2
        ciphers = _u16_list(body[p : p + cs_len])
        p += cs_len
        comp_len = body[p]
        p += 1 + comp_len
        sni: str | None = None
        alpn: list[str] = []
        curves: list[int] = []
        formats: list[int] = []
        ext_types: list[int] = []
        if p + 2 <= len(body):
            ext_total = struct.unpack("!H", body[p : p + 2])[0]
            p += 2
            end = min(p + ext_total, len(body))
            while p + 4 <= end:
                et = struct.unpack("!H", body[p : p + 2])[0]
                el = struct.unpack("!H", body[p + 2 : p + 4])[0]
                ev = body[p + 4 : p + 4 + el]
                p += 4 + el
                ext_types.append(et)
                if et == 0x0000:
                    sni = _parse_sni_ext(ev)
                elif et == 0x0010:  # ALPN（h3/h2 归因）
                    alpn = _parse_alpn_ext(ev)
                elif et == 0x000A and len(ev) >= 2:
                    curves = _u16_list(ev[2:])
                elif et == 0x000B and ev:
                    formats = list(ev[1:])
        return sni, _ja3(client_ver, ciphers, ext_types, curves, formats), alpn
    except Exception:  # noqa: BLE001 - 解析坏 ClientHello 不抛
        return None, None, []


def _parse_client_hello(rec: bytes) -> tuple[str | None, str | None]:
    """TLS **record** 层 ClientHello → (sni, ja3)（剥 5 字节 record 头后复用 _parse_hs_client_hello）。"""
    try:
        if len(rec) < 5 or rec[0] != 0x16:
            return None, None
        rec_len = struct.unpack("!H", rec[3:5])[0]
        sni, ja3, _alpn = _parse_hs_client_hello(rec[5 : 5 + rec_len])
        return sni, ja3
    except Exception:  # noqa: BLE001 - 解析坏 record 不抛
        return None, None


def _ja4_alpn_strict(ev: bytes) -> tuple[bytes, ...] | None:
    """ALPN 扩展严格解析 → 原始字节协议名元组（JA4 要首协议的首尾字节）。任何长度不符 → None（不猜）。"""
    if len(ev) < 2:
        return None
    total = struct.unpack("!H", ev[:2])[0]
    if total < 2 or len(ev) != 2 + total:
        return None  # 至少一条协议名（1 长度字节 + ≥1 字节），且列表须恰好占满扩展体
    out: list[bytes] = []
    q = 2
    end = 2 + total
    while q < end:
        ln = ev[q]
        if ln < 1 or q + 1 + ln > end:
            return None
        out.append(bytes(ev[q + 1 : q + 1 + ln]))
        q += 1 + ln
    return tuple(out) if out else None


def _ja4_sni_valid(ev: bytes) -> bool:
    """SNI 扩展（RFC 6066 §3）严格校验：须为合法非空 ServerNameList，含唯一 host_name(0) 且为非 IP 域名。"""
    if len(ev) < 5:
        return False
    total = struct.unpack("!H", ev[:2])[0]
    if total < 4 or len(ev) != 2 + total:
        return False
    q = 2
    end = 2 + total
    seen_types: set[int] = set()
    has_host_name = False
    while q < end:
        if q + 3 > end:
            return False
        ntype = ev[q]
        nlen = struct.unpack("!H", ev[q + 1 : q + 3])[0]
        if nlen < 1 or q + 3 + nlen > end or ntype in seen_types:
            return False
        seen_types.add(ntype)
        raw = ev[q + 3 : q + 3 + nlen]
        q += 3 + nlen
        if ntype != 0:
            return False
        try:
            host = raw.decode("ascii")
        except UnicodeDecodeError:
            return False
        if len(host) > 253 or any(ord(c) <= 0x20 or ord(c) >= 0x7F for c in host):
            return False
        if host.startswith(".") or host.endswith(".") or ".." in host:
            return False
        if any(len(lbl) > 63 for lbl in host.split(".")):
            return False
        try:
            ipaddress.ip_address(host.strip("[]"))
            is_ip = True
        except ValueError:
            is_ip = False
        if is_ip:
            return False
        has_host_name = True
    return has_host_name


def _ja4_observed_from_hs(hs: bytes, transport: str) -> str | None:
    """严格长度校验的**裸** ClientHello → JA4（经 _pcap_wire 桥）。任一必填字段截断/畸形 → None，绝不猜。

    与 :func:`_parse_hs_client_hello` 的宽松口径**故意分开**：那条喂 SNI/JA3 的存量行为一字节不动；
    JA4 是交叉核验指纹，宁可没有、不可算错——扩展块必须恰好占满 handshake 尾部，
    supported_versions/signature_algorithms/ALPN 的内部长度必须自洽，否则整条放弃。
    """
    try:
        if len(hs) < 4 or hs[0] != 0x01:  # client_hello
            return None
        hs_len = int.from_bytes(hs[1:4], "big")
        if len(hs) < 4 + hs_len:
            return None  # handshake 未完整捕获 → 无 JA4
        body = hs[4 : 4 + hs_len]
        if len(body) < 2 + 32 + 1:
            return None
        legacy_version = struct.unpack("!H", body[:2])[0]
        p = 2 + 32  # version + random
        sid_len = body[p]
        p += 1
        if len(body) < p + sid_len + 2 + 1:  # sid + cipher_suites 长度 + compression 长度字节
            return None
        p += sid_len
        cs_len = struct.unpack("!H", body[p : p + 2])[0]
        p += 2
        if cs_len < 2 or cs_len % 2 or len(body) < p + cs_len + 1:
            return None
        cipher_suites = tuple(_u16_list(body[p : p + cs_len]))
        p += cs_len
        comp_len = body[p]
        p += 1
        if comp_len < 1 or len(body) < p + comp_len:
            return None
        p += comp_len
        extensions: list[int] = []
        seen_exts: set[int] = set()
        supported_versions: tuple[int, ...] = ()
        signature_algorithms: tuple[int, ...] = ()
        alpn_protocols: tuple[bytes, ...] = ()
        if len(body) != p:  # 无扩展时 body 恰好用完；否则必须有完整扩展块
            if len(body) < p + 2:
                return None
            ext_total = struct.unpack("!H", body[p : p + 2])[0]
            p += 2
            end = p + ext_total
            if end != len(body):
                return None  # 扩展总长必须恰好等于剩余字节：截断/错位/填充垃圾都不猜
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
                if et == 0x0000:  # SNI：坏载荷不得推断为 JA4 'd'
                    if not _ja4_sni_valid(ev):
                        return None
                elif et == 0x002B:  # supported_versions（ClientHello 形态：1 字节列表长 + u16 对）
                    if len(ev) < 3 or ev[0] % 2 or len(ev) != 1 + ev[0]:
                        return None
                    supported_versions = tuple(_u16_list(ev[1 : 1 + ev[0]]))
                elif et == 0x000D:  # signature_algorithms（2 字节列表长 + ≥1 个 u16 对）
                    if len(ev) < 4:
                        return None
                    sl = struct.unpack("!H", ev[:2])[0]
                    if sl < 2 or sl % 2 or len(ev) != 2 + sl:
                        return None
                    signature_algorithms = tuple(_u16_list(ev[2 : 2 + sl]))
                elif et == 0x0010:  # ALPN
                    protos = _ja4_alpn_strict(ev)
                    if protos is None:
                        return None
                    alpn_protocols = protos
        return _facade().ja4_from_observed_client_hello({
            "transport": transport,
            "legacy_version": legacy_version,
            "supported_versions": supported_versions,
            "cipher_suites": cipher_suites,
            "extensions": tuple(extensions),
            "signature_algorithms": signature_algorithms,
            "alpn_protocols": alpn_protocols,
            "complete": True,  # 走到这里即本条 handshake 已完整捕获且长度自洽
        })
    except Exception as exc:  # noqa: BLE001 - 坏 ClientHello 不抛
        logger.debug("[pcap] JA4 handshake parse unexpected error (%s)", type(exc).__name__)
        return None


def _ja4_from_tls_record(rec: bytes) -> str | None:
    """完整 TLS record（起点对齐、可带后续 record 字节）→ TCP ClientHello 的 JA4；不完整/非 CH/畸形 → None。"""
    try:
        if len(rec) < 5 or rec[0] != 0x16:
            return None
        if rec[1] != 0x03 or rec[2] > 0x03:  # 仅接受合法 SSLv3/TLS1.0–1.2 record 头版本
            return None
        rec_len = struct.unpack("!H", rec[3:5])[0]
        if rec_len < 1 or rec_len > 16384 or len(rec) < 5 + rec_len:
            return None
        return _facade()._ja4_observed_from_hs(rec[5 : 5 + rec_len], "tcp")
    except Exception as exc:  # noqa: BLE001 - 坏 record 不抛
        logger.debug("[pcap] JA4 TLS record parse unexpected error (%s)", type(exc).__name__)
        return None


_MAX_HELLO_BUF = 5 + 16384       # 单 stitch 缓冲上限（TLS 明文 record 上限；buf+ooo 合并计费）


_MAX_STITCH_PKTS = 256           # 单 stitch 喂段数上限（封死慢速滴灌占坑；MSS≥536 时最大 record ~31 段）


_ANCHOR_MAX_PAYLOAD = 64 * 1024  # 锚窗：某方向累计载荷超此不再当锚（握手只在连接头部，挡长流密文伪锚）


@dataclass
class _HelloState:
    """某方向 ClientHello 跨段重组的暂存态：自 first_seq 起的连续前缀 buf + 乱序段 ooo 补洞。"""

    first_seq: int
    buf: bytearray
    needed: int | None = None  # 5 + rec_len；锚段不足 5 字节读不到时暂 None
    ooo: dict[int, bytes] = field(default_factory=dict)  # 乱序段：相对偏移 → payload
    ooo_bytes: int = 0
    pkts: int = 0


class _HelloReassembler:
    """按方向四元组 (src_ip,sport,dst_ip,dport) 重组跨 TCP 段的 TLS ClientHello（每份 pcap 一个实例）。

    唯一入口 :meth:`feed`：完整落在单段内的 CH 不进这里（调用方走快路径）；只有 record 不完整、或该方向
    已在 stitch 时才进来。重叠段 **first-writer-wins**（取证口径：确定性优先；重传内容一致，构造性不一致
    重叠只让本连接解析失败、不外溢）。任一上限超出 → 判死该状态、退回今天的单段行为，绝不抛、绝不 OOM。
    """

    def __init__(self) -> None:
        self.pending: dict[tuple, _HelloState] = {}
        self.done: dict[tuple, None] = {}
        self.salvaged: list[tuple[tuple, str]] = []  # 判死/EOF 对截断缓冲 best-effort 捞出的 SNI

    def reset(self, key: tuple) -> None:
        """纯 SYN 见新连接 → 清该方向重组残留（四元组复用，旧 stitch/tombstone 必失效，复审 #1/#5）。"""
        self.pending.pop(key, None)
        self.done.pop(key, None)

    def _kill(self, key: tuple) -> None:
        """杀死某方向的 stitch 并落 tombstone（一方向只试一次；tombstone 有上限、满则 FIFO 丢最老）。"""
        self.pending.pop(key, None)
        self.done[key] = None
        if len(self.done) > _facade()._MAX_DONE:
            self.done.pop(next(iter(self.done)), None)

    def _salvage(self, key: tuple, st: _HelloState) -> None:
        """record 凑不齐（snaplen 截断/丢续段）前，对已缓冲字节 best-effort 捞 SNI（弃 JA3，避免算错）。"""
        try:
            sni, _ja3 = _parse_client_hello(bytes(st.buf))
        except Exception:  # noqa: BLE001 - 捞 SNI 失败不影响主流程
            sni = None
        if sni:
            self.salvaged.append((key, sni))

    def _abandon(self, key: tuple, st: _HelloState) -> None:
        """判死未完成的 stitch：先 best-effort 捞 SNI 再落 tombstone（超限/丢段路径用）。"""
        self._salvage(key, st)
        self._kill(key)

    def drain(self) -> None:
        """解析结束：对 pending 里所有未完成 stitch best-effort 捞 SNI（不再落 tombstone）。"""
        for key, st in list(self.pending.items()):
            self._salvage(key, st)
        self.pending.clear()

    def feed(
        self, key: tuple, seq: int, app: bytes, flow_payload_bytes: int
    ) -> tuple[str | None, str | None, str | None] | None:
        """喂一个 TCP 段。返回 (sni, ja3, ja4)（record 凑齐并解析）或 None（还没齐/判死/非 CH）。绝不抛。"""
        try:
            if key in self.done:
                return None  # tombstone 短路：防长流密文里的 0x16 反复重开
            st = self.pending.get(key)
            if st is None:
                return self._anchor(key, seq, app, flow_payload_bytes)
            return self._absorb(key, st, seq, app)
        except Exception:  # noqa: BLE001 - 重组坏包不抛（外层已双保险，这里再兜一层）
            logger.debug("[pcap] ClientHello 重组异常（弃该方向）", exc_info=True)
            self._kill(key)
            return None

    def _anchor(
        self, key: tuple, seq: int, app: bytes, flow_payload_bytes: int
    ) -> tuple[str | None, str | None, str | None] | None:
        """锚门：仅当本段是某方向首个 TLS client_hello record（且跨段放不下）才建 stitch。"""
        if len(app) < 2 or app[0] != 0x16 or app[1] != 0x03:
            return None
        # 锚窗：握手只发生在连接头部；本段之前该方向累计载荷已超阈值 → 长流密文伪 0x16，不锚。
        if flow_payload_bytes - len(app) > _ANCHOR_MAX_PAYLOAD:
            return None
        if len(app) >= 6 and app[5] != 0x01:  # 非 client_hello（ServerHello/证书等）从不缓冲
            return None
        needed: int | None = None
        if len(app) >= 5:
            rec_len = struct.unpack("!H", app[3:5])[0]
            if rec_len > 16384:
                return None
            needed = 5 + rec_len
        if len(self.pending) >= _facade()._MAX_PENDING:
            old_key = next(iter(self.pending))  # FIFO 淘汰最老 stitch（淘汰前 best-effort 捞 SNI）
            self._salvage(old_key, self.pending.pop(old_key))
        st = _HelloState(first_seq=seq, buf=bytearray(app), needed=needed, pkts=1)
        self.pending[key] = st
        return self._try_complete(key, st)

    def _absorb(
        self, key: tuple, st: _HelloState, seq: int, app: bytes
    ) -> tuple[str | None, str | None, str | None] | None:
        """吸收续段/重传/乱序段。"""
        st.pkts += 1
        if st.pkts > _MAX_STITCH_PKTS:
            self._abandon(key, st)
            return None
        rel = (seq - st.first_seq) & 0xFFFFFFFF  # mod 2^32 天然处理 seq 回绕
        self._place(st, rel, app)
        # 补洞：弹出所有起点已被 buf 覆盖/衔接的乱序段（≤ 而非 ==；重叠前缀由 _place 的 rel<blen 掐掉，
        # 否则 repacketize 重传使 buf 一步越过某 ooo key 时该段永不 drain → 记账泄漏/永久洞，复审 #3）。
        while st.ooo:
            k = min(st.ooo)
            if k > len(st.buf):
                break
            seg = st.ooo.pop(k)
            st.ooo_bytes -= len(seg)
            self._place(st, k, seg)
        # 先试完成：本次 feed 已凑齐则切 record 解析，绝不因补洞后总账越限把已完整的 CH 误杀（复审 #4）。
        r = self._try_complete(key, st)
        if r is None and st.ooo_bytes + len(st.buf) > _MAX_HELLO_BUF:
            self._abandon(key, st)
        return r

    def _place(self, st: _HelloState, rel: int, app: bytes) -> None:
        """把一段按相对偏移放入缓冲：contiguous 追加 / 重叠掐前缀 / 超前存 ooo / 窗外丢弃。"""
        blen = len(st.buf)
        if rel == blen:
            st.buf += app
        elif rel < blen:  # 重传/重叠：first-writer-wins，掐掉已覆盖前缀
            extra = app[blen - rel:]
            if extra:
                st.buf += extra
        elif rel <= _MAX_HELLO_BUF and app:  # 乱序超前段：暂存补洞（空段不占坑，否则挡真数据，复审 #6）
            if rel not in st.ooo and len(st.ooo) < _facade()._MAX_OOO_CHUNKS:
                st.ooo[rel] = app
                st.ooo_bytes += len(app)
        # rel > _MAX_HELLO_BUF：垃圾/窗外/回绕旧段 → 丢弃

    def _try_complete(
        self, key: tuple, st: _HelloState
    ) -> tuple[str | None, str | None, str | None] | None:
        """buf 够长即读 needed、凑齐即切完整 record 喂 _parse_client_hello（一方向只试一次）。"""
        if st.needed is None and len(st.buf) >= 5:
            rec_len = struct.unpack("!H", bytes(st.buf[3:5]))[0]
            if rec_len > 16384:
                self._kill(key)
                return None
            st.needed = 5 + rec_len
        if st.needed is not None and len(st.buf) >= st.needed:
            rec = bytes(st.buf[: st.needed])
            self._kill(key)  # 重协商/多 CH 不管：现实客户端 CH 是一个大 record 跨多段
            sni, ja3 = _parse_client_hello(rec)
            return sni, ja3, _ja4_from_tls_record(rec)  # rec 恰好是完整 record → JA4 严格重解析
        return None


_MAX_SERVER_HS_BUF = 65536  # 服务端 TLS 握手重组缓冲上限（ServerHello + TLS<=1.2 证书链 ≤ 64 KiB）


@dataclass
class _ServerHsState:
    """服务端 TCP 方向握手重组态（支持单段合并及多段/多 record 分片，总留存缓冲上限 64 KiB）。"""

    first_seq: int
    buf: bytearray
    buf_base: int = 0
    ooo: dict[int, bytes] = field(default_factory=dict)
    ooo_bytes: int = 0
    pkts: int = 0
    hs_buf: bytearray = field(default_factory=bytearray)
    seen_hrr: bool = False
    seen_ccs: bool = False
    seen_server_hello: bool = False
    is_tls13: bool = False
    cert_templates: set[str] = field(default_factory=set)


class _ServerHandshakeReassembler:
    """按方向四元组重组服务端 TLS ServerHello（JA4S）与 TLS <=1.2 明文 Certificate（JA4X）。

    严格不解析 TLS 1.3 加密 0x17 记录，不伪造被动 JA4X；上限 64 KiB，绝不抛、绝不 OOM。
    """

    def __init__(self) -> None:
        self.pending: dict[tuple, _ServerHsState] = {}
        self.done: dict[tuple, None] = {}
        self.cert_ready: dict[tuple, set[str]] = {}

    def reset(self, key: tuple) -> None:
        self.pending.pop(key, None)
        self.done.pop(key, None)
        self.cert_ready.pop(key, None)

    def take_cert_templates(self, key: tuple) -> set[str]:
        return self.cert_ready.pop(key, set())

    def _kill(self, key: tuple) -> None:
        self.pending.pop(key, None)
        self.done[key] = None
        if len(self.done) > _facade()._MAX_DONE:
            self.done.pop(next(iter(self.done)), None)

    def feed(
        self, key: tuple, seq: int, app: bytes, flow_payload_bytes: int
    ) -> tuple[set[str], set[str], set[str]] | None:
        try:
            if key in self.done or not app:
                return None
            st = self.pending.get(key)
            if st is None:
                if len(app) < 2 or app[0] != 0x16 or app[1] != 0x03:
                    return None
                if flow_payload_bytes - len(app) > _ANCHOR_MAX_PAYLOAD:
                    return None
                if len(app) >= 3 and app[2] > 0x03:
                    return None
                if len(app) >= 6 and app[5] != 0x02:  # 非 ServerHello 不锚
                    return None
                if len(self.pending) >= _facade()._MAX_PENDING:
                    self.pending.pop(next(iter(self.pending)), None)
                st = _ServerHsState(first_seq=seq, buf=bytearray(app), pkts=1)
                self.pending[key] = st
            else:
                st.pkts += 1
                if st.pkts > _MAX_STITCH_PKTS:
                    self._kill(key)
                    return None
                rel = (seq - st.first_seq) & 0xFFFFFFFF
                self._place(st, rel, app)
                while st.ooo:
                    k = min(st.ooo)
                    if k > st.buf_base + len(st.buf):
                        break
                    seg = st.ooo.pop(k)
                    st.ooo_bytes -= len(seg)
                    self._place(st, k, seg)
            if st.ooo_bytes + len(st.buf) + len(st.hs_buf) > _MAX_SERVER_HS_BUF:
                self._kill(key)
                return None
            return self._scan(key, st)
        except Exception:  # noqa: BLE001 - 坏服务端握手不抛
            logger.debug("[pcap] ServerHello 重组异常（弃该方向）", exc_info=True)
            self._kill(key)
            return None

    def _place(self, st: _ServerHsState, rel: int, app: bytes) -> None:
        abs_end = st.buf_base + len(st.buf)
        if rel == abs_end:
            st.buf += app
        elif rel < abs_end:
            extra = app[abs_end - rel :]
            if extra:
                st.buf += extra
        elif rel <= _MAX_SERVER_HS_BUF and app:
            if rel not in st.ooo and len(st.ooo) < _facade()._MAX_OOO_CHUNKS:
                st.ooo[rel] = app
                st.ooo_bytes += len(app)

    def _drain_handshake(
        self, st: _ServerHsState, out_ja4s: set[str], out_ja4x: set[str], out_alpn: set[str]
    ) -> bool:
        """消费 st.hs_buf 中已完整的握手消息；返回 True 表示应停止并墓碑化该流。"""
        while len(st.hs_buf) >= 4:
            htype = st.hs_buf[0]
            hlen = int.from_bytes(bytes(st.hs_buf[1:4]), "big")
            if hlen > _MAX_SERVER_HS_BUF:
                return True
            if 4 + hlen > len(st.hs_buf):
                break
            msg = bytes(st.hs_buf[: 4 + hlen])
            del st.hs_buf[: 4 + hlen]
            if htype == 0x02:
                parsed = parse_tls_server_hello(msg, "tcp")
                if parsed is None:
                    return True
                if parsed.get("is_hrr") is True:
                    if st.seen_hrr or st.seen_server_hello:
                        return True
                    st.seen_hrr = True
                    continue
                st.seen_server_hello = True
                ja4s_val = parsed.get("ja4s")
                if isinstance(ja4s_val, str) and ja4s_val:
                    out_ja4s.add(ja4s_val)
                alpn_val = parsed.get("alpn")
                if isinstance(alpn_val, str) and alpn_val:
                    out_alpn.add(alpn_val)
                if parsed.get("selected_version") == 0x0304:
                    # TLS 1.3：Certificate 密文位于 0x17 记录内，绝不宣称被动 JA4X。
                    st.is_tls13 = True
                    return True
            elif htype == 0x0B:
                if st.seen_server_hello and not st.is_tls13:
                    leaf_der = extract_tls12_leaf_cert_der(msg)
                    if leaf_der is not None:
                        ja4x_val = ja4x_cert(leaf_der)
                        if ja4x_val:
                            out_ja4x.add(ja4x_val)
                        family = template_family_from_der(leaf_der)
                        if family:
                            st.cert_templates.add(family)
                return True
            elif htype == 0x0E:  # ServerHelloDone
                return True
        return False

    def _scan(
        self, key: tuple, st: _ServerHsState
    ) -> tuple[set[str], set[str], set[str]] | None:
        if st.buf_base == 0 and len(st.buf) >= 6 and st.buf[5] != 0x02:
            self._kill(key)
            return None
        out_ja4s: set[str] = set()
        out_ja4x: set[str] = set()
        out_alpn: set[str] = set()
        stop = False
        while len(st.buf) >= 5:
            ctype = st.buf[0]
            maj, minor = st.buf[1], st.buf[2]
            rlen = struct.unpack("!H", bytes(st.buf[3:5]))[0]
            if maj != 0x03 or minor > 0x03 or rlen < 1 or rlen > 16384:
                stop = True
                break
            if ctype == 0x14:
                # RFC 8446 §5 兼容模式：仅允许在 HelloRetryRequest 之后、真实 ServerHello 之前跳过单条 1B CCS(0x01)。
                if not (st.seen_hrr and not st.seen_server_hello and not st.seen_ccs and rlen == 1 and not st.hs_buf):
                    stop = True
                    break
                if len(st.buf) < 6:
                    break
                if st.buf[5] != 0x01:
                    stop = True
                    break
                del st.buf[:6]
                st.buf_base += 6
                st.seen_ccs = True
                continue
            if ctype != 0x16:
                stop = True
                break
            if 5 + rlen > len(st.buf):
                break
            if (len(st.buf) - 5) + len(st.hs_buf) > _MAX_SERVER_HS_BUF:
                stop = True
                break
            rec = bytes(st.buf[5 : 5 + rlen])
            del st.buf[: 5 + rlen]
            st.buf_base += 5 + rlen
            st.hs_buf += rec
            if len(st.buf) + len(st.hs_buf) > _MAX_SERVER_HS_BUF:
                stop = True
                break
            if self._drain_handshake(st, out_ja4s, out_ja4x, out_alpn):
                stop = True
                break
        if st.cert_templates:
            self.cert_ready.setdefault(key, set()).update(st.cert_templates)
            st.cert_templates = set()
        if stop or st.ooo_bytes + len(st.buf) + len(st.hs_buf) > _MAX_SERVER_HS_BUF or st.buf_base > _MAX_SERVER_HS_BUF:
            self._kill(key)
        if out_ja4s or out_ja4x or out_alpn:
            return out_ja4s, out_ja4x, out_alpn
        return None

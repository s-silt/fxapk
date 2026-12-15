"""Bounded active TLS 1.3 & QUIC v1 server fingerprinting (authorized-active ONLY).

Pure stdlib TLS (`ssl.SSLContext.wrap_bio` wire teeing for JA4S/JA4X/ALPN/refusal-shape);
lazy optional `cryptography` only for QUIC v1 Initial AEAD (graceful receipt when absent).
Single-packet UDP QUIC Initial with zero retry/amplification loops.
"""
from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import logging
import os
import socket
import ssl
import struct
import time
from typing import Any

from fxapk.core.pinned_transport import connect_pinned_udp, resolve_public
from fxapk.network.fingerprints import ja4x_cert, parse_tls_server_hello

logger = logging.getLogger(__name__)
__all__ = [
    "build_quic_v1_initial_packet", "parse_quic_server_response", "parse_quic_transport_parameters",
    "parse_wire_server_hello_and_alert", "probe_quic_server_fingerprint", "probe_tls_server_fingerprint",
]

_QUIC_V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
_MAX_WIRE_TEE = 65536
_MAX_TLS_HANDSHAKE_STEPS = 256
_MAX_TLS_HANDSHAKE_BYTES = 262144
_TLS_ALERTS = {
    0: "close_notify", 10: "unexpected_message", 40: "handshake_failure", 42: "bad_certificate",
    46: "certificate_unknown", 47: "illegal_parameter", 48: "unknown_ca",
    70: "protocol_version", 80: "internal_error", 112: "unrecognized_name", 120: "no_application_protocol",
}
_QUIC_TP_INTS = {
    0x01: "max_idle_timeout", 0x03: "max_udp_payload_size", 0x04: "initial_max_data",
    0x05: "initial_max_stream_data_bidi_local", 0x06: "initial_max_stream_data_bidi_remote",
    0x07: "initial_max_stream_data_uni", 0x08: "initial_max_streams_bidi",
    0x09: "initial_max_streams_uni", 0x0A: "ack_delay_exponent", 0x0B: "max_ack_delay",
    0x0E: "active_connection_id_limit",
}


def _rem(deadline: float, msg: str) -> float:
    if (rem := deadline - time.monotonic()) <= 0:
        raise TimeoutError(msg)
    return rem


def parse_wire_server_hello_and_alert(wire: bytes) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Scan raw inbound TCP TLS records for ServerHello (JA4S) and 0x15 Alert."""
    hs_buf, alert, pos, total = bytearray(), None, 0, len(wire)
    while pos + 5 <= total:
        ctype, maj, minor = wire[pos], wire[pos + 1], wire[pos + 2]
        rlen = struct.unpack("!H", wire[pos + 3 : pos + 5])[0]
        if pos + 5 + rlen > total or not 1 <= rlen <= 16384:
            break
        rec, pos = wire[pos + 5 : pos + 5 + rlen], pos + 5 + rlen
        if ctype == 0x15 and len(rec) >= 2:
            alert = {"kind": "tls_alert", "alert_level": rec[0], "alert_description": rec[1],
                     "alert_name": _TLS_ALERTS.get(rec[1], f"alert_{rec[1]}")}
            break
        if ctype == 0x16 and maj == 0x03 and minor <= 0x03:
            if len(hs_buf) + len(rec) > _MAX_WIRE_TEE:
                break
            hs_buf.extend(rec)
        elif ctype == 0x14:
            continue
        else:
            break
    hpos = 0
    while hpos + 4 <= len(hs_buf):
        hlen = int.from_bytes(hs_buf[hpos + 1 : hpos + 4], "big")
        if hpos + 4 + hlen > len(hs_buf):
            break
        msg, hpos = bytes(hs_buf[hpos : hpos + 4 + hlen]), hpos + 4 + hlen
        if msg[0] == 0x02 and (sh := parse_tls_server_hello(msg, "tcp")) is not None and sh.get("is_hrr") is not True:
            return sh, alert
    return None, alert


def _classify_tls_refusal(exc: BaseException, alert: dict[str, Any] | None) -> dict[str, Any]:
    if alert is not None:
        return dict(alert)
    if isinstance(exc, ssl.SSLCertVerificationError):
        return {"kind": "cert_verification_failed", "verify_code": getattr(exc, "verify_code", None)}
    if isinstance(exc, ValueError) and "budget" in str(exc):
        return {"kind": "budget_exceeded"}
    kinds = ((ConnectionResetError, "tcp_rst"), (TimeoutError, "timeout"), (EOFError, "eof"), (ssl.SSLError, "ssl_error"))
    return {"kind": next((k for t, k in kinds if isinstance(exc, t)), "transport_error")}


def _apply_sh(info: dict[str, Any], sh: dict[str, Any] | None) -> None:
    if sh is not None:
        info.update({k: sh[k] for k in ("ja4s", "tls_version", "cipher_suite", "alpn") if sh.get(k) is not None})


def probe_tls_server_fingerprint(
    sock: Any, *, sni: str | None, deadline: float, max_bytes: int,
    check_hostname: bool = True, verify_cert: bool = True,
    alpn_protocols: tuple[str, ...] = ("h2", "http/1.1"), ssl_context: ssl.SSLContext | None = None,
) -> tuple[dict[str, Any], bytes]:
    """Drive TLS via `wrap_bio`, teeing inbound ServerHello/Alert while keeping X.509 verification."""
    ctx = ssl_context if ssl_context is not None else ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if not verify_cert:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    elif not check_hostname:
        ctx.check_hostname = False
    if alpn_protocols and hasattr(ctx, "set_alpn_protocols"):
        try:
            ctx.set_alpn_protocols(list(alpn_protocols))
        except NotImplementedError:
            logger.debug("[active-tls] SSLContext does not support ALPN configuration")
    in_bio, out_bio = ssl.MemoryBIO(), ssl.MemoryBIO()
    ssl_obj = ctx.wrap_bio(in_bio, out_bio, server_hostname=sni)
    wire_in, inbound = bytearray(), 0
    info: dict[str, Any] = {
        "handshake_ok": False, "ja4s": None, "ja4x": None, "alpn": None, "tls_version": None,
        "cipher_suite": None, "refusal_shape": None, "consumed_bytes": 0, "handshake_bytes": 0, "peer_cert": {},
    }

    def _flush() -> None:
        if pending := out_bio.read():
            sock.settimeout(_rem(deadline, "tls_handshake_deadline"))
            sock.sendall(pending)

    hs_cap = _MAX_TLS_HANDSHAKE_BYTES
    try:
        for _ in range(_MAX_TLS_HANDSHAKE_STEPS):
            _rem(deadline, "tls_handshake_deadline")
            try:
                ssl_obj.do_handshake()
                _flush()
                break
            except ssl.SSLWantReadError:
                _flush()
                if inbound >= hs_cap:
                    raise ValueError("tls_byte_budget_exceeded")
                sock.settimeout(_rem(deadline, "tls_handshake_deadline"))
                chunk = sock.recv(min(16384, hs_cap - inbound))
                if not chunk:
                    in_bio.write_eof()
                    raise EOFError("tls_handshake_eof")
                inbound += len(chunk)
                if len(wire_in) < _MAX_WIRE_TEE:
                    wire_in.extend(chunk[: _MAX_WIRE_TEE - len(wire_in)])
                in_bio.write(chunk)
            except ssl.SSLWantWriteError:
                _flush()
        else:
            raise TimeoutError("tls_handshake_step_limit")
        sh, _ = parse_wire_server_hello_and_alert(bytes(wire_in))
        _apply_sh(info, sh)
        info["alpn"] = ssl_obj.selected_alpn_protocol() or info["alpn"]
        info["tls_version"] = ssl_obj.version() or info["tls_version"]
        der = ssl_obj.getpeercert(binary_form=True) or b""
        if not der or len(der) > max_bytes:
            info.update(consumed_bytes=0, handshake_bytes=inbound, error_type="ValueError", refusal_shape={"kind": "budget_exceeded"})
            return info, b""
        info.update(consumed_bytes=len(der), handshake_bytes=inbound, ja4x=ja4x_cert(der),
                    peer_cert=ssl_obj.getpeercert() or {}, handshake_ok=True)
        return info, der
    except (OSError, ValueError, EOFError) as exc:
        sh, alert = parse_wire_server_hello_and_alert(bytes(wire_in))
        _apply_sh(info, sh)
        info.update(consumed_bytes=0, handshake_bytes=inbound, error_type=type(exc).__name__,
                    refusal_shape=_classify_tls_refusal(exc, alert))
        return info, b""


def _enc_varint(v: int) -> bytes:
    if v < 0x40:
        return bytes([v])
    if v < 0x4000:
        return struct.pack("!H", 0x4000 | v)
    return struct.pack("!I", 0x80000000 | v) if v < 0x40000000 else struct.pack("!Q", 0xC000000000000000 | v)


def _read_varint(buf: bytes, pos: int) -> tuple[int, int] | None:
    if pos >= len(buf) or pos + (ln := 1 << (buf[pos] >> 6)) > len(buf):
        return None
    val = buf[pos] & 0x3F
    for idx in range(1, ln):
        val = (val << 8) | buf[pos + idx]
    return val, pos + ln


def _skip_varints(buf: bytes, pos: int, count: int) -> int | None:
    for _ in range(count):
        if (v := _read_varint(buf, pos)) is None:
            return None
        pos = v[1]
    return pos


def _derive_quic_keys(dcid: bytes, label: bytes) -> tuple[bytes, bytes, bytes]:
    from cryptography.hazmat.primitives.hashes import SHA256
    from cryptography.hazmat.primitives.hmac import HMAC
    from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

    def _exp(secret: bytes, lbl: bytes, ln: int) -> bytes:
        full = b"tls13 " + lbl
        return HKDFExpand(SHA256(), ln, struct.pack("!H", ln) + bytes([len(full)]) + full + b"\x00").derive(secret)

    mac = HMAC(_QUIC_V1_SALT, SHA256())
    mac.update(dcid)
    s = _exp(mac.finalize(), label, 32)
    return _exp(s, b"quic key", 16), _exp(s, b"quic iv", 12), _exp(s, b"quic hp", 16)


def _quic_hp_mask(hp: bytes, sample: bytes) -> bytes:
    """RFC 9001 §5.4.3 header protection mask: AES-CTR(hp, nonce=sample) on 16 zero bytes == AES-128(hp, sample)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    return Cipher(algorithms.AES(hp), modes.CTR(sample)).encryptor().update(b"\x00" * 16)[:5]


def build_quic_v1_initial_packet(
    *, sni: str | None, dcid: bytes, scid: bytes, alpn: tuple[bytes, ...] = (b"h3",)
) -> bytes:
    """Build one RFC 9000 §14.1 1200-byte padded QUIC v1 Client Initial datagram."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    def _ext(et: int, b: bytes) -> bytes:
        return struct.pack("!HH", et, len(b)) + b

    exts: list[bytes] = []
    if sni:
        try:
            ipaddress.ip_address(sni)
        except ValueError:
            h = sni.encode("ascii")
            exts.append(_ext(0x0000, struct.pack("!HBH", len(h) + 3, 0, len(h)) + h))
    pub = X25519PrivateKey.generate().public_key().public_bytes_raw()
    exts.extend((
        _ext(0x002B, b"\x02\x03\x04"), _ext(0x000A, struct.pack("!HH", 2, 0x001D)),
        _ext(0x000D, struct.pack("!HHHH", 6, 0x0403, 0x0804, 0x0401)),
        _ext(0x0033, struct.pack("!HHH", len(pub) + 4, 0x001D, len(pub)) + pub),
    ))
    if alpn_items := b"".join(bytes([len(p)]) + p for p in alpn if p):
        exts.append(_ext(0x0010, struct.pack("!H", len(alpn_items)) + alpn_items))
    tp_items = ((1, _enc_varint(5000)), (4, _enc_varint(65536)), (5, _enc_varint(65536)),
                (6, _enc_varint(65536)), (7, _enc_varint(65536)), (8, b"\x04"), (9, b"\x04"), (15, scid))
    ext_blob = b"".join((*exts, _ext(0x0039, b"".join(_enc_varint(p) + _enc_varint(len(v)) + v for p, v in tp_items))))
    ch_body = (b"\x03\x03" + os.urandom(32) + b"\x00" + struct.pack("!HHHH", 6, 0x1301, 0x1302, 0x1303)
               + b"\x01\x00" + struct.pack("!H", len(ext_blob)) + ext_blob)
    ch = b"\x01" + struct.pack("!I", len(ch_body))[1:] + ch_body
    frame = b"\x06\x00" + _enc_varint(len(ch)) + ch
    prefix = bytes([0xC1]) + b"\x00\x00\x00\x01" + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid + b"\x00"
    pn, plain_len = b"\x00\x00", 1200 - len(prefix) - 20
    if plain_len < len(frame):
        raise ValueError("quic_initial_frame_overflow")
    plaintext = frame + b"\x00" * (plain_len - len(frame))
    len_b = struct.pack("!H", 0x4000 | (len(pn) + len(plaintext) + 16))
    key, iv, hp = _derive_quic_keys(dcid, b"client in")
    ct = AESGCM(key).encrypt(bytes(a ^ b for a, b in zip(iv, b"\x00" * 10 + pn)), plaintext, prefix + len_b + pn)
    mask = _quic_hp_mask(hp, ct[2:18])
    return bytes([prefix[0] ^ (mask[0] & 0x0F)]) + prefix[1:] + len_b + bytes(pn[i] ^ mask[1 + i] for i in range(2)) + ct


def parse_quic_transport_parameters(raw: bytes) -> dict[str, Any]:
    """Parse RFC 9000 §18.2 transport parameters into a bounded safe summary."""
    summary, ids, pos, total = {}, [], 0, len(raw)
    while pos < total and len(ids) < 32:
        pid_v = _read_varint(raw, pos)
        ln_v = _read_varint(raw, pid_v[1]) if pid_v is not None else None
        if pid_v is None or ln_v is None or ln_v[1] + ln_v[0] > total:
            break
        pid, (plen, pos) = pid_v[0], ln_v
        pval, pos = raw[pos : pos + plen], pos + plen
        ids.append(pid)
        if pid in _QUIC_TP_INTS and (iv := _read_varint(pval, 0)) is not None and iv[1] == len(pval):
            summary[_QUIC_TP_INTS[pid]] = iv[0]
        elif pid == 0x02:
            summary["stateless_reset_token_present"] = len(pval) == 16
        elif pid == 0x0C:
            summary["disable_active_migration"] = True
    return {**summary, "parameter_ids": sorted(set(ids))} if ids else summary


def parse_quic_server_response(data: bytes, *, orig_dcid: bytes) -> dict[str, Any]:
    """Parse a single QUIC server UDP datagram: Server Initial JA4S, Retry, Version Negotiation, or CLOSE."""
    out: dict[str, Any] = {"outcome": "inconclusive", "ja4s": None, "alpn": None, "refusal_shape": None}
    if len(data) < 7:
        return {**out, "refusal_shape": {"kind": "empty_response" if not data else "truncated_response"}}
    if (data[0] & 0x80) != 0 and data[1:5] == b"\x00\x00\x00\x00":
        p = 6 + data[5]
        if p >= len(data) or (rem := len(data) - (p + 1 + data[p])) < 4 or rem % 4 != 0:
            return {**out, "refusal_shape": {"kind": "malformed_version_negotiation"}}
        vers = [f"{int.from_bytes(data[i : i + 4], 'big'):08x}" for i in range(p + 1 + data[p], len(data), 4)][:16]
        return {**out, "outcome": "quic_version_negotiation", "refusal_shape": {"kind": "version_negotiation", "supported_versions": vers}}
    if (data[0] & 0xC0) != 0xC0 or data[1:5] != b"\x00\x00\x00\x01":
        return {**out, "refusal_shape": {"kind": "unrecognized_packet"}}
    if (ptype := (data[0] & 0x30) >> 4) == 3:
        dl = data[5]
        sl = data[6 + dl] if dl <= 20 and 6 + dl < len(data) else 99
        if sl > 20 or len(data) - (7 + dl + sl) <= 16:
            return {**out, "refusal_shape": {"kind": "malformed_retry"}}
        return {**out, "outcome": "quic_retry", "quic_version": "00000001", "refusal_shape": {"kind": "quic_retry", "has_retry_token": True}}
    if ptype != 0:
        return {**out, "refusal_shape": {"kind": "non_initial_packet", "packet_type": ptype}}
    dl = data[5]
    sl = data[6 + dl] if dl <= 20 and 6 + dl < len(data) else 99
    tv = _read_varint(data, 7 + dl + sl) if sl <= 20 and 7 + dl + sl < len(data) else None
    lv = _read_varint(data, tv[1] + tv[0]) if tv is not None else None
    if lv is None or lv[1] + 20 > len(data) or lv[1] + lv[0] > len(data) or lv[0] < 20:
        return {**out, "refusal_shape": {"kind": "malformed_initial"}}
    length, pn_off = lv
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        key, iv, hp = _derive_quic_keys(orig_dcid, b"server in")
        mask = _quic_hp_mask(hp, data[pn_off + 4 : pn_off + 20])
        first = data[0] ^ (mask[0] & 0x0F)
        pnl = (first & 0x03) + 1
        pn_b = bytes(data[pn_off + i] ^ mask[1 + i] for i in range(pnl))
        plain = AESGCM(key).decrypt(bytes(a ^ b for a, b in zip(iv, b"\x00" * (12 - pnl) + pn_b)),
                                    data[pn_off + pnl : pn_off + length], bytes([first]) + data[1:pn_off] + pn_b)
    except Exception:  # noqa: BLE001 - AEAD/decryption mismatch
        logger.debug("[active-quic] Server Initial AEAD decrypt failed")
        return {**out, "refusal_shape": {"kind": "undecryptable_initial"}}
    chunks, close_shape, fpos, flen = {}, None, 0, len(plain)
    while fpos < flen and len(chunks) < 64:
        ft, fpos = plain[fpos], fpos + 1
        if ft in (0x00, 0x01):
            continue
        if ft in (0x02, 0x03):
            p2 = _skip_varints(plain, fpos, 2)
            cnt_v = _read_varint(plain, p2) if p2 is not None else None
            if (nxt := _skip_varints(plain, cnt_v[1], 1 + cnt_v[0] * 2 + (3 if ft == 0x03 else 0)) if (cnt_v and cnt_v[0] <= 1024) else None) is None:
                break
            fpos = nxt
        elif ft == 0x06:
            ov = _read_varint(plain, fpos)
            cv = _read_varint(plain, ov[1]) if ov is not None else None
            if ov is None or cv is None or cv[1] + cv[0] > flen:
                break
            chunks[ov[0]], fpos = plain[cv[1] : cv[1] + cv[0]], cv[1] + cv[0]
        elif ft in (0x1C, 0x1D):
            ev = _read_varint(plain, fpos)
            close_shape = {"kind": "connection_close", "frame_type": ft, "error_code": ev[0] if ev is not None else None}
            break
        else:
            break
    crypto_buf = bytearray()
    for off in sorted(chunks):
        if off <= len(crypto_buf):
            crypto_buf.extend(chunks[off][len(crypto_buf) - off :])
    sh = parse_tls_server_hello(bytes(crypto_buf), "quic") if crypto_buf else None
    out["quic_version"] = "00000001"
    if sh is not None and sh.get("is_hrr") is not True:
        _apply_sh(out, sh)
        raw_tp = sh.get("quic_tp_raw")
        if isinstance(raw_tp, bytes) and (tp := parse_quic_transport_parameters(raw_tp)):
            out["quic_transport_parameters"] = tp
    if close_shape is not None:
        out.update(outcome="quic_connection_close", refusal_shape=close_shape)
    elif out.get("ja4s"):
        out["outcome"] = "quic_initial_observed"
    return out


def probe_quic_server_fingerprint(
    *, target: str, sni: str | None, port: int = 443, deadline: float, max_bytes: int
) -> dict[str, Any]:
    """Send 1 padded QUIC v1 Initial over pinned UDP and perform 1 bounded recv(4096)."""
    row: dict[str, Any] = {
        "check": "quic", "outcome": "failed", "origin_status": "not_confirmed", "peer_ip": None,
        "host_header": None, "sni": sni, "port": port, "method": "QUIC",
        "observed_at": datetime.now(timezone.utc).isoformat(), "consumed_bytes": 0,
    }
    try:
        import cryptography.hazmat.primitives.ciphers.aead  # noqa: F401
    except ImportError:
        return {**row, "outcome": "cryptography_unavailable"}
    sock = None
    try:
        if max_bytes <= 0:
            raise ValueError("quic_budget_exceeded")
        addrs = resolve_public(target, port, timeout=_rem(deadline, "quic_budget_exceeded"), socktype=socket.SOCK_DGRAM)
        sock = connect_pinned_udp(addrs[0], port, timeout=_rem(deadline, "quic_budget_exceeded"))
        row["peer_ip"] = str(sock.getpeername()[0])
        dcid, scid = os.urandom(8), os.urandom(8)
        datagram = build_quic_v1_initial_packet(sni=sni, dcid=dcid, scid=scid)
        sock.settimeout(_rem(deadline, "quic_budget_exceeded"))
        sock.send(datagram)
        resp = sock.recv(min(4096, max_bytes))
        row["consumed_bytes"] = len(resp)
        parsed = parse_quic_server_response(resp, orig_dcid=dcid)
        row.update({k: v for k, v in parsed.items() if v is not None or k == "outcome"})
    except TimeoutError:
        row.update(error_type="TimeoutError", refusal_shape={"kind": "timeout"})
    except (ConnectionRefusedError, ConnectionResetError) as exc:
        row.update(error_type=type(exc).__name__, refusal_shape={"kind": "udp_port_unreachable"})
    except (OSError, ValueError) as exc:
        row["error_type"] = type(exc).__name__
    finally:
        if sock is not None:
            sock.close()
    return row

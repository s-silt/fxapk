"""Bounded pure-stdlib static DEX string deobfuscation (StringFog / XOR / Base64+XOR)."""

from __future__ import annotations

import base64
import binascii
import logging
import struct
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from fxapk.core.observations import DexStringRecord

logger = logging.getLogger(__name__)
_DEX_VERS = frozenset({b"035", b"036", b"037", b"038", b"039", b"040", b"041"})
_XOR_OPS = frozenset({0x97, 0xB7, 0xD7, 0xDF})
_INV_STATIC = frozenset({0x71, 0x77})
_INV_RANGE = frozenset({0x74, 0x75, 0x76, 0x77, 0x78})
_INV_ALL = frozenset({0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78})
_W2 = frozenset({0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1A, 0x1C, 0x1F, 0x20, 0x22, 0x23, 0x29, *range(0x2D, 0x3E), *range(0x44, 0x6E), *range(0x90, 0xB0), *range(0xD0, 0xE3), 0xFE, 0xFF})
_W3 = frozenset({0x03, 0x06, 0x09, 0x14, 0x17, 0x1B, 0x24, 0x25, 0x26, 0x2A, 0x2B, 0x2C, *range(0x6E, 0x73), *range(0x74, 0x79), 0xFC, 0xFD})
_OP_W = tuple(5 if i == 0x18 else 4 if i in (0xFA, 0xFB) else 3 if i in _W3 else 2 if i in _W2 else 1 for i in range(256))
_D4 = frozenset({0x01, 0x04, 0x07, 0x12, 0x20, 0x21, 0x23, *range(0x52, 0x59), *range(0x7B, 0x90), *range(0xB0, 0xD8)})
_D8 = frozenset({0x02, 0x05, 0x08, *range(0x0A, 0x0E), *range(0x13, 0x1D), 0x22, *range(0x2D, 0x32), *range(0x44, 0x4B), *range(0x60, 0x67), *range(0x90, 0xB0), *range(0xD8, 0xE3), 0xFE, 0xFF})
_DW = frozenset({0x04, 0x05, 0x06, 0x0B, *range(0x16, 0x1A), 0x45, 0x53, 0x61, 0x7D, 0x7E, 0x80, 0x81, 0x83, 0x86, 0x88, 0x89, 0x8B, *range(0x9B, 0xA6), *range(0xAB, 0xB0), *range(0xBB, 0xC6), *range(0xCB, 0xD0)})
_TERM = frozenset({0x0E, 0x0F, 0x10, 0x11, 0x27, 0x28, 0x29, 0x2A})


@dataclass
class DeobfBudget:
    """Shared cumulative wall-clock and resource budget across all DEX files of an APK."""
    max_wall_sec: float = 0.250
    max_methods: int = 4096
    max_code_units: int = 512
    max_recovered: int = 2048
    max_string_bytes: int = 4096
    deadline: float | None = None
    spent_sec: float = 0.0
    methods_scanned: int = 0
    recovered_count: int = 0
    budget_exhausted: bool = False

    def call_deadline(self, t0: float) -> float:
        dl = t0 + max(0.0, float(self.max_wall_sec) - self.spent_sec)
        return min(dl, self.deadline) if self.deadline is not None else dl

def _uleb128(data: bytes, pos: int, end: int) -> tuple[int, int] | None:
    val = shift = 0
    for _ in range(5):
        if pos >= end:
            return None
        b, pos = data[pos], pos + 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    return None

def _sx(v: int, bits: int) -> int:
    return v - (1 << bits) if v >= (1 << (bits - 1)) else v


class _DexView:
    __slots__ = ("data", "size", "hdr", "_sc", "_pc")

    def __init__(self, data: bytes, hdr: tuple[int, ...]) -> None:
        self.data, self.size, self.hdr, self._sc, self._pc = data, len(data), hdr, {}, {}

    @classmethod
    def open(cls, data: bytes) -> _DexView | None:
        n = len(data)
        if n < 112 or data[:4] != b"dex\n" or data[7] != 0 or data[4:7] not in _DEX_VERS:
            return None
        fsz, hsz, endian, hdr = *struct.unpack_from("<3I", data, 32), struct.unpack_from("<12I", data, 56)
        bad_tbl = any(hdr[i * 2] and (hdr[i * 2 + 1] < hsz or hdr[i * 2 + 1] > fsz or hdr[i * 2] > (fsz - hdr[i * 2 + 1]) // st) for i, st in enumerate((4, 4, 12, 8, 8, 32)))
        return None if (endian != 0x12345678 or not (0x70 <= hsz <= fsz <= n) or bad_tbl) else cls(data, hdr)

    def string(self, idx: int, cap: int = 8192) -> str | None:
        if 0 <= idx < self.hdr[0] and idx not in self._sc:
            u = _uleb128(self.data, off, self.size) if (off := struct.unpack_from("<I", self.data, self.hdr[1] + idx * 4)[0]) < self.size else None
            self._sc[idx] = self.data[u[1] : nul].replace(b"\xc0\x80", b"\x00").decode("utf-8", errors="replace") if (u and (nul := self.data.find(0, u[1], min(self.size, u[1] + cap))) >= 0) else None
        return self._sc.get(idx)

    def type_desc(self, idx: int) -> str | None:
        return self.string(struct.unpack_from("<I", self.data, self.hdr[3] + idx * 4)[0], 512) if 0 <= idx < self.hdr[2] else None

    def proto_sig(self, idx: int) -> tuple[tuple[str, ...], str] | None:
        if 0 <= idx < self.hdr[4] and idx not in self._pc:
            _, r_idx, p_off = struct.unpack_from("<3I", self.data, self.hdr[5] + idx * 12)
            cnt = (struct.unpack_from("<I", self.data, p_off)[0] if p_off + 4 <= self.size else 99) if ((ret := self.type_desc(r_idx)) and p_off) else 0
            ps = [self.type_desc(struct.unpack_from("<H", self.data, p_off + 4 + i * 2)[0]) for i in range(cnt)] if (ret and cnt <= 16 and p_off + 4 + cnt * 2 <= self.size) else None
            self._pc[idx] = (tuple(p for p in ps if p is not None), ret) if (ret and ps is not None and all(p is not None for p in ps)) else None
        return self._pc.get(idx)

    def method_info(self, idx: int) -> tuple[str, str, tuple[str, ...], str] | None:
        if not (0 <= idx < self.hdr[8]):
            return None
        c_i, p_i, n_i = struct.unpack_from("<HHI", self.data, self.hdr[9] + idx * 8)
        cd, nm, sg = self.type_desc(c_i), self.string(n_i, 256), self.proto_sig(p_i)
        return (cd, nm, sg[0], sg[1]) if (cd and nm and sg) else None

    def read_code(self, off: int, max_u: int) -> tuple[int, tuple[int, ...]] | None:
        cnt = struct.unpack_from("<I", self.data, off + 12)[0] if (0x70 <= off and off + 16 <= self.size) else 0
        return (off + 16, struct.unpack_from(f"<{cnt}H", self.data, off + 16)) if (0 < cnt <= max_u and off + 16 + cnt * 2 <= self.size) else None

def _enc_val(v: _DexView, pos: int, max_s: int, steps: list[int], dl: float, depth: int = 0) -> tuple[Any, int] | None:
    steps[0] -= 1
    if steps[0] < 0 or pos >= v.size or ((steps[0] & 0xFF) == 0 and time.monotonic() >= dl):
        return None
    vt, va, pos = v.data[pos] & 0x1F, v.data[pos] >> 5, pos + 1
    if vt in (0x1E, 0x1F):
        return (None if vt == 0x1E else bool(va)), pos
    if vt in (0x00, 0x02, 0x04, 0x06):
        return (int.from_bytes(v.data[pos : pos + sz], "little", signed=True), pos + sz) if ((sz := 1 if vt == 0x00 else va + 1) <= 8 and pos + sz <= v.size) else None
    if vt in (0x03, 0x10, 0x11, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B):
        raw_i = int.from_bytes(v.data[pos : pos + va + 1], "little") if (va + 1 <= (4 if vt == 0x17 else 8) and pos + va + 1 <= v.size) else -1
        return ((v.string(raw_i, max_s) if vt == 0x17 else (raw_i if vt == 0x03 else None)), pos + va + 1) if raw_i >= 0 else None
    if vt == 0x1C and depth == 0 and (u := _uleb128(v.data, pos, v.size)) and u[0] <= max_s:
        cnt, pos, items = u[0], u[1], []
        for _ in range(cnt):
            if (sub := _enc_val(v, pos, max_s, steps, dl, 1)) is None:
                return None
            pos = sub[1] if items.append(sub[0]) is None else sub[1]
        return (bytes(x & 0xFF for x in items) if items and all(type(x) is int and -128 <= x <= 255 for x in items) else None), pos
    return None

def _class_data(v: _DexView, off: int, max_m: int, dl: float) -> tuple[list[int], list[tuple[int, int]], bool] | None:
    pos, counts = off, []
    for _ in range(4):
        if (u := _uleb128(v.data, pos, v.size)) is None or u[0] > 65536:
            return None
        counts.append(u[0])
        pos = u[1]
    sfields, methods, ticks, tick_cap = [], [], 0, min(16384, max(4096, max_m * 4))
    for grp, cnt in enumerate(counts):
        acc = 0
        for _ in range(cnt):
            ticks += 1
            if (grp >= 2 and len(methods) >= max_m) or ticks > tick_cap or ((ticks & 0xFF) == 0 and time.monotonic() >= dl):
                return sfields, methods, True
            if not (u1 := _uleb128(v.data, pos, v.size)) or not (u2 := _uleb128(v.data, u1[1], v.size)):
                return None
            acc, pos = acc + u1[0], u2[1]
            if grp == 0:
                sfields.append(acc)
            elif grp >= 2:
                if (u3 := _uleb128(v.data, pos, v.size)) is None:
                    return None
                pos = u3[1]
                if u3[0]:
                    methods.append((acc, u3[0]))
    return sfields, methods, False

def _step_w(words: tuple[int, ...], pc: int) -> int:
    w0 = words[pc]
    if w0 in (0x0100, 0x0200):
        return (words[pc + 1] * (2 if w0 == 0x0100 else 4) + (4 if w0 == 0x0100 else 2)) if pc + 1 < len(words) else 0
    return ((((words[pc + 2] | (words[pc + 3] << 16)) * words[pc + 1] + 1) // 2 + 4) if (pc + 3 < len(words) and words[pc + 1] in (1, 2, 4, 8) and (words[pc + 2] | (words[pc + 3] << 16)) <= 65536) else 0) if w0 == 0x0300 else _OP_W[w0 & 0xFF]

def _fill_payload(v: _DexView, ioff: int, words: tuple[int, ...], pc: int, cap: int) -> bytearray | list[int] | None:
    tgt = pc + _sx(words[pc + 1] | (words[pc + 2] << 16), 32)
    if tgt < 0 or tgt + 4 > len(words) or words[tgt] != 0x0300:
        return None
    ew, cnt, off = words[tgt + 1], words[tgt + 2] | (words[tgt + 3] << 16), ioff + (tgt + 4) * 2
    return (bytearray(v.data[off : off + cnt]) if ew == 1 else list(struct.unpack_from(f"<{cnt}H", v.data, off))) if (ew in (1, 2) and 0 < cnt <= cap and off + cnt * ew <= v.size) else None

def _inv_args(op: int, words: tuple[int, ...], pc: int) -> tuple[int, list[int]]:
    w0, mid, w2 = words[pc], words[pc + 1], words[pc + 2]
    return (mid, list(range(w2, w2 + ((w0 >> 8) & 0xFF)))) if op in _INV_RANGE else (mid, [w2 & 0xF, (w2 >> 4) & 0xF, (w2 >> 8) & 0xF, (w2 >> 12) & 0xF, (w0 >> 8) & 0xF][: (w0 >> 12) & 0xF])

def _cxor(data: bytes | bytearray, key: bytes, cap: int) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data)) if (0 < len(data) <= cap and 0 < len(key) <= cap) else b""

def _b64(text: str, cap: int) -> bytes | None:
    s = text.strip()
    for fn in ((base64.b64decode, base64.urlsafe_b64decode) if (s and len(s) <= cap * 2) else ()):
        try:
            if (raw := fn(s + ("=" * ((-len(s)) % 4)))) and len(raw) <= cap:
                return raw
        except (ValueError, binascii.Error) as exc:
            logger.debug("[dex-deobf] base64 candidate skipped: %s", type(exc).__name__)
    return None

def _filter_utf8(raw: bytes, cap: int) -> str | None:
    if not raw or len(raw) > cap or b"\x00" in raw:
        return None
    try:
        txt = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not (4 <= (n := len(txt)) <= cap) or any(ord(c) == 0xFFFD or (ord(c) < 0x20 and c not in "\t\r\n") or (0x7F <= ord(c) <= 0x9F) for c in txt):
        return None
    good = sum(1 for c in txt if 0x20 <= ord(c) <= 0x7E or 0x4E00 <= ord(c) <= 0x9FFF or 0x3400 <= ord(c) <= 0x4DBF or 0x3000 <= ord(c) <= 0x303F or 0xFF00 <= ord(c) <= 0xFFEF or c in "\t\r\n")
    ac = sum(1 for c in txt if (0x20 <= ord(c) <= 0x7E and c.isalnum()) or 0x4E00 <= ord(c) <= 0x9FFF or 0x3400 <= ord(c) <= 0x4DBF)
    ws = sum(1 for c in txt if c in "\t\r\n")
    return txt if (ac >= 2 and (good / n) >= 0.90 and ((not ws) or (len(txt.strip()) >= 4 and (any(c in "{}:=<>,[]" for c in txt) or sum(1 for ln in txt.splitlines() if ln.strip()) >= 2) and (ws / n) <= 0.25))) else None

def _key_bytes(val: Any, cap: int) -> bytes | None:
    kb = bytes(val) if isinstance(val, (bytes, bytearray)) and val else (val.encode("utf-8") if isinstance(val, str) and val else (bytes([val & 0xFF]) if type(val) is int else None))
    return kb if (kb and len(kb) <= cap) else None

def _classify_helper(v: _DexView, ioff: int, words: tuple[int, ...], params: tuple[str, ...], ret: str, cap: int) -> tuple[str, Any] | None:
    if ret not in ("Ljava/lang/String;", "[B"):
        return None
    aget, xor, store, b64, sget_fids, inline_ks, lit_ks, cmids, pc, n = False, False, False, False, [], [], [], [], 0, len(words)
    while pc < n and (step := _step_w(words, pc)) > 0 and pc + step <= n:
        op = words[pc] & 0xFF
        aget, xor, store = aget or op == 0x48, xor or op in _XOR_OPS, store or op in (0x4F, 0x8D)
        if op in (0xDF, 0xD7):
            lit_ks.append((_sx((words[pc + 1] >> 8) & 0xFF, 8) if op == 0xDF else _sx(words[pc + 1], 16)) & 0xFF)
        elif op == 0x62:
            sget_fids.append(words[pc + 1])
        elif op == 0x1A and (s := v.string(words[pc + 1], 256)):
            inline_ks.append(s.encode("utf-8"))
        elif op == 0x26 and isinstance(arr := _fill_payload(v, ioff, words, pc, cap), bytearray) and arr:
            inline_ks.append(bytes(arr))
        elif op in _INV_ALL:
            cmids.append(mid := _inv_args(op, words, pc)[0])
            b64 = b64 or bool((mi := v.method_info(mid)) and ("base64" in mi[0].lower() or mi[1] == "decode"))
        pc += step
    if aget and xor and store and params in (("[B", "[B"), ("[B",)):
        return ("xor_bb", None) if len(params) == 2 else (("xor_b_field", sget_fids[0]) if sget_fids else (("xor_b_key", inline_ks[0]) if inline_ks else (("xor_b_key", bytes([lit_ks[0]])) if lit_ks else None)))
    if b64 and params == ("Ljava/lang/String;", "Ljava/lang/String;"):
        return ("b64_xor_ss", None) if xor else ("b64_maybe_ss", tuple(cmids))
    return (("b64_xor_s_field", sget_fids[0]) if sget_fids else (("b64_xor_s_key", inline_ks[0]) if inline_ks else None)) if (b64 and xor and params == ("Ljava/lang/String;",)) else None

def _def_regs(words: tuple[int, ...], pc: int) -> tuple[int, ...]:
    w0, op = words[pc], words[pc] & 0xFF
    r = -1 if w0 in (0x0100, 0x0200, 0x0300) else (((w0 >> 8) & 0xF) if op in _D4 else (((w0 >> 8) & 0xFF) if op in _D8 else (words[pc + 1] if op in (0x03, 0x06, 0x09) else -1)))
    return () if r < 0 else ((r, r + 1) if op in _DW else (r,))

def _cfg_info(words: tuple[int, ...]) -> tuple[set[int], list[tuple[int, int]], dict[int, set[int]], set[int]]:
    fwd, loops, defs, pc, n = set(), [], {}, 0, len(words)
    while pc < n and (step := _step_w(words, pc)) > 0 and pc + step <= n:
        w0, op = words[pc], words[pc] & 0xFF
        if w0 not in (0x0100, 0x0200, 0x0300):
            defs[pc] = _def_regs(words, pc) or (((w0 >> 8) & 0xFF,) if op == 0x26 else ())
            off = _sx((w0 >> 8) & 0xFF, 8) if op == 0x28 else (_sx(words[pc + 1], 16) if (op == 0x29 or 0x32 <= op <= 0x3D) else (_sx(words[pc + 1] | (words[pc + 2] << 16), 32) if op == 0x2A else None))
            if off is not None and 0 <= (tgt := pc + off) < n:
                loops.append((tgt, pc)) if off < 0 else fwd.add(tgt)
            elif op in (0x2B, 0x2C) and 0 <= (po := pc + _sx(words[pc + 1] | (words[pc + 2] << 16), 32)) and po + 2 <= n:
                sz = words[po + 1]
                tb = po + 4 if (op == 0x2B and words[po] == 0x0100 and sz <= 4096 and po + 4 + sz * 2 <= n) else (po + 2 + sz * 2 if (op == 0x2C and words[po] == 0x0200 and sz <= 4096 and po + 2 + sz * 4 <= n) else -1)
                fwd.update(t for i in range(sz if tb >= 0 else 0) if 0 <= (t := pc + _sx(words[tb + i * 2] | (words[tb + i * 2 + 1] << 16), 32)) < n)
        pc += step
    hdr_w: dict[int, set[int]] = {}
    for tgt, hi in loops:
        if tgt not in fwd and tgt not in hdr_w:
            while (nhi := max((b2 for t2, b2 in loops if tgt <= t2 <= hi), default=hi)) > hi:
                hi = nhi
            hdr_w[tgt] = {r for q, dr in defs.items() if tgt <= q <= hi for r in dr}
    return fwd, loops, hdr_w, {br for _, br in loops}

def _taint(obj: Any, drop_now: bool, regs: dict[int, Any], xregs: set[int], tainted: dict[int, Any], xwritten: dict[int, Any]) -> None:
    if isinstance(obj, (bytearray, list)):
        tainted[id(obj)], _ = obj, xwritten.pop(id(obj), None)
        if drop_now:
            for rk in [k for k, rv in regs.items() if id(rv) == id(obj)]:
                regs.pop(rk, None)
                xregs.discard(rk)

def _scan_method(v: _DexView, ioff: int, words: tuple[int, ...], m_id: tuple[str, str, str, int], pctx: tuple[str, str, dict[str, Any]], sfields: dict[int, Any], helpers: dict[int, tuple[str, Any]], b: DeobfBudget, dl: float, seen: set[tuple[str, str, int, str, int]], out: list[DexStringRecord], *, clinit: bool = False, inline: bool = True) -> None:
    cls_desc, m_name, proto_str, mid_self, dex_name, mkey, prov_base = *m_id, *pctx
    fwd, loops, hdr_w, loop_ends = _cfg_info(words)
    regs, xregs, tainted, xwritten, confirmed, pending, pc, n, cap, ticks = {}, set(), {}, {}, [], None, 0, len(words), b.max_string_bytes, 0

    def _put(r: int, val: Any, is_x: bool = False) -> None:
        regs.pop(r, None) if val is None else regs.__setitem__(r, val)
        xregs.add(r) if (val is not None and is_x) else xregs.discard(r)

    def _emit(raw: bytes, kind: str, coff: int) -> None:
        if b.recovered_count >= b.max_recovered:
            b.budget_exhausted = True
        elif (dec := _filter_utf8(raw, cap)) is not None and (k := (dec, mkey, mid_self, proto_str, coff)) not in seen:
            seen.add(k)
            out.append(DexStringRecord(dec, {**prov_base, "kind": "dex_static_deobf", "extractor": "dex-string-deobf-v1", "deobf_kind": kind, "dex_name": dex_name}, {"class_descriptor": cls_desc, "method_name": m_name, "method_proto": proto_str, "method_idx": mid_self, "code_offset": coff, "offset_unit": "dex-code-units"}))
            b.recovered_count += 1

    while pc < n and (step := _step_w(words, pc)) > 0 and pc + step <= n:
        ticks += 1
        if (ticks & 0x3F) == 0 and time.monotonic() >= dl:
            b.budget_exhausted = True
            break
        if pc in fwd:
            regs, xregs, pending = {}, set(), None
        elif (kill := hdr_w.get(pc)) is not None:
            regs, pending = {k: rv for k, rv in regs.items() if k not in kill}, None
            xregs.difference_update(kill)
        w0, nxt = words[pc], None
        op = -1 if w0 in (0x0100, 0x0200, 0x0300) else (w0 & 0xFF)
        if op in (0x01, 0x07, 0x02, 0x08, 0x03, 0x09):
            _put(words[pc + 1] if op in (0x03, 0x09) else ((w0 >> 8) & (0xF if op in (0x01, 0x07) else 0xFF)), regs.get(src := ((w0 >> 12) & 0xF) if op in (0x01, 0x07) else (words[pc + 1] if op in (0x02, 0x08) else words[pc + 2])), src in xregs)
        elif op in (0x0C, 0x1A, 0x1B, 0x62):
            _put((w0 >> 8) & 0xFF, pending if op == 0x0C else (v.string(words[pc + 1] if op == 0x1A else (words[pc + 1] | (words[pc + 2] << 16)), cap * 2) if op != 0x62 else (bytearray(sv) if isinstance(sv := sfields.get(words[pc + 1]), bytes) else sv)))
        elif op in (0x12, 0x13, 0x14, 0x15):
            _put((w0 >> 8) & (0xF if op == 0x12 else 0xFF), _sx((w0 >> 12) & 0xF, 4) if op == 0x12 else (_sx(words[pc + 1], 16) if op == 0x13 else _sx((words[pc + 1] << 16) if op == 0x15 else (words[pc + 1] | (words[pc + 2] << 16)), 32)))
        elif op == 0x23:
            _put((w0 >> 8) & 0xF, (bytearray(ln) if td == "[B" else [0] * ln) if (type(ln := regs.get((w0 >> 12) & 0xF)) is int and 0 < ln <= cap and (td := v.type_desc(words[pc + 1])) in ("[B", "[C", "[S")) else None)
        elif op == 0x26:
            r = (w0 >> 8) & 0xFF
            _put(r, arr) if (arr := _fill_payload(v, ioff, words, pc, cap)) is not None else (_taint(regs.get(r), True, regs, xregs, tainted, xwritten), _put(r, None))
        elif op in (0x48, 0x49, 0x4A):
            _put((w0 >> 8) & 0xFF, ((_sx(arr[idx] & 0xFF, 8) if op == 0x48 else (arr[idx] & 0xFFFF if op == 0x49 else _sx(arr[idx] & 0xFFFF, 16))) if 0 <= idx < len(arr) else None) if (isinstance(arr := regs.get(words[pc + 1] & 0xFF), (bytearray, list)) and type(idx := regs.get((words[pc + 1] >> 8) & 0xFF)) is int) else (("elem", arr, 1 if isinstance(arr, bytearray) else 2) if isinstance(arr, (bytearray, list)) else None))
        elif op in (0x4F, 0x50, 0x51):
            vr, in_loop, arr, idx = (w0 >> 8) & 0xFF, any(t <= pc <= br for t, br in loops), regs.get(words[pc + 1] & 0xFF), regs.get((words[pc + 1] >> 8) & 0xFF)
            if isinstance(val := regs.get(vr), tuple) and len(val) == 2 and val[0] == "xor" and isinstance(arr, (bytearray, list)):
                sa, ks, wd, xpc = val[1]
                if type(idx) is not int and (arr is sa or (type(arr) is type(sa) and len(arr) == len(sa))) and any(t <= xpc <= pc <= br for t, br in loops) and len(confirmed) < 64:
                    confirmed.append((bytes(sa) if isinstance(sa, bytearray) else tuple(sa), ks, wd, xpc))
                _taint(arr, not in_loop, regs, xregs, tainted, xwritten)
            elif type(val) is int and type(idx) is int and isinstance(arr, (bytearray, list)) and 0 <= idx < len(arr):
                arr[idx] = val & (0xFF if isinstance(arr, bytearray) else 0xFFFF)
                ws = xwritten.setdefault(id(arr), (arr, set()))[1] if vr in xregs else None
                if ws is not None and ws.add(idx) is None and len(ws) == len(arr) and len(confirmed) < 64:
                    confirmed.append((bytes(arr) if isinstance(arr, bytearray) else tuple(arr), 0, 1 if isinstance(arr, bytearray) else 2, pc))
                    xwritten.pop(id(arr), None)
                elif ws is None and id(arr) in xwritten:
                    xwritten[id(arr)][1].discard(idx)
            else:
                _taint(arr, not in_loop, regs, xregs, tainted, xwritten)
        elif clinit and op in (0x67, 0x69, 0x6A):
            sfields.__setitem__(words[pc + 1], bytes(val) if isinstance(val, bytearray) else val) if ((op == 0x69 and isinstance(val := regs.get((w0 >> 8) & 0xFF), (bytearray, bytes, str)) and val) or (op in (0x67, 0x6A) and type(val := regs.get((w0 >> 8) & 0xFF)) is int)) else sfields.pop(words[pc + 1], None)
        elif op in (0x8D, 0x8E, 0x8F):
            _put((w0 >> 8) & 0xF, val if (isinstance(val := regs.get(src := (w0 >> 12) & 0xF), tuple) and val and val[0] == "xor") else (val & (0xFF if op == 0x8D else 0xFFFF) if type(val) is int else None), src in xregs and type(val) is int)
        elif op in _XOR_OPS:
            dst = (w0 >> 8) & (0xF if op in (0xB7, 0xD7) else 0xFF)
            lv = regs.get(dst if op == 0xB7 else (((w0 >> 12) & 0xF) if op == 0xD7 else (words[pc + 1] & 0xFF)))
            rv = regs.get(((w0 >> 12) & 0xF) if op == 0xB7 else ((words[pc + 1] >> 8) & 0xFF)) if op in (0x97, 0xB7) else (_sx(words[pc + 1], 16) if op == 0xD7 else _sx((words[pc + 1] >> 8) & 0xFF, 8))
            el, er = (lv[1:] if (isinstance(lv, tuple) and len(lv) == 3 and lv[0] == "elem") else None), (rv[1:] if (isinstance(rv, tuple) and len(rv) == 3 and rv[0] == "elem") else None)
            _put(dst, ("xor", (el[0], rv, el[1], pc)) if (el and type(rv) is int) else (("xor", (er[0], lv, er[1], pc)) if (er and type(lv) is int) else (("xor", (el[0], bytes(er[0]), 1, pc) if len(el[0]) >= len(er[0]) else (er[0], bytes(el[0]), 1, pc)) if (el and er and el[1] == er[1] == 1 and isinstance(el[0], bytearray) and isinstance(er[0], bytearray)) else ((lv ^ rv) if (type(lv) is int and type(rv) is int) else None))), type(lv) is int and type(rv) is int)
        elif op in _INV_ALL:
            mid, aregs = _inv_args(op, words, pc)
            cregs, h = (aregs if op in _INV_STATIC else aregs[1:]), (helpers.get(mid) if not clinit else None)
            if h is not None and cregs:
                hk, hkey, arg0 = h[0], h[1], regs.get(cregs[0])
                kb = hkey if isinstance(hkey, bytes) else (_key_bytes(regs.get(cregs[1]), cap) if len(cregs) >= 2 else None)
                if hk in ("xor_bb", "xor_b_key") and kb and isinstance(arg0, (bytes, bytearray)) and (x := _cxor(arg0, kb, cap)):
                    _emit(x, "stringfog_xor" if hk == "xor_bb" else "static_key_xor", pc)
                    nxt = bytearray(x)
                elif hk in ("b64_xor_ss", "b64_xor_s_key") and kb and isinstance(arg0, str) and (raw := _b64(arg0, cap)):
                    _emit(_cxor(raw, kb, cap), "base64_xor" if hk == "b64_xor_ss" else "base64_static_key_xor", pc)
            elif (mi := v.method_info(mid)) is not None:
                nxt = bytearray(rb) if (mi[0] == "Ljava/lang/String;" and mi[1] == "getBytes" and aregs and isinstance(sv := regs.get(aregs[0]), str) and len(rb := sv.encode("utf-8")) <= cap) else (bytearray(rw) if (("base64" in mi[0].lower() or mi[1] == "decode") and cregs and isinstance(sv := regs.get(cregs[0]), str) and (rw := _b64(sv, cap))) else None)
        elif op >= 0:
            dead = set(_def_regs(words, pc))
            regs = {k: rv for k, rv in regs.items() if k not in dead} if dead else regs
            xregs.difference_update(dead)
            if 0x4B <= op <= 0x4E:
                _taint(regs.get(words[pc + 1] & 0xFF), not any(t <= pc <= br for t, br in loops), regs, xregs, tainted, xwritten)
        if op in _TERM:
            regs, xregs, nxt = {}, set(), None
        elif pc in loop_ends:
            dead = {k for k, rv in regs.items() if id(rv) in tainted} | {r for t, br in loops if br == pc for r in hdr_w.get(t, ())}
            regs = {k: rv for k, rv in regs.items() if k not in dead}
            xregs.difference_update(dead)
        pending, pc = nxt, pc + step

    for data_arr, key_spec, width, coff in (confirmed if (inline and not clinit) else ()):
        if time.monotonic() >= dl:
            b.budget_exhausted = True
            break
        if raw := (_cxor(data_arr, key_spec if isinstance(key_spec, bytes) else bytes([key_spec & 0xFF]), cap) if (width == 1 and isinstance(data_arr, (bytes, bytearray))) else ("".join(chr((c ^ key_spec) & 0xFFFF) for c in data_arr).encode("utf-8") if (width == 2 and isinstance(data_arr, (list, tuple)) and len(data_arr) <= cap and type(key_spec) is int and not any(0xD800 <= ((c ^ key_spec) & 0xFFFF) <= 0xDFFF for c in data_arr)) else b"")):
            _emit(raw, "inline_xor", coff)


def deobfuscate_dex_bytes(dex_bytes: bytes, *, dex_name: str = "classes.dex", budget: DeobfBudget | None = None, base_provenance: Mapping[str, Any] | None = None) -> tuple[tuple[DexStringRecord, ...], dict[str, Any]]:
    """Statically recover obfuscated strings from raw DEX bytes within hard cumulative budgets."""
    t0, b = time.monotonic(), (budget if budget is not None else DeobfBudget())
    dl = b.call_deadline(t0)
    if b.recovered_count >= b.max_recovered or b.methods_scanned >= b.max_methods or t0 >= dl:
        b.budget_exhausted = True
        return (), {"recovered_count": 0, "elapsed_ms": 0.0, "budget_exhausted": True}
    prov_base = {k: val for k, val in base_provenance.items() if isinstance(k, str)} if base_provenance is not None else {}
    pctx = (dex_name, "\0".join((str(prov_base.get("member_sha256") or prov_base.get("entry_sha256") or ""), str(prov_base.get("source_kind") or ""), str(prov_base.get("member_path") or prov_base.get("member_name") or dex_name), str(prov_base.get("split_id") or prov_base.get("container") or ""))), prov_base)
    records: list[DexStringRecord] = []
    try:
        if (v := _DexView.open(dex_bytes)) is not None:
            sfields, helpers, targets, seen = {}, {}, [], set()
            for ci in range(v.hdr[10]):
                if b.methods_scanned >= b.max_methods or time.monotonic() >= dl:
                    b.budget_exhausted = True
                    break
                c_idx, _, _, _, _, _, cd_off, sv_off = struct.unpack_from("<8I", v.data, v.hdr[11] + ci * 32)
                if not cd_off or cd_off >= v.size or (cdesc := v.type_desc(c_idx)) is None or (parsed := _class_data(v, cd_off, b.max_methods - b.methods_scanned, dl)) is None:
                    continue
                sf_ids, methods, hit_cap = parsed
                b.budget_exhausted = b.budget_exhausted or hit_cap
                if sv_off and sv_off < v.size and sf_ids and (u := _uleb128(v.data, sv_off, v.size)):
                    cnt, pos, enc_steps = u[0], u[1], [8192]
                    for i in range(min(cnt, len(sf_ids), 1024)):
                        if (dec := _enc_val(v, pos, b.max_string_bytes, enc_steps, dl)) is None:
                            break
                        pos = dec[1]
                        if isinstance(dec[0], (bytes, str, int)) and not isinstance(dec[0], bool):
                            sfields[sf_ids[i]] = dec[0]
                for mid, coff in methods:
                    if b.methods_scanned >= b.max_methods or time.monotonic() >= dl:
                        b.budget_exhausted = True
                        break
                    b.methods_scanned += 1
                    if (code := v.read_code(coff, b.max_code_units)) is None or (mi := v.method_info(mid)) is None:
                        continue
                    ioff, words, proto = code[0], code[1], f"({''.join(mi[2])}){mi[3]}"
                    if mi[1] == "<clinit>":
                        _scan_method(v, ioff, words, (cdesc, mi[1], proto, mid), pctx, sfields, helpers, b, dl, seen, records, clinit=True, inline=False)
                    if (h := _classify_helper(v, ioff, words, mi[2], mi[3], b.max_string_bytes)) is not None:
                        helpers[mid] = h
                    targets.append((cdesc, mid, mi[1], proto, ioff, words))
            xor_bb, resolved = {m for m, (k, _) in helpers.items() if k == "xor_bb"}, {}
            for mid, (hk, harg) in helpers.items():
                val_h = ("xor_b_key" if hk == "xor_b_field" else "b64_xor_s_key", kb) if (hk in ("xor_b_field", "b64_xor_s_field") and type(harg) is int and (kb := _key_bytes(sfields.get(harg), b.max_string_bytes))) else (("b64_xor_ss", None) if (hk == "b64_maybe_ss" and isinstance(harg, tuple) and any(cm in xor_bb for cm in harg)) else ((hk, harg) if hk not in ("xor_b_field", "b64_xor_s_field", "b64_maybe_ss") else None))
                if val_h is not None:
                    resolved[mid] = val_h
            for cdesc, mid, m_name, proto, ioff, words in targets:
                if b.recovered_count >= b.max_recovered or time.monotonic() >= dl:
                    b.budget_exhausted = True
                    break
                _scan_method(v, ioff, words, (cdesc, m_name, proto, mid), pctx, sfields, resolved, b, dl, seen, records, clinit=False, inline=(mid not in resolved))
    finally:
        now = time.monotonic()
        b.budget_exhausted = b.budget_exhausted or now >= dl
        b.spent_sec += max(0.0, now - t0)
    return tuple(records), {"recovered_count": len(records), "elapsed_ms": round(max(0.0, now - t0) * 1000.0, 2), "budget_exhausted": bool(b.budget_exhausted)}

__all__ = ["DeobfBudget", "deobfuscate_dex_bytes"]

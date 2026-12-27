"""Bounded pure-stdlib static DEX string deobfuscation (StringFog / XOR / Base64+XOR)."""

from __future__ import annotations

import base64
import binascii
import logging
import struct
import time
from bisect import bisect_left, bisect_right
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from fxapk.core.observations import DexStringRecord

logger = logging.getLogger(__name__)
_DEX_VERS, _XOR_OPS, _REM_OPS = frozenset({b"035", b"036", b"037", b"038", b"039", b"040", b"041"}), frozenset({0x97, 0xB7, 0xD7, 0xDF}), frozenset({0x94, 0xB4, 0xD4, 0xDC})
_INV_STATIC, _INV_RANGE = frozenset({0x71, 0x77}), frozenset({0x25, 0x74, 0x75, 0x76, 0x77, 0x78, 0xFB, 0xFD})
_INV_ALL, _ESC_INV, _TERM = frozenset({0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78}), frozenset({0x24, 0x25, 0xFA, 0xFB, 0xFC, 0xFD}), frozenset({0x0E, 0x0F, 0x10, 0x11, 0x27, 0x28, 0x29, 0x2A})
_W2 = frozenset({0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1A, 0x1C, 0x1F, 0x20, 0x22, 0x23, 0x29, *range(0x2D, 0x3E), *range(0x44, 0x6E), *range(0x90, 0xB0), *range(0xD0, 0xE3), 0xFE, 0xFF})
_W3 = frozenset({0x03, 0x06, 0x09, 0x14, 0x17, 0x1B, 0x24, 0x25, 0x26, 0x2A, 0x2B, 0x2C, *range(0x6E, 0x73), *range(0x74, 0x79), 0xFC, 0xFD})
_OP_W = tuple(5 if i == 0x18 else 4 if i in (0xFA, 0xFB) else 3 if i in _W3 else 2 if i in _W2 else 1 for i in range(256))
_D4 = frozenset({0x01, 0x04, 0x07, 0x12, 0x20, 0x21, 0x23, *range(0x52, 0x59), *range(0x7B, 0x90), *range(0xB0, 0xD8)})
_D8 = frozenset({0x02, 0x05, 0x08, *range(0x0A, 0x0E), *range(0x13, 0x1D), 0x22, *range(0x2D, 0x32), *range(0x44, 0x4B), *range(0x60, 0x67), *range(0x90, 0xB0), *range(0xD8, 0xE3), 0xFE, 0xFF})
_DW = frozenset({0x04, 0x05, 0x06, 0x0B, *range(0x16, 0x1A), 0x45, 0x53, 0x61, 0x7D, 0x7E, 0x80, 0x81, 0x83, 0x86, 0x88, 0x89, 0x8B, *range(0x9B, 0xA6), *range(0xAB, 0xB0), *range(0xBB, 0xC6), *range(0xCB, 0xD0)})
_PAY = frozenset({0x0100, 0x0200, 0x0300})
_APUT_OPS = frozenset({0x4F, 0x50, 0x51})
_MAX_INLINE_CONFIRMED = 64

@dataclass
class DeobfBudget:
    """Shared cumulative wall-clock and resource budget across all DEX files of an APK.

    ``gaps`` counts everything the pass could not fully process, as ``{scope: {reason: count}}`` with
    scope in ``dex`` / ``classes`` / ``methods`` / ``budget``; any entry also sets ``budget_exhausted``.
    ``methods_attempted`` counts every method taken from class data and is what ``max_methods`` bounds.
    """
    max_wall_sec: float = 10.0
    max_methods: int = 65536
    max_code_units: int = 65536
    max_recovered: int = 16384
    max_string_bytes: int = 4096
    max_tracked_elems: int = 1 << 20
    deadline: float | None = None
    spent_sec: float = 0.0
    methods_attempted: int = 0
    recovered_count: int = 0
    budget_exhausted: bool = False
    gaps: dict[str, dict[str, int]] = field(default_factory=dict[str, dict[str, int]])
    largest_skipped_code_units: int = 0

    def call_deadline(self, t0: float) -> float:
        return min(dl := t0 + max(0.0, float(self.max_wall_sec) - self.spent_sec), self.deadline if self.deadline is not None else dl)

    def note_gap(self, scope: str, reason: str, count: int = 1) -> None:
        if count > 0:
            bucket = self.gaps.setdefault(scope, {})
            bucket[reason] = bucket.get(reason, 0) + count
            self.budget_exhausted = True

#: Per-call method outcome counters; ``attempted == completed + skipped + interrupted + truncated + not_reached``.
METHOD_COUNT_KEYS = ("methods_attempted", "methods_completed", "methods_skipped", "methods_interrupted", "methods_truncated", "methods_not_reached")

class _DeadlineHit(Exception):
    """The wall-clock deadline expired while one method was being analysed."""

def _now() -> float:
    return time.monotonic()

def _over(b: DeobfBudget, dl: float, hit: bool = False) -> bool:
    if hit or _now() >= dl:
        b.budget_exhausted = True
        return True
    return False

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
        if (n := len(data)) < 112 or data[:4] != b"dex\n" or data[7] != 0 or data[4:7] not in _DEX_VERS:
            return None
        fsz, hsz, endian, hdr = *struct.unpack_from("<3I", data, 32), struct.unpack_from("<12I", data, 56)
        return None if (endian != 0x12345678 or not (0x70 <= hsz <= fsz <= n) or any(hdr[i * 2] and (hdr[i * 2 + 1] < hsz or hdr[i * 2 + 1] > fsz or hdr[i * 2] > (fsz - hdr[i * 2 + 1]) // st) for i, st in enumerate((4, 4, 12, 8, 8, 32)))) else cls(data, hdr)

    def string(self, idx: int, cap: int = 8192) -> str | None:
        if 0 <= idx < self.hdr[0] and idx not in self._sc:
            self._sc[idx] = self.data[u[1] : nul].replace(b"\xc0\x80", b"\x00").decode("utf-8", errors="replace") if ((off := struct.unpack_from("<I", self.data, self.hdr[1] + idx * 4)[0]) < self.size and (u := _uleb128(self.data, off, self.size)) and (nul := self.data.find(0, u[1], min(self.size, u[1] + cap))) >= 0) else None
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
        c_i, p_i, n_i = struct.unpack_from("<HHI", self.data, self.hdr[9] + idx * 8) if 0 <= idx < self.hdr[8] else (-1, -1, -1)
        return (cd, nm, sg[0], sg[1]) if (c_i >= 0 and (cd := self.type_desc(c_i)) and (nm := self.string(n_i, 256)) and (sg := self.proto_sig(p_i))) else None

    def code_units(self, off: int) -> int | None:
        return cnt if (0x70 <= off and off + 16 <= self.size and 0 < (cnt := struct.unpack_from("<I", self.data, off + 12)[0]) and off + 16 + cnt * 2 <= self.size) else None

    def read_code(self, off: int, max_u: int) -> tuple[int, tuple[int, ...]] | None:
        return (off + 16, struct.unpack_from(f"<{cnt}H", self.data, off + 16)) if (0x70 <= off and off + 16 <= self.size and 0 < (cnt := struct.unpack_from("<I", self.data, off + 12)[0]) <= max_u and off + 16 + cnt * 2 <= self.size) else None

def _enc_val(v: _DexView, pos: int, max_s: int, steps: list[int], dl: float, depth: int = 0) -> tuple[Any, int] | None:
    steps[0] -= 1
    if steps[0] < 0 or pos >= v.size or ((steps[0] & 0xFF) == 0 and _now() >= dl):
        return None
    vt, va, pos = v.data[pos] & 0x1F, v.data[pos] >> 5, pos + 1
    if vt in (0x1E, 0x1F, 0x00, 0x02, 0x04, 0x06):
        return ((None if vt == 0x1E else bool(va)), pos) if vt >= 0x1E else ((int.from_bytes(v.data[pos : pos + sz], "little", signed=True), pos + sz) if ((sz := 1 if vt == 0x00 else va + 1) <= 8 and pos + sz <= v.size) else None)
    if vt != 0x1C or depth != 0:
        return ((v.string(ri, max_s) if vt == 0x17 else (ri if vt == 0x03 else None)), pos + va + 1) if (vt in (0x03, 0x10, 0x11, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B) and va + 1 <= (4 if vt == 0x17 else 8) and pos + va + 1 <= v.size and (ri := int.from_bytes(v.data[pos : pos + va + 1], "little")) >= 0) else None
    if not ((u := _uleb128(v.data, pos, v.size)) and u[0] <= max_s):
        return None
    cnt, pos, items = u[0], u[1], []
    for _ in range(cnt):
        if (sub := _enc_val(v, pos, max_s, steps, dl, 1)) is None:
            return None
        pos = sub[1] if items.append(sub[0]) is None else sub[1]
    return (bytes(x & 0xFF for x in items) if items and all(type(x) is int and -128 <= x <= 255 for x in items) else None), pos

def _class_data(v: _DexView, off: int, max_m: int, dl: float) -> tuple[list[int], list[tuple[int, int]], str] | None:
    pos, counts = off, []
    for _ in range(4):
        if (u := _uleb128(v.data, pos, v.size)) is None or u[0] > 65536:
            return None
        pos = u[1] if counts.append(u[0]) is None else u[1]
    sfields, methods, ticks, tick_cap = [], [], 0, min(16384, max(4096, max_m * 4))
    for grp, cnt in enumerate(counts):
        acc = 0
        for _ in range(cnt):
            if grp >= 2 and len(methods) >= max_m:
                return sfields, methods, "method_cap"
            if (ticks := ticks + 1) > tick_cap:
                return sfields, methods, "class_data_limit"
            if (ticks & 0xFF) == 0 and _now() >= dl:
                return sfields, methods, "wall_clock"
            if not (u1 := _uleb128(v.data, pos, v.size)) or not (u2 := _uleb128(v.data, u1[1], v.size)):
                return None
            acc, pos = acc + u1[0], u2[1]
            if grp == 0:
                sfields.append(acc)
            elif grp >= 2 and (u3 := _uleb128(v.data, pos, v.size)) is None:
                return None
            elif grp >= 2:
                pos = u3[1] if (not u3[0] or methods.append((acc, u3[0])) is None) else u3[1]
    return sfields, methods, ""

def _step_w(words: tuple[int, ...], pc: int) -> int:
    w0 = words[pc]
    return ((words[pc + 1] * (2 if w0 == 0x0100 else 4) + (4 if w0 == 0x0100 else 2)) if pc + 1 < len(words) else 0) if w0 in (0x0100, 0x0200) else (((((words[pc + 2] | (words[pc + 3] << 16)) * words[pc + 1] + 1) // 2 + 4) if (pc + 3 < len(words) and words[pc + 1] in (1, 2, 4, 8) and (words[pc + 2] | (words[pc + 3] << 16)) <= 65536) else 0) if w0 == 0x0300 else _OP_W[w0 & 0xFF])

def _fill_payload(v: _DexView, ioff: int, words: tuple[int, ...], pc: int, cap: int) -> bytearray | list[int] | None:
    if (tgt := pc + _sx(words[pc + 1] | (words[pc + 2] << 16), 32)) < 0 or tgt + 4 > len(words) or words[tgt] != 0x0300:
        return None
    ew, cnt, off = words[tgt + 1], words[tgt + 2] | (words[tgt + 3] << 16), ioff + (tgt + 4) * 2
    return (bytearray(v.data[off : off + cnt]) if ew == 1 else list(struct.unpack_from(f"<{cnt}H", v.data, off))) if (ew in (1, 2) and 0 < cnt <= cap and off + cnt * ew <= v.size) else None

def _inv_args(op: int, words: tuple[int, ...], pc: int) -> tuple[int, list[int]]:
    w0, mid, w2 = words[pc], words[pc + 1], words[pc + 2]
    return (mid, list(range(w2, w2 + ((w0 >> 8) & 0xFF)))) if op in _INV_RANGE else (mid, [w2 & 0xF, (w2 >> 4) & 0xF, (w2 >> 8) & 0xF, (w2 >> 12) & 0xF, (w0 >> 8) & 0xF][: (w0 >> 12) & 0xF])

def _cxor(data: bytes | bytearray, key: bytes, cap: int) -> bytes:
    if not (0 < (n := len(data)) <= cap and 0 < len(key) <= cap):
        return b""
    return (int.from_bytes(data, "big") ^ int.from_bytes((key * (n // len(key) + 1))[:n], "big")).to_bytes(n, "big")

def _b64(text: str, cap: int) -> bytes | None:
    for fn in ((base64.b64decode, base64.urlsafe_b64decode) if ((s := text.strip()) and len(s) <= cap * 2) else ()):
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
    good, ac, ws = sum(1 for c in txt if 0x20 <= ord(c) <= 0x7E or 0x4E00 <= ord(c) <= 0x9FFF or 0x3400 <= ord(c) <= 0x4DBF or 0x3000 <= ord(c) <= 0x303F or 0xFF00 <= ord(c) <= 0xFFEF or c in "\t\r\n"), sum(1 for c in txt if (0x20 <= ord(c) <= 0x7E and c.isalnum()) or 0x4E00 <= ord(c) <= 0x9FFF or 0x3400 <= ord(c) <= 0x4DBF), sum(1 for c in txt if c in "\t\r\n")
    return txt if (ac >= 2 and (good / n) >= 0.90 and ((not ws) or (len(txt.strip()) >= 4 and (any(c in "{}:=<>,[]" for c in txt) or sum(1 for ln in txt.splitlines() if ln.strip()) >= 2) and (ws / n) <= 0.25))) else None

def _key_bytes(val: Any, cap: int) -> bytes | None:
    return kb if ((kb := bytes(val) if isinstance(val, (bytes, bytearray)) and val else (val.encode("utf-8") if isinstance(val, str) and val else (bytes([val & 0xFF]) if type(val) is int else None))) and len(kb) <= cap) else None

def _is_pure_stdlib_call(mi: tuple[str, str, tuple[str, ...], str] | None, *, allow_str_init: bool = False) -> bool:
    if mi is None:
        return False
    if mi[0] == "Ljava/lang/Object;" and mi[1] == "<init>" and not mi[2]:
        return True
    if allow_str_init and mi[0] == "Ljava/lang/String;" and mi[1] == "<init>":
        return True
    if mi[0] == "Ljava/lang/String;" and mi[1] == "getBytes" and len(mi[2]) <= 1:
        return True
    return mi[0] in _PURE_B64 and mi[1] == "decode" and mi[3] == "[B"

_HELPER_PARAMS = frozenset({("[B", "[B"), ("[B",), ("Ljava/lang/String;", "Ljava/lang/String;"), ("Ljava/lang/String;",)})

def _classify_helper(v: _DexView, ioff: int, words: tuple[int, ...], params: tuple[str, ...], ret: str, cap: int, regs_sz: int, ins_sz: int, *, dl: float = float("inf")) -> tuple[str, Any, tuple[int, ...] | None, bool] | None:
    if ret not in ("Ljava/lang/String;", "[B") or params not in _HELPER_PARAMS:
        return None
    aget, xor, store, b64, side_eff = False, False, False, False, False
    sf, ik, lk, cm, impure_cm, pc, n, ticks = [], [], [], [], [], 0, len(words), 0
    writes_of: dict[int, int] = {}
    new_arr_regs: set[int] = set()
    mv_any: list[tuple[int, int]] = []
    mv_obj: list[tuple[int, int]] = []
    mut_targets: list[int] = []
    esc_regs: set[int] = set()
    while pc < n and (step := _step_w(words, pc)) > 0 and pc + step <= n:
        if ((ticks := ticks + 1) & 0xFF) == 0 and _now() >= dl:
            raise _DeadlineHit
        if (w0 := words[pc]) not in _PAY:
            op = w0 & 0xFF
            for dr in _def_regs(words, pc):
                writes_of[dr] = writes_of.get(dr, 0) + 1
            aget, xor, store = aget or op == 0x48, xor or op in _XOR_OPS, store or op in (0x4F, 0x8D)
            if op in (0x46, 0x54, 0x62) or 0x59 <= op <= 0x5F or 0x67 <= op <= 0x6D or op in _ESC_INV:
                side_eff = True
            if op in (0x01, 0x02, 0x03, 0x07, 0x08, 0x09):
                src = ((w0 >> 12) & 0xF) if op in (0x01, 0x07) else (words[pc + 1] if op in (0x02, 0x08) else words[pc + 2])
                dst = words[pc + 1] if op in (0x03, 0x09) else ((w0 >> 8) & (0xF if op in (0x01, 0x07) else 0xFF))
                mv_any.append((src, dst))
                if op in (0x07, 0x08, 0x09):
                    mv_obj.append((src, dst))
            elif op == 0x23:
                new_arr_regs.add((w0 >> 8) & 0xF)
            elif op == 0x26:
                mut_targets.append((w0 >> 8) & 0xFF)
            elif 0x4B <= op <= 0x51:
                mut_targets.append(words[pc + 1] & 0xFF)
                if op == 0x4D:
                    esc_regs.add((w0 >> 8) & 0xFF)
            if op in (0xDF, 0xD7, 0x62):
                sf.append(words[pc + 1]) if op == 0x62 else lk.append((_sx((words[pc + 1] >> 8) & 0xFF, 8) if op == 0xDF else _sx(words[pc + 1], 16)) & 0xFF)
            elif (op == 0x1A and (ks := v.string(words[pc + 1], 256)) and (kb := ks.encode("utf-8"))) or (op == 0x26 and isinstance(ka := _fill_payload(v, ioff, words, pc, cap), bytearray) and ka and (kb := bytes(ka))):
                ik.append(kb)
            elif op in _INV_ALL:
                mid, aregs = _inv_args(op, words, pc)
                cm.append(mid)
                esc_regs.update(aregs)
                mi = v.method_info(mid)
                if mi and ("base64" in mi[0].lower() or mi[1] == "decode"):
                    b64 = True
                if not _is_pure_stdlib_call(mi, allow_str_init=True):
                    impure_cm.append(mid)
        pc += step
    if pc != n:
        side_eff = True
    deps = None if side_eff else tuple(impure_cm)
    key_mutated, key_ro = False, True
    if params == ("[B", "[B"):
        if regs_sz >= ins_sz >= 2:
            p0, p1 = regs_sz - 2, regs_sz - 1
            adj: dict[int, set[int]] = {}
            for src, dst in mv_any:
                adj.setdefault(src, set()).add(dst)
            p1_may, stack = {p1}, [p1]
            while stack:
                for nxt_r in adj.get(stack.pop(), ()):
                    if nxt_r not in p1_may:
                        p1_may.add(nxt_r)
                        stack.append(nxt_r)
            key_mutated = any(t in p1_may for t in mut_targets)
            safe_dst = {r for r in new_arr_regs if writes_of.get(r, 0) == 1}
            if writes_of.get(p0, 0) == 0:
                safe_dst.add(p0)
            obj_adj: dict[int, set[int]] = {}
            for src, dst in mv_obj:
                obj_adj.setdefault(src, set()).add(dst)
            safe_stack = list(safe_dst)
            while safe_stack:
                for nxt_r in obj_adj.get(safe_stack.pop(), ()):
                    if nxt_r not in safe_dst and nxt_r != p1 and writes_of.get(nxt_r, 0) == 1:
                        safe_dst.add(nxt_r)
                        safe_stack.append(nxt_r)
            key_ro = (not side_eff) and (not impure_cm) and (not key_mutated) and all(t in safe_dst for t in mut_targets) and not (p1_may & esc_regs)
        else:
            key_ro = False
    if aget and xor and store and params in (("[B", "[B"), ("[B",)):
        res: tuple[str, Any] | None = (None if key_mutated else ("xor_bb", None)) if len(params) == 2 else (("xor_b_field", sf[0]) if sf else (("xor_b_key", ik[0]) if ik else (("xor_b_key", bytes([lk[0]])) if lk else None)))
    elif b64 and params == ("Ljava/lang/String;", "Ljava/lang/String;"):
        res = ("b64_xor_ss", None) if xor else ("b64_maybe_ss", tuple(cm))
    elif b64 and xor and params == ("Ljava/lang/String;",):
        res = ("b64_xor_s_field", sf[0]) if sf else (("b64_xor_s_key", ik[0]) if ik else None)
    else:
        res = None
    return (res[0], res[1], deps, key_ro) if res is not None else None

def _def_regs(words: tuple[int, ...], pc: int) -> tuple[int, ...]:
    r = -1 if (w0 := words[pc]) in _PAY else (((w0 >> 8) & 0xF) if (op := w0 & 0xFF) in _D4 else (((w0 >> 8) & 0xFF) if op in _D8 else (words[pc + 1] if op in (0x03, 0x06, 0x09) else -1)))
    return () if r < 0 else ((r, r + 1) if (w0 & 0xFF) in _DW else (r,))

def _cfg_info(words: tuple[int, ...], dl: float) -> tuple[Any, ...] | None:
    fwd, loops, defs, rdefs, cf, inc1, pc, n, ticks = set(), [], {}, {}, {}, {}, 0, len(words), 0
    while pc < n and (step := _step_w(words, pc)) > 0 and pc + step <= n:
        if (ticks & 0x3F) == 0 and _now() >= dl:
            return None
        ticks += 1
        if (w0 := words[pc]) not in _PAY:
            op = w0 & 0xFF
            for r in (defs.setdefault(pc, _def_regs(words, pc) or (((w0 >> 8) & 0xFF,) if op == 0x26 else ()))):
                rdefs.setdefault(r, []).append(pc)
            if (op == 0xD8 and ((w0 >> 8) & 0xFF) == (words[pc + 1] & 0xFF) and _sx((words[pc + 1] >> 8) & 0xFF, 8) == 1) or (op == 0xD0 and ((w0 >> 8) & 0xF) == ((w0 >> 12) & 0xF) and _sx(words[pc + 1], 16) == 1):
                inc1[pc] = (w0 >> 8) & (0xFF if op == 0xD8 else 0xF)
            if (off := _sx((w0 >> 8) & 0xFF, 8) if op == 0x28 else (_sx(words[pc + 1], 16) if (op == 0x29 or 0x32 <= op <= 0x3D) else (_sx(words[pc + 1] | (words[pc + 2] << 16), 32) if op == 0x2A else None))) is not None:
                cf[pc] = (op, tgt := pc + off)
                if 0 <= tgt < n:
                    loops.append((tgt, pc)) if off < 0 else fwd.add(tgt)
            elif op in (0x0E, 0x0F, 0x10, 0x11, 0x27, 0x2B, 0x2C):
                cf[pc] = (op, -1)
                if op in (0x2B, 0x2C) and 0 <= (po := pc + _sx(words[pc + 1] | (words[pc + 2] << 16), 32)) and po + 2 <= n and (tb := po + 4 if (op == 0x2B and words[po] == 0x0100 and (sz := words[po + 1]) <= 4096 and po + 4 + sz * 2 <= n) else (po + 2 + words[po + 1] * 2 if (op == 0x2C and words[po] == 0x0200 and (sz := words[po + 1]) <= 4096 and po + 2 + sz * 4 <= n) else -1)) >= 0:
                    if sz > 64 and _now() >= dl:
                        return None
                    fwd.update(t for i in range(sz) if 0 <= (t := pc + _sx(words[tb + i * 2] | (words[tb + i * 2 + 1] << 16), 32)) < n)
        pc += step
    merged: list[tuple[int, int]] = []
    for t, br in sorted(loops):
        merged.__setitem__(-1, (merged[-1][0], max(merged[-1][1], br))) if (merged and t <= merged[-1][1]) else merged.append((t, br))
    hdr_w, tgts = {}, {t for t, _ in loops if t not in fwd}
    for lo, hi in merged:
        acc: set[int] = set()
        for q in range(hi, lo - 1, -1):
            if (q & 0x3F) == 0 and _now() >= dl:
                return None
            acc.update(defs.get(q, ()))
            if q in tgts:
                hdr_w[q] = set(acc)
    return fwd, hdr_w, {br for _, br in loops}, [lo for lo, _ in merged], merged, cf, sorted(cf), rdefs, inc1

_Deps = frozenset[tuple[int, int]]
_NO_DEPS: _Deps = frozenset()
_PURE_B64 = frozenset({"Landroid/util/Base64;", "Ljava/util/Base64$Decoder;"})

@dataclass(frozen=True, slots=True)
class _CmpInfo:
    op: int
    ra: int
    rb: int
    ra_val: int | None
    rb_val: int | None
    ra_deps: _Deps
    rb_deps: _Deps
    target: int

#: 内联解密循环里“元素 → 结果”可识别的算术链总步数上限（含与密钥的那一步 xor）。
_MAX_CHAIN_STEPS = 3
#: add / sub（含 2addr、lit16、lit8 与 rsub）：(r2a, l16, rr, lit8) 四种编码。
_ADD_OPS, _SUB_OPS = (0xB0, 0xD0, 0x90, 0xD8), (0xB1, 0xD1, 0x91, 0xD9)
_KEY_STEP = ("K",)


def _elem_parts(val: Any) -> tuple[Any, ...] | None:
    """``("elem", arr, ew, idx, pc[, pre])`` → ``(arr, ew, idx, pc, pre)``；其余返回 None。"""
    if isinstance(val, tuple) and val and val[0] == "elem" and len(val) in (5, 6):
        return (*val[1:5], val[5] if len(val) == 6 else ())
    return None


def _apply_chain(x: int, key: int, chain: tuple[tuple[Any, ...], ...], mask: int) -> int:
    for step in chain:
        kind = step[0]
        x = (x ^ key) if kind == "K" else (x + step[1]) if kind == "a" else (step[1] - x) if kind == "r" else (x ^ step[1])
        x &= mask
    return x


def _arith_step(op: int, lit: int, lit_is_left: bool) -> tuple[str, int]:
    """把 ``v ⊕ lit`` 规范成链上的一步：add → ("a", lit)，sub → ("a", -lit)，rsub / ``lit - v`` → ("r", lit)。"""
    if op in _ADD_OPS:
        return ("a", lit)
    return ("r", lit) if (op in (0xD1, 0xD9) or lit_is_left) else ("a", -lit)


def _chain_extend(op: int, parts: tuple[int, int, int, Any], regs: dict[int, Any], kdeps: dict[int, _Deps]) -> tuple[int, Any] | None:
    """在元素（前置步）或已与密钥 xor 的候选（后置步）上追加一步 ``± 常量`` / ``^ 常量``。

    另一操作数须为不依赖数组的纯常量；不适用时返回 None，交回原有处理（下标自增等不受影响）。
    """
    dst, lr, rreg, rval = parts
    lv = regs.get(lr)
    if isinstance(lv, tuple) and lv and lv[0] in ("elem", "xor") and type(rval) is int and (rreg < 0 or not kdeps.get(rreg)):
        sym, const, const_left = lv, rval, False
    elif rreg >= 0 and isinstance(rval, tuple) and rval and rval[0] in ("elem", "xor") and type(lv) is int and not kdeps.get(lr):
        sym, const, const_left = rval, lv, True
    else:
        return None
    step = ("x", const) if op in _XOR_OPS else _arith_step(op, const, const_left)
    if sym[0] == "xor" and len(sym) == 2:
        kept = tuple((*c[:7], (*c[7], step)) for c in sym[1] if len(c[7]) < _MAX_CHAIN_STEPS)
        return dst, (("xor", kept) if kept else None)
    if op in _XOR_OPS or (el := _elem_parts(sym)) is None:
        return None  # 元素与常量的 xor 就是密钥那一步，交回原处理。
    return dst, (("elem", el[0], el[1], el[2], el[3], (*el[4], step)) if len(el[4]) + 2 <= _MAX_CHAIN_STEPS else None)


@dataclass(frozen=True, slots=True)
class _LoopCand:
    aput_pc: int
    aget_pc: int
    xor_pc: int
    idx_reg: int
    src_is_byte: bool
    src_id: int
    src_len: int
    src_snap: bytes | tuple[int, ...]
    dst_is_byte: bool
    dst_id: int
    dst_len: int
    key_spec: bytes | int
    key_deps: _Deps
    width: int
    chain: tuple[tuple[Any, ...], ...] = (_KEY_STEP,)

@dataclass(frozen=True, slots=True)
class _LoopEnv:
    fwd_pcs: list[int]
    cf: dict[int, tuple[int, int]]
    cf_pcs: list[int]
    rdefs: dict[int, list[int]]
    inc1: dict[int, int]
    entry_zeros: dict[int, set[int]]
    cmps: dict[int, _CmpInfo]
    arr_writes: dict[int, list[int]]
    unk_writes: list[int]
    alloc_pc: dict[int, int]
    merged_loops: list[tuple[int, int]]
    loop_starts: list[int]

def _refs_any(rv: Any, oids: set[int]) -> bool:
    if id(rv) in oids:
        return True
    if not isinstance(rv, tuple) or not rv:
        return False
    if rv[0] == "elem":
        return id(rv[1]) in oids
    return rv[0] == "xor" and any(id(c[0]) in oids or any(ka in oids for ka, _ in c[2]) for c in rv[1])

def _refs(rv: Any, oid: int) -> bool:
    if id(rv) == oid:
        return True
    if not isinstance(rv, tuple) or not rv:
        return False
    if rv[0] == "elem":
        return id(rv[1]) == oid
    return rv[0] == "xor" and any(id(c[0]) == oid or any(ka == oid for ka, _ in c[2]) for c in rv[1])

def _binop_lr(op: int, w0: int, words: tuple[int, ...], pc: int, regs: dict[int, Any], r2a: int, l16: int, rr: int) -> tuple[int, int, int, Any]:
    dst = (w0 >> 8) & (0xF if op in (r2a, l16) else 0xFF)
    lreg = dst if op == r2a else (((w0 >> 12) & 0xF) if op == l16 else (words[pc + 1] & 0xFF))
    rreg = ((w0 >> 12) & 0xF) if op == r2a else (((words[pc + 1] >> 8) & 0xFF) if op == rr else -1)
    rval = regs.get(rreg) if rreg >= 0 else (_sx(words[pc + 1], 16) if op == l16 else _sx((words[pc + 1] >> 8) & 0xFF, 8))
    return dst, lreg, rreg, rval

def _pair_xor(a: tuple[Any, ...], b: tuple[Any, ...], xpc: int) -> tuple[Any, ...] | None:
    if type(a[2]) is not int or a[4] or b[4]:
        return None
    if isinstance(b[2], tuple) and len(b[2]) == 5 and b[2][0] == "rem" and b[2][1] == a[2] and b[2][2] == len(b[0]):
        kids = frozenset(((id(b[0]), b[3]),)) | b[2][4]
    elif b[2] == a[2] and len(b[0]) >= len(a[0]):
        kids = frozenset(((id(b[0]), b[3]),))
    else:
        return None
    return (a[0], bytes(b[0]), kids, a[2], min(a[3], b[3]), 1, xpc, (_KEY_STEP,))

def _has_any_in(pcs: list[int], lo: int, hi: int) -> bool:
    return bisect_left(pcs, lo) < bisect_right(pcs, hi)

def _other_mut(arr_writes: dict[int, list[int]], aid: int, lo: int, hi: int, skip: int) -> bool:
    pcs = arr_writes.get(aid)
    if not pcs:
        return False
    return any(p != skip for p in pcs[bisect_left(pcs, lo) : bisect_right(pcs, hi)])

def _deps_mutated(deps: _Deps, tgt: int, br: int, dst_id: int, arr_writes: dict[int, list[int]]) -> bool:
    for arr_id, load_pc in deps:
        if load_pc >= tgt and (arr_id == dst_id or _other_mut(arr_writes, arr_id, tgt, br, -1)):
            return True
    return False

def _loop_span_ok(cand: _LoopCand, tgt: int, br: int, env: _LoopEnv) -> tuple[int, int] | None:
    if not (0 <= tgt <= cand.aget_pc <= cand.xor_pc <= cand.aput_pc < br):
        return None
    if _has_any_in(env.fwd_pcs, tgt, br):
        return None
    li, ri = bisect_left(env.cf_pcs, tgt), bisect_right(env.cf_pcs, br)
    return (li, ri) if ri - li <= 2 else None

def _index_step_ok(cand: _LoopCand, tgt: int, br: int, env: _LoopEnv) -> int | None:
    if cand.idx_reg not in env.entry_zeros.get(tgt, ()):
        return None
    defs = env.rdefs.get(cand.idx_reg, ())
    di, dj = bisect_left(defs, tgt), bisect_right(defs, br)
    if dj - di != 1:
        return None
    inc_pc = defs[di]
    return inc_pc if (env.inc1.get(inc_pc) == cand.idx_reg and cand.aput_pc < inc_pc < br) else None

def _loop_arrays_clean(cand: _LoopCand, tgt: int, br: int, env: _LoopEnv) -> bool:
    if (mi := bisect_right(env.loop_starts, tgt) - 1) >= 0 and br <= env.merged_loops[mi][1] and env.merged_loops[mi] != (tgt, br):
        return False
    if _has_any_in(env.unk_writes, tgt, br):
        return False
    if tgt <= env.alloc_pc.get(cand.src_id, -1) <= br or tgt <= env.alloc_pc.get(cand.dst_id, -1) <= br:
        return False
    if _other_mut(env.arr_writes, cand.src_id, tgt, br, cand.aput_pc) or _other_mut(env.arr_writes, cand.dst_id, tgt, br, cand.aput_pc):
        return False
    return not _deps_mutated(cand.key_deps, tgt, br, cand.dst_id, env.arr_writes)

def _cmp_bound_deps(cmp: _CmpInfo | None, idx_reg: int, n_el: int, want_tgt: int, is_exit: bool) -> _Deps | None:
    if cmp is None or (cmp.target <= want_tgt if is_exit else cmp.target != want_tgt):
        return None
    if cmp.op == (0x35 if is_exit else 0x34) and cmp.ra == idx_reg and cmp.rb_val == n_el:
        return cmp.rb_deps
    if cmp.op == (0x37 if is_exit else 0x36) and cmp.rb == idx_reg and cmp.ra_val == n_el:
        return cmp.ra_deps
    if cmp.op == (0x32 if is_exit else 0x33):
        if cmp.ra == idx_reg and cmp.rb_val == n_el:
            return cmp.rb_deps
        if cmp.rb == idx_reg and cmp.ra_val == n_el:
            return cmp.ra_deps
    return None

def _loop_bound_ok(cand: _LoopCand, tgt: int, br: int, back_op: int, li: int, ri: int, inc_pc: int, env: _LoopEnv) -> bool:
    if ri - li == 1:
        bdeps = _cmp_bound_deps(env.cmps.get(br), cand.idx_reg, cand.src_len, tgt, False)
    else:
        if back_op not in (0x28, 0x29, 0x2A):
            return False
        exit_pc = env.cf_pcs[li]
        if not (exit_pc < cand.aget_pc or inc_pc < exit_pc < br):
            return False
        bdeps = _cmp_bound_deps(env.cmps.get(exit_pc), cand.idx_reg, cand.src_len, br, True)
    return bdeps is not None and not _deps_mutated(bdeps, tgt, br, cand.dst_id, env.arr_writes)

def _loop_ok(cand: _LoopCand, env: _LoopEnv) -> bool:
    if cand.src_len < 4 or cand.src_is_byte != cand.dst_is_byte or cand.src_len != cand.dst_len:
        return False
    start = bisect_right(env.cf_pcs, cand.aput_pc)
    for bi in range(start, min(len(env.cf_pcs), start + 2)):
        br = env.cf_pcs[bi]
        back_op, tgt = env.cf[br]
        span = _loop_span_ok(cand, tgt, br, env)
        if span is None:
            continue
        inc_pc = _index_step_ok(cand, tgt, br, env)
        if inc_pc is None or not _loop_arrays_clean(cand, tgt, br, env):
            continue
        if _loop_bound_ok(cand, tgt, br, back_op, span[0], span[1], inc_pc, env):
            return True
    return False

def _scan_method(v: _DexView, ioff: int, words: tuple[int, ...], m_id: tuple[str, str, str, int], pctx: tuple[str, str, dict[str, Any]], sfields: dict[int, Any], helpers: dict[int, tuple[str, Any, bool, bool]], b: DeobfBudget, dl: float, seen: set[tuple[str, str, int, str, int]], out: list[DexStringRecord], *, clinit: bool = False, inline: bool = True, clinit_fids: set[int] | None = None, noted: set[str] | None = None) -> str:
    """Scan one method and return its outcome.

    ``"interrupted"`` when the wall-clock deadline cut the scan short, ``"truncated"`` when a resource
    cap dropped part of its results, else ``"completed"``. ``noted`` holds the method's gap reasons
    across both passes, so a cap hit in pass 1 keeps the method truncated and is counted only once.
    """
    noted = set() if noted is None else noted
    if (cfg := _cfg_info(words, dl)) is None:
        b.budget_exhausted = True
        return "interrupted"
    cls_desc, m_name, proto_str, mid_self, dex_name, mkey, prov_base, fwd, hdr_w, loop_ends, m_starts, merged, cf, cfp, rdefs, inc1 = *m_id, *pctx, *cfg
    tries_sz = struct.unpack_from("<H", v.data, ioff - 10)[0] if clinit else 0
    clinit_lin_end = (0 if tries_sz else min([len(words), *cfp, *fwd, *m_starts])) if clinit else 0
    regs: dict[int, Any] = {}
    xregs, dirty, sf_tainted, killed_arr = set(), set(), set(), set()
    kdeps: dict[int, _Deps] = {}
    len_deps: dict[int, _Deps] = {}
    pin, alloc, xw, aw, pz = {}, {}, {}, {}, {}
    cmps: dict[int, _CmpInfo] = {}
    hdr_arrs: dict[int, list[Any]] = {}
    sf_cache: dict[int, bytearray] = {}
    oid_to_sf: dict[int, set[int]] = {}
    sget_live: set[int] = set()
    sget_rf: dict[int, int] = {}
    esc_fids: set[int] = set()
    sf_bytes_all_tainted = False
    unk_mut: list[int] = []
    lcands: list[tuple[_LoopCand, ...]] = []
    confirmed, pending, pc, n, cap, ticks, next_chk, tracked, cut = [], None, 0, len(words), b.max_string_bytes, 0, 64, 0, False
    emits_inline = inline and not clinit

    def _note_once(reason: str) -> None:
        if reason not in noted:
            noted.add(reason)
            b.note_gap("methods", reason)

    def _track(n_el: int) -> bool:
        nonlocal tracked
        if tracked + n_el > b.max_tracked_elems:
            _note_once("tracked_array_budget")
            return False
        tracked += n_el
        return True

    def _drop(keys: set[int], track_alias: bool = False) -> None:
        nonlocal ticks
        dropped = [regs.get(rk) for rk in keys if rk in regs] if track_alias else ()
        for rk in keys:
            _, _, _, _ = regs.pop(rk, None), xregs.discard(rk), kdeps.pop(rk, None), sget_rf.pop(rk, None)
        if track_alias and dropped:
            ticks += len(regs) >> 4
            live = {id(rv) for rv in regs.values() if isinstance(rv, (bytearray, list))}
            killed_arr.update(id(dv) for dv in dropped if isinstance(dv, (bytearray, list)) and id(dv) in live)

    def _put(r: int, val: Any, is_x: bool = False, deps: _Deps = _NO_DEPS) -> None:
        if val is None:
            _drop({r})
            return
        regs[r] = val
        sget_rf.pop(r, None)
        xregs.add(r) if is_x else xregs.discard(r)
        kdeps.__setitem__(r, deps) if deps else kdeps.pop(r, None)
        if isinstance(val, (bytearray, list)):
            pin[id(val)] = val

    def _mark(obj: Any, mode: int, dirty_add: bool, at_pc: int) -> None:
        nonlocal ticks
        if not isinstance(obj, (bytearray, list)):
            return
        oid = id(obj)
        pin[oid], _, _ = obj, xw.pop(oid, None), aw.setdefault(oid, []).append(at_pc)
        dirty.add(oid) if dirty_add else None
        if mode == 2:
            killed_arr.discard(oid)
            sget_live.discard(oid)
            for fid in oid_to_sf.get(oid, ()):
                sf_tainted.add(fid)
                sf_cache.pop(fid, None) if sf_cache.get(fid) is obj else None
        if mode:
            ticks += len(regs) >> 4
            _drop({k for k, rv in regs.items() if _refs(rv, oid) and (mode == 2 or id(rv) != oid)})

    def _drop_clinit_enc(obj: Any) -> None:
        if clinit and isinstance(obj, (bytearray, list)):
            oid = id(obj)
            if oid in oid_to_sf:
                dirty.add(oid)
                for fid in list(oid_to_sf[oid]):
                    _, _ = sfields.pop(fid, None), sf_tainted.add(fid)
                    if clinit_fids is not None:
                        clinit_fids.discard(fid)
                    sf_cache.pop(fid, None) if sf_cache.get(fid) is obj else None
                oid_to_sf[oid].clear()

    def _drop_clinit_fid(fid_d: int) -> None:
        _, _ = sfields.pop(fid_d, None), sf_tainted.add(fid_d)
        if clinit_fids is not None:
            clinit_fids.discard(fid_d)
        if (cba := sf_cache.pop(fid_d, None)) is not None:
            dirty.add(id(cba))
            oid_to_sf.get(id(cba), set()).discard(fid_d)
        esc_fids.discard(fid_d)

    def _rec_unk(at_pc: int) -> None:
        if not unk_mut or unk_mut[-1] != at_pc:
            unk_mut.append(at_pc)

    def _unk_write(at_pc: int) -> None:
        nonlocal sf_bytes_all_tainted
        _rec_unk(at_pc)
        sf_bytes_all_tainted = True
        xw.clear()
        if clinit and (sget_rf or esc_fids or sget_live):
            live_sget = ({id(rv) for rv in regs.values() if isinstance(rv, (bytearray, list))} | killed_arr) & sget_live
            for oid in list(live_sget):
                _drop_clinit_enc(pin.get(oid))
            for pfid in list(set(sget_rf.values()) | esc_fids):
                _drop_clinit_fid(pfid)
            sget_rf.clear()
            esc_fids.clear()
        for ba in list(sf_cache.values()):
            _mark(ba, 2, True, at_pc)
        sf_cache.clear()
        if sget_live:
            dead_oids = set(sget_live)
            sget_live.clear()
            dirty.update(dead_oids)
            killed_arr.difference_update(dead_oids)
            for oid in dead_oids:
                xw.pop(oid, None)
                aw.setdefault(oid, []).append(at_pc)
                for fid_m in oid_to_sf.get(oid, ()):
                    sf_tainted.add(fid_m)
                    if sf_cache.get(fid_m) is pin.get(oid):
                        sf_cache.pop(fid_m, None)
            _drop({
                k for k, rv in regs.items()
                if (id(rv) in dead_oids)
                or (isinstance(rv, tuple) and bool(rv) and (
                    (rv[0] == "elem" and id(rv[1]) in dead_oids)
                    or (rv[0] == "xor" and any(id(c[0]) in dead_oids or any(ka in dead_oids for ka, _ in c[2]) for c in rv[1]))
                ))
            })
        for oid in list(killed_arr):
            _mark(pin.get(oid), 2, True, at_pc)
        if clinit and clinit_fids:
            for pfid in list(clinit_fids):
                _, _ = sfields.pop(pfid, None), sf_tainted.add(pfid)
            clinit_fids.clear()

    def _flush_sf(taint_oids: set[int] | dict[int, Any]) -> None:
        for fid, ba in list(sf_cache.items()):
            if id(ba) in taint_oids:
                sf_tainted.add(fid)
                sf_cache.pop(fid, None)

    def _reset_flow(escape: bool = True) -> None:
        if escape and clinit and sget_rf:
            esc_fids.update(sget_rf.values())
        sget_rf.clear()
        sget_live.clear()
        _, _, _, _ = regs.clear(), xregs.clear(), kdeps.clear(), xw.clear()
        killed_arr.clear()
        _flush_sf(aw)
        sf_cache.clear()

    def _sget(fid: int) -> bytearray | str | None:
        if fid in sf_tainted:
            return None
        if fid in sf_cache:
            return sf_cache[fid]
        sv = sfields.get(fid)
        if isinstance(sv, str):
            return sv
        if sf_bytes_all_tainted or not isinstance(sv, bytes) or not _track(len(sv)):
            return None
        ba = bytearray(sv)
        pin[id(ba)] = ba
        sf_cache[fid] = ba
        oid_to_sf.setdefault(id(ba), set()).add(fid)
        sget_live.add(id(ba))
        return ba

    def _add_conf(snap: bytes | tuple[int, ...], ks: bytes | int, wd: int, coff: int, chain: tuple[tuple[Any, ...], ...] = (_KEY_STEP,)) -> None:
        if emits_inline and len(snap) >= 4:
            _note_once("inline_candidate_cap") if len(confirmed) >= _MAX_INLINE_CONFIRMED else confirmed.append((snap, ks, wd, coff, chain))

    def _emit(raw: bytes, kind: str, coff: int) -> None:
        if b.recovered_count >= b.max_recovered:
            _note_once("recovered_cap")
        elif (dec := _filter_utf8(raw, cap)) is not None and (k := (dec, mkey, mid_self, proto_str, coff)) not in seen:
            seen.add(k) if out.append(DexStringRecord(dec, {**prov_base, "kind": "dex_static_deobf", "extractor": "dex-string-deobf-v1", "deobf_kind": kind, "dex_name": dex_name}, {"class_descriptor": cls_desc, "method_name": m_name, "method_proto": proto_str, "method_idx": mid_self, "code_offset": coff, "offset_unit": "dex-code-units"})) is None else None
            b.recovered_count += 1

    while pc < n and (step := _step_w(words, pc)) > 0 and pc + step <= n:
        if (ticks := ticks + 1) >= next_chk:
            next_chk = ticks + 64
            if _over(b, dl):
                cut = True
                break
        if pc in fwd:
            _reset_flow(True)
            pending = None
        elif (kill := hdr_w.get(pc)) is not None:
            ticks += len(regs) >> 4
            hdr_arrs[pc] = [rv for rv in regs.values() if isinstance(rv, (bytearray, list))]
            pz[pc] = {k for k, rv in regs.items() if type(rv) is int and rv == 0}
            if clinit and sget_rf:
                esc_fids.update(sget_rf[rk] for rk in kill if rk in sget_rf)
            _drop(kill, track_alias=True)
            pending = None
        op, nxt, in_loop = (-1 if (w0 := words[pc]) in _PAY else (w0 & 0xFF)), None, ((mi_l := bisect_right(m_starts, pc) - 1) >= 0 and pc <= merged[mi_l][1])
        if op in (0x01, 0x07, 0x02, 0x08, 0x03, 0x09):
            src = ((w0 >> 12) & 0xF) if op in (0x01, 0x07) else (words[pc + 1] if op in (0x02, 0x08) else words[pc + 2])
            dst = words[pc + 1] if op in (0x03, 0x09) else ((w0 >> 8) & (0xF if op in (0x01, 0x07) else 0xFF))
            rf = sget_rf.get(src)
            _put(dst, regs.get(src), src in xregs, kdeps.get(src, _NO_DEPS))
            if rf is not None and op in (0x07, 0x08, 0x09):
                sget_rf[dst] = rf
        elif op in (0x0C, 0x1A, 0x1B, 0x62):
            dst_r = (w0 >> 8) & 0xFF
            if op == 0x0C and isinstance(pending, (bytearray, list)):
                alloc[id(pending)] = pc
            if op == 0x62:
                fid_arg = words[pc + 1]
                had_bytes = clinit and isinstance(sfields.get(fid_arg), bytes)
                _put(dst_r, _sget(fid_arg))
                if had_bytes:
                    sget_rf[dst_r] = fid_arg
                    if tries_sz:
                        esc_fids.add(fid_arg)
            else:
                _put(dst_r, pending if op == 0x0C else v.string(words[pc + 1] if op == 0x1A else (words[pc + 1] | (words[pc + 2] << 16)), cap * 2))
        elif op in (0x12, 0x13, 0x14, 0x15):
            _put((w0 >> 8) & (0xF if op == 0x12 else 0xFF), _sx((w0 >> 12) & 0xF, 4) if op == 0x12 else (_sx(words[pc + 1], 16) if op == 0x13 else _sx((words[pc + 1] << 16) if op == 0x15 else (words[pc + 1] | (words[pc + 2] << 16)), 32)))
        elif op == 0x21:
            sv2 = regs.get((w0 >> 12) & 0xF)
            _put((w0 >> 8) & 0xF, len(sv2) if isinstance(sv2, (bytearray, list)) else None, False, len_deps.get(id(sv2), _NO_DEPS) if isinstance(sv2, (bytearray, list)) else _NO_DEPS)
        elif op == 0x23:
            sr = (w0 >> 12) & 0xF
            sv2, td = regs.get(sr), v.type_desc(words[pc + 1])
            na: bytearray | list[int] | None = (bytearray(sv2) if td == "[B" else [0] * sv2) if (type(sv2) is int and 0 < sv2 <= cap and td in ("[B", "[C", "[S") and _track(sv2)) else None
            if na is not None:
                alloc[id(na)] = pc
                if sd := kdeps.get(sr):
                    len_deps[id(na)] = sd
            _put((w0 >> 8) & 0xF, na)
        elif op == 0x26:
            r = (w0 >> 8) & 0xFF
            old, arr = regs.get(r), _fill_payload(v, ioff, words, pc, cap)
            if arr is not None and ((isinstance(old, bytearray) and isinstance(arr, bytearray)) or (isinstance(old, list) and isinstance(arr, list))) and len(old) >= len(arr):
                old[: len(arr)] = arr  # type: ignore[assignment,call-overload]
                _, _ = _drop_clinit_enc(old), _mark(old, 1, in_loop, pc)
            else:
                (_drop_clinit_enc(old), _mark(old, 2, True, pc)) if isinstance(old, (bytearray, list)) else _unk_write(pc)
                _put(r, None)
        elif 0x32 <= op <= 0x37:
            ra, rb = (w0 >> 8) & 0xF, (w0 >> 12) & 0xF
            rav, rbv = regs.get(ra), regs.get(rb)
            cmps[pc] = _CmpInfo(op, ra, rb, rav if type(rav) is int else None, rbv if type(rbv) is int else None, kdeps.get(ra, _NO_DEPS), kdeps.get(rb, _NO_DEPS), pc + _sx(words[pc + 1], 16))
        elif op in (0x48, 0x49, 0x4A):
            dst, ar, ir = (w0 >> 8) & 0xFF, words[pc + 1] & 0xFF, (words[pc + 1] >> 8) & 0xFF
            arr, idx, ew = regs.get(ar), regs.get(ir), 1 if op == 0x48 else 2
            if isinstance(arr, (bytearray, list)) and (1 if isinstance(arr, bytearray) else 2) == ew:
                if type(idx) is int:
                    val_a = (_sx(arr[idx] & 0xFF, 8) if op == 0x48 else (arr[idx] & 0xFFFF if op == 0x49 else _sx(arr[idx] & 0xFFFF, 16))) if (id(arr) not in dirty and 0 <= idx < len(arr)) else None
                    _put(dst, val_a, False, (kdeps.get(ir, _NO_DEPS) | frozenset(((id(arr), pc),))) if val_a is not None else _NO_DEPS)
                elif isinstance(idx, tuple) and len(idx) == 5 and idx[0] == "rem":
                    _put(dst, ("elem", arr, ew, idx, min(pc, idx[3])))
                else:
                    _put(dst, ("elem", arr, ew, ir, pc))
            else:
                _put(dst, None)
        elif op in (0x4F, 0x50, 0x51):
            vr, ar, ir = (w0 >> 8) & 0xFF, words[pc + 1] & 0xFF, (words[pc + 1] >> 8) & 0xFF
            arr, val, idx, ew = regs.get(ar), regs.get(vr), regs.get(ir), 1 if op == 0x4F else 2
            if not isinstance(arr, (bytearray, list)):
                _unk_write(pc)
            elif (dw := 1 if isinstance(arr, bytearray) else 2) == ew and isinstance(val, tuple) and len(val) == 2 and val[0] == "xor":
                if in_loop and type(idx) is not int:
                    grp = tuple(_LoopCand(pc, agp, xpc, ir, isinstance(sa, bytearray), id(sa), len(sa), bytes(sa) if isinstance(sa, bytearray) else tuple(sa), dw == 1, id(arr), len(arr), ks, kids, wd, ch) for sa, ks, kids, xir, agp, wd, xpc, ch in val[1] if ir == xir and wd == dw and len(sa) >= 4 and id(sa) not in dirty and not (isinstance(ks, bytes) and any(ka in dirty for ka, _ in kids)) and _track(len(sa)))
                    if grp:
                        lcands.append(grp)
                _, _ = _drop_clinit_enc(arr), _mark(arr, 1 if in_loop else 2, True, pc)
            elif dw == ew and type(val) is int and type(idx) is int and 0 <= idx < len(arr):
                arr[idx] = val & (0xFF if dw == 1 else 0xFFFF)
                _drop_clinit_enc(arr)
                if in_loop:
                    _mark(arr, 1, True, pc)
                else:
                    aw.setdefault(id(arr), []).append(pc)
                    if vr in xregs and len(arr) >= 4:
                        ws = xw.setdefault(id(arr), (arr, set()))[1]
                        ws.add(idx)
                        if len(ws) == len(arr):
                            _add_conf(bytes(arr) if dw == 1 else tuple(arr), 0, dw, pc)
                            xw.pop(id(arr), None)
                    elif id(arr) in xw:
                        xw[id(arr)][1].discard(idx)
            else:
                _, _ = _drop_clinit_enc(arr), _mark(arr, 1 if in_loop else 2, True, pc)
        elif 0x67 <= op <= 0x6D:
            sr_sput, fid = (w0 >> 8) & 0xFF, words[pc + 1]
            val = regs.get(sr_sput)
            if clinit and op == 0x69 and (esc_rf := sget_rf.pop(sr_sput, None)) is not None:
                _drop_clinit_fid(esc_rf)
            if (old_ba := sf_cache.pop(fid, None)) is not None:
                oid_to_sf.get(id(old_ba), set()).discard(fid)
            if clinit:
                esc_fids.discard(fid)
                for rk in [k for k, rf in sget_rf.items() if rf == fid]:
                    sget_rf.pop(rk, None)
                if pc < clinit_lin_end and op == 0x69 and isinstance(val, bytearray) and val and id(val) not in dirty and id(val) not in oid_to_sf:
                    sfields[fid] = bytes(val)
                    clinit_fids.add(fid) if clinit_fids is not None else None
                elif pc < clinit_lin_end and ((op == 0x69 and isinstance(val, (bytes, str)) and val) or (op in (0x67, 0x6A) and type(val) is int)):
                    sfields[fid] = val
                    (clinit_fids.add(fid) if isinstance(val, bytes) else clinit_fids.discard(fid)) if clinit_fids is not None else None
                else:
                    sfields.pop(fid, None)
                    clinit_fids.discard(fid) if clinit_fids is not None else None
            sf_tainted.add(fid)
            if not clinit:
                _rec_unk(pc)
            if op == 0x69:
                _mark(val, 2, True, pc)
        elif op in (0x8D, 0x8E, 0x8F):
            dst, src, ew = (w0 >> 8) & 0xF, (w0 >> 12) & 0xF, 1 if op == 0x8D else 2
            val = regs.get(src)
            if isinstance(val, tuple) and len(val) == 2 and val[0] == "xor":
                kept = tuple(c for c in val[1] if c[5] == ew)
                _put(dst, ("xor", kept) if kept else None)
            elif type(val) is int:
                narrowed = _sx(val & 0xFF, 8) if op == 0x8D else (val & 0xFFFF if op == 0x8E else _sx(val & 0xFFFF, 16))
                _put(dst, narrowed, src in xregs, kdeps.get(src, _NO_DEPS))
            else:
                _put(dst, None)
        elif op in _REM_OPS:
            dst, lr, rreg, rv = _binop_lr(op, w0, words, pc, regs, 0xB4, 0xD4, 0x94)
            _put(dst, ("rem", lr, rv, pc, kdeps.get(rreg, _NO_DEPS)) if (type(rv) is int and rv > 0 and type(regs.get(lr)) is not int) else None)
        elif (op in _XOR_OPS or op in _ADD_OPS or op in _SUB_OPS) and (ext := _chain_extend(op, _binop_lr(op, w0, words, pc, regs, *((0xB7, 0xD7, 0x97) if op in _XOR_OPS else _ADD_OPS[:3] if op in _ADD_OPS else _SUB_OPS[:3])), regs, kdeps)) is not None:
            _put(*ext)
        elif op in _XOR_OPS:
            dst, lr, rreg, rv = _binop_lr(op, w0, words, pc, regs, 0xB7, 0xD7, 0x97)
            lv, ld, rd = regs.get(lr), kdeps.get(lr, _NO_DEPS), kdeps.get(rreg, _NO_DEPS)
            el, er = _elem_parts(lv), _elem_parts(rv)
            _put(dst, ("xor", ((el[0], rv, rd, el[2], el[3], el[1], pc, (*el[4], _KEY_STEP)),)) if (el and type(el[2]) is int and type(rv) is int) else (("xor", ((er[0], lv, ld, er[2], er[3], er[1], pc, (*er[4], _KEY_STEP)),)) if (er and type(er[2]) is int and type(lv) is int) else ((("xor", opts) if (opts := tuple(c for c in (_pair_xor(el, er, pc), _pair_xor(er, el, pc)) if c is not None)) else None) if (el and er and el[1] == er[1] == 1 and isinstance(el[0], bytearray) and isinstance(er[0], bytearray)) else ((lv ^ rv) if (type(lv) is int and type(rv) is int) else None))), type(lv) is int and type(rv) is int, (ld | rd) if (type(lv) is int and type(rv) is int) else _NO_DEPS)
        elif op in _INV_ALL or op in _ESC_INV:
            mid, aregs = _inv_args(op, words, pc)
            cregs, h, keep_ar, is_pure_std = (aregs if op in _INV_STATIC else aregs[1:]), (helpers.get(mid) if (op in _INV_ALL and not clinit) else None), set(), False
            if h is not None and cregs:
                hk, hkey, h_pure, key_ro, arg0 = h[0], h[1], h[2], h[3], regs.get(cregs[0])
                arg1 = regs.get(cregs[1]) if (hkey is None and len(cregs) >= 2) else None
                kb = hkey if isinstance(hkey, bytes) else (_key_bytes(arg1, cap) if arg1 is not None else None)
                if hk in ("xor_bb", "xor_b_key"):
                    keep_ar.update(r for r in cregs[1:] if isinstance(rv := regs.get(r), str) or (h_pure and key_ro and rv is not arg0 and id(rv) not in dirty))
                    if kb and isinstance(arg0, (bytes, bytearray)) and id(arg0) not in dirty and (arg1 is None or id(arg1) not in dirty) and (x := _cxor(arg0, kb, cap)):
                        _emit(x, "stringfog_xor" if hk == "xor_bb" else "static_key_xor", pc)
                        nxt = bytearray(x) if _track(len(x)) else None
                elif hk in ("b64_xor_ss", "b64_xor_s_key") and kb and isinstance(arg0, str) and (arg1 is None or id(arg1) not in dirty) and (raw := _b64(arg0, cap)):
                    _emit(_cxor(raw, kb, cap), "base64_xor" if hk == "b64_xor_ss" else "base64_static_key_xor", pc)
                if not h_pure or (hk == "xor_bb" and not key_ro) or (hk in ("xor_bb", "xor_b_key") and not isinstance(arg0, (bytearray, list))):
                    _unk_write(pc)
                elif in_loop:
                    _rec_unk(pc)
            elif op in _INV_ALL and (mi := v.method_info(mid)) is not None:
                if mi[0] == "Ljava/lang/String;" and mi[1] == "getBytes" and len(mi[2]) <= 1:
                    if aregs and isinstance(sv := regs.get(aregs[0]), str) and len(rb := sv.encode("utf-8")) <= cap and _track(len(rb)):
                        nxt = bytearray(rb)
                elif mi[1] == "decode" or "base64" in mi[0].lower():
                    if cregs and isinstance(sv := regs.get(cregs[0]), str) and (rw := _b64(sv, cap)) and _track(len(rw)):
                        nxt = bytearray(rw)
                is_pure_std = _is_pure_stdlib_call(mi, allow_str_init=True)
                if not is_pure_std:
                    _unk_write(pc)
            else:
                _unk_write(pc)
            keep_rf = dict(sget_rf) if (clinit and is_pure_std) else None
            for ar in aregs:
                if ar not in keep_ar:
                    av = regs.get(ar)
                    if not is_pure_std:
                        _drop_clinit_enc(av)
                        if clinit and (arf := sget_rf.pop(ar, None)) is not None:
                            _drop_clinit_fid(arf)
                    _mark(av, 2, True, pc)
            if keep_rf:
                sget_rf.update(keep_rf)
        elif op >= 0:
            if dead := set(_def_regs(words, pc)):
                _drop(dead)
            if 0x4B <= op <= 0x4E:
                t_arr = regs.get(words[pc + 1] & 0xFF)
                (_drop_clinit_enc(t_arr), _mark(t_arr, 1 if in_loop else 2, True, pc)) if isinstance(t_arr, (bytearray, list)) else _unk_write(pc)
            if 0x59 <= op <= 0x5F and not clinit:
                _rec_unk(pc)
            if op in (0x4D, 0x5B):
                vr_esc = (w0 >> 8) & (0xFF if op == 0x4D else 0xF)
                esc_v = regs.get(vr_esc)
                if clinit and (esc_rf := sget_rf.pop(vr_esc, None)) is not None:
                    _drop_clinit_fid(esc_rf)
                _, _ = _drop_clinit_enc(esc_v), _mark(esc_v, 2, True, pc)
        if pc in cf:
            xw.clear()
            if clinit and sget_rf and op not in (0x0E, 0x0F, 0x10, 0x11):
                esc_fids.update(sget_rf.values())
        if op in _TERM:
            _reset_flow(op not in (0x0E, 0x0F, 0x10, 0x11))
            nxt = None
        elif pc in loop_ends:
            tgt = cf.get(pc, (0, -1))[1]
            if tgt >= 0 and _has_any_in(unk_mut, tgt, pc):
                for arr in [*hdr_arrs.get(tgt, ()), *(rv for rv in list(regs.values()) if isinstance(rv, (bytearray, list)))]:
                    _mark(arr, 2, True, pc)
            ticks += len(regs) >> 4
            dead = ({k for k, rv in regs.items() if _refs_any(rv, dirty)} if dirty else set()) | hdr_w.get(tgt, set())
            _drop(dead, track_alias=True)
            _flush_sf(dirty)
        pending, pc = nxt, pc + step

    if emits_inline:
        env = _LoopEnv(sorted(fwd), cf, cfp, rdefs, inc1, pz, cmps, aw, unk_mut, alloc, merged, m_starts)
        for grp in lcands:
            if _over(b, dl):
                cut = True
                break
            hit = next((c for c in grp if _loop_ok(c, env)), None)
            if hit is not None:
                _add_conf(hit.src_snap, hit.key_spec, hit.width, hit.xor_pc, hit.chain)
                if "inline_candidate_cap" in noted:
                    break
        for data_arr, key_spec, width, coff, chain in confirmed:
            if _over(b, dl):
                cut = True
                break
            if chain != (_KEY_STEP,):
                mask = 0xFF if width == 1 else 0xFFFF
                keys: bytes | tuple[int] = key_spec if isinstance(key_spec, bytes) else (int(key_spec),)
                if not keys:
                    continue
                vals = [_apply_chain(c, keys[i % len(keys)], chain, mask) for i, c in enumerate(data_arr[:cap])]
                raw = bytes(vals) if width == 1 else ("".join(chr(c) for c in vals).encode("utf-8") if not any(0xD800 <= c <= 0xDFFF for c in vals) else b"")
                if raw:
                    _emit(raw, "inline_arith_xor", coff)
                continue
            if raw := (_cxor(data_arr, key_spec if isinstance(key_spec, bytes) else bytes([key_spec & 0xFF]), cap) if (width == 1 and isinstance(data_arr, (bytes, bytearray))) else ("".join(chr((c ^ key_spec) & 0xFFFF) for c in data_arr).encode("utf-8") if (width == 2 and isinstance(data_arr, (list, tuple)) and len(data_arr) <= cap and type(key_spec) is int and not any(0xD800 <= ((c ^ key_spec) & 0xFFFF) <= 0xDFFF for c in data_arr)) else b"")):
                _emit(raw, "inline_xor", coff)
    return "interrupted" if cut else ("truncated" if noted else "completed")

def _target_words(v: _DexView, ioff: int, cnt: int, helper_ids: frozenset[int], inline: bool, dl: float) -> tuple[int, ...] | None:
    """Code units of a method that can still emit a record; ``()`` when it cannot, ``None`` on deadline.

    A record needs an invoke of a resolved helper (its method index is then one of the code units)
    or, for inline loops, both an xor and an array-store instruction.
    """
    if inline:
        lows = v.data[ioff : ioff + cnt * 2 : 2]
        inline = (0x97 in lows or 0xB7 in lows or 0xD7 in lows or 0xDF in lows) and (0x4F in lows or 0x50 in lows or 0x51 in lows)
    if not inline and not helper_ids:
        return ()
    words = struct.unpack_from(f"<{cnt}H", v.data, ioff)
    if helper_ids and not helper_ids.isdisjoint(words):
        return words
    if not inline:
        return ()
    pc, has_xor, has_put, ticks = 0, False, False, 0
    while pc < cnt and (step := _step_w(words, pc)) > 0 and pc + step <= cnt:
        if (ticks & 0xFF) == 0 and _now() >= dl:
            return None
        ticks += 1
        if (w0 := words[pc]) not in _PAY:
            op = w0 & 0xFF
            has_xor, has_put = has_xor or op in _XOR_OPS, has_put or op in _APUT_OPS
            if has_xor and has_put:
                return words
        pc += step
    return ()

def _gaps_since(b: DeobfBudget, before: dict[str, dict[str, int]]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for scope, reasons in b.gaps.items():
        seen_before = before.get(scope, {})
        if delta := {r: n - seen_before.get(r, 0) for r, n in reasons.items() if n > seen_before.get(r, 0)}:
            out[scope] = delta
    return out

def merge_deobf_stats(acc: dict[str, Any], stats: Mapping[str, Any]) -> dict[str, Any]:
    """Fold one per-DEX stats mapping into an APK-level accumulator (``acc`` is updated and returned)."""
    acc["elapsed_ms"] = float(acc.get("elapsed_ms", 0.0)) + float(stats.get("elapsed_ms", 0.0) or 0.0)
    acc["budget_exhausted"] = bool(acc.get("budget_exhausted")) or bool(stats.get("budget_exhausted"))
    for key in METHOD_COUNT_KEYS:
        acc[key] = int(acc.get(key, 0)) + int(stats.get(key, 0) or 0)
    acc["largest_skipped_code_units"] = max(int(acc.get("largest_skipped_code_units", 0)), int(stats.get("largest_skipped_code_units", 0) or 0))
    gaps: dict[str, dict[str, int]] = acc.setdefault("coverage_gaps", {})
    raw_gaps = stats.get("coverage_gaps")
    for scope, reasons in (raw_gaps.items() if isinstance(raw_gaps, Mapping) else ()):
        if isinstance(scope, str) and isinstance(reasons, Mapping):
            bucket = gaps.setdefault(scope, {})
            for reason, count in reasons.items():
                if isinstance(reason, str) and type(count) is int and count > 0:
                    bucket[reason] = bucket.get(reason, 0) + count
    return acc

def deobfuscate_dex_bytes(dex_bytes: bytes, *, dex_name: str = "classes.dex", budget: DeobfBudget | None = None, base_provenance: Mapping[str, Any] | None = None) -> tuple[tuple[DexStringRecord, ...], dict[str, Any]]:
    """Statically recover obfuscated strings from raw DEX bytes within hard cumulative budgets.

    Stats carry the :data:`METHOD_COUNT_KEYS` outcome counters, ``coverage_gaps`` and
    ``largest_skipped_code_units`` for this call; every method, class or DEX left unprocessed is
    counted in ``coverage_gaps`` under its reason. A method counts as completed only once both passes
    finished on it and no resource cap dropped any of its results; one cut by the deadline
    mid-analysis is ``interrupted``, one that hit the inline-candidate, recovered-record or
    tracked-array cap is ``truncated``.
    """
    t0, b = _now(), (budget if budget is not None else DeobfBudget())
    before, largest, mc = {s: dict(r) for s, r in b.gaps.items()}, 0, dict.fromkeys(METHOD_COUNT_KEYS, 0)
    dl = b.call_deadline(t0)
    if stop := ("recovered_cap" if b.recovered_count >= b.max_recovered else ("method_cap" if b.methods_attempted >= b.max_methods else ("wall_clock" if t0 >= dl else ""))):
        b.note_gap("dex", stop)
        return (), {"recovered_count": 0, "elapsed_ms": 0.0, "budget_exhausted": True, **mc, "coverage_gaps": _gaps_since(b, before), "largest_skipped_code_units": 0}

    def _skipped(reason: str) -> None:
        b.note_gap("methods", reason)
        mc["methods_skipped"] += 1

    pb = {k: val for k, val in base_provenance.items() if isinstance(k, str)} if base_provenance is not None else {}
    pctx, records = (dex_name, "\0".join((str(pb.get("member_sha256") or pb.get("entry_sha256") or ""), str(pb.get("source_kind") or ""), str(pb.get("member_path") or pb.get("member_name") or dex_name), str(pb.get("split_id") or pb.get("container") or ""))), pb), []
    try:
        if (v := _DexView.open(dex_bytes)) is None:
            b.note_gap("dex", "unsupported_format")
        else:
            sfields, helpers, targets, seen, n_cls = {}, {}, [], set(), v.hdr[10]
            pass1_noted: dict[int, set[str]] = {}
            for ci in range(n_cls):
                if _over(b, dl, b.methods_attempted >= b.max_methods):
                    b.note_gap("classes", "method_cap" if b.methods_attempted >= b.max_methods else "wall_clock", n_cls - ci)
                    break
                c_idx, _, _, _, _, _, cd_off, sv_off = struct.unpack_from("<8I", v.data, v.hdr[11] + ci * 32)
                if not cd_off:
                    continue
                if cd_off >= v.size or (cdesc := v.type_desc(c_idx)) is None or (parsed := _class_data(v, cd_off, b.max_methods - b.methods_attempted, dl)) is None:
                    b.note_gap("classes", "class_data_unreadable")
                    continue
                sf_ids, methods, cut_why = parsed
                if cut_why:
                    b.note_gap("classes", cut_why)
                if sv_off and sv_off < v.size and sf_ids and (u := _uleb128(v.data, sv_off, v.size)):
                    pos, enc_steps = u[1], [8192]
                    for i in range(min(u[0], len(sf_ids), 1024)):
                        if (dec := _enc_val(v, pos, b.max_string_bytes, enc_steps, dl)) is None:
                            break
                        pos = dec[1] if (not (isinstance(dec[0], (bytes, str, int)) and not isinstance(dec[0], bool)) or sfields.__setitem__(sf_ids[i], dec[0]) is None) else dec[1]
                cut_in_class = False
                for m_pos, (mid, coff) in enumerate(methods):
                    if _over(b, dl, b.methods_attempted >= b.max_methods):
                        b.note_gap("methods", "method_cap" if b.methods_attempted >= b.max_methods else "wall_clock", len(methods) - m_pos)
                        break
                    b.methods_attempted += 1
                    mc["methods_attempted"] += 1
                    if (cnt := v.code_units(coff)) is None:
                        _skipped("code_unreadable")
                        continue
                    if (mi := v.method_info(mid)) is None:
                        _skipped("method_ref_unresolved")
                        continue
                    if cnt > b.max_code_units:
                        _skipped("code_units_over_limit")
                        largest = max(largest, cnt)
                        continue
                    ioff, proto = coff + 16, f"({''.join(mi[2])}){mi[3]}"
                    is_clinit, is_helper_sig = mi[1] == "<clinit>", (mi[3] in ("Ljava/lang/String;", "[B") and mi[2] in _HELPER_PARAMS)
                    try:
                        if is_clinit or is_helper_sig:
                            words = struct.unpack_from(f"<{cnt}H", v.data, ioff)
                            if is_clinit and _scan_method(v, ioff, words, (cdesc, mi[1], proto, mid), pctx, sfields, {}, b, dl, seen, records, clinit=True, inline=False, clinit_fids={fid for fid in sf_ids if isinstance(sfields.get(fid), bytes)}, noted=pass1_noted.setdefault(mid, set())) == "interrupted":
                                raise _DeadlineHit
                            if is_helper_sig:
                                regs_sz, ins_sz = struct.unpack_from("<2H", v.data, coff)
                                if (h := _classify_helper(v, ioff, words, mi[2], mi[3], b.max_string_bytes, regs_sz, ins_sz, dl=dl)) is not None:
                                    helpers[mid] = h
                    except _DeadlineHit:
                        b.budget_exhausted = True
                        b.note_gap("methods", "wall_clock", len(methods) - m_pos)
                        mc["methods_interrupted"] += 1
                        cut_in_class = True
                        break
                    targets.append((cdesc, mid, mi[1], proto, ioff, cnt))
                if cut_in_class:
                    b.note_gap("classes", "wall_clock", n_cls - ci - 1)
                    break
            xor_bb = {m for m, (k, _, _, _) in helpers.items() if k == "xor_bb"}
            pure_xor_bb = {m for m, (k, _, deps, kro) in helpers.items() if k == "xor_bb" and deps == () and kro}
            pure_helpers = {m for m, (_, _, deps, _) in helpers.items() if deps is not None and all(cm in pure_xor_bb for cm in deps)}
            resolved: dict[int, tuple[str, Any, bool, bool]] = {}
            for mid, (hk, harg, _deps, kro) in helpers.items():
                if hk in ("xor_b_field", "b64_xor_s_field"):
                    if type(harg) is int and (kb := _key_bytes(sfields.get(harg), b.max_string_bytes)):
                        resolved[mid] = ("xor_b_key" if hk == "xor_b_field" else "b64_xor_s_key", kb, mid in pure_helpers, kro)
                elif hk == "b64_maybe_ss":
                    if isinstance(harg, tuple) and any(cm in xor_bb for cm in harg):
                        resolved[mid] = ("b64_xor_ss", None, mid in pure_helpers, kro)
                else:
                    resolved[mid] = (hk, harg, mid in pure_helpers, kro)
            helper_ids = frozenset(resolved)
            for t_pos, (cdesc, mid, m_name, proto, ioff, cnt) in enumerate(targets):
                left = len(targets) - t_pos
                if _over(b, dl, b.recovered_count >= b.max_recovered):
                    b.note_gap("methods", "recovered_cap" if b.recovered_count >= b.max_recovered else "wall_clock", left)
                    mc["methods_not_reached"] += left
                    break
                words = _target_words(v, ioff, cnt, helper_ids, mid not in resolved, dl)
                noted = pass1_noted.get(mid, set())
                outcome = "interrupted" if words is None else (_scan_method(v, ioff, words, (cdesc, m_name, proto, mid), pctx, sfields, resolved, b, dl, seen, records, clinit=False, inline=(mid not in resolved), noted=noted) if words else ("truncated" if noted else "completed"))
                if outcome == "interrupted":
                    b.note_gap("methods", "wall_clock", left)
                    mc["methods_interrupted"] += 1
                    mc["methods_not_reached"] += left - 1
                    break
                mc["methods_truncated" if outcome == "truncated" else "methods_completed"] += 1
    finally:
        now = _now()
        if now >= dl:
            b.note_gap("budget", "wall_clock")
        b.spent_sec += max(0.0, now - t0)
        b.largest_skipped_code_units = max(b.largest_skipped_code_units, largest)
    return tuple(records), {"recovered_count": len(records), "elapsed_ms": round(max(0.0, now - t0) * 1000.0, 2), "budget_exhausted": bool(b.budget_exhausted), **mc, "coverage_gaps": _gaps_since(b, before), "largest_skipped_code_units": largest}

__all__ = ["METHOD_COUNT_KEYS", "DeobfBudget", "deobfuscate_dex_bytes", "merge_deobf_stats"]

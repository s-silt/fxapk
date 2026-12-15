"""Bounded pure-stdlib static DEX string deobfuscation (StringFog / XOR / Base64+XOR)."""

from __future__ import annotations

import base64
import binascii
import logging
import struct
import time
from dataclasses import dataclass, field
from typing import Any

from fxapk.core.observations import DexStringRecord

logger = logging.getLogger(__name__)
_DEX_VERS = frozenset({b"035", b"036", b"037", b"038", b"039", b"040", b"041"})
_XOR_OPS = frozenset({0x97, 0xB7, 0xD7, 0xDF})
_INV_STATIC = frozenset({0x71, 0x77})
_INV_RANGE = frozenset({0x74, 0x75, 0x76, 0x77, 0x78})
_INV_ALL = frozenset({0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78})
_W2 = frozenset({0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1A, 0x1C, 0x1F, 0x20, 0x22, 0x23, 0x29,
                 *range(0x2D, 0x3E), *range(0x44, 0x6E), *range(0x90, 0xB0), *range(0xD0, 0xE3), 0xFE, 0xFF})
_W3 = frozenset({0x03, 0x06, 0x09, 0x14, 0x17, 0x1B, 0x24, 0x25, 0x26, 0x2A, 0x2B, 0x2C,
                 *range(0x6E, 0x73), *range(0x74, 0x79), 0xFC, 0xFD})
_OP_WIDTH: tuple[int, ...] = tuple(
    5 if i == 0x18 else 4 if i in (0xFA, 0xFB) else 3 if i in _W3 else 2 if i in _W2 else 1
    for i in range(256)
)


@dataclass
class DeobfBudget:
    """Shared wall-clock and resource budget across all DEX files of an APK."""

    max_wall_sec: float = 0.250
    max_methods: int = 4096
    max_code_units: int = 512
    max_recovered: int = 2048
    max_string_bytes: int = 4096
    deadline: float | None = None
    methods_scanned: int = 0
    recovered_count: int = 0
    budget_exhausted: bool = False
    _started_at: float = field(default_factory=time.monotonic, init=False)

    def __post_init__(self) -> None:
        if self.deadline is None:
            self.deadline = self._started_at + max(0.001, float(self.max_wall_sec))

    def exhausted(self) -> bool:
        if self.budget_exhausted:
            return True
        if (self.methods_scanned >= self.max_methods or self.recovered_count >= self.max_recovered
                or (self.deadline is not None and time.monotonic() >= self.deadline)):
            self.budget_exhausted = True
            return True
        return False


def _uleb128(data: bytes, pos: int, end: int) -> tuple[int, int] | None:
    val = shift = 0
    for _ in range(5):
        if pos >= end:
            return None
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    return None


def _sx(v: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return v - (sign << 1) if v >= sign else v


class _DexView:
    """Zero-copy bounded reader over one raw DEX buffer."""

    __slots__ = ("data", "size", "str_n", "str_o", "typ_n", "typ_o", "pro_n", "pro_o",
                 "fld_n", "fld_o", "mth_n", "mth_o", "cls_n", "cls_o", "_sc", "_pc")

    def __init__(self, data: bytes) -> None:
        self.data, self.size = data, len(data)
        self._sc: dict[int, str | None] = {}
        self._pc: dict[int, tuple[tuple[str, ...], str] | None] = {}
        (self.str_n, self.str_o, self.typ_n, self.typ_o, self.pro_n, self.pro_o,
         self.fld_n, self.fld_o, self.mth_n, self.mth_o, self.cls_n, self.cls_o) = struct.unpack_from("<12I", data, 56)

    @classmethod
    def open(cls, data: bytes) -> _DexView | None:
        n = len(data)
        if n < 112 or data[:4] != b"dex\n" or data[7] != 0 or data[4:7] not in _DEX_VERS:
            return None
        fsz, hsz, endian = struct.unpack_from("<3I", data, 32)
        if endian != 0x12345678 or not (0x70 <= hsz <= fsz <= n):
            return None
        v = cls(data)
        for cnt, off, stride in ((v.str_n, v.str_o, 4), (v.typ_n, v.typ_o, 4), (v.pro_n, v.pro_o, 12),
                                 (v.fld_n, v.fld_o, 8), (v.mth_n, v.mth_o, 8), (v.cls_n, v.cls_o, 32)):
            if cnt and (off < hsz or off > fsz or cnt > (fsz - off) // stride):
                return None
        return v

    def string(self, idx: int, cap: int = 8192) -> str | None:
        if not (0 <= idx < self.str_n):
            return None
        if idx in self._sc:
            return self._sc[idx]
        off = struct.unpack_from("<I", self.data, self.str_o + idx * 4)[0]
        u = _uleb128(self.data, off, self.size) if off < self.size else None
        nul = self.data.find(0, u[1], min(self.size, u[1] + cap)) if u else -1
        txt = self.data[u[1] : nul].replace(b"\xc0\x80", b"\x00").decode("utf-8", errors="replace") if (u and nul >= 0) else None
        self._sc[idx] = txt
        return txt

    def type_desc(self, idx: int) -> str | None:
        return self.string(struct.unpack_from("<I", self.data, self.typ_o + idx * 4)[0], 512) if 0 <= idx < self.typ_n else None

    def proto_sig(self, idx: int) -> tuple[tuple[str, ...], str] | None:
        if not (0 <= idx < self.pro_n):
            return None
        if idx in self._pc:
            return self._pc[idx]
        _, r_idx, p_off = struct.unpack_from("<3I", self.data, self.pro_o + idx * 12)
        ret, params = self.type_desc(r_idx), []
        if ret is not None and p_off:
            cnt = struct.unpack_from("<I", self.data, p_off)[0] if p_off + 4 <= self.size else 99
            if cnt > 16 or p_off + 4 + cnt * 2 > self.size:
                ret = None
            else:
                for i in range(cnt):
                    if (td := self.type_desc(struct.unpack_from("<H", self.data, p_off + 4 + i * 2)[0])) is None:
                        ret = None
                        break
                    params.append(td)
        self._pc[idx] = (tuple(params), ret) if ret is not None else None
        return self._pc[idx]

    def method_info(self, idx: int) -> tuple[str, str, tuple[str, ...], str] | None:
        if not (0 <= idx < self.mth_n):
            return None
        c_i, p_i, n_i = struct.unpack_from("<HHI", self.data, self.mth_o + idx * 8)
        cd, nm, sg = self.type_desc(c_i), self.string(n_i, 256), self.proto_sig(p_i)
        return (cd, nm, sg[0], sg[1]) if (cd and nm and sg) else None

    def read_code(self, off: int, max_u: int) -> tuple[int, tuple[int, ...]] | None:
        if off < 0x70 or off + 16 > self.size:
            return None
        cnt, ioff = struct.unpack_from("<I", self.data, off + 12)[0], off + 16
        return (ioff, struct.unpack_from(f"<{cnt}H", self.data, ioff)) if (0 < cnt <= max_u and ioff + cnt * 2 <= self.size) else None


def _enc_val(v: _DexView, pos: int, max_s: int, depth: int = 0) -> tuple[Any, int] | None:
    if depth > 2 or pos >= v.size:
        return None
    vt, va, pos = v.data[pos] & 0x1F, v.data[pos] >> 5, pos + 1
    if vt in (0x1E, 0x1F):
        return (None if vt == 0x1E else bool(va)), pos
    if vt in (0x00, 0x02, 0x04, 0x06):
        sz = 1 if vt == 0x00 else va + 1
        return (int.from_bytes(v.data[pos : pos + sz], "little", signed=True), pos + sz) if (sz <= 8 and pos + sz <= v.size) else None
    if vt in (0x03, 0x10, 0x11, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B):
        sz = va + 1
        if sz > (4 if vt == 0x17 else 8) or pos + sz > v.size:
            return None
        raw_i = int.from_bytes(v.data[pos : pos + sz], "little")
        return (v.string(raw_i, max_s) if vt == 0x17 else (raw_i if vt == 0x03 else None)), pos + sz
    if vt == 0x1C and (u := _uleb128(v.data, pos, v.size)) and u[0] <= max_s:
        cnt, pos, items = u[0], u[1], []
        for _ in range(cnt):
            if (sub := _enc_val(v, pos, max_s, depth + 1)) is None:
                return None
            items.append(sub[0])
            pos = sub[1]
        return (bytes(x & 0xFF for x in items) if items and all(type(x) is int and -128 <= x <= 255 for x in items) else None), pos
    if vt == 0x1D and (u1 := _uleb128(v.data, pos, v.size)) and (u2 := _uleb128(v.data, u1[1], v.size)) and u2[0] <= 256:
        pos = u2[1]
        for _ in range(u2[0]):
            if not (u3 := _uleb128(v.data, pos, v.size)) or (sub := _enc_val(v, u3[1], max_s, depth + 1)) is None:
                return None
            pos = sub[1]
        return None, pos
    return None


def _read_ulebs(data: bytes, pos: int, end: int, count: int) -> tuple[list[int], int] | None:
    vals: list[int] = []
    for _ in range(count):
        if (u := _uleb128(data, pos, end)) is None:
            return None
        vals.append(u[0])
        pos = u[1]
    return vals, pos


def _class_data(v: _DexView, off: int) -> tuple[list[int], list[tuple[int, int]]] | None:
    if (hdr := _read_ulebs(v.data, off, v.size, 4)) is None or any(c > 65536 for c in hdr[0]):
        return None
    counts, pos = hdr
    sfields, methods = [], []
    for is_inst, cnt in enumerate(counts[:2]):
        fid = 0
        for _ in range(cnt):
            if (pair := _read_ulebs(v.data, pos, v.size, 2)) is None:
                return None
            pos = pair[1]
            if not is_inst:
                fid += pair[0][0]
                sfields.append(fid)
    for cnt in counts[2:]:
        mid = 0
        for _ in range(cnt):
            if (tri := _read_ulebs(v.data, pos, v.size, 3)) is None:
                return None
            mid, pos = mid + tri[0][0], tri[1]
            if tri[0][2]:
                methods.append((mid, tri[0][2]))
    return sfields, methods


def _step_w(words: tuple[int, ...], pc: int) -> int:
    w0 = words[pc]
    if w0 in (0x0100, 0x0200):
        return (words[pc + 1] * (2 if w0 == 0x0100 else 4) + (4 if w0 == 0x0100 else 2)) if pc + 1 < len(words) else 0
    if w0 == 0x0300:
        if pc + 3 >= len(words):
            return 0
        ew, sz = words[pc + 1], words[pc + 2] | (words[pc + 3] << 16)
        return ((sz * ew + 1) // 2 + 4) if (ew in (1, 2, 4, 8) and sz <= 65536) else 0
    return _OP_WIDTH[w0 & 0xFF]


def _fill_payload(v: _DexView, ioff: int, words: tuple[int, ...], pc: int, cap: int) -> bytearray | list[int] | None:
    tgt = pc + _sx(words[pc + 1] | (words[pc + 2] << 16), 32)
    if tgt < 0 or tgt + 4 > len(words) or words[tgt] != 0x0300:
        return None
    ew, cnt = words[tgt + 1], words[tgt + 2] | (words[tgt + 3] << 16)
    off = ioff + (tgt + 4) * 2
    if ew not in (1, 2) or not (0 < cnt <= cap) or off + cnt * ew > v.size:
        return None
    return bytearray(v.data[off : off + cnt]) if ew == 1 else list(struct.unpack_from(f"<{cnt}H", v.data, off))


def _inv_args(op: int, words: tuple[int, ...], pc: int) -> tuple[int, list[int]]:
    w0, mid, w2 = words[pc], words[pc + 1], words[pc + 2]
    if op in _INV_RANGE:
        return mid, list(range(w2, w2 + ((w0 >> 8) & 0xFF)))
    return mid, [w2 & 0xF, (w2 >> 4) & 0xF, (w2 >> 8) & 0xF, (w2 >> 12) & 0xF, (w0 >> 8) & 0xF][: (w0 >> 12) & 0xF]


def _cxor(data: bytes | bytearray, key: bytes) -> bytes:
    klen = len(key)
    return bytes(b ^ key[i % klen] for i, b in enumerate(data)) if (data and klen) else b""


def _b64(text: str, cap: int) -> bytes | None:
    s = text.strip()
    if not s or len(s) > cap * 2:
        return None
    padded = s + ("=" * ((-len(s)) % 4))
    for fn in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = fn(padded)
            if raw and len(raw) <= cap:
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
    n = len(txt)
    if not (4 <= n <= cap):
        return None
    good = ac = ws = 0
    struct_ch = False
    for ch in txt:
        cp = ord(ch)
        if cp == 0xFFFD or (cp < 0x20 and ch not in "\t\r\n") or (0x7F <= cp <= 0x9F):
            return None
        if 0x20 <= cp <= 0x7E:
            good, ac, struct_ch = good + 1, ac + int(ch.isalnum()), struct_ch or (ch in "{}:=<>,[]")
        elif (0x4E00 <= cp <= 0x9FFF) or (0x3400 <= cp <= 0x4DBF):
            good, ac = good + 1, ac + 1
        elif (0x3000 <= cp <= 0x303F) or (0xFF00 <= cp <= 0xFFEF) or ch in "\t\r\n":
            good, ws = good + 1, ws + int(ch in "\t\r\n")
    if ac < 2 or (good / n) < 0.90:
        return None
    if ws and (len(txt.strip()) < 4 or (not struct_ch and len([ln for ln in txt.splitlines() if ln.strip()]) < 2) or (ws / n) > 0.25):
        return None
    return txt


def _key_bytes(val: Any) -> bytes | None:
    if isinstance(val, (bytes, bytearray)) and val:
        return bytes(val)
    return val.encode("utf-8") if isinstance(val, str) and val else (bytes([val & 0xFF]) if type(val) is int else None)


def _classify_helper(v: _DexView, ioff: int, words: tuple[int, ...], params: tuple[str, ...], ret: str, cap: int) -> tuple[str, Any] | None:
    if ret not in ("Ljava/lang/String;", "[B"):
        return None
    aget = xor = store = b64 = False
    sget_fids, inline_ks, lit_ks, cmids = [], [], [], []
    pc, n = 0, len(words)
    while pc < n:
        op, step = words[pc] & 0xFF, _step_w(words, pc)
        if step <= 0 or pc + step > n:
            break
        if op == 0x48:
            aget = True
        elif op in _XOR_OPS:
            xor = True
            if op in (0xDF, 0xD7):
                lit_ks.append((_sx((words[pc + 1] >> 8) & 0xFF, 8) if op == 0xDF else _sx(words[pc + 1], 16)) & 0xFF)
        elif op in (0x4F, 0x8D):
            store = True
        elif op == 0x62:
            sget_fids.append(words[pc + 1])
        elif op == 0x1A and (s := v.string(words[pc + 1], 256)):
            inline_ks.append(s.encode("utf-8"))
        elif op == 0x26 and isinstance(arr := _fill_payload(v, ioff, words, pc, cap), bytearray) and arr:
            inline_ks.append(bytes(arr))
        elif op in _INV_ALL:
            mid, _ = _inv_args(op, words, pc)
            cmids.append(mid)
            mi = v.method_info(mid)
            b64 = b64 or bool(mi and ("base64" in mi[0].lower() or mi[1] == "decode"))
        pc += step
    if params == ("[B", "[B") and aget and xor and store:
        return ("xor_bb", None)
    if params == ("[B",) and aget and xor and store:
        return ("xor_b_field", sget_fids[0]) if sget_fids else (("xor_b_key", inline_ks[0]) if inline_ks else (("xor_b_key", bytes([lit_ks[0]])) if lit_ks else None))
    if params == ("Ljava/lang/String;", "Ljava/lang/String;") and b64:
        return ("b64_xor_ss", None) if (xor or aget) else ("b64_maybe_ss", tuple(cmids))
    if params == ("Ljava/lang/String;",) and b64 and xor:
        return ("b64_xor_s_field", sget_fids[0]) if sget_fids else (("b64_xor_s_key", inline_ks[0]) if inline_ks else None)
    return None


def _scan_method(
    v: _DexView, ioff: int, words: tuple[int, ...], cls_desc: str, m_name: str, dex_name: str,
    sfields: dict[int, Any], helpers: dict[int, tuple[str, Any]], budget: DeobfBudget,
    seen: set[tuple[str, str, str, int]], out: list[DexStringRecord], *, clinit: bool = False, inline: bool = True,
) -> None:
    regs: dict[int, Any] = {}
    pending: Any = None
    confirmed: list[tuple[bytearray | list[int], bytes | int, int, int]] = []
    pc, n, cap = 0, len(words), budget.max_string_bytes

    def _emit(raw: bytes, kind: str, coff: int) -> None:
        if budget.recovered_count >= budget.max_recovered:
            budget.budget_exhausted = True
            return
        if (dec := _filter_utf8(raw, cap)) is None or (k := (dec, cls_desc, m_name, coff)) in seen:
            return
        seen.add(k)
        out.append(DexStringRecord(
            value=dec,
            provenance={"kind": "dex_static_deobf", "extractor": "dex-string-deobf-v1", "deobf_kind": kind, "dex_name": dex_name},
            locator={"class_descriptor": cls_desc, "method_name": m_name, "code_offset": coff, "offset_unit": "dex-code-units"},
        ))
        budget.recovered_count += 1

    while pc < n:
        w0 = words[pc]
        op, step = w0 & 0xFF, _step_w(words, pc)
        if step <= 0 or pc + step > n:
            break
        nxt: Any = None
        if op in (0x01, 0x07, 0x02, 0x08, 0x03, 0x09):
            d_r = (w0 >> 8) & (0xF if op in (0x01, 0x07) else 0xFF) if op not in (0x03, 0x09) else words[pc + 1]
            s_r = ((w0 >> 12) & 0xF) if op in (0x01, 0x07) else (words[pc + 1] if op in (0x02, 0x08) else words[pc + 2])
            regs[d_r] = regs.get(s_r)
        elif op == 0x0C:
            regs[(w0 >> 8) & 0xFF] = pending
        elif op == 0x12:
            regs[(w0 >> 8) & 0xF] = _sx((w0 >> 12) & 0xF, 4)
        elif op in (0x13, 0x14, 0x15):
            regs[(w0 >> 8) & 0xFF] = _sx(words[pc + 1], 16) if op == 0x13 else _sx((words[pc + 1] << 16) if op == 0x15 else (words[pc + 1] | (words[pc + 2] << 16)), 32)
        elif op in (0x1A, 0x1B):
            regs[(w0 >> 8) & 0xFF] = v.string(words[pc + 1] if op == 0x1A else (words[pc + 1] | (words[pc + 2] << 16)), cap * 2)
        elif op == 0x23 and type(ln := regs.get((w0 >> 12) & 0xF)) is int and 0 < ln <= cap and (td := v.type_desc(words[pc + 1])) in ("[B", "[C", "[S"):
            regs[(w0 >> 8) & 0xF] = bytearray(ln) if td == "[B" else [0] * ln
        elif op == 0x26 and (arr := _fill_payload(v, ioff, words, pc, cap)) is not None:
            regs[(w0 >> 8) & 0xFF] = arr
        elif op in (0x48, 0x49, 0x4A) and isinstance(arr := regs.get(words[pc + 1] & 0xFF), (bytearray, list)):
            regs[(w0 >> 8) & 0xFF] = ("elem", arr, 1 if isinstance(arr, bytearray) else 2)
        elif op in (0x4F, 0x50, 0x51):
            val, arr, idx = regs.get((w0 >> 8) & 0xFF), regs.get(words[pc + 1] & 0xFF), regs.get((words[pc + 1] >> 8) & 0xFF)
            if isinstance(val, tuple) and len(val) == 2 and val[0] == "xor":
                confirmed.append(val[1])
            elif type(val) is int and type(idx) is int and isinstance(arr, (bytearray, list)) and 0 <= idx < len(arr):
                arr[idx] = val & (0xFF if isinstance(arr, bytearray) else 0xFFFF)
        elif op == 0x62:
            val = sfields.get(words[pc + 1])
            regs[(w0 >> 8) & 0xFF] = bytearray(val) if isinstance(val, bytes) else val
        elif clinit and op in (0x67, 0x69, 0x6A):
            val = regs.get((w0 >> 8) & 0xFF)
            if op == 0x69 and isinstance(val, (bytearray, bytes, str)) and val:
                sfields[words[pc + 1]] = bytes(val) if isinstance(val, bytearray) else val
            elif op in (0x67, 0x6A) and type(val) is int:
                sfields[words[pc + 1]] = val
        elif op in (0x8D, 0x8E, 0x8F):
            val = regs.get((w0 >> 12) & 0xF)
            regs[(w0 >> 8) & 0xF] = val if (isinstance(val, tuple) and val and val[0] == "xor") else (val & (0xFF if op == 0x8D else 0xFFFF) if type(val) is int else None)
        elif op in _XOR_OPS:
            dst = (w0 >> 8) & (0xF if op in (0xB7, 0xD7) else 0xFF)
            lv = regs.get(dst if op == 0xB7 else (((w0 >> 12) & 0xF) if op == 0xD7 else (words[pc + 1] & 0xFF)))
            rv = regs.get(((w0 >> 12) & 0xF) if op == 0xB7 else ((words[pc + 1] >> 8) & 0xFF)) if op in (0x97, 0xB7) else (_sx(words[pc + 1], 16) if op == 0xD7 else _sx((words[pc + 1] >> 8) & 0xFF, 8))
            if isinstance(lv, tuple) and len(lv) == 3 and lv[0] == "elem" and type(rv) is int:
                regs[dst] = ("xor", (lv[1], rv, lv[2], pc))
            elif isinstance(rv, tuple) and len(rv) == 3 and rv[0] == "elem" and type(lv) is int:
                regs[dst] = ("xor", (rv[1], lv, rv[2], pc))
            elif (isinstance(lv, tuple) and len(lv) == 3 and lv[0] == "elem" and isinstance(rv, tuple) and len(rv) == 3 and rv[0] == "elem"
                  and lv[2] == rv[2] == 1 and isinstance(lv[1], bytearray) and isinstance(rv[1], bytearray)):
                regs[dst] = ("xor", (lv[1], bytes(rv[1]), 1, pc) if len(lv[1]) >= len(rv[1]) else (rv[1], bytes(lv[1]), 1, pc))
            elif type(lv) is int and type(rv) is int:
                regs[dst] = lv ^ rv
        elif op in _INV_ALL:
            mid, aregs = _inv_args(op, words, pc)
            cregs, h = (aregs if op in _INV_STATIC else aregs[1:]), (helpers.get(mid) if not clinit else None)
            if h is not None:
                hk, hkey = h
                if hk == "xor_bb" and len(cregs) >= 2 and isinstance(d := regs.get(cregs[0]), (bytes, bytearray)) and (kb := _key_bytes(regs.get(cregs[1]))):
                    _emit(x := _cxor(d, kb), "stringfog_xor", pc)
                    nxt = bytearray(x)
                elif hk == "xor_b_key" and cregs and isinstance(hkey, bytes) and isinstance(d := regs.get(cregs[0]), (bytes, bytearray)):
                    _emit(x := _cxor(d, hkey), "static_key_xor", pc)
                    nxt = bytearray(x)
                elif hk == "b64_xor_ss" and len(cregs) >= 2 and isinstance(cs := regs.get(cregs[0]), str) and (kb := _key_bytes(regs.get(cregs[1]))) and (raw := _b64(cs, cap)):
                    _emit(_cxor(raw, kb), "base64_xor", pc)
                elif hk == "b64_xor_s_key" and cregs and isinstance(hkey, bytes) and isinstance(cs := regs.get(cregs[0]), str) and (raw := _b64(cs, cap)):
                    _emit(_cxor(raw, hkey), "base64_static_key_xor", pc)
            elif (mi := v.method_info(mid)) is not None:
                if mi[0] == "Ljava/lang/String;" and mi[1] == "getBytes" and aregs and isinstance(sv := regs.get(aregs[0]), str):
                    nxt = bytearray(sv.encode("utf-8"))
                elif ("base64" in mi[0].lower() or mi[1] == "decode") and cregs and isinstance(sv := regs.get(cregs[0]), str) and (raw := _b64(sv, cap)):
                    nxt = bytearray(raw)
        pending, pc = nxt, pc + step

    if inline and confirmed and not clinit:
        for data_arr, key_spec, width, coff in confirmed:
            if width == 1 and isinstance(data_arr, bytearray):
                _emit(_cxor(data_arr, key_spec if isinstance(key_spec, bytes) else bytes([key_spec & 0xFF])), "inline_xor", coff)
            elif width == 2 and isinstance(data_arr, list) and type(key_spec) is int:
                chars = [(c ^ key_spec) & 0xFFFF for c in data_arr]
                if not any(0xD800 <= c <= 0xDFFF for c in chars):
                    _emit("".join(chr(c) for c in chars).encode("utf-8"), "inline_xor", coff)


def deobfuscate_dex_bytes(
    dex_bytes: bytes, *, dex_name: str = "classes.dex", budget: DeobfBudget | None = None,
) -> tuple[tuple[DexStringRecord, ...], dict[str, Any]]:
    """Statically recover obfuscated strings from raw DEX bytes within hard budgets."""
    t0, b = time.monotonic(), (budget if budget is not None else DeobfBudget())
    if b.exhausted():
        return (), {"recovered_count": 0, "elapsed_ms": 0.0, "budget_exhausted": True}
    if (v := _DexView.open(dex_bytes)) is None:
        return (), {"recovered_count": 0, "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2), "budget_exhausted": False}
    sfields: dict[int, Any] = {}
    helpers: dict[int, tuple[str, Any]] = {}
    targets: list[tuple[str, int, str, int, tuple[int, ...]]] = []
    records: list[DexStringRecord] = []
    seen: set[tuple[str, str, str, int]] = set()

    for ci in range(v.cls_n):
        if b.exhausted():
            break
        c_idx, _, _, _, _, _, cd_off, sv_off = struct.unpack_from("<8I", v.data, v.cls_o + ci * 32)
        if not cd_off or cd_off >= v.size or (cdesc := v.type_desc(c_idx)) is None or (parsed := _class_data(v, cd_off)) is None:
            continue
        sf_ids, methods = parsed
        if sv_off and sv_off < v.size and sf_ids and (u := _uleb128(v.data, sv_off, v.size)):
            cnt, pos = u
            for i in range(min(cnt, len(sf_ids), 1024)):
                if (dec := _enc_val(v, pos, b.max_string_bytes)) is None:
                    break
                val, pos = dec
                if isinstance(val, (bytes, str, int)) and not isinstance(val, bool):
                    sfields[sf_ids[i]] = val
        for mid, coff in methods:
            if b.exhausted():
                break
            b.methods_scanned += 1
            if (code := v.read_code(coff, b.max_code_units)) is None or (mi := v.method_info(mid)) is None:
                continue
            ioff, words = code
            if mi[1] == "<clinit>":
                _scan_method(v, ioff, words, cdesc, mi[1], dex_name, sfields, helpers, b, seen, records, clinit=True, inline=False)
            if (h := _classify_helper(v, ioff, words, mi[2], mi[3], b.max_string_bytes)) is not None:
                helpers[mid] = h
            targets.append((cdesc, mid, mi[1], ioff, words))

    xor_bb = {m for m, (k, _) in helpers.items() if k == "xor_bb"}
    for mid, (hk, harg) in list(helpers.items()):
        if hk in ("xor_b_field", "b64_xor_s_field") and type(harg) is int:
            if (kb := _key_bytes(sfields.get(harg))):
                helpers[mid] = ("xor_b_key" if hk == "xor_b_field" else "b64_xor_s_key", kb)
            else:
                del helpers[mid]
        elif hk == "b64_maybe_ss":
            if isinstance(harg, tuple) and any(cm in xor_bb for cm in harg):
                helpers[mid] = ("b64_xor_ss", None)
            else:
                del helpers[mid]

    for cdesc, mid, m_name, ioff, words in targets:
        if b.budget_exhausted or b.recovered_count >= b.max_recovered or (b.deadline is not None and time.monotonic() >= b.deadline):
            b.budget_exhausted = True
            break
        _scan_method(v, ioff, words, cdesc, m_name, dex_name, sfields, helpers, b, seen, records, clinit=False, inline=(mid not in helpers))

    return tuple(records), {
        "recovered_count": len(records),
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "budget_exhausted": bool(b.budget_exhausted),
    }


__all__ = ["DeobfBudget", "deobfuscate_dex_bytes"]

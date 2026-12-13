"""Coverage only for the pinned compressed-pointer Dart AOT string cluster.

Read the isolate's first canonical String cluster, never the VM snapshot pool,
arbitrary rodata or Blutter text. Nothing decoded is indexed or classified.
See the plugin README for the compiler fixture and source anchors.
"""

from __future__ import annotations

import re
import struct

from .evidence import MAX_FILE

_SNAPSHOT = b"1ce86630892e2dca9a8543fdb8ed8e22"
_FLAGS = (b"product no-code_comments no-dwarf_stack_traces_mode dedup_instructions "
          b"no-tsan no-msan no-shared_data arm64 android compressed-pointers\0")
_VM = b"_kDartVmSnapshotData\0"
_ISOLATE = b"_kDartIsolateSnapshotData\0"
_MAX_CLUSTER_BYTES = 16 << 20
_MAX_OBJECTS = 262144
_MAX_STRINGS = 65536
_MAX_UNITS = 4096
_BASIC_HAN = re.compile(r"[\u4e00-\u9fff]")
# class_id.h: first typed-data CID 112, 14 groups of four, seven trailing IDs.
_NUM_PREDEFINED = 112 + 14 * 4 + 7


class _Gap(ValueError):
    """Only fixed codes escape the parser."""


def _check(condition: bool, reason: str = "invalid_layout") -> None:
    if not condition:
        raise _Gap(reason)


def _isolate(raw: bytes) -> tuple[int, int]:
    """Unique file-backed read-only isolate, no ELF name/decompression fallback."""
    _check(len(raw) <= MAX_FILE, "budget")
    _check(raw[:7] == b"\x7fELF\x02\x01\x01" and
           struct.unpack_from("<HHI", raw, 16) == (3, 183, 1), "unsupported_elf")
    ph, sh, _, ehsize, ps, pn, ss, sn = struct.unpack_from("<QQIHHHHH", raw, 32)
    _check((ehsize, ps, ss) == (64, 56, 64) and 0 < pn <= 64 and 0 < sn <= 128)
    _check(64 <= ph <= len(raw) - ps * pn and 64 <= sh <= len(raw) - ss * sn)
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, sh + i * ss) for i in range(sn)]
    dyn = [s for s in sections if s[1] == 11]  # SHT_DYNSYM
    _check(len(dyn) == 1, "snapshot_symbols")
    _, _, flags, _, start, size, link, _, _, entry = dyn[0]
    _check(flags == 2 and entry == 24 and size % entry == 0 and 0 < size <= 24 * 256)
    _check(start + size <= len(raw) and 0 < link < sn)
    _, kind, flags, _, names, length, *_ = sections[link]
    _check(kind == 3 and flags == 2 and length <= 65536 and names + length <= len(raw))
    loads = [struct.unpack_from("<IIQQQQQQ", raw, ph + i * ps) for i in range(pn)]
    found: dict[bytes, tuple[int, int, int]] = {}
    for pos in range(start, start + size, entry):
        name, info, other, index, addr, extent = struct.unpack_from("<IBBHQQ", raw, pos)
        _check(name < length)
        for key in (_VM, _ISOLATE):
            if not raw.startswith(key, names + name, names + length):
                continue
            _check(key not in found and info == 0x11 and other == 0 and 0 < index < sn,
                   "snapshot_symbols")
            _, kind, flags, va, off, span, *_ = sections[index]
            _check(kind == 1 and flags == 2 and off + span <= len(raw))
            _check(va <= addr and 0 < extent <= va + span - addr and addr % 64 == 0)
            base = off + addr - va
            _check(base >= max(ph + ps * pn, start + size, names + length))
            _check(base + extent <= sh or sh + ss * sn <= base)
            mappings = [p for p in loads if p[0] == 1 and p[3] < addr + extent
                        and addr < p[3] + p[6]]
            _check(len(mappings) == 1, "snapshot_mapping")
            _, mode, file, vaddr, _, backed, mem, _ = mappings[0]
            _check(mode == 4 and backed <= mem and file + backed <= len(raw)
                   and vaddr <= addr and addr + extent <= vaddr + backed
                   and file + addr - vaddr == base, "snapshot_mapping")
            found[key] = (base, extent, index)
    _check(len(found) == 2, "snapshot_symbols")
    vm, vm_size, section = found[_VM]
    iso, iso_size, iso_section = found[_ISOLATE]
    _check(section == iso_section and vm + vm_size <= iso)
    end = 0
    for base, extent in ((vm, vm_size), (iso, iso_size)):
        magic, length, kind = struct.unpack_from("<Iqq", raw, base)
        _check(magic == 0xDCDCF5F5 and kind == 3 and 52 + len(_FLAGS) < length + 4 <= extent)
        _check(raw.startswith(_SNAPSHOT + _FLAGS, base + 20), "unsupported_snapshot")
        end = base + length + 4
        # The aligned RO image is separate from the cluster stream.
        image = base + ((length + 4 + 63) & ~63)
        _check(image + 64 <= base + extent and not any(raw[end:image]))
        declared, = struct.unpack_from("<Q", raw, image)
        _check(image + declared == base + extent and not any(raw[image + 8:image + 64]))
        _check(declared % 16 == 0 and (base != iso or declared > 64))
    return iso + 52 + len(_FLAGS), end


class _Stream:
    def __init__(self, raw: bytes, offset: int, end: int) -> None:
        self.raw, self.pos, self.end = raw, offset, end

    def number(self, *, signed: bool = False, bits: int = 32) -> int:
        # Dart datastream.h terminates with bit 7 SET, unlike ordinary LEB128.
        value = 0
        previous = 0
        for shift in range(0, bits, 7):
            _check(self.pos < self.end)
            b = self.raw[self.pos]
            self.pos += 1
            if b >= 128:
                digit = b - (192 if signed else 128)
                if shift:
                    _check(not (digit == 0 and (not signed or not previous & 64)))
                    _check(not (signed and digit == -1 and previous & 64))
                value |= digit << shift
                if signed:
                    _check(-(1 << (bits - 1)) <= value < 1 << (bits - 1))
                else:
                    _check(value < 1 << bits)
                return value
            previous = b
            value |= b << shift
        raise _Gap("invalid_layout")

    def table(self, count: int, *, allow_excluded: bool = False) -> None:
        # Canonical set: two metadata slots, then a power-of-two bucket array.
        buckets, first = self.number() - 2, self.number()
        _check(0 < buckets <= 4 * _MAX_OBJECTS and not buckets & (buckets - 1))
        _check(first <= count and (allow_excluded or first == 0))
        occupied = 0
        for _ in range(first, count):
            occupied += 1 + self.number()
            _check(occupied <= buckets)


# Only the allocation forms exercised by the pinned compiler fixture. IDs
# are build-specific; unknown predefined kinds are never treated as instances.
_FIXED = {6, 7, 8, 9, 11, 12, 13, 35, 38, 39, 57, 62, 87, 92}
_LENGTHS = {17, 23, 24, 25, 28, 47, 90, 91, 93, 112, 132, 136}
_TABLES = {47, 49, 50, 51, 52, 93}
_FIRST = [(93, 66), (61, 66), (62, 66), (52, 2), (49, 66), (47, 2),
          (18, 0), (7, 0), (57, 66)]
_OTHER_FLAGS = {47: (), 49: (), 50: (66,), 51: (66,), 52: (), 57: (64,), 61: (),
                62: (), 87: (2,), 90: (0, 2), 91: (0, 2), 93: (64,)}


def _alloc(s: _Stream) -> tuple[int, list[int]]:
    base, total, clusters, instructions, data_offset = (s.number() for _ in range(5))
    _check(0 < base < total <= _MAX_OBJECTS and 0 < clusters <= 4096, "budget")
    _check(0 < instructions <= total and data_offset == 64, "unsupported_cluster")
    start = s.pos
    remaining = total - base
    previous = -1
    seen: set[tuple[int, bool]] = set()
    strings: list[int] = []
    for i in range(clusters):
        tag = s.number(signed=True)
        cid, flags = divmod(tag, 4096)
        canonical = bool(flags & 2)
        _check(0 < cid < 1 << 19 and flags in (0, 2, 64, 66))
        if cid < _NUM_PREDEFINED:
            _check((cid, flags) in _FIRST or flags in _OTHER_FLAGS.get(cid, (0,)),
                   "unsupported_cluster")
        _check((cid, canonical) not in seen)
        seen.add((cid, canonical))
        if (cid, flags) in _FIRST:
            order = _FIRST.index((cid, flags))
        else:
            order = len(_FIRST) + cid + (0 if canonical else 1 << 19)
        _check(order > previous and (i != 0 or order == 0), "unsupported_cluster")
        previous = order
        count = s.number()
        _check(0 < count <= remaining)
        if cid == 5:  # Class: predefined CIDs followed by application class count.
            _check(count <= _NUM_PREDEFINED)
            cids = {s.number(signed=True) for _ in range(count)}
            _check(len(cids) == count and min(cids) > 0 and max(cids) < _NUM_PREDEFINED)
            count += s.number()
        elif cid == 18:  # Code: state bits; deferred units unsupported.
            _check(count == instructions)
            for _ in range(count):
                s.number(signed=True)
            _check(s.number() == 0, "unsupported_cluster")
        elif cid == 61:  # Mint
            for _ in range(count):
                s.number(signed=True, bits=64)
        elif cid in _LENGTHS:
            if i == 0:
                _check(count <= _MAX_STRINGS, "budget")
                strings = [s.number() for _ in range(count)]
            else:
                for _ in range(count):
                    s.number()
        elif cid >= _NUM_PREDEFINED:
            _check(0 < s.number(signed=True) <= s.number(signed=True))
        elif cid not in _FIXED and cid not in _TABLES:
            raise _Gap("unsupported_cluster")
        if cid in _TABLES and canonical:
            s.table(count, allow_excluded=cid == 49)
        remaining -= count
        _check(remaining >= 0)
    _check(remaining == 0 and {(5, False), (18, False), (7, False)} <= seen)
    return start, strings


def _spans(s: _Stream, strings: list[int]) -> list[tuple[int, int]]:
    spans = []
    for encoded in strings:
        _check(s.number() == encoded, "string_length_mismatch")
        units, wide = divmod(encoded, 2)
        end = s.pos + (1 + wide) * units
        _check(end < s.end)
        if wide:
            _check(0 < units <= _MAX_UNITS, "budget")
            spans.append((s.pos, end))
        s.pos = end
    return spans


def unicode_coverage(raw: bytes) -> dict[str, str | int]:
    """No text, hashes, inferred uses or partial counts on rejected layouts."""
    try:
        start, end = _isolate(raw)
        _check(end - start <= _MAX_CLUSTER_BYTES, "budget")
        s = _Stream(raw, start, end)
        alloc, strings = _alloc(s)
        fill = s.pos
        spans = _spans(s, strings)  # validate *all* duplicate lengths before decoding
        han = 0
        for left, right in spans:
            value = raw[left:right].decode("utf-16-le", errors="strict")
            han += _BASIC_HAN.search(value) is not None
        return {"status": "partial", "reason": "canonical_isolate_only",
                "alloc_offset": alloc, "fill_offset": fill, "fill_end": s.pos,
                "canonical_strings": len(strings), "utf16le_objects": len(spans),
                "basic_han_objects": han}
    except _Gap as gap:
        return {"status": "unavailable", "reason": str(gap)}
    except UnicodeDecodeError:
        return {"status": "unavailable", "reason": "invalid_utf16le"}
    except struct.error:
        return {"status": "unavailable", "reason": "invalid_layout"}

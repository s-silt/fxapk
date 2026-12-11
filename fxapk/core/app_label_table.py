"""Bounded lookup of one directly named local string in a large Android resource table.

Unlike general ARSC analysis this never enumerates the global strings or materializes
every resource/configuration. It only consumes framing and individual sought entries.
"""
from __future__ import annotations

import re
from struct import error as StructError, unpack_from
from collections.abc import Iterator

import unicodedata
from typing import TypedDict

TABLE_CAP = 32 << 20
_MAX_TEXT = 96
_MAX_CONFIGS = 16
_LOCALE_KEY = re.compile(r"(?:manifest|default|zh(?:-Han[st])?(?:-r(?:[A-Z]{2}|[0-9]{3}))?)")
_MAX_CHUNKS = 16_384
_MAX_SPARSE_STEPS = 65_536


def _u16(buf: bytes, off: int) -> int:
    return unpack_from("<H", buf, off)[0]


def _u32(buf: bytes, off: int) -> int:
    return unpack_from("<I", buf, off)[0]


def _chunks(buf: bytes, start: int, end: int) -> Iterator[tuple[int, int, int, int]]:
    for _ in range(_MAX_CHUNKS):
        if start == end:
            return
        if start > end - 8:
            raise ValueError
        tag, hdr, size = unpack_from("<HHI", buf, start)
        if not 8 <= hdr <= size <= end - start or size % 4:
            raise ValueError
        yield tag, start, hdr, start + size
        start += size
    raise ValueError


def _string(buf: bytes, pool: int, end: int, index: int) -> str:
    if pool < 0 or pool > end - 28:
        raise ValueError
    tag, hdr, size, count, styles, flags, off, style_off = unpack_from("<HH6I", buf, pool)
    if (tag != 1 or hdr != 28 or not hdr <= size <= end - pool or index >= count
            or hdr + 4 * (count + styles) > off or off > (style_off or size) or (style_off or size) > size):
        raise ValueError
    p = pool + off + _u32(buf, pool + hdr + 4 * index)
    stop = pool + (style_off or size)
    utf8 = bool(flags & 0x100)
    unit = 1 if utf8 else 2

    def length(pos: int) -> tuple[int, int]:
        if pos + unit > stop:
            raise ValueError
        n = buf[pos] if utf8 else _u16(buf, pos)
        high = 1 << (8 * unit - 1)
        if n & high:
            if pos + 2 * unit > stop:
                raise ValueError
            tail = buf[pos + 1] if utf8 else _u16(buf, pos + 2)
            return ((n & (high - 1)) << (unit * 8)) + tail, pos + 2 * unit
        return n, pos + unit

    units, p = length(p)
    if units > 192:
        raise ValueError
    n, p = length(p) if utf8 else (units * 2, p)
    if n > 768 or p + n + unit > stop or any(buf[p + n:p + n + unit]):
        raise ValueError
    text = buf[p:p + n].decode("utf-8" if utf8 else "utf-16-le", "strict")
    if len(text.encode("utf-16-le")) != 2 * units:
        raise ValueError
    return text


def _locale(buf: bytes, pos: int, header: int) -> str | None:
    n = _u32(buf, pos + 20)
    if not 28 <= n <= 256 or n + 20 != header:
        raise ValueError
    raw = buf[pos + 24:pos + header]  # skip config.size
    if not any(raw):
        return "default"
    lang, region = raw[4:6], raw[6:8]
    script_raw = raw[32:36].rstrip(bytes(1))
    if (lang != b"zh" or any(raw[:4]) or any(raw[8:32]) or any(raw[36:])
            or script_raw not in (b"", b"Hans", b"Hant")):
        return None
    locale = "zh" + ("-" + script_raw.decode("ascii") if script_raw else "")
    if region == bytes(2):
        return locale
    return locale + "-r" + region.decode("ascii") if re.fullmatch(b"[A-Z]{2}", region) else None


def _entry(buf: bytes, pos: int, hdr: int, end: int, index: int) -> int | None:
    flags = buf[pos + 9]
    n, start = unpack_from("<II", buf, pos + 12)
    step = 2 if flags == 2 else 4
    if flags not in (0, 1, 2) or n > 65536 or not hdr + n * step <= start <= end - pos:
        raise ValueError
    offsets = pos + hdr
    if flags == 1:  # sparse: reject unordered/duplicate IDs before resolving
        if n > 4096:
            raise ValueError
        prev = -1
        for k in range(n):
            value = _u16(buf, offsets + 4 * k)
            if value <= prev:
                raise ValueError
            prev = value
        lo, hi = 0, n
        while lo < hi:
            mid = (lo + hi) // 2
            if _u16(buf, offsets + 4 * mid) < index:
                lo = mid + 1
            else:
                hi = mid
        if lo == n or _u16(buf, offsets + 4 * lo) != index:
            return None
        off = _u16(buf, offsets + 4 * lo + 2) * 4
    else:
        if index >= n:
            return None
        val = _u16(buf, offsets + index * 2) if flags else _u32(buf, offsets + index * 4)
        if val == (0xffff if flags else 0xffffffff):
            return None
        off = val * 4 if flags else val
    at = pos + start + off
    if off % 4 or at > end - 8:
        raise ValueError
    size, eflags, val = unpack_from("<HHI", buf, at)
    if eflags & 1:
        return None
    if eflags & 8:
        return val if eflags >> 8 == 3 else None
    if size != 8 or at > end - 16:
        raise ValueError
    width, zero, kind, val = unpack_from("<HBBI", buf, at + 8)
    return val if (width, zero, kind) == (8, 0, 3) else None


def direct_application_labels(data: bytes, label: str, package: str) -> dict[str, str]:
    """Only same-package direct string values; missing, ambiguous or malformed stays unknown."""
    rid = re.fullmatch(r"@(?:0[xX])?([a-fA-F0-9]{8})", label)
    if not package or not rid or not 12 <= len(data) <= TABLE_CAP:
        return {}
    res = int(rid[1], 16)
    try:
        tag, header, sz, num = unpack_from("<HHII", data)
        if (tag, header, sz) != (2, 12, len(data)) or not 1 <= num <= 4:
            return {}
        top = list(_chunks(data, 12, len(data)))
        pools = [(p, e) for t, p, _, e in top if t == 1]
        pkgs = [(p, h, e) for t, p, h, e in top if t == 0x0200]
        if len(pools) != 1 or len(pkgs) != num:
            return {}
        matches = [(p, h, e) for p, h, e in pkgs if h >= 284 and _u32(data, p + 8) == res >> 24]
        if len(matches) != 1:
            return {}
        p, h, end = matches[0]
        if h not in (284, 288) or data[p + 12:p + 268].decode("utf-16-le").rstrip(chr(0)) != package:
            return {}
        type_id = ((res >> 16) & 255) - (_u32(data, p + 284) if h == 288 else 0)
        type_pool = _u32(data, p + 268)
        if type_id <= 0 or type_pool < h or _string(data, p + type_pool, end, type_id - 1) != "string":
            return {}
        found: dict[str, str] = {}
        sparse_steps = _MAX_SPARSE_STEPS
        for tag, pos, hdr, stop in _chunks(data, p + h, end):
            if tag != 0x0201:
                continue
            if hdr < 48:
                return {}
            if data[pos + 8] != type_id:
                continue
            loc = _locale(data, pos, hdr)
            if not loc:
                continue
            if data[pos + 9] == 1:
                # Sparse offset validation is linear: bound cumulative work
                # across configurations, even when none resolves the ID.
                sparse_steps -= _u32(data, pos + 12)
                if sparse_steps < 0:
                    return {}
            val = _entry(data, pos, hdr, stop, res & 0xffff)
            if val is None:
                continue
            name = display_label(_string(data, *pools[0], val))
            if name:
                if loc in found or len(found) >= 16:
                    return {}
                found[loc] = name
        return dict(sorted(found.items()))
    except (UnicodeError, ValueError, IndexError, StructError):
        return {}


def display_label(raw: object) -> str:
    """Keep spelling for human review; reject overlong/control/reference values."""
    if not _short_text(raw) or not isinstance(raw, str):
        return ""
    return " ".join(unicodedata.normalize("NFC", raw).split())


def decode_application_labels(value: object) -> dict[str, str]:
    """Validate metadata-only Android labels at the APK worker boundary."""
    if value is None:
        return {}
    if not isinstance(value, dict) or not 1 <= len(value) <= _MAX_CONFIGS:
        raise ValueError("parser_invalid_response:application_labels")
    if any(
        not isinstance(key, str) or _LOCALE_KEY.fullmatch(key) is None
        or not isinstance(label, str) or not label or display_label(label) != label
        for key, label in value.items()
    ):
        raise ValueError("parser_invalid_response:application_labels")
    return dict(value)


def _short_text(raw: object) -> str:
    if not isinstance(raw, str) or not 0 < len(raw) <= _MAX_TEXT:
        return ""
    if any(unicodedata.category(ch).startswith("C") for ch in raw):
        return ""
    text = " ".join(unicodedata.normalize("NFKC", raw).casefold().split())
    return text if 0 < len(text) <= _MAX_TEXT and not text.startswith(("@", "?")) else ""

class LabelRecord(TypedDict):
    declaration: str
    labels: dict[str, str]


def label_declaration(raw: object) -> str:
    """Canonical declaration, not proof that a resource is actually readable."""
    rid = re.fullmatch(r"@(?:0[xX])?([a-fA-F0-9]{8})", raw) if isinstance(raw, str) else None
    return ("@0x" + rid[1].lower()) if rid else display_label(raw)


def decode_label_record(raw: object) -> LabelRecord | None:
    """A worker record binds a bounded value set to one manifest declaration."""
    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) != {"declaration", "labels"}:
        raise ValueError("parser_invalid_response:application_labels")
    decl = raw["declaration"]
    if not isinstance(decl, str) or not decl or label_declaration(decl) != decl:
        raise ValueError("parser_invalid_response:application_labels")
    labels = decode_application_labels(raw["labels"])
    if not labels or ("manifest" in labels if decl.startswith("@") else labels != {"manifest": decl}):
        raise ValueError("parser_invalid_response:application_labels")
    return {"declaration": decl, "labels": labels}

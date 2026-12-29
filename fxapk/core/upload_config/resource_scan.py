"""Bounded resource-format checks. No raw property values or unbound URLs are retained."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from fxapk.core.macho_static import parse_macho
from .model import Row, add, gap, sha, target

MAX_IMAGES = 48
MAX_IMAGE = 128 << 20
MAX_TEXT_RECORDS = 128
_URLS = re.compile(rb"""https?://[^\x00-\x20<>"'\\]{1,2049}""", re.I)
_WIDE_URLS = re.compile(
    rb"""h\x00t\x00t\x00p\x00(?:s\x00)?:\x00/\x00/\x00(?:(?!["'<>\\])[\x21-\x7e]\x00){1,2049}""",
    re.I,
)
_IP = re.compile(rb"(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\w.])")
_ASSIGNMENT = re.compile(
    r"""(?:^|[\0{\s,;])["']?([A-Za-z_][A-Za-z0-9_.-]{1,95})["']?\s*[:=]\s*["']?$"""
)
_PROPERTY_ESCAPE = re.compile(r"\\(u[0-9A-Fa-f]{4}|.)")
_MAGICS = {
    b"\xcf\xfa\xed\xfe",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xfe\xed\xfa\xce",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
}


def _unescape(value: str) -> str:
    def repl(m: re.Match[str]) -> str:
        text = m[1]
        if text.startswith("u"):
            if len(text) != 5:
                raise ValueError()
            return chr(int(text[1:], 16))
        return {"t": "\t", "r": "\r", "f": "\f", "n": "\n"}.get(text, text)

    return _PROPERTY_ESCAPE.sub(repl, value)


def _pair(line: str) -> tuple[str, str]:
    i = 0
    while i < len(line):
        if line[i] == "\\":
            i += 2
        elif line[i] in " \t\f:=":
            break
        else:
            i += 1
    rest = line[i:].lstrip(" \t\f")
    if rest.startswith((":", "=")):
        rest = rest[1:].lstrip(" \t\f")
    return _unescape(line[:i]), _unescape(rest)


def properties(data: bytes) -> tuple[dict[str, str], int]:
    """Java logical lines, odd-backslash continuation, escaped keys and separators."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("latin-1")
    out: dict[str, str] = {}
    parts: list[str] = []
    joins = 0
    for raw in re.split(r"\r\n?|\n", text):
        line = raw.lstrip(" \t\f")
        if not parts and (not line or line.startswith(("!", "#"))):
            continue
        if (len(line) - len(line.rstrip("\\"))) % 2:
            parts.append(line[:-1])
            joins += 1
            continue
        parts.append(line)
        logical = "".join(parts)
        parts.clear()
        if re.match(r"^https?://", logical, re.I):
            continue
        key, value = _pair(logical)
        if key in out or len(out) >= 65536:
            raise ValueError()
        out[key] = value.strip("\"'")
    if parts:
        raise ValueError()
    return out, joins


def text_receipt(result: Row, name: str, data: bytes, fmt: str, keys: int, joins: int = 0) -> None:
    rows = result.setdefault("text_resources", [])
    if len(rows) >= MAX_TEXT_RECORDS:
        result["other_text_records"] = result.get("other_text_records", 0) + 1
        return
    rows.append(
        {
            "member": name,
            "sha256": sha(data),
            "bytes_read": len(data),
            "format": fmt,
            "fields": keys,
            "continuations": joins,
            "url_count": sum(1 for _ in _URLS.finditer(data)),
        }
    )


def is_image(head: bytes) -> bool:
    return head[:4] in _MAGICS


def _scan_locations(data: bytes, result: Row, row: Row) -> None:
    from .resources import _purpose

    total = 0
    for pattern, codec, unit in (
        (_URLS, "ascii", 1),
        (_WIDE_URLS, "utf-16le", 2),
        (_IP, "ascii", 1),
    ):
        for match in pattern.finditer(data):
            if total >= 65536:
                row["status"] = "partial"
                gap(result, "native_location_limit")
                return
            total += 1
            if pattern is _IP:
                try:
                    ipaddress.IPv4Address(match[0].decode("ascii"))
                except ipaddress.AddressValueError:
                    # Four-component version numbers also match the lexical pattern.
                    row["rejected_ipv4_literals"] = row.get("rejected_ipv4_literals", 0) + 1
                    continue
                row["ipv4_literals"] += 1
            else:
                row["url_literals"] += 1
            # A separate symbol or nearby URL is not evidence of an assignment.
            # Accept only one contiguous, named wallet upload property.
            before = data[max(0, match.start() - unit * 144) : match.start()]
            field = _ASSIGNMENT.search(before.decode(codec, errors="replace"))
            if not field:
                continue
            purpose = _purpose((field[1],))
            if purpose not in ("mnemonic", "private_key"):
                continue
            try:
                value = match[0].decode(codec)
            except UnicodeDecodeError:
                row["status"] = "partial"
                gap(result, "native_assignment_encoding")
                continue
            if pattern is _IP and data[match.end() : match.end() + 1] == b":":
                port = re.match(rb":([0-9]{1,5})(?![0-9])", data[match.end() : match.end() + 7])
                if not port:
                    continue
                value += port[0].decode("ascii")
            if not target(value, allow_literal=True):
                continue
            row["wallet_assignments"] += 1
            add(
                result,
                value,
                purpose,
                "config",
                row["member"],
                row["sha256"],
                format="macho_assignment",
                field_index=total,
                offset=match.start(),
            )
    row["bytes_screened"] = len(data)


def scan_image(result: Row, name: str, data: bytes) -> None:
    """Walk Mach-O load commands, then check the complete member for literal assignments."""
    image = parse_macho(data, extract_strings=False)
    row: dict[str, Any] = {
        "member": name,
        "sha256": sha(data),
        "size": len(data),
        "format": "macho",
        "arch": image.selected_arch,
        "filetype": image.filetype,
        "is_fat": image.is_fat,
        "encrypted": image.is_encrypted,
        "segments": len(image.segments),
        "sections": sum(len(s.get("sections", [])) for s in image.segments),
        "dependencies": len(image.dylibs),
        "bytes_screened": 0,
        "url_literals": 0,
        "ipv4_literals": 0,
        "wallet_assignments": 0,
        "status": "complete",
        "scope": "macho_structure_and_literal_assignments",
    }
    result.setdefault("large_images", []).append(row)
    if not image.ok or image.errors or not image.segments:
        row["status"] = "partial"
        gap(result, "native_image_invalid")
        return
    if image.is_encrypted or image.is_fat or image.warnings:
        row["status"] = "partial"
        if image.is_encrypted:
            gap(result, "native_encrypted_ranges")
        if image.is_fat:
            gap(result, "native_selected_slice_only")
        if image.warnings:
            gap(result, "native_image_warning")
    _scan_locations(data, result, row)

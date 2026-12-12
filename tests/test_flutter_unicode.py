"""Pinned Dart cluster grammar, inert only. No compiler required on CI."""

from __future__ import annotations

import importlib
from pathlib import Path
import struct

import pytest


@pytest.fixture
def parser(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "plugins/fxapk-flutter/src"))
    return importlib.import_module("fxapk_flutter.aot_unicode")


def _n(value: int, *, signed: bool = False) -> bytes:
    parts = bytearray()
    limit = 64 if signed else 128
    while not -limit <= value < limit:
        parts.append(value & 127)
        value >>= 7
    parts.append(value + (192 if signed else 128))
    return bytes(parts)


def _tag(cid: int, flags: int, count: int) -> bytes:
    return _n(cid * 4096 + flags, signed=True) + _n(count)


def _snapshot(data: bytes, image: int = 64) -> bytes:
    profile = (b"1ce86630892e2dca9a8543fdb8ed8e22"
               b"product no-code_comments no-dwarf_stack_traces_mode dedup_instructions "
               b"no-tsan no-msan no-shared_data arm64 android compressed-pointers\0")
    stream = struct.pack("<Iqq", 0xDCDCF5F5, 16 + len(profile) + len(data), 3) + profile + data
    return stream + bytes(-len(stream) % 64) + struct.pack("<Q", image) + bytes(image - 8)


def _elf(*, wide: bytes = "星空🌙".encode("utf-16-le"), tag: int = 7,
         gap: int = 0, extra: bytes = b"", tail: bytes = b"\x82!") -> bytes:
    # Deliberately reduced alloc table, using the compiler's canonical tag bytes.
    leng = 1 + len(wide)
    alloc = (b"\x42\x20\xd7\x83" + _n(leng) + b"\x84\x82"
             + _n(66) + _n(0) + _n(gap) + _n(0) + _n(0)
             + _tag(18, 0, 1) + b"\xc5\x80" + _tag(tag, 0, 1)
             + _tag(5, 0, 1) + b"\xc4\x81" + extra)
    fill = _n(leng) + wide + b"\x84" + "山".encode("utf-16-le") + tail
    body = b"\x81\x88\x84\x81\xc0" + alloc + fill + b"\x80"
    # VM and trailing rodata contain unrelated text, never eligible.
    vm = _snapshot("不相关".encode("utf-16-le"))
    iso = _snapshot(body, image=80)
    raw = bytearray(0x800 + len(iso))
    raw[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQIHHHHHH", raw, 16, 3, 183, 1, 0, 64, 256, 0, 64, 56, 1, 64, 4, 0)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 4, 0, 0x1000, 0, len(raw), len(raw), 4096)
    names = b"\0_kDartVmSnapshotData\0_kDartIsolateSnapshotData\0"
    raw[512:512 + len(names)] = names
    for i, kind, off, size, link, ent in ((1, 3, 512, len(names), 0, 0),
                                          (2, 11, 576, 72, 1, 24),
                                          (3, 1, 704, len(raw) - 704, 0, 0)):
        struct.pack_into("<IIQQQQIIQQ", raw, 256 + i * 64, 0, kind, 2, 0x1000 + off, off,
                         size, link, 0, 8, ent)
    for i, name, off, data in ((1, 1, 704, vm), (2, names.index(b"_kDartIsolate"), 1024, iso)):
        struct.pack_into("<IBBHQQ", raw, 576 + i * 24, name, 17, 0, 3, 0x1000 + off, len(data))
        raw[off:off + len(data)] = data
    raw[-6:] = "无关项".encode("utf-16-le")
    return bytes(raw)


def test_only_structural_wide_objects_and_no_raw_values(parser):
    raw = _elf()
    result = parser.unicode_coverage(raw)
    offset = raw.index("星空🌙".encode("utf-16-le"))
    assert result == {"status": "partial", "reason": "canonical_isolate_only",
                      "alloc_offset": raw.index(b"\x42\x20\xd7\x83"),
                      "fill_offset": offset - 1, "fill_end": offset + 13,
                      "canonical_strings": 3, "utf16le_objects": 1, "basic_han_objects": 1}
    assert parser.unicode_coverage(_elf(wide="🌙".encode("utf-16-le")))["basic_han_objects"] == 0
    assert parser.unicode_coverage(_elf(wide=b"\0\0" * 128))["utf16le_objects"] == 1
    assert parser.unicode_coverage(_elf(wide=b"\0\0" * 4096))["utf16le_objects"] == 1


@pytest.mark.parametrize(("options", "reason"), [
    ({"wide": b"\0\xd8"}, "invalid_utf16le"),
    ({"wide": b"\0\xdc"}, "invalid_utf16le"),
    ({"wide": b"A\0" * 4097}, "budget"),
    ({"tag": 42}, "unsupported_cluster"),
    ({"gap": 64}, "invalid_layout"),
    ({"extra": b"\x88"}, "string_length_mismatch"),
    ({"tail": b"\x84!"}, "string_length_mismatch"),
    ({"tail": b"\x02\x80!"}, "invalid_layout"),
    ({"tail": b"\0" * 5}, "invalid_layout"),
    ({"tail": b""}, "string_length_mismatch"),
])
def test_gap_never_includes_partial_counts(parser, options, reason):
    assert parser.unicode_coverage(_elf(**options)) == {"status": "unavailable", "reason": reason}


@pytest.mark.parametrize(("offset", "fmt", "value"), [
    (5, "B", 2), (18, "H", 62), (56, "H", 1000), (60, "H", 0),
    (68, "I", 5), (96, "Q", 1100), (104, "Q", 1100),
    (256 + 128 + 32, "Q", 73), (256 + 192 + 8, "Q", 6),
    (624, "I", 1), (630, "H", 2), (632, "Q", 0x1300), (640, "Q", 53),
    (704 + 20, "B", 0), (960, "Q", 80), (972, "B", 2), (1024, "I", 0), (1028, "Q", 99999),
    (1036, "Q", 1), (1044, "B", 0), (1076, "B", 0),
])
def test_bad_elf_or_snapshot_must_abstain(parser, offset, fmt, value):
    raw = bytearray(_elf())
    struct.pack_into("<" + fmt, raw, offset, value)
    assert parser.unicode_coverage(bytes(raw))["status"] == "unavailable"


def test_ambiguous_load_or_partial_input(parser):
    raw = bytearray(_elf())
    raw[120:176] = raw[64:120]
    struct.pack_into("<H", raw, 56, 2)
    assert parser.unicode_coverage(bytes(raw))["reason"] == "snapshot_mapping"
    original = _elf()
    for n in range(len(original)):
        assert parser.unicode_coverage(original[:n])["status"] == "unavailable"


@pytest.mark.parametrize("limit", ["_MAX_CLUSTER_BYTES", "_MAX_STRINGS", "_MAX_OBJECTS", "MAX_FILE"])
def test_resource_limits_are_explicit_gaps(parser, monkeypatch, limit):
    monkeypatch.setattr(parser, limit, 1)
    assert parser.unicode_coverage(_elf()) == {"status": "unavailable", "reason": "budget"}

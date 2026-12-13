"""Pinned Dart cluster grammar, inert only. No compiler required on CI."""

from __future__ import annotations

import importlib
import json
from pathlib import Path
import struct
import sys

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


def test_basic_han_counts_objects_after_full_strict_decode(parser):
    for text, count in (("\u4dff\ua000\U00020000", 0), ("\0\u4e00", 1),
                        ("\u3000" * 4095 + "\u9fff", 1), ("\u4e00\u9fff", 1)):
        assert parser.unicode_coverage(_elf(wide=text.encode("utf-16-le")))["basic_han_objects"] == count
    # A match before a broken surrogate must not bypass decoding the whole object.
    assert parser.unicode_coverage(_elf(wide=b"\x00\x4e\x00\xd8")) == {
        "status": "unavailable", "reason": "invalid_utf16le",
    }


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


@pytest.fixture
def unicode_cli(parser, monkeypatch):
    import socket
    import subprocess

    import typer
    from typer.testing import CliRunner

    pytest.importorskip("elftools")
    plugin = importlib.import_module("fxapk_flutter.plugin")
    runtime = importlib.import_module("fxapk_flutter.runtime")

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected toolchain, subprocess or network operation")

    for module, names in ((socket, ("socket", "getaddrinfo", "create_connection")),
                          (subprocess, ("Popen",)), (runtime, ("run_owned", "configuration")),
                          (plugin, ("analyze", "capabilities"))):
        for name in names:
            monkeypatch.setattr(module, name, forbidden)
    app = typer.Typer()
    plugin.plugin_factory().register_cli(app)

    def invoke(*args, expected_exit=1):
        result = CliRunner().invoke(app, ["flutter", "unicode-coverage", *map(str, args)])
        assert result.exit_code == expected_exit, result.exception
        return json.loads(result.output)

    return plugin, invoke


def test_unicode_cli_rejects_without_local_reader(unicode_cli, monkeypatch):
    from fxapk.core import atomic

    plugin, invoke = unicode_cli
    monkeypatch.delattr(atomic, "pin_windows_directory")
    monkeypatch.setattr(plugin, "platform", "linux")
    assert invoke("private") == {"status": "unavailable", "reason": "unsupported_platform"}
    monkeypatch.setattr(plugin, "platform", "win32")
    assert invoke("private") == {"status": "unavailable", "reason": "unsupported_core"}
    assert invoke("private", "extra", expected_exit=2) == {
        "status": "unavailable", "reason": "invalid_arguments",
    }


@pytest.mark.skipif(sys.platform != "win32", reason="Windows local volume pins")
def test_unicode_cli_uses_pinned_input_without_toolchain(unicode_cli, tmp_path, monkeypatch):
    from fxapk.core import bounded_io

    plugin, invoke = unicode_cli
    source = tmp_path / "synthetic-input.so"
    source.write_bytes(_elf())
    read = bounded_io.read_limited

    def check_pin(stream, limit):
        with pytest.raises(PermissionError):
            source.rename(tmp_path / "replacement.so")
        return read(stream, limit)

    monkeypatch.setattr(bounded_io, "read_limited", check_pin)
    summary = {"status": "partial", "reason": "canonical_isolate_only",
               "canonical_strings": 3, "utf16le_objects": 1, "basic_han_objects": 1}
    assert invoke(source, expected_exit=0) == summary
    assert plugin._unicode_summary(str(source)) == summary
    assert list(tmp_path.iterdir()) == [source] and source.read_bytes() == _elf()
    source.write_bytes(_elf(wide=b"\0\xd8"))
    assert invoke(source) == {"status": "unavailable", "reason": "invalid_utf16le"}


@pytest.mark.skipif(sys.platform != "win32", reason="Windows local volume pins")
def test_unicode_cli_no_path_errors_or_unpinned_fallback(unicode_cli, tmp_path, monkeypatch):
    import _winapi
    import ctypes

    from fxapk.core import bounded_io

    _, invoke = unicode_cli
    directory = tmp_path / "real"
    directory.mkdir()
    source = directory / "synthetic.so"
    source.write_bytes(_elf())
    alias = tmp_path / "redirected"
    _winapi.CreateJunction(str(directory), str(alias))
    rejected = {"status": "unavailable", "reason": "input_unavailable"}
    assert invoke(alias / source.name) == rejected
    assert invoke(directory) == rejected
    assert invoke(directory / "missing.so") == rejected
    with monkeypatch.context() as patch:
        patch.setattr(ctypes.windll.kernel32, "GetDriveTypeW", lambda _: 2)
        assert invoke(source) == rejected
    monkeypatch.setattr(bounded_io, "read_limited", lambda stream, limit: b"")
    assert invoke(source) == {"status": "unavailable", "reason": "input_changed"}
    monkeypatch.setattr(importlib.import_module("fxapk_flutter.evidence"), "MAX_FILE", 1)
    assert invoke(source) == {"status": "unavailable", "reason": "budget"}

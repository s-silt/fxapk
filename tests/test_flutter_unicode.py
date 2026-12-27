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


def _build_multi_string_elf(
    strings: list[tuple[bytes, bool]],
    *,
    snapshot: bytes = b"1ce86630892e2dca9a8543fdb8ed8e22",
    flags: bytes = (
        b"product no-code_comments no-dwarf_stack_traces_mode dedup_instructions "
        b"no-tsan no-msan no-shared_data arm64 android compressed-pointers\0"
    ),
    string_cid: int = 93,
    cluster0_flags: int = 66,
    div2: bool = False,
    min_size: int = 0,
) -> bytes:
    """Build a synthetic ARM64 Dart AOT ELF containing arbitrary canonical strings."""
    encoded_lengths: list[int] = []
    fill_parts = bytearray()
    for payload, is_wide in strings:
        units = len(payload) // 2 if is_wide else len(payload)
        encoded = (units << 1) | (1 if is_wide else 0)
        encoded_lengths.append(encoded)
        fill_parts.extend(_n(encoded))
        fill_parts.extend(payload)

    count = len(strings)
    buckets = 1
    while buckets <= count + 2:
        buckets <<= 1
    table_bytes = bytearray(_n(buckets + 2) + _n(0))
    for _ in range(count):
        table_bytes.extend(_n(0))

    if div2:
        def make_tag(cid: int, fl: int, cnt: int) -> bytes:
            return _n(cid * 2 + fl, signed=True) + _n(cnt)
    else:
        def make_tag(cid: int, fl: int, cnt: int) -> bytes:
            return _n(cid * 4096 + fl, signed=True) + _n(cnt)

    alloc = bytearray()
    alloc.extend(make_tag(string_cid, cluster0_flags, count))
    for encoded in encoded_lengths:
        alloc.extend(_n(encoded))
    alloc.extend(table_bytes)
    # Code (18), Function (7), Class (5) required clusters; total = base(1) + count + 1 + 1 + 2
    alloc.extend(make_tag(18, 0, 1) + _n(5, signed=True) + _n(0))
    alloc.extend(make_tag(7, 0, 1))
    alloc.extend(make_tag(5, 0, 1) + _n(4, signed=True) + _n(1))

    total = 1 + count + 1 + 1 + 2
    header = _n(1) + _n(total) + _n(4) + _n(1) + _n(64)
    body = header + bytes(alloc) + bytes(fill_parts) + b"\x80"

    def make_snap(data: bytes, image: int = 64) -> bytes:
        profile = snapshot + flags
        stream = struct.pack("<Iqq", 0xDCDCF5F5, 16 + len(profile) + len(data), 3) + profile + data
        return stream + bytes(-len(stream) % 64) + struct.pack("<Q", image) + bytes(image - 8)

    vm = make_snap("不相关".encode("utf-16-le"))
    iso = make_snap(body, image=80)
    iso_off = (704 + len(vm) + 63) & ~63
    raw = bytearray(max(iso_off + len(iso) + 64, min_size))
    raw[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQIHHHHHH", raw, 16, 3, 183, 1, 0, 64, 256, 0, 64, 56, 1, 64, 4, 0)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 4, 0, 0x1000, 0, len(raw), len(raw), 4096)
    names = b"\0_kDartVmSnapshotData\0_kDartIsolateSnapshotData\0"
    raw[512 : 512 + len(names)] = names
    for i, kind, off, size, link, ent in (
        (1, 3, 512, len(names), 0, 0),
        (2, 11, 576, 72, 1, 24),
        (3, 1, 704, len(raw) - 704, 0, 0),
    ):
        struct.pack_into(
            "<IIQQQQIIQQ", raw, 256 + i * 64, 0, kind, 2, 0x1000 + off, off, size, link, 0, 8, ent
        )
    for i, name, off, data in (
        (1, 1, 704, vm),
        (2, names.index(b"_kDartIsolate"), iso_off, iso),
    ):
        struct.pack_into("<IBBHQQ", raw, 576 + i * 24, name, 17, 0, 3, 0x1000 + off, len(data))
        raw[off : off + len(data)] = data
    return bytes(raw)


def test_extract_onebyte_and_twobyte_urls_and_sdk_filtering(parser):
    strings = [
        # Valid OneByteString URLs (embedded prose period trimmed + http/https/ws/wss + RFC 5737 IP)
        (b"Endpoint: https://api.portal-alpha.test/v1/login.", False),
        (b"http://203.0.113.42:8080/health", False),
        (b"wss://push.portal-alpha.test/ws?v=1", False),
        (b"ws://198.51.100.7/live", False),
        # Valid TwoByteString URL embedded beside Chinese text
        ("主接口 https://cdn.example.invalid/cfg/app.json，请勿泄露".encode("utf-16-le"), True),
        # SDK / boilerplate URLs that MUST be excluded
        (b"https://dart.dev/diagnostics/demo", False),
        (b"https://api.flutter.dev/flutter/widgets/Widget-class.html", False),
        (b"https://docs.flutter.dev/testing", False),
        (b"https://pub.dev/packages/http", False),
        (b"https://www.w3.org/2000/svg", False),
        (b"http://schemas.android.com/apk/res/android", False),
        (b"https://ns.adobe.com/xap/1.0/", False),  # leak-scan: allow public XML/XMP exclusion test fixture
        (b"https://www.unicode.org/reports/tr29/", False),  # leak-scan: allow public Unicode exclusion test fixture
        (b"https://github.com/flutter/flutter/issues/1", False),
        (b"https://github.com/dart-lang/sdk/issues/2", False),
        # Rejected private/loopback/CGNAT/mapped-v6/placeholder/control/userinfo/single-label URLs
        (b"http://127.0.0.1:8080/debug", False),  # RFC 1122 loopback branch; RFC 5737 TEST-NET is admitted as synthetic public IP
        (b"http://192.168.1.10/admin", False),  # RFC 1918 class-C private branch; RFC 5737 cannot trigger is_private rejection
        (b"http://10.0.0.5/internal", False),  # RFC 1918 class-A private branch; RFC 5737 cannot trigger is_private rejection
        (b"http://100.64.0.1/cgnat", False),  # RFC 6598 CGNAT non-global branch; RFC 5737 cannot trigger CGNAT rejection
        (b"http://[::ffff:127.0.0.1]/v6loop", False),  # IPv4-mapped IPv6 loopback unwrap branch; RFC 5737 cannot trigger loopback rejection
        (b"https://localhost/api", False),
        (b"https://user:pass@secret.example.test/api", False),
        (b"https://api.example.test/%s/login", False),
        (b"https://api.example.test/%s1/login", False),
        (b"https://api.example.test/%1$s/login", False),
        (b"https://api.example.test/%02d/v1", False),
        (b"https://api.example.test/%.2f/v1", False),
        (b"https://api.example.test/${host}/v1", False),
        (b"https://api.example.test/{0}/v1", False),
        ("https://api.example.test/path\x81ctrl".encode("utf-16-le"), True),
        ("https://api.example.test/path\u202eexe".encode("utf-16-le"), True),
        (b"https://singlelabel/path", False),
    ]
    raw = _build_multi_string_elf(strings)
    result = parser.extract_aot_static_candidates(raw)
    assert result["available"] is True
    assert result["urls"] == [
        "https://api.portal-alpha.test/v1/login",
        "http://203.0.113.42:8080/health",
        "wss://push.portal-alpha.test/ws?v=1",
        "ws://198.51.100.7/live",
        "https://cdn.example.invalid/cfg/app.json",
    ]


def test_extract_chinese_business_terms_and_icu_material_filtering(parser):
    strings = [
        # Legitimate readable Chinese business phrases (Simplified & Traditional)
        ("在线客服中心".encode("utf-16-le"), True),
        ("账户安全设置".encode("utf-16-le"), True),
        ("邀请码绑定".encode("utf-16-le"), True),
        ("USDT充值通道".encode("utf-16-le"), True),
        ("帳戶安全設定".encode("utf-16-le"), True),
        # ICU / CLDR / MaterialLocalizations boilerplate MUST be filtered out
        ("星期一".encode("utf-16-le"), True),
        ("周日".encode("utf-16-le"), True),
        ("十二月".encode("utf-16-le"), True),
        ("上午".encode("utf-16-le"), True),
        ("下午".encode("utf-16-le"), True),
        ("今天".encode("utf-16-le"), True),
        ("刚刚".encode("utf-16-le"), True),
        ("中国标准时间".encode("utf-16-le"), True),
        ("太平洋夏令时".encode("utf-16-le"), True),
        ("公元前".encode("utf-16-le"), True),
        ("GMT+08:00 标准".encode("utf-16-le"), True),
        ("返回".encode("utf-16-le"), True),
        ("关闭".encode("utf-16-le"), True),
        ("取消".encode("utf-16-le"), True),
        ("确定".encode("utf-16-le"), True),
        ("复制".encode("utf-16-le"), True),
        ("粘贴".encode("utf-16-le"), True),
        ("加载中".encode("utf-16-le"), True),
        ("刷新".encode("utf-16-le"), True),
        ("下一步".encode("utf-16-le"), True),
        ("继续".encode("utf-16-le"), True),
        ("完成".encode("utf-16-le"), True),
        ("保存".encode("utf-16-le"), True),
        ("设置".encode("utf-16-le"), True),
        ("帮助".encode("utf-16-le"), True),
        ("关于".encode("utf-16-le"), True),
        ("显示密码".encode("utf-16-le"), True),
        ("隐藏密码".encode("utf-16-le"), True),
        ("日期范围".encode("utf-16-le"), True),
        ("开始日期".encode("utf-16-le"), True),
        ("结束日期".encode("utf-16-le"), True),
        ("第一季度".encode("utf-16-le"), True),
        ("一月份".encode("utf-16-le"), True),
        # Noise / illegal characters / repeated single char / rare CJK tail
        ("啊啊啊啊".encode("utf-16-le"), True),
        ("客服\u0001中心".encode("utf-16-le"), True),
        ("客服\ue000中心".encode("utf-16-le"), True),
        ("客服\uac00中心".encode("utf-16-le"), True),  # Hangul rejected
        ("龥龤龣龢".encode("utf-16-le"), True),       # Rare CJK tail not in GB2312/Big5
    ]
    raw = _build_multi_string_elf(strings)
    result = parser.extract_aot_static_candidates(raw)
    assert result["available"] is True
    assert result["business_terms"] == [
        "在线客服中心",
        "账户安全设置",
        "邀请码绑定",
        "USDT充值通道",
        "帳戶安全設定",
    ]


@pytest.mark.parametrize("str_len", [2, 3, 4, 8, 16])
def test_csprng_pseudo_utf16_noise_rejection_10k(parser, str_len):
    import random

    rng = random.Random(20261213 + str_len)
    false_terms = 0
    false_urls = 0
    for _ in range(10_000):
        chars: list[str] = []
        while len(chars) < str_len:
            code = rng.getrandbits(16)
            if 0xD800 <= code <= 0xDFFF:
                continue
            chars.append(chr(code))
        text = "".join(chars)
        if parser._is_valid_chinese_business_term(text) is not None:
            false_terms += 1
        urls: list[str] = []
        parser._extract_urls_from_text(text, urls, set())
        false_urls += len(urls)
    assert false_terms == 0
    assert false_urls == 0


def test_extract_unpaired_surrogate_and_unverified_snapshot_fail_closed(parser):
    # Unpaired surrogate in <=4096 TwoByteString MUST fail closed with zero partial URLs/terms.
    bad_surrogate = _build_multi_string_elf([
        (b"https://api.portal-alpha.test/should-not-leak", False),
        ("在线客服中心".encode("utf-16-le"), True),
        (b"\x00\x4e\x00\xd8", True),
    ])
    res = parser.extract_aot_static_candidates(bad_surrogate)
    assert res == {
        "available": False,
        "status": "unavailable",
        "reason": "invalid_utf16le",
        "urls": [],
        "url_records": [],
        "business_terms": [],
    }

    # Unpaired surrogate in >4096 TwoByteString MUST ALSO fail closed with zero leaks.
    bad_oversize = _build_multi_string_elf([
        (b"https://api.portal-alpha.test/should-not-leak-oversize", False),
        (b"\x00\xd8" * 4097, True),
    ])
    res_oversize = parser.extract_aot_static_candidates(bad_oversize)
    assert res_oversize == {
        "available": False,
        "status": "unavailable",
        "reason": "invalid_utf16le",
        "urls": [],
        "url_records": [],
        "business_terms": [],
    }

    # Valid surrogate pair straddling the 4096-unit chunk boundary MUST pass cleanly.
    boundary_pair = ("A".encode("utf-16-le") * 4095) + "🌙".encode("utf-16-le") + ("B".encode("utf-16-le") * 10)
    ok_boundary = _build_multi_string_elf([
        (b"https://api.portal-alpha.test/boundary-ok", False),
        (boundary_pair, True),
    ])
    res_boundary = parser.extract_aot_static_candidates(ok_boundary)
    assert res_boundary["available"] is True
    assert res_boundary["oversized_strings_skipped"] == 1
    assert res_boundary["urls"] == ["https://api.portal-alpha.test/boundary-ok"]

    # Unverified snapshot hash MUST fail closed.
    unknown_snap = _build_multi_string_elf(
        [(b"https://api.portal-alpha.test/v1", False)],
        snapshot=b"deadbeef" * 4,
    )
    res_unknown = parser.extract_aot_static_candidates(unknown_snap)
    assert res_unknown["available"] is False
    assert res_unknown["reason"] == "unsupported_snapshot"
    assert res_unknown["urls"] == [] and res_unknown["business_terms"] == []

    # Zero-length TwoByteString (wide=1, units=0) MUST fail closed in BOTH coverage and static extraction.
    zero_wide = _build_multi_string_elf([
        (b"https://api.portal-alpha.test/should-not-leak-zero-wide", False),
        (b"", True),
    ])
    assert parser.unicode_coverage(zero_wide)["status"] == "unavailable"
    res_zero_wide = parser.extract_aot_static_candidates(zero_wide)
    assert res_zero_wide == {
        "available": False,
        "status": "unavailable",
        "reason": "invalid_length",
        "urls": [],
        "url_records": [],
        "business_terms": [],
    }


@pytest.mark.parametrize(
    ("snapshot", "flags", "string_cid", "cluster0_flags", "div2"),
    [
        (
            b"78da37fed6bf1489361a312568249f3f",
            b"product no-code_comments dwarf_stack_traces_mode dedup_instructions "
            b"no-asan no-msan no-tsan no-shared_data arm64 android compressed-pointers\0",
            93,
            66,
            False,
        ),
        (
            b"ace654289f5abc240509fc941453ebc5",
            b"product no-code_comments no-dwarf_stack_traces_mode dedup_instructions "
            b"no-asan no-msan no-tsan no-shared_data arm64 android compressed-pointers\0",
            93,
            130,
            False,
        ),
        (
            b"80a49c7111088100a233b2ae788e1f48",
            b"product no-code_comments no-dwarf_stack_traces_mode dedup_instructions "
            b"no-tsan no-msan arm64 android compressed-pointers\0",
            92,
            66,
            False,
        ),
        (
            b"f71c76320d35b65f1164dbaa6d95fe09",
            b"product no-code_comments no-dwarf_stack_traces_mode no-lazy_dispatchers "
            b"dedup_instructions no-tsan no-asserts arm64 android compressed-pointers null-safety\0",
            92,
            1,
            True,
        ),
    ],
)
def test_verified_multi_profiles_and_oversized_sdk_table(
    parser, snapshot, flags, string_cid, cluster0_flags, div2
):
    # Include a 6144-unit wide table mimicking Flutter 3.9+ built-in SDK table.
    raw = _build_multi_string_elf(
        [
            (b"https://api.example.test/v2/status", False),
            ("账户安全中心".encode("utf-16-le"), True),
            ("甲".encode("utf-16-le") * 6144, True),
        ],
        snapshot=snapshot,
        flags=flags,
        string_cid=string_cid,
        cluster0_flags=cluster0_flags,
        div2=div2,
    )
    # unicode_coverage remains strictly bounded at _MAX_UNITS=4096
    assert parser.unicode_coverage(raw) == {"status": "unavailable", "reason": "budget"}
    # extract_aot_static_candidates skips the verified >4096 SDK table cleanly
    extracted = parser.extract_aot_static_candidates(raw)
    assert extracted["available"] is True
    assert extracted["oversized_strings_skipped"] == 1
    assert extracted["urls"] == ["https://api.example.test/v2/status"]
    assert extracted["business_terms"] == ["账户安全中心"]


@pytest.mark.wallclock
def test_url_authority_truncation_multicast_percent_encoding_and_linear_time(parser):
    import time

    strings = [
        # Valid percent-encoded URLs MUST be preserved
        (b"https://api.example.test/a%20file", False),
        (b"https://api.example.test/a%20document", False),
        (b"https://api.example.test/search?q=%E4%B8%AD%E6%96%87", False),
        # Balanced closing punctuation in paths MUST be preserved while unmatched outer delimiters trim
        (b"https://api.example.test/items(42)", False),
        (b"(https://api.example.test/items(99)).", False),
        (b"(https://api.example.test/wrapped)", False),
        (b"[https://api.example.test/arr[7]]", False),
        # Legitimate quoted URLs and unambiguous CJK prose delimiters still extract cleanly
        (b"Visit 'https://api.example.test/quoted' now", False),
        ('{"https://api.example.test/jsonkey": 1}'.encode("utf-8"), False),
        ("地址：https://api.example.test/cjk，请访问".encode("utf-16-le"), True),
        # Truncated authority / delimiter-split userinfo MUST NOT fabricate a host
        ("https://api.portal-alpha.test用户@actual.example.test/login".encode("utf-16-le"), True),
        ("https://api.portal-alpha.test用户@actual.example.test".encode("utf-16-le"), True),
        ("https://api.portal-alpha.test用户/login".encode("utf-16-le"), True),
        (b"https://unused.test'foo@actual.test/path", False),
        (b"https://unused.test\tfoo@actual.test/path", False),
        (b"https://unused.test foo@actual.test/path", False),
        (b"https://unused.test\nfoo@actual.test/path", False),
        (b"https://unused.test'foo.test/path", False),
        # IDNA dot equivalents & fullwidth hostname chars MUST NOT truncate into shorter hosts
        ("https://api.example.test。other.test".encode("utf-16-le"), True),
        ("https://api.example.test．other.test".encode("utf-16-le"), True),
        ("https://api.example.test｡other.test".encode("utf-16-le"), True),
        ("https://api.example.testａ.test".encode("utf-16-le"), True),
        # Shared private-host policy (.lan / .internal / localhost.localdomain / .home.arpa) MUST be rejected
        (b"https://router.lan/admin", False),
        (b"https://api.example.internal/v1", False),
        (b"https://localhost.localdomain/debug", False),
        (b"https://nas.home.arpa/cfg", False),
        # Multicast IPv4 and IPv6 MUST be rejected
        (b"http://224.0.0.1/abc", False),  # leak-scan: allow RFC 5771 standard multicast IP rejection test fixture
        (b"http://[ff02::1]/abc", False),  # leak-scan: allow RFC 4291 standard multicast IPv6 rejection test fixture
    ]
    res = parser.extract_aot_static_candidates(_build_multi_string_elf(strings))
    assert res["available"] is True
    assert res["urls"] == [
        "https://api.example.test/a%20file",
        "https://api.example.test/a%20document",
        "https://api.example.test/search?q=%E4%B8%AD%E6%96%87",
        "https://api.example.test/items(42)",
        "https://api.example.test/items(99)",
        "https://api.example.test/wrapped",
        "https://api.example.test/arr[7]",
        "https://api.example.test/quoted",
        "https://api.example.test/jsonkey",
        "https://api.example.test/cjk",
    ]

    # Linear O(N) check: 4x longer zero run must NOT show quadratic ReDoS blowup
    short_url = "https://api.example.test/%" + "0" * 120
    long_url = "https://api.example.test/%" + "0" * 480
    t0 = time.perf_counter()
    for _ in range(200):
        parser._has_url_format_placeholder(short_url)
    t_short = time.perf_counter() - t0
    t1 = time.perf_counter()
    for _ in range(200):
        parser._has_url_format_placeholder(long_url)
    t_long = time.perf_counter() - t1
    # Guard against quadratic (16x) growth while tolerating OS timer jitter on tiny durations
    assert t_long < max(t_short * 10.0, 0.05)


def test_round3_split_authorities_schemes_numeric_hosts_brackets_quotes_adjacent_printf_and_accounting(
    parser,
):
    # (1) Split authorities across consecutive CR/LF/TAB in BOTH ASCII and UTF-16LE MUST be rejected.
    split_vectors = [
        "https://decoy.test\r\n\tuser@actual.test/path",
        "https://decoy.test\n.internal/path",
        "https://decoy.test\r\n:8080/path",
        "https://decoy.test\r\n\tfoo.test/path",
    ]
    split_strings: list[tuple[bytes, bool]] = []
    for vec in split_vectors:
        split_strings.append((vec.encode("latin-1"), False))
        split_strings.append((vec.encode("utf-16-le"), True))
    # Positive control: newline-separated distinct URLs remain accepted.
    split_strings.append((b"https://line1.example.test\nhttps://line2.example.test", False))
    res_split = parser.extract_aot_static_candidates(_build_multi_string_elf(split_strings))
    assert res_split["available"] is True
    assert res_split["urls"] == ["https://line1.example.test", "https://line2.example.test"]

    # (2) Unsupported URI schemes MUST NOT be sliced into ws:// or https://.
    # (3) Noncanonical numeric IPv4 hosts & bare home.arpa MUST be rejected.
    # (4) Order-matched trailing parens/brackets MUST be preserved.
    # (5) Quotes: apostrophes in path preserved; JSON enclosing quotes stop authority scan.
    # (6) Adjacent independently-schemed URLs extracted separately; nested query URL preserved.
    # (12) Case-consistent percent-encoding (%0d == %0D, %0b == %0B) and width printf (%10s, %-5d, %ld) rejected.
    mixed_strings: list[tuple[bytes, bool]] = [
        # Rejected schemes (Finding 2)
        (b"news://example.test/group", False),
        (b"git+https://example.test/repo", False),
        (b"custom+https://example.test/path", False),
        (b"v2.https://example.test/path", False),
        # Rejected noncanonical numeric IPv4 & bare home.arpa (Finding 3)
        (b"http://127.0x1/api", False),  # Noncanonical hex IPv4 loopback form; RFC 5737 dotted-quad cannot test inet_aton rejection
        (b"http://10.0x1/api", False),  # Noncanonical hex IPv4 private form; RFC 5737 dotted-quad cannot test inet_aton rejection
        (b"http://0177.0.0.1/api", False),  # Noncanonical octal IPv4 loopback form; RFC 5737 dotted-quad cannot test octal rejection
        (b"http://192.168.0x1/api", False),  # Noncanonical mixed-radix private form; RFC 5737 dotted-quad cannot test mixed-radix rejection
        (b"https://home.arpa/cfg", False),
        # Order-matched trailing parens & brackets (Finding 4)
        (b"https://example.test/one)two(42)", False),
        (b"(https://example.test/three)four(99))", False),
        (b"https://example.test/one]two[42]", False),
        (b"[https://example.test/three]four[99]]", False),
        # Quote handling (Finding 5)
        (b"https://api.test/item('A')", False),
        (b'"https://api.test/item(\'B\')"', False),
        (b'{"host":"https://api.example.test","mail":"info@example.test"}', False),
        # Adjacent URLs & nested query URL (Finding 6)
        ("https://a.test/x，https://b.test/y".encode("utf-16-le"), True),
        (b"(https://c.test/path),(https://d.test/a)", False),
        (b"https://e.test/go?redirect=https://f.test/target", False),
        # Case-equivalent percent-encodings & width printf placeholders (Finding 12)
        (b"https://api.example.test/p%0d", False),
        (b"https://api.example.test/p%0D", False),
        (b"https://api.example.test/p%0b", False),
        (b"https://api.example.test/p%0B", False),
        (b"https://api.example.test/q=%e4%b8%ad%e6%96%87", False),
        (b"https://api.example.test/q=%E4%B8%AD%E6%96%87", False),
        (b"https://api.example.test/%10s", False),
        (b"https://api.example.test/%10s/login", False),
        (b"https://api.example.test/%-5d/v1", False),
        (b"https://api.example.test/%10.2f/v1", False),
        (b"https://api.example.test/%ld/v1", False),
    ]
    raw_mixed = _build_multi_string_elf(mixed_strings)
    res_mixed = parser.extract_aot_static_candidates(raw_mixed)
    assert res_mixed["available"] is True
    assert res_mixed["urls"] == [
        "https://example.test/one)two(42)",
        "https://example.test/three)four(99)",
        "https://example.test/one]two[42]",
        "https://example.test/three]four[99]",
        "https://api.test/item('A')",
        "https://api.test/item('B')",
        "https://api.example.test",
        "https://a.test/x",
        "https://b.test/y",
        "https://c.test/path",
        "https://d.test/a",
        "https://e.test/go?redirect=https://f.test/target",
        "https://api.example.test/p%0d",
        "https://api.example.test/p%0D",
        "https://api.example.test/p%0b",
        "https://api.example.test/p%0B",
        "https://api.example.test/q=%e4%b8%ad%e6%96%87",
        "https://api.example.test/q=%E4%B8%AD%E6%96%87",
    ]
    # Zero-copy buffer support (Finding 14) & distinct url_records coordinates (Finding 15)
    assert parser.extract_aot_static_candidates(bytearray(raw_mixed)) == res_mixed
    assert parser.unicode_coverage(memoryview(raw_mixed)) == parser.unicode_coverage(raw_mixed)
    coords = {
        (row["string_index"], row["elf_offset"], row["encoding"], row["char_offset"])
        for row in res_mixed["url_records"]
    }
    assert len(coords) == len(res_mixed["urls"])

    # (10) Whole-object legality BEFORE stripping: control chars \x1f and \x85 MUST be rejected.
    ctrl_terms = _build_multi_string_elf([
        ("\x1f在线客服\x1f".encode("utf-16-le"), True),
        ("在线客服\x85".encode("utf-16-le"), True),
        (" 在线客服中心 ".encode("utf-16-le"), True),
    ])
    res_ctrl = parser.extract_aot_static_candidates(ctrl_terms)
    assert res_ctrl["available"] is True
    assert res_ctrl["business_terms"] == ["在线客服中心"]

    # (11) Empty OneByteString MUST be accounted in onebyte_strings while skipping extraction.
    empty_narrow = _build_multi_string_elf([(b"", False)])
    res_empty = parser.extract_aot_static_candidates(empty_narrow)
    assert res_empty["available"] is True
    assert res_empty["canonical_strings"] == 1
    assert res_empty["onebyte_strings"] == 1
    assert res_empty["utf16le_objects"] == 0
    assert res_empty["oversized_strings_skipped"] == 0
    assert res_empty["urls"] == [] and res_empty["business_terms"] == []


def test_round4_split_apostrophe_idna_linear_quotes_pipe_query_printf_and_edge_controls(parser):
    # (1) Split authorities across CR/LF/TAB with apostrophe or IDNA dots in BOTH encodings.
    split_strings: list[tuple[bytes, bool]] = [
        (b"https://decoy.test\t'user@actual.test/path", False),
        ("https://decoy.test\t'user@actual.test/path".encode("utf-16-le"), True),
        ("https://decoy.test\r\n\t。internal/path".encode("utf-16-le"), True),
        ("https://decoy.test\r\n\t．internal/path".encode("utf-16-le"), True),
        ("https://decoy.test\r\n\t｡internal/path".encode("utf-16-le"), True),
    ]
    res_split = parser.extract_aot_static_candidates(_build_multi_string_elf(split_strings))
    assert res_split["available"] is True
    assert res_split["urls"] == []

    # (4) Linear O(N) adjacent-URL scanning: verify indexed char reads stay linear (NOT ~560k).
    class _CountingStr(str):
        reads = 0

        def __getitem__(self, key):
            if isinstance(key, int):
                type(self).reads += 1
            return super().__getitem__(key)

    _CountingStr.reads = 0
    many_urls = _CountingStr("https://a.test," * 273)
    extracted = [u for _, u in parser._iter_urls_from_text(many_urls)]
    assert len(extracted) == 273 and set(extracted) == {"https://a.test"}
    assert _CountingStr.reads < 20_000, f"Quadratic scan regression: {_CountingStr.reads} reads"

    # (5) Quote propagation across split JSON URLs & single-quoted parenthesized apostrophes.
    # (6) Pipe separator boundary on paths and bare hosts.
    # (7) Nested query URLs with commas stay intact (never promoted to independent top-level URLs).
    # (8) Valid %20login/%20hello/%20test accepted; %10p/%10g/%10c/%08xauth rejected; case-equivalent %0d/%0D.
    cases: list[tuple[bytes, bool]] = [
        (b'{"url":"https://a.test/x,https://b.test","mail":"x@y.test"}', False),
        (b"'https://a.test/item('A')'", False),
        (b"https://pipe-a.test/x|https://pipe-b.test/y", False),
        (b"https://bare-a.test|https://bare-b.test", False),
        (b"https://outer.test?urls=https://inner1.test,https://inner2.test", False),
        (b"https://api.example.test/%20login", False),
        (b"https://api.example.test/%20hello", False),
        (b"https://api.example.test/%20test", False),
        (b"https://api.example.test/%E4%B8%AD", False),
        (b"https://api.example.test/%e4%b8%ad", False),
        (b"https://api.example.test/x%0d", False),
        (b"https://api.example.test/x%0D", False),
        (b"https://api.example.test/x%0b", False),
        (b"https://api.example.test/x%0B", False),
        # Rejected printf placeholders
        (b"https://api.example.test/%10s", False),
        (b"https://api.example.test/%10p", False),
        (b"https://api.example.test/%10g", False),
        (b"https://api.example.test/%10c", False),
        (b"https://api.example.test/%08x", False),
        (b"https://api.example.test/%08xauth", False),
        (b"https://api.example.test/%-5d", False),
        (b"https://api.example.test/%.2f", False),
        (b"https://api.example.test/%ld", False),
        (b"https://api.example.test/%s", False),
    ]
    res_cases = parser.extract_aot_static_candidates(_build_multi_string_elf(cases))
    assert res_cases["available"] is True
    assert res_cases["urls"] == [
        "https://a.test/x",
        "https://b.test",
        "https://a.test/item('A')",
        "https://pipe-a.test/x",
        "https://pipe-b.test/y",
        "https://bare-a.test",
        "https://bare-b.test",
        "https://outer.test?urls=https://inner1.test,https://inner2.test",
        "https://api.example.test/%20login",
        "https://api.example.test/%20hello",
        "https://api.example.test/%20test",
        "https://api.example.test/%E4%B8%AD",
        "https://api.example.test/%e4%b8%ad",
        "https://api.example.test/x%0d",
        "https://api.example.test/x%0D",
        "https://api.example.test/x%0b",
        "https://api.example.test/x%0B",
    ]

    # (12) Whole-object legality BEFORE trimming: \t / \r / \n MUST be rejected; ' ' / \u3000 allowed.
    terms_elf = _build_multi_string_elf([
        ("\t在线客服\r\n".encode("utf-16-le"), True),
        ("\n账户充值管理".encode("utf-16-le"), True),
        ("  在线客服中心  ".encode("utf-16-le"), True),
        ("\u3000账户充值管理\u3000".encode("utf-16-le"), True),
    ])
    res_terms = parser.extract_aot_static_candidates(terms_elf)
    assert res_terms["available"] is True
    assert res_terms["business_terms"] == ["在线客服中心", "账户充值管理"]


def test_round5_unbounded_ctrl_split_linear_cjk_repeat_and_query_wrapper(parser):
    # (P1-1) Unbounded CR/LF/TAB run (>512 tabs) + fail-closed >512 continuation in OneByte & TwoByte.
    tab_512 = "\t" * 512
    split_512: list[tuple[bytes, bool]] = [
        (f"https://decoy.test{tab_512}user@actual.test/path".encode("latin-1"), False),
        (f"https://decoy.test{tab_512}user@actual.test/path".encode("utf-16-le"), True),
        (f"https://decoy.test{tab_512}'user@actual.test/path".encode("latin-1"), False),
        (f"https://decoy.test{tab_512}'user@actual.test/path".encode("utf-16-le"), True),
        (f"https://decoy.test{tab_512}。internal/path".encode("utf-16-le"), True),
        (f"https://decoy.test{tab_512}．internal/path".encode("utf-16-le"), True),
        (f"https://decoy.test\t{'a' * 600}@actual.test/path".encode("latin-1"), False),
    ]
    res_512 = parser.extract_aot_static_candidates(_build_multi_string_elf(split_512))
    assert res_512["available"] is True
    assert res_512["urls"] == []

    # (P2-1) Strictly O(N) scaling on repeated "https://a.test/x，name=" (120 vs 240 -> ratio < 2.3).
    class _CountingStr(str):
        reads = 0

        def __getitem__(self, key):
            if isinstance(key, int):
                type(self).reads += 1
            return super().__getitem__(key)

    _CountingStr.reads = 0
    s120 = _CountingStr("https://a.test/x，name=" * 120)
    out120 = [u for _, u in parser._iter_urls_from_text(s120)]
    reads120 = _CountingStr.reads

    _CountingStr.reads = 0
    s240 = _CountingStr("https://a.test/x，name=" * 240)
    out240 = [u for _, u in parser._iter_urls_from_text(s240)]
    reads240 = _CountingStr.reads

    assert len(out120) == 120 and set(out120) == {"https://a.test/x"}
    assert len(out240) == 240 and set(out240) == {"https://a.test/x"}
    assert reads240 / max(reads120, 1) < 2.3, f"Quadratic scan ratio: {reads120} -> {reads240}"

    # (P2-4) Wrapper inside query string MUST NOT split or promote inner2.test.
    q_elf = _build_multi_string_elf([
        (b"https://outer.test?urls=https://inner1.test,(https://inner2.test)", False),
    ])
    res_q = parser.extract_aot_static_candidates(q_elf)
    assert res_q["available"] is True
    assert res_q["urls"] == ["https://outer.test?urls=https://inner1.test,(https://inner2.test)"]

    # Round-6 closure: glued CJK delimiter + folded CR/LF/TAB userinfo MUST be rejected,
    # legitimate Chinese prose with bare hosts stays accepted, and CJK period/Han repeats stay O(N).
    r6_elf = _build_multi_string_elf([
        ("https://decoy.test，us\r\ner@actual.test/path".encode("utf-16-le"), True),
        (("https://decoy.test，" + "\t" * 600 + "us\r\ner@actual.test/path").encode("utf-16-le"), True),
        ('https://decoy.test，us"er@actual.test/path'.encode("utf-16-le"), True),
        (('https://decoy.test，' + "\t" * 600 + 'us"er@actual.test/path').encode("utf-16-le"), True),
        ('https://decoy.test\tus"er@actual.test/path'.encode("utf-16-le"), True),
        ("https://decoy.test，sub.test/path".encode("utf-16-le"), True),
        ("https://a.test/x。foo/bar".encode("utf-16-le"), True),
        ("https://a.test/x。a.test/path".encode("utf-16-le"), True),
        ("https://a.test/x。%20more".encode("utf-16-le"), True),
        ("https://a.test/x。a=1".encode("utf-16-le"), True),
        ("https://a.test/x。@name".encode("utf-16-le"), True),
        ("https://a.test/x。。".encode("utf-16-le"), True),
        ("官网：https://prose-a.test，欢迎访问".encode("utf-16-le"), True),
        ("官网：https://prose-b.test，备用https://prose-c.test/y".encode("utf-16-le"), True),
        ("https://prose-d.test/x。".encode("utf-16-le"), True),
        ("https://prose-e.test/x。https://prose-f.test/y".encode("utf-16-le"), True),
    ])
    res_r6 = parser.extract_aot_static_candidates(r6_elf)
    assert res_r6["available"] is True
    assert res_r6["urls"] == [
        "https://prose-a.test",
        "https://prose-b.test",
        "https://prose-c.test/y",
        "https://prose-d.test/x",
        "https://prose-e.test/x",
        "https://prose-f.test/y",
    ]

    for pattern, expected_per_unit in (
        ("https://a.test/x。说明name=", 1),
        ("https://a.test/x说明name=", 0),
        ("https://a.test。说明name=", 0),
    ):
        _CountingStr.reads = 0
        s60 = _CountingStr(pattern * 60)
        o60 = [u for _, u in parser._iter_urls_from_text(s60)]
        r60 = _CountingStr.reads
        _CountingStr.reads = 0
        s120 = _CountingStr(pattern * 120)
        o120 = [u for _, u in parser._iter_urls_from_text(s120)]
        r120 = _CountingStr.reads
        assert len(o60) == 60 * expected_per_unit
        assert len(o120) == 120 * expected_per_unit
        assert r120 / max(r60, 1) < 2.3, f"Quadratic scan on {pattern!r}: {r60} -> {r120}"


def test_pr393_percent_encoding_precedence_standalone_literals_and_budget_truncation(parser):
    # (1) RFC 3986 percent-encoding (%XX >= 0x20) MUST take precedence over printf placeholder
    #     checks even when followed by a single hex/printf letter at EOF or delimiter.
    pct_cases: list[tuple[bytes, bool]] = [
        (b"https://api.example.test/search?q=hello%20a", False),
        ("https://api.example.test/search?q=wide%20a".encode("utf-16-le"), True),
        (b"https://api.example.test/search?q=hello%20f", False),
        (b"https://api.example.test/search?q=hello%20x", False),
        (b"https://api.example.test/search?q=hello%20d", False),
        (b"https://api.example.test/search?q=hello%20s", False),
        (b"https://api.example.test/item%20a/info", False),
        # Unambiguous printf placeholders MUST still be rejected
        (b"https://api.example.test/%s/login", False),
        (b"https://api.example.test/%d/login", False),
        (b"https://api.example.test/%1$s/login", False),
        (b"https://api.example.test/%08x/login", False),
        (b"https://api.example.test/%02d/v1", False),
        (b"https://api.example.test/%10s/v1", False),
        (b"https://api.example.test/%10p/v1", False),
        (b"https://api.example.test/%10g/v1", False),
        (b"https://api.example.test/%.2f/v1", False),
    ]
    res_pct = parser.extract_aot_static_candidates(_build_multi_string_elf(pct_cases))
    assert res_pct["available"] is True
    assert res_pct["urls"] == [
        "https://api.example.test/search?q=hello%20a",
        "https://api.example.test/search?q=wide%20a",
        "https://api.example.test/search?q=hello%20f",
        "https://api.example.test/search?q=hello%20x",
        "https://api.example.test/search?q=hello%20d",
        "https://api.example.test/search?q=hello%20s",
        "https://api.example.test/item%20a/info",
    ]
    assert res_pct["url_total_matched"] == 7
    assert res_pct["url_budget_truncated"] is False

    # (2) Standalone AOT string constants MUST preserve valid RFC 3986 trailing path punctuation
    #     ('!', '.', ';'), while embedded prose URLs still peel outer wrappers & sentence punctuation.
    lit_cases: list[tuple[bytes, bool]] = [
        (b"https://example.test/download!", False),
        ("https://example.test/wide-download!".encode("utf-16-le"), True),
        (b"https://example.test/v1/doc.", False),
        (b"https://example.test/v1/item;", False),
        (b'{"url":"https://example.test/json-literal!"}', False),
        (b"(https://example.test/v1/info)", False),
        (b"Visit https://example.test/v1/help.", False),
        (b"Visit https://example.test/download!?k=1.", False),
    ]
    res_lit = parser.extract_aot_static_candidates(_build_multi_string_elf(lit_cases))
    assert res_lit["available"] is True
    assert res_lit["urls"] == [
        "https://example.test/download!",
        "https://example.test/wide-download!",
        "https://example.test/v1/doc.",
        "https://example.test/v1/item;",
        "https://example.test/json-literal!",
        "https://example.test/v1/info",
        "https://example.test/v1/help",
        "https://example.test/download!?k=1",
    ]

    # (4) Budget saturation MUST record url_budget_truncated (256 cap) AND business_term_budget_truncated (128 cap)
    #     with accurate matched totals.
    sat_strings: list[tuple[bytes, bool]] = [
        (f"https://u{idx:03d}.example.test/p".encode("ascii"), False)
        for idx in range(257)
    ] + [
        (f"账户安全中心{idx:03d}".encode("utf-16-le"), True)
        for idx in range(130)
    ]
    res_sat = parser.extract_aot_static_candidates(_build_multi_string_elf(sat_strings))
    assert res_sat["available"] is True
    assert len(res_sat["urls"]) == 256
    assert len(res_sat["url_records"]) == 256
    assert res_sat["url_total_matched"] == 257
    assert res_sat["url_budget_truncated"] is True
    assert len(res_sat["business_terms"]) == 128
    assert res_sat["business_term_total_matched"] == 130
    assert res_sat["business_term_budget_truncated"] is True


def test_16kb_p_align_congruent_elf_and_broken_alignment_abstain(parser):
    """Flutter AOT ELF parser supports p_align=0x4000 with p_vaddr%0x4000==p_offset%0x4000==0x1240 and rejects broken p_align."""
    base_elf = _build_multi_string_elf([
        (b"https://api.example.test/v16k/cfg", False),
        ("账户安全中心".encode("utf-16-le"), True),
    ])
    # Repack the snapshot payload into a 16KB-aligned PT_LOAD with p_offset=0x1240, p_vaddr=0x5240, p_align=0x4000.
    vm_off_old = 704
    names_old = base_elf[512 : 512 + 50]
    sym1 = struct.unpack_from("<IBBHQQ", base_elf, 576 + 24)
    sym2 = struct.unpack_from("<IBBHQQ", base_elf, 576 + 48)
    vm_bytes = base_elf[vm_off_old : vm_off_old + sym1[5]]
    iso_off_old = sym2[4] - 0x1000
    iso_bytes = base_elf[iso_off_old : iso_off_old + sym2[5]]

    seg_off = 0x1240
    seg_va = 0x5240  # seg_va % 0x4000 == seg_off % 0x4000 == 0x1240 != 0
    vm_off = (seg_off + 63) & ~63
    iso_off = (vm_off + len(vm_bytes) + 63) & ~63
    raw = bytearray(iso_off + len(iso_bytes) + 64)
    raw[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQIHHHHHH", raw, 16, 3, 183, 1, 0, 64, 256, 0, 64, 56, 1, 64, 4, 0)
    struct.pack_into(
        "<IIQQQQQQ",
        raw,
        64,
        1,
        4,
        seg_off,
        seg_va,
        seg_va,
        len(raw) - seg_off,
        len(raw) - seg_off,
        0x4000,
    )
    raw[512 : 512 + len(names_old)] = names_old
    for i, kind, off, size, link, ent in (
        (1, 3, 512, len(names_old), 0, 0),
        (2, 11, 576, 72, 1, 24),
        (3, 1, vm_off, len(raw) - vm_off, 0, 0),
    ):
        va = (seg_va + (off - seg_off)) if i == 3 else (0x1000 + off)
        struct.pack_into("<IIQQQQIIQQ", raw, 256 + i * 64, 0, kind, 2, va, off, size, link, 0, 8, ent)
    struct.pack_into("<IBBHQQ", raw, 576 + 24, sym1[0], 17, 0, 3, seg_va + (vm_off - seg_off), len(vm_bytes))
    struct.pack_into("<IBBHQQ", raw, 576 + 48, sym2[0], 17, 0, 3, seg_va + (iso_off - seg_off), len(iso_bytes))
    raw[vm_off : vm_off + len(vm_bytes)] = vm_bytes
    raw[iso_off : iso_off + len(iso_bytes)] = iso_bytes

    extracted = parser.extract_aot_static_candidates(bytes(raw))
    assert extracted["available"] is True
    assert extracted["urls"] == ["https://api.example.test/v16k/cfg"]
    assert extracted["business_terms"] == ["账户安全中心"]

    # Broken p_align congruence (p_vaddr=0x5000 vs p_offset=0x1240 with p_align=0x4000) -> abstain
    bad_cong = bytearray(raw)
    struct.pack_into("<IIQQQQQQ", bad_cong, 64, 1, 4, seg_off, 0x5000, 0x5000, len(raw) - seg_off, len(raw) - seg_off, 0x4000)
    assert parser.unicode_coverage(bytes(bad_cong)) == {"status": "unavailable", "reason": "snapshot_mapping"}

    # Non-power-of-two p_align=0x3000 -> abstain
    bad_pow2 = bytearray(raw)
    struct.pack_into("<IIQQQQQQ", bad_pow2, 64, 1, 4, seg_off, 0x4240, 0x4240, len(raw) - seg_off, len(raw) - seg_off, 0x3000)
    assert parser.unicode_coverage(bytes(bad_pow2)) == {"status": "unavailable", "reason": "snapshot_mapping"}


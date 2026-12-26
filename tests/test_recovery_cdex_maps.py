"""C2：内存脱壳 —— CompactDex 共享数据区字符串提取、``extractNativeLibs=false`` 时按 maps 定位 APK 内 ``.so``。"""

from __future__ import annotations

from pathlib import Path
import struct
import zipfile

from fxapk.dynamic.recovery import extract_compact_dex_strings, locate_apk_mapped_native_libs


def _cdex(strings: list[bytes], *, data_off: int, shared_prefix: bytes = b"") -> bytes:
    """header(0x70) + string_ids，字符串放在 ``begin + data_off`` 起的共享数据区。"""
    ids_off = 0x70
    header = bytearray(b"cdex001\x00".ljust(0x70, b"\0"))
    struct.pack_into("<II", header, 0x38, len(strings), ids_off)
    data = bytearray(shared_prefix)
    offsets = []
    for s in strings:
        offsets.append(len(data))
        data += bytes([len(s)]) + s + b"\x00"
    struct.pack_into("<II", header, 0x68, len(data), data_off)
    body = bytes(header) + b"".join(struct.pack("<I", o) for o in offsets)
    return body.ljust(data_off, b"\0") + bytes(data)


def test_strings_are_read_from_the_shared_data_section() -> None:
    raw = b"\xaa" * 32 + _cdex([b"https://c2.example.test/cfg", b"a\xc0\x80b", b"\xed\xa0\xbd\xed\xb8\x80"], data_off=0x200)
    strings, stats = extract_compact_dex_strings(raw, 32)
    assert strings == ["https://c2.example.test/cfg", "a\x00b", "\U0001f600"]
    assert stats == {"string_ids": 3, "strings_extracted": 3, "out_of_range": 0, "invalid": 0, "truncated": False}


def test_shared_data_outside_captured_bytes_is_counted_not_guessed() -> None:
    raw = _cdex([b"https://c2.example.test/cfg"], data_off=0x200)
    strings, stats = extract_compact_dex_strings(raw[:0x180], 0)
    assert strings == [] and stats["out_of_range"] == 1


def test_byte_budget_truncates() -> None:
    raw = _cdex([b"x" * 10, b"y" * 10], data_off=0x100)
    strings, stats = extract_compact_dex_strings(raw, 0, budget=[15])
    assert strings == ["x" * 10] and stats["truncated"] is True


def test_maps_offsets_resolve_to_uncompressed_apk_members(tmp_path: Path) -> None:
    apk = tmp_path / "base.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr(zipfile.ZipInfo("classes.dex"), b"dex\n035\0" + b"\0" * 100)
        info = zipfile.ZipInfo("lib/arm64-v8a/libnative.so")
        info.compress_type = zipfile.ZIP_STORED
        zf.writestr(info, b"\x7fELF" + b"\0" * 0x3000)
    with zipfile.ZipFile(apk) as zf:
        member = zf.getinfo("lib/arm64-v8a/libnative.so")
    with apk.open("rb") as stream:
        stream.seek(member.header_offset + 26)
        name_len, extra_len = struct.unpack("<HH", stream.read(4))
    data = member.header_offset + 30 + name_len + extra_len
    maps = "\n".join([
        f"7000000000-7000001000 r--p {data:08x} fd:00 1 /data/app/~~x/com.x-1/base.apk",
        f"7000001000-7000003000 r-xp {data + 0x1000:08x} fd:00 1 /data/app/~~x/com.x-1/base.apk",
        "7100000000-7100001000 r--p 00000000 fd:00 1 /data/app/~~x/com.x-1/base.apk",
        # 紧接成员数据区末尾的偏移不属于该成员。
        f"7300000000-7300001000 r--p {data + 0x3004:08x} fd:00 1 /data/app/~~x/com.x-1/base.apk",
        f"7200000000-7200001000 r-xp {data:08x} fd:00 2 /system/lib64/libc.so",
    ])
    rows = locate_apk_mapped_native_libs(maps, apk, "com.x")
    assert [(r["member"], r["member_offset"], r["map_start"], r["perms"]) for r in rows] == [
        ("lib/arm64-v8a/libnative.so", 0, "0x7000000000", "r--p"),
        ("lib/arm64-v8a/libnative.so", 0x1000, "0x7000001000", "r-xp"),
    ]
    assert locate_apk_mapped_native_libs(maps, tmp_path / "missing.apk", "com.x") == []


def test_string_offsets_outside_declared_shared_data_are_rejected() -> None:
    raw = bytearray(_cdex([b"https://in.example.test/a", b"https://out.example.test/b"], data_off=0x100))
    # 把共享区长度改成只覆盖第一条：第二条落在 data_size 之外，即便字节在缓冲区里也不读。
    struct.pack_into("<I", raw, 0x68, 1 + len(b"https://in.example.test/a") + 1)
    strings, stats = extract_compact_dex_strings(bytes(raw), 0)
    assert strings == ["https://in.example.test/a"] and stats["invalid"] == 1


def test_split_apk_mappings_are_not_attributed_to_base_members(tmp_path: Path) -> None:
    apk = tmp_path / "base.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        info = zipfile.ZipInfo("lib/arm64-v8a/libnative.so")
        zf.writestr(info, b"\x7fELF" + b"\0" * 0x3000)
    with zipfile.ZipFile(apk) as zf:
        member = zf.getinfo("lib/arm64-v8a/libnative.so")
    offset = member.header_offset + 30 + len(member.filename)
    maps = f"7000000000-7000001000 r-xp {offset:08x} fd:00 1 /data/app/~~x/com.x-1/split_config.arm64_v8a.apk"
    assert locate_apk_mapped_native_libs(maps, apk, "com.x") == []


def test_other_package_base_apk_and_cdex_budgets(tmp_path: Path) -> None:
    raw = _cdex([b"https://a.example.test/1", b"https://b.example.test/2"], data_off=0x100)
    shared = [1]
    first, _ = extract_compact_dex_strings(raw, 0, count_budget=shared)
    second, stats = extract_compact_dex_strings(raw, 0, count_budget=shared)
    assert len(first) == 1 and second == [] and stats["truncated"] is True
    bad = bytearray(raw)
    bad[0x100] = 0xFF  # 首条长度字节：ULEB128 续位一路到下一条，超过 5 字节即非法
    bad[0x101:0x106] = b"\xff\xff\xff\xff\xff"
    _, stats = extract_compact_dex_strings(bytes(bad), 0)
    assert stats["invalid"] >= 1
    maps = "7000000000-7000001000 r-xp 00001000 fd:00 1 /data/app/~~x/com.other-1/base.apk"
    assert locate_apk_mapped_native_libs(maps, tmp_path / "base.apk", "com.x") == []

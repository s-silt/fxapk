"""Tests for compiled resources.arsc and res/values*/strings.xml string table extraction."""

from __future__ import annotations

from collections.abc import Sequence
import struct

import pytest

from fxapk.core import arsc_strings
from fxapk.core.arsc_strings import (
    ResourceStringTable,
    extract_resource_strings,
    is_values_strings_xml_path,
    parse_arsc_strings as parse_resources_arsc,
)
from fxapk.core.snapshot import _TEXT_SUFFIXES
from tests.conftest import FakeContext


# ---------------------------------------------------------------------------
# Minimal binary resources.arsc & AXML builders (synthetic fixtures only)
# ---------------------------------------------------------------------------


def _encode_utf8_pool_entry(text: str) -> bytes:
    raw = text.encode("utf-8")
    char_len = len(text)
    byte_len = len(raw)

    def _varint(n: int) -> bytes:
        if n >= 0x80:
            return bytes([0x80 | (n >> 8), n & 0xFF])
        return bytes([n])

    return _varint(char_len) + _varint(byte_len) + raw + b"\x00"


def _encode_utf16_pool_entry(text: str) -> bytes:
    raw = text.encode("utf-16-le")
    units = len(raw) // 2
    if units >= 0x8000:
        hdr = struct.pack("<HH", 0x8000 | (units >> 16), units & 0xFFFF)
    else:
        hdr = struct.pack("<H", units)
    return hdr + raw + b"\x00\x00"


def _build_string_pool(strings: list[str], *, utf8: bool = True) -> bytes:
    header_size = 28
    offsets: list[int] = []
    blob = bytearray()
    for text in strings:
        offsets.append(len(blob))
        blob.extend(_encode_utf8_pool_entry(text) if utf8 else _encode_utf16_pool_entry(text))
    while len(blob) % 4:
        blob.append(0)
    offsets_bytes = b"".join(struct.pack("<I", off) for off in offsets)
    strings_start = header_size + len(offsets_bytes)
    flags = 0x00000100 if utf8 else 0
    total_size = strings_start + len(blob)
    header = struct.pack(
        "<HHIIIIII",
        0x0001,  # RES_STRING_POOL_TYPE
        header_size,
        total_size,
        len(strings),
        0,  # styleCount
        flags,
        strings_start,
        0,  # stylesStart
    )
    return header + offsets_bytes + bytes(blob)


def _build_type_chunk(
    *,
    type_id: int,
    entries: Sequence[tuple[int, int, int, int] | None],
    config_locale: tuple[bytes, bytes] = (b"\x00\x00", b"\x00\x00"),
    flags: int = 0,
    entry_count_override: int | None = None,
) -> bytes:
    """Build RES_TABLE_TYPE_TYPE (0x0201) chunk.

    Each entry tuple is (key_idx, data_type, data_val, entry_index).
    """
    lang, country = config_locale
    # 56-byte ResTable_config (size=56, locale at offset 8..12)
    config = bytearray(56)
    struct.pack_into("<I", config, 0, 56)
    config[8:10] = lang
    config[10:12] = country

    header_size = 20 + len(config)
    entry_blob = bytearray()

    if flags & 0x01:  # FLAG_SPARSE
        # entries are present tuples only: (key_idx, data_type, data_val, entry_idx)
        present = [e for e in entries if e is not None]
        index_table = bytearray()
        for key_idx, data_type, data_val, entry_idx in present:
            offset_units = len(entry_blob) // 4
            index_table.extend(struct.pack("<HH", entry_idx, offset_units))
            entry_blob.extend(struct.pack("<HHI", 8, 0, key_idx))
            entry_blob.extend(struct.pack("<HBBI", 8, 0, data_type, data_val))
        count = len(present)
    elif flags & 0x02:  # FLAG_OFFSET16
        index_table = bytearray()
        for item in entries:
            if item is None:
                index_table.extend(struct.pack("<H", 0xFFFF))
            else:
                key_idx, data_type, data_val, _ = item
                index_table.extend(struct.pack("<H", len(entry_blob) // 4))
                entry_blob.extend(struct.pack("<HHI", 8, 0, key_idx))
                entry_blob.extend(struct.pack("<HBBI", 8, 0, data_type, data_val))
        while len(index_table) % 4:
            index_table.extend(b"\xff\xff")
        count = len(entries)
    else:
        index_table = bytearray()
        for item in entries:
            if item is None:
                index_table.extend(struct.pack("<I", 0xFFFFFFFF))
            else:
                key_idx, data_type, data_val, _ = item
                index_table.extend(struct.pack("<I", len(entry_blob)))
                if flags & 0x08:  # FLAG_COMPACT (Android 14+)
                    entry_blob.extend(struct.pack("<HH", key_idx, (data_type << 8) | 0x0008))
                    entry_blob.extend(struct.pack("<I", data_val))
                else:
                    entry_blob.extend(struct.pack("<HHI", 8, 0, key_idx))
                    entry_blob.extend(struct.pack("<HBBI", 8, 0, data_type, data_val))
        count = entry_count_override if entry_count_override is not None else len(entries)

    entries_start = header_size + len(index_table)
    total_size = entries_start + len(entry_blob)
    header = struct.pack(
        "<HHIBBHI I".replace(" ", ""),
        0x0201,  # RES_TABLE_TYPE_TYPE
        header_size,
        total_size,
        type_id,
        flags & 0x03,  # header flags only carry SPARSE / OFFSET16
        0,
        count,
        entries_start,
    )
    return header + bytes(config) + bytes(index_table) + bytes(entry_blob)


def _build_arsc(
    *,
    global_strings: list[str],
    key_strings: list[str],
    type_chunks: list[bytes],
    type_strings: list[str] | None = None,
    utf8: bool = True,
    pkg_id: int = 0x7F,
    type_id_offset: int = 0,
) -> bytes:
    type_names = type_strings or ["string"]
    global_pool = _build_string_pool(global_strings, utf8=utf8)
    type_pool = _build_string_pool(type_names, utf8=utf8)
    key_pool = _build_string_pool(key_strings, utf8=utf8)

    pkg_header_size = 288
    type_strings_off = pkg_header_size
    key_strings_off = type_strings_off + len(type_pool)
    pkg_body = type_pool + key_pool + b"".join(type_chunks)
    pkg_size = pkg_header_size + len(pkg_body)
    pkg_name = "com.example.synthetic".encode("utf-16-le").ljust(256, b"\x00")
    pkg_header = (
        struct.pack("<HHI", 0x0200, pkg_header_size, pkg_size)
        + struct.pack("<I", pkg_id)
        + pkg_name
        + struct.pack(
            "<IIIII",
            type_strings_off,
            len(type_names),
            key_strings_off,
            len(key_strings),
            type_id_offset,
        )
    )
    pkg_chunk = pkg_header + pkg_body

    table_header_size = 12
    table_size = table_header_size + len(global_pool) + len(pkg_chunk)
    table_header = struct.pack("<HHII", 0x0002, table_header_size, table_size, 1)
    return table_header + global_pool + pkg_chunk


def test_parse_strings_xml_binary_axml_fallback_and_oversize_arsc_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import xml.etree.ElementTree as ET

    fake_root = ET.fromstring(
        '<resources><string name="bin_synth_key">SYNTH_BIN_AXML_VAL_9999</string></resources>'
    )
    monkeypatch.setattr(arsc_strings, "parse_axml_to_etree", lambda _factory, **_kw: fake_root)

    # Binary AXML header magic 0x0003 with valid header/total sizes triggers AXML fallback
    binary_xml = struct.pack("<HHI", 0x0003, 8, 24) + b"\x00" * 16
    ctx = FakeContext(
        files={
            "res/values/strings.xml": binary_xml,
            "resources.arsc": b"\x02\x00\x0c\x00" + b"\x00" * 128,
        },
        declared_sizes={"resources.arsc": arsc_strings.MAX_ARSC_BYTES + 1},
    )
    table = extract_resource_strings(ctx)
    assert table.by_name == {"bin_synth_key": "SYNTH_BIN_AXML_VAL_9999"}


# ---------------------------------------------------------------------------
# Core parser & reference resolution tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("utf8", [True, False])
def test_parse_resources_arsc_utf8_and_utf16_with_default_locale_priority(utf8: bool) -> None:
    global_strings = [
        "SYNTH_DEFAULT_VALUE_1111",
        "SYNTH_LOCALE_OVERRIDE_2222",
        "SYNTH_ALIAS_TARGET_3333",
        "SYNTH_ONLY_LOCALE_4444",
    ]
    key_strings = ["app_api_key", "aliased_key", "locale_only_key"]

    # Locale override appears BEFORE default config to verify default always wins.
    locale_chunk = _build_type_chunk(
        type_id=1,
        config_locale=(b"zh", b"CN"),
        entries=[
            (0, 0x03, 1, 0),  # app_api_key -> locale value
            None,
            (2, 0x03, 3, 2),  # locale_only_key -> only in locale
        ],
    )
    default_chunk = _build_type_chunk(
        type_id=1,
        entries=[
            (0, 0x03, 0, 0),  # app_api_key -> default value
            (1, 0x01, 0x7F010000, 1),  # aliased_key -> @0x7f010000 (app_api_key)
            None,
        ],
    )
    raw = _build_arsc(
        global_strings=global_strings,
        key_strings=key_strings,
        type_chunks=[locale_chunk, default_chunk],
        utf8=utf8,
    )

    table = parse_resources_arsc(raw)
    assert table.by_name["app_api_key"] == "SYNTH_DEFAULT_VALUE_1111"
    assert table.by_name["aliased_key"] == "SYNTH_DEFAULT_VALUE_1111"
    assert table.by_name["locale_only_key"] == "SYNTH_ONLY_LOCALE_4444"
    assert table.by_id[0x7F010000] == ("app_api_key", "SYNTH_DEFAULT_VALUE_1111")
    assert table.by_id[0x7F010001] == ("aliased_key", "SYNTH_DEFAULT_VALUE_1111")

    # resolve_reference supports @string/<name>, @7FXXXXXX, @0x7fxxxxxx, and decimal IDs
    assert table.resolve_reference("@string/app_api_key") == "SYNTH_DEFAULT_VALUE_1111"
    assert table.resolve_reference("@7F010000") == "SYNTH_DEFAULT_VALUE_1111"
    assert table.resolve_reference("@0x7f010000") == "SYNTH_DEFAULT_VALUE_1111"
    assert table.resolve_reference(str(0x7F010000)) == "SYNTH_DEFAULT_VALUE_1111"
    assert table.resolve_reference("@color/primary") is None
    assert table.resolve_reference("@string/nonexistent") is None
    assert table.resolve_reference("12345") is None


@pytest.mark.parametrize("flags", [0x01, 0x02, 0x08])
def test_parse_resources_arsc_supports_sparse_offset16_and_compact_entries(flags: int) -> None:
    global_strings = ["SYNTH_ENTRY_ALPHA_1234", "SYNTH_ENTRY_BETA_5678"]
    key_strings = ["synth_alpha", "synth_beta"]
    if flags == 0x01:
        entries: list[tuple[int, int, int, int] | None] = [
            (0, 0x03, 0, 2),
            (1, 0x03, 1, 7),
        ]
        expected_ids = {0x7F010002: "SYNTH_ENTRY_ALPHA_1234", 0x7F010007: "SYNTH_ENTRY_BETA_5678"}
    else:
        entries = [(0, 0x03, 0, 0), None, (1, 0x03, 1, 2)]
        expected_ids = {0x7F010000: "SYNTH_ENTRY_ALPHA_1234", 0x7F010002: "SYNTH_ENTRY_BETA_5678"}

    chunk = _build_type_chunk(type_id=1, entries=entries, flags=flags)
    raw = _build_arsc(global_strings=global_strings, key_strings=key_strings, type_chunks=[chunk])
    table = parse_resources_arsc(raw)

    assert table.by_name == {
        "synth_alpha": "SYNTH_ENTRY_ALPHA_1234",
        "synth_beta": "SYNTH_ENTRY_BETA_5678",
    }
    for res_id, expected_val in expected_ids.items():
        assert table.resolve_reference(f"@{res_id:08X}") == expected_val


def test_parse_resources_arsc_bounds_string_pool_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(arsc_strings, "MAX_TOTAL_DECODED_BYTES", 40)
    global_strings = ["SYNTH_OK_01", "A" * 100]
    key_strings = ["k1", "k2"]
    chunk = _build_type_chunk(type_id=1, entries=[(0, 0x03, 0, 0), (1, 0x03, 1, 1)])
    raw = _build_arsc(global_strings=global_strings, key_strings=key_strings, type_chunks=[chunk])

    table = parse_resources_arsc(raw)
    assert isinstance(table, ResourceStringTable)
    assert "k2" not in table.by_name


def test_extract_resource_strings_caches_per_context_and_merges_xml_safely() -> None:
    class _CountingCtx(FakeContext):
        def __init__(self, **kwargs: object) -> None:
            super().__init__(**kwargs)  # type: ignore[arg-type]
            self.reads: list[str] = []

        def read_file(self, path: str) -> bytes | None:
            self.reads.append(path)
            return super().read_file(path)

    raw_arsc = _build_arsc(
        global_strings=["SYNTH_FROM_ARSC_1111"],
        key_strings=["arsc_key"],
        type_chunks=[_build_type_chunk(type_id=1, entries=[(0, 0x03, 0, 0)])],
    )
    xml_default = b'<resources><string name="xml_key">SYNTH_FROM_XML_2222</string></resources>'
    xml_locale = b'<resources><string name="xml_key">SYNTH_LOCALE_3333</string><string name="zh_only">SYNTH_ZH_4444</string></resources>'
    xml_xxe = b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><resources><string name="bad">&xxe;</string></resources>'
    poisoned = b'<resources><string name="poison">SYNTH_POISON_9999</string></resources>'

    ctx = _CountingCtx(
        files={
            "resources.arsc": raw_arsc,
            "res/values/strings.xml": xml_default,
            "res/values-zh-rCN/strings.xml": xml_locale,
            "res/values-en/strings.xml": xml_xxe,
            "res/values/../raw/strings.xml": poisoned,
        }
    )

    first = extract_resource_strings(ctx)
    second = extract_resource_strings(ctx)
    assert first is second
    assert ctx.reads.count("resources.arsc") == 1
    assert "res/values/../raw/strings.xml" not in ctx.reads

    assert first.by_name["arsc_key"] == "SYNTH_FROM_ARSC_1111"
    assert first.by_name["xml_key"] == "SYNTH_FROM_XML_2222"
    assert first.by_name["zh_only"] == "SYNTH_ZH_4444"
    assert "bad" not in first.by_name
    assert "poison" not in first.by_name


def test_extract_resource_strings_skips_reads_when_no_resource_files_listed() -> None:
    class _CountingCtx(FakeContext):
        def __init__(self, **kwargs: object) -> None:
            super().__init__(**kwargs)  # type: ignore[arg-type]
            self.reads: list[str] = []

        def read_file(self, path: str) -> bytes | None:
            self.reads.append(path)
            return super().read_file(path)

    ctx = _CountingCtx(files={"assets/config.json": b"{}"})
    table = extract_resource_strings(ctx)
    assert table.is_empty()
    assert ctx.reads == []


def test_is_values_strings_xml_path_and_snapshot_text_suffixes() -> None:
    assert is_values_strings_xml_path("res/values/strings.xml")
    assert is_values_strings_xml_path("res/values-zh-rCN/strings.xml")
    assert is_values_strings_xml_path("res/values-b+zh+Hans+CN/strings.xml")
    assert not is_values_strings_xml_path("res/values-/strings.xml")
    assert not is_values_strings_xml_path("res/values/../raw/strings.xml")
    assert not is_values_strings_xml_path("assets/res/values/strings.xml")

    for suffix in (".mjs", ".cjs", ".jsx", ".tsx", ".toml", ".env"):
        assert suffix in _TEXT_SUFFIXES


def test_parse_resources_arsc_bounds_alias_by_id_and_total_scanned_entries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Red-team regression: 240k-entry alias_by_id bomb & multi-chunk scan budget stay bounded."""
    # Craft a compact 4-chunk x 60,000-entry = 240,000 alias_by_id bomb where every entry offset
    # aliases offset 0 (a single 16-byte RES_TYPE_REFERENCE entry pointing to 0x7F010000).
    def _build_alias_bomb_chunk(type_id: int, count: int, target_res_id: int) -> bytes:
        config = bytearray(56)
        struct.pack_into("<I", config, 0, 56)
        header_size = 20 + len(config)
        # All `count` offsets point to offset 0 (single 16-byte entry at entries_base)
        index_table = b"\x00\x00\x00\x00" * count
        entry_blob = struct.pack("<HHI", 8, 0, 0) + struct.pack("<HBBI", 8, 0, 0x01, target_res_id)
        entries_start = header_size + len(index_table)
        total_size = entries_start + len(entry_blob)
        header = struct.pack(
            "<HHIBBHII",
            0x0201,
            header_size,
            total_size,
            type_id,
            0,
            0,
            count,
            entries_start,
        )
        return header + bytes(config) + index_table + entry_blob

    target_chunk = _build_type_chunk(type_id=1, entries=[(0, 0x03, 0, 0)])
    alias_chunks = [
        _build_alias_bomb_chunk(type_id=tid, count=60_000, target_res_id=0x7F010000)
        for tid in (2, 3, 4, 5)
    ]
    raw_bomb = _build_arsc(
        global_strings=["SYNTH_ALIAS_TARGET_VAL"],
        key_strings=["synth_alias_k"],
        type_strings=["string", "string", "string", "string", "string"],
        type_chunks=[target_chunk, *alias_chunks],
    )

    # 1. At default production limits, 240k-entry alias bomb is hard-capped at MAX_STRING_ENTRIES
    default_table = parse_resources_arsc(raw_bomb)
    assert len(default_table.by_id) <= arsc_strings.MAX_STRING_ENTRIES
    assert default_table.by_id[0x7F010000] == ("synth_alias_k", "SYNTH_ALIAS_TARGET_VAL")

    # 2. Under a tight cap, alias_by_id + best_by_id never exceeds MAX_STRING_ENTRIES
    monkeypatch.setattr(arsc_strings, "MAX_STRING_ENTRIES", 128)
    small_table = parse_resources_arsc(raw_bomb)
    assert len(small_table.by_id) <= 128
    assert small_table.by_id[0x7F010000] == ("synth_alias_k", "SYNTH_ALIAS_TARGET_VAL")

    # 2. Shared MAX_SCANNED_ENTRIES cuts off multi-chunk NO_ENTRY iteration bombs
    monkeypatch.setattr(arsc_strings, "MAX_STRING_ENTRIES", 100_000)
    monkeypatch.setattr(arsc_strings, "MAX_SCANNED_ENTRIES", 500)
    no_entry_chunk = _build_type_chunk(type_id=2, entries=[None] * 1000)
    late_chunk = _build_type_chunk(type_id=3, entries=[(0, 0x03, 0, 0)])
    raw_scan_bomb = _build_arsc(
        global_strings=["SYNTH_LATE_VAL"],
        key_strings=["synth_late_k"],
        type_strings=["string", "string", "string"],
        type_chunks=[no_entry_chunk, late_chunk],
    )
    scan_table = parse_resources_arsc(raw_scan_bomb)
    assert 0x7F030000 not in scan_table.by_id


def test_parse_resources_arsc_resolves_integer_bool_xml_and_keeps_string_entries_clean() -> None:
    global_strings = [
        "SYNTH_STR_VALUE_1001",
        "res/xml/synth_file_paths.xml",
        "",
    ]
    key_strings = [
        "synth_str_key",
        "int_pos",
        "int_zero",
        "int_neg",
        "int_min",
        "int_hex",
        "flag_on",
        "flag_off",
        "file_paths",
        "empty_xml",
        "primary_color",
    ]
    str_chunk = _build_type_chunk(type_id=1, entries=[(0, 0x03, 0, 0)])
    # Locale override appears before default config to verify default config wins for integers too.
    int_locale_chunk = _build_type_chunk(
        type_id=2,
        config_locale=(b"zh", b"CN"),
        entries=[(1, 0x10, 999, 0)],
    )
    int_default_chunk = _build_type_chunk(
        type_id=2,
        entries=[
            (1, 0x10, 42, 0),          # positive int32 -> "42"
            (2, 0x10, 0, 1),           # zero -> "0"
            (3, 0x10, 0xFFFFFFFF, 2),  # signed int32 -1 -> "-1"
            (4, 0x10, 0x80000000, 3),  # signed int32 min -> "-2147483648"
            (5, 0x11, 0x1A2B, 4),      # hex int -> "0x1a2b"
        ],
    )
    bool_chunk = _build_type_chunk(
        type_id=3,
        entries=[
            (6, 0x12, 0xFFFFFFFF, 0),  # true
            (7, 0x12, 0, 1),           # false
        ],
    )
    xml_chunk = _build_type_chunk(
        type_id=4,
        entries=[
            (8, 0x03, 1, 0),  # res/xml/synth_file_paths.xml
            (9, 0x03, 2, 1),  # empty path ignored
        ],
    )
    color_chunk = _build_type_chunk(
        type_id=5,
        entries=[(10, 0x1C, 0xFF112233, 0)],
    )
    raw = _build_arsc(
        global_strings=global_strings,
        key_strings=key_strings,
        type_strings=["string", "integer", "bool", "xml", "color"],
        type_chunks=[str_chunk, int_locale_chunk, int_default_chunk, bool_chunk, xml_chunk, color_chunk],
    )

    table = parse_resources_arsc(raw)
    assert not table.is_empty()
    # String-only structures remain strictly limited to R.string.* (zero scalar/xml noise).
    assert list(table.by_id) == [0x7F010000]
    assert table.by_name == {"synth_str_key": "SYNTH_STR_VALUE_1001"}
    assert table.entries == ((0x7F010000, "synth_str_key", "SYNTH_STR_VALUE_1001"),)

    # Named references
    assert table.resolve_reference("@string/synth_str_key") == "SYNTH_STR_VALUE_1001"
    assert table.resolve_reference("@integer/int_pos") == "42"
    assert table.resolve_reference("@+integer/int_zero") == "0"
    assert table.resolve_reference("@integer/int_neg") == "-1"
    assert table.resolve_reference("@integer/int_min") == "-2147483648"
    assert table.resolve_reference("@integer/int_hex") == "0x1a2b"
    assert table.resolve_reference("@bool/flag_on") == "true"
    assert table.resolve_reference("@bool/flag_off") == "false"
    assert table.resolve_reference("@xml/file_paths") == "res/xml/synth_file_paths.xml"
    assert table.resolve_reference("@xml/empty_xml") is None

    # Hex IDs resolve across typed entries; bare decimal requires explicit allow_bare_decimal_typed=True
    assert table.resolve_reference("@7F020002") == "-1"
    assert table.resolve_reference("@0x7f020004") == "0x1a2b"
    assert table.resolve_reference(str(0x7F030000)) is None
    assert table.resolve_reference(str(0x7F040000)) is None
    assert table.resolve_reference(str(0x7F030000), allow_bare_decimal_typed=True) == "true"
    assert (
        table.resolve_reference(str(0x7F040000), allow_bare_decimal_typed=True)
        == "res/xml/synth_file_paths.xml"
    )

    # Unsupported resource types remain unresolved
    for unsupported in (
        "@color/primary_color",
        "@7F050000",
        "@style/AppTheme",
        "@drawable/ic_synth",
        "@mipmap/ic_launcher",
        "@layout/activity_main",
    ):
        assert table.resolve_reference(unsupported) is None


def test_parse_resources_arsc_typed_two_hop_aliases_cycles_and_scalar_only_extract() -> None:
    global_strings = ["SYNTH_CROSS_STR_VAL"]
    key_strings = [
        "str_target",
        "int_hop2",
        "int_hop1",
        "int_base",
        "cyc_a",
        "cyc_b",
        "cyc_self",
        "xml_to_str",
    ]
    str_chunk = _build_type_chunk(type_id=1, entries=[(0, 0x03, 0, 0)])
    # int_hop2 (entry 0) -> int_hop1 (entry 1) -> int_base (entry 2) = 77;
    # cyc_a (entry 3) <-> cyc_b (entry 4); cyc_self (entry 5) -> self.
    int_chunk = _build_type_chunk(
        type_id=2,
        entries=[
            (1, 0x01, 0x7F020001, 0),
            (2, 0x01, 0x7F020002, 1),
            (3, 0x10, 77, 2),
            (4, 0x01, 0x7F020004, 3),
            (5, 0x01, 0x7F020003, 4),
            (6, 0x01, 0x7F020005, 5),
        ],
    )
    xml_chunk = _build_type_chunk(
        type_id=3,
        entries=[(7, 0x01, 0x7F010000, 0)],
    )
    raw = _build_arsc(
        global_strings=global_strings,
        key_strings=key_strings,
        type_strings=["string", "integer", "xml"],
        type_chunks=[str_chunk, int_chunk, xml_chunk],
    )
    table = parse_resources_arsc(raw)
    assert table.resolve_reference("@integer/int_base") == "77"
    assert table.resolve_reference("@integer/int_hop1") == "77"
    assert table.resolve_reference("@integer/int_hop2") == "77"
    assert table.resolve_reference("@integer/cyc_a") is None
    assert table.resolve_reference("@integer/cyc_b") is None
    assert table.resolve_reference("@integer/cyc_self") is None
    assert table.resolve_reference("@xml/xml_to_str") == "SYNTH_CROSS_STR_VAL"

    # ARSC containing ONLY scalar entries (no string entries) stays non-empty through extract_resource_strings.
    scalar_only_raw = _build_arsc(
        global_strings=[],
        key_strings=["only_int"],
        type_strings=["integer"],
        type_chunks=[_build_type_chunk(type_id=1, entries=[(0, 0x10, 123, 0)])],
    )
    ctx = FakeContext(files={"resources.arsc": scalar_only_raw})
    extracted = extract_resource_strings(ctx)
    assert not extracted.is_empty()
    assert extracted.entries == ()
    assert extracted.resolve_reference("@integer/only_int") == "123"


def test_parse_resources_arsc_typed_isolated_budgets_preserve_string_priority(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Oversized typed chunks preceding string chunks MUST NOT starve string extraction and record truncation."""
    monkeypatch.setattr(arsc_strings, "MAX_STRING_ENTRIES", 12)
    int_entries = [(i % 2, 0x10, i, i) for i in range(30)]
    raw_cap = _build_arsc(
        global_strings=["SYNTH_CAP_STR"],
        key_strings=["k_a", "k_b"],
        type_strings=["integer", "string"],
        type_chunks=[
            # Oversized integer chunk comes BEFORE string chunk!
            _build_type_chunk(type_id=1, entries=int_entries),
            _build_type_chunk(type_id=2, entries=[(0, 0x03, 0, 0)]),
        ],
    )
    capped = parse_resources_arsc(raw_cap)
    assert capped.resolve_reference("@string/k_a") == "SYNTH_CAP_STR"
    assert len(capped.typed_by_id) <= 12
    assert capped.strings_truncated is False
    assert capped.typed_truncated is True

    monkeypatch.setattr(arsc_strings, "MAX_STRING_ENTRIES", 100_000)
    monkeypatch.setattr(arsc_strings, "MAX_SCANNED_ENTRIES", 40)
    raw_scan = _build_arsc(
        global_strings=["SYNTH_LATE_STR"],
        key_strings=["k_late"],
        type_strings=["integer", "bool", "string"],
        type_chunks=[
            _build_type_chunk(type_id=1, entries=[None] * 100),
            _build_type_chunk(type_id=2, entries=[(0, 0x12, 1, 0)]),
            _build_type_chunk(type_id=3, entries=[(0, 0x03, 0, 0)]),
        ],
    )
    scanned = parse_resources_arsc(raw_scan)
    assert scanned.resolve_reference("@string/k_late") == "SYNTH_LATE_STR"
    assert 0x7F020000 not in scanned.typed_by_id
    assert scanned.strings_truncated is False
    assert scanned.typed_truncated is True

    # When string chunk itself exceeds budget, strings_truncated is True and propagates to coverage receipts.
    monkeypatch.setattr(arsc_strings, "MAX_STRING_ENTRIES", 2)
    monkeypatch.setattr(arsc_strings, "MAX_SCANNED_ENTRIES", 100_000)
    raw_str_trunc = _build_arsc(
        global_strings=["S0", "S1", "S2", "S3"],
        key_strings=["k0", "k1", "k2", "k3"],
        type_strings=["string"],
        type_chunks=[
            _build_type_chunk(
                type_id=1,
                entries=[(i, 0x03, i, i) for i in range(4)],
            )
        ],
    )
    str_trunc = parse_resources_arsc(raw_str_trunc)
    assert str_trunc.strings_truncated is True
    assert len(str_trunc.by_id) == 2

    from fxapk.analyzers.backend_credential import BackendCredentialAnalyzer
    from fxapk.analyzers.config_keys import ConfigKeysAnalyzer

    ctx_trunc = FakeContext(
        package_name="com.example.trunc",
        manifest_xml='<manifest package="com.example.trunc"><application/></manifest>',
        files={"resources.arsc": raw_str_trunc},
    )
    ck_res = ConfigKeysAnalyzer().analyze(ctx_trunc)
    assert ck_res.meta.get("config_keys_input_errors", {}).get("arsc_strings_truncated") == 1
    assert ck_res.meta.get("config_keys_budget_exhausted") is True
    bc_res = BackendCredentialAnalyzer().analyze(ctx_trunc)
    assert bc_res.meta.get("backend_credential_budget_exhausted") == 1

    # Typed-only truncation MUST emit top-level config_keys_budget_exhausted so visibility marks
    # resources partial and blocks no_remote_config even when strings/DEX/text scans are complete!
    from fxapk.core import visibility

    ctx_typed_trunc = FakeContext(
        package_name="com.example.typedtrunc",
        manifest_xml='<manifest package="com.example.typedtrunc"><application/></manifest>',
        files={"resources.arsc": raw_cap},
    )
    monkeypatch.setattr(arsc_strings, "MAX_STRING_ENTRIES", 12)
    ck_typed = ConfigKeysAnalyzer().analyze(ctx_typed_trunc)
    assert ck_typed.meta.get("config_keys_input_errors", {}).get("arsc_typed_truncated") == 1
    assert ck_typed.meta.get("config_keys_budget_exhausted") is True
    vis = visibility.assess(
        {
            "meta": {
                **ck_typed.meta,
                "resource_files_scanned": 5,
                "dex_strings_count": 100,
            }
        }
    )
    assert vis["sources"]["resource"]["visibility"] == visibility.VIS_PARTIAL
    assert vis["claims"]["no_remote_config"]["eligible"] is False
    assert "no_remote_config" in vis.get("blocked_claims", [])


def test_parse_resources_arsc_two_hop_default_alias_beats_locale_fallback() -> None:
    """Two-hop default alias A -> B -> C (42) MUST NOT resolve to B's locale fallback (99)."""
    from fxapk.analyzers.config_keys import ConfigKeysAnalyzer

    # A (0x7F010000): default alias -> B (0x7F010001)
    # B (0x7F010001): default alias -> C (0x7F010002), PLUS locale direct value 99
    # C (0x7F010002): default direct value 42
    default_chunk = _build_type_chunk(
        type_id=1,
        entries=[
            (0, 0x01, 0x7F010001, 0),
            (1, 0x01, 0x7F010002, 1),
            (2, 0x10, 42, 2),
        ],
    )
    locale_chunk = _build_type_chunk(
        type_id=1,
        entries=[None, (1, 0x10, 99, 1)],
        config_locale=(b"en", b"US"),
    )
    raw = _build_arsc(
        global_strings=[],
        key_strings=["int_a", "int_b", "int_c"],
        type_strings=["integer"],
        type_chunks=[locale_chunk, default_chunk],
    )
    table = parse_resources_arsc(raw)
    assert table.resolve_reference("@integer/int_a") == "42"
    assert table.resolve_reference("@integer/int_b") == "42"
    assert table.resolve_reference("@integer/int_c") == "42"

    manifest = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.alias">\n'
        '  <application><meta-data android:name="SYNTH_RETRY" android:value="@integer/int_a"/></application>\n'
        "</manifest>\n"
    )
    ctx = FakeContext(
        package_name="com.example.alias",
        manifest_xml=manifest,
        files={"resources.arsc": raw},
    )
    res = ConfigKeysAnalyzer().analyze(ctx)
    assert any(l.value == "SYNTH_RETRY=42" for l in res.leads)
    assert all(l.value != "SYNTH_RETRY=99" for l in res.leads)


def test_parse_resources_arsc_same_type_alias_enforcement_and_xml_nul_rejection() -> None:
    """Cross-type aliases fail closed (only xml may reference non-empty NUL-free strings) and NUL XML paths are rejected."""
    global_strings = [
        "res/xml/from_str.xml",
        "res/xml/a.xml\x00evil",
        "\x00",
        "   ",
    ]
    key_strings = [
        "str_ok_xml",
        "str_nul_xml",
        "str_ws",
        "int_direct",
        "int_ref_bool",
        "int_ref_str",
        "bool_direct",
        "bool_ref_int",
        "bool_ref_str",
        "xml_ref_int",
        "xml_ref_bool",
        "xml_ref_str_ok",
        "xml_ref_str_nul",
        "xml_ref_str_ws",
        "xml_direct_nul_only",
        "xml_direct_nul_embedded",
    ]
    # type 1: string
    str_chunk = _build_type_chunk(
        type_id=1,
        entries=[
            (0, 0x03, 0, 0),  # 0x7F010000 -> "res/xml/from_str.xml"
            (1, 0x03, 1, 1),  # 0x7F010001 -> "res/xml/a.xml\x00evil"
            (2, 0x03, 3, 2),  # 0x7F010002 -> "   "
        ],
    )
    # type 2: integer
    int_chunk = _build_type_chunk(
        type_id=2,
        entries=[
            (3, 0x10, 99, 0),          # 0x7F020000 -> "99"
            (4, 0x01, 0x7F030000, 1),  # int -> @bool/bool_direct (must NOT resolve)
            (5, 0x01, 0x7F010000, 2),  # int -> @string/str_ok_xml (must NOT resolve)
        ],
    )
    # type 3: bool
    bool_chunk = _build_type_chunk(
        type_id=3,
        entries=[
            (6, 0x12, 1, 0),           # 0x7F030000 -> "true"
            (7, 0x01, 0x7F020000, 1),  # bool -> @integer/int_direct (must NOT resolve)
            (8, 0x01, 0x7F010000, 2),  # bool -> @string/str_ok_xml (must NOT resolve)
        ],
    )
    # type 4: xml
    xml_chunk = _build_type_chunk(
        type_id=4,
        entries=[
            (9, 0x01, 0x7F020000, 0),   # xml -> @integer/int_direct (must NOT resolve)
            (10, 0x01, 0x7F030000, 1),  # xml -> @bool/bool_direct (must NOT resolve)
            (11, 0x01, 0x7F010000, 2),  # xml -> @string/str_ok_xml (resolves)
            (12, 0x01, 0x7F010001, 3),  # xml -> @string/str_nul_xml (must NOT resolve)
            (13, 0x01, 0x7F010002, 4),  # xml -> @string/str_ws (must NOT resolve)
            (14, 0x03, 2, 5),           # direct xml "\x00" (must NOT resolve)
            (15, 0x03, 1, 6),           # direct xml "res/xml/a.xml\x00evil" (must NOT resolve)
        ],
    )
    raw = _build_arsc(
        global_strings=global_strings,
        key_strings=key_strings,
        type_strings=["string", "integer", "bool", "xml"],
        type_chunks=[str_chunk, int_chunk, bool_chunk, xml_chunk],
    )
    table = parse_resources_arsc(raw)

    assert table.resolve_reference("@integer/int_direct") == "99"
    assert table.resolve_reference("@integer/int_ref_bool") is None
    assert table.resolve_reference("@integer/int_ref_str") is None

    assert table.resolve_reference("@bool/bool_direct") == "true"
    assert table.resolve_reference("@bool/bool_ref_int") is None
    assert table.resolve_reference("@bool/bool_ref_str") is None

    assert table.resolve_reference("@xml/xml_ref_int") is None
    assert table.resolve_reference("@xml/xml_ref_bool") is None
    assert table.resolve_reference("@xml/xml_ref_str_ok") == "res/xml/from_str.xml"
    assert table.resolve_reference("@xml/xml_ref_str_nul") is None
    assert table.resolve_reference("@xml/xml_ref_str_ws") is None
    assert table.resolve_reference("@xml/xml_direct_nul_only") is None
    assert table.resolve_reference("@xml/xml_direct_nul_embedded") is None


def test_parse_resources_arsc_multihop_aliases_hop_cap_and_cycles() -> None:
    """3-hop acyclic aliases resolve regardless of order (no baseline regression); >MAX_ALIAS_HOPS marks truncation; cycles do NOT."""
    from fxapk.analyzers.backend_credential import BackendCredentialAnalyzer
    from fxapk.analyzers.config_keys import ConfigKeysAnalyzer
    from fxapk.core import visibility

    # Target-first AND forward-order 3-hop string chains MUST both resolve (reusing memoized acyclic results).
    # Target-first: entry 0 = direct, entry 1 -> 0, entry 2 -> 1, entry 3 -> 2 (protected cloud key).
    raw_str_3hop_target_first = _build_arsc(
        global_strings=["SYNTH_3HOP_ALIYUN_SECRET_778899"],
        key_strings=["str_base", "str_h1", "str_h2", "aliyun_access_key_secret"],
        type_strings=["string"],
        type_chunks=[
            _build_type_chunk(
                type_id=1,
                entries=[
                    (0, 0x03, 0, 0),
                    (1, 0x01, 0x7F010000, 1),
                    (2, 0x01, 0x7F010001, 2),
                    (3, 0x01, 0x7F010002, 3),
                ],
            )
        ],
    )
    t_str3 = parse_resources_arsc(raw_str_3hop_target_first)
    assert t_str3.resolve_reference("@string/aliyun_access_key_secret") == "SYNTH_3HOP_ALIYUN_SECRET_778899"
    assert t_str3.strings_truncated is False
    bc_3hop = BackendCredentialAnalyzer().analyze(
        FakeContext(
            package_name="com.example.hop3cred",
            manifest_xml='<manifest package="com.example.hop3cred"><application/></manifest>',
            files={"resources.arsc": raw_str_3hop_target_first},
        )
    )
    assert any("SYNTH_3HOP_ALIYUN_SECRET_778899" in lead.value for lead in bc_3hop.leads)

    # Forward-order 3-hop typed chain also resolves cleanly.
    raw_int_3hop = _build_arsc(
        global_strings=[],
        key_strings=["int_a", "int_b", "int_c", "int_d"],
        type_strings=["integer"],
        type_chunks=[
            _build_type_chunk(
                type_id=1,
                entries=[
                    (0, 0x01, 0x7F010001, 0),
                    (1, 0x01, 0x7F010002, 1),
                    (2, 0x01, 0x7F010003, 2),
                    (3, 0x10, 42, 3),
                ],
            )
        ],
    )
    t_int3 = parse_resources_arsc(raw_int_3hop)
    assert t_int3.resolve_reference("@integer/int_a") == "42"
    assert t_int3.typed_truncated is False

    # Chain exceeding MAX_ALIAS_HOPS (17 hops) stops at cap, marks truncated, and blocks no_remote_config.
    hop_limit = arsc_strings.MAX_ALIAS_HOPS
    deep_keys = [f"k_{i}" for i in range(hop_limit + 2)]
    deep_int_entries = [
        (i, 0x01, 0x7F010000 + i + 1, i) for i in range(hop_limit + 1)
    ] + [(hop_limit + 1, 0x10, 42, hop_limit + 1)]
    raw_deep_int = _build_arsc(
        global_strings=[],
        key_strings=deep_keys,
        type_strings=["integer"],
        type_chunks=[_build_type_chunk(type_id=1, entries=deep_int_entries)],
    )
    t_deep_int = parse_resources_arsc(raw_deep_int)
    assert t_deep_int.resolve_reference("@integer/k_1") == "42"
    assert t_deep_int.resolve_reference("@integer/k_0") is None
    assert t_deep_int.typed_truncated is True
    assert t_deep_int.strings_truncated is False

    manifest = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.hopcap">\n'
        '  <application><meta-data android:name="SYNTH_HOPCAP" android:value="@integer/k_0"/></application>\n'
        "</manifest>\n"
    )
    ck_res = ConfigKeysAnalyzer().analyze(
        FakeContext(
            package_name="com.example.hopcap",
            manifest_xml=manifest,
            files={"resources.arsc": raw_deep_int},
        )
    )
    assert ck_res.meta.get("config_keys_budget_exhausted") is True
    assert ck_res.meta.get("config_keys_input_errors", {}).get("arsc_typed_truncated") == 1
    vis = visibility.assess(
        {"meta": {**ck_res.meta, "resource_files_scanned": 4, "dex_strings_count": 80}}
    )
    assert vis["sources"]["resource"]["visibility"] == visibility.VIS_PARTIAL
    assert vis["claims"]["no_remote_config"]["eligible"] is False
    assert "no_remote_config" in vis.get("blocked_claims", [])

    # Deep string chain exceeding MAX_ALIAS_HOPS also sets strings_truncated.
    deep_str_entries = [
        (i, 0x01, 0x7F010000 + i + 1, i) for i in range(hop_limit + 1)
    ] + [(hop_limit + 1, 0x03, 0, hop_limit + 1)]
    raw_deep_str = _build_arsc(
        global_strings=["SYNTH_STR_42"],
        key_strings=deep_keys,
        type_strings=["string"],
        type_chunks=[_build_type_chunk(type_id=1, entries=deep_str_entries)],
    )
    t_deep_str = parse_resources_arsc(raw_deep_str)
    assert t_deep_str.resolve_reference("@string/k_1") == "SYNTH_STR_42"
    assert t_deep_str.resolve_reference("@string/k_0") is None
    assert t_deep_str.strings_truncated is True
    assert t_deep_str.typed_truncated is False

    # Confirmed 2-, 3-, and 4-node alias cycles MUST NOT set truncated flags.
    raw_cycles = _build_arsc(
        global_strings=[],
        key_strings=["c2a", "c2b", "c3a", "c3b", "c3c", "c4a", "c4b", "c4c", "c4d"],
        type_strings=["integer", "string"],
        type_chunks=[
            _build_type_chunk(
                type_id=1,
                entries=[
                    (0, 0x01, 0x7F010001, 0),
                    (1, 0x01, 0x7F010000, 1),
                    (2, 0x01, 0x7F010003, 2),
                    (3, 0x01, 0x7F010004, 3),
                    (4, 0x01, 0x7F010002, 4),
                    (5, 0x01, 0x7F010006, 5),
                    (6, 0x01, 0x7F010007, 6),
                    (7, 0x01, 0x7F010008, 7),
                    (8, 0x01, 0x7F010005, 8),
                ],
            ),
            _build_type_chunk(
                type_id=2,
                entries=[
                    (2, 0x01, 0x7F020001, 0),
                    (3, 0x01, 0x7F020002, 1),
                    (4, 0x01, 0x7F020000, 2),
                ],
            ),
        ],
    )
    t_cyc = parse_resources_arsc(raw_cycles)
    assert t_cyc.resolve_reference("@integer/c3a") is None
    assert t_cyc.resolve_reference("@integer/c4a") is None
    assert t_cyc.resolve_reference("@string/c3a") is None
    assert t_cyc.typed_truncated is False
    assert t_cyc.strings_truncated is False


def test_broken_default_alias_preserves_locale_direct_string_evidence_and_records_gap() -> None:
    """A dangling default alias must NOT leak locale fallback via resolve_reference, yet MUST preserve direct locale strings in entries and emit a coverage gap."""
    from fxapk.analyzers.backend_credential import BackendCredentialAnalyzer
    from fxapk.analyzers.config_keys import ConfigKeysAnalyzer

    default_chunk = _build_type_chunk(
        type_id=1,
        entries=[(0, 0x01, 0x7F019999, 0)],  # default alias -> missing target
    )
    locale_chunk = _build_type_chunk(
        type_id=1,
        entries=[(0, 0x03, 0, 0)],  # en-GB direct credential string
        config_locale=(b"en", b"GB"),
    )
    raw = _build_arsc(
        global_strings=["SYNTH_LOCALE_CREDENTIAL_01"],
        key_strings=["aliyun_access_key_secret"],
        type_strings=["string"],
        type_chunks=[default_chunk, locale_chunk],
    )
    table = parse_resources_arsc(raw)
    # Reference resolution does NOT impersonate the broken default alias with en-GB.
    assert table.resolve_reference("@string/aliyun_access_key_secret") is None
    assert table.resolve_reference("@7F010000") is None
    # Direct locale evidence IS retained in entries for scanning, and coverage gap IS recorded.
    assert (0x7F010000, "aliyun_access_key_secret", "SYNTH_LOCALE_CREDENTIAL_01") in table.entries
    assert table.strings_truncated is True

    ctx = FakeContext(
        package_name="com.example.localecred",
        manifest_xml='<manifest package="com.example.localecred"><application/></manifest>',
        files={"resources.arsc": raw},
    )
    ck_res = ConfigKeysAnalyzer().analyze(ctx)
    assert any("SYNTH_LOCALE_CREDENTIAL_01" in lead.value for lead in ck_res.leads)
    assert ck_res.meta.get("config_keys_budget_exhausted") is True
    bc_res = BackendCredentialAnalyzer().analyze(ctx)
    assert any("SYNTH_LOCALE_CREDENTIAL_01" in lead.value for lead in bc_res.leads)
    assert bc_res.meta.get("backend_credential_budget_exhausted") == 1


def test_successful_default_alias_preserves_differing_locale_direct_credential() -> None:
    """When default alias A->B->C->D resolves cleanly AND A has a differing locale direct value, entries MUST keep BOTH."""
    from fxapk.analyzers.backend_credential import BackendCredentialAnalyzer
    from fxapk.analyzers.config_keys import ConfigKeysAnalyzer

    default_chunk = _build_type_chunk(
        type_id=1,
        entries=[
            (0, 0x01, 0x7F010001, 0),  # A -> B
            (1, 0x01, 0x7F010002, 1),  # B -> C
            (2, 0x01, 0x7F010003, 2),  # C -> D
            (3, 0x03, 0, 3),           # D = default credential
        ],
    )
    locale_chunk = _build_type_chunk(
        type_id=1,
        entries=[(0, 0x03, 1, 0)],  # A (en-GB) = distinct locale credential
        config_locale=(b"en", b"GB"),
    )
    raw = _build_arsc(
        global_strings=["SYNTH_DEFAULT_CRED_01", "SYNTH_LOCALE_CRED_02"],
        key_strings=["aliyun_access_key_secret", "hop_b", "hop_c", "hop_d"],
        type_strings=["string"],
        type_chunks=[default_chunk, locale_chunk],
    )
    table = parse_resources_arsc(raw)
    # Reference resolution returns the winning default alias value.
    assert table.resolve_reference("@string/aliyun_access_key_secret") == "SYNTH_DEFAULT_CRED_01"
    assert table.resolve_reference("@7F010000") == "SYNTH_DEFAULT_CRED_01"
    # Scanner entries keep BOTH the resolved default alias value AND the en-GB direct string.
    assert (0x7F010000, "aliyun_access_key_secret", "SYNTH_DEFAULT_CRED_01") in table.entries
    assert (0x7F010000, "aliyun_access_key_secret", "SYNTH_LOCALE_CRED_02") in table.entries

    ctx = FakeContext(
        package_name="com.example.bothcred",
        manifest_xml='<manifest package="com.example.bothcred"><application/></manifest>',
        files={"resources.arsc": raw},
    )
    ck_res = ConfigKeysAnalyzer().analyze(ctx)
    ck_vals = {lead.value for lead in ck_res.leads}
    assert "aliyun_access_key_secret=SYNTH_DEFAULT_CRED_01" in ck_vals
    assert "aliyun_access_key_secret=SYNTH_LOCALE_CRED_02" in ck_vals

    bc_res = BackendCredentialAnalyzer().analyze(ctx)
    bc_vals = {lead.value for lead in bc_res.leads}
    assert any("SYNTH_DEFAULT_CRED_01" in v for v in bc_vals)
    assert any("SYNTH_LOCALE_CRED_02" in v for v in bc_vals)


def test_manifest_referenced_cycle_and_type_mismatch_emit_non_budget_coverage_gap() -> None:
    """Cyclic and type-mismatched ARSC aliases referenced by manifest record arsc_ref_* + read_failed (NOT budget_exhausted) and block no_remote_config."""
    from fxapk.analyzers.config_keys import ConfigKeysAnalyzer
    from fxapk.core import visibility

    # Default self-cycle overrides en-GB direct string; integer cycle & int->bool mismatch also present.
    str_default = _build_type_chunk(type_id=1, entries=[(0, 0x01, 0x7F010000, 0)])
    str_locale = _build_type_chunk(
        type_id=1,
        entries=[(0, 0x03, 0, 0)],
        config_locale=(b"en", b"GB"),
    )
    int_chunk = _build_type_chunk(
        type_id=2,
        entries=[
            (1, 0x01, 0x7F020001, 0),  # cyc_int_a -> cyc_int_b
            (2, 0x01, 0x7F020000, 1),  # cyc_int_b -> cyc_int_a
            (3, 0x01, 0x7F030000, 2),  # int_to_bool -> @bool/flag
        ],
    )
    bool_chunk = _build_type_chunk(type_id=3, entries=[(4, 0x12, 1, 0)])
    raw = _build_arsc(
        global_strings=["SYNTH_LOCALE_UNDER_CYCLE"],
        key_strings=["str_self_cyc", "cyc_int_a", "cyc_int_b", "int_to_bool", "flag"],
        type_strings=["string", "integer", "bool"],
        type_chunks=[str_default, str_locale, int_chunk, bool_chunk],
    )
    table = parse_resources_arsc(raw)
    assert table.resolve_reference("@string/str_self_cyc") is None
    assert table.strings_truncated is False
    assert table.typed_truncated is False
    assert table.unresolved_ref_reason("@string/str_self_cyc") == ("string", "cycle")
    assert table.unresolved_ref_reason("@integer/cyc_int_a") == ("integer", "cycle")
    assert table.unresolved_ref_reason("@integer/int_to_bool") == ("integer", "type_mismatch")
    assert (0x7F010000, "str_self_cyc", "SYNTH_LOCALE_UNDER_CYCLE") in table.entries

    manifest = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.cycgap">\n'
        "  <application>\n"
        '    <meta-data android:name="SYNTH_STR_CYC" android:value="@string/str_self_cyc"/>\n'
        '    <meta-data android:name="SYNTH_INT_CYC" android:value="@integer/cyc_int_a"/>\n'
        '    <meta-data android:name="SYNTH_TYPE_BAD" android:value="@integer/int_to_bool"/>\n'
        "  </application>\n"
        "</manifest>\n"
    )
    ck_res = ConfigKeysAnalyzer().analyze(
        FakeContext(
            package_name="com.example.cycgap",
            manifest_xml=manifest,
            files={"resources.arsc": raw},
        )
    )
    leads = {lead.value: lead for lead in ck_res.leads}
    assert "SYNTH_STR_CYC=@string/str_self_cyc" in leads
    assert "cycle" in leads["SYNTH_STR_CYC=@string/str_self_cyc"].notes
    assert "SYNTH_INT_CYC=@integer/cyc_int_a" in leads
    assert "cycle" in leads["SYNTH_INT_CYC=@integer/cyc_int_a"].notes
    assert "SYNTH_TYPE_BAD=@integer/int_to_bool" in leads
    assert "type_mismatch" in leads["SYNTH_TYPE_BAD=@integer/int_to_bool"].notes

    # Must NOT be conflated with budget_exhausted; must emit arsc_ref_* + config_keys_read_failed -> VIS_PARTIAL.
    assert "config_keys_budget_exhausted" not in ck_res.meta
    errs = ck_res.meta.get("config_keys_input_errors", {})
    assert errs.get("arsc_ref_cycle") == 2
    assert errs.get("arsc_ref_type_mismatch") == 1
    assert ck_res.meta.get("config_keys_read_failed") == 3

    vis = visibility.assess(
        {"meta": {**ck_res.meta, "resource_files_scanned": 3, "dex_strings_count": 50}}
    )
    assert vis["sources"]["resource"]["visibility"] == visibility.VIS_PARTIAL
    assert vis["claims"]["no_remote_config"]["eligible"] is False
    assert "no_remote_config" in vis.get("blocked_claims", [])


def test_type_id_offset_external_default_alias_structure_truncation_and_xml_alias_reasons() -> None:
    """Covers type_id_offset resource ID construction, external default alias priority, structural truncation, and XML alias distinct reasons."""
    from fxapk.analyzers.config_keys import ConfigKeysAnalyzer
    from fxapk.core import visibility

    # 1) Feature split type_id_offset=2 with local XML type_id=1 -> full ID is 0x7F030000 (NOT 0x7F010000).
    raw_offset = _build_arsc(
        global_strings=["res/xml/feat_off.xml"],
        key_strings=["feat_off_xml"],
        type_strings=["xml"],
        type_chunks=[_build_type_chunk(type_id=1, entries=[(0, 0x03, 0, 0)])],
        type_id_offset=2,
    )
    t_off = parse_resources_arsc(raw_offset, apk_members=["resources.arsc", "res/xml/feat_off.xml"])
    assert t_off.resolve_reference("@7F030000") == "res/xml/feat_off.xml"
    assert t_off.resolve_reference("@7F010000") is None

    # 8-bit overflow (type_id + type_id_offset > 0xFF) fails closed with dense_id_overflow.
    raw_off_ovf = _build_arsc(
        global_strings=["res/xml/ovf.xml"],
        key_strings=["ovf_xml"],
        type_strings=["xml"],
        type_chunks=[_build_type_chunk(type_id=1, entries=[(0, 0x03, 0, 0)])],
        type_id_offset=255,
    )
    t_off_ovf = parse_resources_arsc(raw_off_ovf, apk_members=["resources.arsc", "res/xml/ovf.xml"])
    assert t_off_ovf.dense_id_overflow is True
    assert t_off_ovf.typed_truncated is True
    assert t_off_ovf.resolve_reference("@7F000000") is None

    # 2) Default integer alias pointing to framework resource (0x010E0000) beats locale fallback 99 and records external_ref gap.
    raw_ext = _build_arsc(
        global_strings=[],
        key_strings=["anim_dur"],
        type_strings=["integer"],
        type_chunks=[
            _build_type_chunk(type_id=1, entries=[(0, 0x01, 0x010E0000, 0)]),
            _build_type_chunk(type_id=1, entries=[(0, 0x10, 99, 0)], config_locale=(b"en", b"US")),
        ],
    )
    t_ext = parse_resources_arsc(raw_ext)
    assert t_ext.resolve_reference("@integer/anim_dur") is None
    assert t_ext.unresolved_ref_reason("@integer/anim_dur") == ("integer", "external_ref")
    ck_ext = ConfigKeysAnalyzer().analyze(
        FakeContext(
            package_name="com.example.extref",
            manifest_xml=(
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.extref">'
                '<application><meta-data android:name="SYNTH_ANIM" android:value="@integer/anim_dur"/></application>'
                "</manifest>"
            ),
            files={"resources.arsc": raw_ext},
        )
    )
    assert all(l.value != "SYNTH_ANIM=99" for l in ck_ext.leads)
    assert ck_ext.meta.get("config_keys_input_errors", {}).get("arsc_ref_external_ref") == 1
    assert ck_ext.meta.get("config_keys_read_failed") == 1
    vis_ext = visibility.assess(
        {"meta": {**ck_ext.meta, "resource_files_scanned": 3, "dex_strings_count": 50}}
    )
    assert vis_ext["sources"]["resource"]["visibility"] == visibility.VIS_PARTIAL
    assert vis_ext["claims"]["no_remote_config"]["eligible"] is False

    # 3) Structural truncation (header ftotal_size > actual bytes by +16) preserves parsed value 42 AND blocks no_remote_config.
    raw_ok_int = bytearray(
        _build_arsc(
            global_strings=[],
            key_strings=["valid_int"],
            type_strings=["integer"],
            type_chunks=[_build_type_chunk(type_id=1, entries=[(0, 0x10, 42, 0)])],
        )
    )
    orig_total = struct.unpack_from("<I", raw_ok_int, 4)[0]
    struct.pack_into("<I", raw_ok_int, 4, orig_total + 16)
    t_trunc = parse_resources_arsc(bytes(raw_ok_int))
    assert t_trunc.resolve_reference("@integer/valid_int") == "42"
    assert t_trunc.structure_truncated is True
    assert t_trunc.strings_truncated is False
    assert t_trunc.typed_truncated is False
    ck_trunc = ConfigKeysAnalyzer().analyze(
        FakeContext(
            package_name="com.example.structtrunc",
            manifest_xml=(
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.structtrunc">'
                '<application><meta-data android:name="SYNTH_VALID" android:value="@integer/valid_int"/></application>'
                "</manifest>"
            ),
            files={"resources.arsc": bytes(raw_ok_int)},
        )
    )
    assert any(l.value == "SYNTH_VALID=42" for l in ck_trunc.leads)
    assert ck_trunc.meta.get("config_keys_input_errors", {}).get("arsc_structure_truncated") == 1
    assert ck_trunc.meta.get("config_keys_read_failed") == 1
    vis_trunc = visibility.assess(
        {"meta": {**ck_trunc.meta, "resource_files_scanned": 3, "dex_strings_count": 50}}
    )
    assert vis_trunc["sources"]["resource"]["visibility"] == visibility.VIS_PARTIAL
    assert vis_trunc["claims"]["no_remote_config"]["eligible"] is False

    # 4) XML alias failures (self-cycle vs dangling missing target) preserve distinct arsc_ref_* reasons separate from member binding.
    raw_xml_alias = _build_arsc(
        global_strings=["res/xml/not_in_apk.xml"],
        key_strings=["xml_cyc", "xml_missing_target", "xml_missing_member"],
        type_strings=["xml"],
        type_chunks=[
            _build_type_chunk(
                type_id=1,
                entries=[
                    (0, 0x01, 0x7F010000, 0),  # self-cycle
                    (1, 0x01, 0x7F019999, 1),  # missing target
                    (2, 0x03, 0, 2),           # valid path string, missing APK member
                ],
            )
        ],
    )
    t_xa = parse_resources_arsc(raw_xml_alias, apk_members=["resources.arsc"])
    assert t_xa.unresolved_ref_reason("@xml/xml_cyc") == ("xml", "cycle")
    assert t_xa.unresolved_ref_reason("@xml/xml_missing_target") == ("xml", "missing")
    assert t_xa.unbound_xml_reason("@xml/xml_cyc") is None
    assert t_xa.unbound_xml_reason("@xml/xml_missing_target") is None
    assert t_xa.unbound_xml_reason("@xml/xml_missing_member") == "missing"

    ck_xa = ConfigKeysAnalyzer().analyze(
        FakeContext(
            package_name="com.example.xmlalias",
            manifest_xml=(
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.xmlalias">'
                "<application>"
                '<meta-data android:name="XA_CYC" android:resource="@xml/xml_cyc"/>'
                '<meta-data android:name="XA_MISS_TGT" android:resource="@xml/xml_missing_target"/>'
                '<meta-data android:name="XA_MISS_MEM" android:resource="@xml/xml_missing_member"/>'
                "</application></manifest>"
            ),
            files={"resources.arsc": raw_xml_alias},
        )
    )
    errs_xa = ck_xa.meta.get("config_keys_input_errors", {})
    assert errs_xa.get("arsc_ref_cycle") == 1
    assert errs_xa.get("arsc_ref_missing") == 1
    assert errs_xa.get("arsc_xml_unbound_missing") == 1
    assert "arsc_xml_unbound_unresolved_alias" not in errs_xa

    # 5) Explicit @null resource alias overrides lower-priority locale fallback WITHOUT recording a read failure or blocking no_remote_config.
    raw_null = _build_arsc(
        global_strings=["res/xml/locale_cfg.xml", "SYNTH_LOCALE_SECRET_IGNORED_BY_NULL"],
        key_strings=["optional_config", "optional_secret"],
        type_strings=["xml", "string"],
        type_chunks=[
            _build_type_chunk(type_id=1, entries=[(0, 0x01, 0, 0)]),  # default @null
            _build_type_chunk(
                type_id=1,
                entries=[(0, 0x03, 0, 0)],
                config_locale=(b"en", b"US"),
            ),
            _build_type_chunk(type_id=2, entries=[(1, 0x01, 0, 0)]),  # default @null string
            _build_type_chunk(
                type_id=2,
                entries=[(1, 0x03, 1, 0)],
                config_locale=(b"en", b"US"),
            ),
        ],
    )
    t_null = parse_resources_arsc(raw_null, apk_members=["resources.arsc", "res/xml/locale_cfg.xml"])
    assert t_null.resolve_reference("@xml/optional_config") is None
    assert t_null.resolve_reference("@string/optional_secret") is None
    assert t_null.null_reference_type("@xml/optional_config") == "xml"
    assert t_null.null_reference_type("@string/optional_secret") == "string"
    assert t_null.unresolved_ref_reason("@xml/optional_config") is None
    assert t_null.unresolved_ref_reason("@string/optional_secret") is None

    ck_null = ConfigKeysAnalyzer().analyze(
        FakeContext(
            package_name="com.example.nullref",
            manifest_xml=(
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.nullref">'
                "<application>"
                '<meta-data android:name="SYNTH_CONFIG" android:resource="@xml/optional_config"/>'
                '<meta-data android:name="GETUI_APPID" android:value="@string/optional_secret"/>'
                '<meta-data android:name="aliyun_access_key_secret" android:value="@string/optional_secret"/>'
                "</application></manifest>"
            ),
            files={"resources.arsc": raw_null, "res/xml/locale_cfg.xml": b"<cfg/>"},
        )
    )
    null_leads = {lead.value: lead for lead in ck_null.leads}
    assert "SYNTH_CONFIG=@null" in null_leads
    assert null_leads["SYNTH_CONFIG=@null"].advice == "待核"
    assert "GETUI_APPID=@null" in null_leads
    assert null_leads["GETUI_APPID=@null"].advice == "待核"
    assert all(not lead.value.startswith("aliyun_access_key_secret=") for lead in ck_null.leads)
    assert "config_keys_read_failed" not in ck_null.meta
    assert "config_keys_budget_exhausted" not in ck_null.meta
    assert "config_keys_input_errors" not in ck_null.meta
    vis_null = visibility.assess(
        {"meta": {**ck_null.meta, "resource_files_scanned": 3, "dex_strings_count": 50}}
    )
    assert vis_null["sources"]["resource"]["visibility"] == visibility.VIS_COMPLETE
    assert vis_null["claims"]["no_remote_config"]["eligible"] is True


def test_xml_path_binding_caches_duplicate_paths_and_enforces_work_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reused XML paths hit the validation cache without multiplying work; distinct paths exceeding the budget fail closed with typed_truncated."""
    monkeypatch.setattr(arsc_strings, "MAX_XML_PATH_VALIDATION_CHARS", 128)
    shared_path = "res/xml/" + ("a" * 52) + ".xml"  # 64 chars
    # 50 XML entries sharing one 64-char path only charge 64 chars once (<= 128).
    shared_entries = [(i % 2, 0x03, 0, i) for i in range(50)]
    raw_shared = _build_arsc(
        global_strings=[shared_path],
        key_strings=["x0", "x1"],
        type_strings=["xml"],
        type_chunks=[_build_type_chunk(type_id=1, entries=shared_entries)],
    )
    t_shared = parse_resources_arsc(raw_shared, apk_members=["resources.arsc"])
    assert t_shared.typed_truncated is False
    assert t_shared.unbound_xml_by_id[0x7F010000] == "missing"
    assert t_shared.unbound_xml_by_id[0x7F010031] == "missing"

    # 4 distinct 64-char paths = 256 chars > 128 budget -> later entries fail closed with budget_exhausted & typed_truncated.
    distinct_paths = [f"res/xml/p{i}_" + ("b" * 49) + ".xml" for i in range(4)]
    raw_distinct = _build_arsc(
        global_strings=distinct_paths,
        key_strings=["d0", "d1", "d2", "d3"],
        type_strings=["xml"],
        type_chunks=[_build_type_chunk(type_id=1, entries=[(i, 0x03, i, i) for i in range(4)])],
    )
    t_distinct = parse_resources_arsc(raw_distinct, apk_members=["resources.arsc"])
    assert t_distinct.typed_truncated is True
    assert t_distinct.unbound_xml_by_id[0x7F010000] == "missing"
    assert t_distinct.unbound_xml_by_id[0x7F010003] == "budget_exhausted"


def test_parse_resources_arsc_rejects_dense_tables_exceeding_16bit_entry_id_width() -> None:
    """Dense & OFFSET16 tables with entry_count > 65536 must NOT wrap slot 65536 to 0x0000 and must emit receipts."""
    from fxapk.analyzers.backend_credential import BackendCredentialAnalyzer
    from fxapk.analyzers.config_keys import ConfigKeysAnalyzer
    from fxapk.core import visibility

    # Build a dense 32-bit integer chunk with 65537 slots: slots 0..65535 empty, slot 65536 = 999.
    overflow_entries: list[tuple[int, int, int, int] | None] = [None] * 65536 + [(0, 0x10, 999, 65536)]
    raw_dense_int = _build_arsc(
        global_strings=[],
        key_strings=["hijack_int"],
        type_strings=["integer"],
        type_chunks=[_build_type_chunk(type_id=1, entries=overflow_entries)],
    )
    t_dense = parse_resources_arsc(raw_dense_int)
    assert t_dense.resolve_reference("@7F010000") is None
    assert t_dense.resolve_reference("@integer/hijack_int") is None
    assert t_dense.dense_id_overflow is True
    assert t_dense.typed_truncated is True

    # OFFSET16 dense table with 65537 slots must also be rejected with receipt.
    raw_off16_int = _build_arsc(
        global_strings=[],
        key_strings=["hijack_off16"],
        type_strings=["integer"],
        type_chunks=[_build_type_chunk(type_id=1, entries=overflow_entries, flags=0x02)],
    )
    t_off16 = parse_resources_arsc(raw_off16_int)
    assert t_off16.resolve_reference("@7F010000") is None
    assert t_off16.dense_id_overflow is True
    assert t_off16.typed_truncated is True

    # ConfigKeysAnalyzer propagates dense overflow receipt -> resource partial & blocks no_remote_config.
    manifest = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.wrap">\n'
        '  <application><meta-data android:name="SYNTH_WRAP" android:value="@7F010000"/></application>\n'
        "</manifest>\n"
    )
    ck_res = ConfigKeysAnalyzer().analyze(
        FakeContext(
            package_name="com.example.wrap",
            manifest_xml=manifest,
            files={"resources.arsc": raw_dense_int},
        )
    )
    assert all(l.value != "SYNTH_WRAP=999" for l in ck_res.leads)
    assert any(l.value == "SYNTH_WRAP=@资源引用" for l in ck_res.leads)
    assert ck_res.meta.get("config_keys_budget_exhausted") is True
    assert ck_res.meta.get("config_keys_input_errors", {}).get("arsc_dense_id_overflow") == 1
    vis = visibility.assess(
        {"meta": {**ck_res.meta, "resource_files_scanned": 3, "dex_strings_count": 50}}
    )
    assert vis["sources"]["resource"]["visibility"] == visibility.VIS_PARTIAL
    assert vis["claims"]["no_remote_config"]["eligible"] is False

    # Dense string table exceeding 16-bit ID space also fails closed and signals BackendCredentialAnalyzer.
    overflow_str_entries: list[tuple[int, int, int, int] | None] = [None] * 65536 + [(0, 0x03, 0, 65536)]
    raw_dense_str = _build_arsc(
        global_strings=["SYNTH_HIJACK_STR"],
        key_strings=["hijack_str"],
        type_strings=["string"],
        type_chunks=[_build_type_chunk(type_id=1, entries=overflow_str_entries)],
    )
    t_str = parse_resources_arsc(raw_dense_str)
    assert t_str.resolve_reference("@7F010000") is None
    assert t_str.dense_id_overflow is True
    assert t_str.strings_truncated is True
    bc_res = BackendCredentialAnalyzer().analyze(
        FakeContext(
            package_name="com.example.wrapstr",
            manifest_xml='<manifest package="com.example.wrapstr"><application/></manifest>',
            files={"resources.arsc": raw_dense_str},
        )
    )
    assert bc_res.meta.get("backend_credential_budget_exhausted") == 1

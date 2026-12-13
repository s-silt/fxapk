"""Unit tests for bounded two-pass streaming binary AXML parser and APK integration."""

from __future__ import annotations

import io
import struct
import tracemalloc
import zipfile
import zlib
from pathlib import Path
from typing import Any

import pytest

from fxapk.core.apk import load_apk
from fxapk.core.apk_sig_verify import verify_apk_v2_v3_signature
from fxapk.core.axml_stream import (
    AXML_NO_INDEX,
    MAX_STREAM_MANIFEST_BYTES,
    MAX_XML_DEPTH,
    AmbiguousManifestError,
    AxmlStreamError,
    BytesSliceStream,
    ManifestSizeExceededError,
    ZipMemberStream,
    ZipSliceStream,
    parse_axml_manifest_identity,
    parse_axml_to_etree,
)
from fxapk.core.models import AnalysisConfig
from tests.test_sideload_m1_trust_gate import _make_key_and_cert, _sign_zip_v2_v3


def _chunk(ctype: int, header_body: bytes, payload: bytes) -> bytes:
    hdr_size = 8 + len(header_body)
    return struct.pack("<HHI", ctype, hdr_size, hdr_size + len(payload)) + header_body + payload


def _encode_utf8_str(text: str) -> bytes:
    raw = text.encode("utf-8")
    char_len = len(text.encode("utf-16-le")) // 2
    out = bytearray()
    if char_len >= 0x80:
        out.append(((char_len >> 8) & 0x7F) | 0x80)
        out.append(char_len & 0xFF)
    else:
        out.append(char_len)
    if len(raw) >= 0x80:
        out.append(((len(raw) >> 8) & 0x7F) | 0x80)
        out.append(len(raw) & 0xFF)
    else:
        out.append(len(raw))
    out.extend(raw)
    out.append(0)
    return bytes(out)


def _encode_utf16_str(text: str) -> bytes:
    raw = text.encode("utf-16-le")
    char_len = len(raw) // 2
    if char_len >= 0x8000:
        prefix = struct.pack("<HH", ((char_len >> 16) & 0x7FFF) | 0x8000, char_len & 0xFFFF)
    else:
        prefix = struct.pack("<H", char_len)
    return prefix + raw + b"\x00\x00"


def _build_string_pool(
    strings: list[str],
    *,
    utf16: bool = False,
    pad_data_bytes: int = 0,
    extra_string_count: int = 0,
    overlap_strings_start: bool = False,
) -> bytes:
    sdata = bytearray()
    offsets: list[int] = []
    for s in strings:
        offsets.append(len(sdata))
        sdata.extend(_encode_utf16_str(s) if utf16 else _encode_utf8_str(s))
    if pad_data_bytes > 0:
        sdata.extend(b"\x00" * pad_data_bytes)
    while len(sdata) % 4:
        sdata.append(0)

    real_count = len(strings)
    sc = real_count + extra_string_count
    off_table = b"".join(struct.pack("<I", o) for o in offsets)
    if extra_string_count > 0 and not overlap_strings_start:
        off_table += b"\x00\x00\x00\x00" * extra_string_count
    strings_start = 28 + len(off_table)
    flags = 0 if utf16 else 0x0100
    body = struct.pack("<IIIII", sc, 0, flags, strings_start, 0)
    return _chunk(0x0001, body, off_table + bytes(sdata))


def _start_elem(
    name_idx: int,
    attrs: list[tuple[int, int, int, int, int]] | None = None,
    *,
    ns_idx: int = AXML_NO_INDEX,
) -> bytes:
    attr_list = attrs or []
    attr_blob = b"".join(
        struct.pack("<IIIHBBI", a_ns, a_name, a_raw, 8, 0, a_type, a_data)
        for a_ns, a_name, a_raw, a_type, a_data in attr_list
    )
    node_hdr = struct.pack("<II", 1, AXML_NO_INDEX)
    ext = struct.pack("<IIHHHHHH", ns_idx, name_idx, 20, 20, len(attr_list), 0, 0, 0)
    return _chunk(0x0102, node_hdr, ext + attr_blob)


def _end_elem(name_idx: int, *, ns_idx: int = AXML_NO_INDEX) -> bytes:
    return _chunk(0x0103, struct.pack("<II", 1, AXML_NO_INDEX), struct.pack("<II", ns_idx, name_idx))


def _ns_chunk(ctype: int, pfx_idx: int, uri_idx: int) -> bytes:
    return _chunk(ctype, struct.pack("<II", 1, AXML_NO_INDEX), struct.pack("<II", pfx_idx, uri_idx))


def _wrap_axml(body: bytes, *, trailing_garbage: bytes = b"") -> bytes:
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body + trailing_garbage


def _signed_deflated_apk(manifest_bytes: bytes, *, compress_type: int = zipfile.ZIP_DEFLATED) -> bytes:
    key, cert_der, _ = _make_key_and_cert(kind="rsa")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compress_type) as zf:
        zf.writestr("AndroidManifest.xml", manifest_bytes)
        zf.writestr("classes.dex", b"dex\n035\x00" + b"synthetic" * 8)
    return _sign_zip_v2_v3(buf.getvalue(), key, cert_der, include_v2=True)


def test_bloat_pattern_1_string_data_padding_decoy_0200_premature_end_ns_and_overlap(
    tmp_path: Path,
) -> None:
    """Pattern 1: multi-MiB string-data bloat + decoy 0x0200 + premature 0x0101 + overlapping strings_start."""
    pkg = "com.example.bloat.one"
    strings = [
        "http://schemas.android.com/apk/res/android",
        "android",
        "manifest",
        "package",
        pkg,
        "application",
        "name",
        ".MainApp",
    ]
    # 12 MiB zero-padded string pool + +5000 inflated string_count overlapping strings_start.
    sp = _build_string_pool(
        strings,
        utf16=True,
        pad_data_bytes=12 * 1024 * 1024,
        extra_string_count=5000,
        overlap_strings_start=True,
    )
    decoy_0200 = _chunk(0x0200, b"", b"\x00" * (2 * 1024 * 1024))
    premature_end_ns = _ns_chunk(0x0101, 1, 0)
    start_ns = _ns_chunk(0x0100, 1, 0)
    root = _start_elem(2, [(AXML_NO_INDEX, 3, 4, 0x03, 4)])
    app = _start_elem(5, [(0, 6, 7, 0x03, 7)])
    axml = _wrap_axml(
        sp + decoy_0200 + premature_end_ns + start_ns + root + app + _end_elem(5) + _end_elem(2) + _ns_chunk(0x0101, 1, 0)
    )

    apk_path = tmp_path / "pattern1.apk"
    apk_path.write_bytes(_signed_deflated_apk(axml))
    ver = verify_apk_v2_v3_signature(apk_path)
    assert ver.verified is True
    assert ver.signed_package_name == pkg

    with zipfile.ZipFile(apk_path) as zf:
        info = zf.getinfo("AndroidManifest.xml")
        tree = parse_axml_to_etree(lambda: ZipMemberStream(zf, info), expected_uncomp_size=info.file_size)
    assert tree.tag == "manifest"
    assert tree.get("package") == pkg
    assert tree.find("application") is not None


def test_bloat_pattern_2_trailing_garbage_past_ftotal_size_and_crc_verification(
    tmp_path: Path,
) -> None:
    """Pattern 2: huge non-chunk trailing garbage after file_hdr_total_size drains and verifies CRC32."""
    pkg = "com.example.bloat.two"
    sp = _build_string_pool(["manifest", "package", pkg, "split", "config.arm64_v8a"])
    root = _start_elem(
        0,
        [
            (AXML_NO_INDEX, 1, 2, 0x03, 2),
            (AXML_NO_INDEX, 3, 4, 0x03, 4),
        ],
    )
    axml = _wrap_axml(sp + root + _end_elem(0), trailing_garbage=b"\xAB" * (10 * 1024 * 1024))

    apk_path = tmp_path / "pattern2.apk"
    apk_path.write_bytes(_signed_deflated_apk(axml))
    ver = verify_apk_v2_v3_signature(apk_path)
    assert ver.verified is True
    assert ver.signed_package_name == pkg
    assert ver.signed_split_name == "config.arm64_v8a"

    # Tampered CRC32 on ZipSliceStream must fail closed during trailing drain.
    comp = zlib.compressobj(level=1, wbits=-15)
    comp_bytes = comp.compress(axml) + comp.flush()
    bad_crc = (zlib.crc32(axml) ^ 0x1) & 0xFFFFFFFF
    with pytest.raises(AxmlStreamError) as exc_info:
        parse_axml_manifest_identity(
            lambda: ZipSliceStream(
                comp_bytes,
                zipfile.ZIP_DEFLATED,
                expected_uncomp_size=len(axml),
                expected_crc32=bad_crc,
                verify_integrity=True,
            ),
            expected_uncomp_size=len(axml),
        )
    assert exc_info.value.reason_code == "manifest_unreadable"


def test_bloat_pattern_3_decoy_chunks_before_pool_and_interleaved(tmp_path: Path) -> None:
    """Pattern 3: unknown decoy chunks (0x5328, 0x7fxx, 0x0000, 0x0104) before 0x0001 and interleaved."""
    pkg = "com.example.bloat.three"
    sp = _build_string_pool(["", "manifest", "package", pkg, "activity", "com.example.bloat.Main"])
    res_map = _chunk(0x0180, b"", struct.pack("<I", 0x01010003))  # idx 0 -> android:name
    decoy_pre = _chunk(0x5328, b"", b"\x00" * (2 * 1024 * 1024))
    decoys_mid = b"".join(_chunk(0x7F00 + (i % 16), b"", b"\x00" * 4096) for i in range(64))
    decoy_null = _chunk(0x0000, b"", b"\x00" * 1024)
    decoy_cdata = _chunk(0x0104, struct.pack("<II", 1, AXML_NO_INDEX), b"\x00" * 16)
    root = _start_elem(1, [(AXML_NO_INDEX, 2, 3, 0x03, 3)])
    # Attribute name_idx=0 has empty pool string; 0x0180 resolves 0x01010003 -> android:name.
    act = _start_elem(4, [(AXML_NO_INDEX, 0, 5, 0x03, 5)])
    axml = _wrap_axml(
        decoy_pre + sp + decoys_mid + res_map + decoy_null + root + decoy_cdata + act + _end_elem(4) + _end_elem(1)
    )

    apk_path = tmp_path / "pattern3.apk"
    apk_path.write_bytes(_signed_deflated_apk(axml))
    ver = verify_apk_v2_v3_signature(apk_path)
    assert ver.verified is True
    assert ver.signed_package_name == pkg

    with zipfile.ZipFile(apk_path) as zf:
        info = zf.getinfo("AndroidManifest.xml")
        tree = parse_axml_to_etree(lambda: ZipMemberStream(zf, info), expected_uncomp_size=info.file_size)
    act_el = tree.find("activity")
    assert act_el is not None
    assert act_el.get("{http://schemas.android.com/apk/res/android}name") == "com.example.bloat.Main"


def test_bloat_pattern_4_16m_string_count_offset_table_uses_bounded_memory(tmp_path: Path) -> None:
    """Pattern 4: 16,119,955 string_count (~64.5 MiB offset table) streams with < 16 MiB peak RAM."""
    pkg = "com.example.bloat.four"
    string_count = 16_119_955
    strings_start = 28 + 4 * string_count

    # Stream-compress the 64.5 MiB AXML directly without ever holding 64.5 MiB uncompressed in RAM!
    sdata = bytearray()
    offsets: list[int] = []
    for s in ("manifest", "package", pkg):
        offsets.append(len(sdata))
        sdata.extend(_encode_utf8_str(s))
    while len(sdata) % 4:
        sdata.append(0)
    sp_size = strings_start + len(sdata)
    root = _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)])
    end = _end_elem(0)
    ftotal_size = 8 + sp_size + len(root) + len(end)

    comp = zlib.compressobj(level=1, wbits=-15)
    comp_chunks: list[bytes] = []
    crc = 0

    def _feed(data: bytes) -> None:
        nonlocal crc
        crc = zlib.crc32(data, crc)
        out = comp.compress(data)
        if out:
            comp_chunks.append(out)

    _feed(struct.pack("<HHI", 0x0003, 8, ftotal_size))
    _feed(struct.pack("<HHIIIII", 0x0001, 28, sp_size, string_count, 0, 0x0100, strings_start))
    _feed(struct.pack("<I", 0))  # styles_start
    _feed(b"".join(struct.pack("<I", o) for o in offsets))
    # Remaining 16,119,952 zero uint32 offsets streamed in 1 MiB zero chunks.
    zero_bytes_left = (string_count - len(offsets)) * 4
    zero_block = b"\x00" * (1024 * 1024)
    while zero_bytes_left > 0:
        take = min(len(zero_block), zero_bytes_left)
        _feed(zero_block[:take])
        zero_bytes_left -= take
    _feed(bytes(sdata))
    _feed(root)
    _feed(end)
    comp_chunks.append(comp.flush())
    comp_payload = b"".join(comp_chunks)
    crc &= 0xFFFFFFFF

    tracemalloc.start()
    try:
        first_pass = True

        def _factory() -> ZipSliceStream:
            nonlocal first_pass
            verify = first_pass
            first_pass = False
            return ZipSliceStream(
                comp_payload,
                zipfile.ZIP_DEFLATED,
                expected_uncomp_size=ftotal_size,
                expected_crc32=crc,
                verify_integrity=verify,
            )

        found_pkg, found_split = parse_axml_manifest_identity(
            _factory, expected_uncomp_size=ftotal_size
        )
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert found_pkg == pkg
    assert found_split is None
    # Must NEVER materialize a 16M-entry Python offset list (~500+ MiB).
    assert peak < 16 * 1024 * 1024


@pytest.mark.parametrize("utf16", [False, True])
def test_overlapping_string_pool_offsets_resolve_in_single_forward_pass(utf16: bool) -> None:
    """Pass 2 sliding lookback buffer resolves string B starting inside string A's byte span."""
    # Construct string A whose payload embeds a complete length-prefixed string B inside itself!
    inner_pkg = "com.example.overlap.pkg"
    inner_encoded = _encode_utf16_str(inner_pkg) if utf16 else _encode_utf8_str(inner_pkg)
    # Build outer string A containing valid characters followed by the raw inner bytes decoded safely.
    if utf16:
        # Embed inner_encoded (without its trailing UTF-16 NUL) inside outer UTF-16LE string data
        # so neither string contains an embedded NUL code unit.
        inner_no_nul = inner_encoded[:-2]
        outer_prefix = "MANIFEST_TAG_PAD".encode("utf-16-le")
        outer_bytes = outer_prefix + inner_no_nul
        outer_len = len(outer_bytes) // 2
        outer_entry = struct.pack("<H", outer_len) + outer_bytes + b"\x00\x00"
        inner_rel_off = 2 + len(outer_prefix)
        # Put "manifest" and "package" after outer_entry.
        s0 = outer_entry
        s1_off = len(s0)
        s1 = _encode_utf16_str("manifest")
        s2_off = s1_off + len(s1)
        s2 = _encode_utf16_str("package")
        sdata = bytearray(s0 + s1 + s2)
    else:
        # UTF-8: inner_pkg is ASCII (<128 bytes), so its 2-byte header is valid ASCII control/print bytes
        # (non-NUL since len(inner_pkg) == 23 = 0x17!). Exclude trailing NUL from outer string length!
        inner_no_nul = inner_encoded[:-1]
        assert b"\x00" not in inner_no_nul
        outer_prefix = b"PREFIX_"
        outer_payload = outer_prefix + inner_no_nul
        outer_entry = bytes([len(outer_payload), len(outer_payload)]) + outer_payload + b"\x00"
        inner_rel_off = 2 + len(outer_prefix)
        s0 = outer_entry
        s1_off = len(s0)
        s1 = _encode_utf8_str("manifest")
        s2_off = s1_off + len(s1)
        s2 = _encode_utf8_str("package")
        sdata = bytearray(s0 + s1 + s2)

    while len(sdata) % 4:
        sdata.append(0)

    # Indices: 0=outer (starts at 0), 1=inner (starts INSIDE 0 at inner_rel_off!), 2=manifest, 3=package
    offsets = [0, inner_rel_off, s1_off, s2_off]
    flags = 0 if utf16 else 0x0100
    strings_start = 28 + 4 * len(offsets)
    sp = _chunk(
        0x0001,
        struct.pack("<IIIII", len(offsets), 0, flags, strings_start, 0),
        b"".join(struct.pack("<I", o) for o in offsets) + bytes(sdata),
    )
    # Reference BOTH index 0 (as an extra attr value) AND index 1 (as package)!
    root = _start_elem(
        2,
        [
            (AXML_NO_INDEX, 0, 0, 0x03, 0),
            (AXML_NO_INDEX, 3, 1, 0x03, 1),
        ],
    )
    axml = _wrap_axml(sp + root + _end_elem(2))
    pkg, split_name = parse_axml_manifest_identity(lambda: BytesSliceStream(axml))
    assert pkg == inner_pkg
    assert split_name is None


def test_deep_nesting_exceeding_max_xml_depth_rejected(tmp_path: Path) -> None:
    """Nesting deeper than MAX_XML_DEPTH (128) raises ManifestSizeExceededError."""
    sp = _build_string_pool(["manifest", "package", "com.example.deep", "node"])
    chunks = bytearray(sp)
    chunks.extend(_start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]))
    for _ in range(MAX_XML_DEPTH):  # root (1) + 128 children = depth 129 > 128
        chunks.extend(_start_elem(3))
    for _ in range(MAX_XML_DEPTH):
        chunks.extend(_end_elem(3))
    chunks.extend(_end_elem(0))
    axml = _wrap_axml(bytes(chunks))

    with pytest.raises(ManifestSizeExceededError):
        parse_axml_manifest_identity(lambda: BytesSliceStream(axml))

    apk_path = tmp_path / "deep.apk"
    apk_path.write_bytes(_signed_deflated_apk(axml))
    ver = verify_apk_v2_v3_signature(apk_path)
    assert ver.verified is False
    assert ver.reason_code == "manifest_size_exceeded"


def test_manifest_exceeding_256_mib_rejected_without_materializing() -> None:
    """Streams inflating past MAX_STREAM_MANIFEST_BYTES (256 MiB) fail closed with ManifestSizeExceededError."""
    # Stream-compress 256 MiB + 128 KiB of zeros after a minimal AXML header.
    target = MAX_STREAM_MANIFEST_BYTES + 128 * 1024
    sp = _build_string_pool(["manifest", "package", "com.example.huge"])
    root = _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)])
    valid_prefix = _wrap_axml(sp + root + _end_elem(0))

    comp = zlib.compressobj(level=1, wbits=-15)
    parts = [comp.compress(valid_prefix)]
    rem = target - len(valid_prefix)
    zblock = b"\x00" * (1024 * 1024)
    while rem > 0:
        take = min(len(zblock), rem)
        out = comp.compress(zblock[:take])
        if out:
            parts.append(out)
        rem -= take
    parts.append(comp.flush())
    comp_bytes = b"".join(parts)

    with pytest.raises(ManifestSizeExceededError):
        parse_axml_manifest_identity(
            lambda: ZipSliceStream(
                comp_bytes,
                zipfile.ZIP_DEFLATED,
                max_uncomp_bytes=MAX_STREAM_MANIFEST_BYTES,
                verify_integrity=True,
            ),
            expected_uncomp_size=target,
        )


def test_strict_identity_rejects_multiple_roots_oob_index_and_nul() -> None:
    """Fail-closed checks: multiple roots, out-of-bounds string index, and NUL byte in package."""
    sp = _build_string_pool(["manifest", "package", "com.example.first", "com.example.second"])
    r1 = _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _end_elem(0)
    r2 = _start_elem(0, [(AXML_NO_INDEX, 1, 3, 0x03, 3)]) + _end_elem(0)
    with pytest.raises(AmbiguousManifestError):
        parse_axml_manifest_identity(lambda: BytesSliceStream(_wrap_axml(sp + r1 + r2)))

    # Out-of-bounds string index -> manifest_unreadable.
    oob_root = _start_elem(0, [(AXML_NO_INDEX, 1, 999, 0x03, 999)]) + _end_elem(0)
    with pytest.raises(AxmlStreamError) as exc_oob:
        parse_axml_manifest_identity(lambda: BytesSliceStream(_wrap_axml(sp + oob_root)))
    assert exc_oob.value.reason_code == "manifest_unreadable"

    # Embedded NUL byte in package string -> manifest_unreadable.
    sp_nul = _build_string_pool(["manifest", "package", "com.example\x00.evil"])
    r_nul = _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _end_elem(0)
    with pytest.raises(AxmlStreamError) as exc_nul:
        parse_axml_manifest_identity(lambda: BytesSliceStream(_wrap_axml(sp_nul + r_nul)))
    assert exc_nul.value.reason_code == "manifest_unreadable"

    # Unrelated >32 KiB decoy attribute on <manifest> does NOT break identity extraction,
    # whereas an oversized package value itself still fails closed with ManifestSizeExceededError.
    decoy_val = "D" * 131_072
    sp_decoy = _build_string_pool(
        ["manifest", "package", "com.example.decoy.ok", "decoyAttr", decoy_val],
        utf16=True,
    )
    r_decoy = _start_elem(
        0,
        [
            (AXML_NO_INDEX, 3, 4, 0x03, 4),
            (AXML_NO_INDEX, 1, 2, 0x03, 2),
        ],
    ) + _end_elem(0)
    assert parse_axml_manifest_identity(lambda: BytesSliceStream(_wrap_axml(sp_decoy + r_decoy))) == (
        "com.example.decoy.ok",
        None,
    )

    r_oversize_pkg = _start_elem(0, [(AXML_NO_INDEX, 1, 4, 0x03, 4)]) + _end_elem(0)
    with pytest.raises(ManifestSizeExceededError):
        parse_axml_manifest_identity(lambda: BytesSliceStream(_wrap_axml(sp_decoy + r_oversize_pkg)))


def test_load_apk_streams_bloated_manifest_and_sanitizes_poisoned_nsmap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """End-to-end load_apk parses a >2 MiB bloated manifest via axml_stream with poisoned nsmap stripped."""
    for var in ("FXAPK_PARSER_TIMEOUT_SEC", "FXAPK_PARSER_MEMORY_MB", "FXAPK_PARSER_OUTPUT_MB"):
        monkeypatch.delenv(var, raising=False)
    pkg = "com.example.stream.loaded"
    strings = [
        "http://schemas.android.com/apk/res/android",
        "android",
        "http://bad uri/poison",
        "bad",
        "manifest",
        "package",
        pkg,
        "uses-permission",
        "name",
        "android.permission.INTERNET",
        "application",
        "activity",
        ".LaunchActivity",
        "exported",
    ]
    sp = _build_string_pool(strings, pad_data_bytes=3 * 1024 * 1024)
    axml = _wrap_axml(
        sp
        + _ns_chunk(0x0100, 1, 0)
        + _ns_chunk(0x0100, 3, 2)
        + _start_elem(4, [(AXML_NO_INDEX, 5, 6, 0x03, 6)])
        + _start_elem(7, [(0, 8, 9, 0x03, 9)])
        + _end_elem(7)
        + _start_elem(10)
        + _start_elem(11, [(0, 8, 12, 0x03, 12), (0, 13, AXML_NO_INDEX, 0x12, 1)])
        + _end_elem(11)
        + _end_elem(10)
        + _end_elem(4)
    )
    apk_path = tmp_path / "bloated_load.apk"
    apk_path.write_bytes(_signed_deflated_apk(axml))

    ctx: Any = load_apk(str(apk_path), AnalysisConfig(online=False))
    try:
        assert ctx.apk_validation_ok is True
        assert ctx.package_name == pkg
        assert "android.permission.INTERNET" in ctx.permissions()
        activities = ctx.components().activities
        assert any(a.name.endswith("LaunchActivity") and a.exported for a in activities)
        assert "com.example.stream.loaded" in ctx.manifest_xml
        assert "bad uri" not in ctx.manifest_xml
    finally:
        if hasattr(ctx, "release_heavy_state"):
            ctx.release_heavy_state()


def test_package_non_string_val_type_fails_closed() -> None:
    """VULN-2A: Non-string val_type (e.g. RES_TYPE_REFERENCE) on <manifest package> fails closed."""
    sp = _build_string_pool(["manifest", "package", "com.example.benign"])
    axml_ref = _wrap_axml(
        sp + _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x01, 0x7F050001)]) + _end_elem(0)
    )
    tree = parse_axml_to_etree(lambda: BytesSliceStream(axml_ref))
    assert tree.get("package") == "@7F050001"
    with pytest.raises(AxmlStreamError) as exc_info:
        parse_axml_manifest_identity(lambda: BytesSliceStream(axml_ref))
    assert exc_info.value.reason_code == "manifest_unreadable"


@pytest.mark.parametrize("shadow_ns", ["", "http://bad uri/poison"])
def test_empty_or_invalid_ns_package_and_split_rejected_and_dropped(shadow_ns: str) -> None:
    """VULN-2B: Empty or invalid-URI namespace on package/split raises AmbiguousManifestError and drops in etree."""
    sp = _build_string_pool(
        ["manifest", "package", "com.example.signed", "com.example.shadow", shadow_ns, "split", "s1", "s2"]
    )
    axml_pkg = _wrap_axml(
        sp
        + _start_elem(
            0,
            [
                (AXML_NO_INDEX, 1, 2, 0x03, 2),
                (4, 1, 3, 0x03, 3),
            ],
        )
        + _end_elem(0)
    )
    with pytest.raises(AmbiguousManifestError):
        parse_axml_manifest_identity(lambda: BytesSliceStream(axml_pkg))
    tree = parse_axml_to_etree(lambda: BytesSliceStream(axml_pkg))
    assert tree.get("package") == "com.example.signed"

    axml_split = _wrap_axml(
        sp
        + _start_elem(
            0,
            [
                (AXML_NO_INDEX, 1, 2, 0x03, 2),
                (AXML_NO_INDEX, 5, 6, 0x03, 6),
                (4, 5, 7, 0x03, 7),
            ],
        )
        + _end_elem(0)
    )
    with pytest.raises(AmbiguousManifestError):
        parse_axml_manifest_identity(lambda: BytesSliceStream(axml_split))
    tree_split = parse_axml_to_etree(lambda: BytesSliceStream(axml_split))
    assert tree_split.get("split") == "s1"


def test_res_map_0180_does_not_hijack_nonempty_attr_name() -> None:
    """VULN-2C: 0x0180 resource map entry only resolves empty attr names, never hijacking 'package'."""
    sp = _build_string_pool(["package", "manifest", "com.example.victim", "", "exported"])
    res_map = _chunk(0x0180, b"", struct.pack("<IIIII", 0x01010003, 0, 0, 0x01010003, 0x01010003))
    axml = _wrap_axml(
        sp
        + res_map
        + _start_elem(
            1,
            [
                (AXML_NO_INDEX, 0, 2, 0x03, 2),
                (AXML_NO_INDEX, 3, 2, 0x03, 2),
                (AXML_NO_INDEX, 4, AXML_NO_INDEX, 0x12, 1),
            ],
        )
        + _end_elem(1)
    )
    assert parse_axml_manifest_identity(lambda: BytesSliceStream(axml)) == ("com.example.victim", None)
    tree = parse_axml_to_etree(lambda: BytesSliceStream(axml))
    assert tree.get("package") == "com.example.victim"
    assert tree.get("exported") == "true"
    assert tree.get("{http://schemas.android.com/apk/res/android}name") == "com.example.victim"


def test_streaming_apk_tampered_method_zip_bomb_bounded_and_no_double_inflate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """VULN-2D: Tampered method=99 manifest bomb stays <32 MiB RAM and >256 MiB does not double-inflate."""
    from androguard.core.apk import APK

    from fxapk.core.apk import (
        _build_streaming_apk,
        _install_bounded_zip_extract_shim,
        _silence_androguard_logging,
    )

    _silence_androguard_logging()
    _install_bounded_zip_extract_shim()

    comp = zlib.compressobj(level=9, wbits=-15)
    bomb_comp = comp.compress(b"\x03\x00" + b"\x00" * (40 * 1024 * 1024)) + comp.flush()
    name = b"AndroidManifest.xml"
    lh = (
        struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 99, 0, 0, 0, len(bomb_comp), 1024, len(name), 0)
        + name
        + bomb_comp
    )
    cd = (
        struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            20,
            20,
            0,
            99,
            0,
            0,
            0,
            len(bomb_comp),
            1024,
            len(name),
            0,
            0,
            0,
            0,
            0,
            0,
        )
        + name
    )
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cd), len(lh), 0)
    apk_path = tmp_path / "method99_bomb.apk"
    apk_path.write_bytes(lh + cd + eocd)

    tracemalloc.start()
    try:
        apk = _build_streaming_apk(str(apk_path), APK)
        apk.close()
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 32 * 1024 * 1024

    # Verify _stream_manifest_etree does NOT fall back to ZipSliceStream after ManifestSizeExceededError.
    import fxapk.core.axml_stream as axml_mod

    slice_calls = 0
    orig_parse = axml_mod.parse_axml_to_etree

    def _counting_parse(factory: Any, **kwargs: Any) -> Any:
        nonlocal slice_calls
        slice_calls += 1
        raise ManifestSizeExceededError("simulated >256 MiB")

    monkeypatch.setattr(axml_mod, "parse_axml_to_etree", _counting_parse)
    try:
        apk2_path = tmp_path / "oversize_no_double.apk"
        with zipfile.ZipFile(apk2_path, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * (3 * 1024 * 1024))
        apk2 = _build_streaming_apk(str(apk2_path), APK)
        apk2.close()
        assert slice_calls == 1
    finally:
        monkeypatch.setattr(axml_mod, "parse_axml_to_etree", orig_parse)


def test_streaming_apk_parse_v2_v3_signature_rejects_malformed_pair_size(tmp_path: Path) -> None:
    """VULN-2E: Malformed signing block pair_size < 4 raises BrokenAPKError, never ValueError/read(-1)."""
    from androguard.core.apk import APK, BrokenAPKError

    from fxapk.core.apk import _build_streaming_apk, _silence_androguard_logging

    _silence_androguard_logging()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"X")
    zbytes = buf.getvalue()
    eocd_pos = zbytes.rindex(b"PK\x05\x06")
    cd_off = struct.unpack_from("<I", zbytes, eocd_pos + 16)[0]

    for bad_pair_size in (0, 3):
        pair = struct.pack("<QI", bad_pair_size, 0x7109871A)
        blk_body = pair + struct.pack("<Q16s", len(pair) + 24, b"APK Sig Block 42")
        sig_blk = struct.pack("<Q", len(pair) + 24) + blk_body
        patched = bytearray(zbytes[:cd_off] + sig_blk + zbytes[cd_off:])
        new_eocd = len(patched) - (len(zbytes) - eocd_pos)
        struct.pack_into("<I", patched, new_eocd + 16, cd_off + len(sig_blk))

        apk_path = tmp_path / f"bad_pair_{bad_pair_size}.apk"
        apk_path.write_bytes(bytes(patched))
        apk = _build_streaming_apk(str(apk_path), APK)
        try:
            with pytest.raises(BrokenAPKError):
                apk.parse_v2_v3_signature()
        finally:
            apk.close()


def test_duplicate_string_pool_rejected_in_signed_identity(tmp_path: Path) -> None:
    """Finding #3 [P1]: Signed APK with two 0x0001 string pools must fail closed as ambiguous."""
    sp1 = _build_string_pool(["manifest", "package", "com.example.first"])
    sp2 = _build_string_pool(["manifest", "package", "com.example.second"])
    root = _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _end_elem(0)
    axml = _wrap_axml(sp1 + sp2 + root)

    with pytest.raises(AmbiguousManifestError):
        parse_axml_manifest_identity(lambda: BytesSliceStream(axml))

    apk_path = tmp_path / "dual_pool.apk"
    apk_path.write_bytes(_signed_deflated_apk(axml))
    ver = verify_apk_v2_v3_signature(apk_path)
    assert ver.verified is False
    assert ver.reason_code == "ambiguous_manifest_entries"


def test_repeated_long_element_names_enforced_by_xml_expansion_budget() -> None:
    """Finding #4 [P1]: 450 repeated ~10 KiB element names must trip ManifestSizeExceededError."""
    long_tag = "elem_" + ("x" * 10_000)
    sp = _build_string_pool(["manifest", "package", "com.example.expand", long_tag])
    chunks = bytearray(sp)
    chunks.extend(_start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]))
    for _ in range(450):
        chunks.extend(_start_elem(3))
        chunks.extend(_end_elem(3))
    chunks.extend(_end_elem(0))
    axml = _wrap_axml(bytes(chunks))
    assert len(axml) < 100_000

    with pytest.raises(ManifestSizeExceededError):
        parse_axml_to_etree(lambda: BytesSliceStream(axml))


def test_stored_10mib_signed_manifest_verifies_under_10mib_peak_ram(tmp_path: Path) -> None:
    """Finding #9 [P2]: 10 MiB STORED signed manifest spools past 2 MiB instead of >20 MiB RAM peak."""
    pkg = "com.example.stored10m"
    sp = _build_string_pool(["manifest", "package", pkg], pad_data_bytes=10 * 1024 * 1024)
    axml = _wrap_axml(sp + _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _end_elem(0))
    assert len(axml) > 10 * 1024 * 1024

    apk_bytes = _signed_deflated_apk(axml, compress_type=zipfile.ZIP_STORED)
    apk_path = tmp_path / "stored10m.apk"
    apk_path.write_bytes(apk_bytes)
    del axml, sp, apk_bytes

    tracemalloc.start()
    try:
        ver = verify_apk_v2_v3_signature(apk_path)
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert ver.verified is True
    assert ver.signed_package_name == pkg
    assert peak < 10 * 1024 * 1024, f"10 MiB STORED verify allocated {peak / (1024 * 1024):.1f} MiB"


def test_streaming_apk_rejects_inplace_overwrite_after_inprocess_load(tmp_path: Path) -> None:
    """Finding #1 [P1]: In-place overwrite after _load_apk_inprocess must fail closed, never return tampered bytes."""
    import os

    from fxapk.core.apk import _load_apk_inprocess

    pkg = "com.example.immutable"
    sp = _build_string_pool(["manifest", "package", pkg])
    axml = _wrap_axml(sp + _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _end_elem(0))
    orig_payload = b"ORIGINAL_EVIDENCE_BYTES!"
    evil_payload = b"REPLACED_TAMPERED_BYTES!"
    assert len(orig_payload) == len(evil_payload)

    apk_path = tmp_path / "immutable.apk"
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", axml)
        zf.writestr("lib/arm64-v8a/libtarget.so", orig_payload)

    ctx: Any = _load_apk_inprocess(str(apk_path), AnalysisConfig(online=False))
    try:
        raw = apk_path.read_bytes()
        idx = raw.index(orig_payload)
        st_before = os.lstat(apk_path)
        with open(apk_path, "r+b") as wf:
            wf.seek(idx)
            wf.write(evil_payload)
        os.utime(apk_path, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))

        got = ctx.read_file("lib/arm64-v8a/libtarget.so")
        assert got is None
        assert ctx.file_read_ledger.failure_for("lib/arm64-v8a/libtarget.so") == "parser_input_changed"
    finally:
        ctx.release_heavy_state()


def test_snapshot_ensure_worker_apk_uses_streaming_adapter_for_padded_malformed_manifest(
    tmp_path: Path,
) -> None:
    """Finding #6 [P2]: Non-isolated SnapshotContext._ensure_worker_apk matches serial _load_apk_inprocess."""
    from fxapk.core.apk import _load_apk_inprocess
    from fxapk.core.snapshot import build_snapshot

    pkg = "com.example.unmatched"
    sp = _build_string_pool(["manifest", "package", pkg], pad_data_bytes=2 * 1024 * 1024 + 4096)
    # Unmatched extra END_ELEMENT chunk (breaks raw AXMLPrinter but handled cleanly by axml_stream).
    axml = _wrap_axml(
        sp
        + _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)])
        + _end_elem(0)
        + _end_elem(0)
    )
    so_bytes = b"\x7fELFnative-lib-payload"
    apk_path = tmp_path / "unmatched_end.apk"
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", axml)
        zf.writestr("lib/arm64-v8a/libdemo.so", so_bytes)

    serial_ctx: Any = _load_apk_inprocess(str(apk_path), AnalysisConfig(online=False))
    try:
        assert serial_ctx.read_file("lib/arm64-v8a/libdemo.so") == so_bytes
        snap = build_snapshot(serial_ctx)
    finally:
        serial_ctx.release_heavy_state()

    # Non-isolated snapshot reopen (parser_limits=None) must use _build_streaming_apk and match serial.
    assert snap.parser_limits is None
    assert snap.read_file("lib/arm64-v8a/libdemo.so") == so_bytes
    worker_apk = snap._worker_apk
    if worker_apk is not None and hasattr(worker_apk, "close"):
        worker_apk.close()


def _build_same_size_signed_apk_pair() -> tuple[bytes, str, bytes, str]:
    """Return (apk_a_bytes, cert_a_sha256, apk_b_bytes, cert_b_sha256) with identical file lengths."""
    import hashlib

    key_a, cert_a, _ = _make_key_and_cert(kind="rsa")
    key_b, cert_b, _ = _make_key_and_cert(kind="rsa")
    cert_a_sha = hashlib.sha256(cert_a).hexdigest()
    cert_b_sha = hashlib.sha256(cert_b).hexdigest()
    assert cert_a_sha != cert_b_sha

    def _make_signed(pkg: str, key: Any, cert_der: bytes, pad_len: int) -> bytes:
        sp = _build_string_pool(["manifest", "package", pkg])
        axml = _wrap_axml(sp + _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _end_elem(0))
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("AndroidManifest.xml", axml)
            zf.writestr("classes.dex", b"dex\n035\x00" + b"A" * 64)
            zf.writestr("assets/pad.bin", b"P" * pad_len)
        return _sign_zip_v2_v3(buf.getvalue(), key, cert_der, include_v2=True)

    apk_a = _make_signed("com.example.one", key_a, cert_a, 256)
    apk_b = _make_signed("com.example.two", key_b, cert_b, 256)
    diff = len(apk_a) - len(apk_b)
    if diff > 0:
        apk_b = _make_signed("com.example.two", key_b, cert_b, 256 + diff)
    elif diff < 0:
        apk_a = _make_signed("com.example.one", key_a, cert_a, 256 - diff)
    assert len(apk_a) == len(apk_b)
    return apk_a, cert_a_sha, apk_b, cert_b_sha


def test_streaming_apk_post_load_same_size_swap_blocks_certificates(tmp_path: Path) -> None:
    """Round-2 TOCTOU #1: Post-load same-size APK swap must not return replacement cert B."""
    import os

    from fxapk.core.apk import _load_apk_inprocess

    apk_a, _cert_a_sha, apk_b, cert_b_sha = _build_same_size_signed_apk_pair()
    target = tmp_path / "my.apk"
    target.write_bytes(apk_a)

    ctx: Any = _load_apk_inprocess(str(target), AnalysisConfig(online=False))
    try:
        st_before = os.lstat(target)
        with open(target, "r+b") as wf:
            wf.seek(0)
            wf.write(apk_b)
        os.utime(target, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))

        certs = ctx.certificates()
        assert certs == [], f"TOCTOU leaked replacement certs: {[c.sha256 for c in certs]}"
        assert all(c.sha256 != cert_b_sha for c in certs)
        assert ctx.file_read_ledger.failure_for("<apk_signature>") == "parser_input_changed"
    finally:
        ctx.release_heavy_state()


def test_streaming_apk_mid_load_swap_between_manifest_and_hash_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round-2 TOCTOU #2: Mid-load swap during or after manifest parse must fail closed with ApkParseError."""
    import os

    import fxapk.core.apk as apk_mod

    apk_a, _cert_a_sha, apk_b, _cert_b_sha = _build_same_size_signed_apk_pair()

    # Window A: Swap occurs immediately after _build_streaming_apk returns (between manifest parse and load end).
    target_a = tmp_path / "swap_after_build.apk"
    target_a.write_bytes(apk_a)
    st_a = os.lstat(target_a)
    orig_build = apk_mod._build_streaming_apk

    def _swap_after_build(path: str, base_cls: type[Any]) -> Any:
        apk_obj = orig_build(path, base_cls)
        with open(target_a, "r+b") as wf:
            wf.seek(0)
            wf.write(apk_b)
        os.utime(target_a, ns=(st_a.st_atime_ns, st_a.st_mtime_ns))
        return apk_obj

    monkeypatch.setattr(apk_mod, "_build_streaming_apk", _swap_after_build)
    with pytest.raises(apk_mod.ApkParseError):
        apk_mod._load_apk_inprocess(str(target_a), AnalysisConfig(online=False))
    monkeypatch.setattr(apk_mod, "_build_streaming_apk", orig_build)

    # Window B: Swap occurs mid-manifest parse inside AXMLPrinter.__init__ (right after acquisition hash).
    from androguard.core import axml as andro_axml

    target_b = tmp_path / "swap_during_manifest.apk"
    target_b.write_bytes(apk_a)
    st_b = os.lstat(target_b)
    orig_printer_init = andro_axml.AXMLPrinter.__init__
    swapped = False

    def _swap_during_printer(self: Any, *args: Any, **kwargs: Any) -> None:
        nonlocal swapped
        if not swapped:
            swapped = True
            with open(target_b, "r+b") as wf:
                wf.seek(0)
                wf.write(apk_b)
            os.utime(target_b, ns=(st_b.st_atime_ns, st_b.st_mtime_ns))
        orig_printer_init(self, *args, **kwargs)

    monkeypatch.setattr(andro_axml.AXMLPrinter, "__init__", _swap_during_printer)
    with pytest.raises(apk_mod.ApkParseError):
        apk_mod._load_apk_inprocess(str(target_b), AnalysisConfig(online=False))


def _build_raw_zip_entries(
    entries: list[tuple[bytes, int, int, int, int, int, int, int, bytes]],
) -> bytes:
    """Build a raw ZIP archive with explicit local-header and central-directory fields.

    Each tuple is:
      (name, lh_method, lh_comp, lh_uncomp, cd_method, cd_comp, cd_uncomp, crc, payload)
    """
    lh_blob = bytearray()
    cd_blob = bytearray()
    for (
        name,
        lh_method,
        lh_comp,
        lh_uncomp,
        cd_method,
        cd_comp,
        cd_uncomp,
        crc,
        payload,
    ) in entries:
        off = len(lh_blob)
        lh_blob.extend(
            struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50,
                20,
                0,
                lh_method,
                0,
                0,
                crc & 0xFFFFFFFF,
                lh_comp,
                lh_uncomp,
                len(name),
                0,
            )
            + name
            + payload
        )
        cd_blob.extend(
            struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50,
                20,
                20,
                0,
                cd_method,
                0,
                0,
                crc & 0xFFFFFFFF,
                cd_comp,
                cd_uncomp,
                len(name),
                0,
                0,
                0,
                0,
                0,
                off,
            )
            + name
        )
    eocd = struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        0,
        0,
        len(entries),
        len(entries),
        len(cd_blob),
        len(lh_blob),
        0,
    )
    return bytes(lh_blob + cd_blob + eocd)


def test_r3_1_streaming_apk_verifies_full_local_header_stored_span(tmp_path: Path) -> None:
    """Round-3 Finding #1 [P1]: Chunk verification covers local-header STORED span past smaller CD compress_size."""
    import os
    import zlib

    from fxapk.core.apk import _load_apk_inprocess

    sp = _build_string_pool(["manifest", "package", "com.example.widespan"])
    axml = _wrap_axml(sp + _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _end_elem(0))
    wide_payload = (b"A" * (400 * 1024)) + b"ORIG_TAIL_MARKER" + (b"B" * (112 * 1024 - 16))
    assert len(wide_payload) == 512 * 1024

    raw_zip = _build_raw_zip_entries([
        (
            b"AndroidManifest.xml",
            0,
            len(axml),
            len(axml),
            0,
            len(axml),
            len(axml),
            zlib.crc32(axml),
            axml,
        ),
        (
            b"assets/wide.bin",
            0,
            len(wide_payload),
            len(wide_payload),
            0,
            1024,  # CD compress_size deliberately smaller than actual 512 KiB STORED payload!
            len(wide_payload),
            zlib.crc32(wide_payload),
            wide_payload,
        ),
    ])
    apk_path = tmp_path / "wide_stored.apk"
    apk_path.write_bytes(raw_zip)

    ctx: Any = _load_apk_inprocess(str(apk_path), AnalysisConfig(online=False))
    try:
        idx = raw_zip.index(b"ORIG_TAIL_MARKER")
        st_before = os.lstat(apk_path)
        with open(apk_path, "r+b") as wf:
            wf.seek(idx)
            wf.write(b"EVIL_TAIL_MARKER")
        os.utime(apk_path, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))

        assert ctx.read_file("assets/wide.bin") is None
        assert ctx.file_read_ledger.failure_for("assets/wide.bin") == "parser_input_changed"
    finally:
        ctx.release_heavy_state()


def test_r3_2_streamed_package_recovery_stays_bound_to_pinned_apk(
    tmp_path: Path,
) -> None:
    """Round-3 Finding #2 [P1]: >2 MiB _axml_package recovery reads pinned verified stream, never swapped path."""
    import os

    from fxapk.core.apk import _load_apk_inprocess

    def _make_2m_apk(pkg: str) -> bytes:
        sp = _build_string_pool(["manifest", "package", pkg], pad_data_bytes=2 * 1024 * 1024 + 4096)
        axml = _wrap_axml(sp + _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _end_elem(0))
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("AndroidManifest.xml", axml)
        return buf.getvalue()

    apk_a = _make_2m_apk("com.example.pinned")
    apk_b = _make_2m_apk("com.example.hijack")
    assert len(apk_a) == len(apk_b)

    target = tmp_path / "pinned_pkg.apk"
    target.write_bytes(apk_a)
    ctx: Any = _load_apk_inprocess(str(target), AnalysisConfig(online=False))
    try:
        # First verify healthy pinned recovery works without reopening path.
        ctx.__dict__.pop("_axml_package", None)
        assert ctx._axml_package == "com.example.pinned"

        # Now replace the file in-place with same-size apk_b and force recovery path again.
        st_before = os.lstat(target)
        with open(target, "r+b") as wf:
            wf.seek(0)
            wf.write(apk_b)
        os.utime(target, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))

        ctx.__dict__.pop("_axml_package", None)
        recovered = ctx._axml_package
        assert recovered == ""
        assert ctx.file_read_ledger.failure_for("AndroidManifest.xml") == "parser_input_changed"
    finally:
        ctx.release_heavy_state()


def test_r3_5_local_header_manifest_fallback_streams_without_buffering_comp_data(
    tmp_path: Path,
) -> None:
    """Round-3 Finding #5 [P1]: Local-header fallback on bad-CRC 10 MiB STORED manifest stays low-RAM."""
    import zlib

    from androguard.core.apk import APK

    from fxapk.core.apk import _build_streaming_apk, _silence_androguard_logging

    _silence_androguard_logging()
    pkg = "com.example.badcrc10m"
    sp = _build_string_pool(["manifest", "package", pkg], pad_data_bytes=10 * 1024 * 1024)
    axml = _wrap_axml(sp + _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _end_elem(0))
    bad_crc = (zlib.crc32(axml) ^ 0xFFFFFFFF) & 0xFFFFFFFF
    raw_zip = _build_raw_zip_entries([
        (
            b"AndroidManifest.xml",
            0,
            len(axml),
            len(axml),
            0,
            len(axml),
            len(axml),
            bad_crc,  # forces ZipFile.open BadZipFile -> local-header fallback!
            axml,
        ),
    ])
    apk_path = tmp_path / "badcrc_10m.apk"
    apk_path.write_bytes(raw_zip)
    del sp, axml, raw_zip

    tracemalloc.start()
    try:
        apk = _build_streaming_apk(str(apk_path), APK)
        try:
            got_pkg = apk.get_package()
        finally:
            apk.close()
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert got_pkg == pkg
    assert peak < 8 * 1024 * 1024, f"Local-header fallback allocated {peak / (1024 * 1024):.1f} MiB"


def test_r3_6_repeated_whitespace_start_ns_bounded_before_retention() -> None:
    """Round-3 Finding #6 [P1]: 400 start_ns events sharing a 30 KiB whitespace URI trip cap under low RAM."""
    padded_uri = " " + "https://ns.example.test/" + ("a" * 30_000) + " "
    sp = _build_string_pool(["manifest", "package", "com.example.nsbomb", "p", padded_uri])
    chunks = bytearray(sp)
    for _ in range(400):
        chunks.extend(_ns_chunk(0x0100, 3, 4))
    chunks.extend(_start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]))
    chunks.extend(_end_elem(0))
    axml = _wrap_axml(bytes(chunks))
    assert len(axml) < 60_000

    tracemalloc.start()
    try:
        with pytest.raises(ManifestSizeExceededError):
            parse_axml_to_etree(lambda: BytesSliceStream(axml))
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 4 * 1024 * 1024, f"Namespace bomb allocated {peak / (1024 * 1024):.1f} MiB"


def test_r3_8_underdeclared_deflated_manifest_recovers_package(tmp_path: Path) -> None:
    """Round-3 Finding #8 [P2]: Valid 2.1 MiB DEFLATED manifest declaring 3,000 bytes still recovers package."""
    import zlib

    from androguard.core.apk import APK

    from fxapk.core.apk import _build_streaming_apk, _silence_androguard_logging

    _silence_androguard_logging()
    pkg = "com.example.underdecl2m"
    sp = _build_string_pool(["manifest", "package", pkg], pad_data_bytes=2 * 1024 * 1024 + 128 * 1024)
    axml = _wrap_axml(sp + _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _end_elem(0))
    comp = zlib.compressobj(level=6, wbits=-15)
    comp_bytes = comp.compress(axml) + comp.flush()
    raw_zip = _build_raw_zip_entries([
        (
            b"AndroidManifest.xml",
            8,
            len(comp_bytes),
            3000,  # deliberately under-declared!
            8,
            len(comp_bytes),
            3000,  # deliberately under-declared!
            zlib.crc32(axml),
            comp_bytes,
        ),
    ])
    apk_path = tmp_path / "underdeclared_manifest.apk"
    apk_path.write_bytes(raw_zip)

    apk = _build_streaming_apk(str(apk_path), APK)
    try:
        assert apk.get_package() == pkg
    finally:
        apk.close()


def test_r3_10_verify_signature_bytes_stays_purely_in_memory_over_2mib(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Round-3 Finding #10 [P2]: verify_apk_v2_v3_signature_bytes never spools >2 MiB slices to disk."""
    import tempfile

    from fxapk.core.apk_sig_verify import verify_apk_v2_v3_signature_bytes

    pkg = "com.example.memonly"
    sp = _build_string_pool(["manifest", "package", pkg], pad_data_bytes=2 * 1024 * 1024 + 256 * 1024)
    axml = _wrap_axml(sp + _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _end_elem(0))
    apk_bytes = _signed_deflated_apk(axml, compress_type=zipfile.ZIP_STORED)
    assert len(apk_bytes) > 2 * 1024 * 1024

    def _forbid_spool(*_a: Any, **_kw: Any) -> Any:
        raise OSError("disk temporary directory unavailable")

    monkeypatch.setattr(tempfile, "SpooledTemporaryFile", _forbid_spool)
    ver = verify_apk_v2_v3_signature_bytes(apk_bytes)
    assert ver.verified is True
    assert ver.signed_package_name == pkg


def test_pr391_buffered_reader_kernel_fd_offset_stays_synced_across_256k_boundary(
    tmp_path: Path,
) -> None:
    """PR #391 Devin BUG #2: Chunk verification preserves kernel fd offset for BufferedReader."""
    from androguard.core.apk import APK

    from fxapk.core.apk import _build_streaming_apk, _silence_androguard_logging

    _silence_androguard_logging()
    sp = _build_string_pool(["manifest", "package", "com.example.fdoffset"])
    axml = _wrap_axml(sp + _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _end_elem(0))
    # Pad so the 6 small members straddle the 256 KiB (262,144 B) chunk boundary.
    pad = bytes(range(256)) * 1020  # 261,120 bytes
    members = {f"assets/m{i}.bin": f"MEMBER_{i:02d}_".encode() * 20 for i in range(6)}

    apk_path = tmp_path / "fdoffset.apk"
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", axml)
        zf.writestr("assets/pad.bin", pad)
        for name, data in members.items():
            zf.writestr(name, data)

    full_bytes = apk_path.read_bytes()
    apk = _build_streaming_apk(str(apk_path), APK)
    try:
        fh = apk.get_pinned_stream()
        assert fh is not None
        # Prime BufferedReader at offset 16 (inside its 8 KiB internal buffer), then trigger
        # raw-fd chunk verification across chunk 1 (256 KiB..512 KiB).
        fh.seek(0)
        head16 = fh.read(16)
        assert head16 == full_bytes[:16]
        assert fh.tell() == 16
        apk._verify_span_chunks(260_000, len(full_bytes))
        assert fh.tell() == 16
        # Next buffered refill crossing the 8 KiB boundary MUST come from offset 16+, not 256 KiB+!
        next_12k = fh.read(12_288)
        assert next_12k == full_bytes[16 : 16 + 12_288]

        # Sequentially reading all adjacent members straddling the 256 KiB boundary returns exact bytes.
        for name, expected in members.items():
            assert apk.get_file(name) == expected
    finally:
        apk.close()


def test_pr391_streaming_manifest_method_99_deflate_over_2mib_recovers_package_and_permissions(
    tmp_path: Path,
) -> None:
    """PR #391 Devin BUG #3: >2 MiB DEFLATE manifest spoofed as method 99 recovers package & permissions."""
    from fxapk.core.apk import _load_apk_inprocess

    pkg = "com.example.method99"
    perm = "android.permission.INTERNET"
    android_ns = "http://schemas.android.com/apk/res/android"
    sp = _build_string_pool(
        ["manifest", "package", pkg, "uses-permission", "name", perm, "android", android_ns],
        pad_data_bytes=2 * 1024 * 1024 + 65_536,
    )
    res_map = _chunk(0x0180, b"", struct.pack("<IIIII", 0, 0, 0, 0, 0x01010003))
    ns_start = _ns_chunk(0x0100, 6, 7)
    root_start = _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)])
    perm_start = _start_elem(3, [(7, 4, 5, 0x03, 5)])
    perm_end = _end_elem(3)
    root_end = _end_elem(0)
    ns_end = _ns_chunk(0x0101, 6, 7)
    axml = _wrap_axml(sp + res_map + ns_start + root_start + perm_start + perm_end + root_end + ns_end)
    assert len(axml) > 2 * 1024 * 1024

    comp = zlib.compressobj(level=6, wbits=-15)
    comp_bytes = comp.compress(axml) + comp.flush()
    raw_zip = _build_raw_zip_entries([
        (
            b"AndroidManifest.xml",
            99,  # non-standard packer-spoofed compression method wrapping DEFLATE!
            len(comp_bytes),
            len(axml),
            99,
            len(comp_bytes),
            len(axml),
            zlib.crc32(axml),
            comp_bytes,
        ),
    ])
    apk_path = tmp_path / "method99_over2m.apk"
    apk_path.write_bytes(raw_zip)

    ctx: Any = _load_apk_inprocess(str(apk_path), AnalysisConfig(online=False))
    try:
        assert ctx.package_name == pkg
        assert perm in ctx.permissions()
        assert ctx.apk_validation_ok is True
    finally:
        ctx.release_heavy_state()


def test_pr391_truncated_deflate_manifest_rejected_even_when_verify_integrity_false(
    tmp_path: Path,
) -> None:
    """PR #391 Devin REVIEWER #1: Truncated DEFLATE fails even when verify_integrity=False; complete bad-CRC still recovers."""
    from androguard.core.apk import APK

    from fxapk.core.apk import _build_streaming_apk, _silence_androguard_logging

    _silence_androguard_logging()
    pkg = "com.example.truncdefl"
    sp = _build_string_pool(["manifest", "package", pkg])
    valid_axml = _wrap_axml(sp + _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _end_elem(0))
    # Append incompressible tail so truncating mid-DEFLATE leaves the full valid AXML prefix intact
    # while decomp.eof remains False.
    tail = bytes((i * 73 + (i // 19) * 41) & 0xFF for i in range(8192))
    full_plain = valid_axml + tail
    comp = zlib.compressobj(level=6, wbits=-15)
    full_comp = comp.compress(full_plain) + comp.flush()
    trunc_comp = full_comp[: len(full_comp) - 64]
    assert len(trunc_comp) > 100

    # Part A: Direct ZipSliceStream with verify_integrity=False MUST reject truncated DEFLATE.
    with pytest.raises(AxmlStreamError):
        parse_axml_to_etree(
            lambda: ZipSliceStream(trunc_comp, zipfile.ZIP_DEFLATED, verify_integrity=False),
            expected_uncomp_size=None,
        )

    # Part B: APK containing truncated DEFLATE manifest (both small <=2 MiB and large >2 MiB,
    # even with forged prefix CRC & size) MUST NOT validate.
    trunc_zip = _build_raw_zip_entries([
        (
            b"AndroidManifest.xml",
            zipfile.ZIP_DEFLATED,
            len(trunc_comp),
            len(valid_axml),
            zipfile.ZIP_DEFLATED,
            len(trunc_comp),
            len(valid_axml),
            zlib.crc32(valid_axml),
            trunc_comp,
        ),
    ])
    trunc_apk_path = tmp_path / "trunc_manifest.apk"
    trunc_apk_path.write_bytes(trunc_zip)
    apk_trunc = _build_streaming_apk(str(trunc_apk_path), APK)
    try:
        assert apk_trunc.valid_apk is False
        assert apk_trunc.get_package() != pkg
    finally:
        apk_trunc.close()

    sp_big = _build_string_pool(["manifest", "package", pkg], pad_data_bytes=2 * 1024 * 1024 + 4096)
    big_axml = _wrap_axml(sp_big + _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _end_elem(0))
    comp_big = zlib.compressobj(level=6, wbits=-15)
    big_full_comp = comp_big.compress(big_axml + tail) + comp_big.flush()
    big_trunc_comp = big_full_comp[: len(big_full_comp) - 64]
    big_trunc_zip = _build_raw_zip_entries([
        (
            b"AndroidManifest.xml",
            zipfile.ZIP_DEFLATED,
            len(big_trunc_comp),
            len(big_axml),
            zipfile.ZIP_DEFLATED,
            len(big_trunc_comp),
            len(big_axml),
            zlib.crc32(big_axml),
            big_trunc_comp,
        ),
    ])
    big_trunc_apk_path = tmp_path / "big_trunc_manifest.apk"
    big_trunc_apk_path.write_bytes(big_trunc_zip)
    apk_big_trunc = _build_streaming_apk(str(big_trunc_apk_path), APK)
    try:
        assert apk_big_trunc.valid_apk is False
        assert apk_big_trunc.get_package() != pkg
    finally:
        apk_big_trunc.close()

    # Part C: Complete DEFLATE manifest with mismatched CRC and under-declared size MUST still recover.
    ok_pkg = "com.example.completeok"
    sp_ok = _build_string_pool(["manifest", "package", ok_pkg], pad_data_bytes=2 * 1024 * 1024 + 4096)
    ok_axml = _wrap_axml(sp_ok + _start_elem(0, [(AXML_NO_INDEX, 1, 2, 0x03, 2)]) + _end_elem(0))
    comp_ok = zlib.compressobj(level=6, wbits=-15)
    ok_comp = comp_ok.compress(ok_axml) + comp_ok.flush()
    ok_zip = _build_raw_zip_entries([
        (
            b"AndroidManifest.xml",
            zipfile.ZIP_DEFLATED,
            len(ok_comp),
            3000,  # under-declared
            zipfile.ZIP_DEFLATED,
            len(ok_comp),
            3000,
            (zlib.crc32(ok_axml) ^ 0xFFFFFFFF) & 0xFFFFFFFF,  # mismatched CRC
            ok_comp,
        ),
    ])
    ok_apk_path = tmp_path / "complete_badcrc.apk"
    ok_apk_path.write_bytes(ok_zip)
    apk_ok = _build_streaming_apk(str(ok_apk_path), APK)
    try:
        assert apk_ok.valid_apk is True
        assert apk_ok.get_package() == ok_pkg
    finally:
        apk_ok.close()

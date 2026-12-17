"""Bounded MSI / MS-CFB, CAB and shortcut parsing (synthetic fixtures only; no real identities)."""

from __future__ import annotations

import ast
import hashlib
import json
import random
import struct
import uuid
import zlib
from pathlib import Path

import pytest

from fxapk.core import msi_ole_loader as mol
from fxapk.core.msi_ole_loader import (
    SPC_INDIRECT_DATA_OID,
    decode_msi_name,
    encode_msi_name,
    parse_cab,
    parse_lnk,
    parse_msi,
    parse_url_shortcut,
)
from tests.test_macho_static import _extract_issuer_and_serial_tlv, oid, seq, tlv
from tests.test_pe_static import INTER, LEAF, authenticode_cms

ENDOFCHAIN = 0xFFFFFFFE
FREESECT = 0xFFFFFFFF
FATSECT = 0xFFFFFFFD
NOSTREAM = 0xFFFFFFFF
MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
CJK = "\u6d4b\u8bd5\u5b89\u88c5\u5305"
PAYLOAD_URL = "https://cdn.synthetic.test/payload/v2?id=7&token=abc%20def#frag"
LNK_CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"


# --- synthetic MS-CFB builder -------------------------------------------------------------------


def _ceil(a: int, b: int) -> int:
    return -(-a // b)


def build_cfb(streams: list[tuple[str, bytes]], *, version: int = 3, cycle_stream: str = "",
              size_override: dict[str, int] | None = None) -> bytes:
    ss = 512 if version == 3 else 4096
    mini = bytearray()
    minifat: list[int] = []
    ents: list[tuple[str, int, int]] = []
    big: list[tuple[str, bytes]] = []
    for name, data in streams:
        if 0 < len(data) < 4096:
            start, n = len(mini) // 64, _ceil(len(data), 64)
            minifat += [*range(start + 1, start + n), ENDOFCHAIN]
            mini += data + b"\x00" * (n * 64 - len(data))
            ents.append((name, start, len(data)))
        elif not data:
            ents.append((name, ENDOFCHAIN, 0))
        else:
            ents.append((name, -1, len(data)))
            big.append((name, data))
    dir_raw_len = (1 + len(ents)) * 128
    mf_bytes = struct.pack(f"<{len(minifat)}I", *minifat)
    n_dir, n_mf, n_ms = _ceil(dir_raw_len, ss), _ceil(len(mf_bytes), ss), _ceil(len(mini), ss)
    payload = n_dir + n_mf + n_ms + sum(_ceil(len(d), ss) for _, d in big)
    n_fat = 1
    while n_fat * (ss // 4) < n_fat + payload:
        n_fat += 1
    assert n_fat <= 109
    fat = [FATSECT] * n_fat

    def alloc(count: int) -> int:
        if not count:
            return ENDOFCHAIN
        start = len(fat)
        fat.extend(range(start + 1, start + count))
        fat.append(ENDOFCHAIN)
        return start

    dir_start, mf_start, ms_start = alloc(n_dir), alloc(n_mf), alloc(n_ms)
    big_starts = {name: alloc(_ceil(len(d), ss)) for name, d in big}
    if cycle_stream:
        s = big_starts[cycle_stream]
        fat[s + 1] = s
    fat += [FREESECT] * (n_fat * ss // 4 - len(fat))

    def entry(name: str, otype: int, start: int, size: int, right: int, child: int) -> bytes:
        raw = name.encode("utf-16-le", "surrogatepass") + b"\x00\x00"
        return (raw.ljust(64, b"\x00") + struct.pack("<HBB3I", len(raw), otype, 1, NOSTREAM,
                                                     right, child)
                + b"\x00" * 36 + struct.pack("<IQ", start, size))

    dirb = bytearray(entry("Root Entry", 5, ms_start, len(mini), NOSTREAM, 1 if ents else NOSTREAM))
    for i, (name, start, size) in enumerate(ents):
        if start == -1:
            start = big_starts[name]
        size = (size_override or {}).get(name, size)
        dirb += entry(name, 2, start, size, i + 2 if i + 1 < len(ents) else NOSTREAM, NOSTREAM)

    def pad(b: bytes) -> bytes:
        return b + b"\x00" * (-len(b) % ss)

    body = struct.pack(f"<{len(fat)}I", *fat) + pad(bytes(dirb)) + pad(mf_bytes) + pad(bytes(mini))
    body += b"".join(pad(d) for _, d in big)
    hdr = bytearray(ss)
    hdr[0:8] = MAGIC
    struct.pack_into("<5H", hdr, 24, 0x3E, version, 0xFFFE, 9 if version == 3 else 12, 6)
    struct.pack_into("<9I", hdr, 40, n_dir if version == 4 else 0, n_fat, dir_start, 0, 4096,
                     mf_start, n_mf, ENDOFCHAIN, 0)
    struct.pack_into("<109I", hdr, 76, *range(n_fat), *([FREESECT] * (109 - n_fat)))
    return bytes(hdr) + body


# --- synthetic MSI builders ---------------------------------------------------------------------


class Pool:
    def __init__(self, codepage: int = 1252, long_refs: bool = False,
                 extended: frozenset[str] = frozenset()) -> None:
        self.codepage, self.long_refs, self.extended = codepage, long_refs, extended
        self.strings: list[str] = []

    @property
    def ref_size(self) -> int:
        return 3 if self.long_refs else 2

    def ref(self, text: str) -> int:
        if not text:
            return 0
        if text not in self.strings:
            self.strings.append(text)
        return self.strings.index(text) + 1

    def streams(self) -> list[tuple[str, bytes]]:
        codec = "utf-8" if self.codepage == 65001 else "cp1252"
        pool = bytearray(struct.pack("<HH", self.codepage, 0x8000 if self.long_refs else 0))
        data = bytearray()
        for text in self.strings:
            raw = text.encode(codec)
            if text in self.extended:
                pool += struct.pack("<HHI", 0, 1, len(raw))
            else:
                pool += struct.pack("<HH", len(raw), 1)
            data += raw
        return [(tname("_StringPool"), bytes(pool)), (tname("_StringData"), bytes(data))]


def tname(table: str) -> str:
    return encode_msi_name(table, table=True)


def table(pool: Pool, kinds: list[str], rows: list[tuple[str | int | None, ...]]) -> bytes:
    out = bytearray()
    for ci, kind in enumerate(kinds):
        for row in rows:
            value = row[ci]
            if kind == "str":
                assert isinstance(value, str)
                out += pool.ref(value).to_bytes(pool.ref_size, "little")
            elif kind == "i2":
                out += struct.pack("<H", 0 if value is None else (int(value) + 0x8000) & 0xFFFF)
            else:
                out += struct.pack("<I", 0 if value is None else (int(value) + 0x80000000)
                                   & 0xFFFFFFFF)
    return bytes(out)


S72, I2, I4, I4N = 0x2D48, 0x0502, 0x0104, 0x1504
COLUMNS: list[tuple[str, int, str, int]] = [
    ("Property", 1, "Property", S72), ("Property", 2, "Value", 0x0F00),
    ("CustomAction", 1, "Action", S72), ("CustomAction", 2, "Type", I2),
    ("CustomAction", 3, "Source", 0x1D48), ("CustomAction", 4, "Target", 0x1DFF),
    ("CustomAction", 5, "ExtendedType", I4N),
    ("Media", 1, "DiskId", I2), ("Media", 2, "LastSequence", I4),
    ("Media", 3, "DiskPrompt", 0x1D40), ("Media", 4, "Cabinet", 0x1DFF),
    ("Media", 5, "VolumeLabel", 0x1D20), ("Media", 6, "Source", 0x1D48),
]


def summary_stream(title: str, author: str) -> bytes:
    values: list[tuple[int, bytes]] = [
        (1, struct.pack("<Ih2x", 2, -535)),  # PID_CODEPAGE = 65001 as VT_I2
        (2, _lpstr(title.encode("utf-8"))),
        (4, _lpwstr(author)),
        (9, _lpstr(b"{00000000-0000-0000-0000-000000000001}")),
        (14, struct.pack("<Ii", 3, 200)),  # PID_PAGECOUNT is not projected
    ]
    body = bytearray()
    offsets: list[tuple[int, int]] = []
    base = 8 + 8 * len(values)
    for pid, blob in values:
        offsets.append((pid, base + len(body)))
        body += blob
    section = struct.pack("<II", base + len(body), len(values))
    section += b"".join(struct.pack("<II", pid, off) for pid, off in offsets) + bytes(body)
    fmtid = uuid.UUID("F29F85E0-4FF9-1068-AB91-08002B27B3D9").bytes_le
    return struct.pack("<HHI16sI", 0xFFFE, 0, 0x00020006, b"\x00" * 16, 1) + fmtid \
        + struct.pack("<I", 48) + section


def _lpstr(raw: bytes) -> bytes:
    blob = struct.pack("<II", 30, len(raw) + 1) + raw + b"\x00"
    return blob + b"\x00" * (-len(blob) % 4)


def _lpwstr(text: str) -> bytes:
    raw = text.encode("utf-16-le") + b"\x00\x00"
    blob = struct.pack("<II", 31, len(raw) // 2) + raw
    return blob + b"\x00" * (-len(blob) % 4)


def build_msi(*, with_columns: bool = True, codepage: int = 65001, long_refs: bool = True,
              extra: list[tuple[str, bytes]] | None = None, media: list[str] | None = None,
              property_tail: bytes = b"", version: int = 3) -> bytes:
    pool = Pool(codepage, long_refs, frozenset({PAYLOAD_URL}))
    streams: list[tuple[str, bytes]] = []
    if with_columns:
        streams.append((tname("_Columns"), table(pool, ["str", "i2", "str", "i2"],
                                                 [tuple(c) for c in COLUMNS])))
    props = [("ProductName", CJK if codepage == 65001 else "Synthetic Product"),
             ("UpdateUrl", PAYLOAD_URL), ("ServerIp", "203.0.113.7")]
    streams.append((tname("Property"), table(pool, ["str", "str"], list(props)) + property_tail))
    ca_kinds = ["str", "i2", "str", "str", "i4"] if with_columns else ["str", "i2", "str", "str"]
    ca_rows: list[tuple[str | int | None, ...]] = [
        ("RunPayload", 1, "PayloadExe", "-c https://c2.synthetic.test/a?b=1", None),
        ("SetDir", 51, "INSTALLDIR", "[ProgramFilesFolder]Synthetic", 0x10000),
        ("Neg", -1, "", "", -5),
    ]
    if not with_columns:
        ca_rows = [r[:4] for r in ca_rows]
    streams.append((tname("CustomAction"), table(pool, ca_kinds, ca_rows)))
    cabs = media if media is not None else ["#cab1.cab", "ext.cab"]
    media_rows = [(i + 1, (i + 1) * 10, "", cab, "", "") for i, cab in enumerate(cabs)]
    streams.append((tname("Media"), table(pool, ["i2", "i4", "str", "str", "str", "str"],
                                          media_rows)))
    streams = pool.streams() + streams
    streams.append(("\x05SummaryInformation", summary_stream(CJK, "Synthetic Author")))
    streams.append((encode_msi_name("cab1.cab"), build_cab(
        [stored_folder(b"MZ-app" + b"\x00" * 10 + b"config-data")],
        [(b"bin\\app.exe", 16, 0, 0), (b"config.ini", 11, 16, 0)])))
    streams.append((encode_msi_name("Binary.PayloadExe"), b"MZ" + b"\x90" * 300))
    streams += extra or []
    return build_cfb(streams, version=version)


# --- synthetic CAB builder ----------------------------------------------------------------------


Folder = tuple[int, list[tuple[bytes, int]]]


def stored_folder(data: bytes, block: int = 32768) -> Folder:
    return 0, [(data[i:i + block], len(data[i:i + block])) for i in range(0, len(data), block)]


def mszip_folder(data: bytes, block: int = 32768) -> Folder:
    blocks: list[tuple[bytes, int]] = []
    window = b""
    for i in range(0, len(data), block):
        chunk = data[i:i + block]
        if window:
            comp = zlib.compressobj(9, zlib.DEFLATED, -15, zdict=window)
        else:
            comp = zlib.compressobj(9, zlib.DEFLATED, -15)
        blocks.append((b"CK" + comp.compress(chunk) + comp.flush(), len(chunk)))
        window = (window + chunk)[-32768:]
    return 1, blocks


def build_cab(folders: list[Folder], files: list[tuple[bytes, int, int, int]], *, flags: int = 0,
              attribs: int = 0, reserve: tuple[int, int, int] = (0, 0, 0)) -> bytes:
    head_extra = b""
    if flags & 0x4:
        head_extra += struct.pack("<HBB", *reserve) + b"\x00" * reserve[0]
    if flags & 0x1:
        head_extra += b"prev.cab\x00disk0\x00"
    if flags & 0x2:
        head_extra += b"next.cab\x00disk2\x00"
    folder_res, data_res = (reserve[1], reserve[2]) if flags & 0x4 else (0, 0)
    coff_folders = 36 + len(head_extra)
    coff_files = coff_folders + len(folders) * (8 + folder_res)
    file_tbl = b"".join(struct.pack("<IIHHHH", size, uoff, ifolder, 0, 0, attribs) + name + b"\x00"
                        for name, size, uoff, ifolder in files)
    pos = coff_files + len(file_tbl)
    folder_tbl = b""
    data_tbl = b""
    for ctype, blocks in folders:
        folder_tbl += struct.pack("<IHH", pos + len(data_tbl), len(blocks), ctype)
        folder_tbl += b"\x00" * folder_res
        for payload, uncomp in blocks:
            data_tbl += struct.pack("<IHH", 0, len(payload), uncomp) + b"\x00" * data_res + payload
    total = pos + len(data_tbl)
    hdr = struct.pack("<4sIIIIIBBHHHHH", b"MSCF", 0, total, 0, coff_files, 0, 3, 1,
                      len(folders), len(files), flags, 0x1234, 0)
    return hdr + head_extra + folder_tbl + file_tbl + data_tbl


# --- synthetic LNK builder ----------------------------------------------------------------------


def _ansi(text: str) -> bytes:
    return text.encode("cp1252", "replace") + b"\x00"


def _wide(text: str) -> bytes:
    return text.encode("utf-16-le") + b"\x00\x00"


LNK_STRINGS = {
    "description": "Synthetic \u4e2d\u6587 shortcut",
    "relative_path": "..\\tools\\run.exe",
    "working_dir": "C:\\Synthetic",
    "arguments": "-enc https://c2.synthetic.test/a?b=1&c=2 --ip 198.51.100.4",
    "icon_location": "%SystemRoot%\\system32\\shell32.dll",
}


def build_lnk(*, unicode: bool = True, local: bool = True, unc: bool = True) -> bytes:
    flags = 0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x40 | (0x80 if unicode else 0)
    out = bytearray(struct.pack("<I16sIIQQQIiIHHII", 0x4C, LNK_CLSID, flags, 0x20, 0, 0, 0,
                                4096, 0, 1, 0, 0, 0, 0))
    item = b"\x1f\x50" + b"\x00" * 16
    id_items = struct.pack("<H", len(item) + 2) + item + b"\x00\x00"
    out += struct.pack("<H", len(id_items)) + id_items
    hdr_size = 0x24 if unicode else 0x1C
    body = bytearray()
    offs: dict[str, int] = {}

    def put(key: str, blob: bytes) -> None:
        offs[key] = hdr_size + len(body)
        body.extend(blob)

    put("vol", struct.pack("<IIII", 0x11, 3, 0x1234, 0x10) + b"\x00")
    put("local", _ansi("C:\\Synthetic\\"))
    net = _ansi("\\\\files.synthetic.test\\s$")
    put("cnrl", struct.pack("<5I", 0x14 + len(net), 0, 0x14, 0, 0) + net)
    put("suffix", _ansi("\u5de5\u5177\\run.exe"))
    if unicode:
        put("local_u", _wide("C:\\Synthetic\\"))
        put("suffix_u", _wide("\u5de5\u5177\\run.exe"))
    info_flags = (0x01 if local else 0) | (0x02 if unc else 0)
    fields = [0, hdr_size, info_flags, offs["vol"], offs["local"], offs["cnrl"], offs["suffix"]]
    if unicode:
        fields += [offs["local_u"], offs["suffix_u"]]
    header = struct.pack(f"<{len(fields)}I", *fields)
    info = bytearray(header + body)
    struct.pack_into("<I", info, 0, len(info))
    out += info
    for _bit, key in ((0x04, "description"), (0x08, "relative_path"), (0x10, "working_dir"),
                      (0x20, "arguments"), (0x40, "icon_location")):
        text = LNK_STRINGS[key]
        raw = text.encode("utf-16-le") if unicode else text.encode("cp1252", "replace")
        out += struct.pack("<H", len(text)) + raw
    return bytes(out)


# --- MS-CFB -------------------------------------------------------------------------------------


@pytest.mark.parametrize("version", [3, 4])
def test_cfb_mini_and_regular_streams(version: int) -> None:
    small, big = b"s" * 100, bytes(range(256)) * 20
    raw = build_cfb([(encode_msi_name("Binary.Small"), small), ("Binary.Big", big)],
                    version=version)
    res = parse_msi(raw)
    assert res.ok and res.errors == [] and res.cfb_version == version
    assert res.stream_names == ["Binary.Small", "Binary.Big"]
    assert res.binary_streams == {"Binary.Small": small, "Binary.Big": big}
    assert "msi_tables_missing" in res.warnings and not res.truncated
    assert parse_msi(bytearray(raw)).binary_streams == res.binary_streams
    assert parse_msi(memoryview(raw)).binary_streams == res.binary_streams


def test_cfb_chain_cycle_and_v3_high_size_bits() -> None:
    big = bytes(range(256)) * 20
    cyc = parse_msi(build_cfb([("Binary.Big", big)], cycle_stream="Binary.Big"))
    assert "cfb_chain_cycle" in cyc.warnings and cyc.truncated
    assert "cfb_stream_short:Binary.Big" in cyc.warnings
    assert cyc.binary_streams["Binary.Big"] == big[:1024]

    high = parse_msi(build_cfb([("Binary.Big", big)], size_override={"Binary.Big": (1 << 32)
                                                                      | len(big)}))
    assert "cfb_v3_high_size_bits:1" in high.warnings
    assert high.binary_streams == {"Binary.Big": big}


def test_cfb_difat_cycle_is_bounded() -> None:
    hdr = bytearray(512)
    hdr[0:8] = MAGIC
    struct.pack_into("<5H", hdr, 24, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<9I", hdr, 40, 0, 400, ENDOFCHAIN, 0, 4096, ENDOFCHAIN, 0, 200, 3)
    struct.pack_into("<109I", hdr, 76, *([1] * 109))
    difat = struct.pack("<128I", *([1] * 127), 200)  # next DIFAT sector points at itself
    body = bytearray(512 * 30_400)  # enough sectors that the DIFAT chain is consulted twice
    body[200 * 512:201 * 512] = difat
    res = parse_msi(bytes(hdr) + bytes(body))
    assert "cfb_difat_cycle" in res.warnings
    assert res.errors == ["cfb_no_directory_entries"] and not res.ok


@pytest.mark.parametrize(("mutate", "error"), [
    (lambda b: b"\x00" * 8 + b[8:], "cfb_bad_magic"),
    (lambda b: b[:28] + b"\xff\xff" + b[30:], "cfb_bad_byte_order"),
    (lambda b: b[:26] + b"\x05\x00" + b[28:], "cfb_unsupported_version"),
    (lambda b: b[:100], "cfb_truncated"),
    (lambda b: b[:56] + struct.pack("<I", 8192) + b[60:], "cfb_bad_mini_stream_cutoff"),
])
def test_cfb_header_errors(mutate: object, error: str) -> None:
    raw = build_cfb([("Binary.X", b"x")])
    assert callable(mutate)
    res = parse_msi(mutate(raw))
    assert res.errors == [error] and not res.ok


def test_cfb_v4_requires_full_first_sector() -> None:
    raw = build_cfb([("Binary.X", b"x")], version=4)
    assert parse_msi(raw[:2048]).errors == ["cfb_truncated"]


# --- MSI names, pool and tables -----------------------------------------------------------------


@pytest.mark.parametrize("name", ["Property", "_StringPool", "Binary.PayloadExe", "abc", "a-b",
                                  "CustomAction"])
def test_msi_name_round_trip(name: str) -> None:
    assert decode_msi_name(encode_msi_name(name, table=True)) == "!" + name
    assert decode_msi_name(encode_msi_name(name)) == name


def test_msi_name_code_points() -> None:
    assert encode_msi_name("AB") == chr(0x3800 + 10 + (11 << 6))
    assert encode_msi_name("A") == chr(0x4800 + 10)
    assert decode_msi_name("\u4840") == "!"
    assert decode_msi_name("\x05SummaryInformation") == "\x05SummaryInformation"
    assert decode_msi_name("\x05DigitalSignature") == "\x05DigitalSignature"


def test_string_pool_extended_length_and_utf8() -> None:
    long_text = "x" * 70_000
    pool = struct.pack("<HH", 65001, 0x8000) + struct.pack("<HH", 6, 1) + struct.pack("<HH", 0, 0)
    pool += struct.pack("<HHI", 0, 2, len(long_text))
    data = CJK[:2].encode("utf-8") + long_text.encode()
    warnings: list[str] = []
    strings, codepage, ref_size = mol._parse_string_pool(pool, data, warnings)  # pyright: ignore[reportPrivateUsage]
    assert strings == ["", CJK[:2], "", long_text]
    assert (codepage, ref_size, warnings) == (65001, 3, [])

    short: list[str] = []
    mol._parse_string_pool(pool + struct.pack("<HH", 50, 1), data, short)  # pyright: ignore[reportPrivateUsage]
    assert short == ["msi_string_data_truncated"]
    trunc: list[str] = []
    mol._parse_string_pool(pool[:-4], data, trunc)  # pyright: ignore[reportPrivateUsage]
    assert trunc == ["msi_string_pool_truncated"]


def test_full_msi_tables_summary_cabs_and_binary() -> None:
    extra_cab = build_cab([stored_folder(b"other-config")], [(b"config.ini", 12, 0, 0)])
    res = parse_msi(build_msi(extra=[("Extra.cab", extra_cab)]))
    assert res.ok and res.codepage == 65001
    assert res.properties == {"ProductName": CJK, "UpdateUrl": PAYLOAD_URL,
                              "ServerIp": "203.0.113.7"}
    assert [(a.action, a.action_type, a.source, a.target, a.extended_type)
            for a in res.custom_actions] == [
        ("RunPayload", 1, "PayloadExe", "-c https://c2.synthetic.test/a?b=1", None),
        ("SetDir", 51, "INSTALLDIR", "[ProgramFilesFolder]Synthetic", 0x10000),
        ("Neg", -1, "", "", -5),
    ]
    assert res.internal_cabinets == ["cab1.cab"] and res.external_cabinets == ["ext.cab"]
    assert "external_cab_missing:ext.cab" in res.warnings and res.truncated
    assert res.summary_info["Title"] == CJK
    assert res.summary_info["Author"] == "Synthetic Author"
    assert res.summary_info["RevisionNumber"] == "{00000000-0000-0000-0000-000000000001}"
    assert res.summary_info["Codepage"] == "65001"
    assert res.cab_names == ["cab1.cab", "Extra.cab"]
    assert res.cab_files == {
        "bin/app.exe": b"MZ-app" + b"\x00" * 10,
        "cab1.cab/config.ini": b"config-data",
        "Extra.cab/config.ini": b"other-config",
    }
    assert res.cab_file_names == ["bin/app.exe", "cab1.cab/config.ini", "Extra.cab/config.ini"]
    assert res.cab_compression_types == ["NONE"]
    assert res.binary_streams == {"Binary.PayloadExe": b"MZ" + b"\x90" * 300}
    assert "!Property" in res.stream_names and "\x05SummaryInformation" in res.stream_names
    summary = res.summary()
    assert {"cab_files", "binary_streams", "certificates"}.isdisjoint(summary)
    assert summary["binary_stream_names"] == ["Binary.PayloadExe"]
    assert summary["cab_file_count"] == 3
    json.dumps(summary, ensure_ascii=False).encode("utf-8")


def test_msi_v4_without_columns_uses_fallback_schemas() -> None:
    res = parse_msi(build_msi(with_columns=False, codepage=1252, long_refs=False, version=4))
    assert res.cfb_version == 4 and res.codepage == 1252
    assert res.properties["ProductName"] == "Synthetic Product"
    assert res.properties["UpdateUrl"] == PAYLOAD_URL
    assert "msi_columns_missing:Property" in res.warnings
    assert [a.action_type for a in res.custom_actions] == [1, 51, -1]
    assert all(a.extended_type is None for a in res.custom_actions)
    assert res.internal_cabinets == ["cab1.cab"]


def test_msi_row_remainder_and_missing_internal_cab() -> None:
    res = parse_msi(build_msi(property_tail=b"\x01", media=["#missing.cab"]))
    assert "msi_table_row_remainder:Property" in res.warnings and res.properties == {}
    assert "msi_internal_cab_missing:missing.cab" in res.warnings and res.truncated
    assert res.cab_names == ["cab1.cab"]  # still discovered by its MSCF signature


def test_msi_string_ref_out_of_range_and_table_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    pool = Pool()
    prop = table(pool, ["str", "str"], [("A", "1"), ("B", "2"), ("C", "3")])
    prop = prop[:-2] + struct.pack("<H", 999)
    raw = build_cfb(pool.streams() + [(tname("Property"), prop)])
    res = parse_msi(raw)
    assert "msi_string_ref_out_of_range" in res.warnings
    assert res.properties == {"A": "1", "B": "2", "C": ""}
    monkeypatch.setattr(mol, "MAX_MSI_TABLE_ROWS", 2)
    capped = parse_msi(raw)
    assert "msi_table_row_cap_reached:Property" in capped.warnings and capped.truncated
    assert list(capped.properties) == ["A", "B"]


# --- Authenticode -------------------------------------------------------------------------------


def custom_cms(certs: list[bytes], *, signer: bytes | None, content: bool = True) -> bytes:
    sha256_alg = seq(oid("2.16.840.1.101.3.4.2.1"), tlv(0x05, b""))
    spc = seq(seq(oid("1.3.6.1.4.1.311.2.1.15"), seq()), seq(sha256_alg, tlv(0x04, b"\x11" * 32)))
    encap = seq(oid(SPC_INDIRECT_DATA_OID), tlv(0xA0, spc)) if content \
        else seq(oid(SPC_INDIRECT_DATA_OID))
    parts = [tlv(0x02, b"\x01"), tlv(0x31, sha256_alg), encap]
    if certs:
        parts.append(tlv(0xA0, b"".join(certs)))
    signer_infos = b""
    if signer is not None:
        issuer_tlv, serial_tlv = _extract_issuer_and_serial_tlv(signer)
        rsa_alg = seq(oid("1.2.840.113549.1.1.1"), tlv(0x05, b""))
        signer_infos = seq(tlv(0x02, b"\x01"), seq(issuer_tlv, serial_tlv), sha256_alg, rsa_alg,
                           tlv(0x04, b"\x5a" * 32))
    parts.append(tlv(0x31, signer_infos))
    return seq(oid("1.2.840.113549.1.7.2"), tlv(0xA0, seq(*parts)))


def _signed(blob: bytes) -> mol.MsiParseResult:
    return parse_msi(build_cfb([("\x05DigitalSignature", blob)]))


def test_authenticode_valid_leaf_and_chain() -> None:
    res = _signed(authenticode_cms([LEAF, INTER]))
    assert res.is_signed and res.authenticode_status == "cms_envelope_unverified"
    assert [d.sha256 for d in res.cert_details] == [hashlib.sha256(LEAF).hexdigest()]
    assert [d.sha256 for d in res.cert_chain_details] == [hashlib.sha256(INTER).hexdigest()]
    assert len(res.certificates) == 1
    assert "Synthetic Leaf" in res.certificates[0].subject
    summary = res.summary()
    assert "certificates" not in summary and summary["cert_details"][0]["der_len"] == len(LEAF)
    json.dumps(summary, ensure_ascii=False)


def test_authenticode_failure_modes(monkeypatch: pytest.MonkeyPatch) -> None:
    wrong = _signed(authenticode_cms([LEAF], content_oid="1.2.840.113549.1.7.1"))
    assert not wrong.is_signed and wrong.authenticode_status == "cms_invalid"
    assert "authenticode_unexpected_content_type:1.2.840.113549.1.7.1" in wrong.warnings
    assert wrong.certificates == []

    detached = _signed(custom_cms([LEAF], signer=LEAF, content=False))
    assert not detached.is_signed and detached.authenticode_status == "cms_invalid"

    certless = _signed(custom_cms([], signer=LEAF))
    assert not certless.is_signed and certless.authenticode_status == "cms_signer_cert_missing"

    signerless = _signed(authenticode_cms([LEAF], include_signer=False))
    assert signerless.authenticode_status == "cms_signerless" and signerless.certificates == []

    garbage = _signed(b"\x30\x03\x02\x01\x01")
    assert garbage.authenticode_status == "cms_invalid" and not garbage.is_signed

    monkeypatch.setattr(mol, "MAX_CMS_BLOB_BYTES", 64)
    big = _signed(authenticode_cms([LEAF]))
    assert big.authenticode_status == "cms_unexamined" and big.truncated
    assert "authenticode_cms_too_large" in big.warnings and not big.is_signed


# --- CAB ----------------------------------------------------------------------------------------


def test_cab_stored_and_reserve_fields() -> None:
    data = b"hello-synthetic" * 3000
    cab = build_cab([stored_folder(data)], [(b"dir\\a.txt", 15, 0, 0),
                                            (b"b.bin", len(data) - 15, 15, 0)],
                    flags=0x4, reserve=(4, 2, 1))
    res = parse_cab(cab)
    assert res.ok and not res.truncated and res.warnings == []
    assert res.files == {"dir/a.txt": data[:15], "b.bin": data[15:]}
    assert res.file_names == ["dir/a.txt", "b.bin"] and res.file_count == 2
    assert res.compression_types == ["NONE"] and res.decompressed_bytes == len(data)


def test_cab_mszip_sliding_window_and_utf8_names() -> None:
    rng = random.Random(7)
    r1, r2 = rng.randbytes(16384), rng.randbytes(16384)
    data = r1 + r2 + r2 + r2 + b"tail"
    ctype, blocks = mszip_folder(data)
    assert len(blocks) == 3 and len(blocks[1][0]) < 1024  # block 2 references block 1's window
    name = "\u914d\u7f6e/cfg.json".encode()
    res = parse_cab(build_cab([(ctype, blocks)], [(b"big.bin", len(data) - 4, 0, 0),
                                                  (name, 4, len(data) - 4, 0)], attribs=0x80))
    assert res.ok and not res.truncated
    assert res.files["big.bin"] == data[:-4]
    no_window = zlib.decompressobj(-15)
    with pytest.raises(zlib.error):
        no_window.decompress(blocks[1][0][2:])  # undecodable without the sliding dictionary
    assert res.files["\u914d\u7f6e/cfg.json"] == b"tail"
    assert res.compression_types == ["MSZIP"]


@pytest.mark.parametrize(("ctype", "warning"), [(3, "cab_lzx_unsupported"),
                                                (2, "cab_quantum_unsupported"),
                                                (7, "cab_compression_unsupported:unknown_7")])
def test_cab_unsupported_compression_keeps_names(ctype: int, warning: str) -> None:
    res = parse_cab(build_cab([(ctype, [(b"\x00" * 8, 8)])], [(b"x.dll", 8, 0, 0)]))
    assert res.ok and res.truncated and warning in res.warnings
    assert res.file_names == ["x.dll"] and res.files == {}


def test_cab_unsafe_paths_and_collisions() -> None:
    names = [b"../evil.txt", b"ok/.fxapk-internal/x", b"Dup.txt", b"dup.TXT", b"C:evil",
             b"a/./b", b"trail.", b"ctl\x01x", b"\\abs"]
    files = [(n, 1, 0, 0) for n in names]
    res = parse_cab(build_cab([stored_folder(b"Z")], files))
    assert res.files == {"Dup.txt": b"Z"} and res.truncated
    for warning in ("cab_unsafe_path:dotdot:../evil.txt",
                    "cab_unsafe_path:internal:ok/.fxapk-internal/x",
                    "cab_path_collision:dup.TXT", "cab_unsafe_path:colon:C:evil",
                    "cab_unsafe_path:dot:a/./b", "cab_unsafe_path:trailing_dot_space:trail.",
                    "cab_unsafe_path:control:ctl?x", "cab_unsafe_path:empty:/abs"):
        assert warning in res.warnings


def test_cab_budget_and_mszip_failures() -> None:
    ctype, blocks = mszip_folder(b"\x00" * (32768 * 5))
    bomb = parse_cab(build_cab([(ctype, blocks)], [(b"z.bin", 32768 * 5, 0, 0)]),
                     max_total_bytes=100_000)
    assert "cab_decompression_budget_exhausted" in bomb.warnings and bomb.truncated
    assert "cab_file_out_of_range:z.bin" in bomb.warnings and bomb.files == {}
    assert bomb.decompressed_bytes <= 100_000

    lying = [(blocks[0][0], 100)]
    liar = parse_cab(build_cab([(1, lying)], [(b"z.bin", 100, 0, 0)]))
    assert "cab_mszip_incomplete" in liar.warnings and liar.files == {}

    bad_sig = parse_cab(build_cab([(1, [(b"XX" + blocks[0][0][2:], 32768)])],
                                  [(b"z.bin", 10, 0, 0)]))
    assert "cab_mszip_bad_signature" in bad_sig.warnings and bad_sig.truncated

    comp = zlib.compressobj(9, zlib.DEFLATED, -15)
    partial = b"CK" + comp.compress(b"abc" * 100) + comp.flush(zlib.Z_SYNC_FLUSH)
    not_eof = parse_cab(build_cab([(1, [(partial, 300)])], [(b"z.bin", 300, 0, 0)]))
    assert "cab_mszip_incomplete" in not_eof.warnings

    corrupt = parse_cab(build_cab([(1, [(b"CK\xff\xff\xff\xff", 10)])], [(b"z.bin", 10, 0, 0)]))
    assert "cab_mszip_error" in corrupt.warnings


def test_cab_multivolume_duplicate_folder_and_header_errors() -> None:
    folder = stored_folder(b"abcdef")
    raw = build_cab([folder], [(b"a", 3, 0, 0), (b"cont", 3, 3, 0xFFFD)], flags=0x3)
    res = parse_cab(raw)
    assert {"cab_multivolume_prev", "cab_multivolume_next",
            "cab_multivolume_file:cont"} <= set(res.warnings)
    assert res.files == {"a": b"abc"} and res.truncated

    dup = bytearray(build_cab([folder, folder], [(b"a", 3, 0, 0), (b"b", 3, 0, 1)]))
    first_coff = struct.unpack_from("<I", dup, 36)[0]
    struct.pack_into("<I", dup, 44, first_coff)  # second CFFOLDER aliases the first
    aliased = parse_cab(bytes(dup))
    assert "cab_duplicate_folder" in aliased.warnings and aliased.files == {"a": b"abc"}

    assert parse_cab(b"MSCF").errors == ["cab_truncated"]
    assert parse_cab(b"").errors == ["cab_truncated"]
    assert parse_cab(b"NOPE" + b"\x00" * 40).errors == ["cab_bad_signature"]
    trunc = parse_cab(raw[:40])
    assert not trunc.ok and trunc.errors == ["cab_header_truncated"]


# --- shortcuts ----------------------------------------------------------------------------------


def test_lnk_unicode_linkinfo_and_string_data() -> None:
    res = parse_lnk(build_lnk())
    assert res.ok and res.errors == [] and res.warnings == []
    assert res.target_path == "C:\\Synthetic\\\u5de5\u5177\\run.exe"
    assert res.network_share == "\\\\files.synthetic.test\\s$"
    for key, value in LNK_STRINGS.items():
        assert getattr(res, key) == value


def test_lnk_ansi_and_unc_only() -> None:
    ansi = parse_lnk(build_lnk(unicode=False))
    assert ansi.ok and ansi.target_path == "C:\\Synthetic\\??\\run.exe"
    assert ansi.arguments == LNK_STRINGS["arguments"]
    assert ansi.description == "Synthetic ?? shortcut"
    unc = parse_lnk(build_lnk(unicode=False, local=False))
    assert unc.target_path == "\\\\files.synthetic.test\\s$\\??\\run.exe"


def test_lnk_fail_closed() -> None:
    raw = build_lnk()
    assert parse_lnk(raw[:60]).errors == ["lnk_too_small"]
    assert parse_lnk(raw[:4] + b"\x00" * 16 + raw[20:]).errors == ["lnk_bad_clsid"]
    assert parse_lnk(b"\x4d" + raw[1:]).errors == ["lnk_bad_header_size"]
    assert parse_lnk(raw[:80]).errors == ["lnk_idlist_truncated"]
    cut = parse_lnk(raw[:-10])
    assert cut.ok and "lnk_string_truncated:icon_location" in cut.warnings
    assert cut.arguments == LNK_STRINGS["arguments"] and cut.icon_location == ""
    assert parse_lnk(b"\x00" * (mol.MAX_LNK_BYTES + 1)).errors == ["lnk_too_large"]


def test_url_shortcut_utf8_and_utf16() -> None:
    url = "https://portal.synthetic.test/login?u=1&t=%E4%B8%AD&ip=192.0.2.10#frag"
    text = ("[Other]\r\nURL=https://ignored.example.com/\r\n[internetshortcut]\r\n"
            f"URL={url}\r\nIconFile=C:\\x.ico\r\nWorkingDirectory=C:\\w\r\nHotKey=0\r\n"
            "URL=https://second.example.com/\r\n")
    expected = {"URL": url, "IconFile": "C:\\x.ico", "WorkingDirectory": "C:\\w", "HotKey": "0"}
    assert parse_url_shortcut(text.encode()) == expected
    assert parse_url_shortcut(b"\xff\xfe" + text.encode("utf-16-le")) == expected
    assert parse_url_shortcut(b"\xef\xbb\xbf" + text.encode()) == expected
    assert parse_url_shortcut(bytearray(text.encode("cp1252") + b"\x81\xff")) == expected
    huge = b"[InternetShortcut]\nURL=" + b"a" * (mol.MAX_URL_BYTES * 2)
    assert len(parse_url_shortcut(huge)["URL"]) < mol.MAX_URL_BYTES
    assert parse_url_shortcut(b"\xff\xfe\x00\xd8") == {}


# --- robustness ---------------------------------------------------------------------------------


def test_lone_surrogate_stream_names_are_json_safe() -> None:
    res = parse_msi(build_cfb([("bad\ud800name", b"x"), ("Binary.\udfffZ", b"y")]))
    payload = json.dumps(res.summary(), ensure_ascii=False).encode("utf-8")
    assert payload and res.stream_names == ["bad\ufffdname", "Binary.\ufffdZ"]
    assert res.binary_streams == {"Binary.\ufffdZ": b"y"}


def test_mutation_fuzz_never_raises() -> None:
    rng = random.Random(0x5EED)
    seeds = {
        "msi": build_msi(extra=[("\x05DigitalSignature", authenticode_cms([LEAF]))]),
        "cab": build_cab([mszip_folder(b"fuzz-data" * 5000)], [(b"f.bin", 45000, 0, 0)]),
        "lnk": build_lnk(),
    }
    for i in range(50):
        for kind, seed in seeds.items():
            buf = bytearray(seed)
            for _ in range(rng.randint(1, 24)):
                buf[rng.randrange(len(buf))] = rng.randrange(256)
            if i % 5 == 0:
                buf = buf[:rng.randrange(1, len(buf))]
            data = bytes(buf)
            if kind == "msi":
                res = parse_msi(data)
                json.dumps(res.summary(), ensure_ascii=False).encode("utf-8")
            elif kind == "cab":
                cab = parse_cab(data)
                json.dumps([cab.warnings, cab.errors, cab.file_names],
                           ensure_ascii=False).encode("utf-8")
            else:
                lnk = parse_lnk(data)
                json.dumps(lnk.__dict__, ensure_ascii=False).encode("utf-8")
            parse_url_shortcut(data)


def test_module_hygiene_ast() -> None:
    source = Path(mol.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    banned_modules = {"marshal", "pickle", "dill", "shelve", "subprocess", "olefile",
                      "cabarchive", "msilib", "cryptography", "hashlib"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not {a.name.split(".")[0] for a in node.names} & banned_modules
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] not in banned_modules
        elif isinstance(node, ast.Name):
            assert node.id not in {"eval", "exec", "compile", "__import__"}
        elif isinstance(node, ast.Attribute):
            assert node.attr not in {"md5", "sha1", "loads", "system", "popen"}
        elif isinstance(node, ast.ExceptHandler):
            assert node.type is not None

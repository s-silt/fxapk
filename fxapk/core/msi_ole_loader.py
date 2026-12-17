"""Bounded, pure-stdlib static parsers for Windows Installer packages and shortcuts.

Covers MS-CFB (OLE2) compound files, the MSI string pool / column-major tables stored in
them, embedded Authenticode (``\\x05DigitalSignature``), Microsoft cabinets (``MSCF``; NONE
and MSZIP only) and Windows shortcuts (``.lnk`` MS-SHLLINK, ``.url`` INI). Nothing is
executed or installed: each structure is read under a fixed budget, cycles in sector chains
are detected, and malformed input never raises (fatal problems land in ``errors``, bounded
per-structure anomalies in ``warnings``). Extracted values are preserved verbatim (no
redaction); only lone UTF-16 surrogates are replaced so every output is JSON/UTF-8 safe.
Authenticode certificates are delegated to :mod:`fxapk.core.cms_pkcs7` and never
trust-verified. Results are leads for review, not proof of behaviour.
"""

from __future__ import annotations

import copy
import logging
import struct
import uuid
import zlib
from dataclasses import asdict, dataclass, field, fields
from typing import Any, Callable

from fxapk.core import cms_pkcs7
from fxapk.core.models import CertInfo

logger = logging.getLogger(__name__)

MAX_MSI_BYTES = 256 * 1024 * 1024
MAX_CFB_DIR_ENTRIES = 4096
MAX_CFB_FAT_SECTORS = 65_536
MAX_CFB_DIFAT_SECTORS = 4096
MAX_CFB_STREAM_BYTES = 48 * 1024 * 1024
MAX_CFB_TOTAL_READ_BYTES = 128 * 1024 * 1024
MAX_MSI_STRINGS = 65_536
MAX_MSI_STRING_DATA_BYTES = 16 * 1024 * 1024
MAX_MSI_TABLE_ROWS = 16_384
MAX_MSI_BINARY_STREAMS = 128
MAX_MSI_PAYLOAD_BYTES = 64 * 1024 * 1024
MAX_CAB_FILES = 4096
MAX_CAB_FOLDERS = 256
MAX_CAB_SINGLE_FILE_BYTES = 16 * 1024 * 1024
MAX_CAB_FOLDER_BYTES = 48 * 1024 * 1024
MAX_CAB_TOTAL_DECOMP_BYTES = 48 * 1024 * 1024
MAX_CAB_COMPRESSED_BYTES = 64 * 1024 * 1024
MAX_LNK_BYTES = 1 * 1024 * 1024
MAX_URL_BYTES = 64 * 1024
MAX_CMS_BLOB_BYTES = 16 * 1024 * 1024

SPC_INDIRECT_DATA_OID = cms_pkcs7.OID_SPC_INDIRECT_DATA

_SUMMARY_PREVIEW = 512
_CFB_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_MAXREGSECT = 0xFFFFFFFA
_DIFSECT = 0xFFFFFFFC
_FATSECT = 0xFFFFFFFD
_ENDOFCHAIN = 0xFFFFFFFE
_FREESECT = 0xFFFFFFFF
_MINI_SECTOR = 64
_MINI_CUTOFF = 4096
_MSI_ALPHA = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
_MSI_ALPHA_INDEX = {ch: i for i, ch in enumerate(_MSI_ALPHA)}
_CAB_SIGNATURE = b"MSCF\x00\x00\x00\x00"
_CAB_TYPES = {0: "NONE", 1: "MSZIP", 2: "QUANTUM", 3: "LZX"}
_CAB_INTERNAL = ".fxapk-internal"
_MSZIP_WINDOW = 32768
_LNK_CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
_LNK_STRINGS = (
    (0x04, "description"), (0x08, "relative_path"), (0x10, "working_dir"),
    (0x20, "arguments"), (0x40, "icon_location"),
)
_URL_KEYS = {
    "url": "URL", "iconfile": "IconFile", "iconindex": "IconIndex",
    "workingdirectory": "WorkingDirectory", "hotkey": "HotKey",
}
_FMTID_SUMMARY = uuid.UUID("F29F85E0-4FF9-1068-AB91-08002B27B3D9").bytes_le
_SUMMARY_PIDS = {
    2: "Title", 3: "Subject", 4: "Author", 5: "Keywords", 6: "Comments", 7: "Template",
    9: "RevisionNumber", 18: "CreatingApplication",
}
_MAX_SUMMARY_PROPS = 256
_MAX_SUMMARY_VALUE_BYTES = 64 * 1024
_CMS_LIMIT_ERRORS = frozenset({
    "der_node_budget_exceeded",
    "der_depth_exceeded",
    "der_too_many_items",
    "cms_octet_chunks_exceeded",
    "cms_content_too_large",
    "cms_too_large",
})
_STAGE_ERRORS = (
    struct.error, ValueError, IndexError, OverflowError, UnicodeError, KeyError, zlib.error,
)

# Column kinds: "str" (string-pool ref, ref_size bytes), "i2", "i4", "bin" (out-of-band
# stream; occupies a 2-byte placeholder per row, matching Wine's bytes_per_column).
_Schema = list[tuple[str, str]]
_FALLBACK_SCHEMAS: dict[str, list[_Schema]] = {
    "Property": [[("Property", "str"), ("Value", "str")]],
    "CustomAction": [
        [("Action", "str"), ("Type", "i2"), ("Source", "str"), ("Target", "str")],
        [("Action", "str"), ("Type", "i2"), ("Source", "str"), ("Target", "str"),
         ("ExtendedType", "i4")],
    ],
    "Media": [
        [("DiskId", "i2"), ("LastSequence", "i4"), ("DiskPrompt", "str"), ("Cabinet", "str"),
         ("VolumeLabel", "str"), ("Source", "str")],
        [("DiskId", "i2"), ("LastSequence", "i2"), ("DiskPrompt", "str"), ("Cabinet", "str"),
         ("VolumeLabel", "str"), ("Source", "str")],
    ],
    "File": [
        [("File", "str"), ("Component_", "str"), ("FileName", "str"), ("FileSize", "i4"),
         ("Version", "str"), ("Language", "str"), ("Attributes", "i2"), ("Sequence", "i2")],
        [("File", "str"), ("Component_", "str"), ("FileName", "str"), ("FileSize", "i4"),
         ("Version", "str"), ("Language", "str"), ("Attributes", "i2"), ("Sequence", "i4")],
    ],
}
_REQUIRED_COLUMNS = {
    "Property": frozenset({"Property", "Value"}),
    "CustomAction": frozenset({"Action", "Type", "Source", "Target"}),
    "Media": frozenset({"Cabinet"}),
    "File": frozenset({"File", "FileName"}),
}
_COLUMNS_SCHEMA: _Schema = [("Table", "str"), ("Number", "i2"), ("Name", "str"), ("Type", "i2")]


def _clean(text: str) -> str:
    """Replace lone surrogates so the value always survives a strict UTF-8 encode."""
    return text.encode("utf-8", "replace").decode("utf-8")


def _codec(codepage: int) -> str:
    if codepage == 65001:
        return "utf-8"
    if codepage == 936:
        return "gb18030"
    return "cp1252"


# --- result types -------------------------------------------------------------------------------


@dataclass
class MsiCustomAction:
    action: str
    action_type: int
    source: str
    target: str
    extended_type: int | None = None


@dataclass
class CabExtractResult:
    ok: bool = False
    file_count: int = 0
    files: dict[str, bytes] = field(default_factory=dict[str, bytes])
    file_names: list[str] = field(default_factory=list[str])
    compression_types: list[str] = field(default_factory=list[str])
    decompressed_bytes: int = 0
    truncated: bool = False
    warnings: list[str] = field(default_factory=list[str])
    errors: list[str] = field(default_factory=list[str])


@dataclass
class MsiParseResult:
    ok: bool = False
    cfb_version: int = 0
    codepage: int = 0
    stream_names: list[str] = field(default_factory=list[str])
    properties: dict[str, str] = field(default_factory=dict[str, str])
    summary_info: dict[str, str] = field(default_factory=dict[str, str])
    custom_actions: list[MsiCustomAction] = field(default_factory=list[MsiCustomAction])
    internal_cabinets: list[str] = field(default_factory=list[str])
    external_cabinets: list[str] = field(default_factory=list[str])
    cab_names: list[str] = field(default_factory=list[str])
    cab_file_names: list[str] = field(default_factory=list[str])
    cab_files: dict[str, bytes] = field(default_factory=dict[str, bytes])
    cab_compression_types: list[str] = field(default_factory=list[str])
    file_table: dict[str, str] = field(default_factory=dict[str, str])
    binary_streams: dict[str, bytes] = field(default_factory=dict[str, bytes])
    is_signed: bool = False
    authenticode_status: str = "unsigned"
    certificates: list[CertInfo] = field(default_factory=list[CertInfo])
    cert_details: list[cms_pkcs7.ParsedCertDetail] = field(
        default_factory=list[cms_pkcs7.ParsedCertDetail]
    )
    cert_chain_details: list[cms_pkcs7.ParsedCertDetail] = field(
        default_factory=list[cms_pkcs7.ParsedCertDetail]
    )
    truncated: bool = False
    warnings: list[str] = field(default_factory=list[str])
    errors: list[str] = field(default_factory=list[str])

    def summary(self) -> dict[str, Any]:
        """JSON-friendly projection without payload bytes or CertInfo objects."""
        out: dict[str, Any] = {}
        for item in fields(self):
            if item.name in {"cab_files", "binary_streams", "certificates"}:
                continue
            out[item.name] = copy.copy(getattr(self, item.name))
        for key in ("stream_names", "cab_names", "cab_file_names", "internal_cabinets",
                    "external_cabinets"):
            values: list[str] = getattr(self, key)
            out[key] = values[:_SUMMARY_PREVIEW]
            out[f"{key}_preview_truncated"] = len(values) > _SUMMARY_PREVIEW
        out["custom_actions"] = [asdict(a) for a in self.custom_actions[:_SUMMARY_PREVIEW]]
        out["custom_actions_preview_truncated"] = len(self.custom_actions) > _SUMMARY_PREVIEW
        out["cert_details"] = [asdict(d) for d in self.cert_details]
        out["cert_chain_details"] = [asdict(d) for d in self.cert_chain_details]
        out["cab_file_count"] = len(self.cab_files)
        out["file_table"] = dict(list(self.file_table.items())[:_SUMMARY_PREVIEW])
        out["file_table_preview_truncated"] = len(self.file_table) > _SUMMARY_PREVIEW
        out["binary_stream_names"] = sorted(self.binary_streams)[:_SUMMARY_PREVIEW]
        out["binary_stream_count"] = len(self.binary_streams)
        return out


@dataclass
class LnkParseResult:
    ok: bool = False
    target_path: str = ""
    relative_path: str = ""
    working_dir: str = ""
    arguments: str = ""
    icon_location: str = ""
    description: str = ""
    network_share: str = ""
    warnings: list[str] = field(default_factory=list[str])
    errors: list[str] = field(default_factory=list[str])


# --- MS-CFB reader ------------------------------------------------------------------------------


@dataclass
class _DirEntry:
    index: int
    name: str
    obj_type: int
    start: int
    size: int


class _Cfb:
    """Header, FAT, directory and stream reads over one immutable buffer under one budget."""

    def __init__(self, buf: bytes, warnings: list[str]) -> None:
        self.buf = buf
        self.warnings = warnings
        self.version = 0
        self.sector_size = 512
        self.total_sectors = 0
        self.budget = MAX_CFB_TOTAL_READ_BYTES
        self.truncated = False
        self.fat: list[int] = []
        self.entries: list[_DirEntry] = []
        self.root: _DirEntry | None = None
        self.first_minifat = _ENDOFCHAIN
        self._minifat: list[int] = []
        self._ministream: bytes | None = None
        self._cache: dict[tuple[bool, int, int], bytes] = {}

    def warn(self, msg: str, *, truncated: bool = True) -> None:
        self.warnings.append(_clean(msg))
        if truncated:
            self.truncated = True

    def open(self) -> str | None:
        """Validate the header and load FAT + directory; returns a fatal error code or None."""
        buf = self.buf
        if len(buf) < 512:
            return "cfb_truncated"
        if buf[:8] != _CFB_MAGIC:
            return "cfb_bad_magic"
        _minor, major, byte_order, sector_shift, mini_shift = struct.unpack_from("<5H", buf, 24)
        if byte_order != 0xFFFE:
            return "cfb_bad_byte_order"
        if (major, sector_shift) not in ((3, 9), (4, 12)):
            return "cfb_unsupported_version"
        if mini_shift != 6:
            return "cfb_bad_mini_sector_shift"
        (_num_dir, num_fat, first_dir, _txn, cutoff, first_minifat, _num_minifat, first_difat,
         num_difat) = struct.unpack_from("<9I", buf, 40)
        if cutoff != _MINI_CUTOFF:
            return "cfb_bad_mini_stream_cutoff"
        ss = 1 << sector_shift
        if len(buf) < ss:
            return "cfb_truncated"
        self.version, self.sector_size = major, ss
        self.total_sectors = (len(buf) - ss + ss - 1) // ss
        self.first_minifat = first_minifat
        self._load_fat(num_fat, first_difat, num_difat)
        self._load_directory(first_dir)
        return None

    def _sector(self, sid: int) -> bytes:
        off = (sid + 1) * self.sector_size
        return self.buf[off:off + self.sector_size]

    def _charge(self, n: int) -> bool:
        if n > self.budget:
            self.warn("cfb_read_budget_exhausted")
            return False
        self.budget -= n
        return True

    def _load_fat(self, num_fat: int, first_difat: int, num_difat: int) -> None:
        ss = self.sector_size
        per_fat = ss // 4
        want = num_fat
        if want > MAX_CFB_FAT_SECTORS:
            self.warn("cfb_fat_sector_cap_reached")
            want = MAX_CFB_FAT_SECTORS
        # FAT entries beyond the file's sector count can never be dereferenced.
        want = min(want, (self.total_sectors + per_fat - 1) // per_fat)
        ids: list[int] = [v for (v,) in struct.iter_unpack("<I", self.buf[76:512])][:want]
        if num_difat > MAX_CFB_DIFAT_SECTORS:
            self.warn("cfb_difat_sector_cap_reached")
        visited: set[int] = set()
        sid = first_difat
        for _ in range(min(num_difat, MAX_CFB_DIFAT_SECTORS)):
            if len(ids) >= want or sid in (_ENDOFCHAIN, _FREESECT):
                break
            if sid in visited:
                self.warn("cfb_difat_cycle")
                break
            if sid >= self.total_sectors:
                self.warn("cfb_difat_bad_sector")
                break
            visited.add(sid)
            if not self._charge(ss):
                break
            vals = struct.unpack(f"<{per_fat}I", self._sector(sid).ljust(ss, b"\xff"))
            ids.extend(vals[:-1])
            sid = vals[-1]
        ids = ids[:want]
        if len(ids) < want:
            self.warn("cfb_fat_sectors_missing")
        fat: list[int] = []
        for fid in ids:
            if fid < self.total_sectors and self._charge(ss):
                fat.extend(struct.unpack(f"<{per_fat}I", self._sector(fid).ljust(ss, b"\xff")))
            else:
                if fid >= self.total_sectors:
                    self.warn("cfb_fat_sector_bad")
                fat.extend([_FREESECT] * per_fat)  # keep later FAT sectors positionally aligned
        self.fat = fat

    def _walk(self, start: int, limit: int, fat: list[int], unit: int, count: int,
              read: Callable[[int], bytes]) -> bytes:
        """Follow one sector chain; cycle-, range- and budget-guarded. Never raises."""
        out = bytearray()
        visited: set[int] = set()
        sid = start
        while len(out) < limit and sid != _ENDOFCHAIN:
            if sid > _MAXREGSECT or sid >= count:
                self.warn("cfb_chain_bad_sector")
                break
            if sid in visited:
                self.warn("cfb_chain_cycle")
                break
            visited.add(sid)
            if not self._charge(unit):
                break
            out += read(sid)
            if len(out) >= limit:
                break
            if sid >= len(fat):
                self.warn("cfb_chain_bad_sector")
                break
            sid = fat[sid]
        return bytes(out[:limit])

    def _load_directory(self, first_dir: int) -> None:
        max_dir_bytes = MAX_CFB_DIR_ENTRIES * 128
        raw = self._walk(first_dir, max_dir_bytes + 1, self.fat, self.sector_size,
                         self.total_sectors, self._sector)
        if len(raw) > max_dir_bytes:
            self.warn("cfb_dir_entry_cap_reached")
            raw = raw[:max_dir_bytes]
        for idx in range(len(raw) // 128):
            off = idx * 128
            name_len = struct.unpack_from("<H", raw, off + 64)[0]
            obj_type = raw[off + 66]
            if obj_type == 0:
                continue
            if obj_type not in (1, 2, 5):
                self.warn(f"cfb_dir_bad_type:{idx}", truncated=False)
                continue
            if name_len < 2 or name_len > 64 or name_len % 2:
                self.warn(f"cfb_dir_bad_name_len:{idx}", truncated=False)
                continue
            raw_name = raw[off:off + name_len].decode("utf-16-le", "replace").rstrip("\x00")
            start, size = struct.unpack_from("<IQ", raw, off + 116)
            if self.version == 3 and size >> 32:
                self.warn(f"cfb_v3_high_size_bits:{idx}", truncated=False)
                size &= 0xFFFFFFFF
            entry = _DirEntry(idx, _clean(decode_msi_name(raw_name)), obj_type, start, size)
            self.entries.append(entry)
            if idx == 0 and obj_type == 5:
                self.root = entry
        if self.entries and self.root is None:
            self.warn("cfb_root_missing", truncated=False)

    def _ensure_mini(self) -> bytes:
        if self._ministream is not None:
            return self._ministream
        self._ministream = b""
        root = self.root
        if root is None or root.size == 0 or root.start > _MAXREGSECT:
            return self._ministream
        ss = self.sector_size
        mf = self._walk(self.first_minifat, MAX_CFB_STREAM_BYTES, self.fat, ss,
                        self.total_sectors, self._sector)
        self._minifat = [v for (v,) in struct.iter_unpack("<I", mf[:len(mf) // 4 * 4])]
        limit = root.size
        if limit > MAX_CFB_STREAM_BYTES:
            self.warn("cfb_ministream_capped")
            limit = MAX_CFB_STREAM_BYTES
        self._ministream = self._walk(root.start, limit, self.fat, ss, self.total_sectors,
                                      self._sector)
        return self._ministream

    def read_stream(self, entry: _DirEntry, max_bytes: int = MAX_CFB_STREAM_BYTES, *,
                    warn_cap: bool = True) -> bytes:
        if entry.obj_type != 2 or entry.size == 0 or max_bytes <= 0:
            return b""
        limit = min(entry.size, max_bytes)
        if warn_cap and entry.size > max_bytes:
            self.warn(f"cfb_stream_capped:{entry.name}")
        mini = entry.size < _MINI_CUTOFF
        key = (mini, entry.start, limit)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        if mini:
            ms = self._ensure_mini()

            def read_mini(sid: int) -> bytes:
                return ms[sid * _MINI_SECTOR:(sid + 1) * _MINI_SECTOR]

            data = self._walk(entry.start, limit, self._minifat, _MINI_SECTOR,
                              (len(ms) + _MINI_SECTOR - 1) // _MINI_SECTOR, read_mini)
        else:
            data = self._walk(entry.start, limit, self.fat, self.sector_size,
                              self.total_sectors, self._sector)
        if len(data) < limit:
            self.warn(f"cfb_stream_short:{entry.name}")
        self._cache[key] = data
        return data


# --- MSI names, string pool and tables ----------------------------------------------------------


def decode_msi_name(raw: str) -> str:
    """Decode the MSI 6-bit packed stream-name alphabet; table streams gain a ``!`` prefix."""
    out: list[str] = []
    for ch in raw:
        c = ord(ch)
        if 0x3800 <= c < 0x4800:
            v = c - 0x3800
            out.append(_MSI_ALPHA[v & 0x3F] + _MSI_ALPHA[v >> 6])
        elif 0x4800 <= c < 0x4840:
            out.append(_MSI_ALPHA[c - 0x4800])
        elif c == 0x4840:
            out.append("!")
        else:
            out.append(ch)
    return "".join(out)


def encode_msi_name(name: str, *, table: bool = False) -> str:
    """Inverse of :func:`decode_msi_name` (used for synthetic fixtures and lookups)."""
    out: list[str] = ["\u4840"] if table else []
    i = 0
    while i < len(name):
        a = _MSI_ALPHA_INDEX.get(name[i])
        if a is None:
            out.append(name[i])
            i += 1
            continue
        b = _MSI_ALPHA_INDEX.get(name[i + 1]) if i + 1 < len(name) else None
        if b is None:
            out.append(chr(0x4800 + a))
            i += 1
        else:
            out.append(chr(0x3800 + a + (b << 6)))
            i += 2
    return "".join(out)


def _parse_string_pool(pool_bytes: bytes, data_bytes: bytes,
                       warnings: list[str]) -> tuple[list[str], int, int]:
    """Return ``(strings, codepage, ref_size)``; ``strings[0]`` is the null string."""
    strings: list[str] = [""]
    if len(pool_bytes) < 4:
        warnings.append("msi_string_pool_truncated")
        return strings, 0, 2
    codepage, header_hi = struct.unpack_from("<HH", pool_bytes, 0)
    ref_size = 3 if header_hi & 0x8000 else 2
    codec = _codec(codepage)
    pos, data_pos = 4, 0
    while pos + 4 <= len(pool_bytes):
        if len(strings) >= MAX_MSI_STRINGS:
            warnings.append("msi_string_pool_cap_reached")
            break
        slen, refcount = struct.unpack_from("<HH", pool_bytes, pos)
        pos += 4
        if slen == 0 and refcount == 0:
            strings.append("")
            continue
        if slen == 0:
            if pos + 4 > len(pool_bytes):
                warnings.append("msi_string_pool_truncated")
                break
            slen = struct.unpack_from("<I", pool_bytes, pos)[0]
            pos += 4
        if data_pos + slen > len(data_bytes):
            warnings.append("msi_string_data_truncated")
            break
        strings.append(_clean(data_bytes[data_pos:data_pos + slen].decode(codec, "replace")))
        data_pos += slen
    return strings, codepage, ref_size


def _column_kind(col_type: int) -> str:
    kind = col_type & 0x0C00
    if kind == 0x0C00:
        return "str"
    if kind == 0x0800:
        return "bin"
    return "i4" if col_type & 0xFF == 4 else "i2"


class _Msi:
    def __init__(self, result: MsiParseResult, cfb: _Cfb) -> None:
        self.result = result
        self.cfb = cfb
        self.streams: dict[str, _DirEntry] = {}
        self.strings: list[str] = [""]
        self.ref_size = 2
        self.columns: dict[str, _Schema] = {}
        self.payload_left = MAX_MSI_PAYLOAD_BYTES
        for entry in cfb.entries:
            if entry.obj_type != 2:
                continue
            result.stream_names.append(entry.name)
            if entry.name in self.streams:
                self.warn(f"cfb_duplicate_stream_name:{entry.name}", truncated=False)
            else:
                self.streams[entry.name] = entry

    def warn(self, msg: str, *, truncated: bool = True) -> None:
        self.result.warnings.append(_clean(msg))
        if truncated:
            self.result.truncated = True

    def read(self, name: str, max_bytes: int = MAX_CFB_STREAM_BYTES) -> bytes | None:
        entry = self.streams.get(name)
        if entry is None:
            return None
        return self.cfb.read_stream(entry, max_bytes)

    def width(self, kind: str) -> int:
        return self.ref_size if kind == "str" else (4 if kind == "i4" else 2)

    def cell(self, chunk: bytes, kind: str) -> str | int | None:
        raw = int.from_bytes(chunk, "little")
        if kind == "str":
            if raw == 0:
                return ""
            if raw >= len(self.strings):
                self.warn("msi_string_ref_out_of_range", truncated=False)
                return ""
            return self.strings[raw]
        if kind == "bin" or raw == 0:
            return None
        return raw - (0x80000000 if kind == "i4" else 0x8000)

    def decode_table(self, table: str, data: bytes,
                     schema: _Schema) -> list[dict[str, str | int | None]] | None:
        widths = [self.width(kind) for _, kind in schema]
        row_w = sum(widths)
        if row_w == 0 or len(data) % row_w:
            self.warn(f"msi_table_row_remainder:{table}")
            return None
        n_rows = len(data) // row_w
        take = n_rows
        if take > MAX_MSI_TABLE_ROWS:
            self.warn(f"msi_table_row_cap_reached:{table}")
            take = MAX_MSI_TABLE_ROWS
        rows: list[dict[str, str | int | None]] = [{} for _ in range(take)]
        col_off = 0
        for (name, kind), w in zip(schema, widths):
            for r in range(take):
                off = col_off + r * w
                rows[r][name] = self.cell(data[off:off + w], kind)
            col_off += n_rows * w
        return rows

    def schema(self, table: str, data: bytes) -> _Schema | None:
        cols = self.columns.get(table)
        required = _REQUIRED_COLUMNS.get(table, frozenset[str]())
        if cols and required <= {name for name, _ in cols}:
            return cols
        candidates = _FALLBACK_SCHEMAS.get(table)
        if not candidates:
            return cols
        self.warn(f"msi_columns_missing:{table}", truncated=False)
        for cand in candidates:
            w = sum(self.width(kind) for _, kind in cand)
            if len(data) % w == 0:
                return cand
        return candidates[0]

    def table_rows(self, table: str) -> list[dict[str, str | int | None]]:
        data = self.read(f"!{table}")
        if data is None:
            return []
        schema = self.schema(table, data)
        if not schema:
            return []
        return self.decode_table(table, data, schema) or []


def _text(row: dict[str, str | int | None], key: str) -> str:
    value = row.get(key)
    return value if isinstance(value, str) else ""


def _parse_tables(ctx: _Msi) -> None:
    result = ctx.result
    if not any(name.startswith("!") for name in ctx.streams):
        ctx.warn("msi_tables_missing", truncated=False)
        return
    pool_entry = ctx.streams.get("!_StringPool")
    data_entry = ctx.streams.get("!_StringData")
    if pool_entry is None:
        ctx.warn("msi_string_pool_missing")
    else:
        pool = ctx.cfb.read_stream(pool_entry, (MAX_MSI_STRINGS + 1) * 8, warn_cap=False)
        data = b""
        if data_entry is not None:
            if data_entry.size > MAX_MSI_STRING_DATA_BYTES:
                ctx.warn("msi_string_data_capped")
            data = ctx.cfb.read_stream(data_entry, MAX_MSI_STRING_DATA_BYTES, warn_cap=False)
        pool_warnings: list[str] = []
        ctx.strings, result.codepage, ctx.ref_size = _parse_string_pool(pool, data, pool_warnings)
        for w in pool_warnings:
            ctx.warn(w)
        if pool_entry.size > (MAX_MSI_STRINGS + 1) * 8 and "msi_string_pool_cap_reached" not in pool_warnings:
            ctx.warn("msi_string_pool_cap_reached")

    col_data = ctx.read("!_Columns")
    if col_data is not None:
        grouped: dict[str, dict[int, tuple[str, int]]] = {}
        for row in ctx.decode_table("_Columns", col_data, _COLUMNS_SCHEMA) or []:
            number, ctype = row.get("Number"), row.get("Type")
            if not isinstance(number, int) or not isinstance(ctype, int):
                continue
            grouped.setdefault(_text(row, "Table"), {}).setdefault(
                number, (_text(row, "Name"), ctype & 0xFFFF)
            )
        ctx.columns = {
            table: [(name, _column_kind(ctype)) for _, (name, ctype) in sorted(cols.items())]
            for table, cols in grouped.items()
        }

    for row in ctx.table_rows("Property"):
        key = _text(row, "Property")
        if key and key not in result.properties:
            result.properties[key] = _text(row, "Value")

    for row in ctx.table_rows("CustomAction"):
        action_type = row.get("Type")
        ext = row.get("ExtendedType")
        result.custom_actions.append(MsiCustomAction(
            action=_text(row, "Action"),
            action_type=action_type if isinstance(action_type, int) else 0,
            source=_text(row, "Source"),
            target=_text(row, "Target"),
            extended_type=ext if isinstance(ext, int) else None,
        ))

    for row in ctx.table_rows("Media"):
        cab = _text(row, "Cabinet")
        if cab.startswith("#"):
            if cab[1:] and cab[1:] not in result.internal_cabinets:
                result.internal_cabinets.append(cab[1:])
        elif cab and cab not in result.external_cabinets:
            result.external_cabinets.append(cab)
            ctx.warn(f"external_cab_missing:{cab}")

    for row in ctx.table_rows("File"):
        fkey = _text(row, "File")
        fname = _text(row, "FileName")
        if fkey and fname and fkey not in result.file_table:
            long_name = fname.rsplit("|", 1)[-1] if "|" in fname else fname
            result.file_table[fkey] = _clean(long_name)


def _parse_summary(data: bytes, warn: Callable[[str], None]) -> dict[str, str]:
    """Lightweight ``\\x05SummaryInformation`` property-set reader; bounded, never raises."""
    out: dict[str, str] = {}
    n = len(data)
    if n < 48:
        warn("msi_summary_truncated")
        return out
    byte_order = struct.unpack_from("<H", data, 0)[0]
    num_sets = struct.unpack_from("<I", data, 24)[0]
    if byte_order != 0xFFFE or num_sets < 1:
        warn("msi_summary_bad_header")
        return out
    if data[28:44] != _FMTID_SUMMARY:
        warn("msi_summary_unknown_fmtid")
        return out
    sec = struct.unpack_from("<I", data, 44)[0]
    if sec + 8 > n:
        warn("msi_summary_truncated")
        return out
    nprops = struct.unpack_from("<I", data, sec + 4)[0]
    if nprops > _MAX_SUMMARY_PROPS:
        warn("msi_summary_property_cap_reached")
        nprops = _MAX_SUMMARY_PROPS
    props: list[tuple[int, int]] = []
    for i in range(nprops):
        p = sec + 8 + i * 8
        if p + 8 > n:
            warn("msi_summary_truncated")
            break
        pid, poff = struct.unpack_from("<II", data, p)
        props.append((pid, sec + poff))
    codepage = 1252
    for pid, pos in props:
        if pid == 1 and pos + 6 <= n and struct.unpack_from("<H", data, pos)[0] == 2:
            codepage = struct.unpack_from("<H", data, pos + 4)[0]
            out["Codepage"] = str(codepage)
    codec = _codec(codepage)
    for pid, pos in props:
        name = _SUMMARY_PIDS.get(pid)
        if name is None:
            continue
        if pos + 8 > n:
            warn(f"msi_summary_value_truncated:{name}")
            continue
        vt, count = struct.unpack_from("<II", data, pos)
        vt &= 0xFFFF
        if vt == 2:
            out[name] = str(struct.unpack_from("<h", data, pos + 4)[0])
        elif vt == 3:
            out[name] = str(struct.unpack_from("<i", data, pos + 4)[0])
        elif vt in (30, 31):
            nbytes = count * 2 if vt == 31 else count
            if nbytes > _MAX_SUMMARY_VALUE_BYTES or pos + 8 + nbytes > n:
                warn(f"msi_summary_value_truncated:{name}")
                continue
            blob = data[pos + 8:pos + 8 + nbytes]
            text = blob.decode("utf-16-le" if vt == 31 else codec, "replace")
            out[name] = _clean(text.split("\x00", 1)[0])
    return out


def _parse_summary_stage(ctx: _Msi) -> None:
    data = ctx.read("\x05SummaryInformation", 1024 * 1024)
    if data is not None:
        ctx.result.summary_info = _parse_summary(data, lambda m: ctx.warn(m, truncated=False))


# --- Authenticode -------------------------------------------------------------------------------


def _check_spc_indirect_data(encap: bytes | None) -> str:
    """Return ``'ok'``, ``'limit'`` (parser budget hit), or ``'invalid'``."""
    if not encap or encap[0] != 0x30:
        return "invalid"
    view = memoryview(encap)
    budget = [0]
    try:
        tag, vs, ve, nxt = cms_pkcs7.read_der_tlv(view, 0, len(view), allow_ber=True, budget=budget)
        if tag != 0x30 or nxt != len(view):
            return "invalid"
        t1, s1, e1, p2 = cms_pkcs7.read_der_tlv(view, vs, ve, depth=1, allow_ber=True, budget=budget)
        t2, s2, e2, p3 = cms_pkcs7.read_der_tlv(view, p2, ve, depth=1, allow_ber=True, budget=budget)
        if t1 != 0x30 or t2 != 0x30 or p3 != ve:
            return "invalid"
        oid_tag, ovs, ove, _ = cms_pkcs7.read_der_tlv(view, s1, e1, depth=2, allow_ber=True,
                                                      budget=budget)
        alg_tag, _, _, dp = cms_pkcs7.read_der_tlv(view, s2, e2, depth=2, allow_ber=True,
                                                   budget=budget)
        dig_tag, dvs, dve, _ = cms_pkcs7.read_der_tlv(view, dp, e2, depth=2, allow_ber=True,
                                                      budget=budget)
        if oid_tag == 0x06 and ove > ovs and alg_tag == 0x30 and dig_tag == 0x04 and dve - dvs >= 16:
            return "ok"
        return "invalid"
    except cms_pkcs7.DerError as exc:
        logger.debug("Invalid MSI SpcIndirectDataContent (%s)", exc)
        return "limit" if str(exc) in _CMS_LIMIT_ERRORS else "invalid"


def _parse_signature(ctx: _Msi) -> None:
    entry = ctx.streams.get("\x05DigitalSignature")
    if entry is None:
        return
    result = ctx.result
    if entry.size > MAX_CMS_BLOB_BYTES:
        result.authenticode_status = "cms_unexamined"
        ctx.warn("authenticode_cms_too_large")
        return
    blob = ctx.cfb.read_stream(entry, MAX_CMS_BLOB_BYTES)
    cms = cms_pkcs7.parse_cms_signed_data(blob, scheme="authenticode", allow_ber=True)
    result.warnings.extend(_clean(f"authenticode:{w}") for w in (*cms.errors, *cms.warnings))
    oid = cms.content_type_oid
    if oid and oid != SPC_INDIRECT_DATA_OID:
        ctx.warn(f"authenticode_unexpected_content_type:{oid}", truncated=False)
        result.authenticode_status = "cms_invalid"
        return
    if cms.errors:
        if all(e in _CMS_LIMIT_ERRORS for e in cms.errors):
            ctx.warn("authenticode_cms_unexamined")
            result.authenticode_status = "cms_unexamined"
        else:
            result.authenticode_status = "cms_invalid"
        return
    if "cms_signer_info_malformed" in cms.warnings:
        result.authenticode_status = "cms_invalid"
        return
    spc_state = _check_spc_indirect_data(cms.encap_content)
    if spc_state == "limit":
        ctx.warn("authenticode_cms_unexamined")
        result.authenticode_status = "cms_unexamined"
        return
    if spc_state != "ok":
        ctx.warn("authenticode_missing_content", truncated=False)
        result.authenticode_status = "cms_invalid"
        return
    seen: set[str] = set()
    for cert, detail in zip(cms.signer_certificates, cms.signer_cert_details):
        if detail.sha256 not in seen:
            seen.add(detail.sha256)
            result.certificates.append(cert)
            result.cert_details.append(detail)
    for detail in cms.cert_details:
        if detail.sha256 not in seen:
            seen.add(detail.sha256)
            result.cert_chain_details.append(detail)
    if cms.signer_count > 0 and cms.signer_certificates:
        result.is_signed, result.authenticode_status = True, "cms_envelope_unverified"
    elif cms.signer_count > 0:
        ctx.warn("authenticode_signer_cert_missing", truncated=False)
        result.authenticode_status = "cms_signer_cert_missing"
    else:
        result.authenticode_status = "cms_signerless"


# --- CAB (MSCF) ---------------------------------------------------------------------------------


@dataclass
class _CabFile:
    name: str
    size: int
    uoff: int
    folder: int


class _Cab:
    def __init__(self, buf: bytes, result: CabExtractResult, total_budget: int) -> None:
        self.buf = buf
        self.result = result
        self.comp_budget = MAX_CAB_COMPRESSED_BYTES
        self.total_budget = total_budget
        self.extracted_budget = total_budget

    def warn(self, msg: str) -> None:
        self.result.warnings.append(_clean(msg))
        self.result.truncated = True


def _cstr(buf: bytes, pos: int, limit: int = 256) -> tuple[bytes, int] | None:
    end = buf.find(b"\x00", pos, min(len(buf), pos + limit + 1))
    if end < 0:
        return None
    return buf[pos:end], end + 1


def _safe_rel_path(name: str) -> tuple[str, str]:
    """Return ``(display, reason)``; ``reason`` is empty when the relative path is safe."""
    norm = name.replace("\\", "/")
    display = "".join(
        "?" if ord(c) < 0x20 or ord(c) == 0x7F else c for c in _clean(norm)
    )[:256]
    if any(0xD800 <= ord(c) <= 0xDFFF for c in norm):
        return display, "surrogate"
    for part in norm.split("/"):
        if part == "":
            return display, "empty"
        if part in (".", ".."):
            return display, "dot" if part == "." else "dotdot"
        if "\x00" in part:
            return display, "nul"
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in part):
            return display, "control"
        if ":" in part:
            return display, "colon"
        if part[-1] in ". ":
            return display, "trailing_dot_space"
        if part.casefold() == _CAB_INTERNAL:
            return display, "internal"
    return display, ""


def _mszip_block(cab: _Cab, payload: bytes, cb_uncomp: int, remaining: int,
                 window: bytes) -> bytes | None:
    if payload[:2] != b"CK":
        cab.warn("cab_mszip_bad_signature")
        return None
    try:
        decomp = zlib.decompressobj(-15, zdict=window) if window else zlib.decompressobj(-15)
        block = decomp.decompress(payload[2:], min(cb_uncomp, remaining) + 1)
    except zlib.error as exc:
        logger.debug("MSZIP block failed (%s)", exc)
        cab.warn("cab_mszip_error")
        return None
    if not decomp.eof or len(block) != cb_uncomp:
        cab.warn("cab_mszip_incomplete")
        return None
    return block


def _cab_folder(cab: _Cab, coff: int, ndata: int, ctype: str, cb_data_res: int) -> bytearray:
    buf, n = cab.buf, len(cab.buf)
    out = bytearray()
    window = b""
    pos = coff
    for _ in range(ndata):
        if pos + 8 + cb_data_res > n:
            cab.warn("cab_data_truncated")
            break
        _csum, cb_data, cb_uncomp = struct.unpack_from("<IHH", buf, pos)
        pos += 8 + cb_data_res
        if pos + cb_data > n:
            cab.warn("cab_data_truncated")
            break
        if cb_data > cab.comp_budget:
            cab.warn("cab_compressed_budget_exhausted")
            break
        cab.comp_budget -= cb_data
        payload = buf[pos:pos + cb_data]
        pos += cb_data
        remaining = min(MAX_CAB_FOLDER_BYTES - len(out), cab.total_budget)
        if cb_uncomp > remaining or (ctype == "NONE" and cb_data > remaining):
            cab.warn("cab_decompression_budget_exhausted")
            break
        if ctype == "NONE":
            if cb_data != cb_uncomp:
                cab.warn("cab_none_size_mismatch")
            block = payload
        else:
            mz = _mszip_block(cab, payload, cb_uncomp, remaining, window)
            if mz is None:
                break
            block = mz
            window = (window + block)[-_MSZIP_WINDOW:]
        out += block
        cab.total_budget -= len(block)
    return out


def _parse_cab_into(cab: _Cab) -> None:
    buf, result = cab.buf, cab.result
    n = len(buf)
    if n >= 4 and buf[:4] != b"MSCF":
        result.errors.append("cab_bad_signature")
        return
    if n < 36:
        result.errors.append("cab_truncated")
        return
    (res1, _cb_cabinet, res2, coff_files, res3, _vmin, _vmaj, c_folders, c_files, flags,
     _set_id, _icab) = struct.unpack_from("<IIIIIBBHHHHH", buf, 4)
    if res1 or res2 or res3:
        result.warnings.append("cab_reserved_nonzero")
    pos = 36
    cb_folder_res = cb_data_res = 0
    if flags & 0x0004:
        if pos + 4 > n:
            result.errors.append("cab_header_truncated")
            return
        cb_hdr_res, cb_folder_res, cb_data_res = struct.unpack_from("<HBB", buf, pos)
        pos += 4 + cb_hdr_res
    for flag, label in ((0x0001, "prev"), (0x0002, "next")):
        if not flags & flag:
            continue
        cab.warn(f"cab_multivolume_{label}")
        for _ in range(2):
            got = _cstr(buf, pos)
            if got is None:
                result.errors.append("cab_header_truncated")
                return
            pos = got[1]
    if c_folders > MAX_CAB_FOLDERS:
        cab.warn("cab_folder_cap_reached")
        c_folders = MAX_CAB_FOLDERS
    folders: list[tuple[int, int, str]] = []
    for _ in range(c_folders):
        if pos + 8 > n:
            cab.warn("cab_folder_table_truncated")
            break
        coff, ndata, tcomp = struct.unpack_from("<IHH", buf, pos)
        pos += 8 + cb_folder_res
        ctype = _CAB_TYPES.get(tcomp & 0x0F, f"unknown_{tcomp & 0x0F}")
        folders.append((coff, ndata, ctype))
        if ctype not in result.compression_types:
            result.compression_types.append(ctype)
    if c_files > MAX_CAB_FILES:
        cab.warn("cab_file_cap_reached")
        c_files = MAX_CAB_FILES
    pos = coff_files
    seen_fold: set[str] = set()
    by_folder: dict[int, list[_CabFile]] = {}
    for _ in range(c_files):
        if pos + 16 > n:
            cab.warn("cab_file_table_truncated")
            break
        cb_file, uoff, ifolder, _date, _time, attribs = struct.unpack_from("<IIHHHH", buf, pos)
        got = _cstr(buf, pos + 16, 512)
        if got is None:
            cab.warn("cab_file_table_truncated")
            break
        raw_name, pos = got
        safe, reason = _safe_rel_path(raw_name.decode("utf-8" if attribs & 0x80 else "cp1252",
                                                      "replace"))
        if reason:
            cab.warn(f"cab_unsafe_path:{reason}:{safe}")
            continue
        if ifolder >= 0xFFFD:
            cab.warn(f"cab_multivolume_file:{safe}")
            continue
        fold = safe.casefold()
        if fold in seen_fold:
            cab.warn(f"cab_path_collision:{safe}")
            continue
        seen_fold.add(fold)
        result.file_names.append(safe)
        if ifolder >= len(folders):
            cab.warn(f"cab_bad_folder_index:{safe}")
            continue
        by_folder.setdefault(ifolder, []).append(_CabFile(safe, cb_file, uoff, ifolder))
    result.file_count = len(result.file_names)

    seen_starts: set[int] = set()
    for idx in sorted(by_folder):
        coff, ndata, ctype = folders[idx]
        if coff in seen_starts:
            cab.warn("cab_duplicate_folder")
            continue
        seen_starts.add(coff)
        if ctype == "QUANTUM":
            cab.warn("cab_quantum_unsupported")
            continue
        if ctype == "LZX":
            cab.warn("cab_lzx_unsupported")
            continue
        if ctype not in ("NONE", "MSZIP"):
            cab.warn(f"cab_compression_unsupported:{ctype}")
            continue
        folder_buf = _cab_folder(cab, coff, ndata, ctype, cb_data_res)
        for f in by_folder[idx]:
            if f.size > MAX_CAB_SINGLE_FILE_BYTES:
                cab.warn(f"cab_file_too_large:{f.name}")
            elif f.uoff + f.size > len(folder_buf):
                cab.warn(f"cab_file_out_of_range:{f.name}")
            elif f.size > cab.extracted_budget:
                cab.warn("cab_extracted_budget_exhausted")
                break
            else:
                cab.extracted_budget -= f.size
                result.files[f.name] = bytes(folder_buf[f.uoff:f.uoff + f.size])


def parse_cab(raw: bytes | bytearray | memoryview, *,
              max_total_bytes: int = MAX_CAB_TOTAL_DECOMP_BYTES) -> CabExtractResult:
    """Extract a single-volume cabinet (NONE / MSZIP). Never raises on malformed input."""
    result = CabExtractResult()
    if memoryview(raw).nbytes > MAX_CAB_COMPRESSED_BYTES:
        result.errors.append("cab_too_large")
        return result
    buf = raw if isinstance(raw, bytes) else bytes(raw)
    total_budget = max(0, min(max_total_bytes, MAX_CAB_TOTAL_DECOMP_BYTES))
    cab = _Cab(buf, result, total_budget)
    try:
        _parse_cab_into(cab)
    except _STAGE_ERRORS as exc:
        logger.debug("CAB parse failed (%s)", type(exc).__name__)
        result.errors.append(f"cab_exception:{type(exc).__name__}")
    result.decompressed_bytes = max(total_budget - cab.total_budget,
                                    total_budget - cab.extracted_budget)
    result.warnings = list(dict.fromkeys(result.warnings))
    result.ok = not result.errors
    return result


def _parse_cabinets(ctx: _Msi) -> None:
    result, cfb = ctx.result, ctx.cfb
    order: list[tuple[str, _DirEntry]] = []
    seen: set[str] = set()
    for name in result.internal_cabinets:
        entry = ctx.streams.get(name)
        if entry is None:
            ctx.warn(f"msi_internal_cab_missing:{name}")
        elif name not in seen:
            seen.add(name)
            order.append((name, entry))
    for name in sorted(ctx.streams):
        if name in seen or name.startswith(("!", "\x05")):
            continue
        entry = ctx.streams[name]
        if cfb.read_stream(entry, len(_CAB_SIGNATURE), warn_cap=False) == _CAB_SIGNATURE:
            seen.add(name)
            order.append((name, entry))
    per_cab: list[tuple[str, CabExtractResult]] = []
    for name, entry in order:
        if ctx.payload_left <= 0:
            ctx.warn("msi_payload_budget_exhausted")
            break
        cab = parse_cab(cfb.read_stream(entry),
                        max_total_bytes=min(MAX_CAB_TOTAL_DECOMP_BYTES, ctx.payload_left))
        ctx.payload_left -= cab.decompressed_bytes
        result.cab_names.append(name)
        result.warnings.extend(_clean(f"cab:{name}:{w}") for w in (*cab.errors, *cab.warnings))
        if cab.truncated or cab.errors:
            result.truncated = True
        for ctype in cab.compression_types:
            if ctype not in result.cab_compression_types:
                result.cab_compression_types.append(ctype)
        per_cab.append((name, cab))
    counts: dict[str, int] = {}
    for _, cab in per_cab:
        for fn in cab.file_names:
            counts[fn.casefold()] = counts.get(fn.casefold(), 0) + 1
    seen_keys: set[str] = set()
    for cab_idx, (name, cab) in enumerate(per_cab):
        raw_prefix = name.replace("/", "_").replace("\\", "_").replace(":", "_")
        safe_prefix, prefix_reason = _safe_rel_path(raw_prefix)
        prefix = f"cab_{cab_idx}" if prefix_reason else safe_prefix
        for fn in cab.file_names:
            key = f"{prefix}/{fn}" if counts[fn.casefold()] > 1 else fn
            kf = key.casefold()
            if kf in seen_keys:
                ctx.warn(f"msi_cab_file_collision:{key}")
                continue
            seen_keys.add(kf)
            result.cab_file_names.append(key)
            blob = cab.files.get(fn)
            if blob is not None:
                result.cab_files[key] = blob


def _parse_binary_streams(ctx: _Msi) -> None:
    result = ctx.result
    for name in sorted(n for n in ctx.streams if n.startswith("Binary.")):
        if len(result.binary_streams) >= MAX_MSI_BINARY_STREAMS:
            ctx.warn("msi_binary_stream_cap_reached")
            break
        entry = ctx.streams[name]
        if entry.size > ctx.payload_left:
            ctx.warn(f"msi_payload_budget_exhausted:{name}")
            continue
        blob = ctx.cfb.read_stream(entry)
        ctx.payload_left -= len(blob)
        result.binary_streams[name] = blob


def parse_msi(raw: bytes | bytearray | memoryview) -> MsiParseResult:
    """Parse one MSI / MS-CFB compound file. Never raises on malformed input: problems land in
    ``errors`` (fatal container problems) or ``warnings`` (bounded per-structure anomalies)."""
    result = MsiParseResult()
    if memoryview(raw).nbytes > MAX_MSI_BYTES:
        result.errors.append("msi_too_large")
        return result
    buf = raw if isinstance(raw, bytes) else bytes(raw)
    cfb = _Cfb(buf, result.warnings)
    try:
        err = cfb.open()
    except _STAGE_ERRORS as exc:
        logger.debug("CFB open failed (%s)", type(exc).__name__)
        err = f"cfb_exception:{type(exc).__name__}"
    if err is None and not cfb.entries:
        err = "cfb_no_directory_entries"
    if err is not None:
        result.errors.append(err)
        result.truncated = result.truncated or cfb.truncated
        result.warnings = list(dict.fromkeys(result.warnings))
        return result
    result.cfb_version = cfb.version
    ctx = _Msi(result, cfb)
    stages: list[tuple[str, Callable[[_Msi], None]]] = [
        ("tables", _parse_tables),
        ("summary", _parse_summary_stage),
        ("signature", _parse_signature),
        ("cabinets", _parse_cabinets),
        ("binary", _parse_binary_streams),
    ]
    for stage, run in stages:
        try:
            run(ctx)
        except _STAGE_ERRORS as exc:
            logger.debug("MSI %s stage failed (%s)", stage, type(exc).__name__)
            ctx.warn(f"msi_stage_failed:{stage}:{type(exc).__name__}")
    result.truncated = result.truncated or cfb.truncated
    result.warnings = list(dict.fromkeys(result.warnings))
    result.ok = not result.errors
    return result


# --- shortcuts ----------------------------------------------------------------------------------


def _astr(block: bytes, off: int) -> str:
    if off <= 0 or off >= len(block):
        return ""
    end = block.find(b"\x00", off)
    return _clean(block[off:end if end >= 0 else len(block)].decode("cp1252", "replace"))


def _wstr(block: bytes, off: int) -> str:
    if off <= 0 or off >= len(block):
        return ""
    span = block[off:off + (len(block) - off) // 2 * 2]
    return _clean(span.decode("utf-16-le", "replace").split("\x00", 1)[0])


def _cnrl_net_name(info: bytes, off: int) -> str:
    if off + 20 > len(info):
        return ""
    size, _flags, net_off, _dev_off, _provider = struct.unpack_from("<5I", info, off)
    block = info[off:off + size] if 20 <= size <= len(info) - off else info[off:]
    if net_off > 0x14 and len(block) >= 28:
        net_u = struct.unpack_from("<I", block, 20)[0]
        if net_u:
            return _wstr(block, net_u)
    return _astr(block, net_off)


def _parse_lnk_into(buf: bytes, result: LnkParseResult) -> None:
    n = len(buf)
    if n < 76:
        result.errors.append("lnk_too_small")
        return
    if struct.unpack_from("<I", buf, 0)[0] != 0x4C:
        result.errors.append("lnk_bad_header_size")
        return
    if buf[4:20] != _LNK_CLSID:
        result.errors.append("lnk_bad_clsid")
        return
    flags = struct.unpack_from("<I", buf, 20)[0]
    pos = 76
    if flags & 0x01:
        if pos + 2 > n or pos + 2 + struct.unpack_from("<H", buf, pos)[0] > n:
            result.errors.append("lnk_idlist_truncated")
            return
        pos += 2 + struct.unpack_from("<H", buf, pos)[0]
    if flags & 0x02:
        if pos + 28 > n:
            result.errors.append("lnk_linkinfo_truncated")
            return
        info_size, hdr_size, info_flags, _vol, local_off, cnrl_off, suffix_off = \
            struct.unpack_from("<7I", buf, pos)
        if info_size < 28 or pos + info_size > n:
            result.errors.append("lnk_linkinfo_truncated")
            return
        info = buf[pos:pos + info_size]
        local_u = suffix_u = 0
        if hdr_size >= 0x24 and info_size >= 0x24:
            local_u, suffix_u = struct.unpack_from("<II", info, 28)
        local = ""
        if info_flags & 0x01:
            local = _wstr(info, local_u) if local_u else _astr(info, local_off)
        suffix = _wstr(info, suffix_u) if suffix_u else _astr(info, suffix_off)
        if cnrl_off and info_flags & 0x02:
            result.network_share = _cnrl_net_name(info, cnrl_off)
        if local:
            if suffix and not local.endswith("\\") and not suffix.startswith("\\"):
                result.target_path = local + "\\" + suffix
            else:
                result.target_path = local + suffix
        elif result.network_share and suffix:
            result.target_path = result.network_share.rstrip("\\") + "\\" + suffix
        else:
            result.target_path = result.network_share or suffix
        pos += info_size
    unicode = bool(flags & 0x80)
    for bit, attr in _LNK_STRINGS:
        if not flags & bit:
            continue
        if pos + 2 > n:
            result.warnings.append(f"lnk_string_truncated:{attr}")
            break
        count = struct.unpack_from("<H", buf, pos)[0]
        pos += 2
        nbytes = count * 2 if unicode else count
        if pos + nbytes > n:
            result.warnings.append(f"lnk_string_truncated:{attr}")
            break
        text = buf[pos:pos + nbytes].decode("utf-16-le" if unicode else "cp1252", "replace")
        pos += nbytes
        setattr(result, attr, _clean(text))


def parse_lnk(data: bytes | bytearray | memoryview) -> LnkParseResult:
    """Parse one MS-SHLLINK ``.lnk`` file. Never raises on malformed input."""
    result = LnkParseResult()
    if memoryview(data).nbytes > MAX_LNK_BYTES:
        result.errors.append("lnk_too_large")
        return result
    try:
        _parse_lnk_into(data if isinstance(data, bytes) else bytes(data), result)
    except _STAGE_ERRORS as exc:
        logger.debug("LNK parse failed (%s)", type(exc).__name__)
        result.errors.append(f"lnk_exception:{type(exc).__name__}")
    result.ok = not result.errors
    return result


def _decode_url_text(buf: bytes) -> str:
    if buf.startswith(b"\xef\xbb\xbf"):
        return buf[3:].decode("utf-8", "replace")
    if buf.startswith(b"\xff\xfe"):
        return buf[2:].decode("utf-16-le", "replace")
    if buf.startswith(b"\xfe\xff"):
        return buf[2:].decode("utf-16-be", "replace")
    try:
        return buf.decode("utf-8")
    except UnicodeDecodeError as exc:
        logger.debug("URL shortcut is not UTF-8 (%s); trying gb18030/cp1252", exc.reason)
    try:
        return buf.decode("gb18030")
    except UnicodeDecodeError as exc:
        logger.debug("URL shortcut is not GB18030 (%s); using cp1252", exc.reason)
        return buf.decode("cp1252", "replace")


def parse_url_shortcut(data: bytes | bytearray | memoryview) -> dict[str, str]:
    """Read ``[InternetShortcut]`` keys from a ``.url`` file verbatim. Never raises."""
    buf = bytes(memoryview(data)[:MAX_URL_BYTES])
    out: dict[str, str] = {}
    in_section = False
    for line in _clean(_decode_url_text(buf)).splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_section = stripped[1:-1].strip().casefold() == "internetshortcut"
            continue
        if not in_section or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        canonical = _URL_KEYS.get(key.strip().casefold())
        if canonical is not None and canonical not in out:
            out[canonical] = value.strip()
    return out

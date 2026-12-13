"""Bounded two-pass streaming binary AXML parser (pure stdlib + optional lxml tree).

Designed to parse bloated or adversarially padded Android binary ``AndroidManifest.xml``
streams (up to 256 MiB uncompressed) in O(referenced strings + XML nodes) RAM (~< 2 MiB)
without ever materializing the full uncompressed manifest or an O(string_count) offset
table in memory.

Handles all known AXML bloat/obfuscation patterns:
1. Huge string-data padding inside ``0x0001`` + decoy ``0x0200`` chunks + premature
   ``0x0101`` (END_NAMESPACE) before ``0x0102``.
2. Huge trailing non-chunk garbage appended after ``file_hdr_total_size``.
3. Large unknown decoy chunks (``0x0000``, ``0x0104``, ``0x0200``, ``0x5328``,
   ``0x7fxx``, etc.) placed before ``0x0001`` or interleaved between known chunks.
4. Huge string-offset tables (e.g. ``string_count = 16M``) with only a few hundred
   referenced strings: Pass 2 skips unreferenced offsets in streaming chunks.
"""

from __future__ import annotations

import logging
import re
import struct
import zipfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Protocol

logger = logging.getLogger(__name__)

# ---- Hard memory & structural budgets ------------------------------------

MAX_STREAM_MANIFEST_BYTES: int = 256 * 1024 * 1024
MAX_AXML_CHUNKS: int = 65_536
MAX_POOL_STRING_COUNT: int = 32_000_000
MAX_RES_MAP_IDS: int = 65_536
MAX_XML_NODES: int = 16_384
MAX_XML_DEPTH: int = 128
MAX_ATTRS_PER_ELEMENT: int = 256
MAX_TOTAL_ATTRS: int = 65_536
MAX_REFERENCED_STRINGS: int = 16_384
MAX_SINGLE_STRING_BYTES: int = 32_768
MAX_TOTAL_DECODED_STRING_BYTES: int = 2 * 1024 * 1024

_MAX_NS_STACK_DEPTH: int = 16_384
_IO_CHUNK_BYTES: int = 65_536
_SLIDING_WINDOW_BYTES: int = MAX_SINGLE_STRING_BYTES + 4096
_MAX_TREE_TEXT_BUDGET: int = 8 * 1024 * 1024
_MAX_NS_RETAINED_TEXT_BYTES: int = 4 * 1024 * 1024

# ---- AXML binary constants -----------------------------------------------

RES_XML_TYPE: int = 0x0003
RES_STRING_POOL_TYPE: int = 0x0001
RES_XML_START_NAMESPACE_TYPE: int = 0x0100
RES_XML_END_NAMESPACE_TYPE: int = 0x0101
RES_XML_START_ELEMENT_TYPE: int = 0x0102
RES_XML_END_ELEMENT_TYPE: int = 0x0103
RES_XML_CDATA_TYPE: int = 0x0104
RES_XML_RESOURCE_MAP_TYPE: int = 0x0180

RES_STRING_POOL_UTF8_FLAG: int = 0x0100
AXML_NO_INDEX: int = 0xFFFFFFFF

RES_TYPE_REFERENCE: int = 0x01
RES_TYPE_ATTRIBUTE: int = 0x02
RES_TYPE_STRING: int = 0x03
RES_TYPE_FLOAT: int = 0x04
RES_TYPE_DIMENSION: int = 0x05
RES_TYPE_FRACTION: int = 0x06
RES_TYPE_FIRST_INT: int = 0x10
RES_TYPE_INT_HEX: int = 0x11
RES_TYPE_INT_BOOLEAN: int = 0x12
RES_TYPE_FIRST_COLOR_INT: int = 0x1C
RES_TYPE_LAST_COLOR_INT: int = 0x1F
RES_TYPE_LAST_INT: int = 0x1F

_ANDROID_NS_URI: str = "http://schemas.android.com/apk/res/android"
_SPLIT_ID_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z")
_NCNAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]*$")
_INVALID_XML_NAME_CHARS_RE = re.compile(r"[^A-Za-z0-9._-]")
_INVALID_XML_TEXT_CHARS_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]"
)

_DIMENSION_UNITS: tuple[str, ...] = ("px", "dip", "sp", "pt", "in", "mm")
_FRACTION_UNITS: tuple[str, ...] = ("%", "%p")
_RADIX_MULTS: tuple[float, ...] = (
    1.0 / (1 << 8),
    1.0 / (1 << 15),
    1.0 / (1 << 23),
    1.0 / (1 << 31),
)

# Built-in fallback for core Android manifest system attribute resource IDs (0x0101xxxx).
# Callers (e.g. apk.py) may also supply a full resolver callback.
_BUILTIN_ANDROID_ATTR_IDS: dict[int, str] = {
    0x01010000: "theme",
    0x01010001: "label",
    0x01010002: "icon",
    0x01010003: "name",
    0x01010004: "manageSpaceActivity",
    0x01010005: "allowClearUserData",
    0x01010006: "permission",
    0x01010007: "readPermission",
    0x01010008: "writePermission",
    0x01010009: "protectionLevel",
    0x0101000A: "permissionGroup",
    0x0101000B: "sharedUserId",
    0x0101000C: "hasCode",
    0x0101000D: "persistent",
    0x0101000E: "enabled",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x01010011: "process",
    0x01010012: "taskAffinity",
    0x01010013: "multiprocess",
    0x01010014: "finishOnTaskLaunch",
    0x01010015: "clearTaskOnLaunch",
    0x01010016: "stateNotNeeded",
    0x01010017: "excludeFromRecents",
    0x01010018: "authorities",
    0x01010019: "syncable",
    0x0101001A: "initOrder",
    0x0101001B: "grantUriPermissions",
    0x0101001C: "priority",
    0x0101001D: "launchMode",
    0x0101001E: "screenOrientation",
    0x0101001F: "configChanges",
    0x01010020: "description",
    0x01010021: "targetPackage",
    0x01010024: "value",
    0x01010025: "resource",
    0x01010026: "mimeType",
    0x01010027: "scheme",
    0x01010028: "host",
    0x01010029: "port",
    0x0101002A: "path",
    0x0101002B: "pathPrefix",
    0x0101002C: "pathPattern",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
    0x01010271: "maxSdkVersion",
    0x01010280: "allowBackup",
    0x0101028E: "required",
    0x010102B7: "installLocation",
    0x0101035A: "largeHeap",
    0x01010398: "isolatedProcess",
    0x010103EE: "supportsRtl",
    0x010104EA: "extractNativeLibs",
    0x010104EC: "usesCleartextTraffic",
    0x01010527: "networkSecurityConfig",
    0x0101052C: "roundIcon",
    0x01010572: "compileSdkVersion",
    0x01010573: "compileSdkVersionCodename",
    0x0101057A: "appComponentFactory",
    0x01010585: "versionCodeMajor",
    0x01010599: "foregroundServiceType",
    0x01010603: "requestLegacyExternalStorage",
}


# ---- Exceptions ----------------------------------------------------------


class AxmlStreamError(ValueError):
    """Fail-closed binary AXML stream error with stable reason code."""

    def __init__(self, reason_code: str, message: str | None = None) -> None:
        super().__init__(message or reason_code)
        self.reason_code = reason_code


class ManifestSizeExceededError(AxmlStreamError):
    """Raised when uncompressed stream or AXML structural/string budgets are exceeded."""

    def __init__(self, message: str = "manifest_size_exceeded") -> None:
        super().__init__("manifest_size_exceeded", message)


class AmbiguousManifestError(AxmlStreamError):
    """Raised on duplicate package/split attributes, value disagreement, or multiple roots."""

    def __init__(self, message: str = "ambiguous_manifest_entries") -> None:
        super().__init__("ambiguous_manifest_entries", message)


# ---- Replayable byte stream protocol & adapters --------------------------


class ByteStream(Protocol):
    def read(self, n: int) -> bytes: ...
    def close(self) -> None: ...
    def verify_eof(self) -> None: ...


class BytesSliceStream:
    """In-memory replayable ByteStream backed by bytes/memoryview."""

    __slots__ = ("_mv", "_pos", "_end", "_max_bytes")

    def __init__(
        self,
        raw: bytes | bytearray | memoryview,
        *,
        max_bytes: int = MAX_STREAM_MANIFEST_BYTES,
    ) -> None:
        self._mv = memoryview(raw)
        self._pos = 0
        self._end = len(self._mv)
        self._max_bytes = max_bytes

    def read(self, n: int) -> bytes:
        if n <= 0 or self._pos >= self._end:
            return b""
        take = min(n, self._end - self._pos)
        if self._pos + take > self._max_bytes:
            raise ManifestSizeExceededError("AXML byte stream exceeds maximum size")
        out = self._mv[self._pos : self._pos + take].tobytes()
        self._pos += take
        return out

    def close(self) -> None:
        self._mv.release()

    def verify_eof(self) -> None:
        if self._end > self._max_bytes:
            raise ManifestSizeExceededError("AXML byte stream exceeds maximum size")


class ZipSliceStream:
    """Streaming ZIP entry reader over an already-captured raw payload slice.

    Supports STORED (0) and DEFLATED (8) with bounded 64 KiB inflate chunks,
    incremental CRC32, exact uncompressed size verification, and deflate EOF checks.
    """

    __slots__ = (
        "_comp",
        "_comp_fh",
        "_comp_base",
        "_comp_len",
        "_in_pos",
        "_method",
        "_max_bytes",
        "_expected_size",
        "_expected_crc32",
        "_verify_integrity",
        "_decomp",
        "_pending",
        "_out_buf",
        "_out_pos",
        "_eof_reached",
        "total_bytes",
        "crc32",
    )

    def __init__(
        self,
        comp_data: bytes | memoryview | None,
        compress_type: int,
        *,
        max_uncomp_bytes: int = MAX_STREAM_MANIFEST_BYTES,
        expected_uncomp_size: int | None = None,
        expected_crc32: int | None = None,
        verify_integrity: bool = False,
        comp_file: Any | None = None,
        comp_offset: int = 0,
        comp_length: int | None = None,
    ) -> None:
        if compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise AxmlStreamError("unsupported_manifest_compression")
        if comp_file is not None:
            if comp_length is None or comp_length < 0 or comp_offset < 0:
                raise AxmlStreamError("manifest_unreadable", "invalid file slice bounds")
            self._comp: memoryview | None = None
            self._comp_fh: Any = comp_file
            self._comp_base = comp_offset
            self._comp_len = comp_length
        else:
            if comp_data is None:
                raise AxmlStreamError("manifest_unreadable", "missing compressed payload")
            self._comp = memoryview(comp_data)
            self._comp_fh = None
            self._comp_base = 0
            self._comp_len = len(self._comp)
        self._in_pos = 0
        self._method = compress_type
        self._max_bytes = max_uncomp_bytes
        self._expected_size = expected_uncomp_size
        self._expected_crc32 = expected_crc32
        self._verify_integrity = verify_integrity
        self._decomp: Any = zlib.decompressobj(-15) if compress_type == zipfile.ZIP_DEFLATED else None
        self._pending = b""
        self._out_buf = b""
        self._out_pos = 0
        self._eof_reached = False
        self.total_bytes = 0
        self.crc32 = 0

    @classmethod
    def from_file_slice(
        cls,
        comp_file: Any,
        comp_offset: int,
        comp_length: int,
        compress_type: int,
        *,
        max_uncomp_bytes: int = MAX_STREAM_MANIFEST_BYTES,
        expected_uncomp_size: int | None = None,
        expected_crc32: int | None = None,
        verify_integrity: bool = False,
    ) -> ZipSliceStream:
        return cls(
            None,
            compress_type,
            max_uncomp_bytes=max_uncomp_bytes,
            expected_uncomp_size=expected_uncomp_size,
            expected_crc32=expected_crc32,
            verify_integrity=verify_integrity,
            comp_file=comp_file,
            comp_offset=comp_offset,
            comp_length=comp_length,
        )

    def _read_comp(self, take: int) -> bytes:
        if self._comp is not None:
            chunk = self._comp[self._in_pos : self._in_pos + take].tobytes()
            self._in_pos += len(chunk)
            return chunk
        self._comp_fh.seek(self._comp_base + self._in_pos)
        chunk = self._comp_fh.read(take)
        self._in_pos += len(chunk)
        return chunk

    def _produce_chunk(self) -> bytes:
        if self._eof_reached:
            return b""
        if self._method == zipfile.ZIP_STORED:
            if self._in_pos >= self._comp_len:
                self._eof_reached = True
                return b""
            take = min(_IO_CHUNK_BYTES, self._comp_len - self._in_pos)
            if self.total_bytes + take > self._max_bytes:
                raise ManifestSizeExceededError("STORED manifest exceeds size budget")
            chunk = self._read_comp(take)
            if not chunk:
                self._eof_reached = True
                return b""
            self.total_bytes += len(chunk)
            if self._verify_integrity:
                self.crc32 = zlib.crc32(chunk, self.crc32)
            return chunk

        assert self._decomp is not None
        while True:
            if not self._pending:
                if self._in_pos >= self._comp_len:
                    self._eof_reached = True
                    return b""
                take = min(_IO_CHUNK_BYTES, self._comp_len - self._in_pos)
                self._pending = self._read_comp(take)
                if not self._pending:
                    self._eof_reached = True
                    return b""
            room = self._max_bytes + 1 - self.total_bytes
            if room <= 0:
                raise ManifestSizeExceededError("DEFLATED manifest exceeds size budget")
            want = min(_IO_CHUNK_BYTES, room)
            try:
                decoded = self._decomp.decompress(self._pending, want)
            except zlib.error as exc:
                raise AxmlStreamError("manifest_unreadable", f"deflate error: {exc}") from None
            self._pending = self._decomp.unconsumed_tail
            if decoded:
                self.total_bytes += len(decoded)
                if self.total_bytes > self._max_bytes:
                    raise ManifestSizeExceededError("DEFLATED manifest exceeds size budget")
                if self._verify_integrity:
                    self.crc32 = zlib.crc32(decoded, self.crc32)
                if self._decomp.eof:
                    self._eof_reached = True
                return decoded
            if self._decomp.eof:
                self._eof_reached = True
                return b""

    def read(self, n: int) -> bytes:
        if n <= 0:
            return b""
        if self._out_pos < len(self._out_buf):
            avail = len(self._out_buf) - self._out_pos
            if avail >= n:
                res = self._out_buf[self._out_pos : self._out_pos + n]
                self._out_pos += n
                if self._out_pos >= len(self._out_buf):
                    self._out_buf = b""
                    self._out_pos = 0
                return res
            out = bytearray(self._out_buf[self._out_pos :])
            self._out_buf = b""
            self._out_pos = 0
            while len(out) < n:
                chunk = self._produce_chunk()
                if not chunk:
                    break
                need = n - len(out)
                if len(chunk) <= need:
                    out.extend(chunk)
                else:
                    out.extend(chunk[:need])
                    self._out_buf = chunk
                    self._out_pos = need
                    break
            return bytes(out)

        chunk = self._produce_chunk()
        if not chunk:
            return b""
        if len(chunk) <= n:
            if len(chunk) == n:
                return chunk
            out = bytearray(chunk)
            while len(out) < n:
                nxt = self._produce_chunk()
                if not nxt:
                    break
                need = n - len(out)
                if len(nxt) <= need:
                    out.extend(nxt)
                else:
                    out.extend(nxt[:need])
                    self._out_buf = nxt
                    self._out_pos = need
                    break
            return bytes(out)
        self._out_buf = chunk
        self._out_pos = n
        return chunk[:n]

    def verify_eof(self) -> None:
        if self._method == zipfile.ZIP_DEFLATED:
            assert self._decomp is not None
            # Always advance remaining compressed bytes within the output budget and
            # require DEFLATE EOF even when verify_integrity=False (which only relaxes
            # declared uncompressed size / CRC32 checks, never truncated DEFLATE).
            while not self._decomp.eof:
                chunk = self._produce_chunk()
                if not chunk:
                    break
            if not self._decomp.eof:
                raise AxmlStreamError("manifest_unreadable", "truncated deflate stream")
            if self._decomp.unconsumed_tail:
                raise ManifestSizeExceededError("unconsumed deflate output past limit")
            if self._verify_integrity and (
                self._decomp.unused_data or self._in_pos < self._comp_len
            ):
                raise AxmlStreamError("manifest_unreadable", "trailing bytes after deflate EOF")
        if self.total_bytes <= 0:
            raise AxmlStreamError("manifest_unreadable", "empty manifest stream")
        if not self._verify_integrity:
            return
        if self._expected_size is not None and self.total_bytes != self._expected_size:
            raise AxmlStreamError("manifest_unreadable", "uncompressed size mismatch")
        if (
            self._expected_crc32 is not None
            and (self.crc32 & 0xFFFFFFFF) != self._expected_crc32
        ):
            raise AxmlStreamError("manifest_unreadable", "crc32 mismatch")

    def close(self) -> None:
        self._out_buf = b""
        self._pending = b""
        if self._comp is not None:
            self._comp.release()
            self._comp = None


class ZipMemberStream:
    """Streaming ByteStream over ``zipfile.ZipFile.open(info, 'r')`` (no double-inflate)."""

    __slots__ = ("_fp", "_max_bytes", "total_bytes")

    def __init__(
        self,
        zf: zipfile.ZipFile,
        info: zipfile.ZipInfo,
        *,
        max_uncomp_bytes: int = MAX_STREAM_MANIFEST_BYTES,
    ) -> None:
        if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise AxmlStreamError("unsupported_manifest_compression")
        try:
            self._fp = zf.open(info, "r")
        except (zipfile.BadZipFile, zlib.error, OSError, KeyError, NotImplementedError, RuntimeError) as exc:
            raise AxmlStreamError("manifest_unreadable", f"zip open failed: {type(exc).__name__}") from None
        self._max_bytes = max_uncomp_bytes
        self.total_bytes = 0

    def read(self, n: int) -> bytes:
        if n <= 0:
            return b""
        room = self._max_bytes + 1 - self.total_bytes
        if room <= 0:
            raise ManifestSizeExceededError("ZIP member stream exceeds size budget")
        try:
            data = self._fp.read(min(n, room))
        except (zipfile.BadZipFile, zlib.error, EOFError, OSError, RuntimeError) as exc:
            raise AxmlStreamError("manifest_unreadable", f"zip read failed: {type(exc).__name__}") from None
        self.total_bytes += len(data)
        if self.total_bytes > self._max_bytes:
            raise ManifestSizeExceededError("ZIP member stream exceeds size budget")
        return data

    def verify_eof(self) -> None:
        if self.total_bytes <= 0:
            raise AxmlStreamError("manifest_unreadable", "empty manifest stream")
        decomp = getattr(self._fp, "_decompressor", None)
        if decomp is not None and getattr(decomp, "eof", True) is False:
            raise AxmlStreamError("manifest_unreadable", "truncated deflate stream")

    def close(self) -> None:
        try:
            self._fp.close()
        except OSError:
            logger.debug("Ignoring close error on ZipMemberStream")


class _StreamCursor:
    """Forward-only bounded cursor over a ``ByteStream``."""

    __slots__ = ("_stream", "pos", "_max_bytes")

    def __init__(self, stream: ByteStream, max_bytes: int = MAX_STREAM_MANIFEST_BYTES) -> None:
        self._stream = stream
        self.pos = 0
        self._max_bytes = max_bytes

    def read_exact(self, n: int) -> bytes:
        if n < 0:
            raise AxmlStreamError("manifest_unreadable", "negative read")
        if n == 0:
            return b""
        if self.pos + n > self._max_bytes:
            raise ManifestSizeExceededError("stream read exceeds size budget")
        first = self._stream.read(n)
        if len(first) == n:
            self.pos += n
            return first
        if not first:
            raise AxmlStreamError("manifest_unreadable", "unexpected EOF")
        buf = bytearray(first)
        while len(buf) < n:
            chunk = self._stream.read(min(_IO_CHUNK_BYTES, n - len(buf)))
            if not chunk:
                raise AxmlStreamError("manifest_unreadable", "unexpected EOF")
            buf.extend(chunk)
        self.pos += n
        return bytes(buf)

    def skip_exact(self, n: int) -> None:
        if n < 0:
            raise AxmlStreamError("manifest_unreadable", "negative skip")
        if n == 0:
            return
        if self.pos + n > self._max_bytes:
            raise ManifestSizeExceededError("stream skip exceeds size budget")
        remaining = n
        while remaining > 0:
            chunk = self._stream.read(min(_IO_CHUNK_BYTES, remaining))
            if not chunk:
                raise AxmlStreamError("manifest_unreadable", "unexpected EOF during skip")
            remaining -= len(chunk)
            self.pos += len(chunk)

    def drain_to_eof(self) -> int:
        while True:
            room = self._max_bytes + 1 - self.pos
            if room <= 0:
                raise ManifestSizeExceededError("trailing stream data exceeds size budget")
            chunk = self._stream.read(min(_IO_CHUNK_BYTES, room))
            if not chunk:
                break
            self.pos += len(chunk)
            if self.pos > self._max_bytes:
                raise ManifestSizeExceededError("trailing stream data exceeds size budget")
        self._stream.verify_eof()
        return self.pos


# ---- Internal Pass 1 data structures -------------------------------------


@dataclass(frozen=True, slots=True)
class PoolMeta:
    """Metadata of the first ``0x0001`` string pool chunk recorded in Pass 1."""

    offset: int
    header_size: int
    size: int
    string_count: int
    style_count: int
    is_utf8: bool
    strings_start: int
    string_data_end: int

    @property
    def string_data_len(self) -> int:
        return self.string_data_end - self.strings_start


@dataclass(frozen=True, slots=True)
class _RawAttr:
    ns_idx: int
    name_idx: int
    raw_idx: int
    val_type: int
    val_data: int


@dataclass(frozen=True, slots=True)
class _Pass1Result:
    pool: PoolMeta
    res_map_ids: tuple[int, ...]
    root_ns_idx: int
    root_name_idx: int
    root_attrs: tuple[_RawAttr, ...]
    referenced_indices: frozenset[int]
    decode_indices: frozenset[int]
    events: tuple[tuple[Any, ...], ...]
    total_stream_bytes: int


# ---- Pass 1: Chunk walk & reference collection ---------------------------


def _pass1_scan(
    stream_factory: Callable[[], ByteStream],
    *,
    expected_uncomp_size: int | None = None,
    max_stream_bytes: int = MAX_STREAM_MANIFEST_BYTES,
    strict_identity: bool = False,
    collect_events: bool = False,
) -> _Pass1Result:
    stream = stream_factory()
    try:
        cursor = _StreamCursor(stream, max_bytes=max_stream_bytes)
        hdr = cursor.read_exact(8)
        ftype, fhdr_size, ftotal_size = struct.unpack("<HHI", hdr)
        if ftype != RES_XML_TYPE or fhdr_size < 8 or ftotal_size < fhdr_size:
            raise AxmlStreamError("manifest_unreadable", "invalid AXML file header")
        if ftotal_size > max_stream_bytes:
            raise ManifestSizeExceededError("AXML file total size exceeds limit")
        if expected_uncomp_size is not None and ftotal_size > expected_uncomp_size:
            raise AxmlStreamError("manifest_unreadable", "AXML header size exceeds entry size")
        if fhdr_size > 8:
            cursor.skip_exact(fhdr_size - 8)

        pool: PoolMeta | None = None
        res_map_ids: tuple[int, ...] = ()
        referenced_indices: set[int] = set()
        decode_indices: set[int] = set()
        events: list[tuple[Any, ...]] = []
        ns_stack: list[tuple[int, int]] = []

        root_ns_idx = AXML_NO_INDEX
        root_name_idx = AXML_NO_INDEX
        root_attrs: tuple[_RawAttr, ...] = ()
        root_count = 0
        depth = 0
        node_count = 0
        total_attrs = 0
        chunk_count = 0

        def _ref(idx: int, *, optional: bool, for_decode: bool) -> None:
            if idx == AXML_NO_INDEX:
                if not optional:
                    raise AxmlStreamError("manifest_unreadable", "missing required string index")
                return
            if pool is None or idx >= pool.string_count:
                raise AxmlStreamError("manifest_unreadable", "string index out of bounds")
            if idx not in referenced_indices:
                if len(referenced_indices) >= MAX_REFERENCED_STRINGS:
                    raise ManifestSizeExceededError("referenced string budget exceeded")
                referenced_indices.add(idx)
            if for_decode:
                decode_indices.add(idx)

        while cursor.pos + 8 <= ftotal_size:
            chunk_count += 1
            if chunk_count > MAX_AXML_CHUNKS:
                raise ManifestSizeExceededError("AXML chunk count budget exceeded")
            chunk_start = cursor.pos
            ctype, chdr_size, csize = struct.unpack("<HHI", cursor.read_exact(8))
            if chdr_size < 8 or csize < chdr_size or chunk_start + csize > ftotal_size:
                raise AxmlStreamError("manifest_unreadable", "malformed AXML chunk header")

            if ctype == RES_STRING_POOL_TYPE:
                if pool is None:
                    if chdr_size < 28:
                        raise AxmlStreamError("manifest_unreadable", "string pool header too short")
                    (
                        string_count,
                        style_count,
                        flags,
                        strings_start,
                        styles_start,
                    ) = struct.unpack("<IIIII", cursor.read_exact(20))
                    if string_count > MAX_POOL_STRING_COUNT or style_count > MAX_POOL_STRING_COUNT:
                        raise ManifestSizeExceededError("string pool count budget exceeded")
                    table_end = chdr_size + 4 * string_count + 4 * style_count
                    if (
                        string_count == 0
                        or table_end > csize
                        or strings_start < chdr_size
                        or strings_start > csize
                    ):
                        raise AxmlStreamError("manifest_unreadable", "invalid string pool layout")
                    if styles_start != 0 and (styles_start < strings_start or styles_start > csize):
                        raise AxmlStreamError("manifest_unreadable", "invalid string pool styles_start")
                    string_data_end = (
                        styles_start if (style_count > 0 and styles_start != 0) else csize
                    )
                    pool = PoolMeta(
                        offset=chunk_start,
                        header_size=chdr_size,
                        size=csize,
                        string_count=string_count,
                        style_count=style_count,
                        is_utf8=bool(flags & RES_STRING_POOL_UTF8_FLAG),
                        strings_start=strings_start,
                        string_data_end=string_data_end,
                    )
                    cursor.skip_exact(csize - 28)
                else:
                    if strict_identity:
                        raise AmbiguousManifestError("duplicate string pool in binary AXML")
                    cursor.skip_exact(csize - 8)
            elif ctype == RES_XML_RESOURCE_MAP_TYPE:
                body_len = csize - chdr_size
                if body_len % 4 != 0:
                    raise AxmlStreamError("manifest_unreadable", "unaligned resource map chunk")
                id_count = body_len // 4
                if id_count > MAX_RES_MAP_IDS:
                    raise ManifestSizeExceededError("resource map ID budget exceeded")
                if chdr_size > 8:
                    cursor.skip_exact(chdr_size - 8)
                raw_ids = cursor.read_exact(body_len)
                if not res_map_ids and id_count > 0:
                    res_map_ids = struct.unpack(f"<{id_count}I", raw_ids)
            elif ctype in (RES_XML_START_NAMESPACE_TYPE, RES_XML_END_NAMESPACE_TYPE):
                if chdr_size < 16 or chdr_size + 8 > csize:
                    raise AxmlStreamError("manifest_unreadable", "invalid namespace chunk")
                cursor.skip_exact(chdr_size - 8)
                prefix_idx, uri_idx = struct.unpack("<II", cursor.read_exact(8))
                rem = csize - chdr_size - 8
                if rem > 0:
                    cursor.skip_exact(rem)
                if ctype == RES_XML_START_NAMESPACE_TYPE:
                    if pool is not None:
                        _ref(prefix_idx, optional=True, for_decode=collect_events)
                        _ref(uri_idx, optional=True, for_decode=collect_events)
                    if len(ns_stack) >= _MAX_NS_STACK_DEPTH:
                        raise ManifestSizeExceededError("namespace stack budget exceeded")
                    ns_stack.append((prefix_idx, uri_idx))
                    if collect_events:
                        events.append(("start_ns", prefix_idx, uri_idx))
                else:
                    # Tolerate premature/unmatched END_NAMESPACE (bloat pattern 1).
                    if ns_stack:
                        if pool is not None:
                            _ref(prefix_idx, optional=True, for_decode=False)
                            _ref(uri_idx, optional=True, for_decode=False)
                        if ns_stack[-1] == (prefix_idx, uri_idx):
                            ns_stack.pop()
                        else:
                            for idx_pos in range(len(ns_stack) - 1, -1, -1):
                                if ns_stack[idx_pos] == (prefix_idx, uri_idx):
                                    del ns_stack[idx_pos]
                                    break
                        if collect_events:
                            events.append(("end_ns", prefix_idx, uri_idx))
            elif ctype == RES_XML_START_ELEMENT_TYPE:
                if pool is None or chdr_size < 16 or chdr_size + 20 > csize:
                    raise AxmlStreamError("manifest_unreadable", "invalid START_ELEMENT chunk")
                node_count += 1
                if node_count > MAX_XML_NODES:
                    raise ManifestSizeExceededError("XML node budget exceeded")
                if depth == 0:
                    root_count += 1
                    if root_count > 1 and strict_identity:
                        raise AmbiguousManifestError("multiple root elements in binary AXML")
                depth += 1
                if depth > MAX_XML_DEPTH:
                    raise ManifestSizeExceededError("XML nesting depth budget exceeded")

                cursor.skip_exact(chdr_size - 8)
                (
                    elem_ns_idx,
                    elem_name_idx,
                    attr_start,
                    attr_size,
                    attr_count,
                    _id_idx,
                    _cls_idx,
                    _style_idx,
                ) = struct.unpack("<IIHHHHHH", cursor.read_exact(20))
                if attr_count > MAX_ATTRS_PER_ELEMENT:
                    raise ManifestSizeExceededError("element attribute budget exceeded")
                total_attrs += attr_count
                if total_attrs > MAX_TOTAL_ATTRS:
                    raise ManifestSizeExceededError("total XML attribute budget exceeded")
                if attr_count > 0 or strict_identity:
                    if attr_start < 20 or attr_size < 20:
                        raise AxmlStreamError("manifest_unreadable", "invalid attribute framing")
                    if chdr_size + attr_start + attr_count * attr_size > csize:
                        raise AxmlStreamError("manifest_unreadable", "attribute table overflows chunk")
                is_first_root = root_count == 1 and depth == 1
                decode_elem_name = collect_events or is_first_root
                _ref(elem_ns_idx, optional=True, for_decode=collect_events)
                _ref(elem_name_idx, optional=False, for_decode=decode_elem_name)

                if attr_count > 0 and attr_start > 20:
                    cursor.skip_exact(attr_start - 20)

                elem_attrs: list[_RawAttr] = []
                for _ in range(attr_count):
                    raw_attr_bytes = cursor.read_exact(20)
                    if attr_size > 20:
                        cursor.skip_exact(attr_size - 20)
                    a_ns, a_name, a_raw, _v_size, _v_res0, a_val_type, a_val_data = struct.unpack(
                        "<IIIHBBI", raw_attr_bytes
                    )
                    decode_attr_meta = collect_events or is_first_root
                    decode_attr_val = collect_events or (is_first_root and a_ns == AXML_NO_INDEX)
                    _ref(a_ns, optional=True, for_decode=decode_attr_meta)
                    _ref(a_name, optional=False, for_decode=decode_attr_meta)
                    _ref(a_raw, optional=True, for_decode=decode_attr_val)
                    if a_val_type == RES_TYPE_STRING:
                        _ref(a_val_data, optional=True, for_decode=decode_attr_val)
                    if is_first_root or collect_events:
                        elem_attrs.append(_RawAttr(a_ns, a_name, a_raw, a_val_type, a_val_data))

                consumed = cursor.pos - chunk_start
                if consumed < csize:
                    cursor.skip_exact(csize - consumed)

                if is_first_root:
                    root_ns_idx = elem_ns_idx
                    root_name_idx = elem_name_idx
                    root_attrs = tuple(elem_attrs)
                if collect_events and root_count == 1:
                    events.append(("start", elem_ns_idx, elem_name_idx, tuple(elem_attrs)))
            elif ctype == RES_XML_END_ELEMENT_TYPE:
                if pool is None or chdr_size < 16 or chdr_size + 8 > csize:
                    raise AxmlStreamError("manifest_unreadable", "invalid END_ELEMENT chunk")
                cursor.skip_exact(chdr_size - 8)
                elem_ns_idx, elem_name_idx = struct.unpack("<II", cursor.read_exact(8))
                rem = csize - chdr_size - 8
                if rem > 0:
                    cursor.skip_exact(rem)
                _ref(elem_ns_idx, optional=True, for_decode=False)
                _ref(elem_name_idx, optional=True, for_decode=False)
                if depth > 0:
                    if collect_events and root_count == 1:
                        events.append(("end", elem_ns_idx, elem_name_idx))
                    depth -= 1
            else:
                # Unknown/decoy chunks (0x0000, 0x0104, 0x0200, 0x5328, 0x7fxx, etc.): skip cleanly.
                cursor.skip_exact(csize - 8)

        if cursor.pos < ftotal_size:
            cursor.skip_exact(ftotal_size - cursor.pos)

        # Drain trailing bytes past ftotal_size to EOF (bloat pattern 2) & verify CRC/size.
        total_stream_bytes = cursor.drain_to_eof()

        if pool is None or root_count == 0:
            raise AxmlStreamError("manifest_unreadable", "missing string pool or root element")

        return _Pass1Result(
            pool=pool,
            res_map_ids=res_map_ids,
            root_ns_idx=root_ns_idx,
            root_name_idx=root_name_idx,
            root_attrs=root_attrs,
            referenced_indices=frozenset(referenced_indices),
            decode_indices=frozenset(decode_indices),
            events=tuple(events),
            total_stream_bytes=total_stream_bytes,
        )
    finally:
        stream.close()


# ---- Pass 2: Selective offset skip + sliding-window string decode --------


def _pass2_decode_strings(
    stream_factory: Callable[[], ByteStream],
    pool: PoolMeta,
    indices_to_decode: frozenset[int],
    *,
    strict_text: bool,
    max_stream_bytes: int = MAX_STREAM_MANIFEST_BYTES,
    oversize_out: set[int] | None = None,
    decode_errors_out: dict[int, str] | None = None,
) -> dict[int, str]:
    if not indices_to_decode:
        return {}

    string_data_len = pool.string_data_len
    if string_data_len <= 0:
        raise AxmlStreamError("manifest_unreadable", "empty string pool data section")

    stream = stream_factory()
    try:
        cursor = _StreamCursor(stream, max_bytes=max_stream_bytes)
        # Advance to start of uint32 offset table.
        cursor.skip_exact(pool.offset + pool.header_size)

        sorted_indices = sorted(indices_to_decode)
        off_to_indices: dict[int, list[int]] = {}
        cur_idx = 0
        for idx in sorted_indices:
            gap = idx - cur_idx
            if gap > 0:
                cursor.skip_exact(gap * 4)
            (rel_off,) = struct.unpack("<I", cursor.read_exact(4))
            if rel_off >= string_data_len:
                raise AxmlStreamError("manifest_unreadable", "string offset out of bounds")
            off_to_indices.setdefault(rel_off, []).append(idx)
            cur_idx = idx + 1

        data_start = pool.offset + pool.strings_start
        if cursor.pos > data_start:
            # Rare packer trick: strings_start < header_size + 4 * max_referenced_idx.
            # Re-open the stream cleanly to advance from 0 to data_start.
            stream.close()
            stream = stream_factory()
            cursor = _StreamCursor(stream, max_bytes=max_stream_bytes)
            cursor.skip_exact(data_start)
        else:
            cursor.skip_exact(data_start - cursor.pos)

        # Single forward pass over [strings_start, string_data_end) with 36 KiB sliding lookback
        # window so overlapping string pool offsets resolve cleanly in O(1) RAM.
        buf = bytearray()
        buf_start = 0
        stream_rel = 0
        total_decoded_bytes = 0
        decoded_by_idx: dict[int, str] = {}

        def _ensure_rel(target_end: int) -> None:
            nonlocal stream_rel
            if target_end > string_data_len:
                raise AxmlStreamError("manifest_unreadable", "string extends past pool end")
            while stream_rel < target_end:
                avail = string_data_len - stream_rel
                need = target_end - stream_rel
                # Keep buffer within _SLIDING_WINDOW_BYTES while batching small reads.
                room = max(need, min(4096, _SLIDING_WINDOW_BYTES - len(buf)))
                take = min(avail, max(need, room))
                buf.extend(cursor.read_exact(take))
                stream_rel += take

        for rel_off in sorted(off_to_indices):
            if rel_off >= stream_rel:
                buf.clear()
                skip = rel_off - stream_rel
                if skip > 0:
                    cursor.skip_exact(skip)
                buf_start = rel_off
                stream_rel = rel_off
            else:
                drop = rel_off - buf_start
                if drop > 0:
                    del buf[:drop]
                    buf_start = rel_off

            if pool.is_utf8:
                _ensure_rel(rel_off + 1)
                p = 1
                if buf[0] & 0x80:
                    _ensure_rel(rel_off + 2)
                    p = 2
                _ensure_rel(rel_off + p + 1)
                b_len = buf[p]
                p += 1
                if b_len & 0x80:
                    _ensure_rel(rel_off + p + 1)
                    byte_len = ((b_len & 0x7F) << 8) | buf[p]
                    p += 1
                else:
                    byte_len = b_len
                if rel_off + p + byte_len > string_data_len:
                    raise AxmlStreamError("manifest_unreadable", "string extends past pool end")
                if byte_len > MAX_SINGLE_STRING_BYTES:
                    if oversize_out is not None:
                        oversize_out.update(off_to_indices[rel_off])
                        continue
                    raise ManifestSizeExceededError("single AXML string exceeds 32 KiB limit")
                total_decoded_bytes += byte_len
                if total_decoded_bytes > MAX_TOTAL_DECODED_STRING_BYTES:
                    raise ManifestSizeExceededError("total decoded AXML strings exceed 2 MiB limit")
                _ensure_rel(rel_off + p + byte_len)
                raw_bytes = bytes(buf[p : p + byte_len])
                if strict_text:
                    try:
                        text = raw_bytes.decode("utf-8", errors="strict")
                    except UnicodeDecodeError:
                        if decode_errors_out is not None:
                            for idx in off_to_indices[rel_off]:
                                decode_errors_out[idx] = "invalid UTF-8 pool string"
                            continue
                        raise AxmlStreamError("manifest_unreadable", "invalid UTF-8 pool string") from None
                    if "\x00" in text:
                        if decode_errors_out is not None:
                            for idx in off_to_indices[rel_off]:
                                decode_errors_out[idx] = "NUL byte in pool string"
                            continue
                        raise AxmlStreamError("manifest_unreadable", "NUL byte in pool string")
                else:
                    text = raw_bytes.decode("utf-8", errors="replace")
            else:
                _ensure_rel(rel_off + 2)
                char_len = struct.unpack_from("<H", buf, 0)[0]
                p = 2
                if char_len & 0x8000:
                    _ensure_rel(rel_off + 4)
                    char_len = ((char_len & 0x7FFF) << 16) | struct.unpack_from("<H", buf, 2)[0]
                    p = 4
                byte_len = char_len * 2
                if rel_off + p + byte_len > string_data_len:
                    raise AxmlStreamError("manifest_unreadable", "string extends past pool end")
                if byte_len > MAX_SINGLE_STRING_BYTES:
                    if oversize_out is not None:
                        oversize_out.update(off_to_indices[rel_off])
                        continue
                    raise ManifestSizeExceededError("single AXML string exceeds 32 KiB limit")
                total_decoded_bytes += byte_len
                if total_decoded_bytes > MAX_TOTAL_DECODED_STRING_BYTES:
                    raise ManifestSizeExceededError("total decoded AXML strings exceed 2 MiB limit")
                _ensure_rel(rel_off + p + byte_len)
                raw_bytes = bytes(buf[p : p + byte_len])
                if strict_text:
                    try:
                        text = raw_bytes.decode("utf-16-le", errors="strict")
                    except UnicodeDecodeError:
                        if decode_errors_out is not None:
                            for idx in off_to_indices[rel_off]:
                                decode_errors_out[idx] = "invalid UTF-16LE pool string"
                            continue
                        raise AxmlStreamError("manifest_unreadable", "invalid UTF-16LE pool string") from None
                    if "\x00" in text:
                        if decode_errors_out is not None:
                            for idx in off_to_indices[rel_off]:
                                decode_errors_out[idx] = "NUL byte in pool string"
                            continue
                        raise AxmlStreamError("manifest_unreadable", "NUL byte in pool string")
                else:
                    text = raw_bytes.decode("utf-16-le", errors="replace")

            for idx in off_to_indices[rel_off]:
                decoded_by_idx[idx] = text

        return decoded_by_idx
    finally:
        stream.close()


# ---- Public API 1: Strict manifest identity (apk_sig_verify.py) ----------


def parse_axml_manifest_identity(
    stream_factory: Callable[[], ByteStream],
    *,
    expected_uncomp_size: int | None = None,
    max_stream_bytes: int = MAX_STREAM_MANIFEST_BYTES,
) -> tuple[str, str | None]:
    """Extract strict ``(package_name, optional_split_name)`` from a binary AXML stream.

    Raises:
        ManifestSizeExceededError: stream or structural/string budget exceeded.
        AmbiguousManifestError: duplicate package/split, raw/typed mismatch, or multiple roots.
        AxmlStreamError: malformed AXML, invalid encoding, NUL byte, or CRC/size mismatch.
    """
    p1 = _pass1_scan(
        stream_factory,
        expected_uncomp_size=expected_uncomp_size,
        max_stream_bytes=max_stream_bytes,
        strict_identity=True,
        collect_events=False,
    )
    oversize_indices: set[int] = set()
    decode_errors: dict[int, str] = {}
    strings = _pass2_decode_strings(
        stream_factory,
        p1.pool,
        p1.decode_indices,
        strict_text=True,
        max_stream_bytes=max_stream_bytes,
        oversize_out=oversize_indices,
        decode_errors_out=decode_errors,
    )

    def _require_string(idx: int) -> str | None:
        if idx == AXML_NO_INDEX:
            return None
        if idx in oversize_indices:
            raise ManifestSizeExceededError("single AXML string exceeds 32 KiB limit")
        if idx in decode_errors:
            raise AxmlStreamError("manifest_unreadable", decode_errors[idx])
        return strings.get(idx)

    if p1.root_ns_idx != AXML_NO_INDEX or _require_string(p1.root_name_idx) != "manifest":
        raise AxmlStreamError("manifest_unreadable", "root element is not <manifest>")

    pkg_attr: _RawAttr | None = None
    split_attr: _RawAttr | None = None
    for attr in p1.root_attrs:
        if attr.name_idx in oversize_indices:
            continue
        if attr.ns_idx == AXML_NO_INDEX:
            a_name = _require_string(attr.name_idx)
            if a_name == "package":
                if pkg_attr is not None:
                    raise AmbiguousManifestError("duplicate package attribute")
                pkg_attr = attr
            elif a_name == "split":
                if split_attr is not None:
                    raise AmbiguousManifestError("duplicate split attribute")
                split_attr = attr
        else:
            a_name = strings.get(attr.name_idx)
            if a_name in ("package", "split"):
                if attr.ns_idx in oversize_indices or attr.ns_idx in decode_errors:
                    raise AmbiguousManifestError(f"invalid namespace URI on {a_name} attribute")
                ns_uri = strings.get(attr.ns_idx, "")
                if not _format_xml_ns_uri(ns_uri):
                    raise AmbiguousManifestError(
                        f"empty or invalid namespace URI on {a_name} attribute"
                    )

    if pkg_attr is None:
        raise AxmlStreamError("manifest_unreadable", "missing package attribute")

    raw_val = _require_string(pkg_attr.raw_idx)
    if pkg_attr.val_type != RES_TYPE_STRING or pkg_attr.val_data == AXML_NO_INDEX:
        raise AxmlStreamError("manifest_unreadable", "invalid typed package value")
    typed_val = _require_string(pkg_attr.val_data)
    if raw_val is not None and typed_val is not None and raw_val != typed_val:
        raise AmbiguousManifestError("package raw and typed values disagree")
    pkg = (typed_val or "").strip()
    if not pkg:
        raise AxmlStreamError("manifest_unreadable", "empty package attribute")

    split_name: str | None = None
    if split_attr is not None:
        s_raw = _require_string(split_attr.raw_idx)
        if split_attr.val_type != RES_TYPE_STRING or split_attr.val_data == AXML_NO_INDEX:
            raise AxmlStreamError("manifest_unreadable", "invalid typed split value")
        s_typed = _require_string(split_attr.val_data)
        if s_raw is not None and s_typed is not None and s_raw != s_typed:
            raise AmbiguousManifestError("split raw and typed values disagree")
        s_clean = (s_typed or "").strip()
        if not s_clean or _SPLIT_ID_RE.fullmatch(s_clean) is None:
            raise AxmlStreamError("manifest_unreadable", "invalid split identifier")
        split_name = s_clean

    return pkg, split_name


# ---- Public API 2: Sanitized lxml tree construction (apk.py) -------------


def _complex_to_float(xcomplex: int) -> float:
    mantissa = xcomplex & 0xFFFFFF00
    if mantissa & 0x80000000:
        mantissa -= 0x100000000
    radix = (xcomplex >> 4) & 0x03
    return float(mantissa) * _RADIX_MULTS[radix]


def _format_typed_value(
    val_type: int,
    val_data: int,
    raw_str: str | None,
    strings: dict[int, str],
) -> str:
    if val_type == RES_TYPE_STRING:
        if val_data != AXML_NO_INDEX and val_data in strings:
            return strings[val_data]
        return raw_str or ""
    if val_type == RES_TYPE_ATTRIBUTE:
        pkg = "android:" if (val_data >> 24) == 1 else ""
        return f"?{pkg}{val_data:08X}"
    if val_type == RES_TYPE_REFERENCE:
        pkg = "android:" if (val_data >> 24) == 1 else ""
        return f"@{pkg}{val_data:08X}"
    if val_type == RES_TYPE_FLOAT:
        return "%f" % struct.unpack("<f", struct.pack("<I", val_data))[0]
    if val_type == RES_TYPE_INT_HEX:
        return f"0x{val_data:08X}"
    if val_type == RES_TYPE_INT_BOOLEAN:
        return "false" if val_data == 0 else "true"
    if val_type == RES_TYPE_DIMENSION:
        unit = _DIMENSION_UNITS[val_data & 0x0F] if (val_data & 0x0F) < len(_DIMENSION_UNITS) else ""
        return f"{_complex_to_float(val_data):f}{unit}"
    if val_type == RES_TYPE_FRACTION:
        unit = _FRACTION_UNITS[val_data & 0x0F] if (val_data & 0x0F) < len(_FRACTION_UNITS) else ""
        return f"{_complex_to_float(val_data) * 100:f}{unit}"
    if RES_TYPE_FIRST_COLOR_INT <= val_type <= RES_TYPE_LAST_COLOR_INT:
        return f"#{val_data:08X}"
    if RES_TYPE_FIRST_INT <= val_type <= RES_TYPE_LAST_INT:
        signed = (val_data & 0x7FFFFFFF) - 0x80000000 if val_data > 0x7FFFFFFF else val_data
        return str(signed)
    if raw_str is not None:
        return raw_str
    return f"<0x{val_data:X}, type 0x{val_type:02X}>"


@lru_cache(maxsize=512)
def _uri_lxml_ok(uri: str) -> bool:
    if not uri:
        return True
    try:
        import lxml.etree as etree  # type: ignore[reportMissingModuleSource]

        etree.Element("_p", nsmap={"_p": uri})  # type: ignore[reportUnknownMemberType]
    except ValueError:
        return False
    except Exception:  # noqa: BLE001
        logger.debug("lxml namespace URI check failed; retaining conservatively", exc_info=True)
        return True
    return True


def _format_xml_ns_uri(uri: str) -> str:
    cleaned = uri.strip()
    if cleaned and _uri_lxml_ok(cleaned):
        return f"{{{cleaned}}}"
    return ""


def _default_sanitize_nsmap(raw: dict[str | None, str]) -> dict[str | None, str]:
    out: dict[str | None, str] = {}
    for prefix, uri in raw.items():
        if uri is not None and not _uri_lxml_ok(uri):
            continue
        key: str | None
        if prefix is None or prefix == "":
            key = None
        elif _NCNAME_RE.match(prefix) is not None:
            key = prefix
        else:
            continue
        if key in out:
            continue
        out[key] = uri
    return out


def _clean_xml_name(name: str, fallback: str) -> str:
    cleaned = _INVALID_XML_TEXT_CHARS_RE.sub("", name).strip()
    if not cleaned:
        return fallback
    if not (cleaned[0].isalpha() or cleaned[0] == "_"):
        cleaned = f"_{cleaned}"
    cleaned = _INVALID_XML_NAME_CHARS_RE.sub("_", cleaned)
    return cleaned or fallback


def _clean_xml_value(value: str) -> str:
    return _INVALID_XML_TEXT_CHARS_RE.sub("", value)


def parse_axml_to_etree(
    stream_factory: Callable[[], ByteStream],
    *,
    expected_uncomp_size: int | None = None,
    max_stream_bytes: int = MAX_STREAM_MANIFEST_BYTES,
    attr_id_resolver: Callable[[int], str | None] | None = None,
    nsmap_sanitizer: Callable[[dict[str | None, str]], dict[str | None, str]] | None = None,
) -> Any:
    """Parse a binary AXML stream into a sanitized ``lxml.etree._Element`` root.

    Uses ``0x0180`` resource IDs for ``0x0101xxxx -> android:*`` attribute fallback
    and applies namespace/XML-name sanitization so poisoned or bloated manifests
    produce a valid lxml tree for downstream ``APK`` inspection.
    """
    import lxml.etree as etree  # type: ignore[reportMissingModuleSource]

    p1 = _pass1_scan(
        stream_factory,
        expected_uncomp_size=expected_uncomp_size,
        max_stream_bytes=max_stream_bytes,
        strict_identity=False,
        collect_events=True,
    )
    strings = _pass2_decode_strings(
        stream_factory,
        p1.pool,
        p1.decode_indices,
        strict_text=False,
        max_stream_bytes=max_stream_bytes,
    )

    sanitize = nsmap_sanitizer or _default_sanitize_nsmap
    res_ids = p1.res_map_ids

    def _resolve_sys_attr(res_id: int) -> str | None:
        if attr_id_resolver is not None:
            found = attr_id_resolver(res_id)
            if isinstance(found, str) and found:
                return found.replace("_", ":") if "_" in found and not found.isidentifier() else found
        return _BUILTIN_ANDROID_ATTR_IDS.get(res_id)

    def _format_ns(uri: str) -> str:
        return _format_xml_ns_uri(uri)

    norm_ns_cache: dict[int, str] = {}

    def _norm_ns(idx: int) -> str:
        if idx == AXML_NO_INDEX:
            return ""
        cached = norm_ns_cache.get(idx)
        if cached is None:
            cached = strings.get(idx, "").strip()
            norm_ns_cache[idx] = cached
        return cached

    ns_stack: list[tuple[str, str]] = []
    ns_retained_bytes = 0
    elem_stack: list[Any] = []
    root: Any = None
    clean_root_nsmap: dict[str | None, str] = {}
    tree_text_bytes = 0
    uses_android_ns = any(0x01010000 <= rid <= 0x0101FFFF for rid in res_ids) or (
        _ANDROID_NS_URI in strings.values()
    )

    for event in p1.events:
        kind = event[0]
        if kind == "start_ns":
            pfx = strings.get(event[1], "") if event[1] != AXML_NO_INDEX else ""
            uri = _norm_ns(event[2])
            ns_retained_bytes += len(pfx) + len(uri)
            if ns_retained_bytes > _MAX_NS_RETAINED_TEXT_BYTES:
                raise ManifestSizeExceededError("retained XML namespace text budget exceeded")
            ns_stack.append((pfx, uri))
        elif kind == "end_ns":
            pfx = strings.get(event[1], "") if event[1] != AXML_NO_INDEX else ""
            uri = _norm_ns(event[2])
            for idx_pos in range(len(ns_stack) - 1, -1, -1):
                if ns_stack[idx_pos] == (pfx, uri):
                    del ns_stack[idx_pos]
                    break
        elif kind == "start":
            elem_ns_idx, elem_name_idx, attrs = event[1], event[2], event[3]
            raw_tag = strings.get(elem_name_idx, "")
            if not raw_tag:
                elem_stack.append(None)
                continue
            tag_ns_uri = _norm_ns(elem_ns_idx)
            if root is None:
                raw_nsmap: dict[str | None, str] = {}
                for pfx, uri in ns_stack:
                    if uri:
                        raw_nsmap[pfx or None] = uri
                if uses_android_ns and "android" not in raw_nsmap:
                    raw_nsmap["android"] = _ANDROID_NS_URI
                clean_root_nsmap = sanitize(raw_nsmap)
                for ns_pfx, ns_uri in clean_root_nsmap.items():
                    tree_text_bytes += len(ns_pfx or "") + len(ns_uri or "") + 10
                if tree_text_bytes > _MAX_TREE_TEXT_BUDGET:
                    raise ManifestSizeExceededError("materialized XML tree text budget exceeded")
            tag_prefix = _format_ns(tag_ns_uri)
            tag_local = _clean_xml_name(raw_tag, "unknown")
            tag = f"{tag_prefix}{tag_local}"
            # Charge opening + closing tag names and namespace expansion BEFORE allocation.
            tree_text_bytes += 2 * (len(tag_local) + len(tag_prefix)) + 5
            if tree_text_bytes > _MAX_TREE_TEXT_BUDGET:
                raise ManifestSizeExceededError("materialized XML tree text budget exceeded")
            elem = etree.Element(tag, nsmap=clean_root_nsmap if root is None else None)

            for attr in attrs:
                has_explicit_ns = attr.ns_idx != AXML_NO_INDEX
                a_ns_uri = _norm_ns(attr.ns_idx) if has_explicit_ns else ""
                if has_explicit_ns and not _format_ns(a_ns_uri):
                    # Drop attributes carrying an empty or invalid namespace URI instead of
                    # collapsing them into unnamespaced attributes that could shadow package/split.
                    continue
                a_name = strings.get(attr.name_idx, "")
                res_id = res_ids[attr.name_idx] if attr.name_idx < len(res_ids) else 0
                if not a_name:
                    if res_id:
                        resolved = _resolve_sys_attr(res_id)
                        if resolved:
                            a_name = resolved
                            if not has_explicit_ns and 0x01010000 <= res_id <= 0x0101FFFF:
                                a_ns_uri = _ANDROID_NS_URI
                        else:
                            a_name = f"UNKNOWN_SYSTEM_ATTRIBUTE_{res_id:08x}"
                            if not has_explicit_ns:
                                a_ns_uri = _ANDROID_NS_URI
                    else:
                        a_name = f"UNKNOWN_ATTR_{attr.name_idx}"

                if ":" in a_name and not a_ns_uri:
                    emb_pfx, emb_local = a_name.split(":", 1)
                    if emb_pfx == "android":
                        a_ns_uri = _ANDROID_NS_URI
                        a_name = emb_local
                    elif emb_pfx in clean_root_nsmap and clean_root_nsmap[emb_pfx]:
                        a_ns_uri = clean_root_nsmap[emb_pfx]
                        a_name = emb_local

                a_prefix = _format_ns(a_ns_uri)
                a_local = _clean_xml_name(a_name, f"attr_{attr.name_idx}")
                full_attr = f"{a_prefix}{a_local}"
                if (
                    root is None
                    and tag == "manifest"
                    and full_attr in ("package", "split")
                    and full_attr in elem.attrib
                ):
                    continue
                raw_str = strings.get(attr.raw_idx) if attr.raw_idx != AXML_NO_INDEX else None
                val = _clean_xml_value(_format_typed_value(attr.val_type, attr.val_data, raw_str, strings))
                tree_text_bytes += len(a_prefix) + len(a_local) + len(val) + 4
                if tree_text_bytes > _MAX_TREE_TEXT_BUDGET:
                    raise ManifestSizeExceededError("materialized XML tree text budget exceeded")
                elem.set(full_attr, val)

            if root is None:
                root = elem
            else:
                parent = next((p for p in reversed(elem_stack) if p is not None), None)
                if parent is not None:
                    parent.append(elem)
            elem_stack.append(elem)
        elif kind == "end":
            if elem_stack:
                elem_stack.pop()

    if root is None:
        raise AxmlStreamError("manifest_unreadable", "no root element built from AXML")
    return root


__all__ = [
    "AXML_NO_INDEX",
    "AmbiguousManifestError",
    "AxmlStreamError",
    "ByteStream",
    "BytesSliceStream",
    "MAX_ATTRS_PER_ELEMENT",
    "MAX_AXML_CHUNKS",
    "MAX_POOL_STRING_COUNT",
    "MAX_REFERENCED_STRINGS",
    "MAX_RES_MAP_IDS",
    "MAX_SINGLE_STRING_BYTES",
    "MAX_STREAM_MANIFEST_BYTES",
    "MAX_TOTAL_ATTRS",
    "MAX_TOTAL_DECODED_STRING_BYTES",
    "MAX_XML_DEPTH",
    "MAX_XML_NODES",
    "ManifestSizeExceededError",
    "PoolMeta",
    "ZipMemberStream",
    "ZipSliceStream",
    "parse_axml_manifest_identity",
    "parse_axml_to_etree",
]

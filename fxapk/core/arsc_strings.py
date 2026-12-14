"""Bounded pure-stdlib Android ``resources.arsc`` & ``res/values*/strings.xml`` string table.

Extracts compiled Android string resources (``R.string.*``) and plaintext/binary-AXML
``strings.xml`` entries under strict byte, chunk, entry, and decoded-string-pool budgets
so analyzers (``config_keys``, ``backend_credential``) can resolve ``@string/<name>``,
``@7FXXXXXX`` / ``@0x7fxxxxxx``, and decimal ``0x7f000000..0x7fffffff`` references and
scan compiled string values offline without invoking androguard.
"""

from __future__ import annotations

import logging
import re
import struct
import weakref
import xml.parsers.expat as expat
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from fxapk.core.axml_stream import AxmlStreamError, BytesSliceStream, parse_axml_to_etree
from fxapk.core.xmlutil import UnsafeXmlError, android_attr, safe_fromstring

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

logger = logging.getLogger(__name__)

# ---- Hard safety budgets -------------------------------------------------

MAX_ARSC_BYTES: int = 32 * 1024 * 1024  # 32 MiB cap matching _OTHER_ENTRY_LIMIT_BYTES
MAX_ARSC_CHUNKS: int = 65_536
MAX_POOL_STRING_COUNT: int = 2_000_000
MAX_SINGLE_STRING_BYTES: int = 32_768
MAX_TOTAL_DECODED_BYTES: int = 16 * 1024 * 1024
MAX_STRING_ENTRIES: int = 100_000
MAX_SCANNED_ENTRIES: int = 500_000
MAX_ALIAS_HOPS: int = 16
MAX_ALIAS_RESOLUTION_STEPS: int = 200_000
MAX_XML_MEMBER_PATH_CHARS: int = 4_096
MAX_XML_PATH_VALIDATION_CHARS: int = 4 * 1024 * 1024

MAX_XML_STRINGS_FILES: int = 64
MAX_XML_STRINGS_FILE_BYTES: int = 4 * 1024 * 1024
MAX_XML_STRINGS_TOTAL_BYTES: int = 16 * 1024 * 1024
MAX_XML_STRINGS_NODES: int = 100_000

# ---- Android binary resource table constants -----------------------------

RES_STRING_POOL_TYPE: int = 0x0001
RES_TABLE_TYPE: int = 0x0002
RES_XML_TYPE: int = 0x0003
RES_TABLE_PACKAGE_TYPE: int = 0x0200
RES_TABLE_TYPE_TYPE: int = 0x0201

RES_STRING_POOL_UTF8_FLAG: int = 0x0100

RES_TYPE_FLAG_SPARSE: int = 0x01
RES_TYPE_FLAG_OFFSET16: int = 0x02

RES_ENTRY_FLAG_COMPLEX: int = 0x0001
RES_ENTRY_FLAG_COMPACT: int = 0x0008

RES_TYPE_REFERENCE: int = 0x01
RES_TYPE_STRING: int = 0x03
RES_TYPE_INT_DEC: int = 0x10
RES_TYPE_INT_HEX: int = 0x11
RES_TYPE_INT_BOOLEAN: int = 0x12

_SUPPORTED_SCALAR_TYPES: frozenset[str] = frozenset({"integer", "bool", "xml"})

_NO_ENTRY_32: int = 0xFFFFFFFF
_NO_ENTRY_16: int = 0xFFFF
_MAX_DENSE_ENTRY_COUNT: int = 0x10000  # 16-bit Android resource entry ID space (0x0000..0xFFFF)

_APP_RES_ID_MIN: int = 0x7F000000
_APP_RES_ID_MAX: int = 0x7FFFFFFF

_VALUES_DIR_RE = re.compile(r"^values(?:-[a-z0-9]+(?:\+[a-z0-9]+)*)*$")
_AT_TYPED_REF_RE = re.compile(r"^@(?:\+)?(string|integer|bool|xml)/([^\s/]+)$")
_AT_HEX_ID_RE = re.compile(r"^@(?:0[xX])?([0-9a-fA-F]{8})$")
_DEC_ID_RE = re.compile(r"^[0-9]{10}$")
_XML_ASCII_WS = " \t\r\n"


def _is_safe_xml_member_path(path: str) -> bool:
    """Validate an Android ``R.xml.*`` APK member path syntactically (relative POSIX, no traversal)."""
    if not isinstance(path, str) or not path or len(path) > MAX_XML_MEMBER_PATH_CHARS or path != path.strip():
        return False
    if "\x00" in path or "\\" in path or ":" in path or path.startswith("/"):
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        return False
    segments = path.split("/")
    return not any(seg in ("", ".", "..") for seg in segments)


def _normalize_member_collision_key(path: str) -> str:
    """Canonicalize slash/leading-``./``/trailing-``/`` variants solely to detect ambiguous ZIP member aliases."""
    norm = path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.rstrip("/")


@dataclass(frozen=True, slots=True)
class ResourceStringTable:
    """Resolved string & scalar resources from ``resources.arsc`` and ``res/values*/strings.xml``."""

    by_id: dict[int, tuple[str, str]]
    by_name: dict[str, str]
    entries: tuple[tuple[int, str, str], ...]
    typed_by_id: dict[int, str] = field(default_factory=dict)
    typed_by_key: dict[tuple[str, str], str] = field(default_factory=dict)
    typed_type_by_id: dict[int, str] = field(default_factory=dict)
    unbound_xml_by_id: dict[int, str] = field(default_factory=dict)
    unbound_xml_by_key: dict[str, str] = field(default_factory=dict)
    unresolved_ref_by_id: dict[int, str] = field(default_factory=dict)
    unresolved_ref_type_by_id: dict[int, str] = field(default_factory=dict)
    unresolved_ref_by_key: dict[tuple[str, str], str] = field(default_factory=dict)
    null_ref_by_id: dict[int, str] = field(default_factory=dict)
    null_ref_by_key: frozenset[tuple[str, str]] = field(default_factory=frozenset)
    xml_member_bound: bool = False
    strings_truncated: bool = False
    typed_truncated: bool = False
    structure_truncated: bool = False
    dense_id_overflow: bool = False
    arsc_oversize_skipped: bool = False
    arsc_read_failed: bool = False

    def is_empty(self) -> bool:
        return (
            not self.by_id
            and not self.by_name
            and not self.entries
            and not self.typed_by_id
            and not self.typed_by_key
        )

    def resolve_reference_typed(
        self,
        raw_value: str,
        *,
        allow_bare_decimal_typed: bool = False,
    ) -> tuple[str, str] | None:
        """Resolve a resource reference to ``(resource_type, value)``.

        ``resource_type`` is one of ``"string"``, ``"integer"``, ``"bool"``, or ``"xml"``.
        Bare decimal strings (without a leading ``@``) only resolve against ``typed_by_id``
        when ``allow_bare_decimal_typed=True`` (e.g., ``android:resource`` attributes), so
        plain integer literals in ``android:value`` are never misinterpreted as typed IDs.
        """
        if not isinstance(raw_value, str):
            return None
        cleaned = raw_value.strip()
        if not cleaned:
            return None

        m_ref = _AT_TYPED_REF_RE.fullmatch(cleaned)
        if m_ref is not None:
            rtype, name = m_ref.group(1), m_ref.group(2)
            if rtype == "string":
                val = self.by_name.get(name)
                return ("string", val) if val is not None else None
            val = self.typed_by_key.get((rtype, name))
            return (rtype, val) if val is not None else None

        m_hex = _AT_HEX_ID_RE.fullmatch(cleaned)
        if m_hex is not None:
            rid = int(m_hex.group(1), 16)
            if _APP_RES_ID_MIN <= rid <= _APP_RES_ID_MAX:
                hit = self.by_id.get(rid)
                if hit is not None:
                    return ("string", hit[1])
                tval = self.typed_by_id.get(rid)
                if tval is not None:
                    return (self.typed_type_by_id.get(rid, "typed"), tval)
            return None

        if _DEC_ID_RE.fullmatch(cleaned):
            rid = int(cleaned)
            if _APP_RES_ID_MIN <= rid <= _APP_RES_ID_MAX:
                hit = self.by_id.get(rid)
                if hit is not None:
                    return ("string", hit[1])
                if allow_bare_decimal_typed:
                    tval = self.typed_by_id.get(rid)
                    if tval is not None:
                        return (self.typed_type_by_id.get(rid, "typed"), tval)
            return None

        return None

    def resolve_reference(
        self,
        raw_value: str,
        *,
        allow_bare_decimal_typed: bool = False,
    ) -> str | None:
        """Resolve ``@(string|integer|bool|xml)/<name>``, ``@7FXXXXXX``/``@0x7fxxxxxx``, or decimal app ID."""
        resolved = self.resolve_reference_typed(
            raw_value,
            allow_bare_decimal_typed=allow_bare_decimal_typed,
        )
        return resolved[1] if resolved is not None else None

    def unbound_xml_reason(
        self,
        raw_value: str,
        *,
        allow_bare_decimal_typed: bool = False,
    ) -> str | None:
        """Return the failure reason if ``raw_value`` targets an XML entry that failed APK member binding."""
        if not isinstance(raw_value, str):
            return None
        cleaned = raw_value.strip()
        if not cleaned:
            return None

        m_ref = _AT_TYPED_REF_RE.fullmatch(cleaned)
        if m_ref is not None:
            rtype, name = m_ref.group(1), m_ref.group(2)
            if rtype == "xml":
                return self.unbound_xml_by_key.get(name)
            return None

        m_hex = _AT_HEX_ID_RE.fullmatch(cleaned)
        if m_hex is not None:
            rid = int(m_hex.group(1), 16)
            if _APP_RES_ID_MIN <= rid <= _APP_RES_ID_MAX:
                return self.unbound_xml_by_id.get(rid)
            return None

        if allow_bare_decimal_typed and _DEC_ID_RE.fullmatch(cleaned):
            rid = int(cleaned)
            if _APP_RES_ID_MIN <= rid <= _APP_RES_ID_MAX:
                return self.unbound_xml_by_id.get(rid)
        return None

    def unresolved_ref_reason(
        self,
        raw_value: str,
        *,
        allow_bare_decimal_typed: bool = False,
    ) -> tuple[str, str] | None:
        """Return ``(resource_type, reason)`` if ``raw_value`` targets an alias that failed resolution."""
        if not isinstance(raw_value, str):
            return None
        cleaned = raw_value.strip()
        if not cleaned:
            return None

        m_ref = _AT_TYPED_REF_RE.fullmatch(cleaned)
        if m_ref is not None:
            rtype, name = m_ref.group(1), m_ref.group(2)
            reason = self.unresolved_ref_by_key.get((rtype, name))
            return (rtype, reason) if reason is not None else None

        m_hex = _AT_HEX_ID_RE.fullmatch(cleaned)
        if m_hex is not None:
            rid = int(m_hex.group(1), 16)
            if _APP_RES_ID_MIN <= rid <= _APP_RES_ID_MAX:
                reason = self.unresolved_ref_by_id.get(rid)
                if reason is not None:
                    return (self.unresolved_ref_type_by_id.get(rid, "typed"), reason)
            return None

        if _DEC_ID_RE.fullmatch(cleaned):
            rid = int(cleaned)
            if _APP_RES_ID_MIN <= rid <= _APP_RES_ID_MAX:
                reason = self.unresolved_ref_by_id.get(rid)
                if reason is not None:
                    rtype = self.unresolved_ref_type_by_id.get(rid, "typed")
                    if rtype == "string" or allow_bare_decimal_typed:
                        return (rtype, reason)
            return None

        return None

    def null_reference_type(
        self,
        raw_value: str,
        *,
        allow_bare_decimal_typed: bool = False,
    ) -> str | None:
        """Return ``resource_type`` if ``raw_value`` resolves to an explicit Android ``@null`` alias."""
        if not isinstance(raw_value, str):
            return None
        cleaned = raw_value.strip()
        if not cleaned:
            return None

        m_ref = _AT_TYPED_REF_RE.fullmatch(cleaned)
        if m_ref is not None:
            rtype, name = m_ref.group(1), m_ref.group(2)
            return rtype if (rtype, name) in self.null_ref_by_key else None

        m_hex = _AT_HEX_ID_RE.fullmatch(cleaned)
        if m_hex is not None:
            rid = int(m_hex.group(1), 16)
            if _APP_RES_ID_MIN <= rid <= _APP_RES_ID_MAX:
                return self.null_ref_by_id.get(rid)
            return None

        if _DEC_ID_RE.fullmatch(cleaned):
            rid = int(cleaned)
            if _APP_RES_ID_MIN <= rid <= _APP_RES_ID_MAX:
                rtype = self.null_ref_by_id.get(rid)
                if rtype is not None and (rtype == "string" or allow_bare_decimal_typed):
                    return rtype
            return None

        return None


EMPTY_RESOURCE_STRING_TABLE = ResourceStringTable(
    by_id={},
    by_name={},
    entries=(),
    typed_by_id={},
    typed_by_key={},
)


class _DecodeBudget:
    """Mutable shared byte budget across all string pools in one ARSC parse."""

    __slots__ = ("used", "limit", "exhausted")

    def __init__(self, limit: int = MAX_TOTAL_DECODED_BYTES) -> None:
        self.used = 0
        self.limit = limit
        self.exhausted = False

    def charge(self, n: int) -> bool:
        if n < 0 or self.used + n > self.limit:
            self.exhausted = True
            return False
        self.used += n
        return True


class _StringPoolView:
    """Lazy, bounds-checked, offset-cached view over a ``RES_STRING_POOL_TYPE`` chunk."""

    __slots__ = (
        "_mv",
        "_offsets_start",
        "_string_count",
        "_is_utf8",
        "_data_start",
        "_data_end",
        "_budget",
        "_cache",
    )

    def __init__(
        self,
        mv: memoryview,
        chunk_start: int,
        header_size: int,
        chunk_size: int,
        budget: _DecodeBudget,
    ) -> None:
        if header_size < 28 or chunk_size < header_size or chunk_start + chunk_size > len(mv):
            raise ValueError("invalid string pool chunk bounds")
        string_count, style_count, flags, strings_start, styles_start = struct.unpack_from(
            "<IIIII", mv, chunk_start + 8
        )
        if string_count > MAX_POOL_STRING_COUNT or style_count > MAX_POOL_STRING_COUNT:
            raise ValueError("string pool count exceeds budget")
        offsets_end = header_size + 4 * string_count + 4 * style_count
        if offsets_end > chunk_size or strings_start < header_size or strings_start > chunk_size:
            raise ValueError("invalid string pool layout")
        if styles_start != 0 and (styles_start < strings_start or styles_start > chunk_size):
            raise ValueError("invalid string pool styles_start")
        data_end_rel = styles_start if (style_count > 0 and styles_start != 0) else chunk_size

        self._mv = mv
        self._offsets_start = chunk_start + header_size
        self._string_count = string_count
        self._is_utf8 = bool(flags & RES_STRING_POOL_UTF8_FLAG)
        self._data_start = chunk_start + strings_start
        self._data_end = chunk_start + data_end_rel
        self._budget = budget
        self._cache: dict[int, str | None] = {}

    @property
    def string_count(self) -> int:
        return self._string_count

    def get(self, idx: int) -> str | None:
        if idx < 0 or idx >= self._string_count:
            return None
        (rel_off,) = struct.unpack_from("<I", self._mv, self._offsets_start + idx * 4)
        if rel_off in self._cache:
            return self._cache[rel_off]
        if self._budget.exhausted:
            return None
        pos = self._data_start + rel_off
        if pos >= self._data_end:
            self._cache[rel_off] = None
            return None
        decoded = self._decode_at(pos)
        self._cache[rel_off] = decoded
        return decoded

    def _decode_at(self, pos: int) -> str | None:
        mv = self._mv
        end = self._data_end
        if self._is_utf8:
            if pos >= end:
                return None
            # First length is UTF-16 char count (1 or 2 bytes); skip it.
            b0 = mv[pos]
            pos += 2 if (b0 & 0x80) else 1
            if pos >= end:
                return None
            # Second length is UTF-8 byte length (1 or 2 bytes).
            b1 = mv[pos]
            pos += 1
            if b1 & 0x80:
                if pos >= end:
                    return None
                byte_len = ((b1 & 0x7F) << 8) | mv[pos]
                pos += 1
            else:
                byte_len = b1
            if byte_len > MAX_SINGLE_STRING_BYTES or pos + byte_len > end:
                return None
            if not self._budget.charge(byte_len):
                return None
            return mv[pos : pos + byte_len].tobytes().decode("utf-8", errors="replace")

        if pos + 2 > end:
            return None
        (char_len,) = struct.unpack_from("<H", mv, pos)
        pos += 2
        if char_len & 0x8000:
            if pos + 2 > end:
                return None
            (lo,) = struct.unpack_from("<H", mv, pos)
            char_len = ((char_len & 0x7FFF) << 16) | lo
            pos += 2
        byte_len = char_len * 2
        if byte_len > MAX_SINGLE_STRING_BYTES or pos + byte_len > end:
            return None
        if not self._budget.charge(byte_len):
            return None
        return mv[pos : pos + byte_len].tobytes().decode("utf-16-le", errors="replace")


def _config_priority(mv: memoryview, chunk_start: int, header_size: int) -> tuple[int, int, int]:
    """Lower tuple = higher priority; pure default config ``(0, 0, 0)`` wins over locales."""
    cfg_start = chunk_start + 20
    cfg_avail = header_size - 20
    if cfg_avail < 4:
        return (0, 0, 0)
    (cfg_size,) = struct.unpack_from("<I", mv, cfg_start)
    body_len = max(0, min(cfg_size, cfg_avail) - 4)
    if body_len == 0:
        return (0, 0, 0)
    body = mv[cfg_start + 4 : cfg_start + 4 + body_len].tobytes()
    # ResTable_config body: [0:4] imsi, [4:8] locale (language+country),
    # [32:36] localeScript, [36:44] localeVariant.
    has_locale = int(
        any(body[4:8])
        or (len(body) >= 36 and any(body[32:36]))
        or (len(body) >= 44 and any(body[36:44]))
    )
    non_zero = sum(1 for b in body if b != 0)
    return (has_locale, int(non_zero > 0), non_zero)


def _format_typed_scalar(
    type_low: str,
    val_type: int,
    val_data: int,
    global_pool: _StringPoolView,
) -> str | None:
    """Format a scalar/xml ARSC value for ``integer``, ``bool``, or ``xml`` resources."""
    if type_low == "integer":
        if val_type == RES_TYPE_INT_DEC:
            signed = val_data - 0x100000000 if val_data & 0x80000000 else val_data
            return str(signed)
        if val_type == RES_TYPE_INT_HEX:
            return f"0x{val_data:x}"
        return None
    if type_low == "bool":
        if val_type == RES_TYPE_INT_BOOLEAN:
            return "true" if val_data != 0 else "false"
        return None
    if type_low == "xml":
        if val_type == RES_TYPE_STRING:
            return global_pool.get(val_data)
        return None
    return None


def _parse_type_chunk(
    mv: memoryview,
    chunk_start: int,
    header_size: int,
    chunk_size: int,
    pkg_id: int,
    type_id_offset: int,
    type_pool: _StringPoolView,
    key_pool: _StringPoolView,
    global_pool: _StringPoolView,
    best_by_id: dict[int, tuple[tuple[int, int, int], str, str]],
    alias_by_id: dict[int, tuple[tuple[int, int, int], str, int]],
    typed_best_by_id: dict[int, tuple[tuple[int, int, int], str, str, str]],
    typed_alias_by_id: dict[int, tuple[tuple[int, int, int], str, str, int]],
    scanned_entries: list[int],
    *,
    target_mode: str,
    truncated_flag: list[bool],
    dense_overflow_flag: list[bool],
    structure_truncated_flag: list[bool],
) -> None:
    if header_size < 20 or chunk_size < header_size:
        structure_truncated_flag[0] = True
        return
    type_id, flags, _reserved, entry_count, entries_start = struct.unpack_from(
        "<BBHII", mv, chunk_start + 8
    )
    if type_id == 0 or entry_count == 0:
        return
    if entries_start < header_size or entries_start > chunk_size:
        structure_truncated_flag[0] = True
        return

    # Resolve type name from package local typeStrings pool (1-based type_id -> type_id - 1).
    type_idx = type_id - 1
    type_name = type_pool.get(type_idx)
    if type_name is None:
        return
    type_low = type_name.lower()
    if target_mode == "string":
        if type_low != "string":
            return
    elif type_low not in _SUPPORTED_SCALAR_TYPES:
        return

    # Feature splits store a package-header typeIdOffset added to local type_id for full resource IDs.
    effective_type_id = type_id + type_id_offset
    if effective_type_id <= 0 or effective_type_id > 0xFF:
        truncated_flag[0] = True
        dense_overflow_flag[0] = True
        return

    priority = _config_priority(mv, chunk_start, header_size)
    offsets_start = chunk_start + header_size
    entries_base = chunk_start + entries_start
    chunk_end = chunk_start + chunk_size
    is_sparse = bool(flags & RES_TYPE_FLAG_SPARSE)
    is_offset16 = bool(flags & RES_TYPE_FLAG_OFFSET16) and not is_sparse
    if not is_sparse and entry_count > _MAX_DENSE_ENTRY_COUNT:
        # Dense (32-bit / OFFSET16) tables index entry IDs directly by slot number; >65536
        # exceeds the 16-bit entry ID width and would wrap onto low IDs (e.g. slot 65536 -> 0x0000).
        truncated_flag[0] = True
        dense_overflow_flag[0] = True
        return
    step = 2 if is_offset16 else 4
    if offsets_start + entry_count * step > chunk_end:
        structure_truncated_flag[0] = True
        return

    max_entries_for_chunk = min(MAX_STRING_ENTRIES, _MAX_DENSE_ENTRY_COUNT)
    if entry_count > max_entries_for_chunk:
        truncated_flag[0] = True
    capped_count = min(entry_count, max_entries_for_chunk)
    for i in range(capped_count):
        if global_pool._budget.exhausted or key_pool._budget.exhausted:
            truncated_flag[0] = True
            break
        if target_mode == "string":
            if len(best_by_id) + len(alias_by_id) >= MAX_STRING_ENTRIES:
                truncated_flag[0] = True
                break
        else:
            if len(typed_best_by_id) + len(typed_alias_by_id) >= MAX_STRING_ENTRIES:
                truncated_flag[0] = True
                break
        if scanned_entries[0] >= MAX_SCANNED_ENTRIES:
            truncated_flag[0] = True
            break
        scanned_entries[0] += 1

        if is_sparse:
            entry_idx, off_div4 = struct.unpack_from("<HH", mv, offsets_start + i * 4)
            entry_rel = off_div4 * 4
        elif is_offset16:
            (off_div4,) = struct.unpack_from("<H", mv, offsets_start + i * 2)
            if off_div4 == _NO_ENTRY_16:
                continue
            entry_idx = i
            entry_rel = off_div4 * 4
        else:
            (off32,) = struct.unpack_from("<I", mv, offsets_start + i * 4)
            if off32 == _NO_ENTRY_32:
                continue
            entry_idx = i
            entry_rel = off32

        entry_pos = entries_base + entry_rel
        if entry_pos + 8 > chunk_end:
            continue

        e_size_or_key, e_flags = struct.unpack_from("<HH", mv, entry_pos)
        if e_flags & RES_ENTRY_FLAG_COMPACT:
            # Android 14+ compact 8-byte entry: key_idx (H), flags+type (H), data (I).
            key_idx = e_size_or_key
            val_type = (e_flags >> 8) & 0xFF
            (val_data,) = struct.unpack_from("<I", mv, entry_pos + 4)
        else:
            if e_flags & RES_ENTRY_FLAG_COMPLEX:
                continue
            entry_size = e_size_or_key
            if entry_size < 8 or entry_pos + entry_size + 8 > chunk_end:
                continue
            (key_idx,) = struct.unpack_from("<I", mv, entry_pos + 4)
            _val_size, _res0, val_type, val_data = struct.unpack_from(
                "<HBBI", mv, entry_pos + entry_size
            )

        if entry_idx < 0 or entry_idx > 0xFFFF:
            truncated_flag[0] = True
            dense_overflow_flag[0] = True
            continue
        res_id = ((pkg_id & 0xFF) << 24) | (effective_type_id << 16) | entry_idx

        if target_mode == "string":
            if val_type not in (RES_TYPE_STRING, RES_TYPE_REFERENCE):
                continue

            existing = best_by_id.get(res_id)
            if existing is not None and priority >= existing[0]:
                continue

            key_name = key_pool.get(key_idx)
            if not key_name:
                if key_pool._budget.exhausted:
                    truncated_flag[0] = True
                    break
                continue

            string_entries = len(best_by_id) + len(alias_by_id)
            if val_type == RES_TYPE_STRING:
                if res_id not in best_by_id and string_entries >= MAX_STRING_ENTRIES:
                    truncated_flag[0] = True
                    break
                str_val = global_pool.get(val_data)
                if str_val is not None:
                    best_by_id[res_id] = (priority, key_name, str_val)
                elif global_pool._budget.exhausted:
                    truncated_flag[0] = True
                    break
            elif val_type == RES_TYPE_REFERENCE:
                prev_alias = alias_by_id.get(res_id)
                if prev_alias is None:
                    if string_entries >= MAX_STRING_ENTRIES:
                        truncated_flag[0] = True
                        break
                    alias_by_id[res_id] = (priority, key_name, val_data)
                elif priority < prev_alias[0]:
                    alias_by_id[res_id] = (priority, key_name, val_data)
            continue

        # Scalar / xml resource types ("integer", "bool", "xml") with independent budget
        if val_type == RES_TYPE_REFERENCE:
            pass
        elif type_low == "integer":
            if val_type not in (RES_TYPE_INT_DEC, RES_TYPE_INT_HEX):
                continue
        elif type_low == "bool":
            if val_type != RES_TYPE_INT_BOOLEAN:
                continue
        elif type_low == "xml":
            if val_type != RES_TYPE_STRING:
                continue

        existing_typed = typed_best_by_id.get(res_id)
        if existing_typed is not None and priority >= existing_typed[0]:
            continue

        key_name = key_pool.get(key_idx)
        if not key_name:
            if key_pool._budget.exhausted:
                truncated_flag[0] = True
                break
            continue

        typed_entries = len(typed_best_by_id) + len(typed_alias_by_id)
        if val_type == RES_TYPE_REFERENCE:
            prev_typed_alias = typed_alias_by_id.get(res_id)
            if prev_typed_alias is None:
                if typed_entries >= MAX_STRING_ENTRIES:
                    truncated_flag[0] = True
                    break
                typed_alias_by_id[res_id] = (priority, type_low, key_name, val_data)
            elif priority < prev_typed_alias[0]:
                typed_alias_by_id[res_id] = (priority, type_low, key_name, val_data)
        else:
            if res_id not in typed_best_by_id and typed_entries >= MAX_STRING_ENTRIES:
                truncated_flag[0] = True
                break
            formatted = _format_typed_scalar(type_low, val_type, val_data, global_pool)
            if formatted is not None:
                typed_best_by_id[res_id] = (priority, type_low, key_name, formatted)
            elif global_pool._budget.exhausted:
                truncated_flag[0] = True
                break


def _resolve_string_alias_graph(
    best_by_id: dict[int, tuple[tuple[int, int, int], str, str]],
    alias_by_id: dict[int, tuple[tuple[int, int, int], str, int]],
    strings_truncated_flag: list[bool],
) -> tuple[
    dict[int, tuple[tuple[int, int, int], str, str]],
    dict[int, tuple[tuple[int, int, int], str, str]],
    dict[int, tuple[tuple[int, int, int], str, str]],
]:
    """Resolve acyclic string aliases via O(V) memoized iterative traversal under hop & step caps.

    Returns ``(resolved_ref_by_id, direct_scan_by_id, unresolved_str_aliases)``:
    - ``resolved_ref_by_id`` backs reference lookups (``by_id`` / ``by_name``); a winning default
      alias that fails to resolve never falls back to a lower-priority locale value.
    - ``direct_scan_by_id`` preserves all pre-alias direct strings (including locale variants) so
      analyzer scanning via ``entries`` sees BOTH default alias values AND differing locale strings.
    - ``unresolved_str_aliases`` records ``res_id -> (prio, key_name, reason)`` for failed winning
      aliases (``cycle`` / ``missing`` / ``hop_cap`` / ``step_cap``).
    """
    resolved_ref_by_id: dict[int, tuple[tuple[int, int, int], str, str]] = dict(best_by_id)
    direct_scan_by_id: dict[int, tuple[tuple[int, int, int], str, str]] = dict(best_by_id)
    unresolved_str_aliases: dict[int, tuple[tuple[int, int, int], str, str]] = {}

    # memo[node] = (status, value, hops_to_direct)
    # status in {"ok", "cycle", "missing", "hop_cap", "step_cap"}
    memo: dict[int, tuple[str, str | None, int]] = {}
    steps = 0

    for res_id, alias in alias_by_id.items():
        direct = best_by_id.get(res_id)
        if direct is not None and direct[0] <= alias[0]:
            continue

        if res_id not in memo:
            path: list[int] = [res_id]
            path_index: dict[int, int] = {res_id: 0}
            while True:
                if steps >= MAX_ALIAS_RESOLUTION_STEPS:
                    strings_truncated_flag[0] = True
                    for node in path:
                        memo[node] = ("step_cap", None, 0)
                    break
                steps += 1
                cur = path[-1]
                nxt = alias_by_id[cur][2]
                if nxt == 0:
                    for node in path:
                        memo[node] = ("null_ref", None, 0)
                    break
                if not (_APP_RES_ID_MIN <= nxt <= _APP_RES_ID_MAX):
                    for node in path:
                        memo[node] = ("external_ref", None, 0)
                    break

                cached = memo.get(nxt)
                if cached is not None:
                    c_status, c_val, c_depth = cached
                    if c_status == "ok" and c_val is not None:
                        for dist, node in enumerate(reversed(path), start=1):
                            if c_depth + dist <= MAX_ALIAS_HOPS:
                                memo[node] = ("ok", c_val, c_depth + dist)
                            else:
                                memo[node] = ("hop_cap", None, 0)
                                strings_truncated_flag[0] = True
                    elif c_status in ("cycle", "external_ref", "null_ref"):
                        for node in path:
                            memo[node] = (c_status, None, 0)
                    else:
                        strings_truncated_flag[0] = True
                        for node in path:
                            memo[node] = (c_status, None, 0)
                    break

                if nxt in path_index:
                    for node in path:
                        memo[node] = ("cycle", None, 0)
                    break

                t_direct = best_by_id.get(nxt)
                t_alias = alias_by_id.get(nxt)
                if t_alias is not None and (t_direct is None or t_alias[0] < t_direct[0]):
                    path_index[nxt] = len(path)
                    path.append(nxt)
                    continue
                if t_direct is not None:
                    val = t_direct[2]
                    memo[nxt] = ("ok", val, 0)
                    for dist, node in enumerate(reversed(path), start=1):
                        if dist <= MAX_ALIAS_HOPS:
                            memo[node] = ("ok", val, dist)
                        else:
                            memo[node] = ("hop_cap", None, 0)
                            strings_truncated_flag[0] = True
                    break

                strings_truncated_flag[0] = True
                for node in path:
                    memo[node] = ("missing", None, 0)
                break

        status, resolved_val, _depth = memo[res_id]
        if status == "ok" and resolved_val is not None:
            if res_id not in resolved_ref_by_id and len(resolved_ref_by_id) >= MAX_STRING_ENTRIES:
                strings_truncated_flag[0] = True
                break
            resolved_ref_by_id[res_id] = (alias[0], alias[1], resolved_val)
        else:
            if direct is not None:
                resolved_ref_by_id.pop(res_id, None)
            unresolved_str_aliases[res_id] = (alias[0], alias[1], status)

    return resolved_ref_by_id, direct_scan_by_id, unresolved_str_aliases


def _resolve_typed_alias_graph(
    typed_best_by_id: dict[int, tuple[tuple[int, int, int], str, str, str]],
    typed_alias_by_id: dict[int, tuple[tuple[int, int, int], str, str, int]],
    resolved_strings_by_id: dict[int, tuple[tuple[int, int, int], str, str]],
    typed_truncated_flag: list[bool],
) -> tuple[
    dict[int, tuple[tuple[int, int, int], str, str, str]],
    dict[int, tuple[tuple[int, int, int], str, str, str]],
]:
    """Resolve acyclic typed scalar/xml aliases via O(V) memoized iterative traversal under hop & step caps."""
    resolved_typed_by_id: dict[int, tuple[tuple[int, int, int], str, str, str]] = dict(
        typed_best_by_id
    )
    unresolved_typed_aliases: dict[int, tuple[tuple[int, int, int], str, str, str]] = {}

    # memo[(type_low, node)] = (status, value, hops_to_direct)
    memo: dict[tuple[str, int], tuple[str, str | None, int]] = {}
    steps = 0

    for res_id, alias in typed_alias_by_id.items():
        prio, type_low, key_name, _target_id = alias
        direct = typed_best_by_id.get(res_id)
        if direct is not None and direct[0] <= prio:
            continue

        start_key = (type_low, res_id)
        if start_key not in memo:
            path: list[int] = [res_id]
            path_index: dict[int, int] = {res_id: 0}
            while True:
                if steps >= MAX_ALIAS_RESOLUTION_STEPS:
                    typed_truncated_flag[0] = True
                    for node in path:
                        memo[(type_low, node)] = ("step_cap", None, 0)
                    break
                steps += 1
                cur = path[-1]
                nxt = typed_alias_by_id[cur][3]
                if nxt == 0:
                    for node in path:
                        memo[(type_low, node)] = ("null_ref", None, 0)
                    break
                if not (_APP_RES_ID_MIN <= nxt <= _APP_RES_ID_MAX):
                    for node in path:
                        memo[(type_low, node)] = ("external_ref", None, 0)
                    break
                nxt_key = (type_low, nxt)

                cached = memo.get(nxt_key)
                if cached is not None:
                    c_status, c_val, c_depth = cached
                    if c_status == "ok" and c_val is not None:
                        for dist, node in enumerate(reversed(path), start=1):
                            if c_depth + dist <= MAX_ALIAS_HOPS:
                                memo[(type_low, node)] = ("ok", c_val, c_depth + dist)
                            else:
                                memo[(type_low, node)] = ("hop_cap", None, 0)
                                typed_truncated_flag[0] = True
                    elif c_status in ("cycle", "type_mismatch", "external_ref", "null_ref"):
                        for node in path:
                            memo[(type_low, node)] = (c_status, None, 0)
                    else:
                        typed_truncated_flag[0] = True
                        for node in path:
                            memo[(type_low, node)] = (c_status, None, 0)
                    break

                if nxt in path_index:
                    for node in path:
                        memo[(type_low, node)] = ("cycle", None, 0)
                    break

                t_direct = typed_best_by_id.get(nxt)
                t_alias = typed_alias_by_id.get(nxt)
                t_direct_m = t_direct if (t_direct is not None and t_direct[1] == type_low) else None
                t_alias_m = t_alias if (t_alias is not None and t_alias[1] == type_low) else None
                if t_alias_m is not None and (t_direct_m is None or t_alias_m[0] < t_direct_m[0]):
                    path_index[nxt] = len(path)
                    path.append(nxt)
                    continue
                if t_direct_m is not None:
                    val = t_direct_m[3]
                    memo[nxt_key] = ("ok", val, 0)
                    for dist, node in enumerate(reversed(path), start=1):
                        if dist <= MAX_ALIAS_HOPS:
                            memo[(type_low, node)] = ("ok", val, dist)
                        else:
                            memo[(type_low, node)] = ("hop_cap", None, 0)
                            typed_truncated_flag[0] = True
                    break
                if type_low == "xml" and t_direct is None and t_alias is None:
                    str_target = resolved_strings_by_id.get(nxt)
                    if str_target is not None:
                        val = str_target[2]
                        memo[nxt_key] = ("ok", val, 0)
                        for dist, node in enumerate(reversed(path), start=1):
                            if dist <= MAX_ALIAS_HOPS:
                                memo[(type_low, node)] = ("ok", val, dist)
                            else:
                                memo[(type_low, node)] = ("hop_cap", None, 0)
                                typed_truncated_flag[0] = True
                        break
                if t_direct is not None or t_alias is not None or nxt in resolved_strings_by_id:
                    for node in path:
                        memo[(type_low, node)] = ("type_mismatch", None, 0)
                    break

                typed_truncated_flag[0] = True
                for node in path:
                    memo[(type_low, node)] = ("missing", None, 0)
                break

        status, resolved_typed_val, _depth = memo[start_key]
        if status == "ok" and resolved_typed_val is not None:
            if (
                res_id not in resolved_typed_by_id
                and len(resolved_typed_by_id) >= MAX_STRING_ENTRIES
            ):
                typed_truncated_flag[0] = True
                break
            resolved_typed_by_id[res_id] = (prio, type_low, key_name, resolved_typed_val)
        else:
            if direct is not None:
                resolved_typed_by_id.pop(res_id, None)
            unresolved_typed_aliases[res_id] = (prio, type_low, key_name, status)

    return resolved_typed_by_id, unresolved_typed_aliases


def parse_arsc_strings(
    raw: bytes | bytearray | memoryview,
    *,
    apk_members: Iterable[str] | None = None,
    xml_binding_error: str | None = None,
) -> ResourceStringTable:
    """Parse Android binary ``resources.arsc`` into a bounded :class:`ResourceStringTable`."""
    mv = memoryview(raw)
    try:
        total_len = len(mv)
        if total_len < 12 or total_len > MAX_ARSC_BYTES:
            return EMPTY_RESOURCE_STRING_TABLE
        ftype, fhdr_size, ftotal_size = struct.unpack_from("<HHI", mv, 0)
        if ftype != RES_TABLE_TYPE or fhdr_size < 12 or ftotal_size < fhdr_size:
            return EMPTY_RESOURCE_STRING_TABLE
        limit = min(ftotal_size, total_len)

        global_pool_span: tuple[int, int, int] | None = None
        package_chunks: list[tuple[int, int, int]] = []
        strings_truncated_flag: list[bool] = [False]
        typed_truncated_flag: list[bool] = [False]
        dense_overflow_flag: list[bool] = [False]
        structure_truncated_flag: list[bool] = [ftotal_size > total_len]

        pos = fhdr_size
        chunks = 0
        while pos + 8 <= limit and chunks < MAX_ARSC_CHUNKS:
            chunks += 1
            ctype, chdr_size, csize = struct.unpack_from("<HHI", mv, pos)
            if chdr_size < 8 or csize < chdr_size or pos + csize > limit:
                structure_truncated_flag[0] = True
                break
            if ctype == RES_STRING_POOL_TYPE and global_pool_span is None:
                global_pool_span = (pos, chdr_size, csize)
            elif ctype == RES_TABLE_PACKAGE_TYPE and global_pool_span is not None:
                package_chunks.append((pos, chdr_size, csize))
            pos += csize
        if pos + 8 <= limit and chunks >= MAX_ARSC_CHUNKS:
            strings_truncated_flag[0] = True
            typed_truncated_flag[0] = True
        elif pos < limit:
            structure_truncated_flag[0] = True

        if global_pool_span is None:
            return EMPTY_RESOURCE_STRING_TABLE

        str_budget = _DecodeBudget(MAX_TOTAL_DECODED_BYTES)
        typed_budget = _DecodeBudget(MAX_TOTAL_DECODED_BYTES)
        try:
            str_global_pool = _StringPoolView(mv, *global_pool_span, str_budget)
            typed_global_pool = _StringPoolView(mv, *global_pool_span, typed_budget)
        except ValueError:
            logger.debug("[arsc_strings] 畸形全局字符串池，中止 ARSC 解析")
            return EMPTY_RESOURCE_STRING_TABLE

        best_by_id: dict[int, tuple[tuple[int, int, int], str, str]] = {}
        alias_by_id: dict[int, tuple[tuple[int, int, int], str, int]] = {}
        typed_best_by_id: dict[int, tuple[tuple[int, int, int], str, str, str]] = {}
        typed_alias_by_id: dict[int, tuple[tuple[int, int, int], str, str, int]] = {}
        str_scanned_entries: list[int] = [0]
        typed_scanned_entries: list[int] = [0]

        # Pass 1: parse all "string" chunks first with 100% baseline budget priority.
        for pkg_pos, pkg_hdr_size, pkg_csize in package_chunks:
            if (
                str_budget.exhausted
                or str_scanned_entries[0] >= MAX_SCANNED_ENTRIES
                or (len(best_by_id) + len(alias_by_id) >= MAX_STRING_ENTRIES)
            ):
                strings_truncated_flag[0] = True
                break
            _parse_package_chunk(
                mv,
                pkg_pos,
                pkg_hdr_size,
                pkg_csize,
                str_global_pool,
                str_budget,
                best_by_id,
                alias_by_id,
                typed_best_by_id,
                typed_alias_by_id,
                str_scanned_entries,
                target_mode="string",
                truncated_flag=strings_truncated_flag,
                dense_overflow_flag=dense_overflow_flag,
                structure_truncated_flag=structure_truncated_flag,
            )

        # Pass 2: parse typed scalar/xml chunks with completely independent budgets.
        for pkg_pos, pkg_hdr_size, pkg_csize in package_chunks:
            if (
                typed_budget.exhausted
                or typed_scanned_entries[0] >= MAX_SCANNED_ENTRIES
                or (len(typed_best_by_id) + len(typed_alias_by_id) >= MAX_STRING_ENTRIES)
            ):
                typed_truncated_flag[0] = True
                break
            _parse_package_chunk(
                mv,
                pkg_pos,
                pkg_hdr_size,
                pkg_csize,
                typed_global_pool,
                typed_budget,
                best_by_id,
                alias_by_id,
                typed_best_by_id,
                typed_alias_by_id,
                typed_scanned_entries,
                target_mode="typed",
                truncated_flag=typed_truncated_flag,
                dense_overflow_flag=dense_overflow_flag,
                structure_truncated_flag=structure_truncated_flag,
            )

        best_by_id, direct_scan_by_id, unresolved_str_aliases = _resolve_string_alias_graph(
            best_by_id, alias_by_id, strings_truncated_flag
        )
        typed_best_by_id, unresolved_typed_aliases = _resolve_typed_alias_graph(
            typed_best_by_id, typed_alias_by_id, best_by_id, typed_truncated_flag
        )

        xml_member_bound = apk_members is not None or xml_binding_error is not None
        has_xml_entries = any(item[1] == "xml" for item in typed_best_by_id.values())
        exact_member_counts: dict[str, int] = {}
        norm_member_counts: dict[str, int] = {}
        if has_xml_entries and xml_binding_error is None and apk_members is not None:
            for member in apk_members:
                if not isinstance(member, str):
                    continue
                exact_member_counts[member] = exact_member_counts.get(member, 0) + 1
                nkey = _normalize_member_collision_key(member)
                norm_member_counts[nkey] = norm_member_counts.get(nkey, 0) + 1

        by_id: dict[int, tuple[str, str]] = {}
        by_name: dict[str, str] = {}
        by_name_prio: dict[str, tuple[int, int, int]] = {}
        unresolved_ref_by_id: dict[int, str] = {}
        unresolved_ref_type_by_id: dict[int, str] = {}
        unresolved_ref_by_key: dict[tuple[str, str], str] = {}
        null_ref_by_id: dict[int, str] = {}
        null_ref_keys: set[tuple[str, str]] = set()

        # Separate reference index (by_id/by_name) from scanner entries:
        # entries keeps BOTH the winning resolved alias value AND any differing direct (e.g. locale) string.
        entries_seen: set[tuple[int, str, str]] = set()
        entries_list: list[tuple[int, str, str]] = []
        all_string_ids = sorted(set(best_by_id) | set(direct_scan_by_id))
        for res_id in all_string_ids:
            resolved_entry = best_by_id.get(res_id)
            if resolved_entry is not None:
                prio, key_name, val = resolved_entry
                by_id[res_id] = (key_name, val)
                tup = (res_id, key_name, val)
                if tup not in entries_seen:
                    entries_seen.add(tup)
                    entries_list.append(tup)
                prev_prio = by_name_prio.get(key_name)
                if prev_prio is None or prio < prev_prio:
                    by_name[key_name] = val
                    by_name_prio[key_name] = prio
            direct_entry = direct_scan_by_id.get(res_id)
            if direct_entry is not None:
                _dprio, d_key, d_val = direct_entry
                dtup = (res_id, d_key, d_val)
                if dtup not in entries_seen:
                    entries_seen.add(dtup)
                    entries_list.append(dtup)

        for res_id in sorted(unresolved_str_aliases):
            prio, key_name, reason = unresolved_str_aliases[res_id]
            prev_prio = by_name_prio.get(key_name)
            if reason == "null_ref":
                null_ref_by_id[res_id] = "string"
                if prev_prio is None or prio < prev_prio:
                    by_name.pop(key_name, None)
                    unresolved_ref_by_key.pop(("string", key_name), None)
                    null_ref_keys.add(("string", key_name))
                    by_name_prio[key_name] = prio
                continue
            unresolved_ref_by_id[res_id] = reason
            unresolved_ref_type_by_id[res_id] = "string"
            if prev_prio is None or prio < prev_prio:
                by_name.pop(key_name, None)
                null_ref_keys.discard(("string", key_name))
                unresolved_ref_by_key[("string", key_name)] = reason
                by_name_prio[key_name] = prio

        typed_by_id: dict[int, str] = {}
        typed_by_key: dict[tuple[str, str], str] = {}
        typed_type_by_id: dict[int, str] = {}
        typed_key_prio: dict[tuple[str, str], tuple[int, int, int]] = {}
        unbound_xml_by_id: dict[int, str] = {}
        unbound_xml_by_key: dict[str, str] = {}
        xml_bind_cache: dict[str, str | None] = {}
        xml_validation_chars = 0
        for res_id in sorted(typed_best_by_id):
            prio, type_low, key_name, val = typed_best_by_id[res_id]
            tkey = (type_low, key_name)
            if type_low == "xml":
                xml_err: str | None = None
                if val in xml_bind_cache:
                    xml_err = xml_bind_cache[val]
                elif xml_binding_error is not None:
                    xml_err = xml_binding_error
                    xml_bind_cache[val] = xml_err
                elif xml_validation_chars + len(val) > MAX_XML_PATH_VALIDATION_CHARS:
                    xml_err = "budget_exhausted"
                    typed_truncated_flag[0] = True
                else:
                    xml_validation_chars += len(val)
                    if not _is_safe_xml_member_path(val):
                        xml_err = "unsafe_path"
                    elif xml_member_bound:
                        exact_cnt = exact_member_counts.get(val, 0)
                        norm_cnt = norm_member_counts.get(_normalize_member_collision_key(val), 0)
                        if exact_cnt == 0:
                            xml_err = "missing"
                        elif exact_cnt > 1 or norm_cnt > 1:
                            xml_err = "ambiguous"
                    xml_bind_cache[val] = xml_err
                if xml_err is not None:
                    unbound_xml_by_id[res_id] = xml_err
                    prev_tprio = typed_key_prio.get(tkey)
                    if prev_tprio is None or prio < prev_tprio:
                        typed_by_key.pop(tkey, None)
                        unbound_xml_by_key[key_name] = xml_err
                        typed_key_prio[tkey] = prio
                    continue
            typed_by_id[res_id] = val
            typed_type_by_id[res_id] = type_low
            prev_tprio = typed_key_prio.get(tkey)
            if prev_tprio is None or prio < prev_tprio:
                typed_by_key[tkey] = val
                if type_low == "xml":
                    unbound_xml_by_key.pop(key_name, None)
                typed_key_prio[tkey] = prio
        for res_id in sorted(unresolved_typed_aliases):
            prio, type_low, key_name, reason = unresolved_typed_aliases[res_id]
            tkey = (type_low, key_name)
            prev_tprio = typed_key_prio.get(tkey)
            if reason == "null_ref":
                null_ref_by_id[res_id] = type_low
                if prev_tprio is None or prio < prev_tprio:
                    typed_by_key.pop(tkey, None)
                    if type_low == "xml":
                        unbound_xml_by_key.pop(key_name, None)
                    unresolved_ref_by_key.pop(tkey, None)
                    null_ref_keys.add(tkey)
                    typed_key_prio[tkey] = prio
                continue
            unresolved_ref_by_id[res_id] = reason
            unresolved_ref_type_by_id[res_id] = type_low
            if prev_tprio is None or prio < prev_tprio:
                typed_by_key.pop(tkey, None)
                if type_low == "xml":
                    unbound_xml_by_key.pop(key_name, None)
                null_ref_keys.discard(tkey)
                unresolved_ref_by_key[tkey] = reason
                typed_key_prio[tkey] = prio

        strings_truncated = bool(strings_truncated_flag[0] or str_budget.exhausted)
        typed_truncated = bool(typed_truncated_flag[0] or typed_budget.exhausted)
        structure_truncated = bool(structure_truncated_flag[0])
        dense_id_overflow = bool(dense_overflow_flag[0])

        if (
            not by_id
            and not entries_list
            and not typed_by_id
            and not unbound_xml_by_id
            and not unresolved_ref_by_id
            and not null_ref_by_id
            and not strings_truncated
            and not typed_truncated
            and not structure_truncated
            and not dense_id_overflow
        ):
            return EMPTY_RESOURCE_STRING_TABLE

        return ResourceStringTable(
            by_id=by_id,
            by_name=by_name,
            entries=tuple(entries_list),
            typed_by_id=typed_by_id,
            typed_by_key=typed_by_key,
            typed_type_by_id=typed_type_by_id,
            unbound_xml_by_id=unbound_xml_by_id,
            unbound_xml_by_key=unbound_xml_by_key,
            unresolved_ref_by_id=unresolved_ref_by_id,
            unresolved_ref_type_by_id=unresolved_ref_type_by_id,
            unresolved_ref_by_key=unresolved_ref_by_key,
            null_ref_by_id=null_ref_by_id,
            null_ref_by_key=frozenset(null_ref_keys),
            xml_member_bound=xml_member_bound,
            strings_truncated=strings_truncated,
            typed_truncated=typed_truncated,
            structure_truncated=structure_truncated,
            dense_id_overflow=dense_id_overflow,
        )
    except Exception:  # noqa: BLE001 — malformed ARSC must never crash analyzers
        logger.debug("[arsc_strings] 解析 resources.arsc 失败", exc_info=True)
        return EMPTY_RESOURCE_STRING_TABLE
    finally:
        mv.release()


def _parse_package_chunk(
    mv: memoryview,
    pkg_start: int,
    pkg_hdr_size: int,
    pkg_size: int,
    global_pool: _StringPoolView,
    budget: _DecodeBudget,
    best_by_id: dict[int, tuple[tuple[int, int, int], str, str]],
    alias_by_id: dict[int, tuple[tuple[int, int, int], str, int]],
    typed_best_by_id: dict[int, tuple[tuple[int, int, int], str, str, str]],
    typed_alias_by_id: dict[int, tuple[tuple[int, int, int], str, str, int]],
    scanned_entries: list[int],
    *,
    target_mode: str,
    truncated_flag: list[bool],
    dense_overflow_flag: list[bool],
    structure_truncated_flag: list[bool],
) -> None:
    if pkg_hdr_size < 284 or pkg_size < pkg_hdr_size:
        structure_truncated_flag[0] = True
        return
    (pkg_id,) = struct.unpack_from("<I", mv, pkg_start + 8)
    if pkg_id == 0 or pkg_id > 0xFF:
        truncated_flag[0] = True
        dense_overflow_flag[0] = True
        return
    type_strings_off, _last_pub_type, key_strings_off, _last_pub_key = struct.unpack_from(
        "<IIII", mv, pkg_start + 268
    )
    type_id_offset = 0
    if pkg_hdr_size >= 288:
        (type_id_offset,) = struct.unpack_from("<I", mv, pkg_start + 284)

    pkg_end = pkg_start + pkg_size
    type_pool = _pool_at_offset(mv, pkg_start, type_strings_off, pkg_end, budget)
    key_pool = _pool_at_offset(mv, pkg_start, key_strings_off, pkg_end, budget)
    if type_pool is None or key_pool is None:
        return

    pos = pkg_start + pkg_hdr_size
    chunks = 0
    budget_stopped = False
    while pos + 8 <= pkg_end and chunks < MAX_ARSC_CHUNKS:
        entry_count_now = (
            len(best_by_id) + len(alias_by_id)
            if target_mode == "string"
            else len(typed_best_by_id) + len(typed_alias_by_id)
        )
        if (
            budget.exhausted
            or scanned_entries[0] >= MAX_SCANNED_ENTRIES
            or entry_count_now >= MAX_STRING_ENTRIES
        ):
            truncated_flag[0] = True
            budget_stopped = True
            break
        chunks += 1
        ctype, chdr_size, csize = struct.unpack_from("<HHI", mv, pos)
        if chdr_size < 8 or csize < chdr_size or pos + csize > pkg_end:
            structure_truncated_flag[0] = True
            break
        if ctype == RES_TABLE_TYPE_TYPE:
            _parse_type_chunk(
                mv,
                pos,
                chdr_size,
                csize,
                pkg_id,
                type_id_offset,
                type_pool,
                key_pool,
                global_pool,
                best_by_id,
                alias_by_id,
                typed_best_by_id,
                typed_alias_by_id,
                scanned_entries,
                target_mode=target_mode,
                truncated_flag=truncated_flag,
                dense_overflow_flag=dense_overflow_flag,
                structure_truncated_flag=structure_truncated_flag,
            )
        pos += csize
    if pos + 8 <= pkg_end and chunks >= MAX_ARSC_CHUNKS:
        truncated_flag[0] = True
    elif not budget_stopped and pos < pkg_end:
        structure_truncated_flag[0] = True


def _pool_at_offset(
    mv: memoryview,
    base: int,
    rel_off: int,
    limit: int,
    budget: _DecodeBudget,
) -> _StringPoolView | None:
    if rel_off == 0:
        return None
    pos = base + rel_off
    if pos + 28 > limit:
        return None
    ctype, chdr_size, csize = struct.unpack_from("<HHI", mv, pos)
    if ctype != RES_STRING_POOL_TYPE or chdr_size < 28 or csize < chdr_size or pos + csize > limit:
        return None
    try:
        return _StringPoolView(mv, pos, chdr_size, csize, budget)
    except ValueError:
        logger.debug("[arsc_strings] 畸形包内字符串池，跳过")
        return None


# ---- res/values*/strings.xml parsing (UTF-8 XML + binary AXML) -----------


def is_binary_axml(raw: bytes | bytearray) -> bool:
    """Return True if ``raw`` starts with a binary Android AXML header (``0x0003``)."""
    if len(raw) < 8:
        return False
    ftype, fhdr_size, ftotal_size = struct.unpack_from("<HHI", raw, 0)
    return ftype == RES_XML_TYPE and fhdr_size >= 8 and ftotal_size >= fhdr_size


def is_values_strings_xml_path(path: str) -> bool:
    """Match ``res/values/strings.xml`` or ``res/values-<qualifier>/strings.xml`` safely.

    Rejects path traversal, empty segments, NUL bytes, and poisoned directory entries
    like ``res/values/strings.xml/evil.png``.
    """
    if not isinstance(path, str) or not path or "\x00" in path:
        return False
    low = path.replace("\\", "/").lower()
    parts = low.split("/")
    if any(seg in ("", ".", "..") for seg in parts):
        return False
    return (
        len(parts) == 3
        and parts[0] == "res"
        and bool(_VALUES_DIR_RE.fullmatch(parts[1]))
        and parts[2] == "strings.xml"
    )


def parse_strings_xml_bytes(raw: bytes) -> list[tuple[str, str]]:
    """Extract ``(name, value)`` pairs from UTF-8 XML or binary AXML ``strings.xml``."""
    if not raw or len(raw) > MAX_XML_STRINGS_FILE_BYTES:
        return []
    root: Any = None
    if is_binary_axml(raw):
        try:
            root = parse_axml_to_etree(
                lambda: BytesSliceStream(raw, max_bytes=MAX_XML_STRINGS_FILE_BYTES),
                max_stream_bytes=MAX_XML_STRINGS_FILE_BYTES,
            )
        except (AxmlStreamError, ValueError, RuntimeError):
            logger.debug("[arsc_strings] 二进制 AXML strings.xml 解析失败", exc_info=True)
            return []
    else:
        text = raw.decode("utf-8", errors="replace")
        if text.startswith("\ufeff"):
            text = text[1:]
        if not text.strip():
            return []
        try:
            root = safe_fromstring(text)
        except (UnsafeXmlError, expat.ExpatError):
            logger.debug("[arsc_strings] 明文 XML strings.xml 解析失败", exc_info=True)
            return []

    out: list[tuple[str, str]] = []
    visited = 0
    for elem in root.iter():
        visited += 1
        if visited > MAX_XML_STRINGS_NODES or len(out) >= MAX_STRING_ENTRIES:
            break
        tag = elem.tag.rsplit("}", 1)[-1] if isinstance(elem.tag, str) else ""
        if tag.lower() != "string" or len(elem) > 0:
            continue
        name = elem.get("name") or android_attr(elem, "name")
        if not isinstance(name, str) or not name.strip():
            continue
        raw_val = elem.text if isinstance(elem.text, str) else None
        if raw_val is None:
            raw_val = elem.get("value") or android_attr(elem, "value")
        if not isinstance(raw_val, str):
            continue
        out.append((name.strip(), raw_val.strip(_XML_ASCII_WS)))
    return out


# ---- Context reader & per-context cache ----------------------------------

_CONTEXT_CACHE: weakref.WeakKeyDictionary[Any, ResourceStringTable] = weakref.WeakKeyDictionary()


def _read_bounded_bytes_status(ctx: Any, path: str, max_bytes: int) -> tuple[bytes | None, str | None]:
    """Read a member bounded by ``max_bytes`` and return ``(bytes_or_none, failure_kind)``."""
    bounded_fn = getattr(ctx, "read_file_bounded", None)
    if callable(bounded_fn):
        try:
            res = bounded_fn(path, max_bytes)
        except Exception:  # noqa: BLE001 — never propagate reader error
            logger.debug("[arsc_strings] read_file_bounded 失败：%s", path, exc_info=True)
            return None, "read_failed"
        if isinstance(res, tuple) and len(res) == 2:
            data, reason = res
            if isinstance(data, (bytes, bytearray)):
                if len(data) <= max_bytes:
                    return bytes(data), None
                return None, "oversize"
            if isinstance(reason, str) and reason:
                rlow = reason.lower()
                if "over" in rlow or "size" in rlow or "cap" in rlow or "limit" in rlow:
                    return None, "oversize"
                return None, "read_failed"
            return None, None

    declared_fn = getattr(ctx, "declared_size", None)
    if callable(declared_fn):
        try:
            declared = declared_fn(path)
        except Exception:  # noqa: BLE001 — fallback to post-read size check
            logger.debug("[arsc_strings] declared_size 失败：%s", path, exc_info=True)
            declared = None
        if isinstance(declared, int) and not isinstance(declared, bool) and declared > max_bytes:
            logger.debug("[arsc_strings] 跳过超大资源：%s (%d > %d)", path, declared, max_bytes)
            return None, "oversize"

    try:
        raw = ctx.read_file(path)
    except Exception:  # noqa: BLE001 — never propagate reader error
        logger.debug("[arsc_strings] read_file 失败：%s", path, exc_info=True)
        return None, "read_failed"
    if not isinstance(raw, (bytes, bytearray)):
        return None, None
    if len(raw) > max_bytes:
        return None, "oversize"
    return bytes(raw), None


def _read_bounded_bytes(ctx: Any, path: str, max_bytes: int) -> bytes | None:
    """Read a member bounded by ``max_bytes`` across ApkContext, SnapshotContext & FakeContext."""
    data, _status = _read_bounded_bytes_status(ctx, path, max_bytes)
    return data


def _xml_strings_sort_key(path: str) -> tuple[int, str]:
    """Order default ``res/values/strings.xml`` ahead of locale overrides ``res/values-*/strings.xml``."""
    low = path.replace("\\", "/").lower()
    parts = low.split("/")
    is_default = len(parts) >= 2 and parts[-2] == "values"
    return (0 if is_default else 1, low)


def _resolve_arsc_apk_members(
    ctx: Any,
    arsc_path: str,
    file_list: list[str],
) -> tuple[list[str] | None, str | None]:
    """Return the exact member inventory belonging to the APK that owns ``arsc_path``.

    For split APK bundles (``main_dex_report["split_bundle"]``), XML references in ``arsc_path``
    may ONLY bind to original member paths from the same split APK (matched by ``split_sha256``).
    If split provenance is missing or incomplete, fail closed with ``split_source_unknown``.
    """
    mdr = getattr(ctx, "main_dex_report", None)
    if isinstance(mdr, dict) and "split_bundle" in mdr:
        sb = mdr.get("split_bundle")
        if not isinstance(sb, dict):
            return None, "split_source_unknown"
        file_sources = sb.get("file_sources")
        if not isinstance(file_sources, dict):
            return None, "split_source_unknown"
        arsc_src = file_sources.get(arsc_path)
        if not isinstance(arsc_src, dict):
            return None, "split_source_unknown"
        arsc_sha = arsc_src.get("split_sha256")
        if not isinstance(arsc_sha, str) or not arsc_sha:
            return None, "split_source_unknown"
        same_split_members = [
            src["split_member_path"]
            for src in file_sources.values()
            if isinstance(src, dict)
            and src.get("split_sha256") == arsc_sha
            and isinstance(src.get("split_member_path"), str)
        ]
        return same_split_members, None
    return file_list, None


def extract_resource_strings(ctx: "AnalysisContext") -> ResourceStringTable:
    """Extract and cache the APK's compiled + XML resource string table for ``ctx``."""
    try:
        cached = _CONTEXT_CACHE.get(ctx)
        if cached is not None:
            return cached
    except TypeError:
        logger.debug("[arsc_strings] 上下文不支持弱引用缓存，按次提取")

    try:
        file_list = [p for p in ctx.list_files() if isinstance(p, str)]
    except Exception:  # noqa: BLE001 — never fail analyzer on list_files error
        logger.debug("[arsc_strings] list_files 失败", exc_info=True)
        return EMPTY_RESOURCE_STRING_TABLE

    arsc_path: str | None = None
    xml_paths: list[str] = []
    for path in file_list:
        low = path.replace("\\", "/").lower()
        if low == "resources.arsc" and arsc_path is None:
            arsc_path = path
        elif is_values_strings_xml_path(path):
            xml_paths.append(path)

    if arsc_path is None and not xml_paths:
        table = EMPTY_RESOURCE_STRING_TABLE
    else:
        arsc_table = EMPTY_RESOURCE_STRING_TABLE
        arsc_oversize = False
        arsc_read_err = False
        if arsc_path is not None:
            arsc_bytes, arsc_status = _read_bounded_bytes_status(ctx, arsc_path, MAX_ARSC_BYTES)
            if arsc_bytes:
                scoped_members, xml_bind_err = _resolve_arsc_apk_members(ctx, arsc_path, file_list)
                arsc_table = parse_arsc_strings(
                    arsc_bytes,
                    apk_members=scoped_members,
                    xml_binding_error=xml_bind_err,
                )
            elif arsc_status == "oversize":
                arsc_oversize = True
            elif arsc_status == "read_failed":
                arsc_read_err = True

        by_id = dict(arsc_table.by_id)
        by_name = dict(arsc_table.by_name)
        entries = arsc_table.entries
        typed_by_id = dict(arsc_table.typed_by_id)
        typed_by_key = dict(arsc_table.typed_by_key)
        typed_type_by_id = dict(arsc_table.typed_type_by_id)
        unbound_xml_by_id = dict(arsc_table.unbound_xml_by_id)
        unbound_xml_by_key = dict(arsc_table.unbound_xml_by_key)
        unresolved_ref_by_id = dict(arsc_table.unresolved_ref_by_id)
        unresolved_ref_type_by_id = dict(arsc_table.unresolved_ref_type_by_id)
        unresolved_ref_by_key = dict(arsc_table.unresolved_ref_by_key)
        null_ref_by_id = dict(arsc_table.null_ref_by_id)
        null_ref_by_key = arsc_table.null_ref_by_key

        if xml_paths:
            xml_total = 0
            for xml_path in sorted(xml_paths, key=_xml_strings_sort_key)[:MAX_XML_STRINGS_FILES]:
                remaining = MAX_XML_STRINGS_TOTAL_BYTES - xml_total
                if remaining <= 0:
                    break
                cap = min(MAX_XML_STRINGS_FILE_BYTES, remaining)
                raw = _read_bounded_bytes(ctx, xml_path, cap)
                if not raw:
                    continue
                xml_total += len(raw)
                for key_name, val in parse_strings_xml_bytes(raw):
                    if (
                        key_name not in by_name
                        and ("string", key_name) not in unresolved_ref_by_key
                        and ("string", key_name) not in null_ref_by_key
                    ):
                        by_name[key_name] = val

        table = (
            ResourceStringTable(
                by_id=by_id,
                by_name=by_name,
                entries=entries,
                typed_by_id=typed_by_id,
                typed_by_key=typed_by_key,
                typed_type_by_id=typed_type_by_id,
                unbound_xml_by_id=unbound_xml_by_id,
                unbound_xml_by_key=unbound_xml_by_key,
                unresolved_ref_by_id=unresolved_ref_by_id,
                unresolved_ref_type_by_id=unresolved_ref_type_by_id,
                unresolved_ref_by_key=unresolved_ref_by_key,
                null_ref_by_id=null_ref_by_id,
                null_ref_by_key=null_ref_by_key,
                xml_member_bound=arsc_table.xml_member_bound,
                strings_truncated=arsc_table.strings_truncated,
                typed_truncated=arsc_table.typed_truncated,
                structure_truncated=arsc_table.structure_truncated,
                dense_id_overflow=arsc_table.dense_id_overflow,
                arsc_oversize_skipped=arsc_oversize or arsc_table.arsc_oversize_skipped,
                arsc_read_failed=arsc_read_err or arsc_table.arsc_read_failed,
            )
            if (
                by_id
                or by_name
                or entries
                or typed_by_id
                or typed_by_key
                or unbound_xml_by_id
                or unresolved_ref_by_id
                or null_ref_by_id
                or arsc_table.strings_truncated
                or arsc_table.typed_truncated
                or arsc_table.structure_truncated
                or arsc_table.dense_id_overflow
                or arsc_oversize
                or arsc_read_err
            )
            else EMPTY_RESOURCE_STRING_TABLE
        )

    try:
        _CONTEXT_CACHE[ctx] = table
    except TypeError:
        logger.debug("[arsc_strings] 上下文不可弱引用，跳过缓存写入")
    return table


__all__ = [
    "EMPTY_RESOURCE_STRING_TABLE",
    "MAX_ARSC_BYTES",
    "MAX_SCANNED_ENTRIES",
    "MAX_STRING_ENTRIES",
    "ResourceStringTable",
    "extract_resource_strings",
    "is_binary_axml",
    "is_values_strings_xml_path",
    "parse_arsc_strings",
    "parse_strings_xml_bytes",
]

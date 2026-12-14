"""Hermes bytecode（HBC）静态字符串表的有界解析（v84..v99）。

独立实现，按上游 Meta ``facebook/hermes`` ``BytecodeFileFormat.h`` 文档化布局表驱动。
只读字符串表，**绝不执行**字节码、不解码指令。
任何不受支持或不确定的变体（v84..v99 之外版本、delta 包、长度/文件哈希/计数
不一致、越界、UTF-16 未对齐、非严格编码）一律抛 :class:`HbcError`，由调用方降级为显式覆盖缺口。

布局（小端、紧凑）：

- 128 字节头：magic u64、version u32、sourceHash[20]（源码哈希，不是内容摘要，
  不校验），然后是 8 个共用 u32（fileLength、globalCodeIndex、functionCount、
  stringKindCount、identifierCount、stringCount、overflowStringCount、
  stringStorageSize）。函数头宽度与 debugInfoOffset 偏移见 :data:`_LAYOUTS`：
  - v84..v86：16 字节小函数头，debugInfoOffset @ 96（BigInt 字段引入前）。
  - v87..v96：16 字节小函数头，debugInfoOffset @ 104（BigInt 字段插入 64..72）。
  - v97：12 字节小函数头，debugInfoOffset @ 104（SmallFuncHeader 缩为 12 字节，
    早于 v98 新增 numStringSwitchImms）。
  - v98..v99：12 字节小函数头，debugInfoOffset @ 108（numStringSwitchImms 插入 88..92，
    启用 compact debug / 严格游程与溢出表校验）。
- 头之后依次：functionCount 个小函数头、stringKindCount×4 字节 string kind
  游程、identifierCount×4 字节标识符哈希、stringCount×4 字节小条目
  （bit0 isUTF16、bit1–23 offset、bit24–31 length；length=0xFF 时 offset 为溢出
  表下标）、overflowStringCount×8 字节溢出条目（offset u32、length u32）、
  stringStorageSize 字节字符串存储（不含随后可能存在的对齐填充）。
- 文件尾 20 字节 fileHash = SHA1(其前全部字节)；fileLength 含文件尾。

上限：输入 ≤ ``MAX_FILE_BYTES``；函数数、字符串条目数 ≤ ``MAX_FUNCTIONS`` /
``MAX_STRINGS``；全部输出合计 ≤ ``MAX_OUTPUT_UNITS`` 个代码单元（UTF-8 字节或
UTF-16 单元），在解码前扣减。
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import struct

__all__ = (
    "DELTA_MAGIC",
    "HbcError",
    "MAGIC",
    "SUPPORTED_VERSIONS",
    "extract_strings",
    "extract_strings_with_version",
)

MAGIC = 0x1F1903C103BC1FC6
DELTA_MAGIC = MAGIC ^ 0xFFFF_FFFF_FFFF_FFFF


@dataclass(frozen=True)
class _HbcLayout:
    """Version-specific HBC header and table invariants."""

    func_header_size: int
    debug_info_offset_pos: int
    compact_debug: bool = False


_PRE_BIGINT_LAYOUT = _HbcLayout(func_header_size=16, debug_info_offset_pos=96, compact_debug=False)
_BIGINT_LAYOUT = _HbcLayout(func_header_size=16, debug_info_offset_pos=104, compact_debug=False)
_V97_LAYOUT = _HbcLayout(func_header_size=12, debug_info_offset_pos=104, compact_debug=False)
_COMPACT_LAYOUT = _HbcLayout(func_header_size=12, debug_info_offset_pos=108, compact_debug=True)

_LAYOUTS: dict[int, _HbcLayout] = {
    **{version: _PRE_BIGINT_LAYOUT for version in range(84, 87)},
    **{version: _BIGINT_LAYOUT for version in range(87, 97)},
    97: _V97_LAYOUT,
    98: _COMPACT_LAYOUT,
    99: _COMPACT_LAYOUT,
}
SUPPORTED_VERSIONS: frozenset[int] = frozenset(_LAYOUTS)
_COMPACT_DEBUG_HEADER_SIZE = 16

HEADER_SIZE = 128
FOOTER_SIZE = 20

MAX_FILE_BYTES = 64 << 20
MAX_FUNCTIONS = 1 << 20
MAX_STRINGS = 1 << 20
MAX_OUTPUT_UNITS = 1 << 24

_STRING_HEADER = struct.Struct("<8I")
_U32 = struct.Struct("<I")
_OVERFLOW_ENTRY = struct.Struct("<II")

_KIND_IDENTIFIER_BIT = 1 << 31
_KIND_COUNT_MASK = _KIND_IDENTIFIER_BIT - 1
_SMALL_OFFSET_MASK = (1 << 23) - 1
_SMALL_LENGTH_OVERFLOW = 0xFF


class HbcError(Exception):
    """结构校验失败或变体不受支持。reason 是稳定令牌，不带路径与原始异常文本。"""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


def extract_strings_with_version(data: bytes) -> tuple[int, tuple[str, ...]]:
    """返回 ``(bytecode_version, strings)``；解析失败抛 :class:`HbcError`。"""
    if not isinstance(data, bytes):
        raise HbcError("invalid_input")
    size = len(data)
    if size > MAX_FILE_BYTES:
        raise HbcError("file_too_large")
    if size < 8:
        raise HbcError("not_hbc")
    (magic,) = struct.unpack_from("<Q", data, 0)
    if magic == DELTA_MAGIC:
        raise HbcError("unsupported_variant")
    if magic != MAGIC:
        raise HbcError("not_hbc")
    if size < HEADER_SIZE + FOOTER_SIZE:
        raise HbcError("truncated")

    (version,) = _U32.unpack_from(data, 8)
    layout = _LAYOUTS.get(version)
    if layout is None:
        raise HbcError("unsupported_version")

    (
        file_length,
        global_code_index,
        function_count,
        string_kind_count,
        identifier_count,
        string_count,
        overflow_count,
        storage_size,
    ) = _STRING_HEADER.unpack_from(data, 32)
    (debug_info_offset,) = _U32.unpack_from(data, layout.debug_info_offset_pos)

    if file_length != size:
        raise HbcError("length_mismatch")
    body_end = size - FOOTER_SIZE
    view = memoryview(data)
    if hashlib.sha1(view[:body_end]).digest() != data[body_end:]:
        raise HbcError("file_hash_mismatch")
    if function_count == 0 or global_code_index >= function_count or debug_info_offset > body_end:
        raise HbcError("inconsistent_header")
    if (
        function_count > MAX_FUNCTIONS
        or string_count > MAX_STRINGS
        or string_kind_count > string_count
        or identifier_count > string_count
        or overflow_count > string_count
    ):
        raise HbcError("count_out_of_bounds")

    kinds_start = HEADER_SIZE + function_count * layout.func_header_size
    hashes_start = kinds_start + string_kind_count * _U32.size
    small_start = hashes_start + identifier_count * _U32.size
    overflow_start = small_start + string_count * _U32.size
    storage_start = overflow_start + overflow_count * _OVERFLOW_ENTRY.size
    storage_end = storage_start + storage_size
    if storage_end > body_end:
        raise HbcError("span_out_of_bounds")
    if debug_info_offset < storage_end:
        raise HbcError("inconsistent_header")
    # v98/v99 emit an aligned DebugInfoHeader even with stripped debug info.
    if layout.compact_debug and (
        debug_info_offset % 4
        or debug_info_offset + _COMPACT_DEBUG_HEADER_SIZE > body_end
    ):
        raise HbcError("inconsistent_header")

    total = identifiers = 0
    for (datum,) in _U32.iter_unpack(view[kinds_start:hashes_start]):
        count = datum & _KIND_COUNT_MASK
        if layout.compact_debug and not count:
            raise HbcError("string_kind_mismatch")
        total += count
        if datum & _KIND_IDENTIFIER_BIT:
            identifiers += count
    if total != string_count or identifiers != identifier_count:
        raise HbcError("string_kind_mismatch")

    storage = view[storage_start:storage_end]
    budget = MAX_OUTPUT_UNITS
    next_overflow = 0
    strings: list[str] = []
    for (word,) in _U32.iter_unpack(view[small_start:overflow_start]):
        is_utf16 = word & 1
        offset = (word >> 1) & _SMALL_OFFSET_MASK
        length = word >> 24
        if length == _SMALL_LENGTH_OVERFLOW:
            if offset >= overflow_count:
                raise HbcError("overflow_index_out_of_bounds")
            # Meta v98/v99 serialize one overflow record per marker, in table order.
            if layout.compact_debug and offset != next_overflow:
                raise HbcError("overflow_table_mismatch")
            next_overflow += 1
            offset, length = _OVERFLOW_ENTRY.unpack_from(
                view, overflow_start + offset * _OVERFLOW_ENTRY.size
            )
            if (
                layout.compact_debug
                and offset <= _SMALL_OFFSET_MASK
                and length < _SMALL_LENGTH_OVERFLOW
            ):
                raise HbcError("overflow_table_mismatch")
        # Check the resolved byte offset (not overflow index): UTF-16 storage is 2-byte aligned.
        if is_utf16 and offset % 2:
            raise HbcError("unaligned_utf16")
        budget -= length
        if budget < 0:
            raise HbcError("output_budget_exceeded")
        end = offset + (length * 2 if is_utf16 else length)
        if end > storage_size:
            raise HbcError("string_out_of_bounds")
        try:
            strings.append(str(storage[offset:end], "utf-16-le" if is_utf16 else "utf-8"))
        except UnicodeDecodeError:
            raise HbcError("invalid_encoding") from None
    if layout.compact_debug and next_overflow != overflow_count:
        raise HbcError("overflow_table_mismatch")
    return version, tuple(strings)


def extract_strings(data: bytes) -> tuple[str, ...]:
    """返回已支持 HBC 文件的字符串表；解析失败抛 :class:`HbcError`。"""
    return extract_strings_with_version(data)[1]

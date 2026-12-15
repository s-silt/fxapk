"""native 库指纹：对 App 自有 .so 逐个算 sha256 与防御性 ELF 结构哈希写进 report.meta，供跨样本候选召回。

相同 sha256 只证明所取字节相同，相同 struct_sha256 只证明提取到的归一化 ELF 导出/导入/稳定节骨架一致，
均不能单独证明样本属于同一家族，也不能证明开发、运营或控制主体相同；第三方组件、加固壳、公开构建产物
与重打包继承都可能产生相同字节或相同结构。corpus 还保留按精确库名查询的兼容入口，但同名比同哈希更弱，
只能召回待复核记录。是否形成家族或主体结论须结合独立锚点与原始证据复核。

纯静态、有界读、绝不抛：单 .so 超 64 MiB 声明/实测上限或读失败即跳过；结果按 sha256 去重、稳定排序（可复现）。
可选依赖 pyelftools 缺失或不可用时显式标注 struct_status="unavailable"、不猜测回退；畸形或仅含通用骨架
的 ELF 显式标注 "malformed" / "generic_only" 且 struct_sha256=None。
不做任何配方存储/重放（那是案件数据，靠智能体首次破解）。
"""
from __future__ import annotations

import hashlib
import importlib
import io
import json
import logging
import os
import posixpath
import re
import stat
import struct
import sys
import zipfile
import zlib
from collections.abc import Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO

from fxapk.analyzers._common import collect_so_paths
from fxapk.core.bounded_io import read_limited
from fxapk.core.context import BoundedReadContext
from fxapk.core.models import AnalyzerResult
from fxapk.core.registry import BaseAnalyzer

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

logger = logging.getLogger(__name__)

#: 单个 .so 读入上限（字节）：超此跳过（防超大/zip-bomb .so 撑爆内存；对齐 native_obfuscation 上限）。
_MAX_LIB_BYTES = 64 * 1024 * 1024
#: 最多指纹化的 .so 数（唯一 sha256 输出上限，防极端多库样本）。
_MAX_LIBS = 40
#: 最多尝试读取的 .so 次数（独立于唯一输出数：防海量重复或失败条目无限触发读取/解压）。
_MAX_ATTEMPTED_READS = 64
#: 最多检查的 .so 路径数（独立于唯一输出数：防海量声明超限/缺失条目无限遍历）。
_MAX_SCANNED_SO_PATHS = 256
#: 单样本 .so 累计读取/解码预算（字节）：限制多库或重复实际超限解压的聚合工作量。
_MAX_TOTAL_READ_BYTES = 512 * 1024 * 1024

#: ELF 防御性结构指纹版本号与有界上限。
_STRUCT_SCHEMA_VERSION = "elf-struct-v1"
_MAX_ELF_SECTIONS = 4096
_MAX_ELF_SEGMENTS = 4096
_MAX_SCANNED_SYMBOLS = 50_000
_MAX_SCANNED_DYNAMIC_TAGS = 4096
_MAX_EXPORTS = 256
_MAX_IMPORTS = 64
_MAX_SECTIONS = 64
_MAX_SYMBOL_LEN = 256
_MAX_IMPORT_LEN = 128
_MAX_SECTION_NAME_LEN = 64
#: 归一化后缀解析的逐名/逐段显式上限（线性无回溯，无时钟依赖）。
_MAX_SUFFIX_TOKENS = 32
_MAX_SUFFIX_TOKEN_LEN = 64
#: pyelftools 解码前逐项短 NUL 终止符长度上限与聚合字符串字节预算（均在对应链接表声明边界内校验）。
_MAX_SECTION_CSTRING_BYTES = 512
_MAX_DYNAMIC_CSTRING_BYTES = 1024
_MAX_SYMBOL_CSTRING_BYTES = 2048
_MAX_TOTAL_CSTRING_BYTES = 8 * 1024 * 1024
# Count worst-case preflight string scans, Python byte hashing and record work
# across the entire APK, independently of the extracted byte cap.
_MAX_APK_ELF_WORK = 32 * 1024 * 1024


_MAX_RECOMPUTE_APKS = 8
_MAX_RECOMPUTE_APK_BYTES = 64 * 1024 * 1024
_MAX_RECOMPUTE_CENTRAL_BYTES = 512 * 1024
_MAX_RECOMPUTE_MEMBERS = 4096
_MAX_RECOMPUTE_NATIVE_BYTES = 128 * 1024 * 1024
_RECOMPUTE_SO = re.compile(r"(?:[A-Za-z0-9._+-]{1,128}/){0,15}[A-Za-z0-9._+-]{1,128}\.so\Z", re.ASCII | re.IGNORECASE)


class NativeRecomputeError(ValueError):
    """The explicitly supplied local original cannot establish positive measurements."""


class _ElfWorkExhausted(Exception):
    pass


@dataclass
class _ElfWork:
    remaining: int
    exhausted: bool = False

    def charge(self, units: int) -> None:
        if units > self.remaining:
            self.remaining = 0
            self.exhausted = True
            raise _ElfWorkExhausted
        self.remaining -= units


_elf_work: ContextVar[_ElfWork | None] = ContextVar("native_elf_work", default=None)


def _charge_elf_work(units: int) -> None:
    meter = _elf_work.get()
    if meter is not None:
        meter.charge(units)

# ELF 常量（防御性头/表预检用，避免畸形 ELF 拖垮解析器）。
_SHT_NULL = 0
_SHT_SYMTAB = 2
_SHT_STRTAB = 3
_SHT_DYNAMIC = 6
_SHT_NOTE = 7
_SHT_NOBITS = 8
_SHT_DYNSYM = 11
_SHT_GROUP = 17
_SHT_SYMTAB_SHNDX = 18

_DT_NULL = 0
_DT_NEEDED = 1
_DT_SONAME = 14
_DT_RPATH = 15
_DT_RUNPATH = 29
_DT_SUNW_AUXILIARY = 0x6000000D
_DT_SUNW_FILTER = 0x6000000E
_DT_CONFIG = 0x6FFFFEFA
_DT_DEPAUDIT = 0x6FFFFEFB
_DT_AUDIT = 0x6FFFFEFC
_DT_AUXILIARY = 0x7FFFFFFD
_DT_USED = 0x7FFFFFFE
_DT_FILTER = 0x7FFFFFFF
_DYNAMIC_STRING_TAGS = frozenset({
    _DT_NEEDED,
    _DT_SONAME,
    _DT_RPATH,
    _DT_RUNPATH,
    _DT_SUNW_AUXILIARY,
    _DT_SUNW_FILTER,
    _DT_CONFIG,
    _DT_DEPAUDIT,
    _DT_AUDIT,
    _DT_AUXILIARY,
    _DT_USED,
    _DT_FILTER,
})

_SHF_WRITE = 0x1
_SHF_ALLOC = 0x2
_SHF_EXECINSTR = 0x4
_SHF_COMPRESSED = 0x800

_EXCLUDED_SECTION_TYPES = frozenset({
    _SHT_NULL,
    _SHT_SYMTAB,
    _SHT_NOTE,
    _SHT_GROUP,
    _SHT_SYMTAB_SHNDX,
    "SHT_NULL",
    "SHT_SYMTAB",
    "SHT_NOTE",
    "SHT_GROUP",
    "SHT_SYMTAB_SHNDX",
})

_EXCLUDED_SECTION_PREFIXES: tuple[str, ...] = (
    ".debug",
    ".zdebug",
    ".note",
    ".comment",
    ".stab",
    ".gnu_debug",
    ".gnu.lto",
    ".gnu.build",
    ".llvm",
    ".clang",
    ".lto",
    ".payload",
    ".blob",
    ".padding",
    ".pad",
    ".watermark",
    ".overlay",
    ".build_id",
    ".buildid",
    ".android.ident",
)

_EXCLUDED_SECTION_NAMES = frozenset({
    "",
    ".shstrtab",
    ".strtab",
    ".symtab",
    ".symtab_shndx",
    ".ident",
    ".gdb_index",
    ".arm.attributes",
    ".riscv.attributes",
    ".gnu.attributes",
    ".gnu.version",
    ".gnu.version_r",
    ".gnu.version_d",
    ".interp",
})

_CANONICAL_SECTION_FAMILIES: tuple[tuple[str, str], ...] = (
    (".data.rel.ro.", ".data.rel.ro"),
    (".text.", ".text"),
    (".rodata.", ".rodata"),
    (".data.", ".data"),
    (".bss.", ".bss"),
    (".init_array.", ".init_array"),
    (".fini_array.", ".fini_array"),
    (".preinit_array.", ".preinit_array"),
)

_STANDARD_EXPORT_NAMES = frozenset({
    "_init",
    "_fini",
    "_start",
    "_edata",
    "_end",
    "_DYNAMIC",
    "_GLOBAL_OFFSET_TABLE_",
    "__bss_start",
    "__bss_start__",
    "__bss_end__",
    "_bss_end__",
    "__end__",
    "__data_start",
    "JNI_OnLoad",
    "JNI_OnUnload",
    "ANativeActivity_onCreate",
    "android_main",
    "main",
    "malloc",
    "calloc",
    "realloc",
    "free",
    "memcpy",
    "memmove",
    "memset",
    "memcmp",
    "strlen",
    "strcmp",
    "strncmp",
    "strcpy",
    "strncpy",
    "sprintf",
    "snprintf",
    "vsnprintf",
    "printf",
    "fprintf",
    "dlopen",
    "dlsym",
    "dlclose",
    "dlerror",
})

_STANDARD_EXPORT_PREFIXES: tuple[str, ...] = (
    "__",
    "_Unwind_",
    "_GLOBAL__",
    "_dl_",
    "_rtld_",
    "_ZSt",
    "_ZNSt",
    "_ZNKSt",
    "_ZNS",
    "_ZTI",
    "_ZTS",
    "_ZTV",
    "_ZTT",
    "_ZThn",
    "_ZTv",
    "_Zda",
    "_Zdl",
    "_Zna",
    "_Znw",
    "_ZN9__gnu_cxx",
    "_ZNK9__gnu_cxx",
    "pthread_",
)

_EXPORTED_BINDS = frozenset({"STB_GLOBAL", "STB_WEAK"})
_EXPORTED_TYPES = frozenset({"STT_FUNC", "STT_OBJECT", "STT_GNU_IFUNC"})
_EXPORTED_VISIBILITIES = frozenset({"STV_DEFAULT", "STV_PROTECTED"})
_COMPILER_CLONE_MARKERS = frozenset({
    "llvm",
    "lto_priv",
    "constprop",
    "isra",
    "part",
    "clone",
    "cold",
    "eh",
})
_SUFFIX_TOKEN_CHARS = frozenset(
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_"
)


def _load_elftools() -> tuple[Any, Any, Any, type[Exception]] | None:
    """Lazily import optional pyelftools classes; return None when absent or unusable."""
    try:
        elffile_mod = importlib.import_module("elftools.elf.elffile")
        sections_mod = importlib.import_module("elftools.elf.sections")
        dynamic_mod = importlib.import_module("elftools.elf.dynamic")
        errors_mod = importlib.import_module("elftools.common.exceptions")
        elf_file_cls = getattr(elffile_mod, "ELFFile")
        symtab_cls = getattr(sections_mod, "SymbolTableSection")
        dynamic_cls = getattr(dynamic_mod, "DynamicSection")
        elf_error_cls = getattr(errors_mod, "ELFError")
        if not (
            isinstance(elf_file_cls, type)
            and isinstance(symtab_cls, type)
            and isinstance(dynamic_cls, type)
            and isinstance(elf_error_cls, type)
            and issubclass(elf_error_cls, Exception)
        ):
            return None
        return elf_file_cls, symtab_cls, dynamic_cls, elf_error_cls
    except Exception:  # noqa: BLE001 — optional dependency absent/unusable
        logger.debug("[native_fingerprint] optional pyelftools unavailable", exc_info=True)
        return None


def _bounded_cstring_len(
    data: bytes,
    table_offset: int,
    table_size: int,
    rel_offset: int,
    max_len: int,
) -> int | None:
    """Validate ``rel_offset`` and a NUL terminator within ``max_len`` inside the linked table."""
    if rel_offset < 0 or rel_offset >= table_size:
        return None
    start = table_offset + rel_offset
    table_end = table_offset + table_size
    if table_offset < 0 or table_size <= 0 or table_end > len(data) or start >= table_end:
        return None
    search_end = min(table_end, start + max_len + 1)
    _charge_elf_work(search_end - start)
    nul = data.find(b"\x00", start, search_end)
    if nul == -1:
        return None
    return nul - start


def _validate_elf_structure(data: bytes, *, require_dynamic: bool = False) -> tuple[bool, int]:
    """Defensive ELF header, table, string-reference & iteration-budget check before pyelftools.

    Returns ``(ok, shnum)``. Rejects truncated headers, non-ELF bytes, extended/excessive
    tables, mismatched entry sizes, out-of-bounds section/program tables, cyclic ``sh_link``
    chains, out-of-table or unterminated/overlong section/dynamic/symbol string references,
    and aggregate dynamic-symbol / dynamic-tag counts exceeding budget so crafted ELFs
    cannot trigger unbounded work or crashes in pyelftools.
    """
    n = len(data)
    if n < 52 or n > _MAX_LIB_BYTES or data[:4] != b"\x7fELF":
        return False, 0
    ei_class = data[4]
    ei_data = data[5]
    ei_version = data[6]
    if ei_class not in (1, 2) or ei_data not in (1, 2) or ei_version != 1:
        return False, 0
    bits = 64 if ei_class == 2 else 32
    expected_ehsize = 64 if bits == 64 else 52
    if n < expected_ehsize:
        return False, 0
    endian = "<" if ei_data == 1 else ">"
    try:
        header = struct.unpack_from(
            endian + ("HHIQQQIHHHHHH" if bits == 64 else "HHIIIIIHHHHHH"),
            data,
            16,
        )
    except struct.error:
        return False, 0

    e_type, _e_machine, e_version, _e_entry = header[0], header[1], header[2], header[3]
    e_phoff, e_shoff = header[4], header[5]
    e_ehsize, e_phentsize, e_phnum = header[7], header[8], header[9]
    e_shentsize, e_shnum, e_shstrndx = header[10], header[11], header[12]

    if e_type not in (2, 3) or e_version != 1 or e_ehsize != expected_ehsize:
        return False, 0
    if e_phnum >= 0xFFFF or e_phnum > _MAX_ELF_SEGMENTS:
        return False, 0
    sectionless = e_shoff == 0 and e_shnum == 0 and e_shstrndx == 0
    unsupported_sections = e_shoff >= e_ehsize and (e_shnum == 0 or e_shnum > _MAX_ELF_SECTIONS)
    if not sectionless and not unsupported_sections and (e_shnum == 0 or e_shoff == 0 or e_shnum >= 0xFF00):
        return False, 0
    expected_phentsize = 56 if bits == 64 else 32
    expected_shentsize = 64 if bits == 64 else 40
    if e_phnum and e_phentsize != expected_phentsize:
        return False, 0
    if e_shentsize != expected_shentsize and not (sectionless and e_shentsize == 0):
        return False, 0
    if not e_phnum or e_phoff < e_ehsize or e_phoff + e_phentsize * e_phnum > n:
        return False, 0

    ph_fmt = endian + ("IIQQQQQQ" if bits == 64 else "IIIIIIII")
    address_limit = 1 << bits
    loads: list[tuple[int, int, int, int, int]] = []
    load_permissions: dict[int, int] = {}
    dynamic_span: tuple[int, int, int] | None = None
    _charge_elf_work(64 * e_phnum)
    for idx in range(e_phnum):
        ph = struct.unpack_from(ph_fmt, data, e_phoff + idx * e_phentsize)
        p_type = ph[0]
        if p_type not in (1, 2):  # PT_LOAD, PT_DYNAMIC
            continue
        if bits == 64:
            p_offset, p_vaddr, _, p_filesz, p_memsz, p_align = ph[2:]
        else:
            p_offset, p_vaddr, _, p_filesz, p_memsz, _, p_align = ph[1:]
        if (
            p_offset + p_filesz > n
            or p_filesz > p_memsz
            or p_vaddr + p_memsz > address_limit
        ):
            return False, 0
        if p_type == 1:
            p_flags = ph[1] if bits == 64 else ph[6]
            if require_dynamic and p_flags & 0x3 == 0x3:
                return False, -1  # No positive Android role from a writable-executable load.
            if p_align > 1 and (
                p_align & (p_align - 1) or (p_vaddr - p_offset) % p_align
            ):
                return False, 0
            if p_memsz:
                loads.append((p_vaddr, p_offset, p_filesz, p_memsz, p_align))
                load_permissions[p_vaddr] = p_flags
        else:
            if dynamic_span is not None or not p_filesz or p_filesz != p_memsz:
                return False, 0
            dynamic_span = (p_vaddr, p_offset, p_filesz)
    if not any(filesz for _, _, filesz, _, _ in loads):
        return False, 0
    loads.sort()
    previous_end = 0
    for vaddr, _, _, memsz, _ in loads:
        if vaddr < previous_end:
            return False, 0
        previous_end = vaddr + memsz
    if loads:
        # Keep per-segment p_align congruence separate from Android runtime page size (4/16 KiB).
        min_align = min(max(4096, align) for _, _, _, _, align in loads)
        assessed_page_size = False
        for cand_ps in (ps for ps in (4096, 16384) if ps <= min_align):
            previous_page_end = 0
            page_overlap = False
            for vaddr, offset, _, memsz, _ in loads:
                if (vaddr - offset) % cand_ps:
                    break
                page_start = vaddr - vaddr % cand_ps
                if page_start < previous_page_end:
                    page_overlap = True
                previous_page_end = ((vaddr + memsz + cand_ps - 1) // cand_ps) * cand_ps
            else:
                assessed_page_size = True
                if page_overlap:
                    return False, -1
        if not assessed_page_size:
            return False, -1
    if sectionless:
        return False, -1
    if unsupported_sections:
        return (False, -1) if e_shoff + e_shentsize * max(1, e_shnum) <= n else (False, 0)
    if e_shoff + e_shentsize * e_shnum > n:
        return False, 0
    if e_shstrndx == 0 or e_shstrndx >= e_shnum:
        return False, 0

    sh_fmt = endian + ("IIQQQQIIQQ" if bits == 64 else "IIIIIIIIII")
    sections: list[tuple[int, int, int, int, int, int, int]] = []
    _charge_elf_work(128 * e_shnum)
    for idx in range(e_shnum):
        try:
            sh = struct.unpack_from(sh_fmt, data, e_shoff + idx * e_shentsize)
        except struct.error:
            return False, 0
        sh_name, sh_type, sh_flags = sh[0], sh[1], sh[2]
        sh_offset, sh_size, sh_link, sh_entsize = sh[4], sh[5], sh[6], sh[9]
        if sh_type != _SHT_NOBITS and sh_offset + sh_size > n:
            return False, 0
        if sh_link >= e_shnum:
            return False, 0
        sections.append((sh_name, sh_type, sh_flags, sh_offset, sh_size, sh_link, sh_entsize))

    if sections[0][1] != _SHT_NULL:
        return False, 0

    # Check each allocated section once, using the sorted, disjoint load spans.
    section_addresses = [
        struct.unpack_from(sh_fmt, data, e_shoff + idx * e_shentsize)[3]
        for idx in range(e_shnum)
    ]
    loader_allocated = [False] * e_shnum
    loader_executable = [False] * e_shnum
    load_idx = 0
    previous_section_end = 0
    allocated_file_spans: list[tuple[int, int]] = []
    for idx in sorted(range(1, e_shnum), key=section_addresses.__getitem__):
        _, sh_type, sh_flags, sh_offset, sh_size, _, _ = sections[idx]
        if not (sh_flags & _SHF_ALLOC) or sh_flags & _SHF_COMPRESSED:
            continue
        addr = section_addresses[idx]
        if sh_size:
            if addr < previous_section_end:
                return False, 0
            previous_section_end = addr + sh_size
            if sh_type != _SHT_NOBITS:
                allocated_file_spans.append((sh_offset, sh_offset + sh_size))
        while load_idx < len(loads):
            vaddr, offset, filesz, memsz, _ = loads[load_idx]
            if addr < vaddr + memsz:
                break
            load_idx += 1
        if load_idx == len(loads):
            break
        delta = addr - vaddr
        if delta < 0 or delta + sh_size > memsz:
            continue
        p_flags = load_permissions[vaddr]
        if sh_size and ((sh_flags & _SHF_WRITE and not p_flags & 0x2)
                        or (sh_flags & _SHF_EXECINSTR and not p_flags & 0x1)):
            return False, 0
        if sh_type == _SHT_NOBITS:
            loader_allocated[idx] = delta >= filesz
        else:
            loader_allocated[idx] = delta + sh_size <= filesz and sh_offset == offset + delta
            loader_executable[idx] = loader_allocated[idx] and sh_size > 0 and bool(p_flags & 0x1)

    previous_file_end = 0
    for start, end in sorted(allocated_file_spans):
        if start < previous_file_end:
            return False, 0
        previous_file_end = end

    # Require a verified PT_LOAD mapping for nonempty, uncompressed SHF_ALLOC sections.
    for idx, (_, _, sh_flags, _, sh_size, _, _) in enumerate(sections):
        if (
            sh_size
            and sh_flags & 0x2
            and not (sh_flags & _SHF_COMPRESSED)
            and not loader_allocated[idx]
        ):
            return False, 0

    dynsyms = [idx for idx, section in enumerate(sections) if section[1] == _SHT_DYNSYM]
    dynamics = [idx for idx, section in enumerate(sections) if section[1] == _SHT_DYNAMIC]
    bucket_count = 0
    symbol_buckets: list[int] = []
    if require_dynamic and dynamic_span is None:
        return False, -1
    if dynsyms or dynamics or dynamic_span is not None:
        if len(dynsyms) != 1 or len(dynamics) != 1 or dynamic_span is None:
            return False, 0
        sym_idx, dyn_idx = dynsyms[0], dynamics[0]
        _, _, _, sym_offset, sym_size, str_idx, sym_entsize = sections[sym_idx]
        _, str_type, _, _, str_size, _, _ = sections[str_idx]
        _, _, _, dyn_offset, dyn_size, dyn_link, dyn_entsize = sections[dyn_idx]
        sym_entry_size = 24 if bits == 64 else 16
        dyn_entry_size = 16 if bits == 64 else 8
        if (
            str_type != _SHT_STRTAB
            or dyn_link != str_idx
            or not all(loader_allocated[idx] for idx in (sym_idx, str_idx, dyn_idx))
            or not sym_size
            or not str_size
            or (section_addresses[dyn_idx], dyn_offset, dyn_size) != dynamic_span
            or sym_entsize != sym_entry_size
            or dyn_entsize != dyn_entry_size
            or dyn_size % dyn_entry_size
        ):
            return False, 0
        # DT_STRTAB, DT_SYMTAB, DT_STRSZ and DT_SYMENT must describe these sections.
        expected_tags = {
            5: section_addresses[str_idx],
            6: section_addresses[sym_idx],
            10: str_size,
            11: sym_entry_size,
        }
        seen_tags: set[int] = set()
        hash_addr: int | None = None
        gnu_hash_addr: int | None = None
        has_gnu_versioning = False
        tag_fmt = endian + ("QQ" if bits == 64 else "II")
        for idx in range(min(dyn_size // dyn_entry_size, _MAX_SCANNED_DYNAMIC_TAGS)):
            _charge_elf_work(64)
            tag, value = struct.unpack_from(tag_fmt, data, dyn_offset + idx * dyn_entry_size)
            if tag == _DT_NULL:
                break
            if require_dynamic and tag not in {1, 4, 5, 6, 10, 11, 0x6FFFFEF5}:
                # Loader-managed initializers, relocation or other unassessed tables
                # may retain byte provenance, but this verifier cannot award role.
                return False, -1
            if tag == 4:  # DT_HASH (SysV)
                if hash_addr is not None:
                    return False, 0
                hash_addr = value
            elif tag == 0x6FFFFEF5:  # DT_GNU_HASH
                if gnu_hash_addr is not None:
                    return False, 0
                gnu_hash_addr = value
            elif tag in (
                0x6FFFFFF0,  # DT_VERSYM
                0x6FFFFFFC,  # DT_VERDEF
                0x6FFFFFFD,  # DT_VERDEFNUM
                0x6FFFFFFE,  # DT_VERNEED
                0x6FFFFFFF,  # DT_VERNEEDNUM
            ):
                has_gnu_versioning = True
            if tag in expected_tags:
                if tag in seen_tags or value != expected_tags[tag]:
                    return False, 0
                seen_tags.add(tag)
        else:
            return False, -1 if dyn_size // dyn_entry_size > _MAX_SCANNED_DYNAMIC_TAGS else 0
        if seen_tags != expected_tags.keys():
            return False, 0
        if has_gnu_versioning:
            return False, -1
        if gnu_hash_addr is not None:
            if gnu_hash_addr % (bits // 8) or not any(
                vaddr <= gnu_hash_addr and gnu_hash_addr + 16 <= vaddr + filesz
                for vaddr, _, filesz, _, _ in loads
            ):
                return False, 0
        if hash_addr is None:
            if (
                gnu_hash_addr is None
                or sym_size % sym_entry_size
            ):
                return False, 0
            # GNU hash lookup semantics are unassessed.
            return False, -1
        if hash_addr % 4:
            return False, 0

        for vaddr, offset, filesz, _, _ in loads:
            delta = hash_addr - vaddr
            if 0 <= delta and delta + 8 <= filesz:
                if gnu_hash_addr is not None:
                    return False, -1
                bucket_count, chain_count = struct.unpack_from(endian + "II", data, offset + delta)
                available_words = (filesz - delta - 8) // 4
                if (
                    not 0 < bucket_count
                    or not 0 < chain_count
                    or bucket_count + chain_count > available_words
                    or chain_count * sym_entry_size != sym_size
                ):
                    return False, 0
                if max(bucket_count, chain_count) > _MAX_SCANNED_SYMBOLS:
                    return False, -1
                _charge_elf_work(32 * (bucket_count + chain_count))
                buckets_offset = offset + delta + 8
                chains_offset = buckets_offset + 4 * bucket_count
                chains = struct.unpack_from(f"{endian}{chain_count}I", data, chains_offset)
                if any(next_idx >= chain_count for next_idx in chains):
                    return False, 0
                symbol_buckets = [-1] * chain_count
                buckets = struct.unpack_from(f"{endian}{bucket_count}I", data, buckets_offset)
                for bucket_idx, head in enumerate(buckets):
                    cur = head
                    while cur:
                        if cur >= chain_count or symbol_buckets[cur] != -1:
                            return False, 0
                        symbol_buckets[cur] = bucket_idx
                        cur = chains[cur]
                break
        else:
            return False, 0

    # Reject cyclic sh_link chains so pyelftools get_section() cannot recurse indefinitely.
    visit_state = [0] * e_shnum  # 0=unvisited, 1=visiting, 2=done
    for start_idx in range(e_shnum):
        cur = start_idx
        visited_path: list[int] = []
        while cur != 0 and visit_state[cur] == 0:
            visit_state[cur] = 1
            visited_path.append(cur)
            cur = sections[cur][5]
        if cur != 0 and visit_state[cur] == 1:
            return False, 0
        for node in visited_path:
            visit_state[node] = 2

    shstr_type, shstr_flags, shstr_offset, shstr_size = (
        sections[e_shstrndx][1],
        sections[e_shstrndx][2],
        sections[e_shstrndx][3],
        sections[e_shstrndx][4],
    )
    if shstr_type != _SHT_STRTAB or shstr_size == 0 or (shstr_flags & _SHF_COMPRESSED):
        return False, 0

    expected_sym_entsize = 24 if bits == 64 else 16
    expected_dyn_entsize = 16 if bits == 64 else 8
    u32_fmt = endian + "I"
    dyn_fmt = endian + ("QQ" if bits == 64 else "II")
    total_dynsym_entries = 0
    total_dynamic_tags = 0
    total_cstring_bytes = 0

    for sh_name, sh_type, sh_flags, sh_offset, sh_size, sh_link, sh_entsize in sections:
        sec_name_len = _bounded_cstring_len(
            data, shstr_offset, shstr_size, sh_name, _MAX_SECTION_CSTRING_BYTES
        )
        if sec_name_len is None:
            return False, 0
        total_cstring_bytes += sec_name_len + 1
        if total_cstring_bytes > _MAX_TOTAL_CSTRING_BYTES:
            return False, -1

        if sh_type in (_SHT_SYMTAB, _SHT_DYNSYM):
            if (
                sh_entsize != expected_sym_entsize
                or sh_size % expected_sym_entsize != 0
                or (sh_type == _SHT_DYNSYM and (sh_flags & _SHF_COMPRESSED))
            ):
                return False, 0
            if (
                sh_link == 0
                or sections[sh_link][1] != _SHT_STRTAB
                or (sh_type == _SHT_DYNSYM and (sections[sh_link][2] & _SHF_COMPRESSED))
            ):
                return False, 0
            if sh_type == _SHT_DYNSYM:
                sym_str_offset = sections[sh_link][3]
                sym_str_size = sections[sh_link][4]
                sym_count = sh_size // expected_sym_entsize
                if sym_count > _MAX_SCANNED_SYMBOLS - total_dynsym_entries:
                    return False, -1
                _charge_elf_work(64 * sym_count)
                for sym_idx in range(sym_count):
                    if total_dynsym_entries >= _MAX_SCANNED_SYMBOLS:
                        return False, -1
                    total_dynsym_entries += 1
                    entry_offset = sh_offset + sym_idx * expected_sym_entsize
                    if sym_idx == 0 and any(data[entry_offset : entry_offset + expected_sym_entsize]):
                        return False, 0
                    st_name = struct.unpack_from(u32_fmt, data, entry_offset)[0]
                    info_offset = entry_offset + (4 if bits == 64 else 12)
                    st_info, st_other, st_shndx = struct.unpack_from(endian + "BBH", data, info_offset)
                    if st_shndx and st_info >> 4 in (1, 2, 10) and st_other & 3 in (0, 3):
                        if st_shndx < 0xFF00:
                            if st_shndx >= e_shnum or not loader_allocated[st_shndx]:
                                return False, 0
                            if bits == 64:
                                st_value, st_size = struct.unpack_from(endian + "QQ", data, entry_offset + 8)
                            else:
                                st_value, st_size = struct.unpack_from(endian + "II", data, entry_offset + 4)
                            mapped_value = st_value
                            if st_info & 0xF in (2, 10):  # STT_FUNC, STT_GNU_IFUNC
                                if not loader_executable[st_shndx]:
                                    return False, 0
                                if bits == 32 and _e_machine == 40:  # EM_ARM
                                    mapped_value &= ~1  # Bit 0 indicates Thumb state.
                            section_delta = mapped_value - section_addresses[st_shndx]
                            defining_size = sections[st_shndx][4]
                            if (
                                not 0 <= section_delta < defining_size
                                or st_size > defining_size - section_delta
                            ):
                                return False, 0
                        elif st_shndx == 0xFFFF:  # SHN_XINDEX requires a separate index table.
                            return False, 0
                    sym_name_len = _bounded_cstring_len(
                        data,
                        sym_str_offset,
                        sym_str_size,
                        st_name,
                        _MAX_SYMBOL_CSTRING_BYTES,
                    )
                    if sym_name_len is None:
                        return False, 0
                    total_cstring_bytes += sym_name_len + 1
                    if total_cstring_bytes > _MAX_TOTAL_CSTRING_BYTES:
                        return False, -1
                    if (
                        sym_idx != 0
                        and 0 < st_shndx < e_shnum
                        and st_info >> 4 in (1, 2)
                        and st_info & 0xF in (1, 2, 10)
                        and st_other & 3 in (0, 3)
                        and sym_name_len > 0
                    ):
                        if sym_idx >= len(symbol_buckets) or symbol_buckets[sym_idx] == -1:
                            return False, 0
                        name_start = sym_str_offset + st_name
                        name_hash = 0
                        _charge_elf_work(8 * sym_name_len)
                        for byte in data[name_start : name_start + sym_name_len]:
                            name_hash = (name_hash << 4) + byte
                            high_bits = name_hash & 0xF0000000
                            name_hash = (name_hash ^ (high_bits >> 24)) & 0x0FFFFFFF
                        if symbol_buckets[sym_idx] != name_hash % bucket_count:
                            return False, 0
        elif sh_type == _SHT_DYNAMIC:
            if (
                sh_entsize != expected_dyn_entsize
                or sh_size % expected_dyn_entsize != 0
                or (sh_flags & _SHF_COMPRESSED)
            ):
                return False, 0
            if (
                sh_link == 0
                or sections[sh_link][1] != _SHT_STRTAB
                or (sections[sh_link][2] & _SHF_COMPRESSED)
            ):
                return False, 0
            dyn_str_offset = sections[sh_link][3]
            dyn_str_size = sections[sh_link][4]
            tag_count = sh_size // expected_dyn_entsize
            if tag_count > 0:
                saw_dt_null = False
                for tag_idx in range(tag_count):
                    _charge_elf_work(64)
                    if total_dynamic_tags >= _MAX_SCANNED_DYNAMIC_TAGS:
                        return False, -1
                    total_dynamic_tags += 1
                    try:
                        d_tag, d_val = struct.unpack_from(
                            dyn_fmt, data, sh_offset + tag_idx * expected_dyn_entsize
                        )
                    except struct.error:
                        return False, 0
                    if d_tag == _DT_NULL:
                        saw_dt_null = True
                        break
                    if d_tag in _DYNAMIC_STRING_TAGS:
                        dyn_name_len = _bounded_cstring_len(
                            data,
                            dyn_str_offset,
                            dyn_str_size,
                            d_val,
                            _MAX_DYNAMIC_CSTRING_BYTES,
                        )
                        if dyn_name_len is None:
                            return False, 0
                        total_cstring_bytes += dyn_name_len + 1
                        if total_cstring_bytes > _MAX_TOTAL_CSTRING_BYTES:
                            return False, -1
                if not saw_dt_null:
                    return False, 0

    return True, e_shnum


def _strip_compiler_clone_suffixes(name: str) -> str | None:
    """Strip trailing compiler clone suffixes in deterministic linear bounded steps.

    Equivalent to removing the leftmost ``.<marker>(.<ident>)*`` tail without regex
    backtracking, bounded by ``_MAX_SYMBOL_LEN``, ``_MAX_SUFFIX_TOKENS``, and
    ``_MAX_SUFFIX_TOKEN_LEN``. Returns ``None`` if caps are exceeded or nothing remains.
    """
    if not name or len(name) > _MAX_SYMBOL_LEN:
        return None
    end = len(name)
    cut: int | None = None
    tokens_scanned = 0
    while True:
        dot = name.rfind(".", 0, end)
        if dot < 0:
            break
        token = name[dot + 1 : end]
        tokens_scanned += 1
        if tokens_scanned > _MAX_SUFFIX_TOKENS or len(token) > _MAX_SUFFIX_TOKEN_LEN:
            return None
        if not token or not all(ch in _SUFFIX_TOKEN_CHARS for ch in token):
            break
        if token in _COMPILER_CLONE_MARKERS:
            cut = dot
        end = dot
    if cut is None:
        return name
    return name[:cut] or None


def _strip_so_version_suffix(base: str) -> str | None:
    """Strip trailing numeric ``.so.<digits>...`` version segments in linear bounded steps."""
    if not base or len(base) > _MAX_IMPORT_LEN:
        return None
    end = len(base)
    numeric_tokens = 0
    while True:
        dot = base.rfind(".", 0, end)
        if dot < 0:
            return base
        token = base[dot + 1 : end]
        if token and token.isascii() and token.isdigit():
            numeric_tokens += 1
            if (
                numeric_tokens > _MAX_SUFFIX_TOKENS
                or len(token) > _MAX_SUFFIX_TOKEN_LEN
            ):
                return None
            end = dot
            continue
        if token == "so" and numeric_tokens > 0:
            return base[:end]
        return base


def _normalize_export_name(raw: object) -> str | None:
    """Normalize a defined dynamic export name; drop standard/runtime/compiler noise."""
    if isinstance(raw, bytes):
        if len(raw) > _MAX_SYMBOL_CSTRING_BYTES:
            return None
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
    elif isinstance(raw, str):
        if len(raw) > _MAX_SYMBOL_CSTRING_BYTES:
            return None
        text = raw
    else:
        return None
    name = text.strip()
    if (
        not name
        or len(name) > _MAX_SYMBOL_LEN
        or not name.isascii()
        or any(ord(ch) <= 32 or ord(ch) >= 127 for ch in name)
    ):
        return None
    name = name.split("@", 1)[0]
    if not name:
        return None
    stripped = _strip_compiler_clone_suffixes(name)
    if not stripped:
        return None
    if stripped in _STANDARD_EXPORT_NAMES or stripped.startswith(_STANDARD_EXPORT_PREFIXES):
        return None
    return stripped


def _normalize_import_name(raw: object) -> str | None:
    """Normalize a DT_NEEDED library name to lowercase basename without numeric SO version tail."""
    if isinstance(raw, bytes):
        if len(raw) > _MAX_DYNAMIC_CSTRING_BYTES:
            return None
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
    elif isinstance(raw, str):
        if len(raw) > _MAX_DYNAMIC_CSTRING_BYTES:
            return None
        text = raw
    else:
        return None
    base = posixpath.basename(text.strip().replace("\\", "/")).lower()
    if (
        not base
        or len(base) > _MAX_IMPORT_LEN
        or not base.isascii()
        or any(ord(ch) <= 32 or ord(ch) >= 127 for ch in base)
    ):
        return None
    return _strip_so_version_suffix(base)


def _normalize_section_descriptor(
    raw_name: object, sh_type: object, sh_flags: int
) -> str | None:
    """Project an allocated non-noise ELF section onto a stable name:type:flags skeleton."""
    if not (sh_flags & _SHF_ALLOC) or (sh_flags & _SHF_COMPRESSED):
        return None
    if sh_type in _EXCLUDED_SECTION_TYPES:
        return None
    if isinstance(raw_name, bytes):
        if len(raw_name) > _MAX_SECTION_CSTRING_BYTES:
            return None
        try:
            name = raw_name.decode("utf-8")
        except UnicodeDecodeError:
            return None
    elif isinstance(raw_name, str):
        if len(raw_name) > _MAX_SECTION_CSTRING_BYTES:
            return None
        name = raw_name
    else:
        return None
    low = name.strip().lower()
    if (
        not low
        or len(low) > _MAX_SECTION_NAME_LEN
        or not low.isascii()
        or any(ord(ch) <= 32 or ord(ch) >= 127 for ch in low)
    ):
        return None
    if low in _EXCLUDED_SECTION_NAMES or low.startswith(_EXCLUDED_SECTION_PREFIXES):
        return None
    for prefix, canonical in _CANONICAL_SECTION_FAMILIES:
        if low.startswith(prefix):
            low = canonical
            break
    if isinstance(sh_type, str):
        norm_type = sh_type
    elif isinstance(sh_type, int) and not isinstance(sh_type, bool):
        norm_type = f"SHT_0x{sh_type:x}"
    else:
        return None
    flags = "A"
    if sh_flags & _SHF_WRITE:
        flags += "W"
    if sh_flags & _SHF_EXECINSTR:
        flags += "X"
    return f"{low}:{norm_type}:{flags}"


def _symbol_visibility(st_other: object) -> str | None:
    if isinstance(st_other, Mapping):
        vis = st_other.get("visibility")
        return vis if isinstance(vis, str) else None
    if isinstance(st_other, int) and not isinstance(st_other, bool):
        return {
            0: "STV_DEFAULT",
            1: "STV_INTERNAL",
            2: "STV_HIDDEN",
            3: "STV_PROTECTED",
        }.get(st_other & 0x3)
    vis = getattr(st_other, "visibility", None)
    return vis if isinstance(vis, str) else None


def _read_pinned_original(stream: BinaryIO) -> bytes:
    before = os.fstat(stream.fileno())
    if (
        not stat.S_ISREG(before.st_mode) or before.st_size > _MAX_RECOMPUTE_APK_BYTES
    ):
        raise NativeRecomputeError("original APK is not a bounded, stable regular file")
    raw = read_limited(stream, _MAX_RECOMPUTE_APK_BYTES)
    after = os.fstat(stream.fileno())
    if (
        not os.path.samestat(before, after) or len(raw) != before.st_size
        or (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
        != (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    ):
        raise NativeRecomputeError("original APK changed while reading")
    return raw


def _read_original_apk(path: Path) -> bytes:
    absolute = path.absolute()
    if os.name == "nt":
        from fxapk.core.atomic import open_windows_leaf_read, pin_windows_directory

        try:
            # Anchor to the verified local device, then reject reparse points at
            # each handle-relative parent and at the leaf, before any data read.
            with pin_windows_directory(absolute.parent) as parent:
                with open_windows_leaf_read(parent, absolute.name) as stream:
                    return _read_pinned_original(stream)
        except ValueError as exc:
            raise NativeRecomputeError("unsafe original APK path") from exc

    if not sys.platform.startswith("linux"):
        raise NativeRecomputeError("original APK verification is supported only on Linux and Windows")
    from fxapk.core.subpoena_return import (
        _open_posix_nofollow_directory,
        _open_posix_regular_data,
        _posix_mount_id,
        _require_posix_local_paths,
    )

    try:
        accepted = _require_posix_local_paths((absolute,))
        parent_fd = _open_posix_nofollow_directory(absolute.parent)
        try:
            mount = _posix_mount_id(parent_fd)
            if mount not in accepted:
                raise NativeRecomputeError("unsafe original APK mount")
            fd = _open_posix_regular_data(
                parent_fd, absolute.name, limit=_MAX_RECOMPUTE_APK_BYTES, expected_mount=mount,
            )
            with os.fdopen(fd, "rb") as stream:
                return _read_pinned_original(stream)
        finally:
            os.close(parent_fd)
    except OSError as exc:
        raise NativeRecomputeError("unsafe or unreadable original APK path") from exc


def _original_zip_directory(raw: bytes) -> tuple[int, int]:
    # Plain single-disk ZIP only. Bound directory bytes before ZipFile builds its index.
    marker = raw.rfind(b"\x50\x4b\x05\x06", max(0, len(raw) - 65557))
    if marker < 0 or marker + 22 > len(raw):
        raise NativeRecomputeError("unrecognized original APK directory")
    disk, directory_disk, local, total, size, offset, comment = struct.unpack_from("<4H2IH", raw, marker + 4)
    if (
        disk or directory_disk or local != total or total > _MAX_RECOMPUTE_MEMBERS
        or size > _MAX_RECOMPUTE_CENTRAL_BYTES or offset + size != marker or marker + 22 + comment != len(raw)
        or (marker >= 20 and raw[marker - 20 : marker - 16] == b"\x50\x4b\x06\x07")
    ):
        raise NativeRecomputeError("unsupported or oversized original APK directory")
    return total, offset


def _verified_member_span(raw: bytes, member: zipfile.ZipInfo, boundary: int) -> tuple[int, int]:
    """Confirm archive ownership of every local member without decompressing it."""
    offset = member.header_offset
    if offset < 0 or offset + 30 > boundary:
        raise NativeRecomputeError("member header outside its archive span")
    tag, _version, flags, method, _time, _date, crc, compressed, decoded, names, extra = (
        struct.unpack_from("<4s5H3I2H", raw, offset)
    )
    begin = offset + 30 + names + extra
    end = begin + member.compress_size
    if names > 2048 or end > boundary or begin > end:
        raise NativeRecomputeError("member extent exceeds its archive span")
    name_bytes = raw[offset + 30 : offset + 30 + names]
    encoding = "utf-8" if flags & 0x800 else "cp437"
    if (
        tag != b"\x50\x4b\x03\x04" or flags != member.flag_bits or method != member.compress_type
        or member.filename != member.orig_filename or name_bytes != member.filename.encode(encoding)
    ):
        raise NativeRecomputeError("member headers or span disagree")
    expected = (member.CRC, member.compress_size, member.file_size)
    if flags & 8:
        if any(value not in (0, target) for value, target in zip((crc, compressed, decoded), expected, strict=True)):
            raise NativeRecomputeError("native member descriptor metadata mismatch")
        marker_size = 4 if raw[end : end + 4] == b"\x50\x4b\x07\x08" else 0
        if end + marker_size + 12 > boundary or struct.unpack_from("<3I", raw, end + marker_size) != expected:
            raise NativeRecomputeError("native member descriptor mismatch")
    elif (crc, compressed, decoded) != expected:
        raise NativeRecomputeError("member size or CRC metadata mismatch")
    return begin, end


def _verified_native_member(raw: bytes, member: zipfile.ZipInfo, span: tuple[int, int]) -> bytes:
    """Decode only a preflighted member's exact, bounded immutable span."""
    begin, end = span
    if member.compress_type == zipfile.ZIP_STORED:
        if end - begin != member.file_size:
            raise NativeRecomputeError("stored member size mismatch")
        data = raw[begin:end]
    else:
        stream = zlib.decompressobj(-zlib.MAX_WBITS)
        data = stream.decompress(memoryview(raw)[begin:end], member.file_size + 1)
        if not stream.eof or stream.unused_data or stream.unconsumed_tail:
            raise NativeRecomputeError("native member compression did not terminate within its verified span")
    if len(data) != member.file_size or zlib.crc32(data) != member.CRC:
        raise NativeRecomputeError("native member decoded length or CRC mismatch")
    return data


_APK_LIB_PATH = re.compile(r"lib/([a-z0-9_-]+)/lib[^/]+\.so\Z")
_ANDROID_ELF_ABIS = {
    "arm64-v8a": (2, 183), "armeabi-v7a": (1, 40), "armeabi": (1, 40),
    "x86": (1, 3), "x86_64": (2, 62), "mips": (1, 8), "mips64": (2, 8), "riscv64": (2, 243),
}


def _member_has_android_native_role(name: str, payload: bytes) -> bool:
    matched = _APK_LIB_PATH.fullmatch(name)
    abi = _ANDROID_ELF_ABIS.get(matched[1]) if matched else None
    if abi is None or len(payload) < 20 or payload[:4] != b"\x7fELF" or payload[5] != 1:
        return False
    elf_type, machine = struct.unpack_from("<HH", payload, 16)
    return elf_type == 3 and (payload[4], machine) == abi


def _preflight_manifest_work(data: bytes) -> None:
    """Bound tree allocations before the Android binary XML parser is invoked."""
    if len(data) < 36:
        raise NativeRecomputeError("binary Android manifest is truncated")
    kind, header, size = struct.unpack_from("<HHI", data, 8)
    count, styles, flags, strings_at, _ = struct.unpack_from("<5I", data, 16)
    if (
        kind != 1 or header != 28 or size > len(data) - 8 or not 1 <= count <= 16384
        or styles or not header + 4 * count <= strings_at < size
    ):
        raise NativeRecomputeError("binary Android manifest string pool is unsupported")
    max_string = 1
    for index in range(count):
        offset = 8 + strings_at + struct.unpack_from("<I", data, 36 + 4 * index)[0]
        pool_end = 8 + size
        if offset + 2 > pool_end:
            raise NativeRecomputeError("binary Android manifest has an invalid string offset")
        if flags & 0x100:
            start = offset + (2 if data[offset] & 0x80 else 1)
            if start + 2 > pool_end:
                raise NativeRecomputeError("binary Android manifest string is truncated")
            first = data[start]
            width = 2 if first & 0x80 else 1
            length = ((first & 0x7F) << 8) | data[start + 1] if width == 2 else first
            end = start + width + length + 1
            decoded_cap = 4 * length
        else:
            length = struct.unpack_from("<H", data, offset)[0]
            if length & 0x8000:
                raise NativeRecomputeError("binary Android manifest string budget exceeded")
            end = offset + 2 * length + 4
            decoded_cap = 4 * length
        if end > pool_end or decoded_cap > 64 * 1024:
            raise NativeRecomputeError("binary Android manifest string budget exceeded")
        max_string = max(max_string, decoded_cap)
    pos = 8 + size
    nodes = references = 0
    while pos < len(data):
        if pos + 8 > len(data):
            raise NativeRecomputeError("binary Android manifest chunk is truncated")
        kind, header, size = struct.unpack_from("<HHI", data, pos)
        if not 8 <= header <= size or pos + size > len(data) or kind not in {0x180, 0x100, 0x101, 0x102, 0x103, 0x104}:
            raise NativeRecomputeError("binary Android manifest chunk is unsupported")
        nodes += 1
        references += 4
        if kind == 0x102:
            if header != 16 or size < 36:
                raise NativeRecomputeError("binary Android manifest element is truncated")
            start, width, attrs = struct.unpack_from("<HHH", data, pos + 24)
            if start < 20 or width != 20 or 16 + start + width * attrs > size:
                raise NativeRecomputeError("binary Android manifest attributes exceed their chunk")
            references += 5 * attrs
        if nodes > 4096 or references > 20000 or references * max_string > 8 * 1024 * 1024:
            raise NativeRecomputeError("binary Android manifest expansion budget exceeded")
        pos += size


def _verify_original_manifest(
    raw: bytes, members: list[zipfile.ZipInfo], spans: dict[int, tuple[int, int]],
) -> bool | None:
    """Validate only the bounded manifest envelope; extraction policy remains unknown."""
    manifest = next((member for member in members if member.filename == "AndroidManifest.xml"), None)
    if (
        manifest is None or not 0 < manifest.file_size <= 512 * 1024
        or manifest.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
        or manifest.flag_bits & ~(0x80E if manifest.compress_type == zipfile.ZIP_DEFLATED else 0x808)
        or stat.S_ISLNK(manifest.external_attr >> 16)
    ):
        raise NativeRecomputeError("original APK manifest is missing or unsupported")
    data = _verified_native_member(raw, manifest, spans[manifest.header_offset])
    if len(data) < 8 or not data.startswith(b"\x03\x00\x08\x00") or int.from_bytes(data[4:8], "little") != len(data):
        raise NativeRecomputeError("original APK requires a binary Android manifest")
    _preflight_manifest_work(data)
    # A bounded binary envelope does not establish Android's interpreted
    # extraction policy. Do not construct a tree or simulate the loader.
    return None


def recompute_original_native(
    paths: list[Path],
) -> tuple[dict[str, dict[tuple[str, str | None], frozenset[str]]], frozenset[tuple[str, str]]]:
    """Return verified member observations and the unassessed (APK SHA, member SHA) pairs."""
    if len(paths) > _MAX_RECOMPUTE_APKS:
        raise NativeRecomputeError("too many original APKs")
    work = _ElfWork(_MAX_APK_ELF_WORK)
    remaining = _MAX_RECOMPUTE_NATIVE_BYTES
    from fxapk.core.linkage import VerifiedNativeMeasurements

    measured = VerifiedNativeMeasurements()
    unassessed: set[tuple[str, str]] = set()
    try:
        for path in paths:
            raw = _read_original_apk(path)
            apk_sha = hashlib.sha256(raw).hexdigest()
            if apk_sha in measured:
                continue
            expected_count, central_offset = _original_zip_directory(raw)
            observations: dict[str, str | None] = {}
            positive_locations: set[str] = set()
            direct_locations: set[str] = set()
            loadable_bytes: set[str] = set()
            aliases: dict[str, set[str]] = {}
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                entries = archive.infolist()
                if any(member.volume != 0 for member in entries):
                    raise NativeRecomputeError("multi-disk member is not supported")
                if len(entries) != expected_count or len({member.filename for member in entries}) != len(entries):
                    raise NativeRecomputeError("ambiguous original APK directory")
                offsets = sorted(member.header_offset for member in entries)
                if len(set(offsets)) != len(offsets) or any(not 0 <= offset < central_offset for offset in offsets):
                    raise NativeRecomputeError("ambiguous original APK member spans")
                boundaries = dict(zip(offsets, (offsets[1:] + [central_offset])[:len(offsets)], strict=True))
                spans = {member.header_offset: _verified_member_span(raw, member, boundaries[member.header_offset])
                         for member in entries}
                native = [
                    member for member in entries
                    if member.filename.lower().endswith(".so") or member.orig_filename.lower().endswith(".so")
                ]
                if len(native) > _MAX_LIBS:
                    raise NativeRecomputeError("too many native members in original APK")
                for member in sorted(native, key=lambda item: item.filename):
                    if (
                        len(member.filename) > 512 or member.orig_filename != member.filename
                        or _RECOMPUTE_SO.fullmatch(member.filename) is None
                        or any(part in {".", ".."} for part in member.filename.split("/"))
                    ):
                        raise NativeRecomputeError("original APK includes a native name that cannot be assessed")
                    supported_flags = (0x800 | 0x008) | (0x006 if member.compress_type == zipfile.ZIP_DEFLATED else 0)
                    if member.flag_bits & ~supported_flags:
                        raise NativeRecomputeError("unsupported native member flags")
                    if (
                        member.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
                        or stat.S_ISLNK(member.external_attr >> 16)
                        or not 0 < member.file_size <= min(_MAX_LIB_BYTES, remaining)
                    ):
                        raise NativeRecomputeError("unverified or oversized native member")
                    data = _verified_native_member(raw, member, spans[member.header_offset])
                    remaining -= len(data)
                    digest = hashlib.sha256(data).hexdigest()
                    aliases.setdefault(digest, set()).add(posixpath.basename(member.filename).lower())
                    if _member_has_android_native_role(member.filename, data):
                        positive_locations.add(digest)
                        if member.compress_type == zipfile.ZIP_STORED and spans[member.header_offset][0] % 16384 == 0:
                            direct_locations.add(digest)
                    if digest in observations:
                        continue
                    if work.remaining <= 0:
                        raise NativeRecomputeError("ELF work budget exhausted")
                    token = _elf_work.set(work)
                    try:
                        fingerprint, status = compute_elf_struct_fingerprint(data)
                        if status != "malformed" and _validate_elf_structure(data, require_dynamic=True)[0]:
                            loadable_bytes.add(digest)
                    except _ElfWorkExhausted as exc:
                        raise NativeRecomputeError("ELF work budget exhausted") from exc
                    finally:
                        _elf_work.reset(token)
                    if work.exhausted:
                        raise NativeRecomputeError("ELF work budget exhausted")
                    if status not in {"ok", "generic_only"}:
                        unassessed.add((apk_sha, digest))
                    observations[digest] = fingerprint if status == "ok" else None
                extract_native = _verify_original_manifest(raw, entries, spans)
            if extract_native is not True:
                positive_locations.intersection_update(direct_locations if extract_native is False else ())
            positive_locations.intersection_update(loadable_bytes)
            for digest, fingerprint in observations.items():
                if fingerprint is not None and digest not in positive_locations:
                    unassessed.add((apk_sha, digest))
            # An APK snapshot verifies member bytes, not that Android can or did load them.
            # Keep the observations for independent review and exclusions, not positive role.
            measured.positive_bytes[apk_sha] = frozenset()
            measured[apk_sha] = {
                (digest, fingerprint): frozenset(aliases[digest])
                for digest, fingerprint in observations.items()
            }
    except (OSError, UnicodeError, zipfile.BadZipFile, RuntimeError, NotImplementedError, zlib.error) as exc:
        raise NativeRecomputeError("could not safely read original APK") from exc
    return measured, frozenset(unassessed)


def compute_elf_struct_fingerprint(data: bytes) -> tuple[str | None, str]:
    """Deterministically compute a defensive ELF structural SHA-256.

    Returns ``(struct_sha256, status)`` where ``status`` is one of:
      - ``"ok"``: valid ELF parsed via optional pyelftools with non-generic structural signature
      - ``"unavailable"``: optional pyelftools absent or unusable (never guesses)
      - ``"malformed"``: non-ELF, truncated, or fails defensive ELF header/table/parse checks
      - ``"generic_only"``: valid ELF with no non-standard defined JNI/business export signature
    """
    # ELF identification is independent of the optional parser.
    if len(data) < 52 or data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2) or data[6] != 1:
        return None, "malformed"
    elftools = _load_elftools()
    if elftools is None:
        return None, "unavailable"
    elf_file_cls, symtab_cls, dynamic_cls, elf_error_cls = elftools

    try:
        ok, shnum = _validate_elf_structure(data)
    except _ElfWorkExhausted:
        return None, "unavailable"
    if (ok, shnum) == (False, -1):
        return None, "unavailable"
    if not ok:
        return None, "malformed"

    exports: set[str] = set()
    imports: set[str] = set()
    sections: set[str] = set()
    scanned_symbols = 0
    scanned_tags = 0
    scanned_name_bytes = 0

    try:
        elf = elf_file_cls(io.BytesIO(data))
        get_header = getattr(elf, "_get_section_header", None)
        get_name = getattr(elf, "_get_section_name", None)
        if not callable(get_header) or not callable(get_name):
            return None, "unavailable"
        if shnum > _MAX_ELF_SECTIONS:
            return None, "malformed"
        for index in range(shnum):
            _charge_elf_work(64 + _MAX_SECTION_CSTRING_BYTES)
            header = get_header(index)
            if not isinstance(header, Mapping):
                return None, "malformed"
            sh_type = header["sh_type"]
            sh_flags = int(header["sh_flags"])
            raw_sec_name = get_name(header)
            if isinstance(raw_sec_name, (str, bytes)):
                scanned_name_bytes += len(raw_sec_name) + 1
                if scanned_name_bytes > _MAX_TOTAL_CSTRING_BYTES:
                    return None, "unavailable"
            if int(header["sh_size"]) > 0:
                desc = _normalize_section_descriptor(raw_sec_name, sh_type, sh_flags)
                if desc is not None:
                    sections.add(desc)

            is_dynsym = sh_type in ("SHT_DYNSYM", _SHT_DYNSYM)
            is_dynamic = sh_type in ("SHT_DYNAMIC", 6)
            if not (is_dynsym or is_dynamic):
                continue
            section = elf.get_section(index)
            if not isinstance(section, symtab_cls if is_dynsym else dynamic_cls):
                return None, "unavailable"
            if is_dynsym and isinstance(section, symtab_cls):
                sym_entsize = int(section["sh_entsize"])
                sym_size = int(section["sh_size"])
                if sym_entsize <= 0 or sym_size < 0 or sym_size % sym_entsize != 0:
                    return None, "malformed"
                sym_count = sym_size // sym_entsize
                if scanned_symbols + sym_count > _MAX_SCANNED_SYMBOLS:
                    return None, "unavailable"
                sym_iter = iter(section.iter_symbols())
                for sym_index in range(sym_count):
                    if scanned_symbols >= _MAX_SCANNED_SYMBOLS:
                        return None, "unavailable"
                    _charge_elf_work(64 + _MAX_SYMBOL_CSTRING_BYTES)
                    symbol = next(sym_iter, None)
                    if symbol is None:
                        return None, "malformed"
                    scanned_symbols += 1
                    if sym_index == 0:
                        continue
                    shndx = symbol["st_shndx"]
                    if isinstance(shndx, bool) or not isinstance(shndx, int):
                        continue
                    if shndx <= 0 or shndx >= shnum:
                        if shndx >= shnum:
                            return None, "malformed"
                        continue
                    st_info = symbol["st_info"]
                    if not isinstance(st_info, Mapping):
                        continue
                    if st_info.get("bind") not in _EXPORTED_BINDS:
                        continue
                    if st_info.get("type") not in _EXPORTED_TYPES:
                        continue
                    if _symbol_visibility(symbol["st_other"]) not in _EXPORTED_VISIBILITIES:
                        continue
                    raw_sym_name = symbol.name
                    if isinstance(raw_sym_name, (str, bytes)):
                        scanned_name_bytes += len(raw_sym_name) + 1
                        if scanned_name_bytes > _MAX_TOTAL_CSTRING_BYTES:
                            return None, "unavailable"
                    norm_export = _normalize_export_name(raw_sym_name)
                    if norm_export is not None:
                        exports.add(norm_export)
            elif is_dynamic and isinstance(section, dynamic_cls):
                dyn_entsize = int(section["sh_entsize"])
                dyn_size = int(section["sh_size"])
                if dyn_entsize <= 0 or dyn_size < 0 or dyn_size % dyn_entsize != 0:
                    return None, "malformed"
                section_capacity = dyn_size // dyn_entsize
                if section_capacity == 0:
                    continue
                tag_iter = iter(section.iter_tags())
                saw_dt_null = False
                for _ in range(section_capacity):
                    if scanned_tags >= _MAX_SCANNED_DYNAMIC_TAGS:
                        return None, "unavailable"
                    _charge_elf_work(64 + _MAX_DYNAMIC_CSTRING_BYTES)
                    tag = next(tag_iter, None)
                    if tag is None:
                        break
                    scanned_tags += 1
                    d_tag = tag.entry.d_tag
                    if d_tag == "DT_NEEDED":
                        raw_needed = getattr(tag, "needed", None)
                        if isinstance(raw_needed, (str, bytes)):
                            scanned_name_bytes += len(raw_needed) + 1
                            if scanned_name_bytes > _MAX_TOTAL_CSTRING_BYTES:
                                return None, "unavailable"
                        norm_import = _normalize_import_name(raw_needed)
                        if norm_import is not None:
                            imports.add(norm_import)
                    elif d_tag in ("DT_NULL", _DT_NULL):
                        saw_dt_null = True
                        break
                if not saw_dt_null:
                    return None, "malformed"
    except _ElfWorkExhausted:
        return None, "unavailable"
    except (
        elf_error_cls,
        struct.error,
        IndexError,
        KeyError,
        ValueError,
        OverflowError,
        TypeError,
        OSError,
        RecursionError,
    ):
        logger.debug("[native_fingerprint] ELF 结构解析失败（malformed）", exc_info=True)
        return None, "malformed"

    if (
        len(exports) > _MAX_EXPORTS
        or len(imports) > _MAX_IMPORTS
        or len(sections) > _MAX_SECTIONS
    ):
        return None, "unavailable"

    if not exports:
        return None, "generic_only"

    payload = {
        "v": _STRUCT_SCHEMA_VERSION,
        "exports": sorted(exports),
        "imports": sorted(imports),
        "sections": sorted(sections),
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    return hashlib.sha256(canonical).hexdigest(), "ok"


def _read_bounded_so(
    ctx: BoundedReadContext,
    path: str,
    analyzer_name: str,
    *,
    max_bytes: int = _MAX_LIB_BYTES,
) -> tuple[bytes | None, bool, int]:
    """Read a .so under guaranteed bounded archive reads and declared/measured limits.

    Returns ``(data, attempted_read, charged_bytes)``. ``attempted_read`` is True
    whenever ``read_file_bounded`` is invoked, allowing callers to bound attempted
    reads independently of unique outputs. When extraction fails and exact failed
    work is unknown, conservatively charges the full allowed per-call ``cap``
    (never the untrusted ZIP declaration) so the aggregate budget cannot be bypassed.
    """
    cap = min(_MAX_LIB_BYTES, max_bytes)
    if cap <= 0:
        return None, False, 0

    try:
        declared = ctx.original_declared_size(path)
    except Exception:  # noqa: BLE001 — fail closed on bounded context error
        logger.debug("[%s] 查 .so 原始声明大小失败，跳过：%s", analyzer_name, path, exc_info=True)
        return None, False, 0
    if isinstance(declared, bool) or not isinstance(declared, int) or declared <= 0:
        logger.debug("[%s] .so 缺失或非法声明大小，跳过：%s", analyzer_name, path)
        return None, False, 0
    if declared > cap:
        logger.debug(
            "[%s] 跳过超大 .so（声明 %d 字节 > %d 上限，不读）：%s",
            analyzer_name,
            declared,
            cap,
            path,
        )
        return None, False, 0
    try:
        data, reason = ctx.read_file_bounded(path, cap)
    except Exception:  # noqa: BLE001 — 单库读失败不影响其余
        logger.debug("[%s] 有界读 .so 失败，跳过：%s", analyzer_name, path, exc_info=True)
        return None, True, cap
    if reason == "actual_over_cap":
        logger.debug(
            "[%s] 跳过 .so（实际解压超 %d 字节上限）：%s",
            analyzer_name,
            cap,
            path,
        )
        return None, True, cap
    if reason is not None or not isinstance(data, bytes) or not data or len(data) > cap:
        logger.debug(
            "[%s] 跳过 .so（有界读未通过：%s）：%s",
            analyzer_name,
            reason or "empty_or_oversize",
            path,
        )
        return None, True, cap
    if len(data) != declared:
        return None, True, cap
    return data, True, len(data)


def _read_legacy_byte_so(
    ctx: "AnalysisContext",
    path: str,
    analyzer_name: str,
    *,
    max_bytes: int = _MAX_LIB_BYTES,
) -> tuple[bytes | None, bool, int]:
    """Legacy byte-only read for contexts without ``BoundedReadContext``.

    Preserves existing byte SHA-256 compatibility for lightweight test contexts only;
    callers must not feed these bytes into structural ELF parsing.
    """
    cap = min(_MAX_LIB_BYTES, max_bytes)
    if cap <= 0:
        return None, False, 0

    try:
        declared = ctx.declared_size(path)
    except Exception:  # noqa: BLE001 — 访问器异常不阻断，退回读后判长
        logger.debug("[%s] 查 .so 声明大小失败：%s", analyzer_name, path, exc_info=True)
        declared = None
    if declared is not None:
        if isinstance(declared, bool) or not isinstance(declared, int) or declared <= 0:
            logger.debug("[%s] 跳过非法声明大小 .so：%s", analyzer_name, path)
            return None, False, 0
        if declared > cap:
            logger.debug(
                "[%s] 跳过超大 .so（声明 %d 字节 > %d 上限，不读）：%s",
                analyzer_name,
                declared,
                cap,
                path,
            )
            return None, False, 0
    read_bounded = getattr(ctx, "read_file_bounded", None)
    if not callable(read_bounded):
        logger.debug("[%s] 跳过 .so（上下文缺少有界读能力，不读）：%s", analyzer_name, path)
        return None, False, 0
    try:
        result = read_bounded(path, cap)
    except Exception:  # noqa: BLE001 — 单库读失败不影响其余
        logger.debug("[%s] 有界读 .so 失败，跳过：%s", analyzer_name, path, exc_info=True)
        return None, True, cap
    if not isinstance(result, tuple) or len(result) != 2:
        logger.debug("[%s] 跳过 .so（有界读返回值异常）：%s", analyzer_name, path)
        return None, True, cap
    data, reason = result
    if reason == "actual_over_cap":
        logger.debug(
            "[%s] 跳过 .so（实际解压超 %d 字节上限）：%s",
            analyzer_name,
            cap,
            path,
        )
        return None, True, cap
    if reason is not None or not isinstance(data, bytes) or not data or len(data) > cap:
        logger.debug(
            "[%s] 跳过 .so（有界读未通过：%s）：%s",
            analyzer_name,
            reason or "empty_or_oversize",
            path,
        )
        return None, True, cap
    if declared is not None and len(data) != declared:
        return None, True, cap
    return data, True, len(data)


class NativeFingerprintAnalyzer(BaseAnalyzer):
    """对 App .so 逐个算 sha256 与防御性结构哈希 → meta["native_lib_hashes"]，仅供候选召回。"""

    name: str = "native_fingerprint"
    meta_key_categories = {
        'native_lib_hashes': 'record',
        'native_alias_coverage': 'record',
        'native_struct_budget_exhausted': 'coverage',
        'native_structure_unavailable': 'coverage',
    }
    meta_keys = frozenset(meta_key_categories)
    requires: list[str] = ["apk"]  # Android 专属

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)
        hashes: list[dict[str, object]] = []
        seen: dict[str, dict[str, object]] = {}
        inspected_paths = 0
        attempted_reads = 0
        bytes_budget_used = 0
        elf_work = _ElfWork(_MAX_APK_ELF_WORK)
        alias_coverage_incomplete = False
        from fxapk.core.corpus import NATIVE_ALIAS_LIMIT, native_anchor_weakness, native_measured_aliases

        aliases_by_sha: dict[str, set[str]] = {}
        alias_overflow: set[str] = set()

        # 全 .so 完整路径（**不按 basename 塌缩**：同名多 ABI 变体字节不同、须各自哈希）。稳定排序、确定性。
        for path in collect_so_paths(ctx, self.name):
            if (
                len(hashes) >= _MAX_LIBS
                or inspected_paths >= _MAX_SCANNED_SO_PATHS
                or attempted_reads >= _MAX_ATTEMPTED_READS
                or bytes_budget_used >= _MAX_TOTAL_READ_BYTES
            ):
                alias_coverage_incomplete = True
                break
            inspected_paths += 1
            remaining_bytes = _MAX_TOTAL_READ_BYTES - bytes_budget_used
            read_limit = min(_MAX_LIB_BYTES, remaining_bytes)
            if isinstance(ctx, BoundedReadContext):
                data, attempted, charged = _read_bounded_so(
                    ctx,
                    path,
                    self.name,
                    max_bytes=read_limit,
                )
                bounded_guaranteed = True
            else:
                data, attempted, charged = _read_legacy_byte_so(
                    ctx,
                    path,
                    self.name,
                    max_bytes=read_limit,
                )
                bounded_guaranteed = False
            if attempted:
                attempted_reads += 1
            if charged > 0:
                bytes_budget_used += charged
            basename = posixpath.basename(path.replace("\\", "/"))
            if data is None:
                # Without bytes, no basename can prove it is not an alias of a measured file.
                alias_coverage_incomplete = True
                continue
            sha = hashlib.sha256(data).hexdigest()
            names, invalid_alias = native_measured_aliases({"name": basename})
            aliases = aliases_by_sha.get(sha, set()) | names
            if len(aliases) > NATIVE_ALIAS_LIMIT:
                alias_overflow.add(sha)
            if invalid_alias or not names or sha in alias_overflow:
                alias_coverage_incomplete = True
            aliases_by_sha[sha] = set(sorted(aliases)[:NATIVE_ALIAS_LIMIT])
            if sha in seen:
                record = seen[sha]
                current_name = str(record["name"])
                if basename != current_name and native_anchor_weakness(basename):
                    if basename < current_name or not native_anchor_weakness(current_name):
                        record["name"] = basename
                continue
            if bounded_guaranteed and elf_work.remaining > 0:
                token = _elf_work.set(elf_work)
                try:
                    struct_sha256, struct_status = compute_elf_struct_fingerprint(data)
                finally:
                    _elf_work.reset(token)
            elif bounded_guaranteed:
                elf_work.exhausted = True
                struct_sha256, struct_status = None, "unavailable"
            else:
                # A compatibility read has no original-member verification contract.
                alias_coverage_incomplete = True
                struct_sha256, struct_status = None, "unavailable"
            if bounded_guaranteed and struct_status == "unavailable":
                result.meta["native_structure_unavailable"] = True
            record = {
                "name": basename,
                "sha256": sha,
                "size": len(data),
                "struct_sha256": struct_sha256,
                "struct_status": struct_status,
                "struct_schema": _STRUCT_SCHEMA_VERSION,
            }
            seen[sha] = record
            hashes.append(record)

        for sha, aliases in aliases_by_sha.items():
            if sha in alias_overflow:
                seen[sha]["native_aliases_overflow"] = True
            if len(aliases) > 1:
                seen[sha]["native_aliases"] = sorted(aliases)
        if alias_coverage_incomplete:
            result.meta['native_alias_coverage'] = 'incomplete'
            for record in hashes:
                record["alias_coverage"] = "incomplete"
                struct_digest = record["struct_sha256"]
                if (
                    record["struct_status"] == "ok"
                    and record["struct_schema"] == _STRUCT_SCHEMA_VERSION
                    and isinstance(struct_digest, str)
                    and len(struct_digest) == 64
                    and all(char in "0123456789abcdef" for char in struct_digest)
                ):
                    record["struct_exclusion_sha256"] = struct_digest
                record["struct_sha256"] = None
                if record["struct_status"] == "ok":
                    record["struct_status"] = "unavailable"

        # 按 sha256 稳定排序（可复现，与采集顺序无关）。
        hashes.sort(key=lambda h: str(h["sha256"]))
        if elf_work.exhausted:
            result.meta["native_struct_budget_exhausted"] = True
        result.meta["native_lib_hashes"] = hashes
        logger.info("[%s] 指纹化 .so %d 个", self.name, len(hashes))
        return result

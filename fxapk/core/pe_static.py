"""Bounded, pure-stdlib static parser for untrusted Windows PE32 / PE32+ images.

Nothing is executed, relocated or loaded: only the DOS/COFF/optional headers, the section
table and selected data directories (imports, exports, debug, resources, Authenticode,
.NET CLI metadata) are read, each under a fixed budget. Values are preserved verbatim (no
redaction). Authenticode certificates are delegated to :mod:`fxapk.core.cms_pkcs7` and are
never trust-verified. The only non-SHA-256 digest is the Mandiant-compatible ``imphash``
(an MD5 interoperability fingerprint, not a security control). Ordinal imports render as
``ord<N>`` (pefile's bundled ws2_32/oleaut32 ordinal-name tables are not reproduced).
Results are leads for review, not proof of behaviour.
"""

from __future__ import annotations

import copy
import hashlib
import logging
import math
import re
import struct
import xml.parsers.expat as _expat
from collections import Counter
from dataclasses import asdict, dataclass, field, fields
from typing import Any, Callable

from fxapk.core import authenticode, cms_pkcs7, gobuildinfo
from fxapk.core.models import CertInfo

logger = logging.getLogger(__name__)

MAX_PE_BYTES = 256 * 1024 * 1024
MAX_SECTIONS = 96
MAX_IMPORT_DLLS = 256
MAX_IMPORTS_PER_DLL = 4096
MAX_TOTAL_IMPORTS = 16_384
MAX_EXPORTS = 8192
MAX_DEBUG_ENTRIES = 64
MAX_RESOURCE_DEPTH = 4
MAX_RESOURCE_ENTRIES = 4096
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_MANIFEST_DEPTH = 32
MAX_VERSION_BYTES = 2 * 1024 * 1024
MAX_CMS_BLOB_BYTES = 16 * 1024 * 1024
MAX_WIN_CERTS = 16
MAX_STRINGS = 40_000
MAX_STRING_LEN = 2048
MAX_STRING_BYTES_TOTAL = 8 * 1024 * 1024
MAX_SECTION_SCAN_BYTES = 16 * 1024 * 1024
GO_BUILDINFO_HEAD_BYTES = 64 * 1024
MAX_DOTNET_STREAMS = 64
MAX_DOTNET_STRINGS = 20_000
MAX_DOTNET_METADATA_SCAN_BYTES = 16 * 1024 * 1024

SPC_INDIRECT_DATA_OID = "1.3.6.1.4.1.311.2.1.4"

_ENTROPY_SAMPLE_BYTES = 4 * 1024 * 1024
_MAX_NAME_BYTES = 256
_MAX_PDB_PATH_BYTES = 1024
_MAX_VERSION_NODES = 4096
_MAX_VERSION_STRINGS = 128
_MAX_RESOURCE_LEAF_ATTEMPTS = 8
_MAX_RESOURCE_LEAF_BYTES = 4 * 1024 * 1024
_MAX_DOTNET_HEAP_ITER = 200_000
_SUPPRESSED_VERSION_KEYS = frozenset({
    "fileversion", "productversion", "assemblyversion", "assemblyfileversion",
    "assemblyinformationalversion", "specialbuild", "privatebuild",
    "originalfilename", "internalname",
})


def _is_suppressed_version_key(key: str) -> bool:
    norm = key.strip().replace(" ", "").replace("_", "").replace("-", "").lower()
    return norm in _SUPPRESSED_VERSION_KEYS or norm.endswith("version")
_SUMMARY_PREVIEW = 512
_DIR_EXPORT, _DIR_IMPORT, _DIR_RESOURCE, _DIR_SECURITY, _DIR_DEBUG, _DIR_CLR = 0, 1, 2, 4, 6, 14
_RT_VERSION, _RT_MANIFEST = 16, 24
_SCN_EXECUTE, _SCN_READ, _SCN_WRITE = 0x20000000, 0x40000000, 0x80000000

_MACHINES = {
    0x14C: "x86", 0x8664: "x86_64", 0x1C0: "arm", 0x1C2: "arm", 0x1C4: "arm",
    0xAA64: "arm64", 0x200: "ia64",
}
_SUBSYSTEMS = {
    1: "native", 2: "windows_gui", 3: "windows_cui", 5: "os2_cui", 7: "posix_cui",
    8: "native_windows", 9: "windows_ce_gui", 10: "efi_application",
    11: "efi_boot_service_driver", 12: "efi_runtime_driver", 13: "efi_rom", 14: "xbox",
    16: "windows_boot_application",
}
_IMPHASH_STRIP_EXTS = frozenset({"ocx", "sys", "dll"})
_ALLOWED_XML_ENCODINGS = frozenset({"utf-8", "utf8", "us-ascii", "ascii"})
_ASCII_RUN = re.compile(rb"[\x20-\x7e]{6,}")
_U16_RUN = re.compile("[\x20-\x7e\u3000-\u303f\u4e00-\u9fff\uff00-\uffef]+")
_CJK = re.compile("[\u3000-\u303f\u4e00-\u9fff\uff00-\uffef]")
_TEXTISH_BYTES = frozenset({0x00, 0x09, 0x0A, 0x0D, *range(0x20, 0x7F)})
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_MANIFEST_VERSION_ATTR_RE = re.compile(
    rb"""(?<=\s)[A-Za-z0-9_:-]*version\s*=\s*(?:"\d{1,5}(?:\.\d{1,5}){3}(?:\s*-\s*\d{1,5}(?:\.\d{1,5}){3})?"|'\d{1,5}(?:\.\d{1,5}){3}(?:\s*-\s*\d{1,5}(?:\.\d{1,5}){3})?')""",
    re.I,
)
_MANIFEST_VERSION_STR_RE = re.compile(
    r"""(?<=\s)[A-Za-z0-9_:-]*version\s*=\s*(?:"\d{1,5}(?:\.\d{1,5}){3}(?:\s*-\s*\d{1,5}(?:\.\d{1,5}){3})?"|'\d{1,5}(?:\.\d{1,5}){3}(?:\s*-\s*\d{1,5}(?:\.\d{1,5}){3})?')""",
    re.I,
)
_DOTNET_BLOB_QUAD_RE = re.compile(rb"\x01\x00([\x07-\x7f])(\d{1,5}(?:\.\d{1,5}){3})")
_CMS_LIMIT_ERRORS = frozenset({
    "der_node_budget_exceeded",
    "der_depth_exceeded",
    "der_too_many_items",
    "cms_octet_chunks_exceeded",
    "cms_content_too_large",
    "cms_too_large",
})
_GO_MAGIC = b"\xff Go buildinf:"
_GO_BUILD_ID = b'Go build ID: "'
_GO_VERSION = re.compile(rb"go1\.\d{1,3}(?:\.\d{1,3})?(?:(?:rc|beta)\d{1,2})?")
_RUST_MARKERS = (
    b"rustc/", b"panicked at '", b"core\\src\\panicking.rs", b"core/src/panicking.rs",
)
_STAGE_ERRORS = (struct.error, ValueError, IndexError, OverflowError, UnicodeError)


@dataclass(frozen=True)
class PeString:
    value: str
    section: str
    file_offset: int
    encoding: str


@dataclass
class PeSection:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int
    entropy: float
    executable: bool
    writable: bool
    readable: bool


@dataclass
class PeParseResult:
    ok: bool = False
    is_64: bool = False
    is_dll: bool = False
    machine: int = 0
    arch: str = ""
    subsystem: int = 0
    subsystem_name: str = ""
    timestamp: int = 0
    characteristics: int = 0
    dll_characteristics: int = 0
    entry_point_rva: int = 0
    image_base: int = 0
    size_of_image: int = 0
    checksum: int = 0
    file_size: int = 0
    sections: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])
    overlay_offset: int = 0
    overlay_size: int = 0
    overlay_magic_hex: str = ""
    overlay_spans: list[tuple[int, int]] = field(default_factory=list[tuple[int, int]])
    security_dir_offset: int = 0
    security_dir_size: int = 0
    imports: dict[str, list[str]] = field(default_factory=dict[str, list[str]])
    import_count: int = 0
    imphash: str = ""
    exports: list[str] = field(default_factory=list[str])
    export_dll_name: str = ""
    export_count: int = 0
    pdb_paths: list[str] = field(default_factory=list[str])
    pdb_guids: list[str] = field(default_factory=list[str])
    version_info: dict[str, str] = field(default_factory=dict[str, str])
    requested_execution_level: str = ""
    ui_access: bool | None = None
    manifest_xml: str = ""
    is_signed: bool = False
    authenticode_status: str = "unsigned"
    #: ``verified`` only when the leaf key's signature over this image checks out (see
    #: :mod:`fxapk.core.authenticode`); otherwise ``unverified:<reason>``; empty when unsigned.
    authenticode_verification: str = ""
    #: Leaf certificate SHA-256 whose signature was verified (empty unless ``verified``).
    authenticode_verified_signer_sha256: str = ""
    certificates: list[CertInfo] = field(default_factory=list[CertInfo])
    cert_details: list[cms_pkcs7.ParsedCertDetail] = field(
        default_factory=list[cms_pkcs7.ParsedCertDetail]
    )
    cert_chain_details: list[cms_pkcs7.ParsedCertDetail] = field(
        default_factory=list[cms_pkcs7.ParsedCertDetail]
    )
    is_dotnet: bool = False
    dotnet_runtime_version: str = ""
    dotnet_mvid: str = ""
    dotnet_streams: list[str] = field(default_factory=list[str])
    dotnet_user_strings_count: int = 0
    is_go: bool = False
    go_version: str = ""
    #: :func:`fxapk.core.gobuildinfo.build_identity_sha256` of the embedded buildinfo (Go only).
    go_build_sha256: str = ""
    is_rust: bool = False
    strings: list[PeString] = field(default_factory=list[PeString])
    warnings: list[str] = field(default_factory=list[str])
    errors: list[str] = field(default_factory=list[str])

    def summary(self) -> dict[str, Any]:
        """JSON-friendly projection without the string list, CertInfo objects or raw XML."""
        out: dict[str, Any] = {}
        for item in fields(self):
            if item.name in {"strings", "certificates", "manifest_xml"}:
                continue
            out[item.name] = copy.copy(getattr(self, item.name))
        out["sections"] = [dict(sec) for sec in self.sections]
        out["cert_details"] = [asdict(d) for d in self.cert_details]
        out["cert_chain_details"] = [asdict(d) for d in self.cert_chain_details]
        out["imports"] = {dll: syms[:_SUMMARY_PREVIEW] for dll, syms in self.imports.items()}
        out["imports_preview_truncated"] = any(len(syms) > _SUMMARY_PREVIEW for syms in self.imports.values())
        out["exports"] = self.exports[:_SUMMARY_PREVIEW]
        out["exports_preview_truncated"] = len(self.exports) > _SUMMARY_PREVIEW
        out["string_count"] = len(self.strings)
        out["mapped_section_count"] = sum(
            1 for sec in self.sections
            if int(sec.get("raw_size", 0)) > 0 and int(sec.get("raw_offset", 0)) < self.file_size
        )
        return out


class _ManifestAbort(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _Pe:
    """Header facts plus strict RVA mapping over one immutable buffer."""

    def __init__(self, buf: bytes, result: PeParseResult) -> None:
        self.buf = buf
        self.n = len(buf)
        self.result = result
        self.sections: list[PeSection] = []
        self.dirs: list[tuple[int, int]] = [(0, 0)] * 16
        self.size_of_headers = 0
        self.header_end = 0
        self.max_sec_end = 0
        self.security: tuple[int, int] | None = None
        self.checksum_offset = 0
        self.cert_dir_offset = 0
        self.security_overlaps_section = False
        self.valid_cert_spans: list[tuple[int, int]] = []
        self.excluded_string_spans: list[tuple[int, int]] = []
        self.version_quads: set[bytes] = set()
        self.version_strings: set[bytes] = set()

    def warn(self, message: str) -> None:
        self.result.warnings.append(message)

    def map_rva(self, rva: int) -> tuple[int, int] | None:
        """``(file_offset, contiguous_raw_end)`` for ``rva``; ``None`` when unmapped."""
        if rva < 0:
            return None
        for sec in self.sections:
            if sec.raw_size == 0:
                continue
            span = max(sec.virtual_size, sec.raw_size)
            if sec.virtual_address <= rva < sec.virtual_address + span:
                delta = rva - sec.virtual_address
                if delta < sec.raw_size and sec.raw_offset + delta < self.n:
                    return sec.raw_offset + delta, min(sec.raw_offset + sec.raw_size, self.n)
                return None
        hdr_end = min(self.size_of_headers, self.n)
        if rva < hdr_end:
            return rva, hdr_end
        return None

    def read_rva(self, rva: int, size: int) -> bytes | None:
        if size < 0:
            return None
        mapped = self.map_rva(rva)
        if mapped is None or mapped[0] + size > mapped[1]:
            return None
        return self.buf[mapped[0]:mapped[0] + size]

    def read_cstr(self, rva: int, max_len: int = _MAX_NAME_BYTES) -> str | None:
        mapped = self.map_rva(rva)
        if mapped is None:
            return None
        off, end = mapped
        nul = self.buf.find(b"\x00", off, min(end, off + max_len + 1))
        if nul < 0:
            return None
        return self.buf[off:nul].decode("utf-8", "replace")


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    return round(-sum((c / total) * math.log2(c / total) for c in Counter(data).values()), 4)


def _align4(value: int) -> int:
    return (value + 3) & ~3


def _decode_path(raw: bytes, pe: _Pe) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pe.warn("pdb_path_non_utf8")
    try:
        return raw.decode("gb18030")
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace")


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if len(spans) <= 1:
        return list(spans)
    ordered = sorted(spans)
    merged = [ordered[0]]
    for lo, hi in ordered[1:]:
        prev_lo, prev_hi = merged[-1]
        if lo <= prev_hi:
            if hi > prev_hi:
                merged[-1] = (prev_lo, hi)
        else:
            merged.append((lo, hi))
    return merged


def _uncovered_spans(
    start: int, end: int, covered: list[tuple[int, int]], *, already_merged: bool = False
) -> list[tuple[int, int]]:
    if start >= end:
        return []
    if not covered:
        return [(start, end)]
    merged = covered if already_merged else _merge_spans(covered)
    out: list[tuple[int, int]] = []
    cur = start
    for clo, chi in merged:
        if chi <= cur:
            continue
        if clo >= end:
            break
        if cur < clo:
            out.append((cur, clo))
        cur = chi
    if cur < end:
        out.append((cur, end))
    return out


# --- headers ------------------------------------------------------------------------------------


def _parse_headers(pe: _Pe) -> bool:
    buf, n, result = pe.buf, pe.n, pe.result
    if n < 64:
        result.errors.append("pe_truncated")
        return False
    if buf[:2] != b"MZ":
        result.errors.append("pe_not_mz")
        return False
    e_lfanew = struct.unpack_from("<i", buf, 0x3C)[0]
    if e_lfanew < 0 or e_lfanew + 24 > n:
        result.errors.append("pe_bad_e_lfanew")
        return False
    if buf[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        result.errors.append("pe_bad_signature")
        return False
    machine, nsec, timestamp, _symptr, _nsyms, size_opt, chars = struct.unpack_from(
        "<HHIIIHH", buf, e_lfanew + 4
    )
    result.machine, result.timestamp, result.characteristics = machine, timestamp, chars
    result.arch = _MACHINES.get(machine, f"0x{machine:04x}")
    result.is_dll = bool(chars & 0x2000)
    if nsec > MAX_SECTIONS:
        result.errors.append(f"pe_too_many_sections:{nsec}")
        return False
    opt = e_lfanew + 24
    if size_opt < 2 or opt + size_opt > n:
        result.errors.append("pe_optional_header_truncated")
        return False
    magic = struct.unpack_from("<H", buf, opt)[0]
    if magic == 0x10B:
        dd_off = 96
    elif magic == 0x20B:
        dd_off, result.is_64 = 112, True
    else:
        result.errors.append(f"pe_bad_optional_magic:0x{magic:04x}")
        return False
    if size_opt < dd_off:
        result.errors.append("pe_optional_header_truncated")
        return False
    result.entry_point_rva = struct.unpack_from("<I", buf, opt + 16)[0]
    result.image_base = struct.unpack_from(
        "<Q" if result.is_64 else "<I", buf, opt + (24 if result.is_64 else 28)
    )[0]
    (result.size_of_image, pe.size_of_headers, result.checksum, result.subsystem,
     result.dll_characteristics) = struct.unpack_from("<IIIHH", buf, opt + 56)
    pe.checksum_offset = opt + 64
    result.subsystem_name = _SUBSYSTEMS.get(result.subsystem, f"0x{result.subsystem:x}")
    nrva = struct.unpack_from("<I", buf, opt + dd_off - 4)[0]
    if nrva > 16:
        pe.warn(f"pe_rva_count_clamped:{nrva}")
        nrva = 16
    available = (size_opt - dd_off) // 8
    if nrva > available:
        pe.warn("pe_data_directories_truncated")
        nrva = available
    pe.dirs = [
        struct.unpack_from("<II", buf, opt + dd_off + 8 * i) for i in range(nrva)
    ] + [(0, 0)] * (16 - nrva)
    if nrva > _DIR_SECURITY:
        pe.cert_dir_offset = opt + dd_off + 8 * _DIR_SECURITY
    sec_tab = opt + size_opt
    header_end = sec_tab + 40 * nsec
    if header_end > n:
        result.errors.append("pe_section_table_truncated")
        return False
    for index in range(nsec):
        (raw_name, vsize, vaddr, raw_size, raw_off, _r, _l, _nr, _nl,
         sch) = struct.unpack_from("<8sIIIIIIHHI", buf, sec_tab + 40 * index)
        name = raw_name.split(b"\x00", 1)[0].decode("utf-8", "replace")
        sample = b""
        if raw_size and raw_off >= n:
            pe.warn(f"section_out_of_file:{name}")
        elif raw_size:
            if raw_off + raw_size > n:
                pe.warn(f"section_truncated:{name}")
            end = min(raw_off + raw_size, n)
            sample = buf[raw_off:min(end, raw_off + _ENTROPY_SAMPLE_BYTES)]
        sec = PeSection(
            name=name, virtual_address=vaddr, virtual_size=vsize, raw_offset=raw_off,
            raw_size=raw_size, characteristics=sch, entropy=_entropy(sample),
            executable=bool(sch & _SCN_EXECUTE), writable=bool(sch & _SCN_WRITE),
            readable=bool(sch & _SCN_READ),
        )
        pe.sections.append(sec)
        result.sections.append(asdict(sec))
    pe.header_end = header_end
    _init_security_dir(pe, header_end)
    return True


def _init_security_dir(pe: _Pe, header_end: int) -> None:
    n, result = pe.n, pe.result
    ends = [
        min(s.raw_offset + s.raw_size, n) for s in pe.sections if s.raw_size and s.raw_offset < n
    ]
    pe.max_sec_end = min(max([header_end, *ends]), n)
    sec_off, sec_size = pe.dirs[_DIR_SECURITY]
    if sec_size:
        if sec_off <= 0 or sec_off + sec_size > n:
            pe.warn("security_dir_out_of_bounds")
            result.authenticode_status = "cms_unexamined"
        else:
            pe.security = (sec_off, sec_off + sec_size)
            result.security_dir_offset, result.security_dir_size = sec_off, sec_size
            if sec_off % 8 != 0:
                pe.warn("security_dir_unaligned")
            if sec_off < pe.max_sec_end:
                pe.security_overlaps_section = True
                pe.warn("security_dir_overlaps_section")
            elif sec_off + sec_size < n:
                pe.warn("security_dir_not_trailing")


def _finalize_overlay(pe: _Pe) -> None:
    """Compute overlay spans after all sections, excluding only validated trailing WIN_CERTIFICATE records."""
    n, result = pe.n, pe.result
    max_sec_end = pe.max_sec_end
    if max_sec_end >= n:
        result.overlay_offset = n
        result.overlay_size = 0
        result.overlay_spans = []
        result.overlay_magic_hex = ""
        return
    exclude = pe.valid_cert_spans if not pe.security_overlaps_section else []
    spans = [(lo, hi) for lo, hi in _uncovered_spans(max_sec_end, n, exclude) if hi > lo]
    result.overlay_spans = spans
    if not spans:
        result.overlay_offset = max_sec_end
        result.overlay_size = 0
        result.overlay_magic_hex = ""
        return
    result.overlay_offset = spans[0][0]
    result.overlay_size = sum(hi - lo for lo, hi in spans)
    result.overlay_magic_hex = pe.buf[spans[0][0]:min(spans[0][1], spans[0][0] + 16)].hex()


# --- imports / exports / debug ------------------------------------------------------------------


def _parse_imports(pe: _Pe) -> None:
    rva, _size = pe.dirs[_DIR_IMPORT]
    if not rva:
        return
    result = pe.result
    tsz = 8 if result.is_64 else 4
    ord_flag = 1 << 63 if result.is_64 else 1 << 31
    name_mask = 0x7FFFFFFF
    total = attempted = 0
    import_symbols: list[str] = []
    stop = False
    for index in range(MAX_IMPORT_DLLS + 1):
        desc = pe.read_rva(rva + 20 * index, 20)
        if desc is None:
            pe.warn("import_descriptor_out_of_bounds")
            break
        if desc == b"\x00" * 20:
            break
        if index == MAX_IMPORT_DLLS:
            pe.warn("import_dll_cap_reached")
            break
        oft, _ts, _fwd, name_rva, first_thunk = struct.unpack("<IIIII", desc)
        name = pe.read_cstr(name_rva) if name_rva else None
        if not name:
            pe.warn("import_dll_name_invalid")
            continue
        dll = name.lower()
        parts = dll.rsplit(".", 1)
        lib = parts[0] if len(parts) > 1 and parts[1] in _IMPHASH_STRIP_EXTS else dll
        thunk_rva = oft if oft and pe.map_rva(oft) is not None else first_thunk
        if not thunk_rva:
            pe.warn(f"import_thunk_missing:{dll}")
            continue
        syms = result.imports.setdefault(dll, [])
        for j in range(MAX_IMPORTS_PER_DLL + 1):
            if total >= MAX_TOTAL_IMPORTS or attempted >= MAX_TOTAL_IMPORTS:
                pe.warn("import_total_cap_reached")
                stop = True
                break
            thunk = pe.read_rva(thunk_rva + j * tsz, tsz)
            if thunk is None:
                pe.warn(f"import_thunk_out_of_bounds:{dll}")
                break
            value = int.from_bytes(thunk, "little")
            if value == 0:
                break
            if j == MAX_IMPORTS_PER_DLL:
                pe.warn(f"import_per_dll_cap_reached:{dll}")
                break
            attempted += 1
            if value & ord_flag:
                sym = f"ord{value & 0xFFFF}"
            else:
                if result.is_64 and (value >> 32) != 0:
                    pe.warn(f"import_name_invalid:{dll}")
                    continue
                hint_rva = value & name_mask
                sym_name = pe.read_cstr(hint_rva + 2) if hint_rva else None
                if not sym_name:
                    pe.warn(f"import_name_invalid:{dll}")
                    continue
                sym = sym_name
            syms.append(sym)
            import_symbols.append(f"{lib}.{sym.lower()}")
            total += 1
        if stop:
            break
    result.import_count = total
    if import_symbols:
        import_symbols_csv = ",".join(import_symbols)
        try:
            encoded = import_symbols_csv.encode("ascii")
        except UnicodeEncodeError:
            pe.warn("imphash_non_ascii_symbols")
            encoded = import_symbols_csv.encode("utf-8")
        import_digest = hashlib.md5(encoded, usedforsecurity=False).hexdigest()
        result.imphash = import_digest


def _parse_exports(pe: _Pe) -> None:
    rva, _size = pe.dirs[_DIR_EXPORT]
    if not rva:
        return
    result = pe.result
    raw = pe.read_rva(rva, 40)
    if raw is None:
        pe.warn("export_dir_out_of_bounds")
        return
    (_c, _ts, _maj, _min, name_rva, _base, n_funcs, n_names, funcs_rva, names_rva,
     _ords) = struct.unpack("<IIHHIIIIIII", raw)
    result.export_dll_name = (pe.read_cstr(name_rva) or "") if name_rva else ""
    eat_count = 0
    if funcs_rva and n_funcs:
        eat_limit = min(n_funcs, MAX_EXPORTS)
        if n_funcs > MAX_EXPORTS:
            pe.warn(f"export_cap_reached:{n_funcs}")
        for idx in range(eat_limit):
            slot = pe.read_rva(funcs_rva + 4 * idx, 4)
            if slot is None:
                pe.warn("export_names_out_of_bounds")
                break
            if int.from_bytes(slot, "little") != 0:
                eat_count += 1
    result.export_count = max(n_names, eat_count)
    count = n_names
    if count > MAX_EXPORTS:
        pe.warn(f"export_cap_reached:{n_names}")
        count = MAX_EXPORTS
    for index in range(count):
        ptr = pe.read_rva(names_rva + 4 * index, 4)
        if ptr is None:
            pe.warn("export_names_out_of_bounds")
            break
        exp_name_rva = int.from_bytes(ptr, "little")
        name = pe.read_cstr(exp_name_rva) if exp_name_rva else None
        if not name:
            pe.warn("export_name_invalid")
            continue
        result.exports.append(name)


def _cv_path(cv: bytes, start: int, pe: _Pe) -> tuple[str | None, int]:
    nul = cv.find(b"\x00", start, start + _MAX_PDB_PATH_BYTES + 1)
    if nul < 0:
        if len(cv) - start > _MAX_PDB_PATH_BYTES:
            pe.warn("pdb_path_overlong")
            return None, start
        nul = len(cv)
    raw = cv[start:nul]
    return (_decode_path(raw, pe) if raw else None), nul


def _parse_debug(pe: _Pe) -> None:
    rva, size = pe.dirs[_DIR_DEBUG]
    if not rva or not size:
        return
    result = pe.result
    count = size // 28
    if count > MAX_DEBUG_ENTRIES:
        pe.warn("debug_entry_cap_reached")
        count = MAX_DEBUG_ENTRIES
    for index in range(count):
        entry = pe.read_rva(rva + 28 * index, 28)
        if entry is None:
            pe.warn("debug_dir_out_of_bounds")
            break
        _c, _ts, _maj, _min, dtype, dsize, _addr, ptr = struct.unpack("<IIHHIIII", entry)
        if dtype != 2:
            continue
        if dsize < 16 or ptr <= 0 or ptr + dsize > pe.n:
            pe.warn("debug_codeview_out_of_bounds")
            continue
        cv = pe.buf[ptr:ptr + min(dsize, 24 + _MAX_PDB_PATH_BYTES + 1)]
        guid = path = None
        path_start = path_end = 0
        if cv[:4] == b"RSDS" and len(cv) >= 24:
            d1, d2, d3, d4 = struct.unpack_from("<IHH8s", cv, 4)
            guid = f"{d1:08x}-{d2:04x}-{d3:04x}-{d4[:2].hex()}-{d4[2:].hex()}"
            path_start = 24
            path, path_end = _cv_path(cv, 24, pe)
        elif cv[:4] == b"NB10" and len(cv) >= 16:
            guid = f"{struct.unpack_from('<I', cv, 8)[0]:08x}"
            path_start = 16
            path, path_end = _cv_path(cv, 16, pe)
        else:
            pe.warn("debug_codeview_unknown_format")
            continue
        if path:
            if "://" not in path and path_end > path_start:
                pe.excluded_string_spans.append((ptr + path_start, ptr + path_end))
            if path not in result.pdb_paths:
                result.pdb_paths.append(path)
        if guid not in result.pdb_guids:
            result.pdb_guids.append(guid)


# --- resources ----------------------------------------------------------------------------------


def _parse_version_info(
    blob: bytes,
    base_file_off: int,
    out: dict[str, str],
    value_spans: list[tuple[int, int]],
    pe: _Pe,
    *,
    suppressed_spans: list[tuple[int, int]] | None = None,
) -> None:
    """Walk VS_VERSION_INFO -> StringFileInfo -> StringTable -> String nodes."""
    stack: list[tuple[int, int, int]] = [(0, len(blob), 0)]
    nodes = 0
    while stack:
        off, end, depth = stack.pop()
        nodes += 1
        if nodes > _MAX_VERSION_NODES:
            pe.warn("version_node_cap_reached")
            return
        if off == end:
            continue
        if off + 6 > end:
            if any(blob[off:end]):
                pe.warn("version_bad_length")
                pe.excluded_string_spans.append((base_file_off + off, base_file_off + end))
            continue
        wlen, wvlen, wtype = struct.unpack_from("<HHH", blob, off)
        if wlen < 6 or off + wlen > end:
            pe.warn("version_bad_length")
            pe.excluded_string_spans.append((base_file_off + off, base_file_off + end))
            continue
        node_end = off + wlen
        key_end = off + 6
        while key_end + 2 <= node_end and blob[key_end:key_end + 2] != b"\x00\x00":
            key_end += 2
        if key_end + 2 > node_end:
            pe.warn("version_bad_length")
            pe.excluded_string_spans.append((base_file_off + off, base_file_off + node_end))
            continue
        key = blob[off + 6:key_end].decode("utf-16-le", "replace")
        if depth == 0 and key != "VS_VERSION_INFO":
            pe.warn("version_bad_root")
            return
        sibling = _align4(off + wlen)
        if depth > 0 and sibling < end:
            stack.append((sibling, end, depth))
        val_off = _align4(key_end + 2)
        vbytes = wvlen * 2 if wtype == 1 else wvlen
        if val_off > node_end or val_off + vbytes > node_end:
            pe.warn("version_bad_length")
            pe.excluded_string_spans.append((base_file_off + off, base_file_off + node_end))
            continue
        if depth == 3:
            if len(out) >= _MAX_VERSION_STRINGS:
                pe.warn("version_string_cap_reached")
                return
            raw_hi = val_off + vbytes
            raw = blob[val_off:raw_hi]
            text = raw[:len(raw) & ~1].decode("utf-16-le", "replace").rstrip("\x00")
            stored = out.setdefault(key, text)
            is_sup_ver = _is_suppressed_version_key(key)
            if raw_hi > val_off:
                span = (base_file_off + val_off, base_file_off + raw_hi)
                if stored == text:
                    value_spans.append(span)
                if is_sup_ver and (stored == text or "://" not in text):
                    (suppressed_spans if suppressed_spans is not None else value_spans).append(span)
                    stripped_v = text.strip()
                    if stripped_v and stripped_v.isascii():
                        pe.version_strings.add(stripped_v.encode("ascii"))
                    for qm in _IPV4.finditer(text):
                        pe.version_quads.add(qm.group(0).encode("ascii"))
            continue
        if depth == 1 and key != "StringFileInfo":
            continue
        child = _align4(val_off + vbytes)
        if child < node_end:
            stack.append((child, node_end, depth + 1))


def _parse_manifest(blob: bytes) -> tuple[str, str, str, bool | None]:
    """``(reject_reason, xml_text, level, ui_access)``; reason is empty on success."""
    data = blob.rstrip(b"\x00")
    if data[:4] in (b"\x00\x00\xfe\xff", b"\xff\xfe\x00\x00") or data[:2] in (
        b"\xff\xfe", b"\xfe\xff"
    ):
        return "manifest_utf16_rejected", "", "", None
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    if b"\x00" in data[:4]:
        return "manifest_utf16_rejected", "", "", None
    if not data.strip():
        return "manifest_empty", "", "", None
    parser = _expat.ParserCreate()
    state: dict[str, Any] = {"depth": 0, "level": "", "ui": None}

    def _xml_decl(_version: str, encoding: str | None, _standalone: int) -> None:
        if encoding is not None and encoding.strip().lower() not in _ALLOWED_XML_ENCODINGS:
            raise _ManifestAbort("manifest_encoding_rejected")

    def _entity(*_args: object, **_kwargs: object) -> Any:
        raise _ManifestAbort("manifest_entity_rejected")

    def _doctype(*_args: object, **_kwargs: object) -> Any:
        raise _ManifestAbort("manifest_dtd_rejected")

    def _start(name: str, attrs: dict[str, str]) -> None:
        state["depth"] += 1
        if state["depth"] > MAX_MANIFEST_DEPTH:
            raise _ManifestAbort("manifest_depth_exceeded")
        if name.rsplit(":", 1)[-1].lower() != "requestedexecutionlevel" or state["level"]:
            return
        for attr, value in attrs.items():
            local = attr.rsplit(":", 1)[-1].lower()
            if local == "level":
                state["level"] = value
            elif local == "uiaccess":
                lowered = value.strip().lower()
                state["ui"] = True if lowered == "true" else False if lowered == "false" else None

    def _end(_name: str) -> None:
        state["depth"] = max(0, state["depth"] - 1)

    parser.XmlDeclHandler = _xml_decl
    parser.StartDoctypeDeclHandler = _doctype
    parser.EntityDeclHandler = _entity
    parser.UnparsedEntityDeclHandler = _entity
    parser.NotationDeclHandler = _entity
    parser.ExternalEntityRefHandler = _entity
    parser.StartElementHandler = _start
    parser.EndElementHandler = _end
    try:
        parser.Parse(data, True)
    except _ManifestAbort as exc:
        return exc.reason, "", "", None
    except _expat.ExpatError as exc:
        logger.debug("PE manifest expat parse failed (%s)", type(exc).__name__)
        return "manifest_xml_invalid", "", "", None
    ui = state["ui"]
    ui_access = ui if isinstance(ui, bool) else None
    return "", data.decode("utf-8", "replace"), str(state["level"]), ui_access


def _resource_leaf(
    pe: _Pe, rtype: int, data_rva: int, size: int, done: set[int],
    attempts: dict[int, int], bytes_read: list[int],
) -> None:
    result = pe.result
    limit = MAX_VERSION_BYTES if rtype == _RT_VERSION else MAX_MANIFEST_BYTES
    label = "version" if rtype == _RT_VERSION else "manifest"
    if size == 0 or size > limit:
        pe.warn(f"{label}_resource_size_invalid:{size}")
        return
    prev_attempts = attempts.get(rtype, 0)
    if prev_attempts >= _MAX_RESOURCE_LEAF_ATTEMPTS:
        pe.warn(f"{label}_resource_attempt_cap_reached")
        done.add(rtype)
        return
    if bytes_read[0] + size > _MAX_RESOURCE_LEAF_BYTES:
        pe.warn("resource_leaf_byte_cap_reached")
        done.update((_RT_VERSION, _RT_MANIFEST))
        return
    mapped = pe.map_rva(data_rva)
    if mapped is None or mapped[0] + size > mapped[1]:
        pe.warn(f"{label}_resource_out_of_bounds")
        return
    attempts[rtype] = prev_attempts + 1
    bytes_read[0] += size
    base_off = mapped[0]
    blob = pe.buf[base_off:base_off + size]
    if rtype == _RT_VERSION:
        found: dict[str, str] = {}
        value_spans: list[tuple[int, int]] = []
        sup_spans: list[tuple[int, int]] = []
        _parse_version_info(blob, base_off, found, value_spans, pe, suppressed_spans=sup_spans)
        if found and not result.version_info:
            result.version_info = found
            if value_spans:
                pe.excluded_string_spans.extend(value_spans)
        if sup_spans:
            pe.excluded_string_spans.extend(sup_spans)
        return
    reason, xml_text, level, ui = _parse_manifest(blob)
    if reason:
        pe.warn(f"manifest:{reason}")
        if reason == "manifest_utf16_rejected":
            bom_len = 2 if blob[:2] in (b"\xff\xfe", b"\xfe\xff") else 0
            codec = "utf-16-be" if blob[:2] == b"\xfe\xff" else "utf-16-le"
            usable = (len(blob) - bom_len) & ~1
            if usable >= 8:
                u_text = blob[bom_len:bom_len + usable].decode(codec, "surrogatepass")
                has_supp = len(u_text) * 2 != usable
                p_idx = p_bytes = 0
                for mv_s in _MANIFEST_VERSION_STR_RE.finditer(u_text):
                    cs, ce = mv_s.span()
                    if has_supp:
                        p_bytes += len(u_text[p_idx:cs].encode(codec, "surrogatepass"))
                        bs = p_bytes
                        p_bytes += len(mv_s.group(0).encode(codec, "surrogatepass"))
                        be = p_bytes
                        p_idx = ce
                    else:
                        bs, be = 2 * cs, 2 * ce
                    pe.excluded_string_spans.append((base_off + bom_len + bs, base_off + bom_len + be))
        return
    if not result.manifest_xml:
        result.manifest_xml, result.requested_execution_level, result.ui_access = xml_text, level, ui
    for mv in _MANIFEST_VERSION_ATTR_RE.finditer(blob):
        pe.excluded_string_spans.append((base_off + mv.start(), base_off + mv.end()))


def _parse_resources(pe: _Pe) -> None:
    rva, _size = pe.dirs[_DIR_RESOURCE]
    if not rva:
        return
    if pe.map_rva(rva) is None:
        pe.warn("resource_dir_out_of_bounds")
        return
    visited: set[int] = set()
    done: set[int] = set()
    seen_leaves: set[tuple[int, int, int]] = set()
    attempts: dict[int, int] = {}
    bytes_read = [0]
    entries_seen = 0
    stack: list[tuple[int, int, int]] = [(0, 0, -1)]
    while stack and len(done) < 2:
        rel, depth, rtype = stack.pop()
        if rel in visited:
            pe.warn("resource_cycle_detected")
            continue
        visited.add(rel)
        hdr = pe.read_rva(rva + rel, 16)
        if hdr is None:
            pe.warn("resource_directory_out_of_bounds")
            continue
        n_named, n_id = struct.unpack_from("<HH", hdr, 12)
        children: list[tuple[int, int, int]] = []
        for index in range(n_named + n_id):
            entries_seen += 1
            if entries_seen > MAX_RESOURCE_ENTRIES:
                pe.warn("resource_entry_cap_reached")
                return
            ent = pe.read_rva(rva + rel + 16 + 8 * index, 8)
            if ent is None:
                pe.warn("resource_entry_out_of_bounds")
                break
            name_field, data_field = struct.unpack("<II", ent)
            child_type = rtype
            if depth == 0:
                if name_field & 0x80000000:
                    continue
                child_type = name_field
                if child_type not in (_RT_VERSION, _RT_MANIFEST) or child_type in done:
                    continue
            if data_field & 0x80000000:
                if depth + 1 >= MAX_RESOURCE_DEPTH:
                    pe.warn("resource_depth_exceeded")
                    continue
                children.append((data_field & 0x7FFFFFFF, depth + 1, child_type))
                continue
            if depth == 0 or child_type in done:
                continue
            leaf = pe.read_rva(rva + data_field, 16)
            if leaf is None:
                pe.warn("resource_data_entry_out_of_bounds")
                continue
            data_rva, data_size = struct.unpack_from("<II", leaf, 0)
            leaf_key = (child_type, data_rva, data_size)
            if leaf_key in seen_leaves:
                continue
            seen_leaves.add(leaf_key)
            _resource_leaf(pe, child_type, data_rva, data_size, done, attempts, bytes_read)
        stack.extend(reversed(children))


# --- Authenticode -------------------------------------------------------------------------------


def _valid_spc_indirect_data(encap: bytes | None) -> bool:
    if not encap:
        return False
    view = memoryview(encap)
    budget = [0]
    try:
        tag, vs, ve, nxt = cms_pkcs7.read_der_tlv(view, 0, len(view), allow_ber=True, budget=budget)
        if tag != 0x30 or nxt != len(view):
            return False
        t1, s1, e1, p2 = cms_pkcs7.read_der_tlv(view, vs, ve, depth=1, allow_ber=True, budget=budget)
        t2, s2, e2, p3 = cms_pkcs7.read_der_tlv(view, p2, ve, depth=1, allow_ber=True, budget=budget)
        if t1 != 0x30 or t2 != 0x30 or p3 != ve:
            return False
        oid_tag, ovs, ove, _ = cms_pkcs7.read_der_tlv(view, s1, e1, depth=2, allow_ber=True, budget=budget)
        alg_tag, _, _, dp = cms_pkcs7.read_der_tlv(view, s2, e2, depth=2, allow_ber=True, budget=budget)
        dig_tag, dvs, dve, _ = cms_pkcs7.read_der_tlv(view, dp, e2, depth=2, allow_ber=True, budget=budget)
        return oid_tag == 0x06 and ove > ovs and alg_tag == 0x30 and dig_tag == 0x04 and dve - dvs >= 16
    except cms_pkcs7.DerError as exc:
        logger.debug("Invalid SpcIndirectDataContent (%s)", exc)
        return False


def _verify_authenticode(pe: _Pe, cms: cms_pkcs7.CmsParseResult) -> str:
    if pe.security is None or not pe.cert_dir_offset or pe.security_overlaps_section:
        return "unverified:layout_unsupported"
    layout = authenticode.ImageLayout(
        checksum_offset=pe.checksum_offset,
        cert_dir_offset=pe.cert_dir_offset,
        size_of_headers=pe.size_of_headers,
        sections=[(s.raw_offset, s.raw_size) for s in pe.sections],
        security=pe.security,
    )
    return authenticode.verify(pe.buf, layout, cms)


def _parse_authenticode(pe: _Pe) -> None:
    if pe.security is None:
        return
    result = pe.result
    lo, hi = pe.security
    pos, count = lo, 0
    saw_pkcs7 = valid = invalid = missing_signer_cert = unexamined = False
    verifications: list[tuple[str, str]] = []
    seen = {d.sha256 for d in result.cert_details}
    seen_chain = {d.sha256 for d in result.cert_chain_details}
    while pos + 8 <= hi:
        if count >= MAX_WIN_CERTS:
            unexamined = True
            pe.warn("win_certificate_cap_reached")
            break
        dw_len, revision, ctype = struct.unpack_from("<IHH", pe.buf, pos)
        if dw_len < 8 or pos + dw_len > hi:
            unexamined = True
            pe.warn("win_certificate_bad_length")
            break
        count += 1
        if revision not in (0x0100, 0x0200):
            pe.warn(f"win_certificate_revision:0x{revision:04x}")
        if ctype != 0x0002:
            unexamined = True
            pe.warn(f"win_certificate_type_unsupported:0x{ctype:04x}")
        elif dw_len - 8 > MAX_CMS_BLOB_BYTES:
            saw_pkcs7 = unexamined = True
            pe.warn("authenticode_cms_too_large")
        else:
            saw_pkcs7 = True
            cms = cms_pkcs7.parse_cms_signed_data(
                pe.buf[pos + 8:pos + dw_len], scheme="authenticode", allow_ber=True
            )
            result.warnings.extend(f"authenticode:{w}" for w in (*cms.errors, *cms.warnings))
            oid = cms.content_type_oid
            if oid and oid != SPC_INDIRECT_DATA_OID:
                pe.warn(f"authenticode_unexpected_content_type:{oid}")
                invalid = True
            elif cms.errors:
                if all(e in _CMS_LIMIT_ERRORS for e in cms.errors):
                    unexamined = True
                    pe.warn("authenticode_cms_unexamined")
                else:
                    invalid = True
            elif "cms_signer_info_malformed" in cms.warnings:
                invalid = True
            elif oid == SPC_INDIRECT_DATA_OID and not _valid_spc_indirect_data(cms.encap_content):
                pe.warn("authenticode_missing_content")
                invalid = True
            else:
                if cms.signer_count > 0 and oid == SPC_INDIRECT_DATA_OID:
                    if cms.signer_certificates:
                        valid = True
                        verifications.append((
                            _verify_authenticode(pe, cms),
                            cms.signer_cert_details[0].sha256 if len(cms.signer_cert_details) == 1 else "",
                        ))
                        aligned_end = min(hi, pos + ((dw_len + 7) & ~7))
                        pe.valid_cert_spans.append((pos, aligned_end))
                    else:
                        missing_signer_cert = True
                        pe.warn("authenticode_signer_cert_missing")
                for cert, detail in zip(cms.signer_certificates, cms.signer_cert_details):
                    if detail.sha256 not in seen:
                        seen.add(detail.sha256)
                        result.certificates.append(cert)
                        result.cert_details.append(detail)
                for detail in cms.cert_details:
                    if detail.sha256 not in seen and detail.sha256 not in seen_chain:
                        seen_chain.add(detail.sha256)
                        result.cert_chain_details.append(detail)
        pos += (dw_len + 7) & ~7
    if pos < hi:
        pe.warn("win_certificate_trailing_bytes")
        if count == 0:
            unexamined = True
    # A signer certificate surfaced by a later block must not linger in the chain list.
    result.cert_chain_details = [d for d in result.cert_chain_details if d.sha256 not in seen]
    if valid and invalid:
        pe.warn("authenticode_mixed_valid_invalid")
    if invalid:
        result.authenticode_status = "cms_invalid"
    elif valid:
        result.is_signed, result.authenticode_status = True, "cms_envelope_unverified"
    elif unexamined:
        result.authenticode_status = "cms_unexamined"
    elif missing_signer_cert:
        result.authenticode_status = "cms_signer_cert_missing"
    elif saw_pkcs7:
        result.authenticode_status = "cms_signerless"
    if valid:
        if invalid or unexamined or count != 1 or len(verifications) != 1 or pos < hi:
            result.authenticode_verification = "unverified:multiple_or_invalid_entries"
        else:
            status, signer = verifications[0]
            result.authenticode_verification = status
            if status == authenticode.VERIFIED and signer:
                result.authenticode_verified_signer_sha256 = signer


# --- strings sink -------------------------------------------------------------------------------


class _Sink:
    def __init__(self, result: PeParseResult) -> None:
        self.result = result
        self.pairs: set[tuple[str, str]] = set()
        self.total = 0
        self.full = False
        self.skipped: dict[str, int] = {}

    def skip(self, reason: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1

    def add(self, value: str, section: str, offset: int, encoding: str, nbytes: int) -> bool:
        """``False`` once a global budget is exhausted; duplicates count as accepted."""
        if self.full:
            return False
        if (section, value) in self.pairs:
            return True
        if len(self.result.strings) >= MAX_STRINGS or self.total + nbytes > MAX_STRING_BYTES_TOTAL:
            self.full = True
            return False
        self.pairs.add((section, value))
        self.total += nbytes
        self.result.strings.append(PeString(value, section, offset, encoding))
        return True


# --- .NET ---------------------------------------------------------------------------------------


def _ecma_uint(data: bytes, pos: int) -> tuple[int, int] | None:
    if pos >= len(data):
        return None
    b0 = data[pos]
    if not b0 & 0x80:
        return b0, pos + 1
    if b0 & 0xC0 == 0x80:
        if pos + 2 > len(data):
            return None
        return ((b0 & 0x3F) << 8) | data[pos + 1], pos + 2
    if b0 & 0xE0 == 0xC0:
        if pos + 4 > len(data):
            return None
        return int.from_bytes(bytes([b0 & 0x1F]) + data[pos + 1:pos + 4], "big"), pos + 4
    return None


def _dotnet_user_strings(pe: _Pe, us: bytes, base: int, sink: _Sink | None) -> int:
    result = pe.result
    pos, emitted, iters, exhausted = 1, 0, 0, False
    while pos < len(us):
        iters += 1
        if iters > _MAX_DOTNET_HEAP_ITER or (sink is not None and exhausted):
            if iters > _MAX_DOTNET_HEAP_ITER:
                pe.warn("dotnet_us_budget_reached")
            break
        decoded = _ecma_uint(us, pos)
        if decoded is None:
            pe.warn("dotnet_us_bad_length")
            break
        blen, data_pos = decoded
        if data_pos + blen > len(us):
            pe.warn("dotnet_us_truncated")
            break
        if blen >= 3:
            text = us[data_pos:data_pos + blen - 1].decode("utf-16-le", "replace")
            if text and not all(ord(c) < 0x20 or c == "\ufffd" for c in text):
                result.dotnet_user_strings_count += 1
                if sink is not None and not exhausted:
                    if len(text) > MAX_STRING_LEN:
                        sink.skip("overlong")
                    elif emitted >= MAX_DOTNET_STRINGS or not sink.add(
                        text, ".NET:#US", base + data_pos, "utf-16le", 2 * len(text)
                    ):
                        exhausted = True
                        pe.warn("dotnet_us_budget_reached")
                    else:
                        emitted += 1
        pos = data_pos + blen
    return pos


def _dotnet_strings_heap(
    pe: _Pe, heap: bytes, base: int, sink: _Sink, *, clipped: bool = False
) -> None:
    pos = iters = 0
    while pos < len(heap) and not sink.full:
        iters += 1
        if iters > _MAX_DOTNET_HEAP_ITER:
            pe.warn("dotnet_strings_budget_reached")
            break
        nul = heap.find(b"\x00", pos)
        if nul < 0 and clipped:
            pe.warn("dotnet_strings_truncated_at_budget")
            break
        end = len(heap) if nul < 0 else nul
        if 8 <= end - pos <= MAX_STRING_LEN:
            text = heap[pos:end].decode("utf-8", "replace")
            if "://" in text or _IPV4.search(text):
                if sink.add(text, ".NET:#Strings", base + pos, "utf-8", end - pos):
                    pe.excluded_string_spans.append((base + pos, base + end))
        pos = end + 1


def _dotnet_module_mvid(
    buf: bytes, md_off: int, streams: dict[str, tuple[int, int]], pe: _Pe
) -> str:
    """Resolve the Module table (row 0) Mvid 1-based GUID heap index per ECMA-335."""
    tname = "#~" if "#~" in streams else ("#-" if "#-" in streams else "")
    if not tname or "#GUID" not in streams:
        return ""
    t_rel, t_size = streams[tname]
    if t_size < 24:
        pe.warn("dotnet_tables_truncated")
        return ""
    t_off = md_off + t_rel
    heap_sizes = buf[t_off + 6]
    valid_mask = struct.unpack_from("<Q", buf, t_off + 8)[0]
    if not (valid_mask & 1):
        return ""
    num_tables = valid_mask.bit_count()
    rows_off = t_off + 24
    rows_end = rows_off + 4 * num_tables
    if rows_end > t_off + t_size:
        pe.warn("dotnet_tables_truncated")
        return ""
    module_rows = struct.unpack_from("<I", buf, rows_off)[0]
    if module_rows < 1:
        return ""
    if heap_sizes & 0x40:
        rows_end += 4
        if rows_end > t_off + t_size:
            pe.warn("dotnet_tables_truncated")
            return ""
    str_idx_sz = 4 if (heap_sizes & 0x01) else 2
    guid_idx_sz = 4 if (heap_sizes & 0x02) else 2
    mvid_off = rows_end + 2 + str_idx_sz
    if mvid_off + guid_idx_sz > t_off + t_size:
        pe.warn("dotnet_tables_truncated")
        return ""
    mvid_idx = int.from_bytes(buf[mvid_off:mvid_off + guid_idx_sz], "little")
    if mvid_idx == 0:
        return ""
    g_rel, g_size = streams["#GUID"]
    g_pos = (mvid_idx - 1) * 16
    if g_pos + 16 > g_size:
        pe.warn("dotnet_mvid_out_of_bounds")
        return ""
    d1, d2, d3, d4 = struct.unpack_from("<IHH8s", buf, md_off + g_rel + g_pos)
    return f"{d1:08x}-{d2:04x}-{d3:04x}-{d4[:2].hex()}-{d4[2:].hex()}"


def _parse_dotnet(pe: _Pe, sink: _Sink | None) -> None:
    rva, _size = pe.dirs[_DIR_CLR]
    if not rva:
        return
    result = pe.result
    hdr = pe.read_rva(rva, 72)
    if hdr is None:
        pe.warn("dotnet_header_out_of_bounds")
        return
    cb, _maj, _min, md_rva, md_size = struct.unpack_from("<IHHII", hdr, 0)
    if cb < 72:
        pe.warn("dotnet_header_bad_size")
        return
    result.is_dotnet = True
    mapped = pe.map_rva(md_rva)
    if mapped is None or md_size < 20 or mapped[0] + md_size > mapped[1]:
        pe.warn("dotnet_metadata_out_of_bounds")
        return
    md_off = mapped[0]
    buf = pe.buf
    if buf[md_off:md_off + 4] != b"BSJB":
        pe.warn("dotnet_metadata_bad_magic")
        return
    ver_len = struct.unpack_from("<I", buf, md_off + 12)[0]
    pos = 16 + _align4(ver_len)
    if ver_len > 255 or pos + 4 > md_size:
        pe.warn("dotnet_metadata_bad_version")
        return
    result.dotnet_runtime_version = (
        buf[md_off + 16:md_off + 16 + ver_len].split(b"\x00", 1)[0].decode("utf-8", "replace")
    )
    _flags, nstreams = struct.unpack_from("<HH", buf, md_off + pos)
    pos += 4
    if nstreams > MAX_DOTNET_STREAMS:
        pe.warn(f"dotnet_stream_cap_reached:{nstreams}")
        nstreams = MAX_DOTNET_STREAMS
    streams: dict[str, tuple[int, int]] = {}
    for _ in range(nstreams):
        if pos + 8 > md_size:
            pe.warn("dotnet_stream_header_truncated")
            break
        s_off, s_size = struct.unpack_from("<II", buf, md_off + pos)
        name_start = md_off + pos + 8
        nul = buf.find(b"\x00", name_start, min(md_off + md_size, name_start + 32))
        if nul < 0:
            pe.warn("dotnet_stream_name_invalid")
            break
        name = buf[name_start:nul].decode("ascii", "replace")
        pos = pos + 8 + _align4(nul - name_start + 1)
        result.dotnet_streams.append(name)
        if s_off + s_size > md_size:
            pe.warn(f"dotnet_stream_out_of_bounds:{name}")
            continue
        streams.setdefault(name, (s_off, s_size))
    result.dotnet_mvid = _dotnet_module_mvid(buf, md_off, streams, pe)
    if "#US" in streams:
        u_off, u_size = streams["#US"]
        if u_size > MAX_DOTNET_METADATA_SCAN_BYTES:
            pe.warn("dotnet_stream_scan_budget_reached:#US")
            u_size = MAX_DOTNET_METADATA_SCAN_BYTES
        parsed_end = _dotnet_user_strings(pe, buf[md_off + u_off:md_off + u_off + u_size], md_off + u_off, sink)
        if sink is not None and parsed_end > 1:
            pe.excluded_string_spans.append((md_off + u_off, md_off + u_off + parsed_end))
    if "#Strings" in streams and sink is not None:
        s_off, s_size = streams["#Strings"]
        s_clipped = False
        if s_size > MAX_DOTNET_METADATA_SCAN_BYTES:
            pe.warn("dotnet_stream_scan_budget_reached:#Strings")
            s_size = MAX_DOTNET_METADATA_SCAN_BYTES
            s_clipped = True
        _dotnet_strings_heap(
            pe, buf[md_off + s_off:md_off + s_off + s_size], md_off + s_off, sink, clipped=s_clipped
        )
    if "#Blob" in streams and pe.version_quads and sink is not None:
        b_off, b_size = streams["#Blob"]
        if b_size > MAX_DOTNET_METADATA_SCAN_BYTES:
            pe.warn("dotnet_stream_scan_budget_reached:#Blob")
            b_size = MAX_DOTNET_METADATA_SCAN_BYTES
        blob_slice = buf[md_off + b_off:md_off + b_off + b_size]
        for bm in _DOTNET_BLOB_QUAD_RE.finditer(blob_slice):
            slen = bm.group(1)[0]
            quad_b = bm.group(2)
            full_end = bm.start(2) + slen
            if full_end > len(blob_slice):
                continue
            full_s = blob_slice[bm.start(2):full_end]
            has_ver_suffix = (
                quad_b in pe.version_quads
                and slen > len(quad_b)
                and full_s[len(quad_b):len(quad_b) + 1] in {b"-", b"+"}
            )
            if (slen == len(quad_b) and quad_b in pe.version_quads) or (full_s in pe.version_strings) or has_ver_suffix:
                pe.excluded_string_spans.append(
                    (md_off + b_off + bm.start(2), md_off + b_off + full_end)
                )


# --- toolchain markers --------------------------------------------------------------------------


def _uvarint(buf: bytes, pos: int) -> tuple[int, int] | None:
    value = shift = 0
    while pos < len(buf) and shift <= 63:
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
    return None


def _go_version_at(pe: _Pe, pos: int) -> str:
    buf, n = pe.buf, pe.n
    if pos + 33 <= n and buf[pos + 15] & 0x02:
        decoded = _uvarint(buf, pos + 32)
        if decoded is not None and 0 < decoded[0] <= 64 and decoded[1] + decoded[0] <= n:
            text = buf[decoded[1]:decoded[1] + decoded[0]].decode("ascii", "replace")
            if text.startswith("go"):
                return text
    match = _GO_VERSION.search(buf, pos, min(n, pos + 65536))
    return match.group().decode("ascii") if match else ""


def _detect_toolchains(pe: _Pe) -> None:
    result = pe.result
    budget = MAX_SECTION_SCAN_BYTES
    # Go 链接器把 buildinfo 放在数据段开头附近，大程序的 .text / .rdata 会先用完线性扫描预算：
    # https://github.com/golang/go/blob/master/src/debug/buildinfo/buildinfo.go
    for sec in pe.sections:
        if not sec.raw_size or sec.raw_offset >= pe.n:
            continue
        head_end = min(sec.raw_offset + sec.raw_size, pe.n, sec.raw_offset + GO_BUILDINFO_HEAD_BYTES)
        head_pos = pe.buf.find(_GO_MAGIC, sec.raw_offset, head_end)
        if head_pos >= 0:
            result.is_go = True
            result.go_version = _go_version_at(pe, head_pos)
            break
    ordered = sorted(
        (s for s in pe.sections if s.raw_size and s.raw_offset < pe.n),
        key=lambda s: s.name not in {".go.buildinfo", ".rdata", ".data"},
    )
    for sec in ordered:
        if budget <= 0:
            pe.warn("toolchain_scan_budget_reached")
            break
        lo = sec.raw_offset
        hi = min(lo + sec.raw_size, pe.n, lo + budget)
        budget -= hi - lo
        if not result.go_version:
            pos = pe.buf.find(_GO_MAGIC, lo, hi)
            if pos >= 0:
                result.is_go = True
                result.go_version = _go_version_at(pe, pos)
            elif not result.is_go and pe.buf.find(_GO_BUILD_ID, lo, hi) >= 0:
                result.is_go = True
        if not result.is_rust and any(pe.buf.find(m, lo, hi) >= 0 for m in _RUST_MARKERS):
            result.is_rust = True
    if result.is_go:
        info = gobuildinfo.parse_go_buildinfo(pe.buf)
        result.go_build_sha256 = (gobuildinfo.build_identity_sha256(info) or "") if info is not None else ""


# --- section strings ----------------------------------------------------------------------------


def _strip_ascii_head(text: str) -> tuple[str, int]:
    idx = text.find(" ")
    if idx < 0:
        return "", 0
    rest = text[idx + 1:].lstrip(" ")
    return rest, len(text) - len(rest)


def _strip_ascii_tail(text: str) -> str:
    idx = text.rfind(" ")
    return "" if idx < 0 else text[:idx].rstrip()


def _strip_u16_head(run: str) -> tuple[str, int]:
    positions = [p for p in (run.find(" "), run.find("\u3000")) if p >= 0]
    if not positions:
        return "", 0
    idx = min(positions)
    head = run[:idx]
    if not any(c < "\x7f" for c in head):
        return run, 0
    rest = run[idx + 1:].lstrip(" \u3000")
    return rest, len(run) - len(rest)


def _strip_u16_tail(run: str) -> str:
    idx = max(run.rfind(" "), run.rfind("\u3000"))
    tail = run[idx + 1:]
    if not any(c < "\x7f" for c in tail):
        return run
    return run[:idx].rstrip() if idx >= 0 else ""


def _u16_shape_ok(run: str, cjk_count: int) -> bool:
    """ASCII-only runs need 4 units; CJK runs need 2 units and, when short, 2 CJK chars."""
    if not cjk_count:
        return len(run) >= 4
    return len(run) >= 2 and (cjk_count >= 2 or len(run) >= 5)


def _ascii_pair_garbage(run: str) -> bool:
    """True when every CJK-class unit is two ASCII-text bytes (misaligned ASCII / NUL text)."""
    for ch in run:
        code = ord(ch)
        if code >= 0x3000 and not (code & 0xFF in _TEXTISH_BYTES and code >> 8 in _TEXTISH_BYTES):
            return False
    return True


def _scan_ascii(chunk: bytes, base: int, section: str, left_cut: bool, right_cut: bool,
                sink: _Sink) -> None:
    n = len(chunk)
    for match in _ASCII_RUN.finditer(chunk):
        if sink.full:
            return
        ms, me = match.span()
        if me - ms > MAX_STRING_LEN:
            sink.skip("overlong")
            continue
        if (left_cut and ms == 0) or (right_cut and me == n):
            sink.skip("truncated_at_boundary")
            continue
        text = match.group().decode("ascii")
        shift = 0
        if ms > 0 and chunk[ms - 1] >= 0x7F:
            text, shift = _strip_ascii_head(text)
            if len(text) < 6:
                continue
        if me < n and chunk[me] >= 0x7F:
            text = _strip_ascii_tail(text)
            if len(text) < 6:
                continue
        sink.add(text, section, base + ms + shift, "ascii", len(text))


def _scan_utf16(chunk: bytes, base: int, section: str, left_cut: bool, right_cut: bool,
                sink: _Sink) -> None:
    n = len(chunk)
    for parity in (0, 1):
        usable = (n - parity) // 2 * 2
        if usable < 4:
            continue
        text = chunk[parity:parity + usable].decode("utf-16-le", "surrogatepass")
        has_supp = len(text) * 2 != usable
        prev_idx = prev_bytes = 0
        for match in _U16_RUN.finditer(text):
            if sink.full:
                return
            cs, ce = match.span()
            run = match.group()
            if has_supp:
                prev_bytes += len(text[prev_idx:cs].encode("utf-16-le", "surrogatepass"))
                bs = parity + prev_bytes
                prev_bytes += len(run.encode("utf-16-le", "surrogatepass"))
                be = parity + prev_bytes
                prev_idx = ce
            else:
                bs, be = parity + 2 * cs, parity + 2 * ce
            cjk_count = len(_CJK.findall(run))
            if not _u16_shape_ok(run, cjk_count):
                continue
            if cjk_count and _ascii_pair_garbage(run):
                continue
            if len(run) > MAX_STRING_LEN:
                sink.skip("overlong")
                continue
            if (left_cut and bs <= 1) or (right_cut and be >= n - 1):
                sink.skip("truncated_at_boundary")
                continue
            if bs >= 2 and int.from_bytes(chunk[bs - 2:bs], "little") > 0x20:
                stripped_head, lead_cu = _strip_u16_head(run)
                if not stripped_head or (cjk_count and stripped_head == run):
                    continue
                run = stripped_head
                bs += 2 * lead_cu
                cjk_count = len(_CJK.findall(run))
                if not _u16_shape_ok(run, cjk_count):
                    continue
            if be + 2 <= n and int.from_bytes(chunk[be:be + 2], "little") > 0x20:
                stripped = _strip_u16_tail(run)
                if cjk_count and stripped == run:
                    continue  # CJK run not delimited by NUL/control/space: binary noise
                run = stripped
                if not _u16_shape_ok(run, len(_CJK.findall(run))):
                    continue
            sink.add(run, section, base + bs, "utf-16le", 2 * len(run))


def _extract_section_strings(pe: _Pe, sink: _Sink) -> None:
    covered: list[tuple[int, int]] = []
    excluded: list[tuple[int, int]] = list(pe.excluded_string_spans)
    if not pe.security_overlaps_section:
        excluded.extend(pe.valid_cert_spans)
    excluded = _merge_spans(excluded)
    scanned = 0
    scannable = sum(min(sec.raw_offset + sec.raw_size, pe.n) - sec.raw_offset
                    for sec in pe.sections if sec.raw_size and sec.raw_offset < pe.n)
    ordered = (
        sorted(pe.sections, key=lambda sec: sec.executable)
        if scannable > MAX_SECTION_SCAN_BYTES else pe.sections
    )
    for sec in ordered:
        if sink.full:
            break
        if sec.raw_size == 0 or sec.raw_offset >= pe.n:
            continue
        lo, hi = sec.raw_offset, min(sec.raw_offset + sec.raw_size, pe.n)
        sec_spans = _uncovered_spans(lo, hi, covered)
        if sec_spans != [(lo, hi)]:
            pe.warn(f"section_overlap_skipped:{sec.name}")
        overlap_bounds = {x for a, b in sec_spans for x in (a, b)} - {lo, hi}
        spans = [part for a, b in sec_spans for part in _uncovered_spans(a, b, excluded, already_merged=True)]
        for slo, shi in spans:
            remaining = MAX_SECTION_SCAN_BYTES - scanned
            if remaining <= 0:
                pe.warn(f"section_scan_budget_reached:{sec.name}")
                break
            end = min(shi, slo + remaining)
            budget_clipped = end < shi
            if budget_clipped:
                pe.warn(f"section_scan_budget_reached:{sec.name}")
            scanned += end - slo
            covered.append((slo, end))
            chunk = pe.buf[slo:end]
            left_cut = slo in overlap_bounds
            right_cut = budget_clipped or end in overlap_bounds
            _scan_ascii(chunk, slo, sec.name, left_cut, right_cut, sink)
            _scan_utf16(chunk, slo, sec.name, left_cut, right_cut, sink)
            if sink.full:
                break


# --- entry point --------------------------------------------------------------------------------


def parse_pe(raw: bytes | bytearray | memoryview, *, extract_strings: bool = True
             ) -> PeParseResult:
    """Parse one PE32/PE32+ image. Never raises on malformed input: problems land in
    ``errors`` (fatal header problems) or ``warnings`` (bounded per-structure anomalies)."""
    result = PeParseResult()
    size = memoryview(raw).nbytes
    if size > MAX_PE_BYTES:
        result.errors.append("pe_too_large")
        return result
    buf = raw if isinstance(raw, bytes) else bytes(raw)
    result.file_size = len(buf)
    pe = _Pe(buf, result)
    try:
        headers_ok = _parse_headers(pe)
    except _STAGE_ERRORS as exc:
        logger.debug("PE header parse failed (%s)", type(exc).__name__)
        result.errors.append(f"pe_header_exception:{type(exc).__name__}")
        headers_ok = False
    if not headers_ok:
        return result
    sink = _Sink(result) if extract_strings else None
    stages: list[tuple[str, Callable[[], None]]] = [
        ("imports", lambda: _parse_imports(pe)),
        ("exports", lambda: _parse_exports(pe)),
        ("debug", lambda: _parse_debug(pe)),
        ("resources", lambda: _parse_resources(pe)),
        ("authenticode", lambda: _parse_authenticode(pe)),
        ("overlay", lambda: _finalize_overlay(pe)),
        ("dotnet", lambda: _parse_dotnet(pe, sink)),
        ("toolchains", lambda: _detect_toolchains(pe)),
    ]
    if sink is not None:
        stages.append(("strings", lambda: _extract_section_strings(pe, sink)))
    for stage, run in stages:
        try:
            run()
        except _STAGE_ERRORS as exc:
            logger.debug("PE %s stage failed (%s)", stage, type(exc).__name__)
            pe.warn(f"pe_stage_failed:{stage}:{type(exc).__name__}")
    if sink is not None:
        if sink.full:
            pe.warn("string_budget_reached")
        result.warnings.extend(
            f"strings_skipped:{k}={v}" for k, v in sorted(sink.skipped.items())
        )
    result.warnings = list(dict.fromkeys(result.warnings))
    result.ok = not result.errors
    return result

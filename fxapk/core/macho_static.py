"""Bounded, pure-stdlib static parser for untrusted thin and fat Mach-O images.

Nothing is executed, relocated or loaded: only header fields, load commands, the embedded
code signature and selected string sections are read, each under a fixed budget. Values are
preserved verbatim (no redaction). Signature certificates are delegated to
:mod:`fxapk.core.cms_pkcs7`; every digest computed here is SHA-256 (SHA-384 only for a
``hashType`` 4 CodeDirectory). Results are leads for review, not proof of behaviour.
"""

from __future__ import annotations

import hashlib
import logging
import plistlib
import re
import struct
import xml.parsers.expat as _expat
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, cast

from fxapk.core import cms_pkcs7
from fxapk.core.models import CertInfo

logger = logging.getLogger(__name__)

MAX_MACHO_BYTES = 128 * 1024 * 1024
MAX_FAT_ARCHS = 16
MAX_LOAD_COMMANDS = 4096
MAX_SECTIONS = 4096
MAX_CODE_SIG_BLOBS = 64
MAX_STRINGS = 40_000
MAX_STRING_LEN = 2048
MAX_STRING_BYTES_TOTAL = 8 * 1024 * 1024
MAX_SECTION_SCAN_BYTES = 16 * 1024 * 1024
MAX_CFSTRINGS = 100_000
MAX_ENTITLEMENTS_BYTES = 2 * 1024 * 1024
MAX_CMS_BLOB_BYTES = 16 * 1024 * 1024
MAX_PLIST_DEPTH = 32
MAX_PLIST_NODES = 200_000
MAX_PLIST_EXPANDED_BYTES = 8 * 1024 * 1024
MAX_SYMBOLS = 1_000_000
MAX_TRIE_NODES = 100_000

CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM = 12
CPU_TYPE_ARM64 = 0x0100000C

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSMAGIC_EMBEDDED_ENTITLEMENTS_DER = 0xFADE7172
CSMAGIC_BLOBWRAPPER = 0xFADE0B01

_THIN: dict[bytes, tuple[str, bool]] = {
    b"\xfe\xed\xfa\xce": (">", False), b"\xce\xfa\xed\xfe": ("<", False),
    b"\xfe\xed\xfa\xcf": (">", True), b"\xcf\xfa\xed\xfe": ("<", True),
}
_FAT = {0xCAFEBABE: 20, 0xCAFEBABF: 32}
_CPU_NAMES = {
    7: "i386", CPU_TYPE_X86_64: "x86_64", CPU_TYPE_ARM: "arm", CPU_TYPE_ARM64: "arm64",
    0x0200000C: "arm64_32", 18: "ppc", 0x01000012: "ppc64",
}
_ARM_SUBTYPES = {6: "armv6", 9: "armv7", 11: "armv7s", 12: "armv7k", 14: "armv6m", 15: "armv7m"}
_PLATFORMS = {
    1: "macos", 2: "ios", 3: "tvos", 4: "watchos", 5: "bridgeos", 6: "maccatalyst",
    7: "ios-simulator", 8: "tvos-simulator", 9: "watchos-simulator", 10: "driverkit",
    11: "visionos", 12: "visionos-simulator",
}
_VERSION_MIN = {0x24: "macos", 0x25: "ios", 0x2F: "tvos", 0x30: "watchos"}
_FILETYPES = {1: "object", 2: "execute", 6: "dylib", 7: "dylinker", 8: "bundle", 10: "dsym"}
_DYLIB_CMDS = frozenset({0xC, 0x80000018, 0x8000001F, 0x20, 0x80000023})
_ZEROFILL = frozenset({0x1, 0xC, 0x12})
_STRING_PHASES = (
    ("__cstring", "utf-8"), ("__ustring", "utf-16le"), ("__cfstring", "cfstring"),
    ("__objc_classname", "ascii"), ("__objc_methname", "ascii"),
)
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufffd]")
_NON_NUL_4 = re.compile(rb"[^\x00]{4,}")
_ALLOWED_XML_ENCODINGS = frozenset({"utf-8", "utf8", "us-ascii", "ascii"})


@dataclass(frozen=True)
class MachoString:
    value: str
    section: str
    file_offset: int
    encoding: str


@dataclass
class MachoParseResult:
    ok: bool = False
    is_fat: bool = False
    architectures: list[str] = field(default_factory=list[str])
    selected_arch: str = ""
    is_64: bool = False
    endian: str = ""
    filetype: str = ""
    uuid: str = ""
    min_os_version: str = ""
    sdk_version: str = ""
    platform_name: str = ""
    segments: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])
    dylibs: list[str] = field(default_factory=list[str])
    rpaths: list[str] = field(default_factory=list[str])
    is_encrypted: bool = False
    cryptid: int = 0
    cryptoff: int = 0
    cryptsize: int = 0
    crypt_ranges: list[tuple[int, int]] = field(default_factory=list[tuple[int, int]])
    entryoff: int | None = None
    code_directory: dict[str, Any] | None = None
    entitlements: dict[str, Any] | None = None
    entitlements_xml: str = ""
    entitlements_der_present: bool = False
    certificates: list[CertInfo] = field(default_factory=list[CertInfo])
    cert_details: list[cms_pkcs7.ParsedCertDetail] = field(
        default_factory=list[cms_pkcs7.ParsedCertDetail]
    )
    cert_chain_details: list[cms_pkcs7.ParsedCertDetail] = field(
        default_factory=list[cms_pkcs7.ParsedCertDetail]
    )
    strings: list[MachoString] = field(default_factory=list[MachoString])
    warnings: list[str] = field(default_factory=list[str])
    errors: list[str] = field(default_factory=list[str])
    slice_offset: int = 0
    slice_size: int = 0

    def summary(self) -> dict[str, Any]:
        """JSON-friendly projection without large string or duplicate raw-XML fields."""
        out = {
            k: v for k, v in asdict(self).items()
            if k not in {"strings", "certificates", "entitlements_xml"}
        }
        out["string_count"] = len(self.strings)
        out["mapped_segment_count"] = sum(
            1 for seg in self.segments
            if isinstance(seg, dict) and isinstance(seg.get("filesize"), int) and seg["filesize"] > 0
        )
        return out


@dataclass
class _SliceInfo:
    endian: str
    is_64: bool
    segments: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])
    sections: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])
    symtab: tuple[int, int, int, int] | None = None
    exports: tuple[int, int] | None = None
    code_sig: tuple[int, int] | None = None


def plist_shape_ok(obj: object, *, max_expanded_bytes: int = MAX_PLIST_EXPANDED_BYTES) -> bool:
    """Iterative depth/node/expanded-byte bound; stops cyclic or DAG-amplified plists."""
    stack: list[tuple[object, int]] = [(obj, 1)]
    nodes = 0
    total_bytes = 0
    while stack:
        cur, depth = stack.pop()
        nodes += 1
        if nodes > MAX_PLIST_NODES or depth > MAX_PLIST_DEPTH:
            return False
        if isinstance(cur, str):
            total_bytes += len(cur.encode("utf-8", errors="surrogatepass"))
        elif isinstance(cur, (bytes, bytearray, memoryview)):
            total_bytes += (len(cur) * 4) // 3 + 4
        elif isinstance(cur, dict):
            mapping = cast("dict[Any, Any]", cur)
            for k, v in mapping.items():
                if isinstance(k, str):
                    total_bytes += len(k.encode("utf-8", errors="surrogatepass")) + 12
                else:
                    total_bytes += 16
                stack.append((v, depth + 1))
        elif isinstance(cur, list):
            total_bytes += 8
            stack.extend((v, depth + 1) for v in cast("list[Any]", cur))
        else:
            total_bytes += 16
        if total_bytes > max_expanded_bytes:
            return False
    return True


class _PlistAbort(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _preflight_xml_plist(payload: bytes, *, max_bytes: int) -> str | None:
    """Linear-time expat preflight rejecting entities, non-UTF-8 encodings, and deep nesting."""
    parser = _expat.ParserCreate()
    depth = 0
    elems = 0
    text_bytes = 0

    def _xml_decl(_version: str, encoding: str | None, _standalone: int) -> None:
        if encoding is not None and encoding.strip().lower() not in _ALLOWED_XML_ENCODINGS:
            raise _PlistAbort("plist_utf16_rejected")

    def _entity(*_args: object, **_kwargs: object) -> Any:
        raise _PlistAbort("plist_entity_rejected")

    def _start(_name: str, attrs: dict[str, str]) -> None:
        nonlocal depth, elems, text_bytes
        depth += 1
        elems += 1
        text_bytes += sum(len(k) + len(v) for k, v in attrs.items())
        if depth > MAX_PLIST_DEPTH:
            raise _PlistAbort("plist_depth_exceeded")
        if elems > MAX_PLIST_NODES or text_bytes > max_bytes:
            raise _PlistAbort("plist_too_large")

    def _end(_name: str) -> None:
        nonlocal depth
        depth = max(0, depth - 1)

    def _data(chunk: str) -> None:
        nonlocal text_bytes
        text_bytes += len(chunk)
        if text_bytes > max_bytes:
            raise _PlistAbort("plist_too_large")

    parser.XmlDeclHandler = _xml_decl
    parser.EntityDeclHandler = _entity
    parser.UnparsedEntityDeclHandler = _entity
    parser.NotationDeclHandler = _entity
    parser.ExternalEntityRefHandler = _entity
    parser.StartElementHandler = _start
    parser.EndElementHandler = _end
    parser.CharacterDataHandler = _data
    try:
        step = 65536
        for pos in range(0, len(payload), step):
            parser.Parse(payload[pos : pos + step], pos + step >= len(payload))
    except _PlistAbort as exc:
        return exc.reason
    except _expat.ExpatError as exc:
        logger.debug("plist expat preflight failed (%s)", type(exc).__name__)
        return "plist_decode_failed"
    return None


def load_plist_safely(raw: bytes, *, max_bytes: int) -> tuple[Any, str | None]:
    """``(obj, None)`` or ``(None, reason)``; entities, UTF-16/32, DAG bombs and deep nesting are refused."""
    if len(raw) > max_bytes:
        return None, "plist_too_large"
    is_binary = raw.startswith(b"bplist00")
    payload = raw
    if not is_binary:
        if raw[:4] in (b"\x00\x00\xfe\xff", b"\xff\xfe\x00\x00") or raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
            return None, "plist_utf16_rejected"
        from fxapk.core.sample_intake import _skip_xml_trivia

        start = 3 if raw.startswith(b"\xef\xbb\xbf") else 0
        begin = _skip_xml_trivia(raw, start)
        if begin < 0:
            return None, "plist_decode_failed"
        payload = raw[begin:]
        if b"\x00" in payload:
            return None, "plist_utf16_rejected"
        pre_err = _preflight_xml_plist(payload, max_bytes=max_bytes)
        if pre_err is not None:
            return None, pre_err
    try:
        obj = plistlib.loads(payload, fmt=plistlib.FMT_BINARY if is_binary else plistlib.FMT_XML)
    except Exception as exc:  # noqa: BLE001 - untrusted plist; failure is reported to caller
        logger.debug("plist decode failed (%s)", type(exc).__name__)
        return None, "plist_decode_failed"
    expanded_cap = min(max_bytes, max(256 * 1024, len(raw) * 16), 16 * 1024 * 1024)
    if not plist_shape_ok(obj, max_expanded_bytes=expanded_cap):
        return None, "plist_depth_exceeded"
    return obj, None


def _arch_name(cpu: int, sub: int) -> str:
    if cpu == CPU_TYPE_ARM64 and (sub & 0xFF) == 2:
        return "arm64e"
    if cpu == CPU_TYPE_ARM:
        return _ARM_SUBTYPES.get(sub & 0xFF, "arm")
    return _CPU_NAMES.get(cpu, f"cpu_0x{cpu:x}")


def _cstr(view: memoryview, start: int, end: int) -> str:
    raw = bytes(view[start:end])
    nul = raw.find(b"\x00")
    return (raw if nul < 0 else raw[:nul]).decode("utf-8", errors="replace")


def _ver(v: int) -> str:
    return f"{v >> 16}.{(v >> 8) & 0xFF}.{v & 0xFF}"


def _select_slice(view: memoryview, result: MachoParseResult) -> tuple[int, int] | None:
    entry = _FAT.get(struct.unpack_from(">I", view, 0)[0])
    if entry is None:
        return 0, len(view)
    result.is_fat = True
    nfat = struct.unpack_from(">I", view, 4)[0]
    table_end = 8 + nfat * entry
    if not 1 <= nfat <= MAX_FAT_ARCHS or table_end > len(view):
        result.errors.append("fat_arch_table_invalid")
        return None
    valid: list[tuple[int, int, int, str]] = []
    for index in range(nfat):
        base = 8 + index * entry
        if entry == 20:
            cpu, sub, off, size, align = struct.unpack_from(">IIIII", view, base)
        else:
            cpu, sub, off, size, align, _res = struct.unpack_from(">IIQQII", view, base)
        name = _arch_name(cpu, sub)
        result.architectures.append(name)
        if align > 31 or size < 28 or off < table_end or off + size > len(view):
            result.warnings.append(f"fat_slice_invalid:{index}")
        elif (thin_hdr := _THIN.get(bytes(view[off:off + 4]))) is None:  # also refuses nested fat headers
            result.warnings.append(f"fat_slice_not_thin:{index}")
        else:
            se, sis64 = thin_hdr
            if size < (32 if sis64 else 28):
                result.warnings.append(f"fat_slice_invalid:{index}")
            else:
                scpu, ssub = struct.unpack_from(se + "II", view, off + 4)
                if scpu != cpu or (ssub & 0x00FFFFFF) != (sub & 0x00FFFFFF):
                    result.warnings.append(f"fat_slice_arch_mismatch:{index}")
                else:
                    valid.append((cpu, off, size, name))
    if not valid:
        result.errors.append("fat_no_valid_slice")
        return None
    pick = valid[0]
    for want in (CPU_TYPE_ARM64, CPU_TYPE_X86_64, CPU_TYPE_ARM):
        hit = next((v for v in valid if v[0] == want), None)
        if hit is not None:
            pick = hit
            break
    result.selected_arch = pick[3]
    return pick[1], pick[2]


def _segment(view: memoryview, off: int, cmd: int, cmdsize: int, info: _SliceInfo,
             result: MachoParseResult) -> None:
    e, is64 = info.endian, cmd == 0x19
    fmt = e + ("16sQQQQiiII" if is64 else "16sIIIIiiII")
    hsz, ssz = struct.calcsize(fmt), (80 if is64 else 68)
    if cmdsize < 8 + hsz:
        result.warnings.append(f"load_command_truncated:0x{cmd:x}")
        return
    name, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, _fl = struct.unpack_from(
        fmt, view, off + 8)
    if 8 + hsz + nsects * ssz > cmdsize:
        result.warnings.append("segment_sections_truncated")
        nsects = max(0, (cmdsize - 8 - hsz) // ssz)
    seg_name = name.split(b"\x00", 1)[0].decode("utf-8", "replace")
    if filesize > 0 and (fileoff > len(view) or fileoff + filesize > len(view)):
        result.warnings.append(f"segment_out_of_bounds:{seg_name}")
    sects: list[dict[str, Any]] = []
    seg: dict[str, Any] = {
        "name": seg_name, "vmaddr": vmaddr,
        "vmsize": vmsize, "fileoff": fileoff, "filesize": filesize, "maxprot": maxprot,
        "initprot": initprot, "sections": sects,
    }
    sfmt = e + ("16s16sQQIIIII" if is64 else "16s16sIIIIIII")
    for j in range(nsects):
        if len(info.sections) >= MAX_SECTIONS:
            result.warnings.append("section_cap_reached")
            break
        sn, sg, addr, size, soff, _al, _ro, _nr, sflags = struct.unpack_from(
            sfmt, view, off + 8 + hsz + j * ssz)
        sect_name = sn.split(b"\x00", 1)[0].decode("utf-8", "replace")
        sect_segname = sg.split(b"\x00", 1)[0].decode("utf-8", "replace")
        sect: dict[str, Any] = {
            "sectname": sect_name,
            "segname": sect_segname,
            "addr": addr, "size": size, "offset": soff, "flags": sflags,
        }
        if size > 0 and (sflags & 0xFF) not in _ZEROFILL:
            in_seg = (
                (not seg_name or sect_segname == seg_name)
                and filesize > 0
                and fileoff + filesize <= len(view)
                and fileoff <= soff
                and soff + size <= fileoff + filesize
                and vmsize >= size
                and vmaddr <= addr
                and addr + size <= vmaddr + vmsize
                and (soff - fileoff) == (addr - vmaddr)
            )
            if not in_seg:
                sect["outside_segment"] = True
                result.warnings.append(f"section_outside_segment:{sect_segname},{sect_name}")
        sects.append(sect)
        info.sections.append(sect)
    info.segments.append(seg)


def _load_command(view: memoryview, off: int, cmd: int, cmdsize: int, info: _SliceInfo,
                  result: MachoParseResult) -> None:
    e = info.endian
    if cmd in (0x1, 0x19):
        _segment(view, off, cmd, cmdsize, info, result)
    elif cmd in _DYLIB_CMDS or cmd == 0x8000001C:
        low = 12 if cmd == 0x8000001C else 24
        if cmdsize < low:
            result.warnings.append(f"load_command_truncated:0x{cmd:x}")
            return
        name_off = struct.unpack_from(e + "I", view, off + 8)[0]
        if not low <= name_off < cmdsize:
            result.warnings.append(f"load_command_bad_name_offset:0x{cmd:x}")
            return
        value = _cstr(view, off + name_off, off + cmdsize)
        (result.rpaths if cmd == 0x8000001C else result.dylibs).append(value)
    elif cmd == 0x1B and cmdsize >= 24:
        h = bytes(view[off + 8:off + 24]).hex().upper()
        result.uuid = f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"
    elif cmd == 0x32 and cmdsize >= 24:
        plat, minos, sdk = struct.unpack_from(e + "III", view, off + 8)
        result.platform_name = _PLATFORMS.get(plat, f"platform_{plat}")
        result.min_os_version, result.sdk_version = _ver(minos), _ver(sdk)
    elif cmd in _VERSION_MIN and cmdsize >= 16 and not result.platform_name:
        version, sdk = struct.unpack_from(e + "II", view, off + 8)
        result.platform_name = _VERSION_MIN[cmd]
        result.min_os_version, result.sdk_version = _ver(version), _ver(sdk)
    elif cmd in (0x21, 0x2C):
        if cmdsize < (20 if cmd == 0x21 else 24):
            result.warnings.append(f"load_command_truncated:0x{cmd:x}")
            result.warnings.append("encryption_info_truncated")
            return
        coff, csize, cid = struct.unpack_from(e + "III", view, off + 8)
        if result.crypt_ranges or result.cryptid or result.cryptoff or result.cryptsize:
            result.warnings.append("duplicate_encryption_info")
        if cid != 0:
            if not result.is_encrypted:
                result.cryptoff, result.cryptsize, result.cryptid = coff, csize, cid
            result.is_encrypted = True
            if csize > 0:
                result.crypt_ranges.append((coff, coff + csize))
        elif not result.is_encrypted and not result.cryptsize:
            result.cryptoff, result.cryptsize, result.cryptid = coff, csize, cid
    elif cmd == 0x80000028 and cmdsize >= 24:
        result.entryoff = struct.unpack_from(e + "Q", view, off + 8)[0]
    elif cmd == 0x1D and cmdsize >= 16:
        info.code_sig = cast("tuple[int, int]", struct.unpack_from(e + "II", view, off + 8))
    elif cmd == 0x2 and cmdsize >= 24:
        info.symtab = cast("tuple[int, int, int, int]", struct.unpack_from(e + "IIII", view, off + 8))
    elif cmd == 0x80000033 and cmdsize >= 16:
        info.exports = cast("tuple[int, int]", struct.unpack_from(e + "II", view, off + 8))
    elif cmd in (0x22, 0x80000022) and cmdsize >= 48 and info.exports is None:
        info.exports = cast("tuple[int, int]", struct.unpack_from(e + "II", view, off + 40))


def _walk(view: memoryview, result: MachoParseResult) -> _SliceInfo | None:
    hdr = _THIN.get(bytes(view[:4]))
    if hdr is None:
        result.errors.append("macho_bad_magic")
        return None
    e, is64 = hdr
    hsize = 32 if is64 else 28
    if len(view) < hsize:
        result.errors.append("macho_header_truncated")
        return None
    _m, cpu, sub, ftype, ncmds, sizeofcmds, _flags = struct.unpack_from(e + "7I", view, 0)
    result.endian, result.is_64 = ("little" if e == "<" else "big"), is64
    result.filetype = _FILETYPES.get(ftype, f"filetype_{ftype}")
    if not result.selected_arch:
        result.selected_arch = _arch_name(cpu, sub)
        result.architectures.append(result.selected_arch)
    if ncmds > MAX_LOAD_COMMANDS or sizeofcmds > len(view) - hsize:
        result.errors.append("load_commands_out_of_bounds")
        return None
    info = _SliceInfo(e, is64)
    result.segments = info.segments
    off, end = hsize, hsize + sizeofcmds
    for _ in range(ncmds):
        if off + 8 > end:
            result.errors.append("load_command_truncated")
            break
        cmd, cmdsize = struct.unpack_from(e + "II", view, off)
        if cmdsize < 8 or cmdsize % 4 or off + cmdsize > end:
            result.errors.append(f"load_command_bad_size:0x{cmd:x}")
            break
        try:
            _load_command(view, off, cmd, cmdsize, info, result)
        except struct.error as exc:
            logger.debug("Mach-O load command 0x%x truncated (%s)", cmd, exc)
            result.warnings.append(f"load_command_truncated:0x{cmd:x}")
        off += cmdsize
    if not result.errors and off != end:
        result.warnings.append("load_commands_size_mismatch")
    return info


def _code_directory(blob: memoryview) -> dict[str, Any] | None:
    if len(blob) < 44:
        return None
    version, flags, _hash_off, ident_off = struct.unpack_from(">IIII", blob, 8)
    hash_type = blob[37]
    cd: dict[str, Any] = {
        "version": version, "flags": flags, "hash_type": hash_type, "identifier": "",
        "team_id": "", "cd_blob_sha256": hashlib.sha256(blob).hexdigest(), "cdhash": "",
    }
    if 0 < ident_off < len(blob):
        cd["identifier"] = _cstr(blob, ident_off, len(blob))
    if version >= 0x20200 and len(blob) >= 52:
        team_off = struct.unpack_from(">I", blob, 48)[0]
        if 0 < team_off < len(blob):
            cd["team_id"] = _cstr(blob, team_off, len(blob))
    if hash_type in (2, 3):
        cd["cdhash"] = cd["cd_blob_sha256"][:40]
    elif hash_type == 4:
        cd["cdhash"] = hashlib.sha384(blob).hexdigest()[:40]
    return cd


def _code_signature(blob: memoryview, result: MachoParseResult) -> None:
    if len(blob) < 12:
        result.warnings.append("code_signature_truncated")
        return
    magic, length, count = struct.unpack_from(">III", blob, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE or not 12 <= length <= len(blob):
        result.warnings.append("code_signature_not_superblob")
        return
    if count > MAX_CODE_SIG_BLOBS or 12 + count * 8 > length:
        result.warnings.append("code_signature_blob_count_invalid")
        return
    cds: list[dict[str, Any]] = []
    xml_seen = False
    seen_boffs: set[int] = set()
    for index in range(count):
        _slot, boff = struct.unpack_from(">II", blob, 12 + index * 8)
        if boff in seen_boffs:
            result.warnings.append(f"code_signature_blob_duplicate:{index}")
            continue
        seen_boffs.add(boff)
        if boff < 12 + count * 8 or boff + 8 > length:
            result.warnings.append(f"code_signature_blob_out_of_bounds:{index}")
            continue
        bmagic, blen = struct.unpack_from(">II", blob, boff)
        if blen < 8 or boff + blen > length:
            result.warnings.append(f"code_signature_blob_out_of_bounds:{index}")
            continue
        sub = blob[boff:boff + blen]
        if bmagic == CSMAGIC_CODEDIRECTORY:
            cd = _code_directory(sub)
            if cd is not None:
                cds.append(cd)
        elif bmagic == CSMAGIC_EMBEDDED_ENTITLEMENTS:
            xml_seen = True
            if len(sub) - 8 > MAX_ENTITLEMENTS_BYTES:
                result.warnings.append("entitlements_plist_too_large")
                continue
            body = bytes(sub[8:])
            result.entitlements_xml = body.decode("utf-8", errors="replace")
            obj, reason = load_plist_safely(body, max_bytes=MAX_ENTITLEMENTS_BYTES)
            if isinstance(obj, dict):
                result.entitlements = cast("dict[str, Any]", obj)
            else:
                result.warnings.append(f"entitlements_{reason or 'not_dict'}")
        elif bmagic == CSMAGIC_EMBEDDED_ENTITLEMENTS_DER:
            result.entitlements_der_present = True
        elif bmagic == CSMAGIC_BLOBWRAPPER:
            if len(sub) - 8 > MAX_CMS_BLOB_BYTES:
                result.warnings.append("code_signature_cms_too_large")
                continue
            payload = bytes(sub[8:])
            if not payload:
                result.warnings.append("code_signature_cms_empty")
                continue
            cms = cms_pkcs7.parse_cms_signed_data(payload, scheme="macho-cms", allow_ber=True)
            result.warnings.extend(f"macho_cms:{w}" for w in (*cms.errors, *cms.warnings))
            if cms.errors:
                continue
            if cms.signer_count == 0 and cms.certificates:
                result.warnings.append("macho_cms_signerless")
            seen = {d.sha256 for d in result.cert_details}
            seen_chain = {d.sha256 for d in result.cert_chain_details}
            for cert, detail in zip(cms.signer_certificates, cms.signer_cert_details):
                if detail.sha256 not in seen:
                    seen.add(detail.sha256)
                    result.certificates.append(cert)
                    result.cert_details.append(detail)
            for detail in cms.cert_details:
                if detail.sha256 not in seen and detail.sha256 not in seen_chain:
                    seen_chain.add(detail.sha256)
                    result.cert_chain_details.append(detail)
    if result.entitlements_der_present and not xml_seen:
        result.warnings.append("entitlements_der_only")
    if cds:
        preferred = next((cd for cd in cds if cd["hash_type"] in (2, 3, 4)), cds[0])
        result.code_directory = {**preferred, "code_directory_count": len(cds)}


class _Sink:
    def __init__(self, result: MachoParseResult, base: int, *, endian: str = "<",
                 image_base: int = 0) -> None:
        self.result, self.base = result, base
        self.endian = endian
        self.image_base = image_base
        self.crypt_ranges: list[tuple[int, int]] = list(result.crypt_ranges)
        if result.cryptid and result.cryptsize and not self.crypt_ranges:
            self.crypt_ranges.append((result.cryptoff, result.cryptoff + result.cryptsize))
        self.pairs: set[tuple[str, str]] = set()
        self.values: set[str] = set()
        self.total = 0
        self.scanned_bytes = 0
        self.cfstrings_scanned = 0
        self.covered_ranges: list[tuple[int, int]] = []
        self.full = False
        self.skipped: dict[str, int] = {}

    def skip(self, reason: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1

    def is_encrypted_span(self, start: int, end: int) -> bool:
        return any(hi > lo and start < hi and end > lo for lo, hi in self.crypt_ranges)

    def add(self, raw: bytes, encoding: str, section: str, slice_off: int,
            *, only_new: bool = False) -> None:
        if self.is_encrypted_span(slice_off, slice_off + len(raw)):
            self.skip("encrypted")
            return
        if len(raw) > MAX_STRING_LEN * 4:
            self.skip("overlong")
            return
        codec = ("utf-16-le" if self.endian == "<" else "utf-16-be") if encoding == "utf-16le" else "utf-8"
        value = raw.decode(codec, errors="replace")
        if len(value) > MAX_STRING_LEN:
            self.skip("overlong")
        elif _CTRL.search(value) is not None or not value.strip() or (
            encoding == "ascii" and not value.isascii()
        ):
            self.skip("not_text")
        elif (section, value) not in self.pairs and not (only_new and value in self.values):
            if len(self.result.strings) >= MAX_STRINGS or self.total + len(raw) > (
                MAX_STRING_BYTES_TOTAL
            ):
                self.full = True
                return
            self.pairs.add((section, value))
            self.values.add(value)
            self.total += len(raw)
            out_enc = ("utf-16le" if self.endian == "<" else "utf-16be") if encoding == "utf-16le" else "utf-8"
            self.result.strings.append(MachoString(
                value, section, self.base + slice_off, out_enc
            ))


def _resolve_vm(info: _SliceInfo, vm: int, nbytes: int, limit: int) -> int | None:
    for seg in info.segments:
        start, fsize = seg["vmaddr"], seg["filesize"]
        if fsize and start <= vm and vm + nbytes <= start + fsize:
            foff = seg["fileoff"] + (vm - start)
            return foff if foff + nbytes <= limit else None
    return None


def _image_base(info: _SliceInfo) -> int:
    return next((s["vmaddr"] for s in info.segments if s["fileoff"] == 0 and s["filesize"]), 0)


def _resolve_ptr(info: _SliceInfo, ptr: int, nbytes: int, limit: int, *,
                 base: int | None = None) -> int | None:
    img_base = _image_base(info) if base is None else base
    # Raw pointer, then chained-fixup rebase encodings (36-bit target / 32-bit base offset).
    for cand in dict.fromkeys((ptr, ptr & 0xFFFFFFFFF, img_base + (ptr & 0xFFFFFFFF),
                               img_base + (ptr & 0xFFFFFFFFF))):
        foff = _resolve_vm(info, cand, nbytes, limit)
        if foff is not None:
            return foff
    return None


def _uncovered_spans(start: int, end: int, covered: list[tuple[int, int]]) -> list[tuple[int, int]]:
    spans = [(start, end)]
    for clo, chi in covered:
        nxt: list[tuple[int, int]] = []
        for slo, shi in spans:
            if chi <= slo or clo >= shi:
                nxt.append((slo, shi))
            else:
                if slo < clo:
                    nxt.append((slo, clo))
                if chi < shi:
                    nxt.append((chi, shi))
        spans = nxt
        if not spans:
            break
    return spans


def _scan_section(view: memoryview, info: _SliceInfo, sect: dict[str, Any], kind: str,
                  sink: _Sink) -> None:
    section = f"{sect['segname']},{sect['sectname']}"
    if sect.get("outside_segment"):
        return
    off, size = sect["offset"], sect["size"]
    if size == 0 or (sect["flags"] & 0xFF) in _ZEROFILL:
        return
    if off + size > len(view):
        sink.result.warnings.append(f"section_out_of_bounds:{section}")
        return
    if any(lo <= off and off + size <= hi for lo, hi in sink.crypt_ranges if hi > lo):
        sink.result.warnings.append(f"section_encrypted_skipped:{section}")
        return
    if kind == "cfstring":
        if any(off < chi and off + size > clo for clo, chi in sink.covered_ranges):
            sink.result.warnings.append(f"section_overlap_skipped:{section}")
            return
        rem = MAX_SECTION_SCAN_BYTES - sink.scanned_bytes
        if rem <= 0:
            sink.full = True
            return
        scan_size = min(size, rem)
        if scan_size < size:
            sink.result.warnings.append(f"section_scan_budget_reached:{section}")
        sink.scanned_bytes += scan_size
        sink.covered_ranges.append((off, off + scan_size))
        stride = 32 if info.is_64 else 16
        fmt = info.endian + ("QQQQ" if info.is_64 else "IIII")
        for index in range(scan_size // stride):
            if sink.full or sink.cfstrings_scanned >= MAX_CFSTRINGS:
                sink.full = True
                return
            sink.cfstrings_scanned += 1
            entry_off = off + index * stride
            if sink.is_encrypted_span(entry_off, entry_off + stride):
                sink.skip("encrypted")
                continue
            _isa, flags, ptr, length = struct.unpack_from(fmt, view, entry_off)
            utf16 = bool(flags & 0x10)
            if length > MAX_STRING_LEN:
                sink.skip("overlong")
                continue
            if length <= 0 or (not utf16 and (flags & 0x07C0) != 0x07C0):
                sink.skip("cfstring_shape")
                continue
            nbytes = length * 2 if utf16 else length
            foff = _resolve_ptr(info, ptr, nbytes, len(view), base=sink.image_base)
            if foff is None:
                sink.skip("cfstring_unresolved")
                continue
            sink.add(bytes(view[foff:foff + nbytes]), "utf-16le" if utf16 else "utf-8",
                     section, foff, only_new=True)
        return
    spans = _uncovered_spans(off, off + size, sink.covered_ranges)
    if not spans:
        sink.result.warnings.append(f"section_overlap_skipped:{section}")
        return
    width = 2 if kind == "utf-16le" else 1
    terminator = b"\x00" * width
    min_units = 2 if width == 2 else 4
    for slo, shi in spans:
        rem = MAX_SECTION_SCAN_BYTES - sink.scanned_bytes
        if rem <= 0:
            sink.full = True
            return
        chunk_end = min(shi, slo + rem)
        if chunk_end < shi:
            sink.result.warnings.append(f"section_scan_budget_reached:{section}")
        sink.scanned_bytes += chunk_end - slo
        sink.covered_ranges.append((slo, chunk_end))
        raw = bytes(view[slo:chunk_end])
        n_raw = len(raw)
        clipped_end = chunk_end < off + size
        clipped_start = slo > off and bytes(view[slo - width : slo]) != terminator
        if width == 1:
            for m in _NON_NUL_4.finditer(raw):
                if sink.full:
                    break
                if (clipped_start and m.start() == 0) or (clipped_end and m.end() == n_raw):
                    sink.skip("truncated_at_budget")
                    continue
                sink.add(m.group(), kind, section, slo + m.start())
        else:
            pos = 0
            while pos < n_raw and not sink.full:
                end = raw.find(terminator, pos)
                while end >= 0 and (end - pos) % 2:
                    end = raw.find(terminator, end + 1)
                end = n_raw if end < 0 else end
                if (clipped_start and pos == 0) or (clipped_end and end == n_raw):
                    sink.skip("truncated_at_budget")
                elif (end - pos) // width >= min_units:
                    sink.add(raw[pos:end], kind, section, slo + pos)
                pos = end + width


def _extract_strings(view: memoryview, info: _SliceInfo, result: MachoParseResult,
                     base: int) -> None:
    sink = _Sink(result, base, endian=info.endian, image_base=_image_base(info))
    for sectname, kind in _STRING_PHASES:
        for sect in info.sections:
            if sect["sectname"] == sectname and not sink.full:
                _scan_section(view, info, sect, kind, sink)
    if sink.full:
        result.warnings.append("string_budget_reached")
    result.warnings.extend(f"strings_skipped:{k}={v}" for k, v in sorted(sink.skipped.items()))


def parse_macho(data: bytes | bytearray | memoryview, *, extract_strings: bool = True
                ) -> MachoParseResult:
    """Parse one Mach-O image (thin or fat; the preferred slice is analysed). Never raises
    on malformed input: problems land in ``errors`` / ``warnings``."""
    result = MachoParseResult()
    view = memoryview(data)
    if len(view) > MAX_MACHO_BYTES:
        result.errors.append("macho_too_large")
        return result
    if len(view) < 28:
        result.errors.append("macho_truncated")
        return result
    picked = _select_slice(view, result)
    if picked is None:
        return result
    base, size = picked
    sl = view[base:base + size]
    result.slice_offset, result.slice_size = base, size
    info = _walk(sl, result)
    if info is None:
        return result
    if info.code_sig is not None:
        dataoff, datasize = info.code_sig
        if datasize and dataoff + datasize <= len(sl):
            _code_signature(sl[dataoff:dataoff + datasize], result)
        else:
            result.warnings.append("code_signature_out_of_bounds")
    if extract_strings:
        _extract_strings(sl, info, result, base)
    result.ok = not result.errors
    return result


def _uleb(buf: bytes, pos: int) -> tuple[int | None, int]:
    value = shift = 0
    while pos < len(buf) and shift <= 63:
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
    return None, pos


def _walk_export_trie(
    trie: bytes,
    emit: Callable[[str, int, int], None],
    *,
    targets: frozenset[str] | None = None,
) -> None:
    stack: list[tuple[int, str]] = [(0, "")]
    queued: set[int] = {0}
    visited = 0
    while stack and visited < MAX_TRIE_NODES:
        node, prefix = stack.pop()
        if node >= len(trie):
            continue
        visited += 1
        term, pos = _uleb(trie, node)
        if term is None:
            continue
        if term:
            flags, q = _uleb(trie, pos)
            if flags is not None and not flags & 0x08:  # re-exports carry no local address
                addr, q = _uleb(trie, q)
                if addr is not None and (targets is None or prefix in targets):
                    emit(prefix, addr, flags & 0x03)
        pos += term
        if pos >= len(trie):
            continue
        nchild, pos = trie[pos], pos + 1
        for _ in range(nchild):
            nul = trie.find(b"\x00", pos)
            if nul < 0:
                break
            edge, pos = trie[pos:nul].decode("utf-8", "replace"), nul + 1
            child, pos = _uleb(trie, pos)
            if child is None:
                break
            if child in queued or child >= len(trie):
                continue
            next_prefix = prefix + edge
            if len(next_prefix) > 4096:
                continue
            if targets is not None and not any(t.startswith(next_prefix) for t in targets):
                continue
            if len(stack) >= MAX_TRIE_NODES:
                break
            queued.add(child)
            stack.append((child, next_prefix))


def find_macho_symbol_offsets(
    data: bytes | bytearray | memoryview, names: set[str] | frozenset[str]
) -> tuple[bytes | memoryview, dict[str, int]]:
    """Map exported symbol names to file offsets inside the preferred (arm64-first) slice.

    Uses ``LC_SYMTAB`` external defined symbols and the export trie (``LC_DYLD_EXPORTS_TRIE``
    or ``LC_DYLD_INFO_ONLY``); a leading ``_`` is tolerated. Returns ``(slice, offsets)``.
    """
    view = memoryview(data)
    probe = MachoParseResult()
    if not names or not 28 <= len(view) <= MAX_MACHO_BYTES:
        return view[:0], {}
    picked = _select_slice(view, probe)
    if picked is None:
        return view[:0], {}
    sl = view[picked[0]:picked[0] + picked[1]]
    info = _walk(sl, probe)
    if info is None:
        return sl, {}
    found: dict[str, int] = {}

    def record(sym: str, vm: int) -> None:
        key = sym if sym in names else (sym[1:] if sym[:1] == "_" and sym[1:] in names else None)
        if key is not None and key not in found:
            foff = _resolve_vm(info, vm, 1, len(sl))
            if foff is not None:
                found[key] = foff

    if info.symtab is not None:
        symoff, nsyms, stroff, strsize = info.symtab
        esz = 16 if info.is_64 else 12
        fmt = info.endian + ("IBBHQ" if info.is_64 else "IBBHI")
        if nsyms <= MAX_SYMBOLS and symoff + nsyms * esz <= len(sl) and stroff + strsize <= len(sl):
            strtab = bytes(sl[stroff:stroff + strsize])
            for index in range(nsyms):
                strx, ntype, _sect, _desc, value = struct.unpack_from(fmt, sl, symoff + index * esz)
                if ntype & 0xE0 or not ntype & 0x01 or (ntype & 0x0E) != 0x0E or strx >= strsize:
                    continue
                nul = strtab.find(b"\x00", strx)
                record(strtab[strx:nul if nul >= 0 else strsize].decode("utf-8", "replace"), value)
        else:
            logger.debug("Mach-O symtab out of bounds; skipped")
    if info.exports is not None:
        toff, tsize = info.exports
        if tsize and toff + tsize <= len(sl):
            image_base = _image_base(info)
            trie_targets = frozenset(names) | frozenset(f"_{n}" for n in names)
            _walk_export_trie(
                bytes(sl[toff:toff + tsize]),
                lambda sym, addr, kind: record(sym, addr if kind == 2 else image_base + addr),
                targets=trie_targets,
            )
    return sl, found

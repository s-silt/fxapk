"""Magic-first, bounded sample-kind detection for multi-platform intake.

Classification reads at most a fixed header, a bounded and fully validated ZIP central
directory (never member data) and, for property-list candidates, a capped profile body.
Symlinks, Windows reparse points and linked ancestors are rejected before any open, and the
opened descriptor must still be the same regular file. The verdict only routes a sample to a
parsing backend; it is not evidence about the sample's behaviour.
"""

from __future__ import annotations

import logging
import os
import plistlib
import re
import stat
import struct
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final, Literal, cast

from fxapk.core import cms_pkcs7
from fxapk.core.bounded_io import has_unsafe_link_in_chain, is_symlink_or_reparse_stat

logger = logging.getLogger(__name__)

KIND_ANDROID_APK: Final = "android_apk"
KIND_APK_SPLIT_DIR: Final = "apk_split_dir"
KIND_IOS_IPA: Final = "ios_ipa"
KIND_IOS_DIR: Final = "ios_dir"
KIND_IOS_MACHO: Final = "ios_macho"
KIND_IOS_PROFILE: Final = "ios_profile"
KIND_WINDOWS_PE: Final = "windows_pe"
KIND_WINDOWS_MSI: Final = "windows_msi"
KIND_WINDOWS_ZIP: Final = "windows_zip"
KIND_WINDOWS_DIR: Final = "windows_dir"

SampleKind = Literal[
    "android_apk", "apk_split_dir", "ios_ipa", "ios_dir", "ios_macho", "ios_profile",
    "windows_pe", "windows_msi", "windows_zip", "windows_dir",
]

ANDROID_KINDS: Final = frozenset({KIND_ANDROID_APK, KIND_APK_SPLIT_DIR})
IOS_KINDS: Final = frozenset({KIND_IOS_IPA, KIND_IOS_DIR, KIND_IOS_MACHO, KIND_IOS_PROFILE})
WINDOWS_KINDS: Final = frozenset(
    {KIND_WINDOWS_PE, KIND_WINDOWS_MSI, KIND_WINDOWS_ZIP, KIND_WINDOWS_DIR}
)

HEADER_BYTES = 64 * 1024
MAX_DIR_SCAN_ENTRIES = 8192
MAX_PROFILE_BYTES = 16 * 1024 * 1024
MAX_ZIP_FILE_BYTES = 2 * 1024 * 1024 * 1024
MAX_ZIP_ENTRIES = 100_000
MAX_ZIP_CD_BYTES = 32 * 1024 * 1024
MAX_PE_LFANEW = 16 * 1024 * 1024
MAX_INFO_PLIST_BYTES = 1024 * 1024
MAX_FAT_ARCHS = 16
MAX_EOCD_CANDIDATES = 128

_OLE2_MAGIC = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"
#: Thin Mach-O magic bytes -> (minimum header size, ``cputype`` struct format).
_MACHO_THIN: dict[bytes, tuple[int, str]] = {
    b"\xfe\xed\xfa\xce": (28, ">I"),
    b"\xce\xfa\xed\xfe": (28, "<I"),
    b"\xfe\xed\xfa\xcf": (32, ">I"),
    b"\xcf\xfa\xed\xfe": (32, "<I"),
}
#: Fat magic -> ``fat_arch`` (20 bytes) / ``fat_arch_64`` (32 bytes) entry size.
_MACHO_FAT = {b"\xca\xfe\xba\xbe": 20, b"\xca\xfe\xba\xbf": 32}
_MACHO_CPU_TYPES = {7, 12, 18}
#: ``cputype`` high byte: none, ``CPU_ARCH_ABI64``, ``CPU_ARCH_ABI64_32``.
_MACHO_CPU_ABI = {0, 1, 2}
_MACHO_MIN_SLICE = 28
_ZIP_EOCD = b"PK\x05\x06"
_PKCS7_SIGNED_OID = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"
_IPA_STRONG = re.compile(r"^Payload/[^/]+\.app/(?:Info\.plist|embedded\.mobileprovision)$")
_IPA_WEAK = re.compile(r"^Payload/[^/]+\.app/[^/]+$")
_XML_ENTITY = re.compile(rb"<!ENTITY\b", re.IGNORECASE)
_LEADING_WS = re.compile(rb"[ \t\r\n]*")
_XML_PREFIXES = {b"<?xml", b"<!DOC", b"<plis"}
_MAX_XML_COMMENTS = 32
_WINDOWS_SUFFIXES = (
    ".exe", ".dll", ".msi", ".asar", ".ps1", ".bat", ".cmd", ".vbs", ".url", ".lnk", ".config",
)
_ANDROID_SUFFIXES = {".apk", ".xapk", ".apks"}
_OPEN_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_BINARY", 0)
    | getattr(os, "O_NONBLOCK", 0)
)


def is_android_kind(kind: str) -> bool:
    return kind in ANDROID_KINDS


def platform_for_kind(kind: str) -> str:
    if kind in ANDROID_KINDS:
        return "android"
    if kind in IOS_KINDS:
        return "ios"
    if kind in WINDOWS_KINDS:
        return "windows"
    raise ValueError(f"unknown_sample_kind:{kind}")


def _same_file(opened: os.stat_result, expected: os.stat_result) -> bool:
    if expected.st_ino == 0:  # filesystem without stable inode numbers
        return True
    return (opened.st_dev, opened.st_ino) == (expected.st_dev, expected.st_ino)


def _regular_file(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        logger.debug("Intake probe: %s not present", path.name)
        return False
    return stat.S_ISREG(st.st_mode) and not is_symlink_or_reparse_stat(st)


def _real_dir(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        logger.debug("Intake probe: %s not present", path.name)
        return False
    return stat.S_ISDIR(st.st_mode) and not is_symlink_or_reparse_stat(st)


def _scan_dir_bounded(path: Path) -> tuple[dict[str, int], set[str], bool]:
    """Bounded listing: ``({file_name: size}, {dir_name}, truncated)``; links are skipped."""
    files: dict[str, int] = {}
    dirs: set[str] = set()
    truncated = False
    with os.scandir(path) as it:
        for index, entry in enumerate(it):
            if index >= MAX_DIR_SCAN_ENTRIES:
                truncated = True
                logger.debug("Intake directory scan capped at %d entries", MAX_DIR_SCAN_ENTRIES)
                break
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                logger.debug("Intake directory entry vanished: %s", entry.name)
                continue
            if is_symlink_or_reparse_stat(st):
                continue
            if stat.S_ISREG(st.st_mode):
                files[entry.name] = st.st_size
            elif stat.S_ISDIR(st.st_mode):
                dirs.add(entry.name)
    return files, dirs, truncated


def _scan_dir(path: Path) -> tuple[dict[str, int], set[str]]:
    """Bounded listing: ``({file_name: size}, {dir_name})``; links are skipped."""
    files, dirs, _truncated = _scan_dir_bounded(path)
    return files, dirs


def _read_bounded(path: Path, limit: int) -> bytes | None:
    try:
        expected = os.lstat(path)
    except OSError:
        logger.debug("Intake probe: %s not present", path.name)
        return None
    if is_symlink_or_reparse_stat(expected) or not stat.S_ISREG(expected.st_mode):
        logger.debug("Intake probe: %s is not a plain regular file", path.name)
        return None
    try:
        fd = os.open(path, _OPEN_FLAGS)
    except OSError:
        logger.debug("Intake probe: cannot open %s", path.name)
        return None
    try:
        fst = os.fstat(fd)
        if (
            not stat.S_ISREG(fst.st_mode)
            or is_symlink_or_reparse_stat(fst)
            or not _same_file(fst, expected)
        ):
            logger.debug("Intake probe: %s changed identity before read", path.name)
            return None
        if fst.st_size > limit:
            return None
        return _read_exact(fd, fst.st_size)
    finally:
        os.close(fd)


def _read_exact(fd: int, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = os.read(fd, min(remaining, 1024 * 1024))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _skip_xml_trivia(raw: bytes, start: int) -> int:
    """Skip ASCII whitespace and up to 32 XML comments; return -1 on unclosed comment."""
    pos = start
    comments = 0
    while True:
        ws = _LEADING_WS.match(raw, pos)
        if ws is not None:
            pos = ws.end()
        if not raw.startswith(b"<!--", pos):
            return pos
        comments += 1
        if comments > _MAX_XML_COMMENTS:
            return -1
        close = raw.find(b"-->", pos + 4)
        if close < 0:
            return -1
        pos = close + 3


def _profile_dict(raw: bytes) -> dict[str, Any] | None:
    """Parse a binary or ASCII/UTF-8 XML plist dict; entity declarations are refused."""
    is_binary = raw.startswith(b"bplist00")
    payload = raw
    if not is_binary:
        if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
            logger.debug("Intake plist rejected: UTF-16 encoding")
            return None
        start = 3 if raw.startswith(b"\xef\xbb\xbf") else 0
        begin = _skip_xml_trivia(raw, start)
        if begin < 0 or raw[begin:begin + 5] not in _XML_PREFIXES:
            return None
        if _XML_ENTITY.search(raw) is not None:
            logger.debug("Intake plist rejected: XML entity declaration")
            return None
        payload = raw[begin:]
    try:
        obj = plistlib.loads(
            payload,
            fmt=plistlib.FMT_BINARY if is_binary else plistlib.FMT_XML,
        )
    except Exception as exc:  # noqa: BLE001 - untrusted plist; classification only
        logger.debug("Intake plist unreadable (%s)", type(exc).__name__)
        return None
    return cast("dict[str, Any]", obj) if isinstance(obj, dict) else None


def _bundle_info(path: Path) -> dict[str, Any] | None:
    """``Info.plist`` dict when it identifies a bundle, else ``None``."""
    raw = _read_bounded(path, MAX_INFO_PLIST_BYTES)
    if raw is None:
        return None
    info = _profile_dict(raw)
    if info is None or not ("CFBundleIdentifier" in info or "CFBundleExecutable" in info):
        logger.debug("Intake Info.plist lacks bundle identity keys")
        return None
    return info


def _is_app_name(name: str) -> bool:
    return name.endswith(".app") and len(name) > len(".app")


def _is_ios_bundle_dir(path: Path, files: dict[str, int], dirs: set[str]) -> bool:
    literal_app = path.name.endswith(".app") and not _is_app_name(path.name)
    if "Info.plist" in files and not literal_app:
        info = _bundle_info(path / "Info.plist")
        if info is not None:
            executable = info.get("CFBundleExecutable")
            if "embedded.mobileprovision" in files:
                return True
            if isinstance(executable, str) and executable in files:
                return True
            if any(name != "Info.plist" and size > 0 for name, size in files.items()):
                return True
    if "Payload" in dirs:
        payload = path / "Payload"
        try:
            _pfiles, app_dirs = _scan_dir(payload)
        except OSError:
            logger.debug("Intake Payload/ listing failed")
            return False
        for app in sorted(app_dirs):
            if _is_app_name(app) and (
                _regular_file(payload / app / "embedded.mobileprovision")
                or _bundle_info(payload / app / "Info.plist") is not None
            ):
                return True
    return False


def _is_windows_dir(path: Path, files: dict[str, int], dirs: set[str]) -> bool:
    return (
        _regular_file(path / "app.asar")
        or ("resources" in dirs and _real_dir(path / "resources") and (
            _regular_file(path / "resources" / "app.asar")
            or (_real_dir(path / "resources" / "app")
                and _regular_file(path / "resources" / "app" / "package.json"))
        ))
        or any(name.lower().endswith((".exe", ".dll")) for name in files)
    )


def _detect_directory(path: Path) -> SampleKind:
    files, dirs, truncated = _scan_dir_bounded(path)
    apks = [name for name in files if name.lower().endswith(".apk")]
    if len(apks) >= 2:  # split APK set wins over helper binaries or stray plists
        return KIND_APK_SPLIT_DIR
    if truncated:
        # Enumeration order is filesystem-dependent; if we hit the 8,192 cap without seeing a full
        # inventory, do not misroute a potentially valid split directory to another platform.
        return KIND_APK_SPLIT_DIR
    if _is_ios_bundle_dir(path, files, dirs):
        return KIND_IOS_DIR
    if _is_windows_dir(path, files, dirs):
        return KIND_WINDOWS_DIR
    return KIND_APK_SPLIT_DIR


def _pread(fd: int, offset: int, size: int) -> bytes:
    os.lseek(fd, offset, os.SEEK_SET)
    return _read_exact(fd, size)


def _is_pe(fd: int, hdr: bytes, file_size: int) -> bool:
    if len(hdr) < 64 or hdr[:2] != b"MZ":
        return False
    e_lfanew = struct.unpack_from("<I", hdr, 60)[0]
    if not 64 <= e_lfanew <= MAX_PE_LFANEW or e_lfanew + 4 > file_size:
        return False
    if e_lfanew + 4 <= len(hdr):
        return hdr[e_lfanew:e_lfanew + 4] == b"PE\x00\x00"
    return _pread(fd, e_lfanew, 4) == b"PE\x00\x00"


def _macho_cpu_ok(raw_cpu: int) -> bool:
    return (raw_cpu >> 24) in _MACHO_CPU_ABI and (raw_cpu & 0x00FFFFFF) in _MACHO_CPU_TYPES


def _is_macho(hdr: bytes, file_size: int) -> bool:
    magic = hdr[:4]
    thin = _MACHO_THIN.get(magic)
    if thin is not None:
        min_size, cpu_fmt = thin
        if file_size < min_size or len(hdr) < min_size:
            return False
        return _macho_cpu_ok(struct.unpack_from(cpu_fmt, hdr, 4)[0])
    entry_size = _MACHO_FAT.get(magic)
    if entry_size is None or len(hdr) < 8:
        return False
    nfat_arch = struct.unpack_from(">I", hdr, 4)[0]
    if not 1 <= nfat_arch <= MAX_FAT_ARCHS:
        return False
    table_end = 8 + nfat_arch * entry_size
    if table_end > min(len(hdr), file_size):
        return False
    for index in range(nfat_arch):
        base = 8 + index * entry_size
        if entry_size == 20:
            raw_cpu, _sub, off, size, align = struct.unpack_from(">IIIII", hdr, base)
        else:
            raw_cpu, _sub, off, size, align, _reserved = struct.unpack_from(">IIQQII", hdr, base)
        if not _macho_cpu_ok(raw_cpu) or align > 31 or size < _MACHO_MIN_SLICE:
            return False
        if off < table_end or off + size > file_size:
            return False
    return True


def _iter_eocd(tail: bytes) -> Iterator[tuple[int, int, int, int]]:
    """Yield self-consistent EOCD records in ``tail`` from the end (bounded)."""
    search_end = len(tail)
    yielded = 0
    while yielded < MAX_EOCD_CANDIDATES:
        rel = tail.rfind(_ZIP_EOCD, 0, search_end)
        if rel < 0:
            return
        search_end = rel
        if rel + 22 > len(tail):
            continue
        disk, cd_disk, disk_total, total, cd_size, cd_offset, comment_len = struct.unpack_from(
            "<HHHHIIH", tail, rel + 4
        )
        if (
            disk == 0 and cd_disk == 0 and disk_total == total
            and rel + 22 + comment_len == len(tail)
        ):
            yielded += 1
            yield rel, total, cd_size, cd_offset


def _find_eocd(tail: bytes) -> tuple[int, int, int, int] | None:
    """Last self-consistent EOCD in ``tail`` as ``(rel, total, cd_size, cd_offset)``."""
    return next(_iter_eocd(tail), None)


def _zip64_directory(
    fd: int, tail: bytes, rel: int, eocd: int
) -> tuple[int, int, int, int] | None:
    """ZIP64 ``(total, cd_size, cd_offset, directory_end)``; ``None`` when inconsistent."""
    if eocd < 20:
        return None
    loc = tail[rel - 20:rel] if rel >= 20 else _pread(fd, eocd - 20, 20)
    if len(loc) != 20 or loc[:4] != b"PK\x06\x07":
        return None
    loc_disk, z64_off, total_disks = struct.unpack("<LQL", loc[4:20])
    if loc_disk != 0 or total_disks != 1 or z64_off > eocd - 76:
        return None
    z64 = _pread(fd, z64_off, 56)
    if len(z64) != 56 or z64[:4] != b"PK\x06\x06":
        return None
    record_size = struct.unpack_from("<Q", z64, 4)[0]
    z64_disk, z64_cd_disk = struct.unpack_from("<LL", z64, 16)
    disk_total, total, cd_size, cd_offset = struct.unpack_from("<QQQQ", z64, 24)
    if (
        record_size < 44 or z64_off + 12 + record_size != eocd - 20
        or z64_disk != 0 or z64_cd_disk != 0 or disk_total != total
    ):
        return None
    return total, cd_size, cd_offset, z64_off


def _parse_cd(cd: bytes, total: int) -> list[tuple[str, int]] | None:
    out: list[tuple[str, int]] = []
    pos = 0
    while pos < len(cd):
        if pos + 46 > len(cd) or cd[pos:pos + 4] != b"PK\x01\x02":
            return None
        flags = struct.unpack_from("<H", cd, pos + 8)[0]
        size = struct.unpack_from("<I", cd, pos + 24)[0]
        name_len, extra_len, comment_len = struct.unpack_from("<HHH", cd, pos + 28)
        next_pos = pos + 46 + name_len + extra_len + comment_len
        if next_pos > len(cd) or len(out) >= total:
            return None
        raw_name = cd[pos + 46:pos + 46 + name_len]
        name = raw_name.decode("utf-8" if flags & 0x800 else "cp437", errors="replace")
        out.append((name.replace("\\", "/"), size))
        pos = next_pos
    return out if len(out) == total else None


def _zip_entries_with_eocd(fd: int, file_size: int) -> tuple[list[tuple[str, int]], int] | None:
    """Return ``(entries, eocd_offset)`` for the validated central directory, else ``None``.

    Raises ``ValueError`` when a structurally consistent ZIP exceeds intake size, entry-count,
    or central-directory byte budgets so oversized archives are rejected instead of falling
    through to ``KIND_ANDROID_APK``.
    """
    if file_size < 22:
        return None
    tail_len = min(file_size, 22 + 0xFFFF)
    tail_base = file_size - tail_len
    tail = _pread(fd, tail_base, tail_len)
    if len(tail) != tail_len:
        return None
    budget_error: str | None = None
    for rel, total, cd_size, cd_offset in _iter_eocd(tail):
        eocd = tail_base + rel
        directory_end = eocd
        z64_required = total == 0xFFFF or cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF
        z64 = _zip64_directory(fd, tail, rel, eocd)
        if z64 is not None:
            total, cd_size, cd_offset, directory_end = z64
        elif z64_required and not (
            total == 0xFFFF and cd_size != 0xFFFFFFFF and cd_offset != 0xFFFFFFFF
        ):
            continue
        if cd_offset < 0 or cd_offset + cd_size != directory_end:
            continue
        if total > 0 and cd_size < total * 46:
            continue
        over_reason: str | None = None
        if file_size > MAX_ZIP_FILE_BYTES:
            over_reason = "zip_size_limit_exceeded"
        elif total > MAX_ZIP_ENTRIES:
            over_reason = "zip_entries_limit_exceeded"
        elif cd_size > MAX_ZIP_CD_BYTES:
            over_reason = "zip_cd_size_limit_exceeded"
        if over_reason is not None:
            looks_like_cd = (
                (cd_offset == 0 and cd_size == 0)
                if total == 0
                else _pread(fd, cd_offset, 4) == b"PK\x01\x02"
            )
            if looks_like_cd and budget_error is None:
                budget_error = over_reason
            continue
        cd = _pread(fd, cd_offset, cd_size)
        if len(cd) != cd_size:
            continue
        parsed = _parse_cd(cd, total)
        if parsed is not None:
            return parsed, eocd
    if budget_error is not None:
        raise ValueError(budget_error)
    return None


def _zip_entries(fd: int, file_size: int) -> list[tuple[str, int]] | None:
    """Full central-directory ``(name, uncompressed_size)`` list; ``None`` unless consistent."""
    hit = _zip_entries_with_eocd(fd, file_size)
    return None if hit is None else hit[0]


def _is_dex_name(name: str) -> bool:
    return name == "classes.dex" or (
        name.startswith("classes") and name.endswith(".dex") and name[7:-4].isdigit()
    )


def _classify_zip(path: Path, entries: list[tuple[str, int]]) -> SampleKind:
    suffix = path.suffix.lower()
    names = [name for name, _size in entries]
    has_android_manifest = any(n == "AndroidManifest.xml" or _is_dex_name(n) for n in names)
    # Mirrors ``apk._split_input``: only .xapk / .apks containers are unpacked as split sets.
    has_nested_apk = suffix in {".xapk", ".apks"} and any(n.lower().endswith(".apk") for n in names)
    if has_android_manifest or has_nested_apk:
        return KIND_ANDROID_APK
    if any(_IPA_STRONG.match(n) for n in names) or any(
        size > 0 and _IPA_WEAK.match(n) for n, size in entries
    ):
        return KIND_IOS_IPA
    if any(
        n.lower().endswith(_WINDOWS_SUFFIXES) or n.lower().endswith("resources/app/package.json")
        for n in names
    ):
        return KIND_WINDOWS_ZIP
    if suffix in _ANDROID_SUFFIXES:
        return KIND_ANDROID_APK
    if suffix == ".ipa":
        return KIND_IOS_IPA
    return KIND_WINDOWS_ZIP


def _is_profile(fd: int, hdr: bytes, file_size: int) -> bool:
    is_bplist = hdr[:8] == b"bplist00"
    xml_hdr = hdr[3:] if hdr.startswith(b"\xef\xbb\xbf") else hdr
    xml_start = _skip_xml_trivia(xml_hdr, 0)
    is_xml = (
        (xml_start >= 0 and xml_hdr[xml_start:xml_start + 5] in _XML_PREFIXES)
        or (xml_hdr.lstrip().startswith(b"<!--") and file_size > len(hdr))
    )
    is_cms = hdr[:1] == b"\x30" and _PKCS7_SIGNED_OID in hdr[:64]
    if not (is_bplist or is_xml or is_cms) or file_size > MAX_PROFILE_BYTES:
        return False
    raw = hdr if file_size <= len(hdr) else _pread(fd, 0, file_size)
    if is_cms:
        # Structural BER parse: Apple profiles are indefinite-length, multi-chunk CMS. Only
        # the encapsulated content counts; trailing or certificate-embedded plists do not.
        parsed = cms_pkcs7.parse_cms_signed_data(raw, scheme="cms", allow_ber=True)
        if not parsed.ok or not parsed.encap_content:
            logger.debug("Intake CMS profile candidate rejected: %s", parsed.errors)
            return False
        raw = parsed.encap_content
    elif is_xml and not is_bplist and b"<plist" not in raw:
        return False
    obj = _profile_dict(raw)
    if obj is None:
        return False
    if ("PayloadContent" in obj or "PayloadType" in obj) and (
        "PayloadUUID" in obj or "PayloadIdentifier" in obj
    ):
        return True
    return ("TeamIdentifier" in obj or "AppIDName" in obj) and (
        "Entitlements" in obj or "ProvisionedDevices" in obj or "DeveloperCertificates" in obj
    )


def _detect_file(path: Path, expected_st: os.stat_result) -> SampleKind:
    fd = os.open(path, _OPEN_FLAGS)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError("not_a_regular_file")
        if is_symlink_or_reparse_stat(fst):
            raise ValueError("symlink_or_reparse_point_rejected")
        if not _same_file(fst, expected_st):
            raise ValueError("file_identity_changed")
        file_size = fst.st_size
        hdr = _read_exact(fd, min(file_size, HEADER_BYTES))
        if _is_pe(fd, hdr, file_size):
            return KIND_WINDOWS_PE
        if hdr[:8] == _OLE2_MAGIC:
            return KIND_WINDOWS_MSI
        if _is_macho(hdr, file_size):
            return KIND_IOS_MACHO
        entries = _zip_entries(fd, file_size)
        if entries is not None:
            return _classify_zip(path, entries)
        if _is_profile(fd, hdr, file_size):
            return KIND_IOS_PROFILE
        return KIND_ANDROID_APK
    finally:
        os.close(fd)


def detect_sample_kind(path: Path) -> SampleKind:
    """Classify ``path``.

    Raises ``ValueError("symlink_or_reparse_point_rejected")`` for links / reparse points
    (including linked ancestors), ``ValueError("not_a_regular_file")`` for devices/FIFOs,
    ``ValueError("file_identity_changed")`` when the path is swapped between ``lstat`` and
    ``open``, and ``OSError`` when missing.
    """
    st = os.lstat(path)
    if is_symlink_or_reparse_stat(st):
        raise ValueError("symlink_or_reparse_point_rejected")
    if has_unsafe_link_in_chain(path):
        raise ValueError("symlink_or_reparse_point_rejected")
    if stat.S_ISDIR(st.st_mode):
        return _detect_directory(path)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("not_a_regular_file")
    return _detect_file(path, st)

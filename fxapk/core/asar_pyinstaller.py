"""Bounded, pure-stdlib readers for Electron ``app.asar`` archives and PyInstaller CArchives.

Nothing is executed or deserialised. ASAR extraction copies verbatim bytes of text-like files
under per-file and total budgets after validating every TOC path. The PyInstaller reader only
parses the CArchive cookie and table of contents, inflates entries with bounded zlib, and
scans the resulting bytes lexically for readable literals. Values are preserved verbatim (no
redaction). Results are leads for review, not proof of behaviour.
"""

# Safety note: Python code objects inside a CArchive / PYZ are never handed to ``marshal`` or
# ``pickle``; string constants are located by a lexical byte scan only.

from __future__ import annotations

import bisect
import heapq
import io
import json
import logging
import os
import re
import stat
import struct
import zlib
from dataclasses import dataclass, field
from typing import Any, BinaryIO, cast

logger = logging.getLogger(__name__)

ASAR_MAGIC_HEADER_SIZE = 16
MAX_ASAR_HEADER_BYTES = 16 * 1024 * 1024
MAX_ASAR_TOC_DEPTH = 32
MAX_ASAR_ENTRIES = 20_000
MAX_ASAR_PATH_BYTES = 4096
MAX_ASAR_TOTAL_PATH_BYTES = 8 * 1024 * 1024
MAX_ASAR_SINGLE_FILE_BYTES = 8 * 1024 * 1024
MAX_ASAR_TOTAL_TEXT_BYTES = 24 * 1024 * 1024
PYINSTALLER_COOKIE_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
MAX_PYI_ENTRIES = 4096
MAX_PYI_SINGLE_ENTRY_BYTES = 4 * 1024 * 1024
MAX_PYI_TOTAL_BYTES = 32 * 1024 * 1024
MAX_PYI_COMPRESSED_BYTES = 64 * 1024 * 1024
MAX_PYI_STRINGS = 16_000
_MAX_PYI_COOKIE_CANDIDATES = 16

DEFAULT_ASAR_TEXT_SUFFIXES = frozenset({
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".json", ".html", ".htm", ".yaml", ".yml", ".ini",
    ".cfg", ".conf", ".env", ".txt", ".xml", ".properties", ".toml", ".ps1", ".bat", ".cmd", ".vbs",
    ".url", ".config", ".manifest", ".reg", ".inf",
})
_PYI_TEXT_SUFFIXES = frozenset({
    ".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".html", ".htm", ".json", ".ini", ".cfg",
    ".conf", ".yaml", ".yml", ".toml", ".txt", ".env", ".xml", ".properties", ".config", ".manifest",
    ".inf",
})
_PYI_SCAN_TYPES = frozenset({b"s", b"m", b"M", b"z", b"Z", b"x", b"o"})
_PYI_CODE_TYPES = frozenset({b"s", b"m", b"M"})
_NATIVE_ARCHIVE_SUFFIXES = frozenset({".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".node", ".pyd", ".mui", ".drv"})
_ZLIB_HDR_RE = re.compile(rb"[\x08\x18\x28\x38\x48\x58\x68\x78][\x00-\xff]")
_MAX_JSON_NESTING = 256
_PYI_COOKIE_SEARCH = 64 * 1024
_PYI_MAX_STRING_LEN = 2048
_PYI_ENTRY_PREVIEW = 512
_INFLATE_PIECE = 64 * 1024
_RESERVED_COMPONENT = ".fxapk-internal"

_JSON_STRING = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"', re.S)
_JSON_BRACKETS = re.compile(r"[\[\]{}]")
# Printable ASCII plus UTF-8 encoded CJK ideographs / CJK punctuation / fullwidth forms.
_TEXT_RUN = re.compile(
    rb"(?:[\x20-\x7e]|[\xe4-\xe9][\x80-\xbf]{2}|\xe3\x80[\x80-\xbf]|\xef[\xbc-\xbf][\x80-\xbf])+"
)
_U16_RUN = re.compile("[\x20-\x7e\u3000-\u303f\u4e00-\u9fff\uff00-\uffef]+")
_CJK = re.compile("[\u3000-\u303f\u4e00-\u9fff\uff00-\uffef]")
_TEXTISH_BYTES = frozenset({0x00, 0x09, 0x0A, 0x0D, *range(0x20, 0x7F)})
def _has_ctrl(text: str) -> bool:
    return any((ord(ch) < 0x20 and ch not in "\t\n\r") or ch in "\x7f\ufffd" for ch in text)
# Lexical string-object headers (short ASCII: type + 1-byte length; long: type + LE uint32).
_SHORT_STR_HEADER = re.compile(rb"[\x7a\x5a\xfa\xda]")
_LONG_STR_HEADER = re.compile(
    rb"[\x61\x41\x75\x74\x73\xe1\xc1\xf5\xf4\xf3](?=[\x00-\xff]{2}\x00\x00)"
)


@dataclass
class AsarExtractResult:
    ok: bool = False
    file_count: int = 0
    native_file_count: int = 0
    archive_end: int = 0
    files: dict[str, bytes] = field(default_factory=dict[str, bytes])
    unpacked_files: list[str] = field(default_factory=list[str])
    truncated: bool = False
    warnings: list[str] = field(default_factory=list[str])
    errors: list[str] = field(default_factory=list[str])


@dataclass(frozen=True)
class PyInstallerString:
    value: str
    entry: str
    encoding: str
    stream_offset: int = 0
    offset: int = 0


@dataclass
class PyInstallerResult:
    detected: bool = False
    ok: bool = False
    archive_start: int = 0
    archive_end: int = 0
    python_version: str = ""
    python_libname: str = ""
    entry_count: int = 0
    native_entry_count: int = 0
    entries: list[str] = field(default_factory=list[str])
    data_files: dict[str, bytes] = field(default_factory=dict[str, bytes])
    strings: list[PyInstallerString] = field(default_factory=list[PyInstallerString])
    truncated: bool = False
    warnings: list[str] = field(default_factory=list[str])
    errors: list[str] = field(default_factory=list[str])


def _safe_warn_text(text: str) -> str:
    """Replace lone UTF-16 surrogates so JSON/UTF-8 serialization never raises."""
    return text.encode("utf-8", "replace").decode("utf-8")


def _unsafe_component(part: str) -> str | None:
    """Reason a single path component is unsafe, or ``None``."""
    if not part:
        return "empty"
    if part in {".", ".."}:
        return "dot"
    if "\x00" in part:
        return "nul"
    if any(0xD800 <= ord(c) <= 0xDFFF for c in part):
        return "surrogate"
    if "/" in part or "\\" in part:
        return "separator"
    if ":" in part:
        return "drive_or_stream"
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in part):
        return "control"
    if part[-1] in {".", " "}:
        return "windows_trailing"
    if part.casefold() == _RESERVED_COMPONENT:
        return "reserved"
    return None


def _suffix(name: str) -> str:
    base = name.rsplit("/", 1)[-1]
    return "." + base.rsplit(".", 1)[-1].lower() if "." in base else ""


_BINARY_MAGICS: tuple[bytes, ...] = (
    b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce",
    b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf", b"\x7fELF", b"MZ", b"PK\x03\x04", b"bplist",
    b"\xc6\x1f\xbc\x03",
)


def is_extensionless(name: str) -> bool:
    """``LICENSE`` / ``config`` / ``.npmrc`` 这类没有扩展名（或只有前导点）的文件名。"""
    base = name.rsplit("/", 1)[-1]
    return bool(base) and "." not in base[1:]


def looks_like_text(head: bytes) -> bool:
    """按内容判定无扩展名成员是否为文本：不以已知二进制魔数开头，且前 4 KiB 不含 NUL（UTF-16/32 BOM 除外）。"""
    probe = head[:4096]
    if probe.startswith(_BINARY_MAGICS):
        return False
    return b"\x00" not in probe or probe.startswith((b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff"))


def _matches_text_suffix(name: str, suffixes: frozenset[str]) -> bool:
    base = name.rsplit("/", 1)[-1].lower()
    return base == ".env" or base.startswith(".env.") or _suffix(name) in suffixes


def _json_nesting(text: str) -> int:
    depth = peak = 0
    for match in _JSON_BRACKETS.finditer(_JSON_STRING.sub('""', text)):
        if match.group() in "[{":
            depth += 1
            if depth > peak:
                peak = depth
                if peak > _MAX_JSON_NESTING:
                    return peak
        else:
            depth -= 1
    return peak


def _read_exact(fh: BinaryIO, offset: int, size: int) -> bytes | None:
    fh.seek(offset)
    data = fh.read(size)
    return data if len(data) == size else None


def _entry_span(node: dict[str, Any]) -> tuple[int, int] | None:
    size = node.get("size")
    if not isinstance(size, int) or isinstance(size, bool) or not 0 <= size < 1 << 53:
        return None
    if "offset" not in node:
        return (0, 0) if size == 0 else None
    offset = node["offset"]
    if isinstance(offset, str) and offset.isascii() and offset.isdigit():
        off = int(offset)
    elif isinstance(offset, int) and not isinstance(offset, bool):
        off = offset
    else:
        return None
    if not 0 <= off < 1 << 53:
        return None
    return size, off


# --- ASAR ---------------------------------------------------------------------------------------


def _asar_header(fh: BinaryIO, file_size: int, result: AsarExtractResult
                 ) -> tuple[dict[str, Any], int] | None:
    if file_size < ASAR_MAGIC_HEADER_SIZE:
        result.errors.append("asar_truncated")
        return None
    head = _read_exact(fh, 0, ASAR_MAGIC_HEADER_SIZE)
    if head is None:
        result.errors.append("asar_truncated")
        return None
    size_field, header_size, header_obj, json_size = struct.unpack("<IIII", head)
    if size_field != 4:
        result.errors.append("asar_bad_magic")
        return None
    if json_size > MAX_ASAR_HEADER_BYTES:
        result.errors.append("asar_header_too_large")
        return None
    if (
        json_size + 8 > header_size
        or header_obj + 4 != header_size
        or header_size - (json_size + 8) > 3
    ):
        result.errors.append("asar_bad_header_sizes")
        return None
    base = 8 + header_size
    if base > file_size or ASAR_MAGIC_HEADER_SIZE + json_size > file_size:
        result.errors.append("asar_truncated")
        return None
    raw = _read_exact(fh, ASAR_MAGIC_HEADER_SIZE, json_size)
    if raw is None:
        result.errors.append("asar_truncated")
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        result.errors.append("asar_header_not_utf8")
        return None
    if _json_nesting(text) > _MAX_JSON_NESTING:
        result.errors.append("asar_header_too_deep")
        return None
    duplicates = [0]

    def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                duplicates[0] += 1
            out[k] = v  # last wins, matching JSON.parse in Electron
        return out

    try:
        root: Any = json.loads(text, object_pairs_hook=_pairs)
    except (ValueError, RecursionError) as exc:
        logger.debug("ASAR header JSON rejected (%s)", type(exc).__name__)
        result.errors.append("asar_header_invalid_json")
        return None
    if duplicates[0]:
        result.warnings.append(f"asar_duplicate_json_key={duplicates[0]}")
    if not isinstance(root, dict):
        result.errors.append("asar_header_bad_root")
        return None
    files = cast(dict[str, Any], root).get("files")
    if not isinstance(files, dict):
        result.errors.append("asar_header_bad_root")
        return None
    return cast(dict[str, Any], files), base


def _parse_asar_stream(fh: BinaryIO, file_size: int, suffixes: frozenset[str],
                       result: AsarExtractResult) -> None:
    parsed = _asar_header(fh, file_size, result)
    if parsed is None:
        return
    root_files, base = parsed
    stack: list[tuple[dict[str, Any], str, int]] = [(root_files, "", 1)]
    seen_fold: set[str] = set()
    seen_spans: dict[tuple[int, int], bool] = {}
    slices: list[tuple[int, int, str]] = []
    entries = total = read_bytes = binary_skipped = path_bytes = 0
    budget_full = stop = False
    while stack and not stop:
        files, prefix, depth = stack.pop()
        children: list[tuple[dict[str, Any], str, int]] = []
        for name, node_any in files.items():
            entries += 1
            if entries > MAX_ASAR_ENTRIES:
                result.warnings.append("asar_entry_cap_reached")
                result.truncated = stop = True
                break
            if len(prefix) + len(name) > MAX_ASAR_PATH_BYTES:
                result.warnings.append(f"asar_path_too_long:{_safe_warn_text(prefix[:120] + name[:120])}")
                result.truncated = True
                continue
            rel = f"{prefix}{name}"
            safe_rel = _safe_warn_text(rel)
            why = _unsafe_component(name)
            if why is not None:
                result.warnings.append(f"asar_unsafe_path:{why}:{safe_rel}")
                result.truncated = True
                continue
            fold = rel.casefold()
            if fold in seen_fold:
                result.warnings.append(f"asar_path_collision:{safe_rel}")
                result.truncated = True
                continue
            need_path_bytes = len(rel.encode("utf-8", "replace")) + len(fold.encode("utf-8", "replace"))
            if path_bytes + need_path_bytes > MAX_ASAR_TOTAL_PATH_BYTES:
                result.warnings.append("asar_path_budget_reached")
                result.truncated = stop = True
                break
            path_bytes += need_path_bytes
            seen_fold.add(fold)
            if not isinstance(node_any, dict):
                result.warnings.append(f"asar_bad_entry:{safe_rel}")
                result.truncated = True
                continue
            node = cast(dict[str, Any], node_any)
            if "files" in node:
                sub = node["files"]
                if not isinstance(sub, dict):
                    result.warnings.append(f"asar_bad_entry:{safe_rel}")
                    result.truncated = True
                elif depth + 1 > MAX_ASAR_TOC_DEPTH:
                    result.warnings.append(f"asar_toc_depth_exceeded:{safe_rel}")
                    result.truncated = True
                else:
                    children.append((cast(dict[str, Any], sub), rel + "/", depth + 1))
                continue
            if "link" in node:
                result.warnings.append(f"asar_link_skipped:{safe_rel}")
                continue
            result.file_count += 1
            if node.get("unpacked") is True:
                result.unpacked_files.append(f"asar/{rel}")
                continue
            is_native_entry = _suffix(name) in _NATIVE_ARCHIVE_SUFFIXES
            if is_native_entry:
                result.native_file_count += 1
            span = _entry_span(node)
            if span is None:
                result.warnings.append(f"asar_bad_entry:{safe_rel}")
                result.truncated = True
                continue
            size, off = span
            start = base + off
            if start + size > file_size:
                result.warnings.append(f"asar_out_of_range:{safe_rel}")
                result.truncated = True
                continue
            if size:
                slices.append((start, start + size, safe_rel))
            extless = not _matches_text_suffix(name, suffixes)
            if extless and not is_extensionless(name):
                continue
            if size > MAX_ASAR_SINGLE_FILE_BYTES:
                result.warnings.append(f"asar_file_too_large:{safe_rel}")
                result.truncated = True
                continue
            if size and (start, size) in seen_spans:
                if not seen_spans[(start, size)] and not extless:
                    binary_skipped += 1
                result.warnings.append(f"asar_duplicate_slice:{safe_rel}")
                continue
            if budget_full or total + size > MAX_ASAR_TOTAL_TEXT_BYTES or read_bytes + min(size, 4096) > MAX_ASAR_TOTAL_TEXT_BYTES:
                if not budget_full:
                    result.warnings.append("asar_text_budget_reached")
                budget_full = result.truncated = True
                continue
            probe_len = min(size, 4096)
            probe = _read_exact(fh, start, probe_len) if probe_len else b""
            if probe is None:
                result.warnings.append(f"asar_read_short:{safe_rel}")
                result.truncated = True
                continue
            read_bytes += len(probe)
            if extless and not looks_like_text(probe):
                continue
            if b"\x00" in probe and not probe.startswith((b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")):
                binary_skipped += 1
                if size:
                    seen_spans[(start, size)] = False
                continue
            if size > probe_len:
                if read_bytes + (size - probe_len) > MAX_ASAR_TOTAL_TEXT_BYTES:
                    if not budget_full:
                        result.warnings.append("asar_text_budget_reached")
                    budget_full = result.truncated = True
                    continue
                tail = _read_exact(fh, start + probe_len, size - probe_len)
                if tail is None:
                    result.warnings.append(f"asar_read_short:{safe_rel}")
                    result.truncated = True
                    continue
                read_bytes += len(tail)
                data = probe + tail
            else:
                data = probe
            if size:
                seen_spans[(start, size)] = True
            result.files[f"asar/{rel}"] = data
            total += size
        if not stop:
            stack.extend(reversed(children))
    if binary_skipped:
        result.warnings.append(f"asar_binary_text_skipped={binary_skipped}")
    slices.sort()
    max_end = -1
    for start, end, rel in slices:
        if start < max_end:
            result.warnings.append(f"asar_overlapping_slice:{rel}")
        max_end = max(max_end, end)
    result.archive_end = max(max_end, base)


def parse_asar_from_stream(fh: BinaryIO, file_size: int, *,
                           text_suffixes: frozenset[str] | None = None) -> AsarExtractResult:
    """Read the ASAR header then only the needed text slices; never loads the whole archive."""
    result = AsarExtractResult()
    suffixes = DEFAULT_ASAR_TEXT_SUFFIXES if text_suffixes is None else text_suffixes
    try:
        _parse_asar_stream(fh, file_size, suffixes, result)
    except (OSError, struct.error, ValueError, OverflowError) as exc:
        logger.debug("ASAR read failed (%s)", type(exc).__name__)
        result.errors.append(f"asar_read_failed:{type(exc).__name__}")
    result.ok = not result.errors
    return result


def parse_asar(raw: bytes | bytearray | memoryview, *,
               text_suffixes: frozenset[str] | None = None) -> AsarExtractResult:
    """In-memory wrapper around :func:`parse_asar_from_stream`."""
    stream = io.BytesIO(raw)
    return parse_asar_from_stream(stream, memoryview(raw).nbytes, text_suffixes=text_suffixes)


def parse_asar_file(path: os.PathLike[str] | str, *,
                    text_suffixes: frozenset[str] | None = None) -> AsarExtractResult:
    """Open a regular, non-symlink ASAR file and stream-parse it."""
    from pathlib import Path

    from fxapk.core.bounded_io import has_unsafe_link_in_chain, is_symlink_or_reparse_stat

    target = Path(path)
    try:
        lst = os.lstat(target)
    except OSError as exc:
        logger.debug("ASAR stat failed (%s)", type(exc).__name__)
        failed = AsarExtractResult()
        failed.errors.append(f"asar_open_failed:{type(exc).__name__}")
        return failed
    if is_symlink_or_reparse_stat(lst) or has_unsafe_link_in_chain(target):
        failed = AsarExtractResult()
        failed.errors.append("asar_symlink_rejected")
        return failed
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        logger.debug("ASAR open failed (%s)", type(exc).__name__)
        failed = AsarExtractResult()
        failed.errors.append(f"asar_open_failed:{type(exc).__name__}")
        return failed
    with os.fdopen(fd, "rb") as fh:
        info = os.fstat(fh.fileno())
        if not stat.S_ISREG(info.st_mode) or is_symlink_or_reparse_stat(info):
            failed = AsarExtractResult()
            failed.errors.append("asar_not_regular_file")
            return failed
        if (lst.st_ino != 0 or info.st_ino != 0) and (
            info.st_ino != lst.st_ino or info.st_dev != lst.st_dev
        ):
            failed = AsarExtractResult()
            failed.errors.append("asar_file_identity_changed")
            return failed
        return parse_asar_from_stream(fh, info.st_size, text_suffixes=text_suffixes)


def find_embedded_asar(raw: bytes | bytearray | memoryview, overlay_offset: int) -> int | None:
    """``overlay_offset`` when it starts a plausible ASAR (Chromium length-prefixed) header."""
    view = memoryview(raw).cast("B")
    if overlay_offset < 0 or overlay_offset + ASAR_MAGIC_HEADER_SIZE + 1 > len(view):
        return None
    size_field, header_size, header_obj, json_size = struct.unpack_from(
        "<IIII", view, overlay_offset
    )
    if size_field != 4 or json_size == 0 or json_size > MAX_ASAR_HEADER_BYTES:
        return None
    if (
        json_size + 8 > header_size
        or header_obj + 4 != header_size
        or header_size - (json_size + 8) > 3
    ):
        return None
    if overlay_offset + 8 + header_size > len(view) or view[overlay_offset + 16] != 0x7B:
        return None
    return overlay_offset


# --- PyInstaller --------------------------------------------------------------------------------


def _fmt_pyver(pyver: int) -> str:
    if 0 < pyver < 100:
        return f"{pyver // 10}.{pyver % 10}"
    if pyver >= 100:
        return f"{pyver // 100}.{pyver % 100}"
    return ""


def _parse_cookie(data: bytes, cookie_pos: int, limit_end: int
                  ) -> tuple[int, int, int, int, str, int] | None:
    """``(pkg_start, toc_start, toc_len, pyver, libname, cookie_size)`` trying 88- then 24-byte cookie."""
    for size in (88, 24):
        if cookie_pos + size > limit_end:
            continue
        _magic, pkg_len, toc_off, toc_len, pyver = struct.unpack_from("!8siiii", data, cookie_pos)
        libname = ""
        if size == 88:
            lib_raw = data[cookie_pos + 24:cookie_pos + 88].split(b"\x00", 1)[0]
            if not lib_raw or not all(0x20 < b < 0x7F for b in lib_raw):
                continue
            libname = lib_raw.decode("ascii")
        if pkg_len <= 0 or toc_off < 0 or toc_len < 0:
            continue
        pkg_start = cookie_pos + size - pkg_len
        toc_start = pkg_start + toc_off
        if pkg_start < 0 or toc_start + toc_len > cookie_pos:
            continue
        return pkg_start, toc_start, toc_len, pyver, libname, size
    return None


class _PyiState:
    def __init__(self, result: PyInstallerResult) -> None:
        self.result = result
        self.budget = MAX_PYI_TOTAL_BYTES
        self.comp_budget = MAX_PYI_COMPRESSED_BYTES
        self.pairs: set[tuple[str, int, str]] = set()
        self.seen_spans: set[tuple[int, int]] = set()
        self.seen_data_fold: set[str] = set()
        self.full = False
        self.skipped: dict[str, int] = {}

    def skip(self, reason: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1

    def emit(self, value: str, entry: str, encoding: str, stream_offset: int = 0, offset: int = 0) -> None:
        if self.full or (entry, stream_offset, value) in self.pairs:
            return
        if len(self.result.strings) >= MAX_PYI_STRINGS:
            self.full = True
            self.result.truncated = True
            return
        self.pairs.add((entry, stream_offset, value))
        self.result.strings.append(PyInstallerString(value, entry, encoding, stream_offset, offset))


def _interesting(text: str) -> bool:
    return "://" in text or "." in text or "=" in text or "/api/" in text


def _emit_text(
    text: str, entry: str, state: _PyiState, stream_offset: int = 0, offset: int = 0,
    encoding: str | None = None,
) -> None:
    if not text or _has_ctrl(text):
        return
    if len(text) > _PYI_MAX_STRING_LEN:
        state.skip("overlong")
        return
    cjk_count = len(_CJK.findall(text))
    if cjk_count:
        if cjk_count >= 2 or len(text) >= 5:
            state.emit(text, entry, encoding or "utf-8", stream_offset, offset)
    elif len(text) >= 8 and _interesting(text):
        state.emit(text, entry, encoding or ("ascii" if text.isascii() else "utf-8"), stream_offset, offset)


def _header_strings(blob: bytes, entry: str, state: _PyiState, stream_offset: int = 0) -> list[tuple[int, int]]:
    """Lexically locate length-prefixed string constants; returns covered byte intervals."""
    short_iter = (
        (m.start(), 2, blob[m.start() + 1])
        for m in _SHORT_STR_HEADER.finditer(blob)
        if m.start() + 2 <= len(blob)
    )
    long_iter = (
        (m.start(), 5, int.from_bytes(blob[m.start() + 1:m.start() + 5], "little"))
        for m in _LONG_STR_HEADER.finditer(blob)
    )
    covered: list[tuple[int, int]] = []
    last_end = 0
    for pos, hdr, length in heapq.merge(short_iter, long_iter):
        if state.full:
            break
        start, end = pos + hdr, pos + hdr + length
        if pos < last_end or length < 3 or end > len(blob):
            continue
        payload = blob[start:end]
        # Avoid splitting an ongoing printable ASCII token/URL on an embedded ASCII marshal tag
        # ('z'/'Z' for hdr==2 or 'a'/'A'/'u'/'t'/'s' for hdr==5) unless it immediately follows a
        # previously accepted header or a standalone non-text marshal tag.
        if (
            0x20 <= blob[pos] < 0x7F
            and pos > 0
            and pos != last_end
            and 0x20 <= blob[pos - 1] < 0x7F
            and (blob[pos - 1] not in b"NTF0)" or (pos >= 2 and 0x20 <= blob[pos - 2] < 0x7F))
        ):
            continue
        if hdr == 2 and not all(0x20 <= b < 0x7F or b in (0x09, 0x0A, 0x0D) for b in payload):
            continue
        text = payload.decode("utf-8", "replace")  # U+FFFD is rejected by _has_ctrl below
        if _has_ctrl(text):
            continue
        covered.append((pos, end))
        last_end = end
        _emit_text(text, entry, state, stream_offset, start)
    return covered


def _ascii_pair_garbage(run: str) -> bool:
    """True when every CJK-class unit is two ASCII-text bytes (misaligned ASCII / NUL text)."""
    for ch in run:
        code = ord(ch)
        if code >= 0x3000 and not (code & 0xFF in _TEXTISH_BYTES and code >> 8 in _TEXTISH_BYTES):
            return False
    return True


def _scan_utf16(blob: bytes, entry: str, clipped: bool, state: _PyiState, stream_offset: int = 0) -> None:
    n = len(blob)
    for parity in (0, 1):
        usable = (n - parity) // 2 * 2
        if usable < 4:
            continue
        text = blob[parity:parity + usable].decode("utf-16-le", "surrogatepass")
        has_supp = len(text) * 2 != usable
        prev_idx = prev_bytes = 0
        for match in _U16_RUN.finditer(text):
            if state.full:
                return
            cs, ce = match.span()
            run = match.group()
            if has_supp:
                prev_bytes += len(text[prev_idx:cs].encode("utf-16-le", "surrogatepass"))
                bs = parity + prev_bytes
                prev_bytes += len(run.encode("utf-16-le", "surrogatepass"))
                end = parity + prev_bytes
                prev_idx = ce
            else:
                bs, end = parity + 2 * cs, parity + 2 * ce
            if clipped and end >= n - 1:
                state.skip("truncated_at_budget")
                continue
            if bs >= 2 and int.from_bytes(blob[bs - 2:bs], "little") > 0x20:
                sp_h = [p for p in (run.find(" "), run.find("\u3000")) if p >= 0]
                if not sp_h:
                    continue
                cut_h = min(sp_h)
                rest_h = run[cut_h + 1:].lstrip(" \u3000")
                bs += 2 * (len(run) - len(rest_h))
                run = rest_h
                if not run:
                    continue
            if end + 2 <= n and int.from_bytes(blob[end:end + 2], "little") > 0x20:
                cut_t = max(run.rfind(" "), run.rfind("\u3000"))
                if cut_t < 0:
                    continue
                run = run[:cut_t].rstrip(" \u3000")
                if not run:
                    continue
            if _CJK.search(run):
                if not _ascii_pair_garbage(run):
                    _emit_text(run, entry, state, stream_offset, bs, encoding="utf-16le")
            elif len(run) >= 8 and _interesting(run):
                _emit_text(run, entry, state, stream_offset, bs, encoding="utf-16le")


def _scan_blob(blob: bytes, entry: str, clipped: bool, code: bool, state: _PyiState, stream_offset: int = 0) -> None:
    covered = _header_strings(blob, entry, state, stream_offset) if code else []
    starts = [c[0] for c in covered]
    for match in _TEXT_RUN.finditer(blob):
        if state.full:
            return
        ms, me = match.span()
        if clipped and me == len(blob):
            state.skip("truncated_at_budget")
            continue
        pieces: list[tuple[int, int]] = []
        cur = ms
        idx = max(0, bisect.bisect_right(starts, ms) - 1)
        while idx < len(covered) and covered[idx][0] < me:
            clo, chi = covered[idx]
            if chi > cur:
                if clo > cur:
                    pieces.append((cur, clo))
                cur = chi
            idx += 1
        if cur < me:
            pieces.append((cur, me))
        for plo, phi in pieces:
            if phi - plo > 4 * _PYI_MAX_STRING_LEN:
                state.skip("overlong")
                continue
            seg = blob[plo:phi].decode("utf-8", "replace")
            shift = 0
            if plo > ms and 0x20 < blob[plo - 1] < 0x7F:
                ws_l = re.search(r"\s", seg)
                if ws_l is None:
                    continue
                rest_l = seg[ws_l.end():].lstrip()
                shift += len(seg[:len(seg) - len(rest_l)].encode("utf-8", "replace"))
                seg = rest_l
            if phi < me and 0x20 < blob[phi] < 0x7F:
                ws_r = re.search(r"\s(?=\S*$)", seg)
                if ws_r is None:
                    continue
                seg = seg[:ws_r.start()].rstrip()
            if plo == ms and ms > 0 and blob[ms - 1] >= 0x7F:
                sp_h = seg.find(" ")
                if sp_h < 0:
                    continue
                rest = seg[sp_h + 1:].lstrip(" ")
                shift = len(seg[:len(seg) - len(rest)].encode("utf-8", "replace"))
                seg = rest
            if phi == me and me < len(blob) and blob[me] >= 0x7F:
                sp_t = seg.rfind(" ")
                if sp_t < 0:
                    continue
                seg = seg[:sp_t].rstrip(" ")
            if seg:
                _emit_text(seg, entry, state, stream_offset, plo + shift)
    _scan_utf16(blob, entry, clipped, state, stream_offset)


def _inflate_stream(
    data: bytes, pos: int, stop: int, cap: int, comp_budget: int
) -> tuple[bytes, int, bool, bool, bool]:
    """Inflate one zlib stream in 64 KiB pieces.

    Returns ``(out, consumed, truncated, incomplete, failed)``.
    """
    decomp = zlib.decompressobj()
    parts: list[bytes] = []
    produced = fed = 0
    while pos + fed < stop and fed < comp_budget:
        step = min(_INFLATE_PIECE, stop - (pos + fed), comp_budget - fed)
        piece = data[pos + fed:pos + fed + step]
        fed += len(piece)
        try:
            chunk = decomp.decompress(piece, cap + 1 - produced)
        except zlib.error as exc:
            logger.debug("PyInstaller zlib inflate failed at %d (%s)", pos, exc)
            return b"", max(fed, 1), False, False, True
        parts.append(chunk)
        produced += len(chunk)
        if produced > cap or decomp.unconsumed_tail:
            consumed = max(fed - len(decomp.unconsumed_tail) - len(decomp.unused_data), 1)
            return b"".join(parts)[:cap], consumed, True, False, False
        if decomp.eof:
            return b"".join(parts), max(fed - len(decomp.unused_data), 1), False, False, False
    if pos + fed < stop:
        return b"".join(parts)[:cap], max(fed, 1), True, False, False
    return b"".join(parts)[:cap], max(fed, 1), False, True, False


def _scan_pyz(data: bytes, lo: int, hi: int, name: str, state: _PyiState) -> None:
    result = state.result
    start, stop = lo, hi
    if data[lo:lo + 4] == b"PYZ\x00" and hi - lo >= 12:
        toc_pos = struct.unpack_from("!i", data, lo + 8)[0]
        start = lo + 12
        if 12 <= toc_pos <= hi - lo:
            stop = lo + toc_pos
        else:
            result.warnings.append(f"pyi_pyz_bad_toc_offset:{_safe_warn_text(name)}")
            result.truncated = True
    else:
        result.warnings.append(f"pyi_pyz_bad_magic:{_safe_warn_text(name)}")
        result.truncated = True
    pos, streams, attempts, failures, covered_bytes = start, 0, 0, 0, 0
    while pos < stop and not state.full:
        if streams >= MAX_PYI_ENTRIES or attempts >= 4 * MAX_PYI_ENTRIES:
            result.warnings.append(f"pyi_pyz_stream_cap_reached:{name}")
            result.truncated = True
            break
        if state.budget <= 0 or state.comp_budget <= 0:
            result.warnings.append("pyi_total_budget_reached")
            result.truncated = True
            break
        hdr_m = _ZLIB_HDR_RE.search(data, pos, stop)
        if hdr_m is None:
            break
        nxt = hdr_m.start()
        if ((data[nxt] << 8) | data[nxt + 1]) % 31 or data[nxt + 1] & 0x20:
            pos = nxt + 1
            continue
        attempts += 1
        cap = min(MAX_PYI_SINGLE_ENTRY_BYTES, state.budget)
        out, consumed, truncated, incomplete, failed = _inflate_stream(
            data, nxt, stop, cap, state.comp_budget
        )
        state.comp_budget -= consumed
        if failed or incomplete:
            failures += 1
            pos = nxt + 1
            continue
        streams += 1
        step = max(consumed, 1)
        covered_bytes += step
        state.budget -= max(len(out), 1)
        if truncated:
            result.warnings.append(f"pyi_entry_truncated:{_safe_warn_text(name)}")
            result.truncated = True
        _scan_blob(out, name, truncated, True, state, nxt)
        pos = nxt + step
    if failures:
        result.warnings.append(f"pyi_pyz_zlib_candidates_rejected={failures}")
        result.truncated = True
    if stop - start - covered_bytes >= 16 and any(data[start:stop]):
        result.warnings.append(f"pyi_pyz_unscanned_bytes:{_safe_warn_text(name)}")
        result.truncated = True
    if streams == 0 and (failures > 0 or (stop - start >= 16 and any(data[start:stop]))):
        result.warnings.append(f"pyi_pyz_unreadable:{_safe_warn_text(name)}")
        result.truncated = True


def _safe_pyi_name(name: str) -> str | None:
    normalized = name.replace("\\", "/")
    parts = normalized.split("/")
    if any(_unsafe_component(part) is not None for part in parts):
        return None
    return normalized


def _pyi_entry(data: bytes, pkg_start: int, cookie_pos: int, fields_: tuple[int, int, int, int],
               typecd: bytes, name: str, state: _PyiState) -> None:
    result = state.result
    dpos, dlen, ulen, cflag = fields_
    lo = pkg_start + dpos
    hi = lo + dlen
    safe_name = _safe_warn_text(name)
    if hi > cookie_pos:
        result.warnings.append(f"pyi_entry_out_of_range:{safe_name}")
        result.truncated = True
        return
    if (lo, hi) in state.seen_spans:
        result.warnings.append(f"pyi_duplicate_span:{safe_name}")
        return
    state.seen_spans.add((lo, hi))
    if typecd in {b"z", b"Z"} and cflag == 0:
        _scan_pyz(data, lo, hi, name, state)
        return
    cap = min(MAX_PYI_TOTAL_BYTES if typecd in {b"z", b"Z"} else MAX_PYI_SINGLE_ENTRY_BYTES, state.budget)
    if cflag == 1:
        if state.comp_budget <= 0:
            result.warnings.append("pyi_total_budget_reached")
            result.truncated = True
            return
        blob, consumed, truncated, incomplete, failed = _inflate_stream(
            data, lo, hi, cap, state.comp_budget
        )
        state.comp_budget -= consumed
        if failed:
            result.warnings.append(f"pyi_zlib_error:{safe_name}")
            result.truncated = True
            state.budget -= max(1, min(dlen, cap))
            return
        if incomplete:
            result.warnings.append(f"pyi_zlib_incomplete:{safe_name}")
            result.truncated = True
            state.budget -= max(len(blob), 1)
            return
    elif cflag == 0:
        blob = data[lo:min(hi, lo + cap)]
        state.comp_budget -= max(len(blob), 1)
        truncated = dlen > cap
    else:
        result.warnings.append(f"pyi_bad_cflag:{safe_name}")
        result.truncated = True
        return
    state.budget -= max(len(blob), 1)
    if not truncated and ulen > 0 and len(blob) != ulen:
        result.warnings.append(f"pyi_entry_size_mismatch:{safe_name}")
        result.truncated = True
    if truncated:
        result.warnings.append(f"pyi_entry_truncated:{safe_name}")
        result.truncated = True
    if typecd in {b"z", b"Z"}:
        _scan_pyz(blob, 0, len(blob), name, state)
        return
    stored_text_data = False
    if typecd == b"x" and not truncated:
        safe = _safe_pyi_name(name)
        if safe is not None and _matches_text_suffix(safe, _PYI_TEXT_SUFFIXES):
            fold = safe.casefold()
            if fold in state.seen_data_fold:
                result.warnings.append(f"pyi_data_collision:{safe}")
                result.truncated = True
            else:
                state.seen_data_fold.add(fold)
                result.data_files[f"pyi/{safe}"] = blob
                stored_text_data = True
        elif safe is None:
            result.warnings.append(f"pyi_unsafe_name:{safe_name}")
    if not stored_text_data:
        _scan_blob(blob, name, truncated, typecd in _PYI_CODE_TYPES, state, lo)


def _walk_toc(data: bytes, pkg_start: int, toc_start: int, toc_len: int, cookie_pos: int,
              state: _PyiState) -> None:
    result = state.result
    pos, end = toc_start, toc_start + toc_len
    exhausted = False
    while pos < end:
        if result.entry_count >= MAX_PYI_ENTRIES:
            result.warnings.append("pyi_entry_cap_reached")
            result.truncated = True
            break
        if pos + 18 > end:
            result.warnings.append("pyi_toc_truncated")
            result.truncated = True
            break
        entry_len, dpos, dlen, ulen, cflag, typecd = struct.unpack_from("!iIIIBc", data, pos)
        if entry_len < 19 or pos + entry_len > end:
            result.warnings.append("pyi_toc_bad_entry")
            result.truncated = True
            break
        name = data[pos + 18:pos + entry_len].split(b"\x00", 1)[0].decode("utf-8", "replace")
        pos += entry_len
        result.entry_count += 1
        if typecd == b"b" or _suffix(name) in _NATIVE_ARCHIVE_SUFFIXES:
            result.native_entry_count += 1
        if len(result.entries) < _PYI_ENTRY_PREVIEW:
            result.entries.append(name)
        if typecd not in _PYI_SCAN_TYPES or dlen == 0:
            continue
        if state.budget <= 0 or state.comp_budget <= 0 or state.full:
            if not exhausted:
                result.warnings.append(
                    "pyi_total_budget_reached" if (state.budget <= 0 or state.comp_budget <= 0) else "pyi_string_budget_reached"
                )
            exhausted = result.truncated = True
            continue
        _pyi_entry(data, pkg_start, min(toc_start, cookie_pos), (dpos, dlen, ulen, cflag), typecd, name, state)


def parse_pyinstaller_overlay(raw: bytes | bytearray | memoryview, overlay_offset: int = 0, *,
                              end_offset: int | None = None) -> PyInstallerResult:
    """Locate and walk a PyInstaller CArchive inside ``raw[overlay_offset:end_offset]``.

    Pass ``end_offset = overlay_offset + overlay_size`` to ignore a trailing Authenticode
    signature appended after the archive cookie. Never raises on malformed input.
    """
    result = PyInstallerResult()
    data = raw if isinstance(raw, bytes) else bytes(raw)
    n = len(data)
    if overlay_offset < 0 or overlay_offset > n:
        result.errors.append("pyi_bad_overlay_offset")
        return result
    limit_end = n if end_offset is None else max(overlay_offset, min(n, end_offset))
    window_lo = max(overlay_offset, limit_end - _PYI_COOKIE_SEARCH)
    candidates: list[int] = []
    search_end = limit_end
    while len(candidates) < _MAX_PYI_COOKIE_CANDIDATES:
        found = data.rfind(PYINSTALLER_COOKIE_MAGIC, window_lo, search_end)
        if found < 0:
            break
        candidates.append(found)
        search_end = found
    if not candidates:
        return result
    result.detected = True
    chosen_pos = -1
    cookie: tuple[int, int, int, int, str, int] | None = None
    saw_invalid = False
    for idx, cand in enumerate(candidates):
        if cand + 24 > limit_end:
            continue
        parsed_cookie = _parse_cookie(data, cand, limit_end)
        if parsed_cookie is not None and parsed_cookie[0] >= overlay_offset:
            chosen_pos = cand
            cookie = parsed_cookie
            if idx > 0:
                result.warnings.append(f"pyi_decoy_cookie_skipped={idx}")
            break
        saw_invalid = True
    if cookie is None:
        result.errors.append("pyi_cookie_invalid" if saw_invalid else "pyi_cookie_truncated")
        return result
    state = _PyiState(result)
    try:
        pkg_start, toc_start, toc_len, pyver, libname, cookie_size = cookie
        result.archive_start = pkg_start
        result.archive_end = chosen_pos + cookie_size
        if pkg_start < overlay_offset:
            result.warnings.append("pyi_package_starts_before_overlay")
        result.python_version, result.python_libname = _fmt_pyver(pyver), libname
        _walk_toc(data, pkg_start, toc_start, toc_len, chosen_pos, state)
    except (struct.error, ValueError, IndexError, OverflowError) as exc:
        logger.debug("PyInstaller CArchive walk failed (%s)", type(exc).__name__)
        result.errors.append(f"pyi_parse_failed:{type(exc).__name__}")
    if state.full:
        result.warnings.append("pyi_string_budget_reached")
    result.warnings.extend(
        f"pyi_strings_skipped:{k}={v}" for k, v in sorted(state.skipped.items())
    )
    result.warnings = list(dict.fromkeys(result.warnings))
    result.ok = not result.errors
    return result

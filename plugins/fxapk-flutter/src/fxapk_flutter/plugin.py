"""Optional CLI and static analysis hook. Registration performs no tool probing."""

from __future__ import annotations

from contextlib import contextmanager
import errno
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
from sys import platform
import time
from typing import Any, BinaryIO, Callable, Iterator, cast
import unicodedata
from urllib.parse import urlsplit
import uuid
import zipfile
import zlib

import typer

from fxapk.core.models import Endpoint, Evidence
from fxapk.plugins.contracts import PLUGIN_API_VERSION

from . import evidence as _evidence
from .aot_unicode import (
    extract_aot_static_candidates,
    extract_ios_macho_aot_candidates,
    extract_windows_elf_aot_candidates,
    unicode_coverage,
)
from .evidence import FlutterError, validate_bundle
from .index import query
from .projection import attach, project
from .runtime import analyze, capabilities, config_path

_MAX_APK_BYTES = 512 * 1024 * 1024
_STREAM_CHUNK = 256 * 1024
_ELF_HEADER_BYTES = 64
_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z")
_LIBAPP_ARM64 = "lib/arm64-v8a/libapp.so"
_LIBFLUTTER_ARM64 = "lib/arm64-v8a/libflutter.so"
_TARGET_MEMBERS = (_LIBAPP_ARM64, _LIBFLUTTER_ARM64)
#: Windows 桌面 Flutter：Dart AOT 在 ``<root>/data/app.so``，引擎 ``<root>/flutter_windows.dll`` 与 ``data/`` 同级。
_WINDOWS_APP_SO_RE = re.compile(r"^(?:[^/]+/)*data/app\.so\Z")
_WINDOWS_APP_SUFFIX = "data/app.so"
_WINDOWS_ENGINE = "flutter_windows.dll"
_IOS_APP_FRAMEWORK_RE = re.compile(r"^Payload/[^/]+\.app/Frameworks/App\.framework/App\Z")
_IOS_FLUTTER_ENGINE_RE = re.compile(r"^Payload/[^/]+\.app/Frameworks/Flutter\.framework/Flutter\Z")
_MACHO_MAGICS = (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")

app = typer.Typer(help="Offline Flutter AOT tools. Deep analysis requires a prepared Blutter toolchain.")


def output(value: dict) -> None:
    typer.echo(json.dumps(value, ensure_ascii=False))


def fail(exc: Exception) -> None:
    output({"status": "failed", "reason": str(exc) if isinstance(exc, FlutterError) else "io_failed"})
    raise typer.Exit(1)


@app.command("capabilities")
def capabilities_command(apk: Path | None = typer.Option(None, "--apk"), toolchain: Path | None = typer.Option(None, "--toolchain")):
    result = capabilities(apk, toolchain)
    output(result)
    if result["status"] == "unavailable":
        raise typer.Exit(1)


def _unicode_summary(libapp: str) -> dict[str, str | int]:
    """Inspect one pinned local file without activating the analysis backend."""
    if platform != "win32":
        return {"status": "unavailable", "reason": "unsupported_platform"}

    import ctypes
    import os

    from .aot_unicode import unicode_coverage
    from .evidence import MAX_FILE

    try:
        # These APIs are newer than the minimum core for the other commands.
        from fxapk.core.atomic import open_windows_leaf_read, pin_windows_directory
        from fxapk.core.bounded_io import read_limited

        path = Path(libapp)
        if not path.name or (path.anchor and not path.is_absolute()):
            return {"status": "unavailable", "reason": "input_unavailable"}
        with pin_windows_directory(path.absolute().parent, leaf_budget=path.name) as parent:
            # Check the pinned volume GUID, never the mutable DOS drive alias.
            drive_type = getattr(ctypes, "windll").kernel32.GetDriveTypeW
            if drive_type(ctypes.c_wchar_p(parent.path.anchor)) != 3:  # DRIVE_FIXED
                return {"status": "unavailable", "reason": "input_unavailable"}
            with open_windows_leaf_read(parent, path.name) as stream:
                before = os.fstat(stream.fileno())
                if before.st_size > MAX_FILE:
                    return {"status": "unavailable", "reason": "budget"}
                raw = read_limited(stream, before.st_size)
                after = os.fstat(stream.fileno())
                if (len(raw) != before.st_size or after.st_size != before.st_size
                        or after.st_mtime_ns != before.st_mtime_ns):
                    return {"status": "unavailable", "reason": "input_changed"}
    except (ImportError, TypeError):
        return {"status": "unavailable", "reason": "unsupported_core"}
    except (OSError, ValueError):
        return {"status": "unavailable", "reason": "input_unavailable"}

    coverage = unicode_coverage(raw)
    fields = ("status", "reason", "canonical_strings", "utf16le_objects", "basic_han_objects")
    return {name: coverage[name] for name in fields if name in coverage}


@app.command("unicode-coverage", context_settings={"ignore_unknown_options": True})
def unicode_coverage_command(libapp: list[str] = typer.Argument(..., metavar="LIBAPP_SO")) -> None:
    """Count AOT strings without Docker on Windows fixed local volumes only.

    Other platforms return unsupported_platform. No strings or paths are printed.
    """
    # Receive raw text: Click's Path converter can stat a remote path before us.
    if len(libapp) != 1:
        output({"status": "unavailable", "reason": "invalid_arguments"})
        raise typer.Exit(2)
    result = _unicode_summary(libapp[0])
    output(result)
    if result["status"] != "partial":
        raise typer.Exit(1)


@app.command("analyze")
def analyze_command(apk: Path, out: Path = typer.Option(..., "--out"), toolchain: Path | None = typer.Option(None, "--toolchain"),
                    timeout: int = typer.Option(300, "--timeout", min=1, max=1800), no_cache: bool = typer.Option(False, "--no-cache")):
    try:
        result = analyze(apk, out, toolchain, timeout=timeout, use_cache=not no_cache)
        output({"status": result["status"], "cache_hit": result["cache_hit"],
                "functions": result["coverage"]["functions"], "runtime_observed": False})
    except (FlutterError, OSError) as exc:
        fail(exc)


@app.command("query")
def query_command(bundle: Path, symbol: str | None = typer.Option(None, "--symbol"), text: str | None = typer.Option(None, "--text"),
                  limit: int = typer.Option(30, "--limit", min=1, max=200)):
    try:
        validate_bundle(bundle)
        typer.echo("Query output contains original local evidence values; it is not redacted.", err=True)
        output(query(bundle, symbol, text, limit))
    except (FlutterError, OSError) as exc:
        fail(exc)


@app.command("attach")
def attach_command(bundle: Path, report: Path = typer.Option(..., "--report"), out: Path = typer.Option(..., "--out")):
    try:
        output(attach(bundle, report, out))
    except (FlutterError, OSError) as exc:
        fail(exc)


def _failed_static_result(reason: str, *, bundle: str | None = None) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "schema_version": "fxapk-flutter/1",
        "status": "failed",
        "reason": reason,
        "runtime_observed": False,
    }
    if bundle is not None:
        metadata["bundle"] = bundle
    return {"metadata": metadata, "endpoints": []}


def _unavailable_static_result(
    reason: str,
    *,
    source: dict[str, Any] | None = None,
    aot_unicode: dict[str, Any] | None = None,
    aot_static: dict[str, Any] | None = None,
) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "schema_version": "fxapk-flutter/1",
        "status": "unavailable",
        "mode": "aot_static_only",
        "reason": reason,
        "runtime_observed": False,
        "aot_unicode": aot_unicode if aot_unicode is not None else {"status": "unavailable", "reason": reason},
        "business_terms": [],
        "extracted_url_count": 0,
        "business_term_count": 0,
    }
    if source is not None:
        metadata["source"] = source
    if aot_static is not None:
        metadata["aot_static"] = aot_static
    return {"metadata": metadata, "endpoints": []}


def _is_valid_arm64_elf_header(header: bytes, actual_size: int) -> bool:
    """Pure-stdlib ELF64 little-endian AArch64 shared-object header & table bounds check."""
    if len(header) < _ELF_HEADER_BYTES or actual_size < _ELF_HEADER_BYTES:
        return False
    if header[:7] != b"\x7fELF\x02\x01\x01":
        return False
    e_type, e_machine, e_version = struct.unpack_from("<HHI", header, 16)
    if e_type != 3 or e_machine != 183 or e_version != 1:  # ET_DYN, EM_AARCH64, EV_CURRENT
        return False
    e_phoff, e_shoff, _e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum = (
        struct.unpack_from("<QQIHHHHH", header, 32)
    )
    if e_ehsize < _ELF_HEADER_BYTES or e_phentsize != 56 or e_phnum == 0:
        return False
    if e_phoff < e_ehsize or e_phoff + e_phentsize * e_phnum > actual_size:
        return False
    if e_shnum > 0:
        if e_shentsize != 64 or e_shoff < e_ehsize or e_shoff + e_shentsize * e_shnum > actual_size:
            return False
    elif e_shoff != 0:
        # Reject out-of-bounds section-header offsets even when e_shnum == 0.
        if e_shentsize != 64 or e_shoff < e_ehsize or e_shoff + 64 > actual_size:
            return False
    return True


def _locate_eocd_in_tail(tail: bytes) -> tuple[int, int, int, int, int, int, int, int] | None:
    """Match CPython zipfile._EndRecData: fast-path zero-comment EOCD, then single rfind."""
    tlen = len(tail)
    if tlen < 22:
        return None
    # Fast path: exact 22-byte zero-comment EOCD at EOF (immune to spurious PK\x05\x06
    # bytes occurring inside the EOCD fields themselves).
    fast = tlen - 22
    if tail[fast : fast + 4] == b"PK\x05\x06":
        _, disk, cd_disk, disk_count, count, cd_size, cd_offset, comment = struct.unpack_from(
            "<4s4H2LH", tail, fast
        )
        if comment == 0:
            return fast, disk, cd_disk, disk_count, count, cd_size, cd_offset, comment
    # Fallback: match CPython Lib/zipfile/__init__.py single-rfind behavior exactly.
    cand = tail.rfind(b"PK\x05\x06")
    if cand < 0 or tlen - cand < 22:
        return None
    _, disk, cd_disk, disk_count, count, cd_size, cd_offset, comment = struct.unpack_from(
        "<4s4H2LH", tail, cand
    )
    if cand + 22 + comment != tlen:
        return None
    return cand, disk, cd_disk, disk_count, count, cd_size, cd_offset, comment


def _validate_zip_directory_preflight(
    stream: BinaryIO,
    size: int,
    limits: Any,
    archive_error: type[Exception],
) -> tuple[int, int, int]:
    """Authoritative EOCD + unconditional ZIP64 locator check matching CPython zipfile."""
    stream.seek(max(0, size - 65557))
    tail = stream.read(65557)
    found = _locate_eocd_in_tail(tail)
    if found is None:
        raise archive_error("archive_directory_invalid")
    offset, disk, cd_disk, disk_count, count, cd_size, cd_offset, comment = found
    if disk or cd_disk or disk_count != count or offset + 22 + comment != len(tail):
        raise archive_error("archive_directory_invalid")
    eocd = size - len(tail) + offset
    directory_end = eocd

    # Mirror CPython zipfile._EndRecData64 by probing the 20 bytes before EOCD even when
    # classic EOCD fields are not 0xFFFF/0xFFFFFFFF, rejecting conflicting representations.
    has_zip64_locator = False
    if eocd >= 20:
        stream.seek(eocd - 20)
        locator = stream.read(20)
        if len(locator) == 20 and locator[:4] == b"PK\x06\x07":
            has_zip64_locator = True
            _, loc_disk, zip64_offset, disks = struct.unpack("<4sLQL", locator)
            if loc_disk or disks != 1 or zip64_offset > eocd - 76 or zip64_offset + 56 != eocd - 20:
                raise archive_error("archive_directory_invalid")
            stream.seek(zip64_offset)
            record = stream.read(56)
            if len(record) != 56:
                raise archive_error("archive_directory_invalid")
            (
                sig64,
                rec_size,
                _,
                _,
                disk64,
                cd_disk64,
                disk_count64,
                count64,
                cd_size64,
                cd_offset64,
            ) = struct.unpack("<4sQ2H2L4Q", record)
            if sig64 != b"PK\x06\x06" or rec_size != 44 or disk64 or cd_disk64 or count64 != disk_count64:
                raise archive_error("archive_directory_invalid")
            if count != 0xFFFF and count != count64:
                raise archive_error("archive_directory_invalid")
            if cd_size != 0xFFFFFFFF and cd_size != cd_size64:
                raise archive_error("archive_directory_invalid")
            if cd_offset != 0xFFFFFFFF and cd_offset != cd_offset64:
                raise archive_error("archive_directory_invalid")
            count, cd_size, cd_offset = count64, cd_size64, cd_offset64
            directory_end = zip64_offset

    if not has_zip64_locator and (cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF):
        raise archive_error("archive_directory_invalid")
    if count > limits.members or cd_size > limits.metadata_bytes or cd_offset + cd_size > size:
        raise archive_error("archive_directory_budget")
    if cd_offset + cd_size != directory_end:
        raise archive_error("archive_directory_invalid")

    # Walk actual PK\x01\x02 headers within the exact validated span before ZipFile opens.
    end = cd_offset + cd_size
    actual = 0
    stream.seek(cd_offset)
    while stream.tell() < end:
        actual += 1
        if actual > limits.members:
            raise archive_error("archive_directory_budget")
        header = stream.read(46)
        if len(header) != 46 or header[:4] != b"PK\x01\x02":
            raise archive_error("archive_directory_invalid")
        namesize, extrasize, commentsize = struct.unpack_from("<3H", header, 28)
        next_offset = stream.tell() + namesize + extrasize + commentsize
        if next_offset > end:
            raise archive_error("archive_directory_invalid")
        stream.seek(next_offset)
    if actual != count:
        raise archive_error("archive_directory_invalid")
    stream.seek(0)
    return count, cd_size, cd_offset


def _read_exact(handle: BinaryIO, length: int) -> bytes:
    data = handle.read(length)
    if not data or len(data) == length:
        return data
    buf = bytearray(data)
    while len(buf) < length:
        more = handle.read(length - len(buf))
        if not more:
            break
        buf.extend(more)
    return bytes(buf)


class _VerifiedChunkStream(io.BufferedIOBase):
    """Seekable read-only stream over a pinned fd verified against Pass-1 chunk SHA-256s."""

    def __init__(
        self,
        handle: BinaryIO,
        size: int,
        chunk_digests: list[bytes],
        chunk_size: int,
        error_cls: type[Exception],
    ) -> None:
        self._handle = handle
        self._size = size
        self._chunk_digests = chunk_digests
        self._chunk_size = chunk_size
        self._error_cls = error_cls
        self._pos = 0
        self._cached_idx = -1
        self._cached_bytes = b""
        self._read_budget_remaining: int | None = None

    @contextmanager
    def read_budget(self, max_bytes: int) -> Iterator[None]:
        prev = self._read_budget_remaining
        self._read_budget_remaining = max_bytes
        try:
            yield
        finally:
            self._read_budget_remaining = prev

    def _charge_budget(self, count: int) -> None:
        if self._read_budget_remaining is None:
            return
        self._read_budget_remaining -= count
        if self._read_budget_remaining < 0:
            raise self._error_cls("archive_directory_budget")

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def writable(self) -> bool:
        return False

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        if whence == os.SEEK_SET:
            target = offset
        elif whence == os.SEEK_CUR:
            target = self._pos + offset
        elif whence == os.SEEK_END:
            target = self._size + offset
        else:
            raise ValueError("invalid whence")
        if target < 0:
            raise OSError(errno.EINVAL, "Invalid argument")
        self._pos = target
        return self._pos

    def _load_chunk(self, idx: int) -> bytes:
        if idx == self._cached_idx:
            return self._cached_bytes
        if idx < 0 or idx >= len(self._chunk_digests):
            raise self._error_cls("apk_input_changed")
        offset = idx * self._chunk_size
        expected_len = min(self._chunk_size, self._size - offset)
        self._handle.seek(offset)
        data = _read_exact(self._handle, expected_len)
        if len(data) != expected_len:
            raise self._error_cls("apk_input_changed")
        if not hmac.compare_digest(hashlib.sha256(data).digest(), self._chunk_digests[idx]):
            raise self._error_cls("apk_input_changed")
        self._cached_idx = idx
        self._cached_bytes = data
        return data

    def readinto_exact(self, dest: bytearray, length: int) -> int:
        """Fill *dest* directly from verified chunks without duplicating the full buffer."""
        if self._pos >= self._size or length <= 0:
            return 0
        to_read = min(length, self._size - self._pos, len(dest))
        self._charge_budget(to_read)
        view = memoryview(dest)
        written = 0
        while written < to_read:
            idx = self._pos // self._chunk_size
            inner = self._pos % self._chunk_size
            chunk = self._load_chunk(idx)
            take = min(to_read - written, len(chunk) - inner)
            view[written : written + take] = chunk[inner : inner + take]
            self._pos += take
            written += take
        return written

    def read(self, size: int | None = -1) -> bytes:
        if self._pos >= self._size or size == 0:
            return b""
        remaining = self._size - self._pos
        to_read = remaining if size is None or size < 0 else min(size, remaining)
        self._charge_budget(to_read)
        idx = self._pos // self._chunk_size
        inner = self._pos % self._chunk_size
        if inner + to_read <= self._chunk_size:
            chunk = self._load_chunk(idx)
            self._pos += to_read
            return chunk[inner : inner + to_read]
        out = bytearray(to_read)
        view = memoryview(out)
        written = 0
        while written < to_read:
            idx = self._pos // self._chunk_size
            inner = self._pos % self._chunk_size
            chunk = self._load_chunk(idx)
            take = min(to_read - written, len(chunk) - inner)
            view[written : written + take] = chunk[inner : inner + take]
            self._pos += take
            written += take
        return bytes(out)

    def read1(self, size: int = -1) -> bytes:
        return self.read(size)


def _canonical_collision_key(raw_name: str) -> str:
    """Canonicalize a ZIP member name for fail-closed target/ancestor/descendant collision checks."""
    normalized = unicodedata.normalize("NFKC", raw_name).replace("\\", "/").casefold()
    stack: list[str] = []
    for raw_seg in normalized.split("/"):
        seg = "".join(ch for ch in raw_seg if ord(ch) >= 32).strip()
        if not seg or seg == ".":
            continue
        if seg == "..":
            if stack:
                stack.pop()
            continue
        while seg and (seg[-1] == "." or seg[-1].isspace()):
            seg = seg[:-1]
        seg = seg.lstrip()
        if not seg or seg == ".":
            continue
        if seg == "..":
            if stack:
                stack.pop()
            continue
        stack.append(seg)
    return "/".join(stack)


def _canonical_collision_keys(raw_name: str) -> tuple[str, ...]:
    """Return canonical collision keys for *raw_name* (full NUL-stripped plus pre-NUL prefix)."""
    full = _canonical_collision_key(raw_name)
    if "\x00" not in raw_name:
        return (full,)
    prefix = _canonical_collision_key(raw_name.split("\x00", 1)[0])
    if prefix == full:
        return (full,)
    return (full, prefix)


def _item_collision_keys(item: zipfile.ZipInfo) -> tuple[str, ...]:
    """Collect deduplicated canonical collision keys from filename, orig_filename, and UTF-8 fallback."""
    candidates = [item.filename, item.orig_filename]
    if not (item.flag_bits & 0x800) and not item.orig_filename.isascii():
        utf8_alt = item.orig_filename.encode("cp437", errors="ignore").decode("utf-8", errors="replace")
        candidates.append(utf8_alt)
    keys: list[str] = []
    for raw in candidates:
        for key in _canonical_collision_keys(raw):
            if key not in keys:
                keys.append(key)
    return tuple(keys)


def _resolve_lfh_zip64_sizes(
    lfh_usize: int,
    lfh_csize: int,
    extra: bytes,
    archive_error: type[Exception],
    *,
    apk_alignment: bool = True,
) -> tuple[int, int]:
    """Resolve 0xFFFFFFFF ZIP64 sentinel sizes from an LFH extra field (fail closed if malformed)."""
    if lfh_usize != 0xFFFFFFFF and lfh_csize != 0xFFFFFFFF:
        return lfh_usize, lfh_csize
    cursor = 0
    extended: bytes | None = None
    while cursor < len(extra):
        if cursor + 4 > len(extra):
            if apk_alignment and not any(extra[cursor:]):
                break
            raise archive_error("archive_local_header_invalid")
        tag, length = struct.unpack_from("<HH", extra, cursor)
        cursor += 4
        if cursor + length > len(extra):
            raise archive_error("archive_local_header_invalid")
        if tag == 1:
            if extended is not None:
                raise archive_error("archive_local_header_invalid")
            extended = extra[cursor : cursor + length]
        cursor += length
    if extended is None:
        raise archive_error("archive_local_header_invalid")
    offset = 0
    resolved_usize = lfh_usize
    resolved_csize = lfh_csize
    if resolved_usize == 0xFFFFFFFF:
        if len(extended) < offset + 8:
            raise archive_error("archive_local_header_invalid")
        resolved_usize = struct.unpack_from("<Q", extended, offset)[0]
        offset += 8
    if resolved_csize == 0xFFFFFFFF:
        if len(extended) < offset + 8:
            raise archive_error("archive_local_header_invalid")
        resolved_csize = struct.unpack_from("<Q", extended, offset)[0]
        offset += 8
    return resolved_usize, resolved_csize


def _is_exact_empty_ancestor_dir(item: zipfile.ZipInfo, ancestor: str) -> bool:
    """Return True iff *item* is an exact canonical empty directory entry for *ancestor*."""
    expected = f"{ancestor}/"
    mode = stat.S_IFMT(item.external_attr >> 16)
    valid_compress = (
        (item.compress_type == zipfile.ZIP_STORED and item.compress_size == 0)
        or (item.compress_type == zipfile.ZIP_DEFLATED and item.compress_size > 0)
    )
    return (
        item.is_dir()
        and item.filename == expected
        and item.orig_filename == expected
        and item.file_size == 0
        and valid_compress
        and mode in (0, stat.S_IFDIR)
        and (item.external_attr & 0x400) == 0
    )


class _StreamingApkZip:
    """Streaming bounded APK ZIP reader preserving BoundedApkZip invariants in O(chunk) RAM."""

    def __init__(
        self,
        stream: _VerifiedChunkStream,
        size: int,
        limits: Any,
        deadline: float,
        *,
        archive_error: type[Exception],
        read_local_header: Callable[..., None],
        deflate_payload: Callable[[BinaryIO, zipfile.ZipInfo, int, float], Iterator[bytes]],
        check_deadline: Callable[[float], None],
        validate_name: Callable[[object], str],
        fold_key: Callable[[str], str],
        ios_mode: bool = False,
        expected_ios_app_member: str | None = None,
        explicit_targets: tuple[str, ...] | None = None,
    ) -> None:
        if size > limits.archive_bytes:
            raise archive_error("apk_zip_input_budget")
        self._chunk_stream = stream
        self.stream = cast(BinaryIO, stream)
        self.deadline = deadline
        self._error = archive_error
        self._deflate_payload = deflate_payload
        self._check_deadline = check_deadline
        expected_count, expected_cd_size, expected_cd_offset = _validate_zip_directory_preflight(
            self.stream, size, limits, archive_error
        )
        # Bound total bytes ZipFile may read during directory construction to the
        # already-validated central-directory + EOCD window, then assert exact agreement.
        with self._chunk_stream.read_budget(expected_cd_size + 131_072):
            with zipfile.ZipFile(self.stream) as archive:
                infos = archive.infolist()
                if len(infos) != expected_count or len(infos) > limits.members:
                    raise archive_error("archive_directory_invalid")
                if archive.start_dir != expected_cd_offset:
                    raise archive_error("archive_directory_invalid")
                boundary = archive.start_dir
        active_targets: tuple[str, ...]
        if explicit_targets is not None:
            active_targets = explicit_targets
        elif ios_mode:
            if expected_ios_app_member is not None:
                if _IOS_APP_FRAMEWORK_RE.fullmatch(expected_ios_app_member) is not None:
                    app_prefix = expected_ios_app_member[: -len("Frameworks/App.framework/App")]
                    paired_engine = app_prefix + "Frameworks/Flutter.framework/Flutter"
                    active_targets = (expected_ios_app_member, paired_engine)
                else:
                    active_targets = ()
            else:
                ios_apps = sorted({
                    item.filename
                    for item in infos
                    if _IOS_APP_FRAMEWORK_RE.fullmatch(item.filename) is not None
                })
                if ios_apps:
                    all_names = {item.filename for item in infos}
                    paired_apps = [
                        app_m for app_m in ios_apps
                        if (app_m[: -len("Frameworks/App.framework/App")] + "Frameworks/Flutter.framework/Flutter") in all_names
                    ]
                    chosen_app = (paired_apps or ios_apps)[0]
                    app_prefix = chosen_app[: -len("Frameworks/App.framework/App")]
                    paired_engine = app_prefix + "Frameworks/Flutter.framework/Flutter"
                    active_targets = (chosen_app, paired_engine)
                else:
                    active_targets = ()
        else:
            active_targets = _TARGET_MEMBERS
        target_by_canonical = {
            _canonical_collision_key(fold_key(target)): target for target in active_targets
        }
        target_ancestors: dict[str, set[str]] = {}
        for target in active_targets:
            parts = target.split("/")
            for i in range(1, len(parts)):
                raw_ancestor = "/".join(parts[:i])
                target_ancestors.setdefault(
                    _canonical_collision_key(raw_ancestor), set()
                ).add(raw_ancestor)
        target_descendant_prefixes = tuple(f"{canon}/" for canon in target_by_canonical)

        canonical_target_counts: dict[str, int] = {}
        for item in infos:
            check_deadline(deadline)
            for key in _item_collision_keys(item):
                if key in target_by_canonical:
                    canonical_target_counts[key] = canonical_target_counts.get(key, 0) + 1
                if any(key.startswith(prefix) for prefix in target_descendant_prefixes):
                    raise archive_error("apk_zip_path_collision")
                allowed_ancestors = target_ancestors.get(key)
                if allowed_ancestors is not None and not any(
                    _is_exact_empty_ancestor_dir(item, anc) for anc in allowed_ancestors
                ):
                    raise archive_error("apk_zip_path_collision")

        self.files: dict[str, zipfile.ZipInfo] = {}
        self.total_bytes = 0
        self._payloads: dict[str, int] = {}
        for item in sorted(infos, key=lambda row: row.header_offset, reverse=True):
            check_deadline(deadline)
            if item.file_size < 0 or item.file_size > limits.member_bytes:
                raise archive_error("apk_zip_member_budget")
            self.total_bytes += item.file_size
            if self.total_bytes > limits.total_bytes:
                raise archive_error("apk_zip_total_budget")
            if item.header_offset < 0 or item.compress_size < 0:
                raise archive_error("apk_zip_member_overlap")

            matched_target_keys = [
                key for key in _item_collision_keys(item) if key in target_by_canonical
            ]
            if matched_target_keys:
                if len(matched_target_keys) > 1:
                    raise archive_error("apk_zip_duplicate_member")
                target_key = matched_target_keys[0]
                target = target_by_canonical[target_key]
                if item.is_dir():
                    raise archive_error("apk_zip_path_collision")
                if canonical_target_counts[target_key] > 1:
                    raise archive_error("apk_zip_duplicate_member")
                if item.orig_filename != item.filename:
                    raise archive_error("apk_zip_invalid_member_name")
                if item.filename != target:
                    raise archive_error("apk_zip_duplicate_member")
                validate_name(item.filename)
                mode = stat.S_IFMT(item.external_attr >> 16)
                if mode not in (0, stat.S_IFREG) or item.external_attr & 0x400:
                    raise archive_error("apk_zip_unsupported_member_type")
                if item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    raise archive_error("apk_zip_unsupported_compression")
                read_local_header(self.stream, item, apk_alignment=not (ios_mode or explicit_targets))
                pos = self.stream.tell()
                if pos > size or pos + item.compress_size > boundary:
                    raise archive_error("apk_zip_member_overlap")
                boundary = item.header_offset
                self.files[target] = item
                self._payloads[target] = pos
            else:
                is_exact_ancestor_dir = any(
                    any(_is_exact_empty_ancestor_dir(item, anc) for anc in target_ancestors.get(key, ()))
                    for key in _item_collision_keys(item)
                )
                if is_exact_ancestor_dir:
                    if item.header_offset + 30 > size or item.header_offset + 30 > boundary:
                        raise archive_error("apk_zip_member_overlap")
                    self.stream.seek(item.header_offset)
                    ancestor_hdr = self.stream.read(30)
                    if len(ancestor_hdr) != 30:
                        raise archive_error("archive_local_header_invalid")
                    (
                        _,
                        _,
                        _,
                        anc_method,
                        _,
                        _,
                        _,
                        anc_lfh_csize,
                        anc_lfh_usize,
                        anc_namesize,
                        anc_extrasize,
                    ) = struct.unpack("<4s5H3L2H", ancestor_hdr)
                    anc_extra = b""
                    if anc_lfh_csize == 0xFFFFFFFF or (
                        anc_method == zipfile.ZIP_STORED and anc_lfh_usize == 0xFFFFFFFF
                    ):
                        anc_pos = item.header_offset + 30 + anc_namesize + anc_extrasize
                        if anc_pos > size or anc_pos > boundary:
                            raise archive_error("apk_zip_member_overlap")
                        self.stream.seek(item.header_offset + 30 + anc_namesize)
                        anc_extra = self.stream.read(anc_extrasize)
                        if len(anc_extra) != anc_extrasize:
                            raise archive_error("archive_local_header_invalid")
                        anc_lfh_usize, anc_lfh_csize = _resolve_lfh_zip64_sizes(
                            anc_lfh_usize, anc_lfh_csize, anc_extra, archive_error
                        )
                    read_local_header(self.stream, item, apk_alignment=not (ios_mode or explicit_targets))
                    pos = self.stream.tell()
                    if pos > size or pos + item.compress_size > boundary:
                        raise archive_error("apk_zip_member_overlap")
                    if anc_lfh_csize != 0 and (
                        pos + anc_lfh_csize > size or pos + anc_lfh_csize > boundary
                    ):
                        raise archive_error("apk_zip_member_overlap")
                    if (
                        anc_method == zipfile.ZIP_STORED
                        and anc_lfh_usize != 0
                        and (pos + anc_lfh_usize > size or pos + anc_lfh_usize > boundary)
                    ):
                        raise archive_error("apk_zip_member_overlap")
                    if item.compress_type == zipfile.ZIP_STORED:
                        if item.CRC != 0:
                            raise archive_error("apk_zip_crc_mismatch")
                    else:
                        for chunk in self._deflate_payload(self.stream, item, 0, deadline):
                            if chunk:
                                raise archive_error("apk_zip_member_budget")
                    boundary = item.header_offset
                    continue
                if item.header_offset + 30 > size or item.header_offset + 30 > boundary:
                    raise archive_error("apk_zip_member_overlap")
                self.stream.seek(item.header_offset)
                header = self.stream.read(30)
                if len(header) != 30:
                    raise archive_error("archive_local_header_invalid")
                (
                    signature,
                    _,
                    lfh_flags,
                    lfh_method,
                    _,
                    _,
                    _,
                    lfh_csize,
                    lfh_usize,
                    namesize,
                    extrasize,
                ) = struct.unpack("<4s5H3L2H", header)
                if signature != b"PK\x03\x04":
                    raise archive_error("archive_local_header_invalid")
                pos = item.header_offset + 30 + namesize + extrasize
                if pos > size or pos + item.compress_size > boundary:
                    raise archive_error("apk_zip_member_overlap")
                lfh_name_raw = self.stream.read(namesize)
                if len(lfh_name_raw) != namesize:
                    raise archive_error("archive_local_header_invalid")
                resolved_usize, resolved_csize = lfh_usize, lfh_csize
                if lfh_csize == 0xFFFFFFFF or (
                    lfh_method == zipfile.ZIP_STORED and lfh_usize == 0xFFFFFFFF
                ):
                    lfh_extra_raw = self.stream.read(extrasize)
                    if len(lfh_extra_raw) != extrasize:
                        raise archive_error("archive_local_header_invalid")
                    resolved_usize, resolved_csize = _resolve_lfh_zip64_sizes(
                        lfh_usize, lfh_csize, lfh_extra_raw, archive_error
                    )
                if resolved_csize != 0 and (
                    pos + resolved_csize > size or pos + resolved_csize > boundary
                ):
                    raise archive_error("apk_zip_member_overlap")
                if (
                    lfh_method == zipfile.ZIP_STORED
                    and resolved_usize != 0
                    and (pos + resolved_usize > size or pos + resolved_usize > boundary)
                ):
                    raise archive_error("apk_zip_member_overlap")
                lfh_candidates = [
                    lfh_name_raw.decode("utf-8" if (lfh_flags & 0x800) else "cp437", errors="replace")
                ]
                if not (lfh_flags & 0x800) and not lfh_name_raw.isascii():
                    lfh_utf8 = lfh_name_raw.decode("utf-8", errors="replace")
                    if lfh_utf8 not in lfh_candidates:
                        lfh_candidates.append(lfh_utf8)
                for lfh_name in lfh_candidates:
                    for lfh_key in _canonical_collision_keys(lfh_name):
                        if lfh_key in target_by_canonical:
                            raise archive_error("archive_local_header_invalid")
                        if any(lfh_key.startswith(prefix) for prefix in target_descendant_prefixes):
                            raise archive_error("archive_local_header_invalid")
                        allowed_lfh_ancestors = target_ancestors.get(lfh_key)
                        if allowed_lfh_ancestors is not None and not any(
                            lfh_name == f"{anc}/" and _is_exact_empty_ancestor_dir(item, anc)
                            for anc in allowed_lfh_ancestors
                        ):
                            raise archive_error("archive_local_header_invalid")
                boundary = item.header_offset
        if boundary != 0:
            raise archive_error("apk_zip_invalid_first_offset")

    def stream_verify_and_prefix(self, name: str, prefix_len: int, cap: int) -> tuple[bytes, int]:
        """Stream an entire member to EOF verifying size & CRC while retaining only *prefix_len* bytes."""
        self._check_deadline(self.deadline)
        item = self.files[name]
        if item.file_size > cap:
            raise self._error("apk_zip_member_budget")
        self.stream.seek(self._payloads[name])
        prefix = bytearray()
        total = 0
        if item.compress_type == zipfile.ZIP_STORED:
            if item.file_size != item.compress_size:
                raise self._error("apk_zip_size_mismatch")
            remaining = item.file_size
            crc = 0
            while remaining > 0:
                self._check_deadline(self.deadline)
                chunk = self.stream.read(min(_STREAM_CHUNK, remaining))
                if not chunk:
                    raise self._error("apk_zip_size_mismatch")
                remaining -= len(chunk)
                total += len(chunk)
                crc = zlib.crc32(chunk, crc)
                if len(prefix) < prefix_len:
                    prefix.extend(chunk[: prefix_len - len(prefix)])
            if total != item.file_size:
                raise self._error("apk_zip_size_mismatch")
            if crc != item.CRC:
                raise self._error("apk_zip_crc_mismatch")
            return bytes(prefix), total
        for chunk in self._deflate_payload(self.stream, item, cap, self.deadline):
            total += len(chunk)
            if len(prefix) < prefix_len:
                prefix.extend(chunk[: prefix_len - len(prefix)])
        if total != item.file_size:
            raise self._error("apk_zip_size_mismatch")
        return bytes(prefix), total

    def read(self, name: str, cap: int) -> bytearray:
        """Read and verify a member into a single bounded bytearray (no 2x bytes() copy)."""
        self._check_deadline(self.deadline)
        item = self.files[name]
        if item.file_size > cap:
            raise self._error("apk_zip_member_budget")
        self.stream.seek(self._payloads[name])
        if item.compress_type == zipfile.ZIP_STORED:
            if item.file_size != item.compress_size:
                raise self._error("apk_zip_size_mismatch")
            buf = bytearray(item.file_size)
            got = self._chunk_stream.readinto_exact(buf, item.file_size)
            if got != item.file_size:
                raise self._error("apk_zip_size_mismatch")
            if zlib.crc32(buf) != item.CRC:
                raise self._error("apk_zip_crc_mismatch")
            return buf
        buf = bytearray()
        for chunk in self._deflate_payload(self.stream, item, cap, self.deadline):
            buf.extend(chunk)
        if len(buf) != item.file_size:
            raise self._error("apk_zip_size_mismatch")
        return buf


def _run_aot_static_fallback(
    apk: Path,
    *,
    expected_apk_sha256: object,
    target_platform: str = "android",
    expected_app_member: object = None,
) -> dict[str, Any]:
    """Docker-free bounded streaming static extraction of ARM64 Dart AOT canonical strings."""
    if not isinstance(expected_apk_sha256, str) or not _HEX64_RE.fullmatch(expected_apk_sha256):
        return _failed_static_result("apk_identity_mismatch")
    pinned_ios_member: str | None = None
    windows_targets: tuple[str, ...] | None = None
    if target_platform == "windows":
        if not isinstance(expected_app_member, str) or _WINDOWS_APP_SO_RE.fullmatch(expected_app_member) is None:
            return _failed_static_result("invalid_expected_app_member")
        windows_targets = (
            expected_app_member,
            expected_app_member[: -len(_WINDOWS_APP_SUFFIX)] + _WINDOWS_ENGINE,
        )
    if target_platform == "ios" and expected_app_member is not None:
        if not isinstance(expected_app_member, str) or _IOS_APP_FRAMEWORK_RE.fullmatch(expected_app_member) is None:
            return _failed_static_result("invalid_expected_app_member")
        pinned_ios_member = expected_app_member

    try:
        # Guard newer core APIs so fxapk_flutter.plugin stays importable on fxapk >= 2.0.6.
        from fxapk.core.evidence_archive import (
            ArchiveError,
            Limits,
            _deadline,
            _deflate_payload,
            _key,
            _name,
            _read_local_header,
        )
    except ImportError:
        return _unavailable_static_result("unsupported_core")

    def _open_regular(name: str, flags: int) -> int:
        return os.open(
            name,
            flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
        )

    try:
        before = apk.lstat()
        if stat.S_ISLNK(before.st_mode) or getattr(before, "st_file_attributes", 0) & 0x400:
            return _failed_static_result("io_failed")
        if not stat.S_ISREG(before.st_mode):
            return _failed_static_result("io_failed")
        if before.st_size > _MAX_APK_BYTES:
            return _failed_static_result("apk_size_limit_exceeded")
        handle = open(apk, "rb", opener=_open_regular)
    except OSError:
        return _failed_static_result("io_failed")

    try:
        with handle:
            opened = os.fstat(handle.fileno())
            if not stat.S_ISREG(opened.st_mode):
                return _failed_static_result("io_failed")
            if opened.st_ino and (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                return _failed_static_result("apk_input_changed")
            if opened.st_size > _MAX_APK_BYTES:
                return _failed_static_result("apk_size_limit_exceeded")

            # Pass 1: stream SHA-256 + 256 KiB chunk commitment table without buffering whole APK.
            apk_hasher = hashlib.sha256()
            chunk_digests: list[bytes] = []
            apk_size = 0
            while True:
                chunk = _read_exact(handle, _STREAM_CHUNK)
                if not chunk:
                    break
                apk_size += len(chunk)
                if apk_size > _MAX_APK_BYTES:
                    return _failed_static_result("apk_size_limit_exceeded")
                apk_hasher.update(chunk)
                chunk_digests.append(hashlib.sha256(chunk).digest())

            actual_sha256 = apk_hasher.hexdigest()
            if not hmac.compare_digest(actual_sha256, expected_apk_sha256):
                return _failed_static_result("apk_identity_mismatch")

            verified_stream = _VerifiedChunkStream(
                handle, apk_size, chunk_digests, _STREAM_CHUNK, ArchiveError
            )
            try:
                archive = _StreamingApkZip(
                    verified_stream,
                    apk_size,
                    Limits(
                        archive_bytes=_MAX_APK_BYTES,
                        total_bytes=_MAX_APK_BYTES,
                        member_bytes=_MAX_APK_BYTES,
                        members=100_000,
                        metadata_bytes=32 * 1024 * 1024,
                    ),
                    deadline=time.monotonic() + 30.0,
                    archive_error=ArchiveError,
                    read_local_header=_read_local_header,
                    deflate_payload=_deflate_payload,
                    check_deadline=_deadline,
                    validate_name=_name,
                    fold_key=_key,
                    ios_mode=(target_platform == "ios"),
                    expected_ios_app_member=pinned_ios_member,
                    explicit_targets=windows_targets,
                )
            except (
                ArchiveError,
                zipfile.BadZipFile,
                UnicodeError,
                zlib.error,
                EOFError,
                NotImplementedError,
                OSError,
            ) as exc:
                code = exc.code if isinstance(exc, ArchiveError) else "invalid_apk_archive"
                return _failed_static_result(code)

            is_ios = target_platform == "ios"
            is_windows = windows_targets is not None
            if windows_targets is not None:
                app_member, engine_member = windows_targets
                if app_member not in archive.files or engine_member not in archive.files:
                    return _unavailable_static_result(
                        "windows_flutter_members_not_present",
                        source={"apk_sha256": actual_sha256},
                    )
            elif is_ios:
                if pinned_ios_member is not None:
                    if pinned_ios_member not in archive.files:
                        return _unavailable_static_result(
                            "ios_app_framework_not_present",
                            source={"apk_sha256": actual_sha256},
                        )
                    app_member = pinned_ios_member
                else:
                    app_matches = sorted(m for m in archive.files if _IOS_APP_FRAMEWORK_RE.fullmatch(m))
                    if not app_matches:
                        return _unavailable_static_result(
                            "ios_app_framework_not_present",
                            source={"apk_sha256": actual_sha256},
                        )
                    paired = [
                        m for m in app_matches
                        if (m[: -len("Frameworks/App.framework/App")] + "Frameworks/Flutter.framework/Flutter") in archive.files
                    ]
                    app_member = (paired or app_matches)[0]
                app_prefix = app_member[: -len("Frameworks/App.framework/App")]
                engine_member = app_prefix + "Frameworks/Flutter.framework/Flutter"
                if engine_member not in archive.files:
                    return _unavailable_static_result(
                        "ios_flutter_engine_missing",
                        source={"apk_sha256": actual_sha256},
                    )
            else:
                if _LIBAPP_ARM64 not in archive.files:
                    return _unavailable_static_result(
                        "arm64_libapp_not_present",
                        source={"apk_sha256": actual_sha256},
                    )
                if _LIBFLUTTER_ARM64 not in archive.files:
                    return _unavailable_static_result(
                        "arm64_flutter_engine_missing",
                        source={"apk_sha256": actual_sha256},
                    )
                app_member = _LIBAPP_ARM64
                engine_member = _LIBFLUTTER_ARM64

            engine_info = archive.files[engine_member]
            min_engine_hdr = 32 if (is_ios or is_windows) else _ELF_HEADER_BYTES
            engine_invalid = (
                "ios_flutter_engine_invalid" if is_ios
                else "windows_flutter_engine_invalid" if is_windows else "arm64_flutter_engine_invalid"
            )
            if engine_info.file_size < min_engine_hdr or engine_info.file_size > _evidence.MAX_FILE:
                return _unavailable_static_result(
                    engine_invalid,
                    source={"apk_sha256": actual_sha256},
                )
            try:
                engine_header, engine_size = archive.stream_verify_and_prefix(
                    engine_member, _ELF_HEADER_BYTES, _evidence.MAX_FILE
                )
            except (ArchiveError, zipfile.BadZipFile, UnicodeError, zlib.error, EOFError, OSError) as exc:
                if isinstance(exc, ArchiveError) and exc.code == "apk_input_changed":
                    return _failed_static_result("apk_input_changed")
                code = exc.code if isinstance(exc, ArchiveError) else "archive_decode_failed"
                return _unavailable_static_result(
                    code,
                    source={"apk_sha256": actual_sha256},
                )
            if is_windows:
                if engine_header[:2] != b"MZ":
                    return _unavailable_static_result(
                        "windows_flutter_engine_invalid",
                        source={"apk_sha256": actual_sha256},
                    )
            elif is_ios:
                if len(engine_header) < 4 or engine_header[:4] not in _MACHO_MAGICS:
                    return _unavailable_static_result(
                        "ios_flutter_engine_invalid",
                        source={"apk_sha256": actual_sha256},
                    )
            elif not _is_valid_arm64_elf_header(engine_header, engine_size):
                return _unavailable_static_result(
                    "arm64_flutter_engine_invalid",
                    source={"apk_sha256": actual_sha256},
                )

            try:
                libapp_raw = archive.read(app_member, _evidence.MAX_FILE)
            except (ArchiveError, zipfile.BadZipFile, UnicodeError, zlib.error, EOFError, OSError) as exc:
                if isinstance(exc, ArchiveError) and exc.code == "apk_input_changed":
                    return _failed_static_result("apk_input_changed")
                code = exc.code if isinstance(exc, ArchiveError) else "archive_decode_failed"
                return _unavailable_static_result(
                    code,
                    source={"apk_sha256": actual_sha256},
                )
    except OSError:
        return _failed_static_result("io_failed")

    libapp_sha256 = hashlib.sha256(libapp_raw).hexdigest()
    source_info: dict[str, Any] = {
        "apk_sha256": actual_sha256,
        "libapp": {
            "member": app_member,
            "sha256": libapp_sha256,
            "size": len(libapp_raw),
        },
    }
    if target_platform in ("ios", "windows"):
        candidates = (
            extract_ios_macho_aot_candidates(libapp_raw) if target_platform == "ios"
            else extract_windows_elf_aot_candidates(libapp_raw)
        )

        def _cand_int(key: str) -> int:
            raw_v = candidates.get(key)
            return raw_v if isinstance(raw_v, int) and not isinstance(raw_v, bool) else 0

        coverage: dict[str, Any] = {
            "status": str(candidates.get("status", "unavailable")),
            "reason": str(candidates.get("reason", "unavailable")),
            "canonical_strings": 0,
            "heuristic_runs": _cand_int("heuristic_runs"),
            "utf16le_objects": _cand_int("utf16le_objects"),
            "basic_han_objects": _cand_int("basic_han_objects"),
            "scan_truncated": bool(candidates.get("scan_truncated")),
        }
    else:
        coverage = unicode_coverage(libapp_raw)
        candidates = extract_aot_static_candidates(libapp_raw)
    aot_static_summary: dict[str, Any] = {
        key: candidates[key]
        for key in (
            "available", "status", "reason", "snapshot", "dart_version_hint",
            "canonical_strings", "onebyte_strings", "utf16le_objects",
            "basic_han_objects", "oversized_strings_skipped",
            "url_total_matched", "url_budget_truncated",
            "business_term_total_matched", "business_term_budget_truncated",
        )
        if key in candidates
    }
    if candidates.get("available") is not True:
        extract_reason = str(candidates.get("reason") or "aot_static_unavailable")
        return _unavailable_static_result(
            extract_reason,
            source=source_info,
            aot_unicode=dict(coverage),
            aot_static=aot_static_summary,
        )

    raw_records = candidates.get("url_records")
    url_records: list[dict[str, Any]] = []
    if isinstance(raw_records, list):
        for row in raw_records:
            if isinstance(row, dict) and isinstance(row.get("url"), str):
                url_records.append(row)
    if not url_records:
        raw_urls = candidates.get("urls")
        if isinstance(raw_urls, list):
            url_records = [
                {
                    "url": u,
                    "string_index": idx,
                    "elf_offset": 0,
                    "encoding": "unknown",
                    "char_offset": 0,
                }
                for idx, u in enumerate(raw_urls)
                if isinstance(u, str)
            ]
    raw_terms = candidates.get("business_terms")
    business_terms = [t for t in raw_terms if isinstance(t, str)] if isinstance(raw_terms, list) else []

    ev_snippet = (
        "dart aot ios isolate heuristic string candidate (runtime_observed=false)"
        if is_ios
        else "dart aot windows isolate heuristic string candidate (runtime_observed=false)"
        if is_windows
        else "dart aot static string pool candidate (runtime_observed=false)"
    )
    ev_basis = "heuristic_static" if (is_ios or is_windows) else "derived_static"
    endpoints: list[Endpoint] = []
    for row in url_records:
        url = str(row["url"])
        string_index = int(row.get("string_index", 0))
        elf_offset = int(row.get("elf_offset", 0))
        encoding = str(row.get("encoding", "unknown"))
        char_offset = int(row.get("char_offset", 0))
        location = f"{app_member}@0x{elf_offset:x}#str{string_index}:{encoding}+c{char_offset}"
        endpoints.append(
            Endpoint(
                value=url,
                kind="url",
                is_cleartext=urlsplit(url).scheme.lower() in {"http", "ws"},
                evidences=[
                    Evidence(
                        source="derived-native",
                        location=location,
                        snippet=ev_snippet,
                        provenance={
                            "producer": "fxapk-flutter",
                            "mode": "aot_static_only",
                            "basis": ev_basis,
                            "runtime_observed": False,
                            "apk_sha256": actual_sha256,
                            "binary_sha256": libapp_sha256,
                        },
                        locator={
                            "member": app_member,
                            "string_index": string_index,
                            "elf_offset": elf_offset,
                            "encoding": encoding,
                            "char_offset": char_offset,
                        },
                        structure_status="parsed",
                        reference_status="static_literal",
                        reachability="unknown",
                    )
                ],
            )
        )
    raw_url_total = candidates.get("url_total_matched")
    url_total_matched = (
        raw_url_total
        if isinstance(raw_url_total, int) and not isinstance(raw_url_total, bool) and raw_url_total >= len(endpoints)
        else len(endpoints)
    )
    url_budget_truncated = (
        bool(candidates.get("url_budget_truncated")) or url_total_matched > len(endpoints)
    )
    raw_term_total = candidates.get("business_term_total_matched")
    business_term_total_matched = (
        raw_term_total
        if isinstance(raw_term_total, int)
        and not isinstance(raw_term_total, bool)
        and raw_term_total >= len(business_terms)
        else len(business_terms)
    )
    business_term_budget_truncated = (
        bool(candidates.get("business_term_budget_truncated"))
        or business_term_total_matched > len(business_terms)
    )
    aot_static_summary["url_count"] = len(endpoints)
    aot_static_summary["url_total_matched"] = url_total_matched
    aot_static_summary["url_budget_truncated"] = url_budget_truncated
    aot_static_summary["business_term_count"] = len(business_terms)
    aot_static_summary["business_term_total_matched"] = business_term_total_matched
    aot_static_summary["business_term_budget_truncated"] = business_term_budget_truncated

    coverage_gaps = (
        ["ios_isolate_heuristic_scan"] if is_ios
        else ["windows_isolate_heuristic_scan"] if is_windows else ["canonical_isolate_only"]
    )
    if (is_ios or is_windows) and candidates.get("scan_truncated"):
        coverage_gaps.append("ios_scan_budget_truncated" if is_ios else "windows_scan_budget_truncated")
    if url_budget_truncated:
        coverage_gaps.append("url_budget_truncated")
    if business_term_budget_truncated:
        coverage_gaps.append("business_term_budget_truncated")

    return {
        "metadata": {
            "schema_version": "fxapk-flutter/1",
            "status": "partial",
            "mode": "aot_static_only",
            "reason": "toolchain_not_configured_aot_static_fallback",
            "runtime_observed": False,
            "source": source_info,
            "aot_unicode": coverage,
            "aot_static": aot_static_summary,
            "coverage_gaps": coverage_gaps,
            "business_terms": business_terms,
            "extracted_url_count": len(endpoints),
            "url_total_matched": url_total_matched,
            "url_budget_truncated": url_budget_truncated,
            "business_term_count": len(business_terms),
            "business_term_total_matched": business_term_total_matched,
            "business_term_budget_truncated": business_term_budget_truncated,
        },
        "endpoints": endpoints,
    }


class FlutterPlugin:
    name = "flutter"
    api_version = PLUGIN_API_VERSION

    def register_cli(self, parent: Any) -> None:
        parent.add_typer(app, name="flutter")

    def capabilities(self) -> dict[str, Any]:
        return {"analyze": "prepared_docker_toolchain", "query": "offline", "attach": "offline"}

    def run_static(self, request: dict[str, Any]) -> dict[str, Any]:
        req_platform = str(request.get("platform") or "android").strip().lower()
        explicit_toolchain = request.get("toolchain")
        toolchain_path = Path(explicit_toolchain) if explicit_toolchain else None
        # iOS 与 Windows 只有无 Docker 的启发式扫描；Docker 工具链（blutter）只接 Android ARM64。
        if req_platform in ("ios", "windows") or (toolchain_path is None and not config_path(None).is_file()):
            return _run_aot_static_fallback(
                Path(request["apk"]),
                expected_apk_sha256=request.get("expected_apk_sha256"),
                target_platform=req_platform,
                expected_app_member=request.get("expected_app_member"),
            )
        relative = "flutter/" + uuid.uuid4().hex
        root = Path(request["out_dir"]) / relative
        try:
            analyze(Path(request["apk"]), root, toolchain_path, timeout=request.get("timeout", 300),
                    expected_apk_sha256=request["expected_apk_sha256"])
            return project(root, relative)
        except (FlutterError, OSError) as exc:
            return _failed_static_result(
                str(exc) if isinstance(exc, FlutterError) else "io_failed",
                bundle=relative,
            )


def plugin_factory() -> FlutterPlugin:
    return FlutterPlugin()

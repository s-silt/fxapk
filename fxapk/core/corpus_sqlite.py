"""Isolated SQLite WAL derived index backend for corpus manifest rows.

This module provides a stdlib-only, best-effort derived cache stored inside a
caller-provided, prevalidated owner-private local directory.

Security and correctness invariants:
- Derived index only: never writes original reports or JSONL, and never claims
  or fabricates cryptographic integrity from cached rows.
- Persistent WAL is enabled only on SQLite 3.51.3+, 3.50.7+ (3.50.x branch),
  or 3.44.6+ (3.44.x branch). All other SQLite versions safely fall back to
  ``None``.
- Rejects symlinks, Windows reparse points, remote/network filesystems, and
  (on POSIX) non-owner-private directories or files.
- Enforces bounded row counts, JSON depth, key lengths, and serialized payload
  sizes on both writes and reads, using parameterized SQL exclusively.
- Single-writer coherence relies on caller-side serialization combined with an
  atomic ``BEGIN IMMEDIATE`` transaction that replaces rows and metadata
  together.
- No destructive filesystem operations (never deletes or modifies caller files).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
import json
import logging
import math
import os
from pathlib import Path
import sqlite3
import stat
import sys
from typing import Any
from urllib.parse import quote

__all__ = [
    "APPLICATION_ID",
    "BackendAvailability",
    "CacheLimits",
    "CacheMetadata",
    "CacheSnapshot",
    "CorpusRevision",
    "CorpusSqliteIndex",
    "DEFAULT_DB_FILENAME",
    "DEFAULT_MAX_JSON_DEPTH",
    "DEFAULT_MAX_KEY_BYTES",
    "DEFAULT_MAX_QUERY_LIMIT",
    "DEFAULT_MAX_ROW_JSON_BYTES",
    "DEFAULT_MAX_ROWS",
    "DEFAULT_MAX_TOTAL_JSON_BYTES",
    "FORMAT_NAME",
    "SCHEMA_VERSION",
    "check_backend_availability",
    "is_supported_sqlite_version",
]

DEFAULT_DB_FILENAME = "corpus_index.sqlite3"
FORMAT_NAME = "fxapk.corpus_derived_index"
SCHEMA_VERSION = 1
APPLICATION_ID = 0x46584349  # "FXCI"

DEFAULT_MAX_ROWS = 100_000
DEFAULT_MAX_ROW_JSON_BYTES = 65_536
DEFAULT_MAX_TOTAL_JSON_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_JSON_DEPTH = 16
DEFAULT_MAX_KEY_BYTES = 512
DEFAULT_MAX_QUERY_LIMIT = 10_000

_BUSY_TIMEOUT_READ_MS = 2_000
_BUSY_TIMEOUT_WRITE_MS = 5_000

_REMOTE_FS_TYPES = frozenset(
    {
        "9p",
        "afs",
        "ceph",
        "cifs",
        "davfs",
        "fuse.gvfsd-fuse",
        "fuse.rclone",
        "fuse.s3fs",
        "fuse.sshfs",
        "glusterfs",
        "lustre",
        "ncpfs",
        "nfs",
        "nfs4",
        "smb3",
        "smbfs",
        "sshfs",
        "vboxsf",
        "vmhgfs",
    }
)

_EXPLICIT_ROW_KEY_FIELDS = ("row_key", "entry_id", "record_id", "id")
_KIND_FIELDS = ("kind", "record_type", "type")
_PACKAGE_FIELDS = ("package_name", "package")
_SHA256_FIELDS = ("sha256", "apk_sha256")
_STATUS_FIELDS = ("status", "state")

_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_DRIVE_FIXED = 3
_LOGGER = logging.getLogger(__name__)
_SQLITE_HEADER_MAGIC = b"SQLite format 3\x00"
_WINDOWS_RESERVED_DEVICE_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "CONOUT$",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
    }
)


@dataclass(frozen=True, slots=True)
class CorpusRevision:
    """Immutable identity of the caller's current authoritative manifest revision."""

    revision_id: str
    source_fingerprint: str = ""
    manifest_version: str = ""


@dataclass(frozen=True, slots=True)
class CacheLimits:
    """Bounds enforced on both cache writes and cache reads."""

    max_rows: int = DEFAULT_MAX_ROWS
    max_row_json_bytes: int = DEFAULT_MAX_ROW_JSON_BYTES
    max_total_json_bytes: int = DEFAULT_MAX_TOTAL_JSON_BYTES
    max_json_depth: int = DEFAULT_MAX_JSON_DEPTH
    max_key_bytes: int = DEFAULT_MAX_KEY_BYTES
    max_query_limit: int = DEFAULT_MAX_QUERY_LIMIT

    def __post_init__(self) -> None:
        if self.max_rows < 1:
            raise ValueError("max_rows must be >= 1")
        if self.max_row_json_bytes < 2:
            raise ValueError("max_row_json_bytes must be >= 2")
        if self.max_total_json_bytes < self.max_row_json_bytes:
            raise ValueError("max_total_json_bytes must be >= max_row_json_bytes")
        if self.max_json_depth < 1:
            raise ValueError("max_json_depth must be >= 1")
        if self.max_key_bytes < 1:
            raise ValueError("max_key_bytes must be >= 1")
        if self.max_query_limit < 1:
            raise ValueError("max_query_limit must be >= 1")


@dataclass(frozen=True, slots=True)
class CacheMetadata:
    """Schema/version and revision metadata read from the derived cache."""

    format_name: str
    schema_version: int
    revision: CorpusRevision
    row_count: int
    sqlite_version: str


@dataclass(frozen=True, slots=True)
class CacheSnapshot:
    """Derived cache metadata paired with ordered manifest-style rows."""

    metadata: CacheMetadata
    rows: tuple[dict[str, Any], ...]


@dataclass(frozen=True, slots=True)
class BackendAvailability:
    """Result of checking whether the SQLite WAL cache backend may be used."""

    available: bool
    reason: str
    sqlite_version: str


def is_supported_sqlite_version(
    version_info: tuple[int, int, int] | None = None,
) -> bool:
    """Return True iff SQLite supports safe persistent WAL for this backend.

    Allowed versions:
    - 3.51.3+ (including newer minor/major releases)
    - 3.50.7+ on the exact 3.50.x branch
    - 3.44.6+ on the exact 3.44.x branch
    """
    ver = sqlite3.sqlite_version_info if version_info is None else version_info
    if len(ver) < 3:
        return False
    major, minor, patch = int(ver[0]), int(ver[1]), int(ver[2])
    if (major, minor, patch) >= (3, 51, 3):
        return True
    if (major, minor) == (3, 50) and patch >= 7:
        return True
    if (major, minor) == (3, 44) and patch >= 6:
        return True
    return False


def _validate_db_filename(db_filename: str) -> str:
    if not isinstance(db_filename, str) or db_filename != DEFAULT_DB_FILENAME:
        raise ValueError(f"db_filename must be {DEFAULT_DB_FILENAME!r}")
    return db_filename


def _validate_bounded_text(
    value: str,
    *,
    field_name: str,
    max_bytes: int,
    allow_empty: bool = False,
) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be str")
    if not allow_empty and not value:
        raise ValueError(f"{field_name} must be non-empty")
    if "\x00" in value:
        raise ValueError(f"{field_name} must not contain NUL bytes")
    if len(value.encode("utf-8")) > max_bytes:
        raise ValueError(f"{field_name} exceeds {max_bytes} UTF-8 bytes")
    return value


def _normalize_revision(
    revision: str | CorpusRevision,
    *,
    max_key_bytes: int,
) -> CorpusRevision:
    if isinstance(revision, str):
        rev = CorpusRevision(revision_id=revision)
    elif isinstance(revision, CorpusRevision):
        rev = revision
    else:
        raise TypeError("revision must be str or CorpusRevision")

    revision_id = _validate_bounded_text(
        rev.revision_id,
        field_name="revision_id",
        max_bytes=max_key_bytes,
        allow_empty=False,
    )
    source_fingerprint = _validate_bounded_text(
        rev.source_fingerprint,
        field_name="source_fingerprint",
        max_bytes=max_key_bytes,
        allow_empty=True,
    )
    manifest_version = _validate_bounded_text(
        rev.manifest_version,
        field_name="manifest_version",
        max_bytes=max_key_bytes,
        allow_empty=True,
    )
    return CorpusRevision(
        revision_id=revision_id,
        source_fingerprint=source_fingerprint,
        manifest_version=manifest_version,
    )


def _is_reparse_or_symlink(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    if file_attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    return False


def _is_owner_private_posix(st: os.stat_result) -> bool:
    if os.name != "posix":
        return True
    getuid = getattr(os, "getuid", None)
    if getuid is not None and st.st_uid != getuid():
        return False
    if (stat.S_IMODE(st.st_mode) & 0o077) != 0:
        return False
    return True


def _is_safe_cache_dir_path(path: Path) -> bool:
    raw = os.fspath(path)
    if not raw or "\x00" in raw:
        return False
    if (
        raw.startswith("\\\\.\\")
        or raw.startswith("//./")
        or raw.startswith("\\\\?\\")
        or raw.startswith("//?/")
        or raw.startswith("\\\\")
        or raw.startswith("//")
    ):
        return False
    if os.name == "nt":
        _, rest = os.path.splitdrive(raw)
        if ":" in rest:
            return False
        for part in Path(rest).parts:
            if part in ("", "\\", "/"):
                continue
            base = part.rstrip(" .").split(".", 1)[0].upper()
            if base in _WINDOWS_RESERVED_DEVICE_NAMES:
                return False
    return True


def _has_ancestor_symlink_or_reparse(path: Path) -> bool:
    current = Path(os.path.abspath(os.fspath(path)))
    while True:
        try:
            st = os.lstat(current)
        except OSError:
            return True
        if _is_reparse_or_symlink(st):
            return True
        parent = current.parent
        if parent == current:
            break
        current = parent
    return False


def _is_owner_private_windows_dir(path: Path) -> bool:
    if os.name != "nt":
        return True
    try:
        import ctypes
        from ctypes import wintypes

        se_file_object = 1
        owner_security_information = 0x00000001
        dacl_security_information = 0x00000004
        se_dacl_present = 0x0004
        se_dacl_protected = 0x1000
        acl_size_information = 2
        access_allowed_ace_type = 0x00
        access_denied_ace_type = 0x01

        class _ACL_SIZE_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("AceCount", wintypes.DWORD),
                ("AclBytesInUse", wintypes.DWORD),
                ("AclBytesFree", wintypes.DWORD),
            ]

        class _ACE_HEADER(ctypes.Structure):
            _fields_ = [
                ("AceType", ctypes.c_ubyte),
                ("AceFlags", ctypes.c_ubyte),
                ("AceSize", ctypes.c_uint16),
            ]

        kernel32 = ctypes.windll.kernel32
        advapi32 = ctypes.windll.advapi32

        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        advapi32.GetNamedSecurityInfoW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD

        advapi32.GetSecurityDescriptorControl.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.WORD),
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.GetSecurityDescriptorControl.restype = wintypes.BOOL

        advapi32.GetAclInformation.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        advapi32.GetAclInformation.restype = wintypes.BOOL

        advapi32.GetAce.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        advapi32.GetAce.restype = wintypes.BOOL

        advapi32.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

        def _sid_to_str(sid_ptr: ctypes.c_void_p) -> str | None:
            if not sid_ptr or not sid_ptr.value:
                return None
            str_ptr = ctypes.c_void_p()
            if not advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(str_ptr)):
                return None
            try:
                if not str_ptr.value:
                    return None
                return ctypes.wstring_at(str_ptr.value)
            finally:
                if str_ptr.value:
                    kernel32.LocalFree(str_ptr)

        psid_owner = ctypes.c_void_p()
        pdacl = ctypes.c_void_p()
        psd = ctypes.c_void_p()
        err = advapi32.GetNamedSecurityInfoW(
            os.path.abspath(os.fspath(path)),
            se_file_object,
            owner_security_information | dacl_security_information,
            ctypes.byref(psid_owner),
            None,
            ctypes.byref(pdacl),
            None,
            ctypes.byref(psd),
        )
        if err != 0 or not psd.value:
            return False
        try:
            if not psid_owner.value or not pdacl.value:
                return False
            control = wintypes.WORD()
            revision = wintypes.DWORD()
            if not advapi32.GetSecurityDescriptorControl(
                psd,
                ctypes.byref(control),
                ctypes.byref(revision),
            ):
                return False
            if (control.value & se_dacl_present) == 0:
                return False
            if (control.value & se_dacl_protected) == 0:
                return False

            owner_sid = _sid_to_str(psid_owner)
            if not owner_sid:
                return False
            allowed_sids = frozenset(
                {
                    owner_sid,
                    "S-1-3-4",       # OWNER RIGHTS
                    "S-1-5-18",      # NT AUTHORITY\SYSTEM
                    "S-1-5-32-544",  # BUILTIN\Administrators
                }
            )

            size_info = _ACL_SIZE_INFORMATION()
            if not advapi32.GetAclInformation(
                pdacl,
                ctypes.byref(size_info),
                ctypes.sizeof(size_info),
                acl_size_information,
            ):
                return False
            if size_info.AceCount == 0:
                return False

            for idx in range(size_info.AceCount):
                ace_ptr = ctypes.c_void_p()
                if not advapi32.GetAce(pdacl, idx, ctypes.byref(ace_ptr)):
                    return False
                if not ace_ptr.value:
                    return False
                header = _ACE_HEADER.from_address(ace_ptr.value)
                if header.AceType == access_denied_ace_type:
                    continue
                if header.AceType != access_allowed_ace_type:
                    return False
                if header.AceSize < 12:
                    return False
                sid_ptr = ctypes.c_void_p(ace_ptr.value + 8)
                sid_str = _sid_to_str(sid_ptr)
                if sid_str is None or sid_str not in allowed_sids:
                    return False
            return True
        finally:
            kernel32.LocalFree(psd)
    except Exception:
        return False


def _is_local_filesystem_windows(path: Path) -> bool:
    raw = os.fspath(path)
    if raw.startswith("\\\\?\\UNC\\") or raw.startswith("//?/UNC/"):
        return False
    if (raw.startswith("\\\\") or raw.startswith("//")) and not raw.startswith("\\\\?\\"):
        return False

    abspath = os.path.abspath(raw)
    if abspath.startswith("\\\\?\\"):
        abspath = abspath[4:]
    drive, _ = os.path.splitdrive(abspath)
    if len(drive) != 2 or drive[1] != ":" or not drive[0].isalpha():
        return False

    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        get_drive_type = kernel32.GetDriveTypeW
        get_drive_type.argtypes = [ctypes.c_wchar_p]
        get_drive_type.restype = ctypes.c_uint
        drive_type = int(get_drive_type(drive + "\\"))
    except Exception:
        return False
    return drive_type == _DRIVE_FIXED


def _is_local_filesystem_linux(path: Path) -> bool:
    mounts_path = "/proc/mounts"
    if not os.path.exists(mounts_path):
        return False
    try:
        resolved = os.path.realpath(os.fspath(path))
        best_mount = ""
        best_fstype = ""
        with open(mounts_path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) < 3:
                    continue
                mountpoint = parts[1].replace("\\040", " ").replace("\\011", "\t")
                fstype = parts[2]
                if resolved == mountpoint or resolved.startswith(
                    mountpoint.rstrip("/") + "/"
                ):
                    if len(mountpoint) > len(best_mount):
                        best_mount = mountpoint
                        best_fstype = fstype
        if not best_fstype or best_fstype.lower() in _REMOTE_FS_TYPES:
            return False
    except OSError:
        return False
    return True


def _is_local_filesystem(path: Path) -> bool:
    if os.name == "nt":
        return _is_local_filesystem_windows(path)
    if sys.platform.startswith("linux"):
        return _is_local_filesystem_linux(path)
    return False


def _validate_private_local_dir(cache_dir: Path) -> tuple[bool, str]:
    if not _is_safe_cache_dir_path(cache_dir):
        return False, "cache_dir_unsafe_path"
    try:
        st = os.lstat(cache_dir)
    except OSError:
        return False, "cache_dir_unavailable"
    if _is_reparse_or_symlink(st):
        return False, "cache_dir_symlink_or_reparse"
    if not stat.S_ISDIR(st.st_mode):
        return False, "cache_dir_not_directory"
    if _has_ancestor_symlink_or_reparse(cache_dir):
        return False, "cache_dir_ancestor_symlink_or_reparse"
    if not _is_owner_private_posix(st):
        return False, "cache_dir_not_owner_private"
    if not _is_owner_private_windows_dir(cache_dir):
        return False, "cache_dir_not_owner_private_windows"
    if not _is_local_filesystem(cache_dir):
        return False, "cache_dir_not_local_filesystem"
    return True, "ok"


def _validate_existing_cache_file(path: Path) -> tuple[bool, str]:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return True, "missing"
    except OSError:
        return False, "cache_file_stat_failed"

    if _is_reparse_or_symlink(st):
        return False, "cache_file_symlink_or_reparse"
    if not stat.S_ISREG(st.st_mode):
        return False, "cache_file_not_regular"
    if not _is_owner_private_posix(st):
        return False, "cache_file_not_owner_private"
    if st.st_nlink != 1:
        return False, "cache_file_hardlinked"
    return True, "ok"


def _sidecar_paths(db_path: Path) -> tuple[Path, Path, Path]:
    base = os.fspath(db_path)
    return db_path, Path(base + "-wal"), Path(base + "-shm")


def _validate_cache_paths(cache_dir: Path, db_path: Path) -> tuple[bool, str]:
    ok, reason = _validate_private_local_dir(cache_dir)
    if not ok:
        return False, reason
    for candidate in _sidecar_paths(db_path):
        ok, reason = _validate_existing_cache_file(candidate)
        if not ok:
            return False, reason
    return True, "ok"


def _sqlite_uri(db_path: Path, *, read_only: bool) -> str:
    abs_posix = Path(os.path.abspath(os.fspath(db_path))).as_posix()
    if not abs_posix.startswith("/"):
        abs_posix = "/" + abs_posix
    encoded = quote(abs_posix, safe="/:")
    mode = "ro" if read_only else "rwc"
    return f"file:{encoded}?mode={mode}"



def _verify_writable_db_target(db_path: Path) -> bool:
    """Verify existing nonempty DB carries our SQLite application marker."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(os.fspath(db_path), flags)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            return False
        if st.st_size == 0:
            return True
        header = os.read(fd, 100)
    except OSError:
        return False
    finally:
        os.close(fd)

    if len(header) < 100 or header[:16] != _SQLITE_HEADER_MAGIC:
        return False
    app_id = int.from_bytes(header[68:72], "big")
    if app_id == APPLICATION_ID:
        return True
    if app_id == 0 and os.path.exists(os.fspath(db_path) + "-wal"):
        uri = _sqlite_uri(db_path, read_only=True)
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(
                uri,
                uri=True,
                timeout=_BUSY_TIMEOUT_READ_MS / 1000.0,
                isolation_level=None,
            )
            _configure_connection_common(
                conn,
                busy_timeout_ms=_BUSY_TIMEOUT_READ_MS,
                read_only=True,
            )
            row = conn.execute("PRAGMA application_id").fetchone()
            return row is not None and int(row[0]) == APPLICATION_ID
        except sqlite3.Error:
            return False
        finally:
            if conn is not None:
                conn.close()
    return False

def _ensure_private_file_posix(path: Path) -> bool:
    if os.name != "posix":
        return True
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.fspath(path), flags, 0o600)
    except OSError:
        return False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False
        if not _is_owner_private_posix(st):
            os.fchmod(fd, 0o600)
            st = os.fstat(fd)
            if not _is_owner_private_posix(st):
                return False
        if st.st_nlink != 1:
            return False
    except OSError:
        return False
    finally:
        os.close(fd)
    return True


def _validate_json_value(root: Any, *, max_depth: int) -> None:
    stack: list[tuple[Any, int]] = [(root, 0)]
    while stack:
        value, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON nesting exceeds max_json_depth={max_depth}")
        if value is None or isinstance(value, (bool, int, str)):
            continue
        if isinstance(value, float):
            if not math.isfinite(value):
                raise ValueError("non-finite float is not allowed in manifest row")
            continue
        if isinstance(value, Mapping):
            next_depth = depth + 1
            for k, v in value.items():
                if not isinstance(k, str):
                    raise TypeError("manifest row JSON object keys must be str")
                stack.append((v, next_depth))
            continue
        if isinstance(value, (list, tuple)):
            next_depth = depth + 1
            for item in value:
                stack.append((item, next_depth))
            continue
        raise TypeError(f"unsupported JSON value type: {type(value).__name__}")


def _extract_optional_indexed_text(
    row: Mapping[str, Any],
    candidates: tuple[str, ...],
    *,
    max_key_bytes: int,
) -> str:
    for field in candidates:
        raw = row.get(field)
        if isinstance(raw, str) and raw and "\x00" not in raw:
            if len(raw.encode("utf-8")) <= max_key_bytes:
                return raw
    return ""


def _extract_row_key(
    row: Mapping[str, Any],
    *,
    seq: int,
    max_key_bytes: int,
) -> str:
    for field in _EXPLICIT_ROW_KEY_FIELDS:
        raw = row.get(field)
        if isinstance(raw, str) and raw:
            return _validate_bounded_text(
                raw,
                field_name=f"row[{field!r}]",
                max_bytes=max_key_bytes,
                allow_empty=False,
            )
    return f"row:{seq}"


def _prepare_rows(
    rows: Iterable[Mapping[str, Any]],
    *,
    limits: CacheLimits,
) -> list[tuple[int, str, str, str, str, str, str]]:
    prepared: list[tuple[int, str, str, str, str, str, str]] = []
    seen_keys: set[str] = set()
    total_json_bytes = 0

    for seq, row in enumerate(rows):
        if seq >= limits.max_rows:
            raise ValueError(f"row count exceeds max_rows={limits.max_rows}")
        if not isinstance(row, Mapping):
            raise TypeError(f"row {seq} must be a Mapping")
        _validate_json_value(row, max_depth=limits.max_json_depth)

        row_key = _extract_row_key(row, seq=seq, max_key_bytes=limits.max_key_bytes)
        if row_key in seen_keys:
            raise ValueError(f"duplicate row_key: {row_key!r}")
        seen_keys.add(row_key)

        payload_json = json.dumps(
            row,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        payload_bytes = len(payload_json.encode("utf-8"))
        if payload_bytes > limits.max_row_json_bytes:
            raise ValueError(
                f"row {seq} serialized JSON ({payload_bytes} bytes) exceeds "
                f"max_row_json_bytes={limits.max_row_json_bytes}"
            )
        total_json_bytes += payload_bytes
        if total_json_bytes > limits.max_total_json_bytes:
            raise ValueError(
                f"total serialized JSON ({total_json_bytes} bytes) exceeds "
                f"max_total_json_bytes={limits.max_total_json_bytes}"
            )

        kind = _extract_optional_indexed_text(
            row, _KIND_FIELDS, max_key_bytes=limits.max_key_bytes
        )
        package_name = _extract_optional_indexed_text(
            row, _PACKAGE_FIELDS, max_key_bytes=limits.max_key_bytes
        )
        sha256 = _extract_optional_indexed_text(
            row, _SHA256_FIELDS, max_key_bytes=limits.max_key_bytes
        )
        status = _extract_optional_indexed_text(
            row, _STATUS_FIELDS, max_key_bytes=limits.max_key_bytes
        )
        prepared.append((seq, row_key, kind, package_name, sha256, status, payload_json))

    return prepared


def _decode_row_json(
    payload_json: Any,
    *,
    limits: CacheLimits,
) -> tuple[dict[str, Any], int] | None:
    if not isinstance(payload_json, str):
        return None
    payload_bytes = len(payload_json.encode("utf-8"))
    if payload_bytes > limits.max_row_json_bytes:
        return None
    try:
        parsed = json.loads(payload_json)
    except (ValueError, TypeError):
        return None
    if not isinstance(parsed, dict):
        return None
    try:
        _validate_json_value(parsed, max_depth=limits.max_json_depth)
    except (ValueError, TypeError):
        return None
    return parsed, payload_bytes


def _configure_connection_common(
    conn: sqlite3.Connection,
    *,
    busy_timeout_ms: int,
    read_only: bool,
) -> None:
    conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
    conn.execute("PRAGMA trusted_schema = OFF")
    conn.execute("PRAGMA cell_size_check = ON")
    conn.execute("PRAGMA temp_store = MEMORY")
    if read_only:
        conn.execute("PRAGMA query_only = ON")
    else:
        conn.execute("PRAGMA foreign_keys = ON")


def _ensure_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS cache_meta (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            format_name TEXT NOT NULL,
            schema_version INTEGER NOT NULL,
            revision_id TEXT NOT NULL,
            source_fingerprint TEXT NOT NULL,
            manifest_version TEXT NOT NULL,
            row_count INTEGER NOT NULL CHECK (row_count >= 0),
            sqlite_version TEXT NOT NULL
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS manifest_rows (
            seq INTEGER PRIMARY KEY,
            row_key TEXT NOT NULL UNIQUE,
            kind TEXT NOT NULL DEFAULT '',
            package_name TEXT NOT NULL DEFAULT '',
            sha256 TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT '',
            payload_json TEXT NOT NULL
        ) STRICT
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_manifest_rows_package
        ON manifest_rows(package_name)
        WHERE package_name != ''
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_manifest_rows_sha256
        ON manifest_rows(sha256)
        WHERE sha256 != ''
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_manifest_rows_kind
        ON manifest_rows(kind)
        WHERE kind != ''
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_manifest_rows_status
        ON manifest_rows(status)
        WHERE status != ''
        """
    )


def _read_verified_metadata(
    conn: sqlite3.Connection,
    *,
    expected_revision: CorpusRevision,
    limits: CacheLimits,
) -> CacheMetadata | None:
    user_version_row = conn.execute("PRAGMA user_version").fetchone()
    app_id_row = conn.execute("PRAGMA application_id").fetchone()
    if user_version_row is None or int(user_version_row[0]) != SCHEMA_VERSION:
        return None
    if app_id_row is None or int(app_id_row[0]) != APPLICATION_ID:
        return None

    meta_rows = conn.execute(
        """
        SELECT
            format_name,
            schema_version,
            revision_id,
            source_fingerprint,
            manifest_version,
            row_count,
            sqlite_version
        FROM cache_meta
        WHERE id = ?
        """,
        (1,),
    ).fetchall()
    if len(meta_rows) != 1:
        return None

    (
        format_name,
        schema_version,
        revision_id,
        source_fingerprint,
        manifest_version,
        row_count,
        sqlite_version,
    ) = meta_rows[0]

    if format_name != FORMAT_NAME:
        return None
    if int(schema_version) != SCHEMA_VERSION:
        return None
    if not isinstance(row_count, int) or row_count < 0 or row_count > limits.max_rows:
        return None
    if (
        revision_id != expected_revision.revision_id
        or source_fingerprint != expected_revision.source_fingerprint
        or manifest_version != expected_revision.manifest_version
    ):
        return None

    actual_count_row = conn.execute("SELECT COUNT(*) FROM manifest_rows").fetchone()
    if actual_count_row is None or int(actual_count_row[0]) != row_count:
        return None

    return CacheMetadata(
        format_name=format_name,
        schema_version=int(schema_version),
        revision=CorpusRevision(
            revision_id=revision_id,
            source_fingerprint=source_fingerprint,
            manifest_version=manifest_version,
        ),
        row_count=row_count,
        sqlite_version=str(sqlite_version),
    )


def check_backend_availability(
    cache_dir: str | os.PathLike[str],
    *,
    db_filename: str = DEFAULT_DB_FILENAME,
) -> BackendAvailability:
    """Check SQLite version gate and filesystem safety without writing files."""
    version_str = sqlite3.sqlite_version
    if not is_supported_sqlite_version():
        return BackendAvailability(
            available=False,
            reason="unsupported_sqlite_version",
            sqlite_version=version_str,
        )

    try:
        clean_name = _validate_db_filename(db_filename)
    except ValueError:
        return BackendAvailability(
            available=False,
            reason="invalid_db_filename",
            sqlite_version=version_str,
        )

    cache_path = Path(os.fspath(cache_dir))
    db_path = cache_path / clean_name
    ok, reason = _validate_cache_paths(cache_path, db_path)
    return BackendAvailability(
        available=ok,
        reason=reason,
        sqlite_version=version_str,
    )


class CorpusSqliteIndex:
    """Isolated SQLite WAL derived index over caller-supplied manifest rows."""

    def __init__(
        self,
        cache_dir: str | os.PathLike[str],
        *,
        db_filename: str = DEFAULT_DB_FILENAME,
        limits: CacheLimits | None = None,
    ) -> None:
        self._cache_dir = Path(os.fspath(cache_dir))
        self._db_filename = _validate_db_filename(db_filename)
        self._db_path = self._cache_dir / self._db_filename
        self._limits = CacheLimits() if limits is None else limits

    @property
    def cache_dir(self) -> Path:
        return self._cache_dir

    @property
    def db_path(self) -> Path:
        return self._db_path

    @property
    def limits(self) -> CacheLimits:
        return self._limits

    def availability(self) -> BackendAvailability:
        return check_backend_availability(
            self._cache_dir,
            db_filename=self._db_filename,
        )

    def is_available(self) -> bool:
        return self.availability().available

    def _open_read_connection(self) -> sqlite3.Connection | None:
        if not self.is_available():
            return None
        if not os.path.exists(self._db_path):
            return None
        uri = _sqlite_uri(self._db_path, read_only=True)
        try:
            conn = sqlite3.connect(
                uri,
                uri=True,
                timeout=_BUSY_TIMEOUT_READ_MS / 1000.0,
                isolation_level=None,
            )
        except sqlite3.Error:
            return None
        try:
            _configure_connection_common(
                conn,
                busy_timeout_ms=_BUSY_TIMEOUT_READ_MS,
                read_only=True,
            )
        except sqlite3.Error:
            conn.close()
            return None
        return conn

    def _open_write_connection(self) -> sqlite3.Connection | None:
        if not self.is_available():
            return None
        if not _verify_writable_db_target(self._db_path):
            return None
        if not _ensure_private_file_posix(self._db_path):
            return None
        ok, _ = _validate_cache_paths(self._cache_dir, self._db_path)
        if not ok:
            return None

        uri = _sqlite_uri(self._db_path, read_only=False)
        try:
            conn = sqlite3.connect(
                uri,
                uri=True,
                timeout=_BUSY_TIMEOUT_WRITE_MS / 1000.0,
                isolation_level=None,
            )
        except sqlite3.Error:
            return None

        try:
            _configure_connection_common(
                conn,
                busy_timeout_ms=_BUSY_TIMEOUT_WRITE_MS,
                read_only=False,
            )
            mode_row = conn.execute("PRAGMA journal_mode = WAL").fetchone()
            if mode_row is None or str(mode_row[0]).lower() != "wal":
                conn.close()
                return None
            conn.execute("PRAGMA synchronous = NORMAL")
        except sqlite3.Error:
            conn.close()
            return None
        return conn

    def replace_rows(
        self,
        rows: Iterable[Mapping[str, Any]],
        *,
        revision: str | CorpusRevision,
    ) -> CacheMetadata | None:
        """Atomically replace all cached manifest rows for ``revision``.

        Returns ``CacheMetadata`` on success, or ``None`` if the backend is
        unavailable (unsupported SQLite version, unsafe path, or SQLite error).
        Caller-provided invalid input raises ``TypeError`` / ``ValueError``.
        """
        norm_rev = _normalize_revision(
            revision,
            max_key_bytes=self._limits.max_key_bytes,
        )
        prepared = _prepare_rows(rows, limits=self._limits)

        conn = self._open_write_connection()
        if conn is None:
            return None

        in_tx = False
        try:
            conn.execute("BEGIN IMMEDIATE")
            in_tx = True
            _ensure_schema(conn)
            conn.execute("DELETE FROM manifest_rows")
            conn.execute("DELETE FROM cache_meta")
            if prepared:
                conn.executemany(
                    """
                    INSERT INTO manifest_rows (
                        seq,
                        row_key,
                        kind,
                        package_name,
                        sha256,
                        status,
                        payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    prepared,
                )
            sqlite_ver = sqlite3.sqlite_version
            conn.execute(
                """
                INSERT INTO cache_meta (
                    id,
                    format_name,
                    schema_version,
                    revision_id,
                    source_fingerprint,
                    manifest_version,
                    row_count,
                    sqlite_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    1,
                    FORMAT_NAME,
                    SCHEMA_VERSION,
                    norm_rev.revision_id,
                    norm_rev.source_fingerprint,
                    norm_rev.manifest_version,
                    len(prepared),
                    sqlite_ver,
                ),
            )
            conn.execute(f"PRAGMA user_version = {int(SCHEMA_VERSION)}")
            conn.execute(f"PRAGMA application_id = {int(APPLICATION_ID)}")
            conn.execute("COMMIT")
            in_tx = False
        except sqlite3.Error:
            if in_tx:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    _LOGGER.debug("sqlite_rollback_failed")
            return None
        finally:
            conn.close()

        ok, reason = _validate_cache_paths(self._cache_dir, self._db_path)
        if not ok:
            _LOGGER.debug("sqlite_post_write_cache_paths_unsafe: %s", reason)
            return None
        return CacheMetadata(
            format_name=FORMAT_NAME,
            schema_version=SCHEMA_VERSION,
            revision=norm_rev,
            row_count=len(prepared),
            sqlite_version=sqlite3.sqlite_version,
        )

    def read_metadata(
        self,
        *,
        expected_revision: str | CorpusRevision,
    ) -> CacheMetadata | None:
        """Read cache metadata only if schema, version, and revision match."""
        norm_rev = _normalize_revision(
            expected_revision,
            max_key_bytes=self._limits.max_key_bytes,
        )
        conn = self._open_read_connection()
        if conn is None:
            return None
        try:
            conn.execute("BEGIN DEFERRED")
            meta = _read_verified_metadata(
                conn,
                expected_revision=norm_rev,
                limits=self._limits,
            )
            conn.execute("ROLLBACK")
            return meta
        except sqlite3.Error:
            return None
        finally:
            conn.close()

    def read_row_by_key(
        self,
        row_key: str,
        *,
        expected_revision: str | CorpusRevision,
    ) -> dict[str, Any] | None:
        """Read a single cached row by ``row_key`` if revision and schema match."""
        norm_rev = _normalize_revision(
            expected_revision,
            max_key_bytes=self._limits.max_key_bytes,
        )
        clean_key = _validate_bounded_text(
            row_key,
            field_name="row_key",
            max_bytes=self._limits.max_key_bytes,
            allow_empty=False,
        )
        conn = self._open_read_connection()
        if conn is None:
            return None
        try:
            conn.execute("BEGIN DEFERRED")
            meta = _read_verified_metadata(
                conn,
                expected_revision=norm_rev,
                limits=self._limits,
            )
            if meta is None:
                conn.execute("ROLLBACK")
                return None
            row = conn.execute(
                "SELECT payload_json FROM manifest_rows WHERE row_key = ?",
                (clean_key,),
            ).fetchone()
            conn.execute("ROLLBACK")
            if row is None:
                return None
            decoded = _decode_row_json(row[0], limits=self._limits)
            return None if decoded is None else decoded[0]
        except sqlite3.Error:
            return None
        finally:
            conn.close()

    def read_rows(
        self,
        *,
        expected_revision: str | CorpusRevision,
        kind: str | None = None,
        package_name: str | None = None,
        sha256: str | None = None,
        status: str | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[dict[str, Any]] | None:
        """Read matching cached rows in manifest order if schema/revision match."""
        norm_rev = _normalize_revision(
            expected_revision,
            max_key_bytes=self._limits.max_key_bytes,
        )
        if offset < 0:
            raise ValueError("offset must be >= 0")
        if limit is not None:
            if limit < 0 or limit > self._limits.max_query_limit:
                raise ValueError(
                    f"limit must be between 0 and {self._limits.max_query_limit}"
                )

        clauses: list[str] = []
        params: list[Any] = []
        for col, raw_val in (
            ("kind", kind),
            ("package_name", package_name),
            ("sha256", sha256),
            ("status", status),
        ):
            if raw_val is not None:
                clean_val = _validate_bounded_text(
                    raw_val,
                    field_name=col,
                    max_bytes=self._limits.max_key_bytes,
                    allow_empty=True,
                )
                clauses.append(f"{col} = ?")
                params.append(clean_val)

        sql = "SELECT payload_json FROM manifest_rows"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY seq ASC"
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            params.extend((limit, offset))
        elif offset > 0:
            sql += " LIMIT -1 OFFSET ?"
            params.append(offset)

        conn = self._open_read_connection()
        if conn is None:
            return None
        try:
            conn.execute("BEGIN DEFERRED")
            meta = _read_verified_metadata(
                conn,
                expected_revision=norm_rev,
                limits=self._limits,
            )
            if meta is None:
                conn.execute("ROLLBACK")
                return None

            cursor = conn.execute(sql, params)
            result: list[dict[str, Any]] = []
            total_bytes = 0
            for (payload_json,) in cursor:
                if len(result) >= self._limits.max_rows:
                    conn.execute("ROLLBACK")
                    return None
                decoded = _decode_row_json(payload_json, limits=self._limits)
                if decoded is None:
                    conn.execute("ROLLBACK")
                    return None
                row_dict, row_bytes = decoded
                total_bytes += row_bytes
                if total_bytes > self._limits.max_total_json_bytes:
                    conn.execute("ROLLBACK")
                    return None
                result.append(row_dict)
            conn.execute("ROLLBACK")
            return result
        except sqlite3.Error:
            return None
        finally:
            conn.close()

    def read_snapshot(
        self,
        *,
        expected_revision: str | CorpusRevision,
    ) -> CacheSnapshot | None:
        """Read full cached metadata and ordered rows if schema/revision match."""
        norm_rev = _normalize_revision(
            expected_revision,
            max_key_bytes=self._limits.max_key_bytes,
        )
        conn = self._open_read_connection()
        if conn is None:
            return None
        try:
            conn.execute("BEGIN DEFERRED")
            meta = _read_verified_metadata(
                conn,
                expected_revision=norm_rev,
                limits=self._limits,
            )
            if meta is None:
                conn.execute("ROLLBACK")
                return None

            cursor = conn.execute(
                "SELECT payload_json FROM manifest_rows ORDER BY seq ASC"
            )
            rows: list[dict[str, Any]] = []
            total_bytes = 0
            for (payload_json,) in cursor:
                if len(rows) >= self._limits.max_rows:
                    conn.execute("ROLLBACK")
                    return None
                decoded = _decode_row_json(payload_json, limits=self._limits)
                if decoded is None:
                    conn.execute("ROLLBACK")
                    return None
                row_dict, row_bytes = decoded
                total_bytes += row_bytes
                if total_bytes > self._limits.max_total_json_bytes:
                    conn.execute("ROLLBACK")
                    return None
                rows.append(row_dict)
            conn.execute("ROLLBACK")
            if len(rows) != meta.row_count:
                return None
            return CacheSnapshot(metadata=meta, rows=tuple(rows))
        except sqlite3.Error:
            return None
        finally:
            conn.close()

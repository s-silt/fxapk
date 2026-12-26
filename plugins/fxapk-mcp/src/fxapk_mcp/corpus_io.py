"""Bounded, read-only corpus manifest, derived-index, and report access.

Invariants:
- The corpus root is supplied once at server startup by the server owner; it is
  never accepted from a tool call.
- Every ancestor of the corpus root and every traversed path component beneath
  it must be a real directory/regular file: symlinks, reparse points, junctions,
  hardlinks, UNC paths, and remote drives are refused.
- All reads stay inside the resolved root; zero writes, zero WAL/SHM/journal
  creation, zero locks, zero database creation/invalidation/rebuild/refresh,
  and zero bytecode output under the corpus.
- A pre-existing, fully checkpointed derived SQLite index may be reused only
  via ``mode=ro&immutable=1`` after the current manifest+catalog generation has
  been independently validated from bounded authoritative JSONL+catalog, proven
  exact on initial comparison, and authenticated row-by-row on subsequent reads
  with current bounded content digests and no ``-wal``/``-shm``/``-journal``
  sidecar; any missing proof, mismatch, staleness, unsafe database, or
  unsupported SQLite transparently falls back to authoritative JSONL.
- Manifest/catalog content digests are cached by ``(st_dev, st_ino, st_size,
  st_mtime_ns)``. A cached digest is reused only while the kernel-maintained
  change time of the file is also unchanged, and is recorded only after the
  file has been left untouched for the settle window; every other state is
  rehashed, so a same-size rewrite with a restored mtime is still detected.
- Catalog authority is enforced on corpus queries: corrupt or incomplete
  catalogs fail closed; missing both manifest and catalog is a valid cold empty
  corpus.
"""

from __future__ import annotations

from collections import OrderedDict
import ctypes
import hashlib
import hmac
import json
import logging
import math
import os
import re
import secrets
import stat
import struct
import sys
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

from fxapk.core import corpus_catalog

MAX_MANIFEST_BYTES = 64 * 1024 * 1024
MAX_CATALOG_BYTES = 16 * 1024 * 1024
MAX_REPORT_BYTES = 64 * 1024 * 1024
MAX_LINE_BYTES = 256 * 1024
MAX_ROWS = 100_000

MANIFEST_NAME = "manifest.jsonl"
CATALOG_NAME = corpus_catalog.CATALOG_NAME
REPORTS_DIR = "reports"

_DERIVED_INDEX_DIR = ".derived_index"
_DERIVED_INDEX_DB = "corpus_index.sqlite3"
_VERIFIED_AUTHORITY_CACHE_MAX = 8
_FILE_HASH_CACHE_MAX = 16
_FILE_HASH_SETTLE_NS = 2_000_000_000
_FILETIME_UNIX_EPOCH_TICKS = 116_444_736_000_000_000
_MAX_CANONICAL_JSON_DEPTH = 16
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_DRIVE_LOCAL_TYPES = frozenset({2, 3, 6})  # REMOVABLE, FIXED, RAMDISK
_READ_CHUNK_BYTES = 64 * 1024
_SHA256_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
_AUTHORITY_MAC_KEY: bytes = secrets.token_bytes(32)
_LOGGER = logging.getLogger(__name__)

_FileStatSignature = tuple[int, int, int, int]


@dataclass(frozen=True, slots=True)
class _CorpusRevisionSnapshot:
    """Opaque read-only stat + bounded content-digest signature for manifest and catalog."""

    root_id: tuple[int, int]
    manifest: _FileStatSignature | None
    catalog: _FileStatSignature | None
    manifest_sha256: str | None = None
    catalog_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class _AuthorityCacheKey:
    """Bounded generation identity keyed by current verified content digests."""

    root_key: str
    root_id: tuple[int, int]
    manifest_sha256: str
    catalog_sha256: str | None
    relation_version: str


@dataclass(frozen=True, slots=True)
class _VerifiedAuthorityProof:
    """Immutable in-memory authentication proof derived strictly from JSONL+catalog."""

    manifest_row_count: int
    active_row_count: int
    sequence_mac: bytes


_VERIFIED_AUTHORITY_CACHE: OrderedDict[
    _AuthorityCacheKey, _VerifiedAuthorityProof
] = OrderedDict()


def _clear_verified_authority_cache() -> None:
    _VERIFIED_AUTHORITY_CACHE.clear()


def _get_verified_authority_proof(
    key: _AuthorityCacheKey,
) -> _VerifiedAuthorityProof | None:
    proof = _VERIFIED_AUTHORITY_CACHE.get(key)
    if proof is not None:
        _VERIFIED_AUTHORITY_CACHE.move_to_end(key)
    return proof


def _put_verified_authority_proof(
    key: _AuthorityCacheKey,
    proof: _VerifiedAuthorityProof,
) -> None:
    _VERIFIED_AUTHORITY_CACHE[key] = proof
    _VERIFIED_AUTHORITY_CACHE.move_to_end(key)
    while len(_VERIFIED_AUTHORITY_CACHE) > _VERIFIED_AUTHORITY_CACHE_MAX:
        _VERIFIED_AUTHORITY_CACHE.popitem(last=False)


def _evict_verified_authority_proof(key: _AuthorityCacheKey) -> None:
    _VERIFIED_AUTHORITY_CACHE.pop(key, None)


class _FileBasicInfo(ctypes.Structure):
    _fields_ = [
        ("CreationTime", ctypes.c_longlong),
        ("LastAccessTime", ctypes.c_longlong),
        ("LastWriteTime", ctypes.c_longlong),
        ("ChangeTime", ctypes.c_longlong),
        ("FileAttributes", ctypes.c_ulong),
    ]


_FileHashCacheKey = tuple[_FileStatSignature, int, int | None]
_FILE_HASH_CACHE: OrderedDict[_FileHashCacheKey, tuple[int, str]] = OrderedDict()
_FILE_HASH_CACHE_LOCK = threading.Lock()


def _clear_file_hash_cache() -> None:
    with _FILE_HASH_CACHE_LOCK:
        _FILE_HASH_CACHE.clear()


def _get_cached_file_hash(key: _FileHashCacheKey, change_ns: int) -> str | None:
    with _FILE_HASH_CACHE_LOCK:
        entry = _FILE_HASH_CACHE.get(key)
        if entry is None:
            return None
        if entry[0] != change_ns:
            del _FILE_HASH_CACHE[key]
            return None
        _FILE_HASH_CACHE.move_to_end(key)
        return entry[1]


def _put_cached_file_hash(key: _FileHashCacheKey, change_ns: int, digest: str) -> None:
    with _FILE_HASH_CACHE_LOCK:
        _FILE_HASH_CACHE[key] = (change_ns, digest)
        _FILE_HASH_CACHE.move_to_end(key)
        while len(_FILE_HASH_CACHE) > _FILE_HASH_CACHE_MAX:
            _FILE_HASH_CACHE.popitem(last=False)


def _file_change_time_ns(fileno: int, fst: os.stat_result) -> int | None:
    """Kernel-maintained change time of an open file (Unix ns), or ``None`` when unavailable.

    Unlike ``st_mtime``, the POSIX ``st_ctime`` and the NTFS change time move on
    every content write and every timestamp update and cannot be put back with
    ``os.utime``. Windows ``st_ctime`` is the creation time, so the change time is
    read from the open handle.
    """
    if sys.platform != "win32":
        return int(fst.st_ctime_ns)
    try:
        import msvcrt

        info = _FileBasicInfo()
        ok = ctypes.windll.kernel32.GetFileInformationByHandleEx(
            ctypes.c_void_p(msvcrt.get_osfhandle(fileno)),
            ctypes.c_int(0),
            ctypes.byref(info),
            ctypes.c_ulong(ctypes.sizeof(info)),
        )
    except (AttributeError, ImportError, OSError, ValueError):
        return None
    if not ok or info.ChangeTime <= 0:
        return None
    return (int(info.ChangeTime) - _FILETIME_UNIX_EPOCH_TICKS) * 100


class CorpusRootError(ValueError):
    """Startup-time refusal of an unauthorized or unsafe corpus root."""


class CorpusReadError(RuntimeError):
    """Safe, generic failure when reading corpus files; never leaks raw paths or input."""


def _is_unc(raw: str) -> bool:
    return raw.startswith("\\\\") or raw.startswith("//")


def _is_reparse_stat(st: os.stat_result) -> bool:
    if sys.platform != "win32":
        return False
    attrs = getattr(st, "st_file_attributes", None)
    if attrs is None:
        return True
    return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)


def _check_local_drive(path: Path) -> None:
    if sys.platform != "win32":
        return
    drive = path.drive
    if not drive or len(drive) != 2 or drive[1] != ":" or not drive[0].isalpha():
        raise CorpusRootError("corpus root must use an explicit local drive")
    try:
        drive_type = ctypes.windll.kernel32.GetDriveTypeW(f"{drive}\\")  # type: ignore[attr-defined]
    except (AttributeError, OSError) as exc:
        raise CorpusRootError("unable to verify local corpus drive") from exc
    if drive_type not in _DRIVE_LOCAL_TYPES:
        raise CorpusRootError("remote or non-local corpus root refused")


def _lstat_strict(path: Path, error_cls: type[Exception], msg: str) -> os.stat_result:
    try:
        return os.lstat(path)
    except OSError as exc:
        raise error_cls(msg) from exc


def _assert_not_linklike_stat(st: os.stat_result, error_cls: type[Exception], msg: str) -> None:
    if stat.S_ISLNK(st.st_mode) or _is_reparse_stat(st):
        raise error_cls(msg)


def _assert_posix_root_permissions(
    st: os.stat_result, error_cls: type[Exception]
) -> None:
    if os.name != "posix":
        return
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise error_cls("corpus root must be owned by the launching user")
    if stat.S_IMODE(st.st_mode) & (stat.S_IWGRP | stat.S_IWOTH):
        raise error_cls("corpus root must not be writable by group or others")

def _reject_json_constant(token: str) -> None:
    raise ValueError(f"invalid JSON constant: {token}")


def resolve_corpus_root(raw: str) -> Path:
    """Validate a user-owned local corpus root directory; refuse anything ambiguous."""
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
        raise CorpusRootError("corpus root must be a non-empty path")
    if _is_unc(raw):
        raise CorpusRootError("UNC corpus roots are refused")
    candidate = Path(raw)
    if not candidate.is_absolute() or ".." in candidate.parts:
        raise CorpusRootError("corpus root must be an explicit absolute path")
    _check_local_drive(candidate)

    # Walk every ancestor from filesystem root to candidate BEFORE resolving.
    ancestors = list(reversed([candidate, *candidate.parents]))
    candidate_st: os.stat_result | None = None
    for ancestor in ancestors:
        st = _lstat_strict(ancestor, CorpusRootError, "corpus root path is inaccessible")
        _assert_not_linklike_stat(st, CorpusRootError, "refusing symlink/reparse point in corpus root")
        if not stat.S_ISDIR(st.st_mode):
            raise CorpusRootError("corpus root is not a directory")
        candidate_st = st

    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise CorpusRootError("corpus root does not resolve to an existing directory") from exc
    if _is_unc(str(resolved)):
        raise CorpusRootError("UNC corpus roots are refused")
    _check_local_drive(resolved)

    resolved_st = _lstat_strict(resolved, CorpusRootError, "corpus root is inaccessible")
    _assert_not_linklike_stat(resolved_st, CorpusRootError, "refusing symlink/reparse point in corpus root")
    if not stat.S_ISDIR(resolved_st.st_mode):
        raise CorpusRootError("corpus root is not a directory")
    if candidate_st is None or (resolved_st.st_dev, resolved_st.st_ino) != (
        candidate_st.st_dev,
        candidate_st.st_ino,
    ):
        raise CorpusRootError("corpus root identity mismatch")
    _assert_posix_root_permissions(resolved_st, CorpusRootError)
    return resolved


def _within_root(root: Path, target: Path) -> bool:
    try:
        rel = target.relative_to(root)
    except ValueError:
        return False
    return bool(rel.parts)


def _validate_rel_parts(rel_parts: tuple[str, ...]) -> None:
    if not rel_parts:
        raise CorpusReadError("invalid corpus relative path")
    for part in rel_parts:
        if (
            not isinstance(part, str)
            or not part
            or part in {".", ".."}
            or "/" in part
            or "\\" in part
            or "\x00" in part
            or ":" in part
        ):
            raise CorpusReadError("invalid corpus relative path")


def _validate_root_dir(root: Path) -> os.stat_result:
    if not isinstance(root, Path) or _is_unc(str(root)):
        raise CorpusReadError("invalid corpus root")
    root_st = _lstat_strict(root, CorpusReadError, "corpus root inaccessible")
    _assert_not_linklike_stat(root_st, CorpusReadError, "corpus root link refused")
    if not stat.S_ISDIR(root_st.st_mode):
        raise CorpusReadError("corpus root is not a directory")
    _assert_posix_root_permissions(root_st, CorpusReadError)
    return root_st


def _stat_fixed_file_signature(root: Path, filename: str) -> _FileStatSignature | None:
    target = root / filename
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise CorpusReadError("corpus file inaccessible") from exc
    _assert_not_linklike_stat(st, CorpusReadError, "corpus file link refused")
    if not stat.S_ISREG(st.st_mode):
        raise CorpusReadError("corpus file is not a regular file")
    if st.st_nlink != 1:
        raise CorpusReadError("hardlinked corpus file refused")
    return (int(st.st_dev), int(st.st_ino), int(st.st_size), int(st.st_mtime_ns))


def _same_json_value(left: object, right: object, *, depth: int = 0) -> bool:
    """Type-strict bounded structural equality for JSON values."""
    if depth > _MAX_CANONICAL_JSON_DEPTH:
        return False
    if type(left) is not type(right):
        return False
    if left is None or type(left) is bool or type(left) is int or type(left) is str:
        return left == right
    if type(left) is float:
        assert isinstance(left, float) and isinstance(right, float)
        if not (math.isfinite(left) and math.isfinite(right)):
            return False
        return struct.pack(">d", left) == struct.pack(">d", right)
    if type(left) is list:
        assert isinstance(left, list) and isinstance(right, list)
        return len(left) == len(right) and all(
            _same_json_value(a, b, depth=depth + 1) for a, b in zip(left, right)
        )
    if type(left) is dict:
        assert isinstance(left, dict) and isinstance(right, dict)
        if left.keys() != right.keys():
            return False
        return all(
            type(k) is str and _same_json_value(left[k], right[k], depth=depth + 1)
            for k in left
        )
    return False


def _feed_canonical_json(
    mac: hmac.HMAC,
    value: object,
    *,
    depth: int = 0,
) -> None:
    if depth > _MAX_CANONICAL_JSON_DEPTH:
        raise ValueError("JSON depth exceeds authority proof bound")
    if value is None:
        mac.update(b"N")
        return
    if type(value) is bool:
        mac.update(b"T" if value else b"F")
        return
    if type(value) is int:
        raw_int = str(value).encode("ascii")
        mac.update(b"I" + len(raw_int).to_bytes(8, "big") + raw_int)
        return
    if type(value) is float:
        assert isinstance(value, float)
        if not math.isfinite(value):
            raise ValueError("non-finite float in manifest entry")
        mac.update(b"D" + struct.pack(">d", value))
        return
    if type(value) is str:
        raw_str = value.encode("utf-8")
        mac.update(b"S" + len(raw_str).to_bytes(8, "big") + raw_str)
        return
    if type(value) is list:
        assert isinstance(value, list)
        mac.update(b"L" + len(value).to_bytes(8, "big"))
        for item in value:
            _feed_canonical_json(mac, item, depth=depth + 1)
        return
    if type(value) is dict:
        assert isinstance(value, dict)
        mac.update(b"M" + len(value).to_bytes(8, "big"))
        encoded_items: list[tuple[bytes, object]] = []
        for k, v in value.items():
            if type(k) is not str:
                raise TypeError("non-str JSON object key")
            encoded_items.append((k.encode("utf-8"), v))
        encoded_items.sort(key=lambda item: item[0])
        for k_bytes, v in encoded_items:
            mac.update(b"K" + len(k_bytes).to_bytes(8, "big") + k_bytes)
            _feed_canonical_json(mac, v, depth=depth + 1)
        return
    raise TypeError(f"unsupported JSON value type: {type(value).__name__}")


def _compute_entries_mac(entries: list[dict]) -> bytes | None:
    try:
        seq_mac = hmac.new(_AUTHORITY_MAC_KEY, digestmod=hashlib.sha256)
        seq_mac.update(b"SEQ:" + len(entries).to_bytes(8, "big"))
        for row in entries:
            if type(row) is not dict:
                return None
            row_mac = hmac.new(_AUTHORITY_MAC_KEY, digestmod=hashlib.sha256)
            _feed_canonical_json(row_mac, row, depth=0)
            seq_mac.update(row_mac.digest())
        return seq_mac.digest()
    except (TypeError, ValueError, UnicodeEncodeError):
        return None


def _capture_corpus_snapshot(root: Path) -> _CorpusRevisionSnapshot:
    """Capture current root/file stat signatures AND bounded SHA-256 content digests."""
    root_st_before = _validate_root_dir(root)
    root_id = (int(root_st_before.st_dev), int(root_st_before.st_ino))
    man_stat_before = _stat_fixed_file_signature(root, MANIFEST_NAME)
    cat_stat_before = _stat_fixed_file_signature(root, CATALOG_NAME)

    if man_stat_before is None and cat_stat_before is None:
        root_st_after = _validate_root_dir(root)
        if (
            (int(root_st_after.st_dev), int(root_st_after.st_ino)) != root_id
            or _stat_fixed_file_signature(root, MANIFEST_NAME) is not None
            or _stat_fixed_file_signature(root, CATALOG_NAME) is not None
        ):
            raise CorpusReadError("corpus modified during read")
        return _CorpusRevisionSnapshot(
            root_id=root_id,
            manifest=None,
            catalog=None,
            manifest_sha256=None,
            catalog_sha256=None,
        )

    man_sha256 = _hash_bounded_regular_file(
        root,
        (MANIFEST_NAME,),
        max_bytes=MAX_MANIFEST_BYTES,
        max_line_bytes=MAX_LINE_BYTES,
        missing_ok=True,
    )
    cat_sha256 = _hash_bounded_regular_file(
        root,
        (CATALOG_NAME,),
        max_bytes=MAX_CATALOG_BYTES,
        max_line_bytes=MAX_LINE_BYTES,
        missing_ok=True,
    )
    root_st_after = _validate_root_dir(root)
    man_stat_after = _stat_fixed_file_signature(root, MANIFEST_NAME)
    cat_stat_after = _stat_fixed_file_signature(root, CATALOG_NAME)
    if (
        (int(root_st_after.st_dev), int(root_st_after.st_ino)) != root_id
        or (man_sha256 is None) != (man_stat_before is None)
        or (cat_sha256 is None) != (cat_stat_before is None)
        or man_stat_after != man_stat_before
        or cat_stat_after != cat_stat_before
    ):
        raise CorpusReadError("corpus modified during read")

    return _CorpusRevisionSnapshot(
        root_id=root_id,
        manifest=man_stat_before,
        catalog=cat_stat_before,
        manifest_sha256=man_sha256,
        catalog_sha256=cat_sha256,
    )


def _assert_corpus_snapshot_unchanged(root: Path, expected: _CorpusRevisionSnapshot) -> None:
    if _capture_corpus_snapshot(root) != expected:
        raise CorpusReadError("corpus modified during read")

def _read_bounded_regular_file(
    root: Path,
    rel_parts: tuple[str, ...],
    *,
    max_bytes: int,
    max_line_bytes: int | None = None,
    missing_ok: bool = False,
) -> bytes | None:
    """Read a bounded regular file strictly beneath ``root``.

    Enforces: no symlink/reparse on root or any component, regular file only,
    no hardlinks (``st_nlink == 1``), lstat/fstat identity before and after
    reading, strict byte/line caps, and fail-closed on concurrent modification.
    """
    _validate_root_dir(root)
    _validate_rel_parts(rel_parts)

    cur = root
    for part in rel_parts[:-1]:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            if missing_ok:
                return None
            raise CorpusReadError("corpus path missing") from None
        except OSError as exc:
            raise CorpusReadError("corpus path inaccessible") from exc
        _assert_not_linklike_stat(st, CorpusReadError, "corpus path link refused")
        if not stat.S_ISDIR(st.st_mode):
            raise CorpusReadError("corpus path component is not a directory")

    target = cur / rel_parts[-1]
    try:
        lst = os.lstat(target)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise CorpusReadError("corpus file missing") from None
    except OSError as exc:
        raise CorpusReadError("corpus file inaccessible") from exc

    _assert_not_linklike_stat(lst, CorpusReadError, "corpus file link refused")
    if not stat.S_ISREG(lst.st_mode):
        raise CorpusReadError("corpus file is not a regular file")
    if lst.st_nlink != 1:
        raise CorpusReadError("hardlinked corpus file refused")
    if lst.st_size > max_bytes:
        raise CorpusReadError("corpus file exceeds size budget")

    try:
        resolved = target.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise CorpusReadError("corpus file resolution failed") from exc
    if not _within_root(root, resolved):
        raise CorpusReadError("corpus file escapes root")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        raise CorpusReadError("corpus file open failed") from exc

    try:
        with os.fdopen(fd, "rb") as fh:
            fd = -1  # owned by fh now
            fst_before = os.fstat(fh.fileno())
            if not stat.S_ISREG(fst_before.st_mode) or fst_before.st_nlink != 1:
                raise CorpusReadError("corpus file identity invalid")
            if (fst_before.st_dev, fst_before.st_ino) != (lst.st_dev, lst.st_ino):
                raise CorpusReadError("corpus file identity mismatch")
            if fst_before.st_size > max_bytes:
                raise CorpusReadError("corpus file exceeds size budget")

            chunks: list[bytes] = []
            total = 0
            if max_line_bytes is not None:
                while True:
                    line = fh.readline(max_line_bytes + 1)
                    if not line:
                        break
                    if len(line) > max_line_bytes:
                        raise CorpusReadError("corpus line exceeds size budget")
                    total += len(line)
                    if total > max_bytes:
                        raise CorpusReadError("corpus file exceeds size budget")
                    chunks.append(line)
            else:
                while True:
                    chunk = fh.read(min(_READ_CHUNK_BYTES, max_bytes - total + 1))
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise CorpusReadError("corpus file exceeds size budget")
                    chunks.append(chunk)

            fst_after = os.fstat(fh.fileno())
            lst_after = _lstat_strict(target, CorpusReadError, "corpus file modified during read")
            _assert_not_linklike_stat(lst_after, CorpusReadError, "corpus file link refused")
            if (
                fst_after.st_nlink != 1
                or (fst_after.st_dev, fst_after.st_ino) != (fst_before.st_dev, fst_before.st_ino)
                or (lst_after.st_dev, lst_after.st_ino) != (fst_before.st_dev, fst_before.st_ino)
                or fst_after.st_size != fst_before.st_size
                or fst_after.st_size != total
                or lst_after.st_size != total
                or fst_after.st_mtime_ns != fst_before.st_mtime_ns
                or lst_after.st_mtime_ns != fst_before.st_mtime_ns
            ):
                raise CorpusReadError("corpus file modified during read")
            return b"".join(chunks)
    except CorpusReadError:
        raise
    except OSError as exc:
        raise CorpusReadError("corpus file read failed") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                _LOGGER.warning("failed to close corpus file descriptor")


def _parse_jsonl_rows(raw: bytes, *, label: str) -> list[dict]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CorpusReadError(f"malformed corpus {label}") from exc
    rows: list[dict] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if len(rows) >= MAX_ROWS:
            raise CorpusReadError(f"corpus {label} exceeds row budget")
        try:
            obj = json.loads(stripped, parse_constant=_reject_json_constant)
        except (ValueError, RecursionError) as exc:
            raise CorpusReadError(f"malformed corpus {label}") from exc
        if not isinstance(obj, dict):
            raise CorpusReadError(f"malformed corpus {label}")
        rows.append(obj)
    return rows


def _validate_manifest_rows(rows: list[dict]) -> None:
    seen_keys: set[tuple[str, ...]] = set()
    seen_report_paths: set[str] = set()
    for row in rows:
        for field in corpus_catalog.KEY_FIELDS[:3]:
            value = row.get(field)
            if not isinstance(value, str) or not value.strip():
                raise CorpusReadError("malformed corpus manifest")
        if "evidence_surface" in row and row.get("evidence_surface") not in {"static", "unpacked"}:
            raise CorpusReadError("malformed corpus manifest")
        key = corpus_catalog.key_of(row)
        if key in seen_keys:
            raise CorpusReadError("ambiguous corpus manifest")
        seen_keys.add(key)
        raw_report_path = row.get("report_path")
        if raw_report_path is not None:
            if not isinstance(raw_report_path, str) or not raw_report_path.strip():
                raise CorpusReadError("malformed corpus manifest")
            norm_rp = raw_report_path.strip()
            if norm_rp in seen_report_paths:
                raise CorpusReadError("ambiguous corpus manifest")
            seen_report_paths.add(norm_rp)


def _validate_catalog_rows(rows: list[dict]) -> None:
    seen_keys: set[tuple[str, ...]] = set()
    seen_sequences: set[int] = set()
    for row in rows:
        if corpus_catalog._validate_row(row) is not None:
            raise CorpusReadError("corrupt corpus catalog")
        key = corpus_catalog.key_of(row)
        if key in seen_keys:
            raise CorpusReadError("corrupt corpus catalog")
        seen_keys.add(key)
        seq = row.get(corpus_catalog.INGEST_SEQUENCE_FIELD)
        if isinstance(seq, int) and not isinstance(seq, bool):
            if seq in seen_sequences:
                raise CorpusReadError("corrupt corpus catalog")
            seen_sequences.add(seq)


def _lstat_quiet(path: Path) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except OSError:
        return None


def _hash_bounded_regular_file(
    root: Path,
    rel_parts: tuple[str, ...],
    *,
    max_bytes: int,
    max_line_bytes: int | None = None,
    missing_ok: bool = False,
) -> str | None:
    """Stream-hash a bounded regular file strictly beneath ``root`` (SHA-256 hex)."""
    _validate_root_dir(root)
    _validate_rel_parts(rel_parts)

    cur = root
    for part in rel_parts[:-1]:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            if missing_ok:
                return None
            raise CorpusReadError("corpus path missing") from None
        except OSError as exc:
            raise CorpusReadError("corpus path inaccessible") from exc
        _assert_not_linklike_stat(st, CorpusReadError, "corpus path link refused")
        if not stat.S_ISDIR(st.st_mode):
            raise CorpusReadError("corpus path component is not a directory")

    target = cur / rel_parts[-1]
    try:
        lst = os.lstat(target)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise CorpusReadError("corpus file missing") from None
    except OSError as exc:
        raise CorpusReadError("corpus file inaccessible") from exc

    _assert_not_linklike_stat(lst, CorpusReadError, "corpus file link refused")
    if not stat.S_ISREG(lst.st_mode):
        raise CorpusReadError("corpus file is not a regular file")
    if lst.st_nlink != 1:
        raise CorpusReadError("hardlinked corpus file refused")
    if lst.st_size > max_bytes:
        raise CorpusReadError("corpus file exceeds size budget")

    try:
        resolved = target.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise CorpusReadError("corpus file resolution failed") from exc
    if not _within_root(root, resolved):
        raise CorpusReadError("corpus file escapes root")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        raise CorpusReadError("corpus file open failed") from exc

    try:
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            fst_before = os.fstat(fh.fileno())
            if not stat.S_ISREG(fst_before.st_mode) or fst_before.st_nlink != 1:
                raise CorpusReadError("corpus file identity invalid")
            if (fst_before.st_dev, fst_before.st_ino) != (lst.st_dev, lst.st_ino):
                raise CorpusReadError("corpus file identity mismatch")
            if fst_before.st_size > max_bytes:
                raise CorpusReadError("corpus file exceeds size budget")

            # Digest cache keyed by (st_dev, st_ino, st_size, st_mtime_ns). A cached
            # digest is reused only while the kernel-maintained change time is also
            # unchanged, and is recorded only once the file has been left untouched
            # for ``_FILE_HASH_SETTLE_NS``, so a later write within the same clock
            # tick or a same-size rewrite with a restored mtime is always rehashed.
            cache_key: _FileHashCacheKey = (
                (
                    int(fst_before.st_dev),
                    int(fst_before.st_ino),
                    int(fst_before.st_size),
                    int(fst_before.st_mtime_ns),
                ),
                max_bytes,
                max_line_bytes,
            )
            change_before = (
                _file_change_time_ns(fh.fileno(), fst_before) if fst_before.st_ino else None
            )

            def _assert_unchanged(expected_size: int) -> os.stat_result:
                fst_after = os.fstat(fh.fileno())
                lst_after = _lstat_strict(target, CorpusReadError, "corpus file modified during read")
                _assert_not_linklike_stat(lst_after, CorpusReadError, "corpus file link refused")
                if (
                    fst_after.st_nlink != 1
                    or (fst_after.st_dev, fst_after.st_ino) != (fst_before.st_dev, fst_before.st_ino)
                    or (lst_after.st_dev, lst_after.st_ino) != (fst_before.st_dev, fst_before.st_ino)
                    or fst_after.st_size != fst_before.st_size
                    or fst_after.st_size != expected_size
                    or lst_after.st_size != expected_size
                    or fst_after.st_mtime_ns != fst_before.st_mtime_ns
                    or lst_after.st_mtime_ns != fst_before.st_mtime_ns
                ):
                    raise CorpusReadError("corpus file modified during read")
                return fst_after

            if change_before is not None:
                cached_digest = _get_cached_file_hash(cache_key, change_before)
                if cached_digest is not None:
                    fst_hit = _assert_unchanged(int(fst_before.st_size))
                    if _file_change_time_ns(fh.fileno(), fst_hit) != change_before:
                        raise CorpusReadError("corpus file modified during read")
                    return cached_digest
            started_ns = time.time_ns()

            digest = hashlib.sha256()
            total = 0
            if max_line_bytes is not None:
                while True:
                    line = fh.readline(max_line_bytes + 1)
                    if not line:
                        break
                    if len(line) > max_line_bytes:
                        raise CorpusReadError("corpus line exceeds size budget")
                    total += len(line)
                    if total > max_bytes:
                        raise CorpusReadError("corpus file exceeds size budget")
                    digest.update(line)
            else:
                while True:
                    chunk = fh.read(min(_READ_CHUNK_BYTES, max_bytes - total + 1))
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise CorpusReadError("corpus file exceeds size budget")
                    digest.update(chunk)

            fst_after = _assert_unchanged(total)
            hexdigest = digest.hexdigest()
            if (
                change_before is not None
                and started_ns - change_before >= _FILE_HASH_SETTLE_NS
                and _file_change_time_ns(fh.fileno(), fst_after) == change_before
            ):
                _put_cached_file_hash(cache_key, change_before, hexdigest)
            return hexdigest
    except CorpusReadError:
        raise
    except OSError as exc:
        raise CorpusReadError("corpus file read failed") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                _LOGGER.warning("failed to close corpus file descriptor")


def _sidecar_is_absent(path_str: str) -> bool:
    try:
        os.lstat(path_str)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return False


def _derived_index_candidate_present(root: Path) -> Path | None:
    """Return pre-existing ``.derived_index`` dir iff safe, local, and sidecar-free."""
    derived_dir = root / _DERIVED_INDEX_DIR
    dir_st = _lstat_quiet(derived_dir)
    if (
        dir_st is None
        or stat.S_ISLNK(dir_st.st_mode)
        or _is_reparse_stat(dir_st)
        or not stat.S_ISDIR(dir_st.st_mode)
    ):
        return None
    try:
        resolved_dir = derived_dir.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if not _within_root(root, resolved_dir):
        return None
    resolved_dir_st = _lstat_quiet(resolved_dir)
    if resolved_dir_st is None or (resolved_dir_st.st_dev, resolved_dir_st.st_ino) != (
        dir_st.st_dev,
        dir_st.st_ino,
    ):
        return None

    db_path = resolved_dir / _DERIVED_INDEX_DB
    db_st = _lstat_quiet(db_path)
    if (
        db_st is None
        or stat.S_ISLNK(db_st.st_mode)
        or _is_reparse_stat(db_st)
        or not stat.S_ISREG(db_st.st_mode)
        or db_st.st_nlink != 1
    ):
        return None
    try:
        resolved_db = db_path.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if not _within_root(root, resolved_db) or resolved_db.parent != resolved_dir:
        return None

    base = os.fspath(resolved_db)
    if not all(_sidecar_is_absent(base + suffix) for suffix in ("-wal", "-shm", "-journal")):
        return None
    return resolved_dir


def _authority_cache_key(
    root: Path,
    snapshot: _CorpusRevisionSnapshot,
    relation_version: str,
) -> _AuthorityCacheKey | None:
    if snapshot.manifest is None or snapshot.manifest_sha256 is None:
        return None
    if snapshot.root_id[1] == 0 or snapshot.manifest[1] == 0:
        return None
    if snapshot.catalog is not None and (
        snapshot.catalog[1] == 0 or snapshot.catalog_sha256 is None
    ):
        return None
    try:
        resolved_root = root.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    return _AuthorityCacheKey(
        root_key=os.path.normcase(os.fspath(resolved_root)),
        root_id=snapshot.root_id,
        manifest_sha256=snapshot.manifest_sha256,
        catalog_sha256=snapshot.catalog_sha256,
        relation_version=relation_version,
    )


def _resolve_sqlite_relation_backend() -> tuple[object, str] | None:
    try:
        from fxapk.core import corpus as fxapk_corpus
        from fxapk.core import corpus_sqlite
    except ImportError:
        return None
    if not corpus_sqlite.is_supported_sqlite_version():
        return None
    relation_version = getattr(fxapk_corpus, "RELATION_INDEX_VERSION", None)
    if not isinstance(relation_version, str) or not relation_version:
        return None
    if not hasattr(corpus_sqlite.CorpusSqliteIndex, "read_snapshot_immutable"):
        return None
    return corpus_sqlite, relation_version


def _read_candidate_derived_rows(
    root: Path,
    snapshot: _CorpusRevisionSnapshot,
    *,
    corpus_sqlite_mod: object,
    relation_version: str,
) -> tuple[int, list[dict]] | None:
    """Read candidate immutable SQLite rows without writes, or ``None``."""
    if snapshot.manifest is None or snapshot.manifest_sha256 is None:
        return None
    if snapshot.manifest[2] > MAX_MANIFEST_BYTES:
        return None
    if snapshot.catalog is not None and (
        snapshot.catalog[2] > MAX_CATALOG_BYTES or snapshot.catalog_sha256 is None
    ):
        return None

    derived_dir = _derived_index_candidate_present(root)
    if derived_dir is None:
        return None

    cat_rev_str = (
        "missing" if snapshot.catalog_sha256 is None else snapshot.catalog_sha256
    )
    man_rev_str = snapshot.manifest_sha256
    combined = hashlib.sha256(
        f"catalog:{cat_rev_str}\nmanifest:{man_rev_str}\nrelation:{relation_version}".encode(
            "utf-8"
        )
    ).hexdigest()
    revision_cls = getattr(corpus_sqlite_mod, "CorpusRevision")
    limits_cls = getattr(corpus_sqlite_mod, "CacheLimits")
    index_cls = getattr(corpus_sqlite_mod, "CorpusSqliteIndex")
    expected_revision = revision_cls(
        revision_id=combined,
        source_fingerprint=f"catalog={cat_rev_str};manifest={man_rev_str}",
        manifest_version=relation_version,
    )
    limits = limits_cls(
        max_rows=MAX_ROWS,
        max_total_json_bytes=MAX_MANIFEST_BYTES,
    )
    try:
        index = index_cls(derived_dir, limits=limits)
        db_snapshot = index.read_snapshot_immutable(expected_revision=expected_revision)
    except Exception:
        _LOGGER.debug("derived sqlite immutable read failed")
        return None
    if db_snapshot is None:
        return None

    rows = list(db_snapshot.rows)
    if len(rows) > MAX_ROWS:
        return None
    try:
        _validate_manifest_rows(rows)
    except CorpusReadError:
        return None

    active_entries: list[dict] = []
    for row in rows:
        if not isinstance(row, dict):
            return None
        if (
            row.get("case_ioc_scope_indexed") is not True
            or row.get("relation_index_version") != relation_version
        ):
            return None
        state = row.get("record_state")
        if state not in corpus_catalog.RECORD_STATES:
            return None
        if not isinstance(row.get("case_ids"), list):
            return None
        materialized_flag = row.get("catalog_authority_materialized")
        if not isinstance(materialized_flag, bool):
            return None
        if snapshot.catalog is None and materialized_flag:
            return None
        if state != corpus_catalog.RECORD_ACTIVE:
            continue
        active_entries.append(row)

    return len(rows), active_entries


def _try_read_verified_derived_index(
    root: Path,
    before: _CorpusRevisionSnapshot,
) -> list[dict] | None:
    """Reuse immutable derived SQLite rows iff authenticated against verified authority."""
    resolved_backend = _resolve_sqlite_relation_backend()
    if resolved_backend is None:
        return None
    corpus_sqlite_mod, relation_version = resolved_backend

    cache_key = _authority_cache_key(root, before, relation_version)
    if cache_key is None:
        return None
    proof = _get_verified_authority_proof(cache_key)
    if proof is None:
        # Cold or changed generation: never trust derived SQLite without an
        # independent authoritative JSONL+catalog proof for this digest pair.
        return None

    candidate = _read_candidate_derived_rows(
        root,
        before,
        corpus_sqlite_mod=corpus_sqlite_mod,
        relation_version=relation_version,
    )
    if candidate is None:
        return None

    total_rows, sqlite_active_entries = candidate
    if (
        total_rows != proof.manifest_row_count
        or len(sqlite_active_entries) != proof.active_row_count
    ):
        _evict_verified_authority_proof(cache_key)
        return None
    actual_mac = _compute_entries_mac(sqlite_active_entries)
    if actual_mac is None or not hmac.compare_digest(actual_mac, proof.sequence_mac):
        _evict_verified_authority_proof(cache_key)
        return None

    _assert_corpus_snapshot_unchanged(root, before)
    return sqlite_active_entries


def _prepare_certified_derived_proof(
    root: Path,
    before: _CorpusRevisionSnapshot,
    *,
    manifest_row_count: int,
    active_entries: list[dict],
) -> tuple[_AuthorityCacheKey, _VerifiedAuthorityProof] | None:
    """Compare candidate immutable SQLite rows initially against authoritative entries."""
    if _derived_index_candidate_present(root) is None:
        return None
    resolved_backend = _resolve_sqlite_relation_backend()
    if resolved_backend is None:
        return None
    corpus_sqlite_mod, relation_version = resolved_backend

    cache_key = _authority_cache_key(root, before, relation_version)
    if cache_key is None:
        return None
    auth_mac = _compute_entries_mac(active_entries)
    if auth_mac is None:
        _evict_verified_authority_proof(cache_key)
        return None

    candidate = _read_candidate_derived_rows(
        root,
        before,
        corpus_sqlite_mod=corpus_sqlite_mod,
        relation_version=relation_version,
    )
    if candidate is None:
        _evict_verified_authority_proof(cache_key)
        return None

    sqlite_total_rows, sqlite_active_entries = candidate
    sqlite_mac = _compute_entries_mac(sqlite_active_entries)
    if (
        sqlite_total_rows != manifest_row_count
        or len(sqlite_active_entries) != len(active_entries)
        or sqlite_mac is None
        or not hmac.compare_digest(sqlite_mac, auth_mac)
        or not _same_json_value(sqlite_active_entries, active_entries)
    ):
        _evict_verified_authority_proof(cache_key)
        return None

    return (
        cache_key,
        _VerifiedAuthorityProof(
            manifest_row_count=manifest_row_count,
            active_row_count=len(active_entries),
            sequence_mac=auth_mac,
        ),
    )


def read_manifest_entries_with_snapshot(
    root: Path,
) -> tuple[list[dict], _CorpusRevisionSnapshot]:
    """Bounded read of manifest + catalog authority with content-digest snapshot.

    Zero side effects under ``root``: never creates/modifies/invalidates/rebuilds
    any database, ``-wal``/``-shm``/``-journal``, or lock file. Cold or changed
    generations always validate bounded authoritative JSONL + catalog first and
    compare any candidate derived SQLite index initially against the resulting
    authoritative entries; subsequent reads of that verified digest generation
    may read ``mode=ro&immutable=1`` SQLite rows only after authenticating every
    ordered row against the immutable in-memory authority proof and rechecking
    current bounded content digests. Fails closed on any concurrent change.
    """
    root_st_before = _validate_root_dir(root)
    root_id = (int(root_st_before.st_dev), int(root_st_before.st_ino))
    man_stat_before = _stat_fixed_file_signature(root, MANIFEST_NAME)
    cat_stat_before = _stat_fixed_file_signature(root, CATALOG_NAME)

    if man_stat_before is None and cat_stat_before is None:
        empty_snap = _CorpusRevisionSnapshot(
            root_id=root_id,
            manifest=None,
            catalog=None,
            manifest_sha256=None,
            catalog_sha256=None,
        )
        _assert_corpus_snapshot_unchanged(root, empty_snap)
        return [], empty_snap

    has_candidate_db = (
        man_stat_before is not None
        and _derived_index_candidate_present(root) is not None
    )
    before_hashed: _CorpusRevisionSnapshot | None = None
    if has_candidate_db:
        before_hashed = _capture_corpus_snapshot(root)
        if (
            before_hashed.root_id != root_id
            or before_hashed.manifest != man_stat_before
            or before_hashed.catalog != cat_stat_before
        ):
            raise CorpusReadError("corpus modified during read")
        derived_entries = _try_read_verified_derived_index(root, before_hashed)
        if derived_entries is not None:
            return derived_entries, before_hashed

    manifest_bytes = _read_bounded_regular_file(
        root,
        (MANIFEST_NAME,),
        max_bytes=MAX_MANIFEST_BYTES,
        max_line_bytes=MAX_LINE_BYTES,
        missing_ok=True,
    )
    catalog_bytes = _read_bounded_regular_file(
        root,
        (CATALOG_NAME,),
        max_bytes=MAX_CATALOG_BYTES,
        max_line_bytes=MAX_LINE_BYTES,
        missing_ok=True,
    )

    root_st_mid = _validate_root_dir(root)
    man_stat_mid = _stat_fixed_file_signature(root, MANIFEST_NAME)
    cat_stat_mid = _stat_fixed_file_signature(root, CATALOG_NAME)
    if (
        (int(root_st_mid.st_dev), int(root_st_mid.st_ino)) != root_id
        or (manifest_bytes is None) != (man_stat_before is None)
        or (catalog_bytes is None) != (cat_stat_before is None)
        or man_stat_mid != man_stat_before
        or cat_stat_mid != cat_stat_before
    ):
        raise CorpusReadError("corpus modified during read")

    man_sha256 = (
        hashlib.sha256(manifest_bytes).hexdigest()
        if manifest_bytes is not None
        else None
    )
    cat_sha256 = (
        hashlib.sha256(catalog_bytes).hexdigest()
        if catalog_bytes is not None
        else None
    )
    before = _CorpusRevisionSnapshot(
        root_id=root_id,
        manifest=man_stat_before,
        catalog=cat_stat_before,
        manifest_sha256=man_sha256,
        catalog_sha256=cat_sha256,
    )
    if before_hashed is not None and before != before_hashed:
        raise CorpusReadError("corpus modified during read")

    if manifest_bytes is None and catalog_bytes is None:
        _assert_corpus_snapshot_unchanged(root, before)
        return [], before

    catalog_rows: list[dict] = []
    if catalog_bytes is not None:
        catalog_rows = _parse_jsonl_rows(catalog_bytes, label="catalog")
        _validate_catalog_rows(catalog_rows)

    if manifest_bytes is None:
        _assert_corpus_snapshot_unchanged(root, before)
        return [], before

    manifest_rows = _parse_jsonl_rows(manifest_bytes, label="manifest")
    _validate_manifest_rows(manifest_rows)

    try:
        corpus_catalog.assert_manifest_catalog_coverage(manifest_rows, catalog_rows, root)
    except (corpus_catalog.CatalogCorruptError, ValueError) as exc:
        raise CorpusReadError("incomplete or corrupt corpus catalog") from exc

    catalog_by_key = {corpus_catalog.key_of(row): row for row in catalog_rows}

    active_entries: list[dict] = []
    for row in manifest_rows:
        annotation = catalog_by_key.get(corpus_catalog.key_of(row))
        row_catalog = [annotation] if annotation is not None else []
        try:
            materialized = corpus_catalog.materialize(row, row_catalog)
        except ValueError as exc:
            raise CorpusReadError("malformed corpus metadata") from exc
        if materialized.get("record_state") != corpus_catalog.RECORD_ACTIVE:
            continue
        active_entries.append(materialized)

    certified = (
        _prepare_certified_derived_proof(
            root,
            before,
            manifest_row_count=len(manifest_rows),
            active_entries=active_entries,
        )
        if has_candidate_db
        else None
    )
    _assert_corpus_snapshot_unchanged(root, before)
    if certified is not None:
        proof_key, proof_val = certified
        _put_verified_authority_proof(proof_key, proof_val)
    return active_entries, before


def read_manifest_entries(root: Path) -> list[dict]:
    """Bounded read of manifest + catalog authority; zero side effects.

    Reuses a pre-existing verified, sidecar-free derived SQLite index via
    ``mode=ro&immutable=1`` when matching current manifest/catalog authority,
    and falls back transparently to authoritative JSONL otherwise. Never writes,
    locks, checkpoints, or creates files. Missing both manifest and catalog is a
    valid cold empty corpus. Corrupt/incomplete catalog or malformed/ambiguous
    manifest fails closed with CorpusReadError. Quarantined records are never
    returned.
    """
    active_entries, _ = read_manifest_entries_with_snapshot(root)
    return active_entries


def _safe_report_rel_parts(raw_path: object) -> tuple[str, ...]:
    if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path or "\\" in raw_path:
        raise CorpusReadError("invalid report path")
    posix = PurePosixPath(raw_path)
    win = PureWindowsPath(raw_path)
    if (
        posix.is_absolute()
        or win.is_absolute()
        or bool(win.drive)
        or ".." in posix.parts
        or "." in posix.parts
    ):
        raise CorpusReadError("invalid report path")
    parts = posix.parts
    if len(parts) < 2 or parts[0] != REPORTS_DIR or not parts[-1].endswith(".report.json"):
        raise CorpusReadError("invalid report path")
    _validate_rel_parts(parts)
    return parts


def verified_report_bytes(
    root: Path,
    selected_row: Mapping[str, object],
    *,
    _snapshot: _CorpusRevisionSnapshot | None = None,
) -> bytes:
    """Read an immutable, digest-verified archived report beneath ``reports/``.

    Accepts only a materialized manifest row mapping (never raw caller text),
    refuses quarantined/non-active rows, enforces safe relative path under
    ``reports/``, verifies ``report_bytes_sha256`` against the read bytes, and
    fails closed if manifest/catalog revision changes during the read.
    """
    if not isinstance(selected_row, Mapping):
        raise CorpusReadError("invalid report selection")
    if selected_row.get("record_state", corpus_catalog.RECORD_ACTIVE) != corpus_catalog.RECORD_ACTIVE:
        raise CorpusReadError("quarantined report refused")

    expected_digest = selected_row.get("report_bytes_sha256")
    if not isinstance(expected_digest, str) or not _SHA256_RE.fullmatch(expected_digest):
        raise CorpusReadError("missing or invalid report digest")

    rel_parts = _safe_report_rel_parts(selected_row.get("report_path"))
    if _snapshot is not None:
        if not isinstance(_snapshot, _CorpusRevisionSnapshot):
            raise CorpusReadError("invalid corpus snapshot")
        _assert_corpus_snapshot_unchanged(root, _snapshot)
        expected_snapshot = _snapshot
    else:
        expected_snapshot = _capture_corpus_snapshot(root)

    data = _read_bounded_regular_file(
        root,
        rel_parts,
        max_bytes=MAX_REPORT_BYTES,
        max_line_bytes=None,
        missing_ok=False,
    )
    assert data is not None
    actual_digest = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(actual_digest, expected_digest):
        raise CorpusReadError("report digest mismatch")
    _assert_corpus_snapshot_unchanged(root, expected_snapshot)
    return data

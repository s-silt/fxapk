"""Bounded, read-only direct JSONL and report access to a user-owned fxapk corpus root.

Invariants:
- The corpus root is supplied once at server startup by the server owner; it is
  never accepted from a tool call.
- Every ancestor of the corpus root and every traversed path component beneath
  it must be a real directory/regular file: symlinks, reparse points, junctions,
  hardlinks, UNC paths, and remote drives are refused.
- All reads stay inside the resolved root; no writes, no WAL, no snapshot lock,
  no bytecode output under the corpus.
- Catalog authority is enforced on corpus queries: corrupt or incomplete
  catalogs fail closed; missing both manifest and catalog is a valid cold empty
  corpus.
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import json
import logging
import os
import re
import stat
import sys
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

_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_DRIVE_LOCAL_TYPES = frozenset({2, 3, 6})  # REMOVABLE, FIXED, RAMDISK
_READ_CHUNK_BYTES = 64 * 1024
_SHA256_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class _CorpusRevisionSnapshot:
    """Opaque read-only revision signature for manifest and catalog under a corpus root."""

    root_id: tuple[int, int]
    manifest: tuple[int, int, int, int] | None
    catalog: tuple[int, int, int, int] | None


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


def _stat_fixed_file_signature(root: Path, filename: str) -> tuple[int, int, int, int] | None:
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
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


def _capture_corpus_snapshot(root: Path) -> _CorpusRevisionSnapshot:
    root_st = _validate_root_dir(root)
    return _CorpusRevisionSnapshot(
        root_id=(root_st.st_dev, root_st.st_ino),
        manifest=_stat_fixed_file_signature(root, MANIFEST_NAME),
        catalog=_stat_fixed_file_signature(root, CATALOG_NAME),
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


def read_manifest_entries_with_snapshot(
    root: Path,
) -> tuple[list[dict], _CorpusRevisionSnapshot]:
    """Direct bounded read of manifest + catalog authority with revision snapshot.

    Never opens SQLite/WAL, never acquires locks, never writes. Captures a
    bounded lstat signature for both manifest and catalog before reading and
    rechecks it after materialization (including empty/missing paths), failing
    closed on any concurrent change.
    """
    before = _capture_corpus_snapshot(root)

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

    if (manifest_bytes is None) != (before.manifest is None) or (
        catalog_bytes is None
    ) != (before.catalog is None):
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

    _assert_corpus_snapshot_unchanged(root, before)
    return active_entries, before


def read_manifest_entries(root: Path) -> list[dict]:
    """Direct bounded read of manifest + catalog authority; zero side effects.

    Never opens SQLite/WAL, never acquires locks, never writes. Missing both
    manifest and catalog is a valid cold empty corpus. Corrupt/incomplete
    catalog or malformed/ambiguous manifest fails closed with CorpusReadError.
    Quarantined records are never returned.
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

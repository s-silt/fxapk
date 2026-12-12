"""Bounded reads without reserving an entire maximum-size buffer."""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from typing import BinaryIO

_FILE_ATTRIBUTE_REPARSE_POINT: int = 0x400
_MACOS_ROOT_SYMLINKS: frozenset[str] = frozenset({"/tmp", "/var", "/etc"})
_ORIG_PATH_LSTAT = Path.lstat


def is_symlink_or_reparse_stat(st: os.stat_result) -> bool:
    """Return True if stat metadata represents a symlink or Windows NTFS reparse point (0x400)."""
    return (
        stat.S_ISLNK(st.st_mode)
        or (getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT) != 0
    )


def _lstat_candidate(candidate: Path) -> os.stat_result:
    if Path.lstat is not _ORIG_PATH_LSTAT:
        return candidate.lstat()
    return os.lstat(candidate)


def has_unsafe_link_in_chain(path: Path, *, allow_missing: bool = False) -> bool:
    """Return True if target or any ancestor is a symlink or Windows reparse point (0x400)."""
    abs_path = Path(os.path.abspath(path))
    candidates = (abs_path, *abs_path.parents)
    for idx, candidate in enumerate(candidates):
        if sys.platform == "darwin" and candidate.as_posix() in _MACOS_ROOT_SYMLINKS:
            continue
        is_root = idx == len(candidates) - 1
        try:
            st = _lstat_candidate(candidate)
        except FileNotFoundError:
            if allow_missing:
                continue
            return True
        except OSError:
            return True
        if is_root:
            if stat.S_ISLNK(st.st_mode):
                return True
            continue
        if is_symlink_or_reparse_stat(st):
            return True
        if idx > 0 and not stat.S_ISDIR(st.st_mode):
            return True
    return False


def read_limited(stream: BinaryIO, max_bytes: int) -> bytes:
    """Read at most limit+1 bytes in 64 KiB chunks for the caller's size check.

    The extra byte distinguishes an exact-size file from an oversized or growing
    file. A small input never incurs a 128/256 MiB speculative read allocation.
    """
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("invalid_read_limit")
    chunks: list[bytes] = []
    remaining = max_bytes + 1
    while remaining:
        part = stream.read(min(65536, remaining))
        if not part:
            break
        if len(part) > remaining:
            raise ValueError("reader_exceeded_requested_limit")
        chunks.append(part)
        remaining -= len(part)
    return b"".join(chunks)

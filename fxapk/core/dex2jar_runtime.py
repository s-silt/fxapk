"""Offline discovery of a pinned dex-tools distribution. No scripts or PATH lookup."""

from __future__ import annotations

import hashlib
import os
import re
import stat
import sys
import tempfile
from itertools import islice
from pathlib import Path

from .bounded_io import has_unsafe_link_in_chain, read_limited

_HOME = "FXAPK_DEX2JAR_HOME"
_DIST = "dex-tools-2.4.35"
# Sorted relative POSIX names, a NUL delimiter and each raw SHA-256 digest.
_JAR_HASH = "b0adc0e618c301ccb3b7215954c23edfdfcb52b9bb9ed08d5cc6606cd1aee880"
_LICENSES = {
    "LICENSE.txt": "109959f7602c382a5928b3c539445c337bcd4cc2358c11ae29d6e3d9f0bd52ac",
    "NOTICE.txt": "d426eb974e62fddbcaf9289f63c3d89f90f95b9a5f9654d47d875847f5abb420",
    "lib/open-source-license.txt": "8d8bf0c62f009f0527017223ad175bd693268a8d6a5282c9d3737002524e9ae6",
}


def configure_worker_env(env: dict[str, str]) -> None:
    """Only pass the explicit root. The worker verifies all paths and hashes."""
    env.pop(_HOME, None)
    if _HOME in os.environ:
        env[_HOME] = os.environ[_HOME]


def _local(path: Path) -> bool:
    # A classpath separator inside a path would add an unverified entry.
    return (
        path.is_absolute()
        and ".." not in path.parts
        and not any(c in str(path) for c in (os.pathsep, "*", "\0", "\n", "\r"))
        and (os.name != "nt" or re.fullmatch("[A-Za-z]:", path.drive) is not None)
    )


def _venv_root() -> Path | None:
    prefix = Path(sys.prefix)
    cfg = prefix / "pyvenv.cfg"
    if (sys.prefix == sys.base_prefix or not _local(prefix)
            or has_unsafe_link_in_chain(cfg) or not cfg.is_file()):
        return None
    return prefix / "share" / "fxapk" / _DIST


def _read(path: Path) -> bytes:
    if has_unsafe_link_in_chain(path):
        raise ValueError("dex2jar_unsafe_link")
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > 2 * 1024**2:
        raise ValueError("dex2jar_invalid_member")
    with path.open("rb") as stream:
        if not os.path.samestat(before, os.fstat(stream.fileno())):
            raise ValueError("dex2jar_changed")
        data = read_limited(stream, before.st_size)
    after = path.lstat()
    if (len(data) != before.st_size or not os.path.samestat(before, after)
            or before.st_mtime_ns != after.st_mtime_ns or before.st_size != after.st_size):
        raise ValueError("dex2jar_changed")
    return data


def _verified(root: Path) -> tuple[Path, ...]:
    lib = root / "lib"
    if not _local(root) or has_unsafe_link_in_chain(lib) or not lib.is_dir():
        raise ValueError("dex2jar_untrusted_root")
    entries = sorted(islice(lib.iterdir(), 18), key=lambda f: f.name)
    if len(entries) > 17:
        raise ValueError("dex2jar_unexpected_entries")
    digest = hashlib.sha256()
    jars: list[Path] = []
    for file in entries:
        relative = "lib/" + file.name
        if relative in _LICENSES:
            if hashlib.sha256(_read(file)).hexdigest() != _LICENSES[relative]:
                raise ValueError("dex2jar_license_mismatch")
            continue
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*\.jar", file.name):
            raise ValueError("dex2jar_unexpected_entries")
        digest.update(relative.encode("ascii") + b"\0" + hashlib.sha256(_read(file)).digest())
        jars.append(file)
    if len(jars) != 16 or digest.hexdigest() != _JAR_HASH:
        raise ValueError("dex2jar_distribution_mismatch")
    return tuple(jars)


def dex2jar_jars() -> tuple[str, ...]:
    """Return the exact Java classpath members, or an unavailable empty tuple."""
    try:
        root = Path(os.environ[_HOME]) if _HOME in os.environ else _venv_root()
        return tuple(map(str, _verified(root))) if root is not None else ()
    except (OSError, ValueError):
        return ()


def install_venv_dex2jar(source: Path) -> Path:
    """Publish a fresh verified copy in the active virtual environment only."""
    target = _venv_root()
    if target is None:
        raise ValueError("dex2jar_venv_required")
    if has_unsafe_link_in_chain(target, allow_missing=True) or os.path.lexists(target):
        raise FileExistsError("Refusing an existing or linked dex-tools destination")
    jars = _verified(source)
    target.parent.mkdir(parents=True, exist_ok=True)
    if has_unsafe_link_in_chain(target.parent):
        raise ValueError("dex2jar_untrusted_root")
    with tempfile.TemporaryDirectory(prefix="dex-stage-", dir=target.parent) as tmp:
        staged = Path(tmp) / _DIST
        (staged / "lib").mkdir(parents=True)
        for jar in jars:
            (staged / "lib" / jar.name).write_bytes(_read(jar))
        for relative, digest in _LICENSES.items():
            data = _read(source / relative)
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError("dex2jar_license_mismatch")
            (staged / relative).write_bytes(data)
        _verified(staged)
        if os.path.lexists(target):
            raise FileExistsError("Refusing to replace a dex-tools installation")
        staged.rename(target)
    return target

"""Offline subpoena-return chain ingestion and fail-closed verification.

This module ingests local provider return manifests into a *new* report without
modifying the baseline report, overwriting existing files, following symlinks
or aliases, contacting any provider, or treating manifest self-assertions as
independent authentication.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from datetime import datetime
from enum import Enum
import errno
import hmac
import json
import os
from contextlib import ExitStack
from pathlib import Path, PureWindowsPath
import re
import stat
import sys
from typing import Any, cast

from fxapk.core import infra
from fxapk.core.admission import admitted_refs
from fxapk.core.atomic import (
    WindowsDirectoryPin,
    atomic_create_windows_pinned,
    open_windows_leaf_read,
    pin_windows_directory,
    windows_destination_is_protected,
)
from fxapk.core.bounded_io import read_limited
from fxapk.core.case_identity import normalize_case_id
from fxapk.core.evidence_scope import serialized_case_evidence_refs
from fxapk.core.integrity import sha256_hex
from fxapk.core.json_io import (
    JSON_MAX_DEPTH,
    REPORT_JSON_MAX_BYTES,
    SMALL_JSON_MAX_BYTES,
)
from fxapk.core.models import (
    Confidence,
    Endpoint,
    Evidence,
    EvidenceScope,
    Lead,
    LeadCategory,
    endpoint_value_matches_kind,
)
from fxapk.core.provider_review import assess_evidenced_actionability
from fxapk.core.redact import PublicDiagnosticError, register_public_diagnostic
from fxapk.core.report_schema import ensure_writable_report_version
from fxapk.report.json import _to_jsonable

SCHEMA_VERSION = "subpoena-return/1.0"
CHAIN_META_KEY = "subpoena_return_chain"
META_WRITE_OWNER = "core.subpoena_return"
META_WRITE_CATEGORIES = {"subpoena_return_chain": "record", "closure": "signal"}
META_WRITE_KEYS = frozenset(META_WRITE_CATEGORIES)

MAX_MANIFEST_BYTES = SMALL_JSON_MAX_BYTES
MAX_SOURCE_BYTES = 32 * 1024 * 1024
MAX_HOPS_PER_RETURN = 64
_MAX_CHAIN_RETURNS = 64
_MAX_CHAIN_HOPS = 256

VALID_ISSUING_ROLES = frozenset(
    {
        "edge_provider",
        "hosting_provider",
        "resource_holder",
        "origin_network",
        "dns_operator",
        "registrar",
        "payment_provider",
        "im_provider",
        "sms_provider",
    }
)
VALID_TARGET_KINDS = frozenset({"domain", "ip"})
VALID_HOP_STATUSES = frozenset({"pending", "resolved", "closed_no_lead"})
SELF_ASSERTION_FIELDS = frozenset(
    {
        "authenticated",
        "independently_authenticated",
        "verified",
        "trust_verified",
        "provider_verified",
        "provider_signed",
        "signature_verified",
        "closure_complete",
        "closure_status",
    }
)
_NON_RECIPIENT_MARKERS: tuple[str, ...] = (
    "非调证对象",
    "无直接调证对象",
    "解密配方",
    "跨样本关联",
)
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class SubpoenaReturnErrorCode(str, Enum):
    """Closed public error codes for offline subpoena-return ingestion."""

    INVALID_REPORT = "invalid_report"
    INVALID_MANIFEST = "invalid_manifest"
    UNSUPPORTED_SCHEMA = "unsupported_schema"
    UNSUPPORTED_PLATFORM = "unsupported_platform"
    UNSAFE_INPUT_PATH = "unsafe_input_path"
    OUTPUT_EXISTS = "output_exists"
    OUTPUT_SYMLINK = "output_symlink"
    OUTPUT_NAMESPACE_UNPROTECTED = "output_namespace_unprotected"
    OUTPUT_ALIASES_INPUT = "output_aliases_input"
    SOURCE_PATH_UNSAFE = "source_path_unsafe"
    SOURCE_MISSING_OR_UNREADABLE = "source_missing_or_unreadable"
    SOURCE_SHA256_INVALID = "source_sha256_invalid"
    SOURCE_SHA256_MISMATCH = "source_sha256_mismatch"
    SCOPE_NOT_DIRECT = "scope_not_direct"
    REPORT_BINDING_FAILED = "report_binding_failed"
    PROVENANCE_INVALID = "provenance_invalid"
    DUPLICATE_RETURN_ID = "duplicate_return_id"
    TOO_MANY_HOPS = "too_many_hops"
    CHAIN_BUDGET_EXCEEDED = "chain_budget_exceeded"
    SELF_ASSERTION_REJECTED = "self_assertion_rejected"


_ERROR_MESSAGES: dict[SubpoenaReturnErrorCode, str] = {
    SubpoenaReturnErrorCode.INVALID_REPORT: "baseline report is unreadable or malformed",
    SubpoenaReturnErrorCode.INVALID_MANIFEST: "subpoena return manifest is unreadable or malformed",
    SubpoenaReturnErrorCode.UNSUPPORTED_SCHEMA: "unsupported subpoena return schema version",
    SubpoenaReturnErrorCode.UNSUPPORTED_PLATFORM: "secure return ingestion requires Linux or Windows",
    SubpoenaReturnErrorCode.UNSAFE_INPUT_PATH: "input path is an unsafe symlink or alias",
    SubpoenaReturnErrorCode.OUTPUT_EXISTS: "output report already exists; refusing to overwrite",
    SubpoenaReturnErrorCode.OUTPUT_SYMLINK: "output path or ancestor is a symlink; refusing write",
    SubpoenaReturnErrorCode.OUTPUT_NAMESPACE_UNPROTECTED: (
        "output parent does not protect the report name; choose a private local directory"
    ),
    SubpoenaReturnErrorCode.OUTPUT_ALIASES_INPUT: "output path aliases an input file; refusing write",
    SubpoenaReturnErrorCode.SOURCE_PATH_UNSAFE: "local source file path is unsafe or escapes manifest root",
    SubpoenaReturnErrorCode.SOURCE_MISSING_OR_UNREADABLE: "local source file is missing, oversized, or unreadable",
    SubpoenaReturnErrorCode.SOURCE_SHA256_INVALID: "expected source SHA-256 must be 64 hexadecimal characters",
    SubpoenaReturnErrorCode.SOURCE_SHA256_MISMATCH: "local source bytes do not match SHA-256",
    SubpoenaReturnErrorCode.SCOPE_NOT_DIRECT: "return scope must be exact case_evidence",
    SubpoenaReturnErrorCode.REPORT_BINDING_FAILED: "return manifest does not bind to this report or parent target",
    SubpoenaReturnErrorCode.PROVENANCE_INVALID: "return manifest lacks valid chain provenance",
    SubpoenaReturnErrorCode.DUPLICATE_RETURN_ID: "return_id already exists in report chain",
    SubpoenaReturnErrorCode.TOO_MANY_HOPS: f"return exceeds maximum hop count ({MAX_HOPS_PER_RETURN})",
    SubpoenaReturnErrorCode.CHAIN_BUDGET_EXCEEDED: "return chain exceeds its total return or hop limit",
    SubpoenaReturnErrorCode.SELF_ASSERTION_REJECTED: "raw manifest self-assertion fields are rejected",
}


class SubpoenaReturnError(ValueError, PublicDiagnosticError):
    """Fail-closed domain error with fixed public diagnostic text."""

    def __init__(self, code: SubpoenaReturnErrorCode) -> None:
        if type(code) is not SubpoenaReturnErrorCode:
            raise TypeError(f"code must be SubpoenaReturnErrorCode, got {type(code).__name__}")
        self._code = code
        super().__init__(_ERROR_MESSAGES[code])

    @property
    def code(self) -> SubpoenaReturnErrorCode:
        return self._code

    @property
    def public_message(self) -> str:
        return _ERROR_MESSAGES[self._code]

    @property
    def diagnostic_code(self) -> str:
        return self._code.value


register_public_diagnostic(
    SubpoenaReturnError, lambda exc: cast(SubpoenaReturnError, exc).public_message
)


# ---------------------------------------------------------------------------
# Pure decision predicates (aligned 1:1 with Z3 proofs).
# ---------------------------------------------------------------------------


def can_complete_chain(
    *,
    return_count: int,
    all_bound: bool,
    all_bytes_verified: bool,
    all_scope_direct: bool,
    all_provenance_valid: bool,
    all_independently_authenticated: bool,
    pending_hop_count: int,
    all_claims_sealed: bool = True,
) -> bool:
    """True iff the chain is non-empty, fully verified/sealed/authenticated, and has no pending hops."""
    return (
        return_count > 0
        and all_bound
        and all_bytes_verified
        and all_scope_direct
        and all_provenance_valid
        and all_independently_authenticated
        and all_claims_sealed
        and pending_hop_count == 0
    )


def evaluate_chain_status(
    *,
    return_count: int,
    all_bound: bool,
    all_bytes_verified: bool,
    all_scope_direct: bool,
    all_provenance_valid: bool,
    all_independently_authenticated: bool,
    pending_hop_count: int,
    all_claims_sealed: bool = True,
) -> str:
    """Deterministic chain status; unbound, unverified, or unsealed chains never become ``complete``."""
    if return_count <= 0:
        return "empty"
    if not (
        all_bound
        and all_bytes_verified
        and all_scope_direct
        and all_provenance_valid
        and all_claims_sealed
    ):
        return "unverified"
    if pending_hop_count > 0:
        return "pending_hops"
    if not all_independently_authenticated:
        return "awaiting_independent_auth"
    return "complete"


def hop_is_confirmed_pending(
    *,
    return_bound: bool,
    bytes_verified: bool,
    scope_direct: bool,
    provenance_valid: bool,
    hop_confirmed: bool,
    hop_status: str,
    target_valid: bool,
    has_recipient: bool,
    has_evidence_items: bool,
) -> bool:
    """True iff a hop is locally verified, confirmed, pending, and letter-actionable."""
    return (
        return_bound
        and bytes_verified
        and scope_direct
        and provenance_valid
        and hop_confirmed
        and hop_status == "pending"
        and target_valid
        and has_recipient
        and has_evidence_items
    )


def project_closure_after_return(
    closure_status: str | None,
    *,
    chain_complete: bool,
    has_pending_or_unverified: bool,
    closure_gates_satisfied: bool = False,
) -> str | None:
    """Sound conditional closure projection after subpoena-return verification.

    - Unverified or incomplete chains downgrade ``complete`` to ``partial`` and never promote.
    - Verified complete chains with all closure gates satisfied promote ``partial`` to ``complete``.
    - ``None`` stays ``None``; fatal ``failed`` closure is never promoted.
    """
    if closure_status is None:
        return None
    if not chain_complete or has_pending_or_unverified:
        return "partial" if closure_status == "complete" else closure_status
    if closure_status == "partial" and closure_gates_satisfied:
        return "complete"
    return closure_status


def can_publish_exclusive_output(
    *,
    destination_exists: bool,
    destination_is_symlink: bool,
    ancestor_is_symlink: bool,
    aliases_input: bool,
) -> bool:
    """True iff exclusive atomic output creation is safe (no overwrite, symlink, or alias)."""
    return (
        not destination_exists
        and not destination_is_symlink
        and not ancestor_is_symlink
        and not aliases_input
    )


# ---------------------------------------------------------------------------
# Path, hashing, and binding helpers.
# ---------------------------------------------------------------------------


_ZERO_SHA256 = "0" * 64


def _is_sha256(value: object) -> bool:
    return isinstance(value, str) and bool(_SHA256_RE.fullmatch(value))


def _is_nonzero_sha256(value: object) -> bool:
    return _is_sha256(value) and cast(str, value).lower() != _ZERO_SHA256


def _nonempty_str(value: object) -> str:
    return value.strip() if isinstance(value, str) and value.strip() else ""


def _is_offset_timestamp(value: object) -> bool:
    if not isinstance(value, str):
        return False
    raw = value.strip()
    if not raw or "T" not in raw:
        return False
    parseable = f"{raw[:-1]}+00:00" if raw.endswith(("Z", "z")) else raw
    try:
        parsed = datetime.fromisoformat(parseable)
    except ValueError:
        return False
    return parsed.tzinfo is not None and parsed.utcoffset() is not None


_POSIX_SYMLINK_ERRNOS: frozenset[int] = frozenset(
    val
    for val in (
        errno.ELOOP,
        getattr(errno, "EMLINK", None),
        getattr(errno, "EFTYPE", None),
    )
    if isinstance(val, int)
)


def _stat_is_symlink_or_reparse(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    if os.name == "nt":
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        attrs = getattr(st, "st_file_attributes", None)
        if not reparse_flag or not isinstance(attrs, int):
            return True
        if attrs & reparse_flag:
            return True
        if getattr(st, "st_reparse_tag", 0):
            return True
    return False


def _paths_alias(out_path: Path, candidate: Path) -> bool:
    return os.path.normcase(os.path.abspath(out_path)) == os.path.normcase(os.path.abspath(candidate))


def _stable_stat_matches(first: os.stat_result, second: os.stat_result, byte_len: int) -> bool:
    return (
        stat.S_ISREG(first.st_mode)
        and stat.S_ISREG(second.st_mode)
        and os.path.samestat(first, second)
        and first.st_size == second.st_size == byte_len
        and first.st_mtime_ns == second.st_mtime_ns
        # POSIX change time detects overwrites even if modification time is restored.
        and (os.name != "posix" or first.st_ctime_ns == second.st_ctime_ns)
    )


def validate_exclusive_output_path(
    out_path: Path, *, input_paths: Sequence[Path] = (),
    windows_parent: WindowsDirectoryPin | None = None,
) -> None:
    """Refuse aliases and existing entries using only a pinned destination parent."""
    if any(_paths_alias(out_path, inp) for inp in input_paths):
        raise SubpoenaReturnError(SubpoenaReturnErrorCode.OUTPUT_ALIASES_INPUT)
    if not out_path.name or out_path.name in {".", ".."}:
        raise SubpoenaReturnError(SubpoenaReturnErrorCode.OUTPUT_SYMLINK)
    try:
        if os.name == "posix":
            _require_posix_local_paths((out_path,))
            parent_fd = _open_posix_nofollow_directory(out_path.parent, protected_output=True)
            try:
                st = os.stat(out_path.name, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                return
            finally:
                os.close(parent_fd)
        elif os.name == "nt":
            from contextlib import nullcontext

            with (
                nullcontext(windows_parent) if windows_parent is not None
                else pin_windows_directory(out_path.parent.absolute(), read_control=True)
            ) as parent:
                if not windows_destination_is_protected(parent):
                    raise SubpoenaReturnError(SubpoenaReturnErrorCode.OUTPUT_NAMESPACE_UNPROTECTED)
                try:
                    with open_windows_leaf_read(parent, out_path.name) as opened:
                        st = os.fstat(opened.fileno())
                except FileNotFoundError:
                    return
        else:
            raise SubpoenaReturnError(SubpoenaReturnErrorCode.OUTPUT_SYMLINK)
    except SubpoenaReturnError:
        raise
    except (OSError, ValueError) as exc:
        raise SubpoenaReturnError(SubpoenaReturnErrorCode.OUTPUT_SYMLINK) from exc
    if _stat_is_symlink_or_reparse(st):
        raise SubpoenaReturnError(SubpoenaReturnErrorCode.OUTPUT_SYMLINK)
    raise SubpoenaReturnError(SubpoenaReturnErrorCode.OUTPUT_EXISTS)


def _is_unsafe_relative_path(raw: object) -> bool:
    if not isinstance(raw, str) or not raw.strip():
        return True
    if any(ord(ch) < 32 for ch in raw) or ":" in raw:
        return True
    win = PureWindowsPath(raw)
    if Path(raw).is_absolute() or bool(win.anchor) or bool(win.drive):
        return True
    parts = raw.replace("\\", "/").split("/")
    return any(part in {"", ".", ".."} for part in parts)


_LOCAL_LINUX_FILESYSTEMS = frozenset({
    b"ext2", b"ext3", b"ext4", b"xfs", b"btrfs", b"f2fs", b"zfs", b"tmpfs", b"overlay",
})


def _posix_lexical_absolute(path: Path) -> Path:
    if ".." in path.parts:
        raise OSError(errno.EINVAL, "parent references are not allowed")
    return Path("/" + str(path.absolute()).lstrip("/"))


def _require_posix_local_paths(paths: Sequence[Path]) -> set[int]:
    """Reject network, automount and unknown filesystems before path preflight.

    The mount namespace is treated as an administrator-controlled boundary.
    Once opened, source mounts are also verified against pinned descriptors.
    """
    if sys.platform != "linux" or any(".." in path.parts for path in paths):
        raise OSError(errno.ENOTSUP, "local path namespace unavailable")
    names = [os.fsencode(_posix_lexical_absolute(path)) for path in paths]
    matched = [False] * len(names)
    accepted_mounts: set[int] = set()
    limit = 512 * 1024
    with open("/proc/self/mountinfo", "rb") as stream:
        raw = read_limited(stream, limit)
    if len(raw) > limit:
        raise OSError(errno.EFBIG, "mount namespace table exceeded its byte limit")
    for line in raw.splitlines():
        fields, sep, detail = line.partition(b" - ")
        prefix = fields.split()
        fs_type = detail.split(maxsplit=1)[0] if detail else b""
        if not sep or len(prefix) < 6 or not fs_type:
            raise OSError(errno.EINVAL, "mount namespace information unavailable")
        mountpoint = re.sub(
            rb"\\([0-7]{3})", lambda match: bytes([int(match[1], 8)]), prefix[4]
        )
        for index, name in enumerate(names):
            if name == mountpoint or name.startswith(mountpoint.rstrip(b"/") + b"/"):
                if fs_type not in _LOCAL_LINUX_FILESYSTEMS:
                    raise OSError(errno.ENOTSUP, "non-local or unclassified mount")
                if not prefix[0].isdigit() or len(prefix[0]) > 20:
                    raise OSError(errno.EINVAL, "invalid mount identity")
                accepted_mounts.add(int(prefix[0]))
                matched[index] = True
    if not all(matched):
        raise OSError(errno.ENOTSUP, "no trusted mount for local paths")
    return accepted_mounts


def _posix_mount_id(fd: int) -> int:
    """Read the kernel-assigned mount identity of an open descriptor; fail closed."""
    with open(f"/proc/self/fdinfo/{fd}", "rb") as stream:
        for line in read_limited(stream, 4096).splitlines():
            if line.startswith(b"mnt_id:"):
                digits = line.removeprefix(b"mnt_id:").strip()
                if digits.isdigit() and len(digits) <= 20:
                    return int(digits)
                break
    raise OSError(errno.ENOTSUP, "mount identity unavailable")


def _linux_confined_leaf_pin(root: int, relative: str, flags: int) -> int:
    """Pin a leaf in one kernel-enforced, beneath-root resolution."""
    import ctypes
    import platform

    # Linux UAPI system call 437 on these supported 64-bit ABIs.
    if sys.platform != "linux" or platform.machine().lower() not in {"x86_64", "aarch64", "arm64"}:
        raise OSError(errno.ENOTSUP, "confined lookup unavailable")
    how = (ctypes.c_uint64 * 3)(
        flags, 0, 0x08 | 0x04 | 0x01,  # BENEATH | NO_SYMLINKS | NO_XDEV
    )
    syscall = ctypes.CDLL(None, use_errno=True).syscall
    syscall.restype = ctypes.c_long
    fd = syscall(
        ctypes.c_long(437), ctypes.c_int(root), ctypes.c_char_p(os.fsencode(relative)),
        ctypes.byref(how), ctypes.c_size_t(ctypes.sizeof(how)),
    )
    if fd < 0:
        code = ctypes.get_errno()
        raise OSError(errno.ENOTSUP if code == errno.ENOSYS else code, "confined input rejected")
    return int(fd)


def _open_posix_regular_data(
    parent_fd: int, name: str, *,
    limit: int, one_link: bool = False, expected_mount: int | None = None,
) -> int:
    """Use a Linux metadata-only pin before opening any object for data access."""
    path_only = getattr(os, "O_PATH", 0)
    if os.name != "posix" or not path_only:
        raise OSError(errno.ENOTSUP, "metadata-only file pin unavailable")
    cloexec = getattr(os, "O_CLOEXEC", 0)
    pin = _linux_confined_leaf_pin(parent_fd, name, path_only | os.O_NOFOLLOW | cloexec)
    try:
        pinned = os.fstat(pin)
        if (
            not stat.S_ISREG(pinned.st_mode)

            or (one_link and pinned.st_nlink != 1)
            or (expected_mount is not None and _posix_mount_id(pin) != expected_mount)
        ):
            raise OSError(errno.ELOOP, "unsafe input identity")
        if pinned.st_size > limit:
            raise OSError(errno.EFBIG, "input exceeds byte limit")
        data = os.open(f"/proc/self/fd/{pin}", os.O_RDONLY | os.O_NONBLOCK | cloexec)
        try:
            opened = os.fstat(data)
            if not _stable_stat_matches(pinned, opened, pinned.st_size):
                raise OSError(errno.ELOOP, "input identity changed")
            if (one_link and opened.st_nlink != 1) or (
                expected_mount is not None and _posix_mount_id(data) != expected_mount
            ):
                raise OSError(errno.ELOOP, "unsafe source alias or mount")
        except BaseException:
            os.close(data)
            raise
        return data
    finally:
        os.close(pin)


def _read_local_source_bytes(
    manifest_dir: Path,
    parts: Sequence[str],
    *,
    limit: int,
    pinned_manifest_fd: int | None = None,
    pinned_manifest_windows_parent: WindowsDirectoryPin | None = None,
    blocked_source_ids: Sequence[os.stat_result] = (),
) -> tuple[bytes | None, Path | None, SubpoenaReturnErrorCode | None]:
    """Read a source relative to a pinned local parent, without path probes."""
    manifest_dir = manifest_dir.absolute()
    logical_path = manifest_dir.joinpath(*parts)
    unsafe = SubpoenaReturnErrorCode.SOURCE_PATH_UNSAFE
    unreadable = SubpoenaReturnErrorCode.SOURCE_MISSING_OR_UNREADABLE
    if os.name == "posix":
        try:
            manifest_dir = _posix_lexical_absolute(manifest_dir)
            logical_path = manifest_dir.joinpath(*parts)
            accepted_mounts = _require_posix_local_paths((manifest_dir, logical_path))
        except (OSError, ValueError):
            return None, None, unsafe
        directory: int | None = None
        try:
            directory = (
                os.dup(pinned_manifest_fd)
                if pinned_manifest_fd is not None
                else _open_posix_nofollow_directory(manifest_dir)
            )
            root_mount = _posix_mount_id(directory)
            if root_mount not in accepted_mounts:
                return None, None, unsafe
            fd = _open_posix_regular_data(
                directory, "/".join(parts), limit=limit, one_link=True, expected_mount=root_mount,
            )
            try:
                before = os.fstat(fd)
                if any(os.path.samestat(before, identity) for identity in blocked_source_ids):
                    return None, None, unsafe
                with os.fdopen(fd, "rb", closefd=False) as stream:
                    raw = read_limited(stream, limit)
                after = os.fstat(fd)
                if after.st_nlink != 1:
                    return None, None, unsafe
                if len(raw) > limit or not _stable_stat_matches(before, after, len(raw)):
                    return None, None, unreadable
                return raw, logical_path, None
            finally:
                os.close(fd)
        except SubpoenaReturnError:
            return None, None, unsafe
        except OSError as exc:
            if exc.errno in _POSIX_SYMLINK_ERRNOS or exc.errno in (errno.EXDEV, errno.ENOTSUP):
                return None, None, unsafe
            return None, None, unreadable
        except ValueError:
            return None, None, unreadable
        finally:
            if directory is not None:
                os.close(directory)
    if os.name == "nt":
        try:
            context = pin_windows_directory(
                pinned_manifest_windows_parent if pinned_manifest_windows_parent is not None else manifest_dir,
                descendants=tuple(parts[:-1]), leaf_budget=parts[-1],
            )
            with context as parent:
                with open_windows_leaf_read(parent, logical_path.name) as stream:
                    before = os.fstat(stream.fileno())
                    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or any(
                        os.path.samestat(before, identity) for identity in blocked_source_ids
                    ):
                        return None, None, unsafe
                    if before.st_size > limit:
                        return None, None, unreadable
                    raw = read_limited(stream, limit)
                    after = os.fstat(stream.fileno())
                    if after.st_nlink != 1:
                        return None, None, unsafe
                    if len(raw) > limit or not _stable_stat_matches(before, after, len(raw)):
                        return None, None, unreadable
                    return raw, logical_path, None
        except ValueError:
            return None, None, unsafe
        except OSError:
            return None, None, unreadable
    return None, None, unsafe


def _read_and_hash_local_source(
    manifest_dir: Path,
    raw_rel_path: object,
    declared_sha256: object,
    *,
    expected_source_sha256: str | None = None,
    pinned_manifest_fd: int | None = None,
    pinned_manifest_windows_parent: WindowsDirectoryPin | None = None,
    blocked_source_ids: Sequence[os.stat_result] = (),
) -> tuple[bool, str | None, int | None, SubpoenaReturnErrorCode | None, Path | None]:
    """Confine, safely read, and SHA-256 verify actual local source file bytes."""
    if _is_unsafe_relative_path(raw_rel_path):
        return False, None, None, SubpoenaReturnErrorCode.SOURCE_PATH_UNSAFE, None
    rel_text = cast(str, raw_rel_path)

    if not _is_sha256(declared_sha256):
        return False, None, None, SubpoenaReturnErrorCode.SOURCE_SHA256_INVALID, None
    if expected_source_sha256 is not None and not _is_sha256(expected_source_sha256):
        return False, None, None, SubpoenaReturnErrorCode.SOURCE_SHA256_INVALID, None

    parts = rel_text.replace("\\", "/").split("/")
    raw, resolved, read_err = _read_local_source_bytes(
        manifest_dir,
        parts,
        limit=MAX_SOURCE_BYTES,
        pinned_manifest_fd=pinned_manifest_fd,
        pinned_manifest_windows_parent=pinned_manifest_windows_parent,
        blocked_source_ids=blocked_source_ids,
    )
    if read_err is not None or raw is None or resolved is None:
        return (
            False,
            None,
            None,
            read_err or SubpoenaReturnErrorCode.SOURCE_MISSING_OR_UNREADABLE,
            None,
        )

    actual = sha256_hex(raw)
    if not hmac.compare_digest(actual, cast(str, declared_sha256).lower()):
        return False, actual, len(raw), SubpoenaReturnErrorCode.SOURCE_SHA256_MISMATCH, resolved
    if expected_source_sha256 is not None and not hmac.compare_digest(
        actual, expected_source_sha256.lower()
    ):
        return False, actual, len(raw), SubpoenaReturnErrorCode.SOURCE_SHA256_MISMATCH, resolved
    return True, actual, len(raw), None, resolved


def _normalized_target_key(kind: object, value: object) -> tuple[str, str] | None:
    """Strict ``(kind, match_key)`` normalization without trimming kind tokens."""
    normalized_kind = kind.lower() if isinstance(kind, str) else ""
    if normalized_kind not in VALID_TARGET_KINDS:
        return None
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        matched = infra.match_key(normalized_kind, value.strip())
    except (TypeError, ValueError):
        return None
    if not matched or not endpoint_value_matches_kind(matched, normalized_kind):
        return None
    return (normalized_kind, matched)


def _report_direct_root_targets(report_payload: Mapping[str, Any]) -> set[tuple[str, str]]:
    """Normalized ``(kind, match_key)`` root targets backed by admitted direct case evidence."""
    targets: set[tuple[str, str]] = set()
    endpoints = report_payload.get("endpoints")
    for ep in endpoints if isinstance(endpoints, list) else ():
        if not isinstance(ep, Mapping):
            continue
        if not admitted_refs(serialized_case_evidence_refs(ep, "evidences"), "lead_priority"):
            continue
        key = _normalized_target_key(ep.get("kind"), ep.get("value"))
        if key is not None:
            targets.add(key)
    leads = report_payload.get("leads")
    for lead in leads if isinstance(leads, list) else ():
        if not isinstance(lead, Mapping):
            continue
        if not admitted_refs(serialized_case_evidence_refs(lead, "source_refs"), "lead_priority"):
            continue
        key = _normalized_target_key(lead.get("category"), lead.get("value"))
        if key is not None:
            targets.add(key)
    return targets


def _parent_has_eligible_hop(
    parent_rec: Mapping[str, Any],
    parent_key: tuple[str, str],
    *,
    parent_hop_id: str = "",
) -> bool:
    """True iff the named parent return owns an eligible hop matching ``parent_key``."""
    raw_hops = parent_rec.get("hops")
    if not isinstance(raw_hops, list):
        return False
    for hop in raw_hops:
        if not isinstance(hop, Mapping):
            continue
        if parent_hop_id and _nonempty_str(hop.get("hop_id")) != parent_hop_id:
            continue
        if _normalized_target_key(hop.get("target_kind"), hop.get("target_value")) != parent_key:
            continue
        if (
            hop.get("review_only") is not True
            and hop.get("claim_bound") is True
            and hop.get("confirmed") is True
            and hop.get("status") in {"pending", "resolved"}
        ):
            return True
    return False


def _raw_chain_returns(report_payload: Mapping[str, Any]) -> list[object]:
    meta = report_payload.get("meta")
    if not isinstance(meta, Mapping) or CHAIN_META_KEY not in meta:
        return []
    chain = meta[CHAIN_META_KEY]
    if not isinstance(chain, Mapping) or chain.get("schema_version", SCHEMA_VERSION) != SCHEMA_VERSION:
        raise SubpoenaReturnError(SubpoenaReturnErrorCode.INVALID_REPORT)
    raw = chain.get("returns")
    if not isinstance(raw, list):
        raise SubpoenaReturnError(SubpoenaReturnErrorCode.INVALID_REPORT)
    return raw


def _chain_within_budget(
    returns: list[object], *, next_return: Mapping[str, Any] | None = None
) -> bool:
    next_hops = next_return.get("hops") if next_return is not None else None
    total_hops = len(next_hops) if isinstance(next_hops, list) else 0
    if total_hops > MAX_HOPS_PER_RETURN or len(returns) + (next_return is not None) > _MAX_CHAIN_RETURNS:
        return False
    for row in returns:
        hops = row.get("hops") if isinstance(row, Mapping) else None
        if isinstance(hops, list):
            if len(hops) > MAX_HOPS_PER_RETURN:
                return False
            total_hops += len(hops)
        if total_hops > _MAX_CHAIN_HOPS:
            return False
    return total_hops <= _MAX_CHAIN_HOPS


def _checked_chain_rows(
    report_payload: Mapping[str, Any], *, next_return: Mapping[str, Any] | None = None,
) -> list[Mapping[str, Any]]:
    rows = _raw_chain_returns(report_payload)
    if not _chain_within_budget(rows, next_return=next_return):
        raise SubpoenaReturnError(SubpoenaReturnErrorCode.CHAIN_BUDGET_EXCEEDED)
    if any(not isinstance(row, Mapping) for row in rows):
        raise SubpoenaReturnError(SubpoenaReturnErrorCode.INVALID_REPORT)
    return cast(list[Mapping[str, Any]], rows)


def _existing_chain_returns(report_payload: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return _checked_chain_rows(report_payload)


def _valid_recipient(value: object) -> str:
    text = _nonempty_str(value)
    if not text or any(marker in text for marker in _NON_RECIPIENT_MARKERS):
        return ""
    return text


def _evidence_items(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in value:
        if isinstance(item, str) and item.strip():
            text = item.strip()
            if text not in seen:
                seen.add(text)
                out.append(text)
    return out


def _ignored_self_assertions(manifest: Mapping[str, Any]) -> list[str]:
    found = [key for key in sorted(SELF_ASSERTION_FIELDS) if key in manifest]
    if manifest.get("status") == "complete":
        found.append("status=complete")
    return found


# ---------------------------------------------------------------------------
# Verification, offline application, and read-time projection.
# ---------------------------------------------------------------------------


def _checked_report_payload(
    report_payload: Mapping[str, Any], report_raw_bytes: bytes
) -> dict[str, Any]:
    import io

    from fxapk.core.json_io import read_json_stream_bounded

    try:
        with io.BytesIO(report_raw_bytes) as stream:
            parsed, _ = read_json_stream_bounded(
                stream, REPORT_JSON_MAX_BYTES, JSON_MAX_DEPTH
            )
    except Exception as exc:
        raise SubpoenaReturnError(SubpoenaReturnErrorCode.INVALID_REPORT) from exc

    if not isinstance(parsed, dict) or parsed != report_payload:
        raise SubpoenaReturnError(SubpoenaReturnErrorCode.INVALID_REPORT)
    return parsed


def _validate_public_manifest_budget(manifest: Mapping[str, Any]) -> None:
    """Bound Python mappings to the CLI's JSON resource envelope before source I/O."""
    remaining = MAX_MANIFEST_BYTES

    def spend(size: int) -> None:
        nonlocal remaining
        remaining -= size
        if remaining < 0:
            raise SubpoenaReturnError(SubpoenaReturnErrorCode.INVALID_MANIFEST)

    def walk(value: object, depth: int) -> None:
        if depth > JSON_MAX_DEPTH:
            raise SubpoenaReturnError(SubpoenaReturnErrorCode.INVALID_MANIFEST)
        if isinstance(value, Mapping):
            spend(2 + max(0, len(value) - 1))
            for key, item in value.items():
                if not isinstance(key, str):
                    raise SubpoenaReturnError(SubpoenaReturnErrorCode.INVALID_MANIFEST)
                spend(1)
                walk(key, depth)
                walk(item, depth + 1)
        elif isinstance(value, list):
            spend(2 + max(0, len(value) - 1))
            for item in value:
                walk(item, depth + 1)
        elif isinstance(value, str):
            if len(value) > remaining:
                raise SubpoenaReturnError(SubpoenaReturnErrorCode.INVALID_MANIFEST)
            spend(len(json.dumps(value, ensure_ascii=False).encode("utf-8")))
        elif value is None or type(value) in (bool, int, float):
            if isinstance(value, int) and value.bit_length() > 12_000:
                raise SubpoenaReturnError(SubpoenaReturnErrorCode.INVALID_MANIFEST)
            spend(len(json.dumps(value, allow_nan=False)))
        else:
            raise SubpoenaReturnError(SubpoenaReturnErrorCode.INVALID_MANIFEST)

    try:
        walk(manifest, 1)
    except (ValueError, OverflowError, RecursionError) as exc:
        raise SubpoenaReturnError(SubpoenaReturnErrorCode.INVALID_MANIFEST) from exc


def _parse_resolved_operator(container: Mapping[str, Any]) -> tuple[dict[str, Any] | None, bool]:
    """Parse optional validated ``resolved_operator`` / ``service_operator`` claim."""
    has_resolved = "resolved_operator" in container and container.get("resolved_operator") is not None
    has_service = "service_operator" in container and container.get("service_operator") is not None
    if not has_resolved and not has_service:
        return None, True
    raw = container.get("resolved_operator") if has_resolved else container.get("service_operator")
    if isinstance(raw, str):
        name = raw.strip()
        if not name:
            return None, False
        return {"name": name}, True
    if not isinstance(raw, Mapping):
        return None, False
    name = (
        _nonempty_str(raw.get("name"))
        or _nonempty_str(raw.get("entity_name"))
        or _nonempty_str(raw.get("subject"))
    )
    if not name:
        return None, False
    out: dict[str, Any] = {"name": name}
    for field in ("entity_id", "registration_no", "jurisdiction", "account_id", "contact"):
        val = _nonempty_str(raw.get(field))
        if val:
            out[field] = val
    raw_tk = raw.get("target_kind")
    raw_tv = raw.get("target_value")
    if raw_tk is not None or raw_tv is not None:
        t_key = _normalized_target_key(raw_tk, raw_tv)
        if t_key is None:
            return None, False
        out["target_kind"], out["target_value"] = t_key
    return out, True


def _parse_resolved_origin(container: Mapping[str, Any]) -> tuple[dict[str, Any] | None, bool]:
    """Parse optional validated ``resolved_origin`` claim (IP or domain)."""
    if "resolved_origin" not in container or container.get("resolved_origin") is None:
        return None, True
    raw = container.get("resolved_origin")
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None, False
        ip_key = _normalized_target_key("ip", text)
        if ip_key is not None:
            return {"kind": "ip", "value": ip_key[1], "ip": ip_key[1], "ips": [ip_key[1]]}, True
        dom_key = _normalized_target_key("domain", text)
        if dom_key is not None:
            return {"kind": "domain", "value": dom_key[1]}, True
        return None, False
    if not isinstance(raw, Mapping):
        return None, False
    kind_val: tuple[str, str] | None = None
    if raw.get("kind") is not None or raw.get("value") is not None:
        kind_val = _normalized_target_key(raw.get("kind"), raw.get("value"))
    elif raw.get("ip") is not None:
        kind_val = _normalized_target_key("ip", raw.get("ip"))
    elif isinstance(raw.get("ips"), list) and raw["ips"]:
        kind_val = _normalized_target_key("ip", raw["ips"][0])
    elif raw.get("domain") is not None:
        kind_val = _normalized_target_key("domain", raw.get("domain"))
    elif raw.get("host") is not None:
        kind_val = _normalized_target_key("domain", raw.get("host"))
    if kind_val is None:
        return None, False
    kind, val = kind_val
    ips: list[str] = []
    if kind == "ip":
        ips.append(val)
    raw_ips = raw.get("ips")
    if isinstance(raw_ips, list):
        for entry in raw_ips:
            norm_ip = _normalized_target_key("ip", entry)
            if norm_ip is None:
                return None, False
            if norm_ip[1] not in ips:
                ips.append(norm_ip[1])
    elif raw_ips is not None:
        return None, False
    out: dict[str, Any] = {"kind": kind, "value": val}
    if kind == "ip":
        out["ip"] = val
        out["ips"] = ips
    elif ips:
        out["ips"] = ips
    hosting = _nonempty_str(raw.get("hosting_provider")) or _nonempty_str(raw.get("provider"))
    if hosting:
        out["hosting_provider"] = hosting
    req_target = _valid_recipient(raw.get("request_target") or raw.get("where_to_request"))
    if req_target:
        out["request_target"] = req_target
    raw_tk = raw.get("target_kind")
    raw_tv = raw.get("target_value")
    if raw_tk is not None or raw_tv is not None:
        t_key = _normalized_target_key(raw_tk, raw_tv)
        if t_key is None:
            return None, False
        out["target_kind"], out["target_value"] = t_key
    return out, True


def _canonical_hop_claim(hop: Mapping[str, Any]) -> dict[str, Any]:
    initial_status = (
        _nonempty_str(hop.get("initial_status"))
        or _nonempty_str(hop.get("status"))
    ).lower()
    entry: dict[str, Any] = {
        "hop_id": _nonempty_str(hop.get("hop_id")),
        "target_kind": str(hop.get("target_kind") or "").strip().lower(),
        "target_value": _nonempty_str(hop.get("target_value")),
        "target_role": _nonempty_str(hop.get("target_role")) or "hosting_provider",
        "provider_hint": _nonempty_str(hop.get("provider_hint")),
        "where_to_request": _valid_recipient(hop.get("where_to_request")),
        "evidence_to_obtain": _evidence_items(hop.get("evidence_to_obtain")),
        "initial_status": initial_status,
        "manifest_confirmed": hop.get("manifest_confirmed") is True,
    }
    if isinstance(hop.get("resolved_operator"), Mapping):
        entry["resolved_operator"] = dict(hop["resolved_operator"])
    if isinstance(hop.get("resolved_origin"), Mapping):
        entry["resolved_origin"] = dict(hop["resolved_origin"])
    return entry


def _compute_claims_sha256(
    *,
    schema_version: str,
    return_id: str,
    case_id: str,
    sample_sha256: str,
    report_sha256: str,
    scope: str,
    issuing_provider: str,
    issuing_role: str,
    request_ref: str,
    received_at: str,
    custody_ref: str,
    chain_hop_index: int,
    parent_return_id: str | None,
    parent_hop_id: str | None,
    parent_target: Mapping[str, Any],
    next_hops: Sequence[Mapping[str, Any]],
    resolved_operator: Mapping[str, Any] | None,
    resolved_origin: Mapping[str, Any] | None,
    manifest_sha256: str,
    source_sha256: str,
) -> str:
    """Compute canonical SHA-256 sealing return claims, manifest digest, and source digest."""
    payload = {
        "schema_version": schema_version,
        "return_id": return_id,
        "case_id": case_id,
        "sample_sha256": sample_sha256.lower(),
        "report_sha256": report_sha256.lower(),
        "scope": scope,
        "issuing_provider": issuing_provider,
        "issuing_role": issuing_role,
        "request_ref": request_ref,
        "received_at": received_at,
        "custody_ref": custody_ref,
        "chain_hop_index": chain_hop_index,
        "parent_return_id": parent_return_id or None,
        "parent_hop_id": parent_hop_id or None,
        "target": {
            "kind": str(parent_target.get("kind") or "").strip().lower(),
            "value": _nonempty_str(parent_target.get("value")),
        },
        "next_hops": [_canonical_hop_claim(h) for h in next_hops],
        "resolved_operator": dict(resolved_operator) if isinstance(resolved_operator, Mapping) else None,
        "resolved_origin": dict(resolved_origin) if isinstance(resolved_origin, Mapping) else None,
        "manifest_sha256": manifest_sha256.lower(),
        "source_sha256": source_sha256.lower(),
    }
    encoded = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    return sha256_hex(encoded)


def _manifest_hop_parts(item: Mapping[str, Any]) -> tuple[str, str, str, bool]:
    raw_kind = item.get("target_kind")
    kind = raw_kind.lower() if isinstance(raw_kind, str) else ""
    value = _nonempty_str(item.get("target_value"))
    raw_status = item.get("status")
    status = raw_status.strip().lower() if isinstance(raw_status, str) else ""
    valid_target = bool(
        kind in VALID_TARGET_KINDS and value and endpoint_value_matches_kind(value, kind)
    )
    return kind, value, status if valid_target and status in VALID_HOP_STATUSES else "invalid", valid_target


def _valid_manifest_hop(item: object) -> bool:
    return isinstance(item, Mapping) and _manifest_hop_parts(item)[2] != "invalid"


def verify_subpoena_return(
    report_payload: Mapping[str, Any],
    report_raw_bytes: bytes,
    manifest_payload: Mapping[str, Any],
    *,
    manifest_dir: Path,
    expected_source_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify a local subpoena return manifest without mutating inputs or touching network."""
    _validate_public_manifest_budget(manifest_payload)
    checked_report_payload = _checked_report_payload(report_payload, report_raw_bytes)
    return _verify_subpoena_return_bound(
        checked_report_payload,
        report_raw_bytes,
        manifest_payload,
        manifest_dir=manifest_dir,
        expected_source_sha256=expected_source_sha256,
    )


def _verify_subpoena_return_bound(
    report_payload: Mapping[str, Any],
    report_raw_bytes: bytes,
    manifest_payload: Mapping[str, Any],
    *,
    manifest_dir: Path,
    expected_source_sha256: str | None = None,
    pinned_manifest_fd: int | None = None,
    pinned_manifest_windows_parent: WindowsDirectoryPin | None = None,
    blocked_source_ids: Sequence[os.stat_result] = (),
    manifest_raw_bytes: bytes | None = None,
) -> dict[str, Any]:
    issues: list[SubpoenaReturnErrorCode] = []
    incoming_hops = manifest_payload.get("hops")
    if isinstance(incoming_hops, list) and len(incoming_hops) > MAX_HOPS_PER_RETURN:
        raise SubpoenaReturnError(SubpoenaReturnErrorCode.TOO_MANY_HOPS)
    _checked_chain_rows(report_payload, next_return=manifest_payload)

    if manifest_payload.get("schema_version") != SCHEMA_VERSION:
        issues.append(SubpoenaReturnErrorCode.UNSUPPORTED_SCHEMA)

    # Raw manifest self-assertion fields are explicitly rejected and never confer trust.
    ignored_assertions = _ignored_self_assertions(manifest_payload)
    if ignored_assertions:
        issues.append(SubpoenaReturnErrorCode.SELF_ASSERTION_REJECTED)

    source_block = manifest_payload.get("source_file")
    source_path_raw = source_block.get("path") if isinstance(source_block, Mapping) else None
    declared_sha256 = source_block.get("sha256") if isinstance(source_block, Mapping) else None
    bytes_ok, actual_source_sha256, source_size, source_err, resolved_source = (
        _read_and_hash_local_source(
            manifest_dir,
            source_path_raw,
            declared_sha256,
            expected_source_sha256=expected_source_sha256,
            pinned_manifest_fd=pinned_manifest_fd,
            pinned_manifest_windows_parent=pinned_manifest_windows_parent,
            blocked_source_ids=blocked_source_ids,
        )
    )
    if source_err is not None:
        issues.append(source_err)

    raw_scope = manifest_payload.get("scope")
    scope_direct = raw_scope == EvidenceScope.CASE_EVIDENCE.value
    if not scope_direct:
        issues.append(SubpoenaReturnErrorCode.SCOPE_NOT_DIRECT)

    actual_report_sha256 = sha256_hex(report_raw_bytes)
    declared_report_sha256 = manifest_payload.get("report_sha256")
    report_hash_ok = _is_sha256(declared_report_sha256) and hmac.compare_digest(
        actual_report_sha256, cast(str, declared_report_sha256).lower()
    )

    meta = report_payload.get("meta")
    meta_map = meta if isinstance(meta, Mapping) else {}
    report_sample_sha = meta_map.get("sample_sha256")
    manifest_sample_sha = manifest_payload.get("sample_sha256")
    if _is_nonzero_sha256(report_sample_sha):
        sample_ok = _is_nonzero_sha256(manifest_sample_sha) and hmac.compare_digest(
            cast(str, report_sample_sha).lower(), cast(str, manifest_sample_sha).lower()
        )
    else:
        sample_ok = False
    sample_identity_bound = report_hash_ok and sample_ok

    raw_case_id = manifest_payload.get("case_id")
    raw_report_case_id = meta_map.get("case_id")
    try:
        case_id = normalize_case_id(raw_case_id) if isinstance(raw_case_id, str) else ""
        report_case_id = normalize_case_id(raw_report_case_id) if isinstance(raw_report_case_id, str) else ""
        case_id_ok = bool(case_id and case_id == report_case_id)
    except ValueError:
        case_id = ""
        case_id_ok = False

    prov = manifest_payload.get("provenance")
    prov_map = prov if isinstance(prov, Mapping) else {}
    raw_parent_kind = prov_map.get("parent_target_kind")
    parent_kind = raw_parent_kind.lower() if isinstance(raw_parent_kind, str) else ""
    parent_value = _nonempty_str(prov_map.get("parent_target_value"))
    parent_key = _normalized_target_key(raw_parent_kind, parent_value)

    return_id = _nonempty_str(manifest_payload.get("return_id"))
    existing_raw_ids = {
        _nonempty_str(item.get("return_id"))
        for item in _existing_chain_returns(report_payload)
        if _nonempty_str(item.get("return_id"))
    }
    projected_existing = project_subpoena_chain(report_payload)["returns"]
    existing_by_id = {
        _nonempty_str(item.get("return_id")): item
        for item in projected_existing
        if _nonempty_str(item.get("return_id"))
    }
    duplicate_return = bool(return_id and return_id in existing_raw_ids)
    if duplicate_return:
        issues.append(SubpoenaReturnErrorCode.DUPLICATE_RETURN_ID)

    raw_hop_index = prov_map.get("chain_hop_index")
    hop_index: int | None = None
    if type(raw_hop_index) is int and raw_hop_index >= 1:
        hop_index = raw_hop_index
    hop_index_ok = hop_index is not None
    parent_return_id = _nonempty_str(prov_map.get("parent_return_id"))
    raw_parent_hop_id = prov_map.get("parent_hop_id")
    parent_hop_id = _nonempty_str(raw_parent_hop_id)
    if hop_index == 1:
        parent_link_ok = not parent_return_id and not parent_hop_id
        parent_target_ok = (
            parent_key is not None
            and parent_key in _report_direct_root_targets(report_payload)
        )
    elif hop_index is not None and hop_index > 1:
        parent_rec = existing_by_id.get(parent_return_id)
        parent_hop_id_valid = raw_parent_hop_id is None or bool(parent_hop_id)
        parent_link_ok = (
            parent_hop_id_valid
            and parent_rec is not None
            and parent_rec.get("chain_hop_index") == hop_index - 1
            and parent_rec.get("report_bound") is True
            and parent_rec.get("source_bytes_verified") is True
            and parent_rec.get("scope") == EvidenceScope.CASE_EVIDENCE.value
            and parent_rec.get("provenance_valid") is True
            and parent_rec.get("claims_bound") is True
            and parent_rec.get("independently_authenticated") is True
            and parent_rec.get("review_only") is not True
            and parent_key is not None
            and _parent_has_eligible_hop(
                parent_rec,
                parent_key,
                parent_hop_id=parent_hop_id,
            )
        )
        parent_target_ok = parent_link_ok
    else:
        parent_link_ok = False
        parent_target_ok = False

    report_bound = (
        report_hash_ok and sample_ok and case_id_ok and parent_target_ok and parent_link_ok
    )
    if not report_bound:
        issues.append(SubpoenaReturnErrorCode.REPORT_BINDING_FAILED)

    issuing_provider = _nonempty_str(manifest_payload.get("issuing_provider"))
    issuing_role = str(manifest_payload.get("issuing_role") or "").strip().lower()
    request_ref = _nonempty_str(manifest_payload.get("request_ref"))
    received_at = _nonempty_str(manifest_payload.get("received_at"))
    custody_ref = _nonempty_str(prov_map.get("custody_ref"))
    provenance_valid = (
        bool(return_id)
        and bool(issuing_provider)
        and issuing_role in VALID_ISSUING_ROLES
        and bool(request_ref)
        and _is_offset_timestamp(received_at)
        and bool(custody_ref)
        and hop_index_ok
        and parent_link_ok
    )
    if not provenance_valid:
        issues.append(SubpoenaReturnErrorCode.PROVENANCE_INVALID)

    top_resolved_operator, top_op_ok = _parse_resolved_operator(manifest_payload)
    top_resolved_origin, top_orig_ok = _parse_resolved_origin(manifest_payload)

    raw_hops = manifest_payload.get("hops", [])
    if isinstance(raw_hops, list) and len(raw_hops) > MAX_HOPS_PER_RETURN:
        issues.append(SubpoenaReturnErrorCode.TOO_MANY_HOPS)
    hop_rows = raw_hops[:MAX_HOPS_PER_RETURN] if isinstance(raw_hops, list) else []
    parsed_hop_extras: list[tuple[dict[str, Any] | None, dict[str, Any] | None]] = []
    hop_extras_ok = True
    for row in hop_rows:
        if isinstance(row, Mapping):
            h_op, h_op_ok = _parse_resolved_operator(row)
            h_orig, h_orig_ok = _parse_resolved_origin(row)
            if not (h_op_ok and h_orig_ok):
                hop_extras_ok = False
            parsed_hop_extras.append((h_op, h_orig))
        else:
            parsed_hop_extras.append((None, None))
    valid_hop_collection = (
        isinstance(raw_hops, list)
        and all(_valid_manifest_hop(row) for row in hop_rows)
        and top_op_ok
        and top_orig_ok
        and hop_extras_ok
    )
    if not valid_hop_collection:
        issues.append(SubpoenaReturnErrorCode.INVALID_MANIFEST)

    # Restrict any explicit target_kind/target_value on resolved_operator / resolved_origin
    # strictly to this return's ancestor chain or its own hop targets (no cross-target overwrite).
    ancestor_chain_keys: set[tuple[str, str]] = set()
    if parent_key is not None:
        ancestor_chain_keys.add(parent_key)
    if parent_return_id and parent_return_id in existing_by_id:
        ancestor_chain_keys.update(
            _ancestor_targets_for_return(existing_by_id, existing_by_id[parent_return_id])
        )
    own_hop_keys: set[tuple[str, str]] = set()
    for row in hop_rows:
        if isinstance(row, Mapping):
            hk = _normalized_target_key(row.get("target_kind"), row.get("target_value"))
            if hk is not None:
                own_hop_keys.add(hk)
    allowed_top_targets = ancestor_chain_keys | own_hop_keys
    cross_target_violation = False
    for extra_claim in (top_resolved_operator, top_resolved_origin):
        if isinstance(extra_claim, Mapping) and ("target_kind" in extra_claim or "target_value" in extra_claim):
            exp_key = _normalized_target_key(extra_claim.get("target_kind"), extra_claim.get("target_value"))
            if exp_key is None or exp_key not in allowed_top_targets:
                cross_target_violation = True
    for idx, row in enumerate(hop_rows):
        if not isinstance(row, Mapping):
            continue
        hk = _normalized_target_key(row.get("target_kind"), row.get("target_value"))
        allowed_hop_targets = ancestor_chain_keys | ({hk} if hk is not None else set())
        h_op, h_orig = parsed_hop_extras[idx]
        for extra_claim in (h_op, h_orig):
            if isinstance(extra_claim, Mapping) and ("target_kind" in extra_claim or "target_value" in extra_claim):
                exp_key = _normalized_target_key(extra_claim.get("target_kind"), extra_claim.get("target_value"))
                if exp_key is None or exp_key not in allowed_hop_targets:
                    cross_target_violation = True
    if cross_target_violation:
        report_bound = False
        if SubpoenaReturnErrorCode.REPORT_BINDING_FAILED not in issues:
            issues.append(SubpoenaReturnErrorCode.REPORT_BINDING_FAILED)

    if manifest_raw_bytes is not None:
        manifest_sha256 = sha256_hex(manifest_raw_bytes)
    else:
        manifest_sha256 = sha256_hex(
            json.dumps(
                manifest_payload,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
        )

    locally_verified = (
        bytes_ok
        and _is_nonzero_sha256(actual_source_sha256)
        and _is_nonzero_sha256(actual_report_sha256)
        and _is_nonzero_sha256(manifest_sha256)
        and scope_direct
        and report_bound
        and provenance_valid
        and not duplicate_return
        and valid_hop_collection
        and not ignored_assertions
        and SubpoenaReturnErrorCode.UNSUPPORTED_SCHEMA not in issues
        and SubpoenaReturnErrorCode.TOO_MANY_HOPS not in issues
    )
    if locally_verified:
        claims_bound = True
        independently_authenticated = True
        trust_status = "hash_bound_verified"
        review_only = False
        review_reason = ""
    else:
        claims_bound = False
        independently_authenticated = False
        trust_status = "unverified"
        review_only = True
        review_reason = (
            "self_assertion_rejected: raw manifest self-assertion fields are not accepted"
            if ignored_assertions
            else (
                "local_verification_failed: return failed local integrity, binding, "
                "scope, or provenance checks"
            )
        )

    normalized_hops: list[dict[str, Any]] = []
    for idx, item in enumerate(hop_rows, 1):
        if not isinstance(item, Mapping):
            continue
        h_op, h_orig = parsed_hop_extras[idx - 1]
        hop_id = _nonempty_str(item.get("hop_id")) or f"hop-{idx}"
        t_kind, t_val, hop_status, target_valid = _manifest_hop_parts(item)
        manifest_confirmed = item.get("confirmed") is True
        hop_claim_bound = bool(claims_bound and target_valid)
        hop_authenticated = bool(
            independently_authenticated and claims_bound and hop_claim_bound
        )
        hop_confirmed = bool(manifest_confirmed and hop_authenticated)
        recipient = _valid_recipient(item.get("where_to_request"))
        ev_items = _evidence_items(item.get("evidence_to_obtain"))
        confirmed_pending = hop_is_confirmed_pending(
            return_bound=report_bound,
            bytes_verified=bytes_ok,
            scope_direct=scope_direct,
            provenance_valid=provenance_valid,
            hop_confirmed=hop_confirmed,
            hop_status=hop_status,
            target_valid=target_valid,
            has_recipient=bool(recipient),
            has_evidence_items=bool(ev_items),
        )
        direct_letter_ready = bool(confirmed_pending and hop_authenticated)
        actionability = assess_evidenced_actionability(
            {
                "kind": t_kind,
                "value": t_val,
                "where_to_request": recipient,
                "provider_hint": _nonempty_str(item.get("provider_hint")),
                "evidence_to_obtain": ev_items,
            },
            confirmed_subpoena_hop=direct_letter_ready,
            hop_independently_authenticated=hop_authenticated,
        )
        if not hop_authenticated and actionability.get("actionability") != "blocked":
            raw_gates = actionability.get("review_gates")
            review_gates: set[str] = (
                {g for g in raw_gates if isinstance(g, str)}
                if isinstance(raw_gates, list)
                else set()
            )
            review_gates.add("return_not_independently_authenticated")
            if bytes_ok:
                review_gates.add("digest_integrity_not_authenticity")
            if actionability.get("actionability") == "actionable_draft_ready":
                actionability["actionability"] = "review_required"
            elif (
                actionability.get("actionability") == "insufficient_evidence"
                and target_valid
                and bytes_ok
                and (bool(recipient) or bool(ev_items) or manifest_confirmed)
            ):
                actionability["actionability"] = "review_required"
            actionability["review_gates"] = sorted(review_gates)
        actionability.pop("review_priority", None)
        if (
            direct_letter_ready
            and bytes_ok
            and report_bound
            and case_id_ok
            and hop_claim_bound
            and hop_authenticated
            and actionability.get("actionability") == "review_required"
        ):
            from fxapk.core._rd5_actionability import advisory_priority

            priority = advisory_priority(
                jurisdiction=1,
                authenticated=bytes_ok and report_bound and hop_claim_bound and hop_authenticated,
                hop_depth=hop_index if hop_index is not None else 0,
            )
            if priority is not None:
                actionability["review_priority"] = priority
        hop_entry: dict[str, Any] = {
            "hop_id": hop_id,
            "target_kind": t_kind,
            "target_value": t_val,
            "target_role": _nonempty_str(item.get("target_role")) or "hosting_provider",
            "provider_hint": _nonempty_str(item.get("provider_hint")),
            "where_to_request": recipient,
            "evidence_to_obtain": ev_items,
            "initial_status": hop_status,
            "status": hop_status,
            "manifest_confirmed": manifest_confirmed,
            "confirmed": hop_confirmed,
            "claim_bound": hop_claim_bound,
            "confirmed_pending": confirmed_pending,
            "direct_letter_ready": direct_letter_ready,
            "review_only": not hop_authenticated,
            "review_reason": "" if hop_authenticated else review_reason,
            "evidenced_actionability": actionability,
        }
        if h_op is not None:
            hop_entry["resolved_operator"] = h_op
        if h_orig is not None:
            hop_entry["resolved_origin"] = h_orig
        normalized_hops.append(hop_entry)

    # Preserve the signed hop order and label only the human review order.
    ranked: list[tuple[int, int, dict[str, Any]]] = []
    for index, hop in enumerate(normalized_hops):
        priority = hop["evidenced_actionability"].get("review_priority")
        if isinstance(priority, dict) and type(score := priority.get("priority_score")) is int:
            ranked.append((-score, index, priority))
    ranked.sort(key=lambda row: (row[0], row[1]))
    for rank, (_, _, priority) in enumerate(ranked, 1):
        priority["review_rank"] = rank

    parent_target_dict = {
        "kind": parent_kind,
        "value": parent_value,
    }
    claims_sha256 = (
        _compute_claims_sha256(
            schema_version=SCHEMA_VERSION,
            return_id=return_id,
            case_id=case_id,
            sample_sha256=cast(str, report_sample_sha).lower(),
            report_sha256=actual_report_sha256,
            scope=EvidenceScope.CASE_EVIDENCE.value,
            issuing_provider=issuing_provider,
            issuing_role=issuing_role,
            request_ref=request_ref,
            received_at=received_at,
            custody_ref=custody_ref,
            chain_hop_index=hop_index if hop_index is not None else 0,
            parent_return_id=parent_return_id or None,
            parent_hop_id=parent_hop_id or None,
            parent_target=parent_target_dict,
            next_hops=normalized_hops,
            resolved_operator=top_resolved_operator,
            resolved_origin=top_resolved_origin,
            manifest_sha256=manifest_sha256,
            source_sha256=actual_source_sha256 or "",
        )
        if locally_verified and actual_source_sha256
        else ""
    )

    record: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "return_id": return_id,
        "case_id": case_id if case_id_ok else "",
        "case_binding": "matched_baseline" if case_id_ok else "unbound",
        "report_sha256": actual_report_sha256,
        "report_declared_sha256": (
            cast(str, declared_report_sha256).lower() if _is_sha256(declared_report_sha256) else None
        ),
        "sample_sha256": cast(str, report_sample_sha).lower() if sample_identity_bound else None,
        "sample_binding": "matched_baseline" if sample_identity_bound else "unbound",
        "scope": raw_scope if isinstance(raw_scope, str) else "",
        "issuing_provider": issuing_provider,
        "issuing_role": issuing_role,
        "request_ref": request_ref,
        "received_at": received_at,
        "custody_ref": custody_ref,
        "chain_hop_index": hop_index if hop_index is not None else 0,
        "parent_return_id": parent_return_id or None,
        "parent_hop_id": parent_hop_id or None,
        "parent_target": parent_target_dict,
        "source_path": source_path_raw if isinstance(source_path_raw, str) else "",
        "source_sha256": actual_source_sha256 or "",
        "source_declared_sha256": cast(str, declared_sha256).lower() if _is_sha256(declared_sha256) else None,
        "source_expected_sha256": expected_source_sha256.lower() if (
            expected_source_sha256 is not None and _is_sha256(expected_source_sha256)
        ) else None,
        "source_size_bytes": source_size,
        "manifest_sha256": manifest_sha256,
        "claims_sha256": claims_sha256,
        "source_bytes_verified": bytes_ok,
        "scope_direct": scope_direct,
        "report_bound": report_bound,
        "provenance_valid": provenance_valid,
        "trust_status": trust_status,
        "independently_authenticated": independently_authenticated,
        "claims_bound": claims_bound,
        "review_only": review_only,
        "review_reason": review_reason,
        "manifest_self_assertions_ignored": ignored_assertions,
        "locally_verified": locally_verified,
        "issues": [code.value for code in issues],
        "issue_codes": issues,
        "hops": normalized_hops,
        "resolved_source_path": resolved_source,
    }
    if top_resolved_operator is not None:
        record["resolved_operator"] = top_resolved_operator
    if top_resolved_origin is not None:
        record["resolved_origin"] = top_resolved_origin
    return record


def _recompute_chain_envelope(
    returns: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    return_count = len(returns)
    all_bound = all(item.get("report_bound") is True for item in returns)
    all_bytes = all(item.get("source_bytes_verified") is True for item in returns)
    all_scope = all(item.get("scope") == EvidenceScope.CASE_EVIDENCE.value for item in returns)
    all_prov = all(
        item.get("provenance_valid") is True and item.get("locally_verified") is True
        for item in returns
    )
    all_auth = all(
        item.get("independently_authenticated") is True and item.get("review_only") is not True
        for item in returns
    )
    all_claims_sealed = all(
        item.get("claims_bound") is True and _is_sha256(item.get("claims_sha256"))
        for item in returns
    )
    pending_count = 0
    confirmed_pending_count = 0
    for item in returns:
        raw_hops = item.get("hops")
        if not isinstance(raw_hops, list):
            continue
        for hop in raw_hops:
            if not isinstance(hop, Mapping):
                continue
            if hop.get("status") == "pending":
                pending_count += 1
            if (
                item.get("locally_verified") is True
                and item.get("claims_bound") is True
                and item.get("review_only") is not True
                and hop.get("confirmed_pending") is True
            ):
                confirmed_pending_count += 1
    status = evaluate_chain_status(
        return_count=return_count,
        all_bound=all_bound,
        all_bytes_verified=all_bytes,
        all_scope_direct=all_scope,
        all_provenance_valid=all_prov,
        all_independently_authenticated=all_auth,
        pending_hop_count=pending_count,
        all_claims_sealed=all_claims_sealed,
    )
    complete = can_complete_chain(
        return_count=return_count,
        all_bound=all_bound,
        all_bytes_verified=all_bytes,
        all_scope_direct=all_scope,
        all_provenance_valid=all_prov,
        all_independently_authenticated=all_auth,
        pending_hop_count=pending_count,
        all_claims_sealed=all_claims_sealed,
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "status": status,
        "chain_complete": complete,
        "return_count": return_count,
        "pending_hop_count": pending_count,
        "confirmed_pending_hop_count": confirmed_pending_count,
        "independently_authenticated": bool(return_count > 0 and all_auth and all_claims_sealed),
        "closure_promoted": False,
        "returns": [dict(item) for item in returns],
    }


_SUBPOENA_REASSESSMENT_GAPS = frozenset(
    {
        "Provider-return chain lacks independent authentication.",
        "Provider-return chain has pending hops or unverified records.",
    }
)
_SUBPOENA_REASSESSMENT_ACTIONS = frozenset(
    {
        "Independently authenticate the provider return and reassess closure.",
        "Complete pending subpoena-return hops and verify all return seals to close the chain.",
    }
)


def _is_origin_gap_text(text: str, target_values: set[str] | None = None) -> bool:
    low = text.lower()
    is_origin = (
        "origin is missing" in low
        or "origin missing" in low
        or "origin unresolved" in low
        or "源站缺失" in text
        or "源站未确认" in text
        or "未确认源站" in text
        or "origin_missing" in low
        or low.strip() == "origin"
    )
    if not is_origin:
        return False
    if not target_values:
        return True
    if any(val and val.lower() in low for val in target_values):
        return True
    return ":" not in text and "：" not in text


def _closure_gates_satisfied(closure: Mapping[str, Any]) -> bool:
    """True iff closure has non-fatal status, zero remaining gaps, and satisfied target layers."""
    if closure.get("status") not in {"partial", "complete"}:
        return False
    raw_gaps = closure.get("gaps")
    if isinstance(raw_gaps, list) and any(isinstance(g, str) and g.strip() for g in raw_gaps):
        return False
    raw_targets = closure.get("targets")
    if isinstance(raw_targets, list):
        for target in raw_targets:
            if not isinstance(target, Mapping):
                continue
            if target.get("status") in {"failed", "missing"}:
                return False
            t_gaps = target.get("gaps")
            if isinstance(t_gaps, list) and any(isinstance(g, str) and g.strip() for g in t_gaps):
                return False
            origin = target.get("origin")
            if isinstance(origin, Mapping) and origin.get("required") is True:
                if origin.get("status") not in {"confirmed", "complete"}:
                    return False
            layers = target.get("layers")
            if isinstance(layers, Mapping):
                for core_layer in (
                    "runtime_evidence",
                    "resource_registration",
                    "bgp_announcement",
                    "hosting_delivery",
                    "request_target",
                ):
                    layer = layers.get(core_layer)
                    if not isinstance(layer, Mapping):
                        continue
                    l_status = layer.get("status")
                    if l_status in {"missing", "failed"}:
                        return False
                    if core_layer == "request_target" and l_status != "complete":
                        return False
    return True


def _fail_closed_persisted_return(
    item: Mapping[str, Any],
    *,
    review_reason: str,
    return_next_steps: Sequence[str],
    preserve_history: bool = False,
) -> dict[str, Any]:
    """Fail-closed normalization for an unverified, forged, or tampered persisted return."""
    return_id = _nonempty_str(item.get("return_id"))
    raw_hop_index = item.get("chain_hop_index")
    hop_index = raw_hop_index if type(raw_hop_index) is int and raw_hop_index >= 1 else 0
    parent_return_id = _nonempty_str(item.get("parent_return_id"))
    parent_hop_id = _nonempty_str(item.get("parent_hop_id"))
    parent_target = item.get("parent_target")
    p_kind = (
        str(parent_target.get("kind") or "").strip().lower()
        if isinstance(parent_target, Mapping)
        else ""
    )
    p_val = _nonempty_str(parent_target.get("value")) if isinstance(parent_target, Mapping) else ""
    raw_scope_val = item.get("scope")
    raw_scope = raw_scope_val.strip() if isinstance(raw_scope_val, str) else ""
    projected_scope = (
        EvidenceScope.LEGACY_UNSPECIFIED.value
        if raw_scope.lower() == EvidenceScope.CASE_EVIDENCE.value or preserve_history
        else raw_scope
    )

    projected_hops: list[dict[str, Any]] = []
    raw_hops = item.get("hops")
    for idx, hop in enumerate(
        raw_hops[:MAX_HOPS_PER_RETURN] if isinstance(raw_hops, list) else (), 1
    ):
        if not isinstance(hop, Mapping):
            continue
        hop_id = _nonempty_str(hop.get("hop_id")) or f"hop-{idx}"
        t_kind = str(hop.get("target_kind") or "").strip().lower()
        t_val = _nonempty_str(hop.get("target_value"))
        target_valid = (
            t_kind in VALID_TARGET_KINDS
            and bool(t_val)
            and endpoint_value_matches_kind(t_val, t_kind)
        )
        raw_hop_status = hop.get("status")
        hop_status = (
            raw_hop_status.strip().lower()
            if isinstance(raw_hop_status, str) and raw_hop_status.strip()
            else ("unverified" if preserve_history else "invalid")
        )
        if hop_status not in VALID_HOP_STATUSES:
            hop_status = "unverified" if preserve_history else "invalid"
        hop_confirmed = hop.get("confirmed") is True
        recipient = _valid_recipient(hop.get("where_to_request"))
        ev_items = _evidence_items(hop.get("evidence_to_obtain"))
        hop_next_steps = [
            (
                "re-verify the stored subpoena return manifest and local source "
                "file SHA-256 against the baseline report"
            ),
            "human-review this hop before authorizing any next-hop subpoena letter draft",
        ]
        if not target_valid:
            hop_next_steps.append(
                "verify that the hop target kind and value are well-formed during human review"
            )
        if hop_status == "pending" and (not recipient or not ev_items):
            hop_next_steps.append(
                "confirm the legal recipient and requested evidence items before drafting"
            )
        entry: dict[str, Any] = {
            "hop_id": hop_id,
            "target_kind": t_kind,
            "target_value": t_val,
            "target_role": _nonempty_str(hop.get("target_role")) or "hosting_provider",
            "provider_hint": _nonempty_str(hop.get("provider_hint")),
            "where_to_request": recipient,
            "evidence_to_obtain": ev_items,
            "status": hop_status,
            "manifest_confirmed": hop.get("manifest_confirmed") is True,
            "confirmed": False,
            "reported_confirmed": hop_confirmed,
            "claim_bound": False,
            "confirmed_pending": False,
            "direct_letter_ready": False,
            "review_only": True,
            "review_reason": review_reason,
            "next_steps": hop_next_steps,
        }
        projected_hops.append(entry)

    rec: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "return_id": return_id,
        "issuing_provider": _nonempty_str(item.get("issuing_provider")),
        "issuing_role": str(item.get("issuing_role") or "").strip().lower(),
        "request_ref": _nonempty_str(item.get("request_ref")),
        "received_at": _nonempty_str(item.get("received_at")),
        "custody_ref": _nonempty_str(item.get("custody_ref")),
        "chain_hop_index": hop_index,
        "parent_return_id": parent_return_id or None,
        "parent_hop_id": parent_hop_id or None,
        "parent_target": {"kind": p_kind, "value": p_val},
        "scope": projected_scope,
        "scope_direct": False,
        "report_sha256": str(item.get("report_sha256") or ""),
        "source_sha256": str(item.get("source_sha256") or ""),
        "locally_verified": False,
        "source_bytes_verified": False,
        "report_bound": False,
        "provenance_valid": False,
        "reported_provenance_valid": item.get("provenance_valid") is True,
        "claims_bound": False,
        "trust_status": "unverified",
        "independently_authenticated": False,
        "review_only": True,
        "review_reason": review_reason,
        "next_steps": list(return_next_steps),
        "hops": projected_hops,
    }
    if preserve_history:
        for text_key in ("case_id", "sample_sha256", "source_path"):
            if isinstance(item.get(text_key), str):
                rec[text_key] = item[text_key]
        for digest_key in (
            "source_declared_sha256",
            "source_expected_sha256",
            "manifest_sha256",
            "report_declared_sha256",
        ):
            raw_digest = item.get(digest_key)
            if _is_sha256(raw_digest):
                rec[digest_key] = cast(str, raw_digest).lower()
        known_issues = {code.value for code in SubpoenaReturnErrorCode}
        old_issues = item.get("issues")
        if isinstance(old_issues, list):
            rec["issues"] = sorted(
                {code for code in old_issues if isinstance(code, str) and code in known_issues}
            )
        if type(item.get("source_size_bytes")) is int:
            rec["source_size_bytes"] = item["source_size_bytes"]
        keys = ("locally_verified", "report_bound", "source_bytes_verified", "provenance_valid")
        reported = item.get("reported_verification")
        receipt = reported if isinstance(reported, Mapping) else item
        historical: dict[str, Any] = {
            key: receipt[key] for key in keys if type(receipt.get(key)) is bool
        }
        for key in ("case_binding", "sample_binding"):
            if receipt.get(key) in ("matched_baseline", "unbound"):
                historical[key] = receipt[key]
        rec["reported_verification"] = historical
    return rec


def _derive_verified_hop_actionability(
    *,
    target_kind: str,
    target_value: str,
    recipient: str,
    provider_hint: str,
    evidence_items: list[str],
    direct_letter_ready: bool,
    hop_index: int,
) -> dict[str, Any]:
    """Deterministically derive ``evidenced_actionability`` for a verified sealed hop."""
    actionability = assess_evidenced_actionability(
        {
            "kind": target_kind,
            "value": target_value,
            "where_to_request": recipient,
            "provider_hint": provider_hint,
            "evidence_to_obtain": evidence_items,
        },
        confirmed_subpoena_hop=direct_letter_ready,
        hop_independently_authenticated=True,
    )
    actionability.pop("review_priority", None)
    if direct_letter_ready and actionability.get("actionability") == "review_required":
        from fxapk.core._rd5_actionability import advisory_priority

        priority = advisory_priority(
            jurisdiction=1,
            authenticated=True,
            hop_depth=hop_index,
        )
        if priority is not None:
            actionability["review_priority"] = priority
    return actionability


def _assign_hop_review_ranks(hops: Sequence[dict[str, Any]]) -> None:
    ranked: list[tuple[int, int, dict[str, Any]]] = []
    for index, hop in enumerate(hops):
        act = hop.get("evidenced_actionability")
        if not isinstance(act, dict):
            continue
        priority = act.get("review_priority")
        if isinstance(priority, dict) and type(score := priority.get("priority_score")) is int:
            ranked.append((-score, index, priority))
    ranked.sort(key=lambda row: (row[0], row[1]))
    for rank, (_, _, priority) in enumerate(ranked, 1):
        priority["review_rank"] = rank


def _report_direct_root_targets_from_any(report: object) -> set[tuple[str, str]]:
    if isinstance(report, Mapping):
        return _report_direct_root_targets(report)
    if hasattr(report, "endpoints") or hasattr(report, "leads"):
        return _report_direct_root_targets(_to_jsonable(report))
    return set()


def _verify_persisted_chain(
    raw_returns: Sequence[Mapping[str, Any]],
    *,
    report_case_id: str,
    report_sample_sha: str,
    root_targets: set[tuple[str, str]] | None,
    preserve_history: bool = False,
) -> list[dict[str, Any]]:
    """Verify persisted return envelopes by canonical ``claims_sha256`` seal and linkage.

    Valid sealed returns retain ``locally_verified=True``, ``claims_bound=True``,
    ``independently_authenticated=True``, ``review_only=False``; forged, unsealed,
    or tampered envelopes fail closed to ``review_only=True``.
    """
    untrusted_reason = (
        "untrusted_report_only_projection: stored return lacks valid hash-bound "
        "claims_sha256 seal or failed chain/linkage verification"
    )
    return_next_steps = [
        (
            "re-verify the subpoena return manifest and local source file SHA-256 "
            "against the baseline report before drafting any next-hop letter"
        ),
        (
            "confirm chain provenance, custody reference, and direct case_evidence "
            "scope through human review"
        ),
    ]

    # Pass 1: verify individual return seals, report binding, and parent-child structure.
    candidates: list[dict[str, Any] | None] = [None] * len(raw_returns)
    verified_by_id: dict[str, dict[str, Any]] = {}

    for idx, item in enumerate(raw_returns):
        return_id = _nonempty_str(item.get("return_id"))
        raw_hop_index = item.get("chain_hop_index")
        hop_index = raw_hop_index if type(raw_hop_index) is int and raw_hop_index >= 1 else None
        parent_return_id = _nonempty_str(item.get("parent_return_id"))
        parent_hop_id = _nonempty_str(item.get("parent_hop_id"))
        parent_target = item.get("parent_target")
        p_kind = (
            str(parent_target.get("kind") or "").strip().lower()
            if isinstance(parent_target, Mapping)
            else ""
        )
        p_val = (
            _nonempty_str(parent_target.get("value"))
            if isinstance(parent_target, Mapping)
            else ""
        )
        parent_key = _normalized_target_key(p_kind, p_val)

        stored_case_raw = item.get("case_id")
        try:
            stored_case = normalize_case_id(stored_case_raw) if isinstance(stored_case_raw, str) else ""
        except ValueError:
            stored_case = ""
        stored_sample = item.get("sample_sha256")
        stored_report_sha = item.get("report_sha256")
        stored_source_sha = item.get("source_sha256")
        stored_manifest_sha = item.get("manifest_sha256")
        stored_claims_sha = item.get("claims_sha256")

        issuing_provider = _nonempty_str(item.get("issuing_provider"))
        issuing_role = str(item.get("issuing_role") or "").strip().lower()
        request_ref = _nonempty_str(item.get("request_ref"))
        received_at = _nonempty_str(item.get("received_at"))
        custody_ref = _nonempty_str(item.get("custody_ref"))

        flags_ok = (
            item.get("schema_version", SCHEMA_VERSION) == SCHEMA_VERSION
            and item.get("trust_status") == "hash_bound_verified"
            and item.get("locally_verified") is True
            and item.get("source_bytes_verified") is True
            and item.get("report_bound") is True
            and item.get("provenance_valid") is True
            and item.get("claims_bound") is True
            and item.get("independently_authenticated") is True
            and item.get("review_only") is False
            and item.get("scope") == EvidenceScope.CASE_EVIDENCE.value
            and bool(return_id)
            and return_id not in verified_by_id
            and bool(report_case_id)
            and stored_case == report_case_id
            and _is_nonzero_sha256(report_sample_sha)
            and _is_nonzero_sha256(stored_sample)
            and hmac.compare_digest(cast(str, stored_sample).lower(), report_sample_sha.lower())
            and _is_nonzero_sha256(stored_report_sha)
            and _is_nonzero_sha256(stored_source_sha)
            and _is_nonzero_sha256(stored_manifest_sha)
            and _is_nonzero_sha256(stored_claims_sha)
            and bool(issuing_provider)
            and issuing_role in VALID_ISSUING_ROLES
            and bool(request_ref)
            and _is_offset_timestamp(received_at)
            and bool(custody_ref)
            and hop_index is not None
            and parent_key is not None
        )
        if not flags_ok or hop_index is None or parent_key is None:
            continue

        if hop_index == 1:
            parent_link_ok = (
                not parent_return_id
                and not parent_hop_id
                and (root_targets is None or parent_key in root_targets)
            )
        else:
            parent_rec = verified_by_id.get(parent_return_id)
            parent_link_ok = (
                parent_rec is not None
                and parent_rec.get("chain_hop_index") == hop_index - 1
                and _parent_has_eligible_hop(
                    parent_rec, parent_key, parent_hop_id=parent_hop_id
                )
            )
        if not parent_link_ok:
            continue

        top_op, top_op_ok = _parse_resolved_operator(item)
        top_orig, top_orig_ok = _parse_resolved_origin(item)
        if not (top_op_ok and top_orig_ok):
            continue

        raw_hops = item.get("hops")
        if not isinstance(raw_hops, list) or len(raw_hops) > MAX_HOPS_PER_RETURN:
            continue
        rebuilt_hops: list[dict[str, Any]] = []
        hops_ok = True
        for h_idx, hop in enumerate(raw_hops, 1):
            if not isinstance(hop, Mapping):
                hops_ok = False
                break
            t_kind, t_val, hop_status, target_valid = _manifest_hop_parts(hop)
            if not target_valid or hop_status not in VALID_HOP_STATUSES:
                hops_ok = False
                break
            raw_init = hop.get("initial_status")
            init_status = (
                raw_init.strip().lower()
                if isinstance(raw_init, str) and raw_init.strip()
                else hop_status
            )
            if init_status not in VALID_HOP_STATUSES:
                hops_ok = False
                break
            h_op, h_op_ok = _parse_resolved_operator(hop)
            h_orig, h_orig_ok = _parse_resolved_origin(hop)
            if not (h_op_ok and h_orig_ok):
                hops_ok = False
                break
            hop_id = _nonempty_str(hop.get("hop_id")) or f"hop-{h_idx}"
            manifest_confirmed = hop.get("manifest_confirmed") is True
            recipient = _valid_recipient(hop.get("where_to_request"))
            ev_items = _evidence_items(hop.get("evidence_to_obtain"))
            confirmed_pending = hop_is_confirmed_pending(
                return_bound=True,
                bytes_verified=True,
                scope_direct=True,
                provenance_valid=True,
                hop_confirmed=manifest_confirmed,
                hop_status=hop_status,
                target_valid=target_valid,
                has_recipient=bool(recipient),
                has_evidence_items=bool(ev_items),
            )
            hop_copy: dict[str, Any] = {
                "hop_id": hop_id,
                "target_kind": t_kind,
                "target_value": t_val,
                "target_role": _nonempty_str(hop.get("target_role")) or "hosting_provider",
                "provider_hint": _nonempty_str(hop.get("provider_hint")),
                "where_to_request": recipient,
                "evidence_to_obtain": ev_items,
                "initial_status": init_status,
                "status": hop_status,
                "manifest_confirmed": manifest_confirmed,
                "confirmed": manifest_confirmed,
                "reported_confirmed": manifest_confirmed,
                "claim_bound": True,
                "confirmed_pending": confirmed_pending,
                "direct_letter_ready": confirmed_pending,
                "review_only": False,
                "review_reason": "",
                "next_steps": [],
                "evidenced_actionability": _derive_verified_hop_actionability(
                    target_kind=t_kind,
                    target_value=t_val,
                    recipient=recipient,
                    provider_hint=_nonempty_str(hop.get("provider_hint")),
                    evidence_items=ev_items,
                    direct_letter_ready=confirmed_pending,
                    hop_index=hop_index,
                ),
            }
            resolved_by = _nonempty_str(hop.get("resolved_by_return_id"))
            if resolved_by:
                hop_copy["resolved_by_return_id"] = resolved_by
            if h_op is not None:
                hop_copy["resolved_operator"] = h_op
            if h_orig is not None:
                hop_copy["resolved_origin"] = h_orig
            rebuilt_hops.append(hop_copy)
        if not hops_ok:
            continue
        _assign_hop_review_ranks(rebuilt_hops)

        expected_claims_sha = _compute_claims_sha256(
            schema_version=SCHEMA_VERSION,
            return_id=return_id,
            case_id=stored_case,
            sample_sha256=cast(str, stored_sample).lower(),
            report_sha256=cast(str, stored_report_sha).lower(),
            scope=EvidenceScope.CASE_EVIDENCE.value,
            issuing_provider=issuing_provider,
            issuing_role=issuing_role,
            request_ref=request_ref,
            received_at=received_at,
            custody_ref=custody_ref,
            chain_hop_index=hop_index,
            parent_return_id=parent_return_id or None,
            parent_hop_id=parent_hop_id or None,
            parent_target={"kind": p_kind, "value": p_val},
            next_hops=rebuilt_hops,
            resolved_operator=top_op,
            resolved_origin=top_orig,
            manifest_sha256=cast(str, stored_manifest_sha).lower(),
            source_sha256=cast(str, stored_source_sha).lower(),
        )
        if not hmac.compare_digest(expected_claims_sha, cast(str, stored_claims_sha).lower()):
            continue

        verified_rec: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "return_id": return_id,
            "case_id": stored_case,
            "case_binding": "matched_baseline",
            "sample_sha256": cast(str, stored_sample).lower(),
            "sample_binding": "matched_baseline",
            "issuing_provider": issuing_provider,
            "issuing_role": issuing_role,
            "request_ref": request_ref,
            "received_at": received_at,
            "custody_ref": custody_ref,
            "chain_hop_index": hop_index,
            "parent_return_id": parent_return_id or None,
            "parent_hop_id": parent_hop_id or None,
            "parent_target": {"kind": p_kind, "value": p_val},
            "scope": EvidenceScope.CASE_EVIDENCE.value,
            "scope_direct": True,
            "report_sha256": cast(str, stored_report_sha).lower(),
            "source_sha256": cast(str, stored_source_sha).lower(),
            "manifest_sha256": cast(str, stored_manifest_sha).lower(),
            "claims_sha256": expected_claims_sha,
            "source_path": str(item.get("source_path") or ""),
            "source_bytes_verified": True,
            "report_bound": True,
            "provenance_valid": True,
            "reported_provenance_valid": True,
            "locally_verified": True,
            "claims_bound": True,
            "trust_status": "hash_bound_verified",
            "independently_authenticated": True,
            "review_only": False,
            "review_reason": "",
            "next_steps": [],
            "hops": rebuilt_hops,
        }
        if type(item.get("source_size_bytes")) is int:
            verified_rec["source_size_bytes"] = item["source_size_bytes"]
        for digest_key in ("source_declared_sha256", "source_expected_sha256", "report_declared_sha256"):
            raw_d = item.get(digest_key)
            if _is_sha256(raw_d):
                verified_rec[digest_key] = cast(str, raw_d).lower()
        if top_op is not None:
            verified_rec["resolved_operator"] = top_op
        if top_orig is not None:
            verified_rec["resolved_origin"] = top_orig
        candidates[idx] = verified_rec
        verified_by_id[return_id] = verified_rec

    # Pass 2: verify every persisted pending -> resolved hop transition is backed
    # by a verified child return in the same chain (prevents manual JSON editing).
    changed = True
    while changed:
        changed = False
        for idx, cand in enumerate(candidates):
            if cand is None:
                continue
            ret_id = cand["return_id"]
            hop_idx = cand["chain_hop_index"]
            parent_ret_id = cand.get("parent_return_id")
            # Check parent is still verified for hop_index > 1.
            if hop_idx > 1 and (not parent_ret_id or parent_ret_id not in verified_by_id):
                candidates[idx] = None
                verified_by_id.pop(ret_id, None)
                changed = True
                continue
            # Check hop status transitions.
            for hop in cand["hops"]:
                init_st = hop.get("initial_status")
                cur_st = hop.get("status")
                if cur_st == init_st:
                    continue
                if init_st != "pending" or cur_st != "resolved":
                    candidates[idx] = None
                    verified_by_id.pop(ret_id, None)
                    changed = True
                    break
                resolver_id = _nonempty_str(hop.get("resolved_by_return_id"))
                resolver = verified_by_id.get(resolver_id)
                hop_key = _normalized_target_key(hop.get("target_kind"), hop.get("target_value"))
                res_pt = resolver.get("parent_target") if isinstance(resolver, Mapping) else None
                res_key = (
                    _normalized_target_key(res_pt.get("kind"), res_pt.get("value"))
                    if isinstance(res_pt, Mapping)
                    else None
                )
                res_hop_id = _nonempty_str(resolver.get("parent_hop_id")) if isinstance(resolver, Mapping) else ""
                valid_resolution = (
                    resolver is not None
                    and resolver.get("parent_return_id") == ret_id
                    and resolver.get("chain_hop_index") == hop_idx + 1
                    and hop_key is not None
                    and res_key == hop_key
                    and (not res_hop_id or res_hop_id == hop.get("hop_id"))
                )
                if not valid_resolution:
                    candidates[idx] = None
                    verified_by_id.pop(ret_id, None)
                    changed = True
                    break

    output: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_returns):
        cand = candidates[idx]
        if cand is not None:
            output.append(cand)
        else:
            output.append(
                _fail_closed_persisted_return(
                    item,
                    review_reason=untrusted_reason,
                    return_next_steps=return_next_steps,
                    preserve_history=preserve_history,
                )
            )
    return output


def apply_subpoena_reassessment_gate(
    meta: Mapping[str, Any],
    closure: dict[str, Any],
    *,
    report: object | None = None,
    root_targets: set[tuple[str, str]] | None = None,
) -> None:
    """Enforce sound conditional closure gating against ``meta.subpoena_return_chain``.

    - Incomplete, pending, unverified, or tampered chains downgrade ``complete`` to
      ``partial`` and require reassessment.
    - Verified hash-bound complete chains with zero pending hops clear subpoena
      reassessment gaps and promote ``partial -> complete`` iff all closure gates pass
      and hop-1 parent targets bind to actual direct targets in the report.
    """
    if CHAIN_META_KEY not in meta:
        return
    chain_raw = meta.get(CHAIN_META_KEY)
    raw_returns = chain_raw.get("returns") if isinstance(chain_raw, Mapping) else None
    raw_case = meta.get("case_id")
    try:
        report_case_id = normalize_case_id(raw_case) if isinstance(raw_case, str) else ""
    except ValueError:
        report_case_id = ""
    raw_sample = meta.get("sample_sha256")
    report_sample_sha = cast(str, raw_sample).lower() if _is_nonzero_sha256(raw_sample) else ""

    if root_targets is None:
        resolved_roots = (
            _report_direct_root_targets_from_any(report) if report is not None else set()
        )
    else:
        resolved_roots = root_targets

    chain_complete = False
    has_pending_or_unverified = True
    if (
        isinstance(chain_raw, Mapping)
        and chain_raw.get("schema_version", SCHEMA_VERSION) == SCHEMA_VERSION
        and isinstance(raw_returns, list)
        and raw_returns
        and all(isinstance(r, Mapping) for r in raw_returns)
        and _chain_within_budget(raw_returns)
    ):
        verified_returns = _verify_persisted_chain(
            cast(list[Mapping[str, Any]], raw_returns),
            report_case_id=report_case_id,
            report_sample_sha=report_sample_sha,
            root_targets=resolved_roots,
        )
        envelope = _recompute_chain_envelope(verified_returns)
        chain_complete = bool(envelope["chain_complete"])
        has_pending_or_unverified = bool(
            envelope["pending_hop_count"] > 0 or not chain_complete
        )

    old_status = closure.get("status")
    old_str = str(old_status).strip() if isinstance(old_status, str) else None

    if chain_complete and not has_pending_or_unverified:
        for field, stale in (
            ("gaps", _SUBPOENA_REASSESSMENT_GAPS),
            ("next_actions", _SUBPOENA_REASSESSMENT_ACTIONS),
        ):
            previous = closure.get(field)
            if isinstance(previous, list):
                closure[field] = [item for item in previous if item not in stale]
        gates_ok = _closure_gates_satisfied(closure)
        new_status = project_closure_after_return(
            old_str,
            chain_complete=True,
            has_pending_or_unverified=False,
            closure_gates_satisfied=gates_ok,
        )
        if new_status is not None:
            closure["status"] = new_status
        closure["subpoena_return_reassessment_required"] = False
        if isinstance(chain_raw, dict) and old_str == "partial" and closure.get("status") == "complete":
            chain_raw["closure_promoted"] = True
        return

    new_status = project_closure_after_return(
        old_str,
        chain_complete=False,
        has_pending_or_unverified=True,
        closure_gates_satisfied=False,
    )
    if new_status is not None:
        closure["status"] = new_status
    closure["subpoena_return_reassessment_required"] = True
    for field, note in (
        ("gaps", "Provider-return chain lacks independent authentication."),
        ("next_actions", "Independently authenticate the provider return and reassess closure."),
    ):
        previous = closure.get(field)
        entries = list(previous) if isinstance(previous, list) else []
        if note not in entries:
            entries.append(note)
        closure[field] = entries


def _upsert_subpoena_endpoint(
    endpoints: list[dict[str, Any]],
    *,
    kind: str,
    value: str,
    evidence_dict: dict[str, Any],
) -> dict[str, Any]:
    from fxapk.core.origin_projection import upsert_evidence_ref

    target_key = _normalized_target_key(kind, value)
    for ep in endpoints:
        if not isinstance(ep, dict):
            continue
        if _normalized_target_key(ep.get("kind"), ep.get("value")) == target_key:
            enr = ep.get("enrichment")
            if not isinstance(enr, dict):
                enr = {}
                ep["enrichment"] = enr
            ev_list = ep.get("evidences")
            if not isinstance(ev_list, list):
                ev_list = []
                ep["evidences"] = ev_list
            upsert_evidence_ref(ev_list, evidence_dict)
            return ep
    new_ep: dict[str, Any] = _to_jsonable(
        Endpoint(kind=kind, value=value, evidences=[])
    )
    new_ep["evidences"] = [copy.deepcopy(evidence_dict)]
    new_ep["enrichment"] = {}
    endpoints.append(new_ep)
    return new_ep


def _upsert_subpoena_lead(
    leads: list[dict[str, Any]],
    *,
    kind: str,
    value: str,
    where_to_request: str,
    evidence_to_obtain: list[str],
    reason: str,
    evidence_dict: dict[str, Any],
) -> None:
    from fxapk.core.origin_projection import (
        is_verified_downstream_evidence,
        promote_verified_downstream_lead,
        upsert_evidence_ref,
    )

    cat = LeadCategory.IP if kind == "ip" else LeadCategory.DOMAIN
    target_key = _normalized_target_key(kind, value)
    verified = is_verified_downstream_evidence(evidence_dict)
    for lead in leads:
        if not isinstance(lead, dict):
            continue
        if _normalized_target_key(lead.get("category"), lead.get("value")) == target_key:
            if where_to_request and not _nonempty_str(lead.get("where_to_request")):
                lead["where_to_request"] = where_to_request
            if evidence_to_obtain:
                existing_items = _evidence_items(lead.get("evidence_to_obtain"))
                for item in evidence_to_obtain:
                    if item not in existing_items:
                        existing_items.append(item)
                lead["evidence_to_obtain"] = existing_items
            if verified:
                promote_verified_downstream_lead(lead, evidence_dict)
            else:
                refs = lead.get("source_refs")
                if not isinstance(refs, list):
                    refs = []
                    lead["source_refs"] = refs
                upsert_evidence_ref(refs, evidence_dict)
            return
    if verified:
        new_lead = _to_jsonable(
            Lead(
                category=cat,
                value=value,
                confidence=Confidence.HIGH,
                notes=reason,
                advice="建议调证",
                base_advice="建议调证",
                where_to_request=where_to_request,
                evidence_to_obtain=list(evidence_to_obtain),
                source_refs=[],
            )
        )
        promote_verified_downstream_lead(new_lead, evidence_dict)
    else:
        new_lead = _to_jsonable(
            Lead(
                category=cat,
                value=value,
                confidence=Confidence.LOW,
                notes=reason,
                advice="待核",
                base_advice="待核",
                where_to_request=where_to_request,
                evidence_to_obtain=list(evidence_to_obtain),
                source_refs=[],
            )
        )
        new_lead["source_refs"] = [copy.deepcopy(evidence_dict)]
    leads.append(new_lead)


def _refresh_endpoint_attribution(ep: dict[str, Any]) -> None:
    from fxapk.core.attribution import (
        build_endpoint_attribution,
        is_edge_layer,
        resolve_service_operator,
    )

    kind = str(ep.get("kind") or "").strip().lower()
    value = _nonempty_str(ep.get("value"))
    enr = ep.get("enrichment")
    if not kind or not value or not isinstance(enr, dict):
        return
    existing = enr.get("attribution")
    if isinstance(existing, dict):
        op = resolve_service_operator(enr, host=value if kind in {"domain", "url"} else "")
        existing["service_operator"] = copy.deepcopy(op)
        resolved_all = enr.get("resolved_ip_enrichment")
        resolved_map = resolved_all if isinstance(resolved_all, dict) else {}
        raw_ips = existing.get("ips")
        if isinstance(raw_ips, list):
            for layer in raw_ips:
                if not isinstance(layer, dict):
                    continue
                if kind == "ip" or not is_edge_layer(layer.get("edge_provider")):
                    layer["service_operator"] = copy.deepcopy(op)
                    continue
                ip_key = layer.get("ip")
                ip_enr = resolved_map.get(ip_key) if isinstance(ip_key, str) else None
                layer["service_operator"] = resolve_service_operator(
                    ip_enr if isinstance(ip_enr, dict) else {},
                    host="",
                )
        return
    rebuilt = build_endpoint_attribution(kind, value, enr)
    if rebuilt is not None:
        enr["attribution"] = rebuilt


def _ancestor_targets_for_return(
    returns_by_id: Mapping[str, Mapping[str, Any]],
    start_return: Mapping[str, Any],
) -> list[tuple[str, str]]:
    """Collect normalized ``(kind, value)`` targets from this return up to hop 1."""
    targets: list[tuple[str, str]] = []
    seen_ids: set[str] = set()
    cur: Mapping[str, Any] | None = start_return
    while cur is not None:
        rid = _nonempty_str(cur.get("return_id"))
        if rid and rid in seen_ids:
            break
        if rid:
            seen_ids.add(rid)
        pt = cur.get("parent_target")
        if isinstance(pt, Mapping):
            key = _normalized_target_key(pt.get("kind"), pt.get("value"))
            if key is not None and key not in targets:
                targets.append(key)
        pid = _nonempty_str(cur.get("parent_return_id"))
        cur = returns_by_id.get(pid) if pid else None
    return targets


def _apply_verified_subpoena_return(
    report_payload: Mapping[str, Any],
    verification: Mapping[str, Any],
    *,
    fail_on_unverified: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    ensure_writable_report_version(report_payload.get("schema_version"))
    issue_codes = cast(list[SubpoenaReturnErrorCode], verification["issue_codes"])
    if fail_on_unverified and not verification["locally_verified"]:
        raise SubpoenaReturnError(
            issue_codes[0] if issue_codes else SubpoenaReturnErrorCode.PROVENANCE_INVALID
        )

    existing_raw = _checked_chain_rows(report_payload, next_return=verification)

    result = copy.deepcopy(dict(report_payload))
    raw_meta = result.get("meta")
    meta: dict[str, Any] = dict(raw_meta) if isinstance(raw_meta, Mapping) else {}
    raw_case = meta.get("case_id")
    try:
        report_case_id = normalize_case_id(raw_case) if isinstance(raw_case, str) else ""
    except ValueError:
        report_case_id = ""
    raw_sample = meta.get("sample_sha256")
    report_sample_sha = cast(str, raw_sample).lower() if _is_sha256(raw_sample) else ""

    existing = _verify_persisted_chain(
        existing_raw,
        report_case_id=report_case_id,
        report_sample_sha=report_sample_sha,
        root_targets=_report_direct_root_targets(report_payload),
        preserve_history=True,
    )

    stored_return = {
        k: v
        for k, v in verification.items()
        if k not in {"issue_codes", "resolved_source_path"}
    }

    # Resolve matching parent pending hop when a verified child return answers it.
    is_new_verified = (
        stored_return.get("locally_verified") is True
        and stored_return.get("claims_bound") is True
        and stored_return.get("independently_authenticated") is True
        and stored_return.get("review_only") is False
    )
    if is_new_verified and stored_return.get("chain_hop_index", 0) > 1:
        parent_id = _nonempty_str(stored_return.get("parent_return_id"))
        parent_hop_id = _nonempty_str(stored_return.get("parent_hop_id"))
        pt = stored_return.get("parent_target")
        parent_key = (
            _normalized_target_key(pt.get("kind"), pt.get("value"))
            if isinstance(pt, Mapping)
            else None
        )
        if parent_id and parent_key is not None:
            for prior in existing:
                if (
                    prior.get("return_id") == parent_id
                    and prior.get("locally_verified") is True
                    and prior.get("claims_bound") is True
                    and prior.get("review_only") is not True
                ):
                    for hop in prior.get("hops", []):
                        if not isinstance(hop, dict):
                            continue
                        if parent_hop_id and hop.get("hop_id") != parent_hop_id:
                            continue
                        if (
                            hop.get("status") == "pending"
                            and _normalized_target_key(hop.get("target_kind"), hop.get("target_value")) == parent_key
                        ):
                            hop["status"] = "resolved"
                            hop["confirmed_pending"] = False
                            hop["direct_letter_ready"] = False
                            hop["resolved_by_return_id"] = stored_return["return_id"]
                            hop["evidenced_actionability"] = _derive_verified_hop_actionability(
                                target_kind=str(hop.get("target_kind") or ""),
                                target_value=str(hop.get("target_value") or ""),
                                recipient=_valid_recipient(hop.get("where_to_request")),
                                provider_hint=_nonempty_str(hop.get("provider_hint")),
                                evidence_items=_evidence_items(hop.get("evidence_to_obtain")),
                                direct_letter_ready=False,
                                hop_index=int(prior.get("chain_hop_index") or 1),
                            )
                            break

    all_returns = [*existing, stored_return]
    envelope = _recompute_chain_envelope(all_returns)
    meta["subpoena_return_chain"] = envelope

    # Apply verified resolved_operator / resolved_origin / disclosed backend hops to endpoints & leads.
    resolved_origin_targets: set[str] = set()
    disclosed_origin_keys: set[tuple[str, str]] = set()
    applied_operator = False
    if is_new_verified:
        raw_endpoints = result.get("endpoints")
        endpoints: list[dict[str, Any]] = (
            list(raw_endpoints) if isinstance(raw_endpoints, list) else []
        )
        raw_leads = result.get("leads")
        leads: list[dict[str, Any]] = (
            list(raw_leads) if isinstance(raw_leads, list) else []
        )
        ret_id = str(stored_return["return_id"])
        evidence_dict: dict[str, Any] = _to_jsonable(
            Evidence(
                source="subpoena-return",
                location=f"subpoena_return:{ret_id}",
                snippet=(
                    f"issuing_provider={stored_return['issuing_provider']}, "
                    f"request_ref={stored_return['request_ref']}, "
                    f"source_sha256={str(stored_return['source_sha256'])[:16]}"
                ),
                scope=EvidenceScope.CASE_EVIDENCE,
                provenance={
                    "verified": True,
                    "return_id": ret_id,
                    "claims_sha256": str(stored_return["claims_sha256"]).lower(),
                },
            )
        )
        returns_by_id = {
            _nonempty_str(r.get("return_id")): r
            for r in all_returns
            if _nonempty_str(r.get("return_id"))
        }
        ancestor_targets = _ancestor_targets_for_return(returns_by_id, stored_return)
        own_hop_target_keys = [
            hk
            for hop in stored_return.get("hops", [])
            if isinstance(hop, Mapping)
            and (hk := _normalized_target_key(hop.get("target_kind"), hop.get("target_value"))) is not None
        ]
        allowed_top_set = set(ancestor_targets) | set(own_hop_target_keys)
        touched_endpoints: list[dict[str, Any]] = []

        def _apply_operator(
            op: Mapping[str, Any],
            default_targets: Sequence[tuple[str, str]],
            allowed_targets: set[tuple[str, str]],
        ) -> None:
            nonlocal applied_operator
            op_payload: dict[str, Any] = {
                "name": str(op["name"]),
                "source": "subpoena_return",
                "scope": EvidenceScope.CASE_EVIDENCE.value,
                "verified": True,
                "return_id": ret_id,
                "issuing_provider": str(stored_return["issuing_provider"]),
                "request_ref": str(stored_return["request_ref"]),
                "custody_ref": str(stored_return["custody_ref"]),
                "source_sha256": str(stored_return["source_sha256"]),
                "claims_sha256": str(stored_return["claims_sha256"]),
            }
            for extra in ("entity_id", "registration_no", "jurisdiction", "account_id", "contact"):
                if extra in op:
                    op_payload[extra] = op[extra]
            explicit_key = _normalized_target_key(op.get("target_kind"), op.get("target_value"))
            if explicit_key is not None:
                if explicit_key not in allowed_targets:
                    return
                targets_to_update = [explicit_key]
            else:
                targets_to_update = list(default_targets)
            for t_kind, t_val in targets_to_update:
                ep = _upsert_subpoena_endpoint(
                    endpoints, kind=t_kind, value=t_val, evidence_dict=evidence_dict
                )
                ep["enrichment"]["subpoena_operator"] = copy.deepcopy(op_payload)
                if ep not in touched_endpoints:
                    touched_endpoints.append(ep)
                applied_operator = True

        def _apply_origin(
            ro: Mapping[str, Any],
            default_targets: Sequence[tuple[str, str]],
            allowed_targets: set[tuple[str, str]],
        ) -> None:
            origin_block: dict[str, Any] = {
                "status": "confirmed",
                "confirmed": True,
                "source": "subpoena_return",
                "return_id": ret_id,
                "source_sha256": str(stored_return["source_sha256"]),
                "claims_sha256": str(stored_return["claims_sha256"]),
            }
            if ro["kind"] == "ip":
                origin_block["ip"] = ro["value"]
                origin_block["ips"] = list(ro.get("ips") or [ro["value"]])
            else:
                origin_block["domain"] = ro["value"]
                if ro.get("ips"):
                    origin_block["ips"] = list(ro["ips"])
            hosting = _nonempty_str(ro.get("hosting_provider"))
            req_target = _nonempty_str(ro.get("request_target")) or hosting
            if hosting:
                origin_block["hosting_provider"] = hosting
            if req_target:
                origin_block["request_target"] = req_target
            explicit_key = _normalized_target_key(ro.get("target_kind"), ro.get("target_value"))
            if explicit_key is not None:
                if explicit_key not in allowed_targets:
                    return
                targets_to_update = [explicit_key]
            else:
                targets_to_update = list(default_targets)
            for t_kind, t_val in targets_to_update:
                ep = _upsert_subpoena_endpoint(
                    endpoints, kind=t_kind, value=t_val, evidence_dict=evidence_dict
                )
                ep["enrichment"]["origin"] = copy.deepcopy(origin_block)
                resolved_origin_targets.add(t_val)
                if ep not in touched_endpoints:
                    touched_endpoints.append(ep)
            disclosed_key = _normalized_target_key(ro["kind"], ro["value"])
            if disclosed_key is not None:
                disclosed_origin_keys.add(disclosed_key)
            # Ensure disclosed backend origin endpoint & HIGH-confidence Lead exist.
            backend_ep = _upsert_subpoena_endpoint(
                endpoints, kind=str(ro["kind"]), value=str(ro["value"]), evidence_dict=evidence_dict
            )
            if backend_ep not in touched_endpoints:
                touched_endpoints.append(backend_ep)
            _upsert_subpoena_lead(
                leads,
                kind=str(ro["kind"]),
                value=str(ro["value"]),
                where_to_request=req_target,
                evidence_to_obtain=["租户实名认证材料、绑定账号与涉案时段日志"],
                reason=f"已验证调证回执（{ret_id}）披露源站目标",
                evidence_dict=evidence_dict,
            )

        top_op = stored_return.get("resolved_operator")
        if isinstance(top_op, Mapping):
            _apply_operator(top_op, ancestor_targets, allowed_top_set)
        top_orig = stored_return.get("resolved_origin")
        if isinstance(top_orig, Mapping):
            _apply_origin(top_orig, ancestor_targets, allowed_top_set)

        for hop in stored_return.get("hops", []):
            if not isinstance(hop, Mapping):
                continue
            hop_key = _normalized_target_key(hop.get("target_kind"), hop.get("target_value"))
            hop_targets = [hop_key, *ancestor_targets] if hop_key is not None else list(ancestor_targets)
            allowed_hop_set = set(hop_targets)
            h_op = hop.get("resolved_operator")
            if isinstance(h_op, Mapping):
                _apply_operator(h_op, hop_targets, allowed_hop_set)
            h_orig = hop.get("resolved_origin")
            if isinstance(h_orig, Mapping):
                _apply_origin(h_orig, ancestor_targets, allowed_hop_set)
            if (
                hop.get("confirmed") is True
                and hop_key is not None
                and (hop.get("where_to_request") or hop.get("status") == "resolved")
            ):
                backend_ep = _upsert_subpoena_endpoint(
                    endpoints, kind=hop_key[0], value=hop_key[1], evidence_dict=evidence_dict
                )
                if backend_ep not in touched_endpoints:
                    touched_endpoints.append(backend_ep)
                _upsert_subpoena_lead(
                    leads,
                    kind=hop_key[0],
                    value=hop_key[1],
                    where_to_request=str(hop.get("where_to_request") or ""),
                    evidence_to_obtain=_evidence_items(hop.get("evidence_to_obtain")),
                    reason=f"已验证调证回执（{ret_id}/{hop.get('hop_id')}）披露下游目标",
                    evidence_dict=evidence_dict,
                )

        for ep in touched_endpoints:
            _refresh_endpoint_attribution(ep)
        result["endpoints"] = endpoints
        result["leads"] = leads

    raw_closure = meta.get("closure")
    promoted = False
    if isinstance(raw_closure, Mapping):
        old_status = raw_closure.get("status")
        old_str = str(old_status).strip() if isinstance(old_status, str) else None
        raw_targets = raw_closure.get("targets")
        has_full_layers = isinstance(raw_targets, list) and any(
            isinstance(t, Mapping) and isinstance(t.get("layers"), Mapping) for t in raw_targets
        )
        closure: dict[str, Any] = copy.deepcopy(dict(raw_closure))
        if has_full_layers and is_new_verified and (
            resolved_origin_targets or applied_operator or envelope["chain_complete"]
        ):
            from fxapk.core.closure import ClosureConfig, close_report
            from fxapk.core.report_io import report_from_dict

            result["meta"] = meta
            typed = report_from_dict(result)
            recomputed = close_report(typed, ClosureConfig(online=False), enrichers=())
            if isinstance(recomputed, Mapping):
                closure = copy.deepcopy(dict(recomputed))
        elif is_new_verified and resolved_origin_targets:
            prev_gaps = closure.get("gaps")
            if isinstance(prev_gaps, list):
                closure["gaps"] = [
                    g
                    for g in prev_gaps
                    if not (isinstance(g, str) and _is_origin_gap_text(g, resolved_origin_targets))
                ]
            t_list = closure.get("targets")
            existing_closure_keys: set[tuple[str, str]] = set()
            if isinstance(t_list, list):
                for t in t_list:
                    if not isinstance(t, dict):
                        continue
                    t_val = _nonempty_str(t.get("value") or t.get("target"))
                    t_key = _normalized_target_key(t.get("kind"), t_val)
                    if t_key is not None:
                        existing_closure_keys.add(t_key)
                    if t_val in resolved_origin_targets:
                        if isinstance(t.get("origin"), dict):
                            t["origin"]["status"] = "confirmed"
                        if isinstance(t.get("gaps"), list):
                            t["gaps"] = [
                                g
                                for g in t["gaps"]
                                if not (isinstance(g, str) and _is_origin_gap_text(g, resolved_origin_targets))
                            ]
            # Do NOT promote partial -> complete if resolved_origin introduced a
            # brand-new backend target that lacks full closure or direct return resolution.
            answered_return_keys: set[tuple[str, str]] = set()
            for ret_row in all_returns:
                if (
                    ret_row.get("locally_verified") is True
                    and ret_row.get("claims_bound") is True
                    and ret_row.get("review_only") is not True
                ):
                    pt = ret_row.get("parent_target")
                    if isinstance(pt, Mapping):
                        pk = _normalized_target_key(pt.get("kind"), pt.get("value"))
                        if pk is not None:
                            answered_return_keys.add(pk)
            from fxapk.core.closure.layers import assemble_target_closure
            from fxapk.core.report_io import report_from_dict

            typed_for_check = report_from_dict({**result, "meta": meta})
            ep_by_key = {
                k: ep
                for ep in typed_for_check.endpoints
                if (k := _normalized_target_key(ep.kind, ep.value)) is not None
            }
            for new_key in sorted(disclosed_origin_keys):
                if new_key in existing_closure_keys or new_key in answered_return_keys:
                    continue
                ep_obj = ep_by_key.get(new_key)
                if ep_obj is not None and assemble_target_closure(ep_obj).get("status") == "complete":
                    continue
                note = f"{new_key[1]}: newly disclosed origin backend lacks attribution closure"
                g_list = closure.get("gaps")
                gaps_out = list(g_list) if isinstance(g_list, list) else []
                if note not in gaps_out:
                    gaps_out.append(note)
                closure["gaps"] = gaps_out
                act_note = f"Close or subpoena newly disclosed origin backend {new_key[1]}."
                a_list = closure.get("next_actions")
                acts_out = list(a_list) if isinstance(a_list, list) else []
                if act_note not in acts_out:
                    acts_out.append(act_note)
                closure["next_actions"] = acts_out

        apply_subpoena_reassessment_gate(meta, closure, report=result)
        meta["closure"] = closure
        promoted = bool(
            old_str == "partial"
            and closure.get("status") == "complete"
            and envelope["chain_complete"]
        )
        envelope["closure_promoted"] = promoted

    result["meta"] = meta
    summary = {
        "return_id": stored_return["return_id"],
        "chain_status": envelope["status"],
        "chain_complete": envelope["chain_complete"],
        "trust_status": stored_return["trust_status"],
        "independently_authenticated": bool(stored_return["independently_authenticated"]),
        "claims_sha256": stored_return.get("claims_sha256", ""),
        "confirmed_pending_hop_count": envelope["confirmed_pending_hop_count"],
        "closure_promoted": promoted,
        "manifest_self_assertions_ignored": list(stored_return["manifest_self_assertions_ignored"]),
    }
    return result, summary


def apply_subpoena_return(
    report_payload: Mapping[str, Any],
    report_raw_bytes: bytes,
    manifest_payload: Mapping[str, Any],
    *,
    manifest_dir: Path,
    expected_source_sha256: str | None = None,
    fail_on_unverified: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Apply a verified offline return to a deep copy of ``report_payload``.

    Never mutates ``report_payload``. Conditionally promotes ``meta.closure`` only
    when the entire return chain is hash-bound verified, complete, and all closure
    gates pass.
    """
    _validate_public_manifest_budget(manifest_payload)
    checked_report = _checked_report_payload(report_payload, report_raw_bytes)
    ensure_writable_report_version(checked_report.get("schema_version"))
    verification = _verify_subpoena_return_bound(
        checked_report,
        report_raw_bytes,
        manifest_payload,
        manifest_dir=manifest_dir,
        expected_source_sha256=expected_source_sha256,
    )
    return _apply_verified_subpoena_return(
        checked_report,
        verification,
        fail_on_unverified=fail_on_unverified,
    )


def _open_posix_nofollow_directory(path: Path, *, protected_output: bool = False) -> int:
    """Pin a directory; output names must not be movable by untrusted local principals."""
    if (
        os.name != "posix"
        or os.open not in os.supports_dir_fd
        or not getattr(os, "O_DIRECTORY", 0)
        or not getattr(os, "O_NOFOLLOW", 0)
        or ".." in path.parts
    ):
        raise SubpoenaReturnError(SubpoenaReturnErrorCode.UNSAFE_INPUT_PATH)

    def check_output_parent(fd: int, *, final: bool) -> None:
        if _posix_mount_id(fd) not in accepted_mounts:
            raise SubpoenaReturnError(
                SubpoenaReturnErrorCode.OUTPUT_SYMLINK if protected_output
                else SubpoenaReturnErrorCode.UNSAFE_INPUT_PATH
            )
        if not protected_output:
            return
        st = os.fstat(fd)
        if st.st_uid not in (0, os.geteuid()) or (
            st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
            and (final or not st.st_mode & stat.S_ISVTX)
        ):
            raise SubpoenaReturnError(SubpoenaReturnErrorCode.OUTPUT_SYMLINK)
    absolute_path = _posix_lexical_absolute(path)
    accepted_mounts = _require_posix_local_paths((absolute_path,))
    path_only = getattr(os, "O_PATH", 0)
    if not path_only:
        raise SubpoenaReturnError(SubpoenaReturnErrorCode.UNSAFE_INPUT_PATH)
    flags = path_only | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(absolute_path.anchor, flags)
    try:
        parts = absolute_path.parts[1:]
        check_output_parent(fd, final=not parts)
        for index, component in enumerate(parts, 1):
            parent_fd = fd
            fd = os.open(component, flags, dir_fd=parent_fd)
            os.close(parent_fd)
            check_output_parent(fd, final=index == len(parts))
    except BaseException as exc:
        try:
            os.close(fd)
        except OSError as close_error:
            exc.add_note(f"Directory fd cleanup failed (errno {close_error.errno})")
        raise
    return fd


def _read_stable_json_object(
    path: Path,
    *,
    limit: int,
    invalid_code: SubpoenaReturnErrorCode,
    pinned_manifest_fd: int | None = None,
    pinned_manifest_windows_parent: WindowsDirectoryPin | None = None,
    input_identities: list[os.stat_result] | None = None,
) -> tuple[dict[str, Any], bytes]:
    from contextlib import nullcontext

    from fxapk.core.json_io import read_json_stream_bounded

    unsafe = SubpoenaReturnErrorCode.UNSAFE_INPUT_PATH
    try:
        if os.name == "posix":
            accepted_mounts = _require_posix_local_paths((path,))
            parent_fd = (
                os.dup(pinned_manifest_fd)
                if pinned_manifest_fd is not None
                else _open_posix_nofollow_directory(path.parent)
            )
            try:
                parent_mount = _posix_mount_id(parent_fd)
                if parent_mount not in accepted_mounts:
                    raise SubpoenaReturnError(unsafe)
                fd = _open_posix_regular_data(parent_fd, path.name, limit=limit, expected_mount=parent_mount)
                try:
                    before = os.fstat(fd)
                    with os.fdopen(fd, "rb", closefd=False) as stream:
                        payload, raw = read_json_stream_bounded(stream, limit, JSON_MAX_DEPTH)
                    if not _stable_stat_matches(before, os.fstat(fd), len(raw)):
                        raise SubpoenaReturnError(unsafe)
                finally:
                    os.close(fd)
            finally:
                os.close(parent_fd)
        elif os.name == "nt":
            parent_context = (
                nullcontext(pinned_manifest_windows_parent)
                if pinned_manifest_windows_parent is not None
                else pin_windows_directory(path.parent.absolute())
            )
            with parent_context as parent, open_windows_leaf_read(parent, path.name) as stream:
                fd = stream.fileno()
                before = os.fstat(fd)
                if not stat.S_ISREG(before.st_mode):
                    raise SubpoenaReturnError(unsafe)
                if before.st_size > limit:
                    raise SubpoenaReturnError(invalid_code)
                payload, raw = read_json_stream_bounded(stream, limit, JSON_MAX_DEPTH)
                if not _stable_stat_matches(before, os.fstat(fd), len(raw)):
                    raise SubpoenaReturnError(unsafe)
        else:
            raise SubpoenaReturnError(unsafe)
    except SubpoenaReturnError:
        raise
    except OSError as exc:
        if exc.errno in _POSIX_SYMLINK_ERRNOS or exc.errno in (errno.EXDEV, errno.ENOTSUP):
            raise SubpoenaReturnError(unsafe) from exc
        raise SubpoenaReturnError(invalid_code) from exc
    except (ValueError, TypeError, OverflowError, UnicodeError) as exc:
        raise SubpoenaReturnError(invalid_code) from exc
    if not isinstance(payload, dict):
        raise SubpoenaReturnError(invalid_code)
    if input_identities is not None:
        input_identities.append(before)
    return payload, raw


def ingest_subpoena_return(
    report_path: str | Path,
    manifest_path: str | Path,
    out_path: str | Path,
    *,
    expected_source_sha256: str | None = None,
    fail_on_unverified: bool = True,
) -> dict[str, Any]:
    """Read local baseline report & return manifest, verify bytes, and atomically create new report."""
    if sys.platform not in {"linux", "win32"}:
        raise SubpoenaReturnError(SubpoenaReturnErrorCode.UNSUPPORTED_PLATFORM)
    with ExitStack() as output_pin:
        return _ingest_subpoena_return(
            report_path, manifest_path, out_path,
            expected_source_sha256=expected_source_sha256, fail_on_unverified=fail_on_unverified,
            output_pin=output_pin,
        )


def _ingest_subpoena_return(
    report_path: str | Path, manifest_path: str | Path, out_path: str | Path, *,
    expected_source_sha256: str | None, fail_on_unverified: bool, output_pin: ExitStack,
) -> dict[str, Any]:
    report_file = Path(report_path)
    manifest_file = Path(manifest_path)
    out_file = Path(out_path)

    windows_parent: WindowsDirectoryPin | None = None
    if os.name == "nt":
        from fxapk.core.atomic import require_direct_windows_drive

        try:
            report_file = report_file.absolute()
            manifest_file = manifest_file.absolute()
            require_direct_windows_drive(report_file)
            require_direct_windows_drive(manifest_file)
        except Exception:
            raise SubpoenaReturnError(SubpoenaReturnErrorCode.UNSAFE_INPUT_PATH) from None

        try:
            out_file = out_file.absolute()
            require_direct_windows_drive(out_file)
            windows_parent = output_pin.enter_context(
                pin_windows_directory(out_file.parent, read_control=True)
            )
        except Exception:
            raise SubpoenaReturnError(SubpoenaReturnErrorCode.OUTPUT_SYMLINK) from None

    if os.name == "posix":
        try:
            _require_posix_local_paths((report_file, manifest_file, out_file))
        except (OSError, ValueError) as exc:
            raise SubpoenaReturnError(SubpoenaReturnErrorCode.UNSAFE_INPUT_PATH) from exc



    validate_exclusive_output_path(
        out_file, input_paths=(report_file, manifest_file), windows_parent=windows_parent,
    )

    input_identities: list[os.stat_result] = []
    report_payload, report_raw = _read_stable_json_object(
        report_file,
        limit=REPORT_JSON_MAX_BYTES,
        invalid_code=SubpoenaReturnErrorCode.INVALID_REPORT,
        input_identities=input_identities,
    )
    pinned_manifest_fd = None
    pinned_manifest_windows_parent = None
    with ExitStack() as stack:
        if os.name == "posix":
            try:
                pinned_manifest_fd = _open_posix_nofollow_directory(manifest_file.parent)
            except OSError:
                raise SubpoenaReturnError(SubpoenaReturnErrorCode.UNSAFE_INPUT_PATH) from None
            stack.callback(os.close, pinned_manifest_fd)
        elif os.name == "nt":
            try:
                pinned_manifest_windows_parent = stack.enter_context(
                    pin_windows_directory(manifest_file.parent.absolute())
                )
            except OSError:
                raise SubpoenaReturnError(SubpoenaReturnErrorCode.UNSAFE_INPUT_PATH) from None

        manifest_payload, manifest_raw = _read_stable_json_object(
            manifest_file,
            limit=MAX_MANIFEST_BYTES,
            invalid_code=SubpoenaReturnErrorCode.INVALID_MANIFEST,
            input_identities=input_identities,
            pinned_manifest_fd=pinned_manifest_fd,
            pinned_manifest_windows_parent=pinned_manifest_windows_parent,
        )

        ensure_writable_report_version(report_payload.get("schema_version"))
        verification = _verify_subpoena_return_bound(
            report_payload,
            report_raw,
            manifest_payload,
            manifest_dir=manifest_file.parent,
            expected_source_sha256=expected_source_sha256,
            pinned_manifest_fd=pinned_manifest_fd,
            pinned_manifest_windows_parent=pinned_manifest_windows_parent,
            blocked_source_ids=input_identities,
            manifest_raw_bytes=manifest_raw,
        )
    extra_inputs_list: list[Path] = [report_file, manifest_file]
    resolved_source = verification.get("resolved_source_path")
    if isinstance(resolved_source, Path):
        extra_inputs_list.append(resolved_source)
    else:
        source_block = manifest_payload.get("source_file")
        source_path_raw = source_block.get("path") if isinstance(source_block, Mapping) else None
        if not _is_unsafe_relative_path(source_path_raw):
            # A rejected source must never be passed back to pathname probes.
            relative = cast(str, source_path_raw).replace(chr(92), "/")
            intended_source = manifest_file.parent.joinpath(*relative.split("/"))
            if os.path.normcase(os.path.abspath(intended_source)) == os.path.normcase(
                os.path.abspath(out_file)
            ):
                raise SubpoenaReturnError(SubpoenaReturnErrorCode.OUTPUT_ALIASES_INPUT)
    extra_inputs = tuple(extra_inputs_list)
    validate_exclusive_output_path(out_file, input_paths=extra_inputs, windows_parent=windows_parent)

    new_report, summary = _apply_verified_subpoena_return(
        report_payload,
        verification,
        fail_on_unverified=fail_on_unverified,
    )
    encoder = json.JSONEncoder(ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    buffer = bytearray()
    remaining = REPORT_JSON_MAX_BYTES - 1  # Reserve the trailing newline.
    for piece in encoder.iterencode(new_report):
        if len(piece) > remaining:
            raise SubpoenaReturnError(SubpoenaReturnErrorCode.INVALID_REPORT)
        for offset in range(0, len(piece), 4096):
            chunk = piece[offset : offset + 4096].encode("utf-8")
            if len(chunk) > remaining:
                raise SubpoenaReturnError(SubpoenaReturnErrorCode.INVALID_REPORT)
            buffer.extend(chunk)
            remaining -= len(chunk)
    buffer.append(0x0A)
    encoded = bytes(buffer)
    destination_verified = True
    validate_exclusive_output_path(out_file, input_paths=extra_inputs, windows_parent=windows_parent)
    if os.name == "posix":
        from fxapk.core.atomic import atomic_create_bytes_at

        parent = out_file.parent
        try:
            dir_fd = _open_posix_nofollow_directory(parent, protected_output=True)
        except (NotImplementedError, OSError) as exc:
            raise SubpoenaReturnError(SubpoenaReturnErrorCode.OUTPUT_SYMLINK) from exc
        try:
            if not atomic_create_bytes_at(dir_fd, out_file.name, encoded):
                raise SubpoenaReturnError(SubpoenaReturnErrorCode.OUTPUT_EXISTS)
            # Publication is already committed. A later path check must not erase that fact.
            try:
                observed = _open_posix_nofollow_directory(parent, protected_output=True)
                try:
                    destination_verified = os.path.samestat(os.fstat(dir_fd), os.fstat(observed))
                finally:
                    os.close(observed)
            except (OSError, SubpoenaReturnError):
                destination_verified = False
        finally:
            os.close(dir_fd)
    elif os.name == "nt" and windows_parent is not None:
        from contextlib import nullcontext

        name = out_file.name
        if (
            not name
            or name.endswith((" ", "."))
            or any(ord(char) < 32 or char in '<>:"/\\|?*' for char in name)
            or out_file.is_reserved()
        ):
            raise SubpoenaReturnError(SubpoenaReturnErrorCode.OUTPUT_SYMLINK)
        try:
            with nullcontext(windows_parent) as pinned_parent:
                if not windows_destination_is_protected(pinned_parent):
                    raise SubpoenaReturnError(SubpoenaReturnErrorCode.OUTPUT_NAMESPACE_UNPROTECTED)
                published_identity = atomic_create_windows_pinned(pinned_parent, name, encoded)
                if published_identity is None:
                    raise SubpoenaReturnError(SubpoenaReturnErrorCode.OUTPUT_EXISTS)
                try:
                    with open_windows_leaf_read(pinned_parent, name) as committed:
                        with pin_windows_directory(out_file.parent.absolute(), read_control=True) as requested_parent:
                            with open_windows_leaf_read(requested_parent, name) as requested:
                                destination_verified = bool(
                                    requested_parent.path == pinned_parent.path
                                    and windows_destination_is_protected(requested_parent)
                                    and os.path.samestat(published_identity, os.fstat(committed.fileno()))
                                    and os.path.samestat(published_identity, os.fstat(requested.fileno()))
                                )
                except (OSError, ValueError, NotImplementedError):
                    destination_verified = False
        except SubpoenaReturnError:
            raise
        except (OSError, ValueError, NotImplementedError) as exc:
            raise SubpoenaReturnError(SubpoenaReturnErrorCode.OUTPUT_SYMLINK) from exc
    else:
        raise SubpoenaReturnError(SubpoenaReturnErrorCode.OUTPUT_SYMLINK)
    summary["publication_committed"] = True
    summary["destination_verified"] = destination_verified
    return summary


def project_subpoena_chain(report: object) -> dict[str, Any]:
    """Read-time projection of ``report.meta.subpoena_return_chain`` with seal verification.

    Persisted returns whose canonical ``claims_sha256`` seal, report bindings,
    parent-child linkage, and hop resolution transitions all verify retain their
    ``hash_bound_verified`` status; unsealed, forged, or tampered envelopes fail
    closed to ``review_only`` / ``unverified``.
    """
    if not isinstance(report, Mapping):
        return _recompute_chain_envelope([])

    try:
        raw_returns = _existing_chain_returns(report)
    except SubpoenaReturnError as exc:
        envelope = _recompute_chain_envelope([])
        envelope["status"] = "unverified"
        envelope["review_only"] = True
        if exc.code is SubpoenaReturnErrorCode.CHAIN_BUDGET_EXCEEDED:
            envelope["projection_truncated"] = True
        else:
            envelope["projection_malformed"] = True
        return envelope
    if not raw_returns:
        return _recompute_chain_envelope([])

    meta = report.get("meta")
    meta_map = meta if isinstance(meta, Mapping) else {}
    raw_case = meta_map.get("case_id")
    try:
        report_case_id = normalize_case_id(raw_case) if isinstance(raw_case, str) else ""
    except ValueError:
        report_case_id = ""
    raw_sample = meta_map.get("sample_sha256")
    report_sample_sha = cast(str, raw_sample).lower() if _is_sha256(raw_sample) else ""

    projected_returns = _verify_persisted_chain(
        raw_returns,
        report_case_id=report_case_id,
        report_sample_sha=report_sample_sha,
        root_targets=_report_direct_root_targets(report),
    )

    envelope = _recompute_chain_envelope(projected_returns)
    any_review_only = any(rec.get("review_only") is True for rec in projected_returns)
    envelope["review_only"] = any_review_only
    if any_review_only:
        envelope["review_reason"] = (
            "untrusted_report_only_projection: one or more persisted returns lack a valid "
            "hash-bound claims_sha256 seal or failed chain verification"
        )
        envelope["next_steps"] = [
            (
                "re-verify the subpoena return manifest and local source file SHA-256 "
                "against the baseline report before drafting any next-hop letter"
            ),
            (
                "confirm chain provenance, custody reference, and direct case_evidence "
                "scope through human review"
            ),
        ]
    else:
        envelope["review_reason"] = ""
        envelope["next_steps"] = []
    raw_chain = meta_map.get(CHAIN_META_KEY)
    if (
        isinstance(raw_chain, Mapping)
        and raw_chain.get("closure_promoted") is True
        and envelope["chain_complete"] is True
        and not any_review_only
    ):
        envelope["closure_promoted"] = True
    return envelope


def confirmed_pending_hops(report: object) -> list[dict[str, Any]]:
    """Return active hash-bound verified pending hops eligible for next-hop letters."""
    projected = project_subpoena_chain(report)
    if (
        projected.get("projection_malformed") is True
        or projected.get("projection_truncated") is True
    ):
        return []
    hops_out: list[dict[str, Any]] = []
    for ret in projected.get("returns", []):
        if not isinstance(ret, Mapping):
            continue
        if (
            ret.get("locally_verified") is not True
            or ret.get("claims_bound") is not True
            or ret.get("independently_authenticated") is not True
            or ret.get("review_only") is True
        ):
            continue
        for hop in ret.get("hops", []):
            if not isinstance(hop, Mapping):
                continue
            if (
                hop.get("confirmed_pending") is True
                and hop.get("direct_letter_ready") is True
                and hop.get("review_only") is not True
            ):
                entry = copy.deepcopy(dict(hop))
                entry.update(
                    {
                        "return_id": ret.get("return_id", ""),
                        "chain_hop_index": ret.get("chain_hop_index", 0),
                        "issuing_provider": ret.get("issuing_provider", ""),
                        "issuing_role": ret.get("issuing_role", ""),
                        "request_ref": ret.get("request_ref", ""),
                        "custody_ref": ret.get("custody_ref", ""),
                        "parent_target": copy.deepcopy(dict(ret.get("parent_target") or {})),
                        "source_sha256": ret.get("source_sha256", ""),
                        "claims_sha256": ret.get("claims_sha256", ""),
                        "trust_status": ret.get("trust_status", "hash_bound_verified"),
                        "independently_authenticated": True,
                    }
                )
                hops_out.append(entry)
    return hops_out


__all__ = [
    "CHAIN_META_KEY",
    "MAX_HOPS_PER_RETURN",
    "MAX_MANIFEST_BYTES",
    "MAX_SOURCE_BYTES",
    "META_WRITE_CATEGORIES",
    "META_WRITE_KEYS",
    "META_WRITE_OWNER",
    "SCHEMA_VERSION",
    "SELF_ASSERTION_FIELDS",
    "SubpoenaReturnError",
    "SubpoenaReturnErrorCode",
    "VALID_HOP_STATUSES",
    "VALID_ISSUING_ROLES",
    "VALID_TARGET_KINDS",
    "apply_subpoena_return",
    "can_complete_chain",
    "can_publish_exclusive_output",
    "confirmed_pending_hops",
    "evaluate_chain_status",
    "hop_is_confirmed_pending",
    "ingest_subpoena_return",
    "project_closure_after_return",
    "project_subpoena_chain",
    "validate_exclusive_output_path",
    "verify_subpoena_return",
]

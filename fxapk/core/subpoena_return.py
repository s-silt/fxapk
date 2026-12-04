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
from fxapk.core.models import EvidenceScope, endpoint_value_matches_kind
from fxapk.core.provider_review import assess_evidenced_actionability
from fxapk.core.redact import PublicDiagnosticError, register_public_diagnostic
from fxapk.core.report_schema import ensure_writable_report_version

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
) -> bool:
    """True iff the chain is non-empty, fully verified/authenticated, and has no pending hops."""
    return (
        return_count > 0
        and all_bound
        and all_bytes_verified
        and all_scope_direct
        and all_provenance_valid
        and all_independently_authenticated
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
) -> str:
    """Deterministic chain status; unbound or unverified chains never become ``complete``."""
    if return_count <= 0:
        return "empty"
    if not (all_bound and all_bytes_verified and all_scope_direct and all_provenance_valid):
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
) -> str | None:
    """Never promote closure; downgrade ``complete`` when pending or unverified hops exist."""
    if closure_status is None:
        return None
    if closure_status == "complete":
        return "partial" if (not chain_complete or has_pending_or_unverified) else "complete"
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


def _is_sha256(value: object) -> bool:
    return isinstance(value, str) and bool(_SHA256_RE.fullmatch(value))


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
) -> dict[str, Any]:
    issues: list[SubpoenaReturnErrorCode] = []
    incoming_hops = manifest_payload.get("hops")
    if isinstance(incoming_hops, list) and len(incoming_hops) > MAX_HOPS_PER_RETURN:
        raise SubpoenaReturnError(SubpoenaReturnErrorCode.TOO_MANY_HOPS)
    _checked_chain_rows(report_payload, next_return=manifest_payload)

    if manifest_payload.get("schema_version") != SCHEMA_VERSION:
        issues.append(SubpoenaReturnErrorCode.UNSUPPORTED_SCHEMA)

    # Manifest self-assertions are explicitly ignored and never confer authentication.
    ignored_assertions = _ignored_self_assertions(manifest_payload)
    independently_authenticated = False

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
    if _is_sha256(report_sample_sha):
        sample_ok = _is_sha256(manifest_sample_sha) and hmac.compare_digest(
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

    raw_hops = manifest_payload.get("hops", [])
    if isinstance(raw_hops, list) and len(raw_hops) > MAX_HOPS_PER_RETURN:
        issues.append(SubpoenaReturnErrorCode.TOO_MANY_HOPS)
    hop_rows = raw_hops[:MAX_HOPS_PER_RETURN] if isinstance(raw_hops, list) else []
    valid_hop_collection = isinstance(raw_hops, list) and all(
        _valid_manifest_hop(row) for row in hop_rows
    )
    if not valid_hop_collection:
        issues.append(SubpoenaReturnErrorCode.INVALID_MANIFEST)

    locally_verified = (
        bytes_ok
        and scope_direct
        and report_bound
        and provenance_valid
        and not duplicate_return
        and valid_hop_collection
        and SubpoenaReturnErrorCode.UNSUPPORTED_SCHEMA not in issues
        and SubpoenaReturnErrorCode.TOO_MANY_HOPS not in issues
    )
    trust_status = (
        "custody_hash_matched"
        if locally_verified and expected_source_sha256 is not None
        else "local_bytes_verified"
        if locally_verified
        else "unverified"
    )
    # Digest integrity of an opaque local source file does not independently
    # authenticate or bind separately asserted manifest claims.
    claims_bound = False
    review_only = not (independently_authenticated and claims_bound)
    review_reason = (
        (
            "source_digest_integrity_only: SHA-256 verifies opaque local source bytes "
            "but does not independently authenticate or bind manifest scope, recipient, "
            "target, or hop confirmation claims"
        )
        if locally_verified
        else (
            "local_verification_failed: return failed local integrity, binding, "
            "scope, or provenance checks"
        )
    )

    normalized_hops: list[dict[str, Any]] = []
    for idx, item in enumerate(hop_rows, 1):
        if not isinstance(item, Mapping):
            continue
        hop_id = _nonempty_str(item.get("hop_id")) or f"hop-{idx}"
        t_kind, t_val, hop_status, target_valid = _manifest_hop_parts(item)
        manifest_confirmed = item.get("confirmed") is True
        hop_claim_bound = False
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
        # A local digest is not authenticity. Only authenticated, claim-bound
        # receipts that independently satisfy report/case linkage can be ranked.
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
        normalized_hops.append(
            {
                "hop_id": hop_id,
                "target_kind": t_kind,
                "target_value": t_val,
                "target_role": _nonempty_str(item.get("target_role")) or "hosting_provider",
                "provider_hint": _nonempty_str(item.get("provider_hint")),
                "where_to_request": recipient,
                "evidence_to_obtain": ev_items,
                "status": hop_status,
                "manifest_confirmed": manifest_confirmed,
                "confirmed": hop_confirmed,
                "claim_bound": hop_claim_bound,
                "confirmed_pending": confirmed_pending,
                "direct_letter_ready": direct_letter_ready,
                "review_only": not hop_authenticated,
                "review_reason": review_reason,
                "evidenced_actionability": actionability,
            }
        )

    # Preserve the signed hop order and label only the human review order.
    ranked: list[tuple[int, int, dict[str, Any]]] = []
    for index, hop in enumerate(normalized_hops):
        priority = hop["evidenced_actionability"].get("review_priority")
        if isinstance(priority, dict) and type(score := priority.get("priority_score")) is int:
            ranked.append((-score, index, priority))
    ranked.sort(key=lambda row: (row[0], row[1]))
    for rank, (_, _, priority) in enumerate(ranked, 1):
        priority["review_rank"] = rank

    return {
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
        "parent_target": {
            "kind": parent_kind,
            "value": parent_value,
        },
        "source_path": source_path_raw if isinstance(source_path_raw, str) else "",
        "source_sha256": actual_source_sha256 or "",
        "source_declared_sha256": cast(str, declared_sha256).lower() if _is_sha256(declared_sha256) else None,
        "source_expected_sha256": expected_source_sha256.lower() if (
            expected_source_sha256 is not None and _is_sha256(expected_source_sha256)
        ) else None,
        "source_size_bytes": source_size,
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
    # Offline returns are never independently authenticated by manifest self-assertion.
    all_auth = all(item.get("independently_authenticated") is True for item in returns)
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
            if item.get("locally_verified") is True and hop.get("confirmed_pending") is True:
                confirmed_pending_count += 1
    status = evaluate_chain_status(
        return_count=return_count,
        all_bound=all_bound,
        all_bytes_verified=all_bytes,
        all_scope_direct=all_scope,
        all_provenance_valid=all_prov,
        all_independently_authenticated=all_auth,
        pending_hop_count=pending_count,
    )
    complete = can_complete_chain(
        return_count=return_count,
        all_bound=all_bound,
        all_bytes_verified=all_bytes,
        all_scope_direct=all_scope,
        all_provenance_valid=all_prov,
        all_independently_authenticated=all_auth,
        pending_hop_count=pending_count,
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "status": status,
        "chain_complete": complete,
        "return_count": return_count,
        "pending_hop_count": pending_count,
        "confirmed_pending_hop_count": confirmed_pending_count,
        "independently_authenticated": bool(return_count > 0 and all_auth),
        "closure_promoted": False,
        "returns": [dict(item) for item in returns],
    }


def apply_subpoena_reassessment_gate(
    meta: Mapping[str, Any], closure: dict[str, Any],
) -> None:
    """An unverified persisted return cannot be made complete by recomputation."""
    if CHAIN_META_KEY not in meta:
        return
    if closure.get("status") == "complete":
        closure["status"] = "partial"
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

    existing = _checked_chain_rows(report_payload, next_return=verification)

    result = copy.deepcopy(dict(report_payload))
    raw_meta = result.get("meta")
    meta: dict[str, Any] = dict(raw_meta) if isinstance(raw_meta, Mapping) else {}
    review_history: list[dict[str, Any]] = []
    for item in existing:
        text_fields = (
            "schema_version", "return_id", "case_id", "report_sha256", "sample_sha256",
            "issuing_provider", "issuing_role", "request_ref", "received_at", "custody_ref",
            "parent_return_id", "source_path", "source_sha256",
        )
        prior_return: dict[str, Any] = {
            key: item[key] for key in text_fields if isinstance(item.get(key), str)
        }
        for key in ("source_declared_sha256", "source_expected_sha256", "manifest_sha256", "report_declared_sha256"):
            raw_digest = item.get(key)
            if _is_sha256(raw_digest):
                prior_return[key] = cast(str, raw_digest).lower()
        known_issues = {code.value for code in SubpoenaReturnErrorCode}
        old_issues = item.get("issues")
        if isinstance(old_issues, list):
            prior_return["issues"] = sorted({
                code for code in old_issues if isinstance(code, str) and code in known_issues
            })
        for key in ("chain_hop_index", "source_size_bytes"):
            if type(item.get(key)) is int:
                prior_return[key] = item[key]
        raw_parent = item.get("parent_target")
        if isinstance(raw_parent, Mapping):
            prior_return["parent_target"] = {
                key: raw_parent[key] for key in ("kind", "value") if isinstance(raw_parent.get(key), str)
            }
        # Prior receipt flags are historical assertions, not current trust inputs.
        keys = ("locally_verified", "report_bound", "source_bytes_verified", "provenance_valid")
        reported = item.get("reported_verification")
        receipt = reported if isinstance(reported, Mapping) else item
        historical = {key: receipt[key] for key in keys if type(receipt.get(key)) is bool}
        for key in ("case_binding", "sample_binding"):
            if receipt.get(key) in ("matched_baseline", "unbound"):
                historical[key] = receipt[key]
        prior_return["reported_verification"] = historical
        prior_return.update(
            scope=EvidenceScope.LEGACY_UNSPECIFIED.value,
            review_only=True,
            locally_verified=False,
            report_bound=False,
            source_bytes_verified=False,
            provenance_valid=False,
            independently_authenticated=False,
            claims_bound=False,
            scope_direct=False,
            trust_status="unverified",
        )
        raw_hops = item.get("hops")
        if isinstance(raw_hops, list):
            prior_hops = []
            for hop in raw_hops:
                if isinstance(hop, Mapping):
                    hop_keys = (
                        "hop_id", "target_kind", "target_value", "target_role",
                        "provider_hint", "where_to_request",
                    )
                    historical_hop: dict[str, Any] = {
                        key: hop[key] for key in hop_keys if isinstance(hop.get(key), str)
                    }
                    status = hop.get("status")
                    historical_hop["status"] = (
                        status if isinstance(status, str) and status in VALID_HOP_STATUSES else "unverified"
                    )
                    historical_hop["manifest_confirmed"] = hop.get("manifest_confirmed") is True
                    historical_hop["evidence_to_obtain"] = _evidence_items(hop.get("evidence_to_obtain"))
                    historical_hop.update(
                        confirmed_pending=False,
                        confirmed=False,
                        claim_bound=False,
                        direct_letter_ready=False,
                        review_only=True,
                    )
                    prior_hops.append(historical_hop)
            prior_return["hops"] = prior_hops
        review_history.append(prior_return)
    existing = review_history

    stored_return = {
        k: v
        for k, v in verification.items()
        if k not in {"issue_codes", "resolved_source_path"}
    }
    envelope = _recompute_chain_envelope([*existing, stored_return])
    meta["subpoena_return_chain"] = envelope

    raw_closure = meta.get("closure")
    if isinstance(raw_closure, Mapping):
        closure = dict(raw_closure)
        old_status = closure.get("status")
        old_str = str(old_status).strip() if isinstance(old_status, str) else None
        has_pending_or_unverified = (
            envelope["pending_hop_count"] > 0 or not envelope["chain_complete"]
        )
        new_status = project_closure_after_return(
            old_str,
            chain_complete=bool(envelope["chain_complete"]),
            has_pending_or_unverified=has_pending_or_unverified,
        )
        if new_status is not None:
            closure["status"] = new_status
        apply_subpoena_reassessment_gate(meta, closure)
        meta["closure"] = closure

    result["meta"] = meta
    summary = {
        "return_id": stored_return["return_id"],
        "chain_status": envelope["status"],
        "chain_complete": envelope["chain_complete"],
        "trust_status": stored_return["trust_status"],
        "independently_authenticated": False,
        "confirmed_pending_hop_count": envelope["confirmed_pending_hop_count"],
        "closure_promoted": False,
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

    Never mutates ``report_payload`` and never promotes ``meta.closure``.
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
        )
        verification["manifest_sha256"] = sha256_hex(manifest_raw)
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
    """Fail-closed read-time projection of ``report.meta.subpoena_return_chain``.

    At this untrusted report-only boundary, stored verification booleans,
    hashes, and ``case_evidence`` claims are never trusted as verified;
    projected hops remain review-only and never become direct-letter-ready.
    """
    if not isinstance(report, Mapping):
        return _recompute_chain_envelope([])

    try:
        raw_returns = _existing_chain_returns(report)
    except SubpoenaReturnError as exc:
        envelope = _recompute_chain_envelope([])
        envelope["status"] = "unverified"
        if exc.code is SubpoenaReturnErrorCode.CHAIN_BUDGET_EXCEEDED:
            envelope["projection_truncated"] = True
        else:
            envelope["projection_malformed"] = True
        return envelope
    if not raw_returns:
        return _recompute_chain_envelope([])

    review_reason = (
        "untrusted_report_only_projection: stored booleans, hashes, and "
        "case_evidence claims are not re-verified at this read-only boundary"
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

    seen_by_id: dict[str, dict[str, Any]] = {}
    projected_returns: list[dict[str, Any]] = []

    for item in raw_returns:
        return_id = _nonempty_str(item.get("return_id"))
        raw_hop_index = item.get("chain_hop_index")
        hop_index: int | None = None
        if type(raw_hop_index) is int and raw_hop_index >= 1:
            hop_index = raw_hop_index
        hop_index_ok = hop_index is not None
        parent_return_id = _nonempty_str(item.get("parent_return_id"))
        if hop_index == 1:
            parent_link_ok = not parent_return_id
        elif hop_index is not None and hop_index > 1:
            parent_rec = seen_by_id.get(parent_return_id)
            parent_link_ok = (
                parent_rec is not None and parent_rec["chain_hop_index"] == hop_index - 1
            )
        else:
            parent_link_ok = False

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

        # Untrusted report-only reads cannot verify local source bytes, baseline report
        # hashes, or direct case_evidence scope from stored JSON fields alone.
        bytes_ok = False
        report_bound = False
        scope_direct = False
        raw_scope_val = item.get("scope")
        raw_scope = raw_scope_val.strip() if isinstance(raw_scope_val, str) else ""
        projected_scope = (
            EvidenceScope.LEGACY_UNSPECIFIED.value
            if raw_scope.lower() == EvidenceScope.CASE_EVIDENCE.value
            else raw_scope
        )
        provenance_valid = (
            item.get("provenance_valid") is True
            and bool(return_id)
            and bool(_nonempty_str(item.get("issuing_provider")))
            and str(item.get("issuing_role") or "").strip().lower() in VALID_ISSUING_ROLES
            and bool(_nonempty_str(item.get("request_ref")))
            and _is_offset_timestamp(item.get("received_at"))
            and bool(_nonempty_str(item.get("custody_ref")))
            and hop_index_ok
            and parent_link_ok
        )
        # Never trust a stored self-assertion of independent authentication on raw JSON reads.
        independently_authenticated = False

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
                else "invalid"
            )
            if hop_status not in VALID_HOP_STATUSES:
                hop_status = "invalid"
            hop_confirmed = hop.get("confirmed") is True
            recipient = _valid_recipient(hop.get("where_to_request"))
            ev_items = _evidence_items(hop.get("evidence_to_obtain"))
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
            projected_hops.append(
                {
                    "hop_id": hop_id,
                    "target_kind": t_kind,
                    "target_value": t_val,
                    "target_role": _nonempty_str(hop.get("target_role")) or "hosting_provider",
                    "provider_hint": _nonempty_str(hop.get("provider_hint")),
                    "where_to_request": recipient,
                    "evidence_to_obtain": ev_items,
                    "status": hop_status,
                    "confirmed": False,
                    "reported_confirmed": hop_confirmed,
                    "confirmed_pending": confirmed_pending,
                    "direct_letter_ready": False,
                    "review_only": True,
                    "review_reason": review_reason,
                    "next_steps": hop_next_steps,
                }
            )

        rec: dict[str, Any] = {
            "return_id": return_id,
            "issuing_provider": _nonempty_str(item.get("issuing_provider")),
            "issuing_role": str(item.get("issuing_role") or "").strip().lower(),
            "request_ref": _nonempty_str(item.get("request_ref")),
            "received_at": _nonempty_str(item.get("received_at")),
            "custody_ref": _nonempty_str(item.get("custody_ref")),
            "chain_hop_index": hop_index if hop_index is not None else 0,
            "parent_return_id": parent_return_id or None,
            "parent_target": {"kind": p_kind, "value": p_val},
            "scope": projected_scope,
            "report_sha256": str(item.get("report_sha256") or ""),
            "source_sha256": str(item.get("source_sha256") or ""),
            "source_bytes_verified": bytes_ok,
            "report_bound": report_bound,
            "provenance_valid": False,
            "reported_provenance_valid": item.get("provenance_valid") is True,
            "trust_status": "unverified",
            "independently_authenticated": independently_authenticated,
            "review_only": True,
            "review_reason": review_reason,
            "next_steps": list(return_next_steps),
            "hops": projected_hops,
        }
        projected_returns.append(rec)
        if return_id and return_id not in seen_by_id:
            seen_by_id[return_id] = rec

    envelope = _recompute_chain_envelope(projected_returns)
    envelope["review_only"] = True
    envelope["review_reason"] = review_reason
    envelope["next_steps"] = list(return_next_steps)
    return envelope


def confirmed_pending_hops(report: object) -> list[dict[str, Any]]:
    """Return an empty list because report-only input cannot verify pending hops."""
    return []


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

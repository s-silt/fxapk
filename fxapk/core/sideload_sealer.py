"""Offline APK/APKS/XAPK signer certificate extractor & SHA-256 baseline sealer (M5).

Reads local reference packages strictly offline using single-FD I/O, Windows NTFS
reparse-point ancestor checks, and in-memory BoundedApkZip container inspection.
Rejects Android Debug, AOSP public test keys, and synthetic/repack test signers
by default, enforces order-independent ProofOfRotation lineage continuity on
incremental merges, and outputs deterministic canonical bytes via
``seal_trusted_signer_baseline`` with zero local paths, filenames, or timestamps.
"""

from __future__ import annotations

import hashlib
import logging
import os
import stat
import struct
import time
import zipfile
import zlib
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fxapk.core.apk_sig_verify import (
    MAX_APK_VERIFY_BYTES,
    ApkSignatureVerification,
    verify_apk_v2_v3_signature,
    verify_apk_v2_v3_signature_bytes,
)
from fxapk.core.bounded_io import (
    has_unsafe_link_in_chain,
    is_symlink_or_reparse_stat,
    read_limited,
)
from fxapk.core.evidence_archive import ArchiveError, BoundedApkZip, Limits
from fxapk.core.sideload_trust import (
    MODEL_SCOPE_POLICY,
    TRUSTED_BASELINE_SCHEMA,
    TrustedSignerBaseline,
    TrustedSignerBaselineError,
    TrustedSignerEntry,
    _PKG_RE,
    load_trusted_signer_baseline,
    seal_trusted_signer_baseline,
)

logger = logging.getLogger(__name__)

SEAL_RECEIPT_SCHEMA: str = "fxapk.signer-baseline-seal-receipt.v1"

MAX_SCAN_DIRS: int = 256
MAX_SCAN_DEPTH: int = 8
MAX_SCAN_CANDIDATES: int = 512
MAX_CONTAINER_BYTES: int = 512 * 1024 * 1024
MAX_CONTAINER_APK_MEMBERS: int = 32
MAX_TOTAL_SCAN_BYTES: int = 4 * 1024 * 1024 * 1024
MAX_BASELINE_ENTRIES: int = 512
MAX_ENTRY_CERTS: int = 32
CONTAINER_DEADLINE_SECONDS: float = 60.0

_APK_EXTENSIONS: frozenset[str] = frozenset({".apk"})
_CONTAINER_EXTENSIONS: frozenset[str] = frozenset({".apks", ".xapk"})


class SignerSealerPreconditionError(ValueError):
    """Fixed opaque reason code for CLI/precondition failures before sealing."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class _VerifiedSample:
    package_name: str
    certs: frozenset[str]
    active_signer: str
    is_container: bool
    is_test_signer: bool
    split_name: str | None = None
    parent_dir_key: str = ""


@dataclass(frozen=True, slots=True)
class SignerBaselineSealResult:
    """Deterministic sealing result with zero paths, filenames, or timestamps."""

    state: str
    sealed_bytes: bytes | None
    baseline_sha256: str | None
    discovered_count: int
    standalone_apk_inputs: int
    container_inputs: int
    ignored_non_package_files: int
    accepted_count: int
    rejected_count: int
    rejected_by_reason: dict[str, int]
    test_signers_accepted: int
    entries_total: int
    merged_existing_entries: int
    promoted_watch_entries: int
    updated_pinned_entries: int
    new_pinned_entries: int
    multi_signer_merges: int
    allow_test_signers: bool
    allow_multi_signer_merge: bool

    def to_receipt_dict(self, *, output_written: bool) -> dict[str, Any]:
        return {
            "schema_version": SEAL_RECEIPT_SCHEMA,
            "state": self.state,
            "output_written": output_written,
            "baseline_sha256": self.baseline_sha256 if output_written else None,
            "discovered_count": self.discovered_count,
            "standalone_apk_inputs": self.standalone_apk_inputs,
            "container_inputs": self.container_inputs,
            "ignored_non_package_files": self.ignored_non_package_files,
            "accepted_count": self.accepted_count,
            "rejected_count": self.rejected_count,
            "rejected_by_reason": dict(sorted(self.rejected_by_reason.items())),
            "test_signers_accepted": self.test_signers_accepted,
            "entries_total": self.entries_total,
            "merged_existing_entries": self.merged_existing_entries,
            "promoted_watch_entries": self.promoted_watch_entries,
            "updated_pinned_entries": self.updated_pinned_entries,
            "new_pinned_entries": self.new_pinned_entries,
            "multi_signer_merges": self.multi_signer_merges,
            "allow_test_signers": self.allow_test_signers,
            "allow_multi_signer_merge": self.allow_multi_signer_merge,
        }


def _map_test_signer_rejection(ver: ApkSignatureVerification) -> str | None:
    if ver.is_debug_cert or ver.test_signer_reason == "debug_signer":
        return "debug_signer_rejected"
    if ver.test_signer_reason == "aosp_test_signer":
        return "aosp_test_signer_rejected"
    if ver.test_signer_reason is not None:
        return "test_signer_rejected"
    return None


def _file_dedupe_key(path: Path, st: os.stat_result) -> tuple[int, int] | str:
    if st.st_ino:
        return (st.st_dev, st.st_ino)
    return os.path.normcase(os.path.abspath(path))


def _read_regular_container_bytes(path: Path, *, max_bytes: int) -> tuple[bytes | None, str | None]:
    """Read a regular non-symlink container file via single non-blocking FD."""
    try:
        if has_unsafe_link_in_chain(path, allow_missing=False) or path.is_symlink():
            return None, "unsafe_symlink_or_reparse"
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0)
        )
        fd = os.open(path, flags)
    except (OSError, ValueError) as exc:
        logger.debug("Container open failed (%s)", type(exc).__name__)
        return None, "file_unreadable"

    try:
        stream = os.fdopen(fd, "rb")
    except OSError as exc:
        logger.debug("Container fdopen failed (%s)", type(exc).__name__)
        try:
            os.close(fd)
        except OSError as close_exc:
            logger.debug("Container close after failed fdopen (%s)", type(close_exc).__name__)
        return None, "file_unreadable"

    try:
        with stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or is_symlink_or_reparse_stat(st):
                return None, "unsafe_symlink_or_reparse"
            if st.st_size <= 0:
                return None, "container_archive_invalid"
            if st.st_size > max_bytes:
                return None, "size_exceeded"
            raw = read_limited(stream, max_bytes)
            st_end = os.fstat(stream.fileno())
            if st_end.st_size != st.st_size or len(raw) != st.st_size:
                return None, "file_unreadable"
    except (OSError, ValueError) as exc:
        logger.debug("Container read failed (%s)", type(exc).__name__)
        return None, "file_unreadable"

    if len(raw) > max_bytes:
        return None, "size_exceeded"
    return raw, None


def _verify_standalone_apk(
    path: Path,
    *,
    allow_test_signers: bool,
    max_apk_bytes: int,
    parent_dir_key: str,
) -> tuple[_VerifiedSample | None, str | None]:
    ver = verify_apk_v2_v3_signature(path, max_bytes=max_apk_bytes)
    if not ver.verified or not ver.signer_cert_sha256:
        return None, ver.reason_code
    pkg = ver.signed_package_name or ""
    if not pkg or len(pkg) > 128 or _PKG_RE.fullmatch(pkg) is None:
        return None, "invalid_package_name"

    test_rej = _map_test_signer_rejection(ver)
    if test_rej is not None and not allow_test_signers:
        return None, test_rej

    certs = frozenset(
        s for s in (*ver.all_verified_signer_sha256s, ver.signer_cert_sha256) if isinstance(s, str) and s
    )
    if not certs:
        return None, "signature_invalid"
    # P0-1: Reject V2-only multi-signer APKs to block unauthenticated Signer #2 grafting.
    if ver.verified_schemes == ("v2",) and len(certs) > 1:
        return None, "v2_multi_signer_unsupported"
    return (
        _VerifiedSample(
            package_name=pkg,
            certs=certs,
            active_signer=ver.signer_cert_sha256,
            is_container=False,
            is_test_signer=(test_rej is not None),
            split_name=ver.signed_split_name,
            parent_dir_key=parent_dir_key,
        ),
        None,
    )


def _verify_container_package(
    path: Path,
    *,
    allow_test_signers: bool,
    max_container_bytes: int,
    max_apk_bytes: int,
    deadline_seconds: float,
) -> tuple[_VerifiedSample | None, str | None]:
    raw, read_err = _read_regular_container_bytes(path, max_bytes=max_container_bytes)
    if read_err is not None or raw is None:
        return None, read_err or "file_unreadable"

    deadline = time.monotonic() + deadline_seconds
    limits = Limits(
        archive_bytes=max_container_bytes,
        total_bytes=max_container_bytes,
        member_bytes=min(max_apk_bytes, max_container_bytes),
        members=512,
        metadata_bytes=4 * 1024 * 1024,
        seconds=deadline_seconds,
    )
    try:
        archive = BoundedApkZip(raw, limits, deadline)
    except ArchiveError as err:
        if "budget" in err.code or "time" in err.code:
            return None, "container_budget_exceeded"
        return None, "container_archive_invalid"
    except (zipfile.BadZipFile, zlib.error, UnicodeDecodeError, struct.error, EOFError) as exc:
        logger.debug("Container archive parse error (%s)", type(exc).__name__)
        return None, "container_archive_invalid"

    apk_names = sorted(name for name in archive.files if name.lower().endswith(".apk"))
    if not apk_names:
        return None, "container_no_apk_members"
    if len(apk_names) > MAX_CONTAINER_APK_MEMBERS:
        return None, "container_member_count_exceeded"

    unpacked_total = 0
    expected_pkg: str | None = None
    expected_active_signer: str | None = None
    expected_cert_set: frozenset[str] | None = None
    base_apk_count = 0
    seen_split_ids: set[str] = set()
    test_reject_reason: str | None = None
    _test_priority = {
        "debug_signer_rejected": 3,
        "aosp_test_signer_rejected": 2,
        "test_signer_rejected": 1,
    }

    for member_name in apk_names:
        if time.monotonic() > deadline:
            return None, "container_budget_exceeded"
        remaining = max_container_bytes - unpacked_total
        if remaining <= 0:
            return None, "container_budget_exceeded"
        try:
            member_bytes = archive.read(member_name, min(max_apk_bytes, remaining))
        except ArchiveError as err:
            if "budget" in err.code or "time" in err.code:
                return None, "container_budget_exceeded"
            return None, "container_archive_invalid"
        except (zipfile.BadZipFile, zlib.error, UnicodeDecodeError, struct.error, EOFError) as exc:
            logger.debug("Container member read error (%s)", type(exc).__name__)
            return None, "container_archive_invalid"
        unpacked_total += len(member_bytes)
        if unpacked_total > max_container_bytes:
            return None, "container_budget_exceeded"

        ver = verify_apk_v2_v3_signature_bytes(member_bytes, max_bytes=max_apk_bytes)
        if not ver.verified or not ver.signer_cert_sha256:
            return None, f"container_member_{ver.reason_code}"
        pkg = ver.signed_package_name or ""
        if not pkg or len(pkg) > 128 or _PKG_RE.fullmatch(pkg) is None:
            return None, "invalid_package_name"

        member_certs = frozenset(
            s
            for s in (*ver.all_verified_signer_sha256s, ver.signer_cert_sha256)
            if isinstance(s, str) and s
        )
        if not member_certs:
            return None, "container_member_signature_invalid"
        # P0-1: Reject V2-only multi-signer members inside containers too.
        if ver.verified_schemes == ("v2",) and len(member_certs) > 1:
            return None, "container_member_v2_multi_signer_unsupported"

        if expected_pkg is None:
            expected_pkg = pkg
            expected_active_signer = ver.signer_cert_sha256
            expected_cert_set = member_certs
        else:
            if pkg != expected_pkg:
                return None, "container_member_package_mismatch"
            if (
                ver.signer_cert_sha256 != expected_active_signer
                or member_certs != expected_cert_set
            ):
                return None, "container_member_signer_mismatch"

        if ver.signed_split_name is None:
            base_apk_count += 1
        else:
            if ver.signed_split_name in seen_split_ids:
                return None, "container_duplicate_split_id"
            seen_split_ids.add(ver.signed_split_name)

        member_test_rej = _map_test_signer_rejection(ver)
        if member_test_rej is not None and (
            test_reject_reason is None
            or _test_priority.get(member_test_rej, 0) > _test_priority.get(test_reject_reason, 0)
        ):
            test_reject_reason = member_test_rej

    if base_apk_count == 0:
        return None, "container_missing_base_apk"
    if test_reject_reason is not None and not allow_test_signers:
        return None, test_reject_reason
    assert expected_pkg is not None and expected_cert_set is not None and expected_active_signer is not None
    return (
        _VerifiedSample(
            package_name=expected_pkg,
            certs=expected_cert_set,
            active_signer=expected_active_signer,
            is_container=True,
            is_test_signer=(test_reject_reason is not None),
        ),
        None,
    )


def _connected_cert_components(cert_sets: Sequence[frozenset[str]]) -> list[list[int]]:
    """Return connected component index lists under non-empty certificate set overlap."""
    n = len(cert_sets)
    parent = list(range(n))

    def _find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def _union(a: int, b: int) -> None:
        ra, rb = _find(a), _find(b)
        if ra != rb:
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

    cert_owner: dict[str, int] = {}
    for idx, cset in enumerate(cert_sets):
        for digest in cset:
            prev = cert_owner.get(digest)
            if prev is None:
                cert_owner[digest] = idx
            else:
                _union(prev, idx)

    groups: dict[int, list[int]] = {}
    for idx in range(n):
        root = _find(idx)
        groups.setdefault(root, []).append(idx)
    return [groups[k] for k in sorted(groups)]


def _derive_vendor_id(package_name: str, existing_vendor_ids: set[str]) -> str:
    candidate = f"pkg:{package_name}"
    if len(candidate) <= 128 and candidate not in existing_vendor_ids:
        return candidate
    suffix = hashlib.sha256(package_name.encode("utf-8")).hexdigest()[:12]
    prefix = f"pkg:{package_name[:111]}"
    candidate = f"{prefix}:{suffix}"
    counter = 0
    while candidate in existing_vendor_ids:
        counter += 1
        candidate = f"pkg:{package_name[:100]}:{suffix}:{counter}"
    return candidate


def _discover_inputs(
    inputs: Sequence[Path],
    *,
    include_containers: bool,
    recursive: bool,
    max_scan_dirs: int,
    max_scan_depth: int,
    max_candidates: int,
) -> tuple[list[tuple[Path, int, bool]], int, Counter[str]]:
    if not inputs:
        raise SignerSealerPreconditionError("no_package_inputs_found")

    allowed_exts = _APK_EXTENSIONS | (_CONTAINER_EXTENSIONS if include_containers else frozenset())
    candidates: list[tuple[Path, int, bool]] = []
    seen_files: set[tuple[str, tuple[int, int] | str]] = set()
    seen_dirs: set[tuple[int, int] | str] = set()
    ignored_non_package = 0
    discovery_rejections: Counter[str] = Counter()
    dirs_visited = 0

    def _add_candidate(file_path: Path, st: os.stat_result) -> None:
        parent_norm = os.path.normcase(os.path.abspath(file_path.parent))
        key = (parent_norm, _file_dedupe_key(file_path, st))
        if key in seen_files:
            return
        seen_files.add(key)
        if len(candidates) >= max_candidates:
            discovery_rejections["scan_candidate_budget_exceeded"] += 1
            return
        is_container = file_path.suffix.lower() in _CONTAINER_EXTENSIONS
        candidates.append((file_path, int(st.st_size), is_container))

    def _walk_dir(dir_path: Path, dir_st: os.stat_result, depth: int) -> None:
        nonlocal dirs_visited, ignored_non_package
        dir_key = _file_dedupe_key(dir_path, dir_st)
        if dir_key in seen_dirs:
            return
        seen_dirs.add(dir_key)
        dirs_visited += 1
        if dirs_visited > max_scan_dirs or depth > max_scan_depth:
            discovery_rejections["scan_directory_budget_exceeded"] += 1
            return
        try:
            with os.scandir(dir_path) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            logger.debug("Directory scandir failed (%s)", type(exc).__name__)
            discovery_rejections["directory_unreadable"] += 1
            return

        for entry in entries:
            child_path = Path(entry.path)
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError as exc:
                logger.debug("Child lstat failed (%s)", type(exc).__name__)
                discovery_rejections["file_unreadable"] += 1
                continue
            if is_symlink_or_reparse_stat(st):
                discovery_rejections["unsafe_symlink_or_reparse"] += 1
                continue
            if stat.S_ISDIR(st.st_mode):
                if recursive:
                    _walk_dir(child_path, st, depth + 1)
                continue
            if stat.S_ISREG(st.st_mode):
                ext = Path(entry.name).suffix.lower()
                if ext not in allowed_exts:
                    ignored_non_package += 1
                    continue
                _add_candidate(child_path, st)
            else:
                discovery_rejections["non_regular_file"] += 1

    for raw_root in inputs:
        root = Path(raw_root)
        # P1-3: Check ancestor & leaf links via pure lstat BEFORE touching root target.
        if has_unsafe_link_in_chain(root, allow_missing=True):
            raise SignerSealerPreconditionError("input_unsafe_symlink")
        try:
            st = root.lstat()
        except FileNotFoundError:
            raise SignerSealerPreconditionError("input_not_found") from None
        except OSError as exc:
            logger.debug("Input root lstat failed (%s)", type(exc).__name__)
            raise SignerSealerPreconditionError("input_unreadable") from None
        if is_symlink_or_reparse_stat(st):
            raise SignerSealerPreconditionError("input_unsafe_symlink")

        if stat.S_ISDIR(st.st_mode):
            _walk_dir(root, st, depth=0)
        elif stat.S_ISREG(st.st_mode):
            ext = root.suffix.lower()
            if ext not in allowed_exts:
                raise SignerSealerPreconditionError("unsupported_input_extension")
            _add_candidate(root, st)
        else:
            raise SignerSealerPreconditionError("input_unreadable")

    if not candidates and not discovery_rejections:
        raise SignerSealerPreconditionError("no_package_inputs_found")

    return candidates, ignored_non_package, discovery_rejections


def run_signer_baseline_sealer(
    inputs: Sequence[Path],
    *,
    merge_baseline: TrustedSignerBaseline | None = None,
    include_containers: bool = True,
    recursive: bool = True,
    allow_test_signers: bool = False,
    allow_multi_signer_merge: bool = False,
    allow_partial: bool = False,
    max_apk_bytes: int = MAX_APK_VERIFY_BYTES,
    max_container_bytes: int = MAX_CONTAINER_BYTES,
    max_total_scan_bytes: int = MAX_TOTAL_SCAN_BYTES,
    max_scan_dirs: int = MAX_SCAN_DIRS,
    max_scan_depth: int = MAX_SCAN_DEPTH,
    max_candidates: int = MAX_SCAN_CANDIDATES,
    container_deadline_seconds: float = CONTAINER_DEADLINE_SECONDS,
) -> SignerBaselineSealResult:
    """Scan local APK/APKS/XAPK inputs offline and seal a canonical signer baseline."""
    candidates, ignored_non_package, rejections = _discover_inputs(
        inputs,
        include_containers=include_containers,
        recursive=recursive,
        max_scan_dirs=max_scan_dirs,
        max_scan_depth=max_scan_depth,
        max_candidates=max_candidates,
    )

    standalone_count = sum(1 for _p, _sz, is_c in candidates if not is_c)
    container_count = sum(1 for _p, _sz, is_c in candidates if is_c)
    discovered_count = len(candidates)

    raw_verified_samples: list[_VerifiedSample] = []
    total_bytes_scanned = 0

    for cand_path, cand_size, is_container in candidates:
        if cand_size > 0 and total_bytes_scanned + cand_size > max_total_scan_bytes:
            rejections["total_byte_budget_exceeded"] += 1
            continue
        if cand_size > 0:
            total_bytes_scanned += cand_size

        if is_container:
            sample, err = _verify_container_package(
                cand_path,
                allow_test_signers=allow_test_signers,
                max_container_bytes=max_container_bytes,
                max_apk_bytes=max_apk_bytes,
                deadline_seconds=container_deadline_seconds,
            )
        else:
            parent_dir_key = os.path.normcase(os.path.abspath(cand_path.parent))
            sample, err = _verify_standalone_apk(
                cand_path,
                allow_test_signers=allow_test_signers,
                max_apk_bytes=max_apk_bytes,
                parent_dir_key=parent_dir_key,
            )

        if err is not None or sample is None:
            rejections[err or "signature_invalid"] += 1
            continue
        raw_verified_samples.append(sample)

    # Validate loose split APKs against sibling base APK(s) in the same directory.
    verified_samples: list[_VerifiedSample] = [
        s for s in raw_verified_samples if s.is_container
    ]
    standalone_by_dir_pkg: dict[tuple[str, str], list[_VerifiedSample]] = {}
    for sample in raw_verified_samples:
        if not sample.is_container:
            standalone_by_dir_pkg.setdefault(
                (sample.parent_dir_key, sample.package_name), []
            ).append(sample)

    for (_dir_key, _pkg_key), group in sorted(standalone_by_dir_pkg.items()):
        bases = [s for s in group if s.split_name is None]
        splits = [s for s in group if s.split_name is not None]
        if not splits:
            verified_samples.extend(bases)
            continue
        if not bases:
            rejections["standalone_split_apk_unsupported"] += len(splits)
            continue
        base_signers = {b.active_signer for b in bases}
        base_cert_sets = {b.certs for b in bases}
        if (
            len(base_signers) > 1
            or len(base_cert_sets) > 1
            or any(
                sp.active_signer != bases[0].active_signer or sp.certs != bases[0].certs
                for sp in splits
            )
        ):
            rejections["sibling_split_signer_mismatch"] += len(group)
            continue
        if len({sp.split_name for sp in splits}) != len(splits):
            rejections["duplicate_sibling_split_id"] += len(group)
            continue
        verified_samples.extend(group)

    # Reject cross-sample package-name case-squatting deterministically.
    by_pkg_lower: dict[str, set[str]] = {}
    for sample in verified_samples:
        by_pkg_lower.setdefault(sample.package_name.lower(), set()).add(sample.package_name)
    case_conflict_lows = {low for low, variants in by_pkg_lower.items() if len(variants) > 1}

    existing_by_vendor: dict[str, TrustedSignerEntry] = (
        {entry.vendor_id: entry for entry in merge_baseline.entries}
        if merge_baseline is not None
        else {}
    )
    existing_vendor_ids = set(existing_by_vendor)
    merged_existing_entries = len(existing_by_vendor)

    # P0-2: Match existing baseline entries strictly by explicit exact package_names BEFORE
    # any prefix inspection. Reject case-squatting against explicit package_names and refuse
    # implicit promotion/merge via broad package_prefixes (e.g. com.icbc.* / com.bankcomm.*).
    existing_exact_pkg: dict[str, TrustedSignerEntry] = {}
    existing_ci_pkg: dict[str, TrustedSignerEntry] = {}
    existing_prefixes_ci: list[tuple[str, TrustedSignerEntry]] = []
    if merge_baseline is not None:
        for entry in merge_baseline.entries:
            for exact_name in entry.package_names:
                existing_exact_pkg[exact_name] = entry
                existing_ci_pkg[exact_name.lower()] = entry
            for pfx in entry.package_prefixes:
                existing_prefixes_ci.append((pfx.lower(), entry))

    grouped_samples: dict[str, list[_VerifiedSample]] = {}
    group_existing_entry: dict[str, TrustedSignerEntry | None] = {}
    group_new_pkg: dict[str, str] = {}

    for sample in verified_samples:
        pkg = sample.package_name
        pkg_low = pkg.lower()
        if pkg_low in case_conflict_lows:
            rejections["package_case_conflict"] += 1
            continue
        exact_entry = existing_exact_pkg.get(pkg)
        if exact_entry is None:
            if pkg_low in existing_ci_pkg:
                rejections["package_case_conflict"] += 1
                continue
            if any(pkg_low.startswith(pfx_low) for pfx_low, _e in existing_prefixes_ci):
                rejections["prefix_entry_merge_unsupported"] += 1
                continue
        if exact_entry is not None:
            target_id = f"existing:{exact_entry.vendor_id}"
            group_existing_entry[target_id] = exact_entry
        else:
            target_id = f"new:{pkg}"
            group_existing_entry[target_id] = None
            group_new_pkg[target_id] = pkg
        grouped_samples.setdefault(target_id, []).append(sample)

    final_entry_dicts: dict[str, dict[str, Any]] = {
        entry.vendor_id: {
            "vendor_id": entry.vendor_id,
            "display_name": entry.display_name,
            "package_names": sorted(entry.package_names),
            "package_prefixes": sorted(entry.package_prefixes),
            "trusted_cert_sha256s": sorted(entry.trusted_cert_sha256s),
            "verification_status": entry.verification_status,
        }
        for entry in (merge_baseline.entries if merge_baseline is not None else ())
    }

    accepted_samples: list[_VerifiedSample] = []
    promoted_watch_entries = 0
    updated_pinned_entries = 0
    new_pinned_entries = 0
    multi_signer_merges = 0

    for target_id in sorted(grouped_samples):
        samples = grouped_samples[target_id]
        existing_entry = group_existing_entry[target_id]
        seed_certs = (
            existing_entry.trusted_cert_sha256s
            if existing_entry is not None
            else frozenset()
        )
        has_seed = bool(seed_certs)
        cert_nodes: list[frozenset[str]] = []
        if has_seed:
            cert_nodes.append(seed_certs)
        cert_nodes.extend(s.certs for s in samples)

        components = _connected_cert_components(cert_nodes)
        if len(components) > 1 and not allow_multi_signer_merge:
            if has_seed:
                # Keep only samples connected to the existing trusted pin; reject all strangers.
                seed_comp = next(comp for comp in components if 0 in comp)
                kept_indices = {idx - 1 for idx in seed_comp if idx > 0}
                kept_samples = [s for i, s in enumerate(samples) if i in kept_indices]
                rejected_n = len(samples) - len(kept_samples)
                if rejected_n > 0:
                    rejections["unlinked_multi_signer_conflict"] += rejected_n
                if not kept_samples:
                    continue
                samples = kept_samples
            else:
                # No existing anchor: reject the entire ambiguous group to prevent order bias.
                rejections["unlinked_multi_signer_conflict"] += len(samples)
                continue

        merged_certs = set(seed_certs)
        for sample in samples:
            merged_certs.update(sample.certs)
        if len(merged_certs) > MAX_ENTRY_CERTS:
            rejections["entry_cert_limit_exceeded"] += len(samples)
            continue

        if len(components) > 1 and allow_multi_signer_merge:
            multi_signer_merges += 1

        if existing_entry is not None:
            final_entry_dicts[existing_entry.vendor_id]["trusted_cert_sha256s"] = sorted(
                merged_certs
            )
            final_entry_dicts[existing_entry.vendor_id]["verification_status"] = (
                "verified_signer_pin"
            )
            if existing_entry.verification_status == "package_claim_watch_only":
                promoted_watch_entries += 1
            elif frozenset(merged_certs) != existing_entry.trusted_cert_sha256s:
                updated_pinned_entries += 1
        else:
            pkg = group_new_pkg[target_id]
            vendor_id = _derive_vendor_id(pkg, existing_vendor_ids)
            existing_vendor_ids.add(vendor_id)
            final_entry_dicts[vendor_id] = {
                "vendor_id": vendor_id,
                "display_name": pkg[:128],
                "package_names": [pkg],
                "package_prefixes": [],
                "trusted_cert_sha256s": sorted(merged_certs),
                "verification_status": "verified_signer_pin",
            }
            new_pinned_entries += 1

        accepted_samples.extend(samples)

    accepted_count = len(accepted_samples)
    test_signers_accepted = sum(1 for s in accepted_samples if s.is_test_signer)
    sorted_entries = [final_entry_dicts[vid] for vid in sorted(final_entry_dicts)]

    if len(sorted_entries) > MAX_BASELINE_ENTRIES:
        rejections["entry_count_limit_exceeded"] += 1

    rejected_count = sum(rejections.values())
    can_seal = accepted_count > 0 and (rejected_count == 0 or allow_partial) and len(sorted_entries) <= MAX_BASELINE_ENTRIES

    sealed_bytes: bytes | None = None
    baseline_sha256: str | None = None
    if can_seal:
        unsigned = {
            "schema_version": TRUSTED_BASELINE_SCHEMA,
            "model_scope": MODEL_SCOPE_POLICY,
            "entries": sorted_entries,
        }
        try:
            sealed_bytes = seal_trusted_signer_baseline(unsigned)
            verified_baseline = load_trusted_signer_baseline(sealed_bytes)
            baseline_sha256 = verified_baseline.baseline_sha256
        except TrustedSignerBaselineError as exc:
            logger.debug("Baseline sealing failed with code %s", exc)
            rejections[str(exc)] += 1
            rejected_count = sum(rejections.values())
            sealed_bytes = None
            baseline_sha256 = None

    if sealed_bytes is None:
        state = "failed"
    elif rejected_count > 0:
        state = "partial"
    else:
        state = "ok"

    return SignerBaselineSealResult(
        state=state,
        sealed_bytes=sealed_bytes,
        baseline_sha256=baseline_sha256,
        discovered_count=discovered_count,
        standalone_apk_inputs=standalone_count,
        container_inputs=container_count,
        ignored_non_package_files=ignored_non_package,
        accepted_count=accepted_count,
        rejected_count=rejected_count,
        rejected_by_reason=dict(sorted(rejections.items())),
        test_signers_accepted=test_signers_accepted,
        entries_total=len(sorted_entries),
        merged_existing_entries=merged_existing_entries,
        promoted_watch_entries=promoted_watch_entries,
        updated_pinned_entries=updated_pinned_entries,
        new_pinned_entries=new_pinned_entries,
        multi_signer_merges=multi_signer_merges,
        allow_test_signers=allow_test_signers,
        allow_multi_signer_merge=allow_multi_signer_merge,
    )

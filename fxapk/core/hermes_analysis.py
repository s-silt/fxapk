"""Optional static Hermes bytecode stage. Core does not import the plugin package."""

from __future__ import annotations

from collections.abc import Callable, Mapping
import hashlib
import io
import ipaddress
import logging
import os
from pathlib import Path
import re
import stat
import struct
import sys
import time
from typing import Any
import unicodedata
from urllib.parse import urlsplit
import zipfile
import zlib

from fxapk.core.evidence_archive import (
    ArchiveError,
    _deadline,
    _read_local_header,
)
from fxapk.core.framework_decode_provenance import record_framework_decode_provenance
from fxapk.core.integrity import sha256_file
from fxapk.core.models import Endpoint, Evidence
from fxapk.core.textutil import host_is_private
from fxapk.plugins.registry import discover_plugins

logger = logging.getLogger(__name__)

META_WRITE_OWNER = "core.hermes_analysis"
META_WRITE_CATEGORIES = {
    "hermes_analysis": "coverage",
    "decode_provenance": "coverage",
}
META_WRITE_KEYS = frozenset(META_WRITE_CATEGORIES)

MAX_APK_BYTES = 256 * 1024 * 1024
MAX_APK_MEMBERS = 100_000
MAX_APK_METADATA_BYTES = 16 * 1024 * 1024
MAX_HBC_MEMBERS = 4
MAX_HBC_MEMBER_BYTES = 64 * 1024 * 1024
MAX_HOST_CANDIDATES = 512
MAX_URL_CANDIDATES = 256
MAX_URL_LENGTH = 512
MAX_FEATURE_CANDIDATES = 64
MAX_FEATURE_LENGTH = 64
MAX_COVERAGE_GAPS = 32
MAX_SPLIT_HERMES_MEMBERS = 4
DEFAULT_HERMES_TIMEOUT = 30
_PRECHECK_DEADLINE_SECONDS = 5.0
_READ_CHUNK_BYTES = 1 << 20
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_FORBIDDEN_FEATURE_CHARS = frozenset('<>{}[]"\';=\\|`@\r\n\t')
_FORBIDDEN_URL_CHARS = frozenset("#|\\<>{}")
_DISALLOWED_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn"})

_RN_BUNDLE = "assets/index.android.bundle"
_IOS_RN_BUNDLE_RE = re.compile(
    r"^payload/[^/]+\.app/.+\.(?:jsbundle|bundle)\Z"
)
_HBC_MAGIC = (0x1F1903C103BC1FC6).to_bytes(8, "little")
_HBC_DELTA_MAGIC = (0x1F1903C103BC1FC6 ^ 0xFFFF_FFFF_FFFF_FFFF).to_bytes(8, "little")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_GAP_CODE_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")
_STATIC_SNIPPET = "hermes bytecode static candidate (runtime_observed=false)"


def _is_valid_sha256(value: object) -> bool:
    return isinstance(value, str) and _SHA256_RE.fullmatch(value) is not None


def _is_safe_member_name(name: str) -> bool:
    if not name or len(name) > 256 or "\x00" in name or "\\" in name or name.startswith("/"):
        return False
    return all(part not in ("", ".", "..") for part in name.split("/"))


def _host_kind(host: str) -> str:
    try:
        ipaddress.ip_address(host)
        return "ip"
    except ValueError:
        return "domain"


def _is_private_host(host: str) -> bool:
    cleaned = host.strip().strip("[]").lower().rstrip(".")
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        if cleaned == "home.arpa" or cleaned.endswith(".home.arpa") or cleaned.endswith(".localhost"):
            return True
        return host_is_private(cleaned)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_unspecified
        or addr.is_reserved
        or addr.is_multicast
    )


def _preflight_apk_directory(
    stream: Any,
    file_size: int,
    *,
    max_members: int,
    max_metadata_bytes: int,
) -> tuple[int, int]:
    """Validate EOCD / ZIP64 unconditionally (matching CPython ZipFile) and walk CD records."""
    if file_size < 22:
        raise ArchiveError("archive_directory_invalid")
    eocd = -1
    stream.seek(file_size - 22)
    tail22 = stream.read(22)
    if len(tail22) == 22 and tail22[:4] == b"PK\x05\x06" and struct.unpack_from("<H", tail22, 20)[0] == 0:
        eocd = file_size - 22
    if eocd < 0:
        tail_start = max(0, file_size - 65557)
        stream.seek(tail_start)
        tail = stream.read(file_size - tail_start)
        # Match CPython zipfile._EndRecData: single rfind from the tail without stepping backwards.
        offset = tail.rfind(b"PK\x05\x06")
        if offset < 0 or len(tail) - offset < 22:
            raise ArchiveError("archive_directory_invalid")
        comment_len = struct.unpack_from("<H", tail, offset + 20)[0]
        if offset + 22 + comment_len != len(tail):
            raise ArchiveError("archive_directory_invalid")
        eocd = tail_start + offset
    stream.seek(eocd)
    eocd_bytes = stream.read(22)
    if len(eocd_bytes) != 22:
        raise ArchiveError("archive_directory_invalid")
    _, disk, cd_disk, disk_count, count, cd_size, cd_offset, _comment = struct.unpack_from(
        "<4s4H2LH", eocd_bytes, 0
    )
    if disk or cd_disk or disk_count != count:
        raise ArchiveError("archive_directory_invalid")

    directory_end = eocd
    has_zip64_locator = False
    loc_bytes = b""
    if eocd >= 20:
        stream.seek(eocd - 20)
        loc_bytes = stream.read(20)
        has_zip64_locator = len(loc_bytes) == 20 and loc_bytes[:4] == b"PK\x06\x07"
    needs_zip64 = cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF
    if has_zip64_locator:
        _, loc_disk, zip64_offset, disks = struct.unpack_from("<4sLQL", loc_bytes, 0)
        if loc_disk or disks != 1 or zip64_offset < 0 or zip64_offset > eocd - 76:
            raise ArchiveError("archive_directory_invalid")
        stream.seek(zip64_offset)
        z64 = stream.read(56)
        if len(z64) != 56:
            raise ArchiveError("archive_directory_invalid")
        sig, rec_size, _, _, z_disk, z_cd_disk, z_dcount, z_count, z_cd_size, z_cd_offset = (
            struct.unpack_from("<4sQ2H2L4Q", z64, 0)
        )
        if (
            sig != b"PK\x06\x06"
            or rec_size != 44
            or z_disk
            or z_cd_disk
            or z_count != z_dcount
            or zip64_offset + 56 != eocd - 20
        ):
            raise ArchiveError("archive_directory_invalid")
        if (
            (count != 0xFFFF and count != z_count)
            or (disk_count != 0xFFFF and disk_count != z_dcount)
            or (cd_size != 0xFFFFFFFF and cd_size != z_cd_size)
            or (cd_offset != 0xFFFFFFFF and cd_offset != z_cd_offset)
        ):
            raise ArchiveError("archive_directory_invalid")
        count, cd_size, cd_offset = z_count, z_cd_size, z_cd_offset
        directory_end = zip64_offset
    elif needs_zip64:
        raise ArchiveError("archive_directory_invalid")

    if count > max_members:
        raise ArchiveError("archive_directory_budget")
    if cd_size > max_metadata_bytes or cd_offset < 0 or cd_offset + cd_size != directory_end:
        raise ArchiveError("archive_directory_invalid")

    end = cd_offset + cd_size
    stream.seek(cd_offset)
    actual = 0
    while stream.tell() < end:
        actual += 1
        if actual > max_members:
            raise ArchiveError("archive_directory_budget")
        header = stream.read(46)
        if len(header) != 46 or header[:4] != b"PK\x01\x02":
            raise ArchiveError("archive_directory_invalid")
        namesize, extrasize, commentsize = struct.unpack_from("<3H", header, 28)
        next_offset = stream.tell() + namesize + extrasize + commentsize
        if next_offset > end:
            raise ArchiveError("archive_directory_invalid")
        stream.seek(next_offset)
    if actual != count:
        raise ArchiveError("archive_directory_invalid")
    stream.seek(0)
    return cd_offset, actual


def _peek_member_magic_bounded(
    stream: Any,
    info: zipfile.ZipInfo,
    deadline: float,
) -> bytes:
    """Validate local header and read at most 8 uncompressed bytes with bounded inflate."""
    _read_local_header(stream, info, apk_alignment=True)
    if info.compress_type == zipfile.ZIP_STORED:
        if info.compress_size != info.file_size:
            raise ArchiveError("archive_decode_failed")
        return bytes(stream.read(8))
    decoder = zlib.decompressobj(-15)
    remaining = info.compress_size
    chunks: list[bytes] = []
    got = 0
    while got < 8 and not decoder.eof:
        _deadline(deadline)
        if remaining <= 0:
            break
        comp = stream.read(min(65536, remaining))
        if not comp:
            break
        remaining -= len(comp)
        piece = decoder.decompress(comp, max_length=8 - got)
        if piece:
            chunks.append(piece)
            got += len(piece)
        while got < 8 and decoder.unconsumed_tail and not decoder.eof:
            _deadline(deadline)
            piece = decoder.decompress(decoder.unconsumed_tail, max_length=8 - got)
            if not piece:
                break
            chunks.append(piece)
            got += len(piece)
    if got < 8 and not decoder.eof:
        raise ArchiveError("archive_decode_failed")
    return b"".join(chunks)


def _scan_stream_for_hermes_candidates(
    stream: Any,
    file_size: int,
    *,
    deadline: float,
    limit: int | None,
    allowed_members: frozenset[str] | None = None,
    platform: str | None = None,
) -> list[str]:
    expected_cd_offset, expected_count = _preflight_apk_directory(
        stream,
        file_size,
        max_members=MAX_APK_MEMBERS,
        max_metadata_bytes=MAX_APK_METADATA_BYTES,
    )
    with zipfile.ZipFile(stream, "r") as zf:
        infos = zf.infolist()
        if zf.start_dir != expected_cd_offset or len(infos) != expected_count:
            raise ArchiveError("archive_directory_invalid")
    if len(infos) > MAX_APK_MEMBERS:
        raise ArchiveError("archive_directory_budget")
    explicit_hbc: list[str] = []
    bundle_infos: list[zipfile.ZipInfo] = []
    seen_names: set[str] = set()
    for info in infos:
        _deadline(deadline)
        if info.is_dir():
            continue
        name = info.filename
        if allowed_members is not None and name not in allowed_members:
            continue
        low = name.lower()
        is_hbc = low.endswith(".hbc")
        if platform == "ios":
            is_bundle = _IOS_RN_BUNDLE_RE.match(low) is not None
        elif platform == "android":
            is_bundle = name == _RN_BUNDLE or (low.startswith("assets/") and low.endswith(".bundle"))
        else:
            is_bundle = (
                name == _RN_BUNDLE
                or (low.startswith("assets/") and low.endswith(".bundle"))
                or (_IOS_RN_BUNDLE_RE.match(low) is not None)
            )
        if not (is_hbc or is_bundle):
            continue
        if info.orig_filename != name or not _is_safe_member_name(name):
            raise ArchiveError("archive_member_path_invalid")
        if ((info.external_attr >> 16) & 0o170000) == stat.S_IFLNK:
            raise ArchiveError("apk_zip_unsupported_member_type")
        if info.flag_bits & 0x1:
            raise ArchiveError("encrypted_archive_member")
        if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise ArchiveError("apk_zip_unsupported_compression")
        if name in seen_names:
            continue
        if is_hbc:
            seen_names.add(name)
            explicit_hbc.append(name)
            if limit is not None and len(explicit_hbc) >= limit:
                return sorted(explicit_hbc)[:limit]
        else:
            if info.file_size < 8:
                continue
            seen_names.add(name)
            bundle_infos.append(info)

    found: list[str] = sorted(explicit_hbc)
    if limit is not None and len(found) >= limit:
        return found[:limit]

    bundle_infos.sort(key=lambda item: (0 if item.filename == _RN_BUNDLE else 1, item.filename))
    for info in bundle_infos:
        _deadline(deadline)
        head = _peek_member_magic_bounded(stream, info, deadline)
        if head in (_HBC_MAGIC, _HBC_DELTA_MAGIC):
            found.append(info.filename)
            if limit is not None and len(found) >= limit:
                return found[:limit]
    return found


def probe_hermes_candidates(
    apk_path: Path,
    *,
    limit: int | None = MAX_HBC_MEMBERS,
    allowed_members: frozenset[str] | None = None,
    platform: str | None = None,
) -> tuple[list[str], str | None]:
    """Bounded CD preflight + 8-byte magic peek distinguishing clean 0 candidates from errors/budget gaps."""
    deadline = time.monotonic() + _PRECHECK_DEADLINE_SECONDS
    try:
        if apk_path.is_symlink():
            return [], "apk_not_regular_file"
        if not apk_path.is_file():
            return [], "apk_not_regular_file"
        file_size = apk_path.stat().st_size
        if file_size > MAX_APK_BYTES:
            return [], "apk_size_limit_exceeded"
        with apk_path.open("rb") as stream:
            return _scan_stream_for_hermes_candidates(
                stream, file_size, deadline=deadline, limit=limit,
                allowed_members=allowed_members, platform=platform,
            ), None
    except ArchiveError as exc:
        logger.debug("Hermes fast pre-check failed (%s)", exc.code)
        return [], exc.code
    except OSError as exc:
        logger.debug("Hermes fast pre-check read failed (%s)", type(exc).__name__)
        return [], "apk_read_failed"
    except (
        zipfile.BadZipFile,
        zlib.error,
        ValueError,
        EOFError,
        NotImplementedError,
        RuntimeError,
    ) as exc:
        logger.debug("Hermes fast pre-check decode failed (%s)", type(exc).__name__)
        return [], "archive_decode_failed"


def list_hermes_candidate_members(apk_path: Path, *, limit: int | None = MAX_HBC_MEMBERS) -> list[str]:
    """Return bounded list of Hermes candidate members via CD preflight + 8-byte magic peek."""
    candidates, _err = probe_hermes_candidates(apk_path, limit=limit)
    return candidates


def scan_hermes_candidates_verified(
    apk_path: Path,
    *,
    expected_sha256: str,
    allowed_members: frozenset[str] | None = None,
    platform: str | None = None,
) -> tuple[list[str] | None, str | None]:
    """Read APK once on a single fd, verify SHA-256, and enumerate ALL Hermes candidate members."""
    if not _is_valid_sha256(expected_sha256):
        return None, "sample_sha256_missing_or_invalid"
    deadline = time.monotonic() + _PRECHECK_DEADLINE_SECONDS
    try:
        st = os.lstat(apk_path)
        reparse_attr = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
        if stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & reparse_attr) or not stat.S_ISREG(st.st_mode):
            return None, "apk_not_regular_file"
        if st.st_size > MAX_APK_BYTES:
            return None, "apk_size_limit_exceeded"
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(apk_path, flags)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or (st.st_ino and fst.st_ino and not os.path.samestat(st, fst)):
                return None, "apk_not_regular_file"
            if fst.st_size > MAX_APK_BYTES:
                return None, "apk_size_limit_exceeded"
            chunks: list[bytes] = []
            total = 0
            while True:
                remaining = MAX_APK_BYTES - total + 1
                chunk = os.read(fd, min(_READ_CHUNK_BYTES, remaining))
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_APK_BYTES:
                    return None, "apk_size_limit_exceeded"
                chunks.append(chunk)
            raw = b"".join(chunks)
        finally:
            os.close(fd)
        if hashlib.sha256(raw).hexdigest() != expected_sha256:
            return None, "sample_sha256_mismatch"
        return _scan_stream_for_hermes_candidates(
            io.BytesIO(raw), len(raw), deadline=deadline, limit=None,
            allowed_members=allowed_members, platform=platform,
        ), None
    except (
        ArchiveError,
        OSError,
        zipfile.BadZipFile,
        zlib.error,
        ValueError,
        EOFError,
        NotImplementedError,
        RuntimeError,
    ) as exc:
        logger.debug("Hermes verified candidate scan failed (%s)", type(exc).__name__)
        return None, exc.code if isinstance(exc, ArchiveError) else "archive_decode_failed"


def apk_has_hermes_member(apk_path: Path) -> bool:
    """Bounded central-directory preflight + 8-byte magic peek for Hermes members."""
    return bool(list_hermes_candidate_members(apk_path, limit=1))


def _resolve_hermes_inspector() -> tuple[str, Callable[..., Any] | None, str]:
    """Resolve rich ``inspect_local_rich`` or legacy ``inspect_local`` via the allowlisted registry."""
    plugins, statuses = discover_plugins(("hermes",))
    if not plugins:
        reason = "hermes_plugin_unavailable"
        for item in statuses:
            if item.get("name") == "hermes" and item.get("reason"):
                reason = str(item["reason"])
                break
        return "", None, reason
    plugin = plugins[0]
    module_name = type(plugin).__module__
    if module_name != "fxapk_hermes.plugin":
        return "", None, "hermes_plugin_module_untrusted"
    module = sys.modules.get(module_name)
    if module is None:
        return "", None, "hermes_inspector_missing"
    rich = getattr(module, "inspect_local_rich", None)
    if callable(rich):
        return "rich", rich, ""
    legacy = getattr(module, "inspect_local", None)
    if callable(legacy):
        return "legacy", legacy, ""
    return "", None, "hermes_inspector_missing"


def _resolve_rich_inspector() -> tuple[Callable[..., Any] | None, str]:
    """Resolve ``fxapk_hermes.plugin.inspect_local_rich`` via the allowlisted registry."""
    kind, inspector, err = _resolve_hermes_inspector()
    if kind == "rich" and inspector is not None:
        return inspector, ""
    return None, err or "hermes_inspector_missing"


def _format_ip_address(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return f"::ffff:{addr.ipv4_mapped}"
    return str(addr)


def _is_sanitized_host(value: str) -> bool:
    if not value or not value.isascii() or len(value) > 253 or any(ch.isspace() for ch in value):
        return False
    if any(ch in value for ch in ("://", "/", "\\", "?", "#", "@", "%")):
        return False
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        if ":" in value or "." not in value or value != value.lower():
            return False
        labels = value.split(".")
        if not all(_HOST_LABEL_RE.fullmatch(label) is not None for label in labels):
            return False
        tld = labels[-1]
        return (tld.isalpha() and len(tld) >= 2) or (tld.startswith("xn--") and len(tld) > 4)
    return value == _format_ip_address(addr)


def _is_valid_feature_cue(value: object) -> bool:
    if not isinstance(value, str) or not (2 <= len(value) <= MAX_FEATURE_LENGTH):
        return False
    if value != value.strip() or "://" in value:
        return False
    return not any(
        ch in _FORBIDDEN_FEATURE_CHARS or unicodedata.category(ch) in _DISALLOWED_UNICODE_CATEGORIES
        for ch in value
    )


def _canonical_host(raw: str) -> str:
    cleaned = raw.lower().rstrip(".")
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return cleaned
    return _format_ip_address(addr)


def _is_safe_rich_url(value: object, expected_host: str) -> bool:
    if not isinstance(value, str) or not (1 <= len(value) <= MAX_URL_LENGTH):
        return False
    if not value.startswith(("http://", "https://", "ws://", "wss://")):
        return False
    if any(
        ch in _FORBIDDEN_URL_CHARS
        or ch.isspace()
        or unicodedata.category(ch) in _DISALLOWED_UNICODE_CATEGORIES
        for ch in value
    ):
        return False
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https", "ws", "wss") or not parsed.netloc:
        return False
    if not parsed.netloc.isascii():
        return False
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        return False
    if parsed.fragment:
        return False
    try:
        _ = parsed.port
    except ValueError:
        return False
    if parsed.hostname is None:
        return False
    normalized = _canonical_host(parsed.hostname)
    return _is_sanitized_host(normalized) and normalized == expected_host


def _base_metadata(
    *,
    status: str,
    reason: str,
    member_count: int | None = None,
    bytecode_versions: list[int] | None = None,
    inspected_members: list[dict[str, Any]] | None = None,
    skipped_members: list[str] | None = None,
    host_candidates: list[str] | None = None,
    url_candidate_count: int = 0,
    feature_candidates: list[str] | None = None,
    coverage_gaps: list[str] | None = None,
    rich_extraction_covered: bool = False,
) -> dict[str, Any]:
    rows = (inspected_members or [])[:MAX_HBC_MEMBERS]
    hosts = (host_candidates or [])[:MAX_HOST_CANDIDATES]
    resolved_count = len(rows) if member_count is None else max(0, min(member_count, MAX_APK_MEMBERS))
    return {
        "schema_version": "fxapk-hermes/2",
        "status": status,
        "reason": reason,
        "provenance": "derived-hermes",
        "host_only": True,
        "endpoint_projection": "full_url" if url_candidate_count > 0 else "host_only",
        "query_stripped": not rich_extraction_covered,
        "runtime_observed": False,
        "closure_evidence": False,
        "member_count": resolved_count,
        "bytecode_versions": list(bytecode_versions or []),
        "inspected_members": rows,
        "skipped_members": (skipped_members or [])[:MAX_HBC_MEMBERS],
        "host_candidates": hosts,
        "url_candidate_count": url_candidate_count,
        "endpoint_candidate_count": len(hosts),
        "feature_candidates": (feature_candidates or [])[:MAX_FEATURE_CANDIDATES],
        "coverage_gaps": list(coverage_gaps or [])[:MAX_COVERAGE_GAPS],
    }


#: Coverage-limit or unsupported-format gaps that are not execution/decode crashes in auto mode.
_NON_ERROR_COVERAGE_GAPS = frozenset({
    "unsupported_version",
    "unsupported_variant",
    "endpoint_candidates_truncated",
    "url_candidates_truncated",
    "feature_candidate_truncated",
    "host_candidate_limit_exceeded",
    "hbc_member_limit_exceeded",
    "hbc_member_oversize",
    "hbc_total_budget_exceeded",
    "apk_size_limit_exceeded",
    "archive_directory_budget",
    "legacy_plugin_host_only",
    "split_hermes_members_not_scanned",
})


def _has_execution_failure(metadata: dict[str, Any]) -> bool:
    """Return True when Hermes hit an actual execution/decode/read/timeout failure (not a clean coverage cap)."""
    status = metadata.get("status")
    if status in ("ok", "unavailable", "skipped"):
        return False
    members = metadata.get("inspected_members")
    if isinstance(members, list):
        for row in members:
            if not isinstance(row, dict):
                continue
            if row.get("status") == "failed":
                gap = row.get("coverage_gap")
                if not isinstance(gap, str) or gap not in _NON_ERROR_COVERAGE_GAPS:
                    return True
    gaps = metadata.get("coverage_gaps")
    gap_list = [g for g in gaps if isinstance(g, str) and g] if isinstance(gaps, list) else []
    if any(g not in _NON_ERROR_COVERAGE_GAPS for g in gap_list):
        return True
    if status == "failed":
        reason = metadata.get("reason")
        if not isinstance(reason, str) or not reason or reason not in _NON_ERROR_COVERAGE_GAPS:
            return True
    return False


def _record_stage_outcome(
    state: Any,
    *,
    mode: str,
    metadata: dict[str, Any],
) -> None:
    state.meta["hermes_analysis"] = metadata
    status = metadata["status"]
    exec_failed = _has_execution_failure(metadata)
    if status in ("ok", "partial"):
        hermes_pointers = [
            f"/meta/hermes_analysis/inspected_members/{idx}/status"
            for idx, row in enumerate(metadata.get("inspected_members") or [])
            if isinstance(row, dict) and row.get("status") == "ok"
        ]
        for pos, extra in enumerate(metadata.get("additional_split_members") or []):
            hermes_pointers.extend(
                f"/meta/hermes_analysis/additional_split_members/{pos}/inspected_members/{idx}/status"
                for idx, row in enumerate(
                    extra.get("inspected_members") or []
                    if isinstance(extra, dict) and extra.get("status") in ("ok", "partial") else []
                )
                if isinstance(row, dict) and row.get("status") == "ok"
            )
        pointers = record_framework_decode_provenance(state.meta, "hermes", hermes_pointers)
        if pointers:
            state.meta["decode_provenance"] = pointers
        state.analyzer_status.append({
            "name": "hermes",
            "status": "error" if exec_failed else "ran",
            "reason": metadata.get("reason", ""),
        })
        return

    if mode == "required" or exec_failed:
        state.analyzer_status.append({
            "name": "hermes",
            "status": "error",
            "reason": metadata.get("reason", ""),
        })
    else:
        state.analyzer_status.append({
            "name": "hermes",
            "status": "skipped",
            "reason": metadata.get("reason", ""),
        })


def _make_evidence(member: str, expected_sha256: str) -> Evidence:
    return Evidence(
        source="derived-hermes",
        location=f"hermes:{member}",
        snippet=_STATIC_SNIPPET,
        provenance={
            "producer": "fxapk-hermes",
            "basis": "derived_static",
            "runtime_observed": False,
            "apk_sha256": expected_sha256,
        },
        structure_status="parsed",
        reference_status="static_literal",
        reachability="unknown",
    )


def _validate_rich_result(raw: object) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    status = raw.get("status")
    if not isinstance(status, str) or status not in ("ok", "partial", "failed"):
        return None
    gap = raw.get("coverage_gap")
    if gap is not None and (not isinstance(gap, str) or _GAP_CODE_RE.fullmatch(gap) is None):
        return None
    raw_gaps = raw.get("coverage_gaps")
    if raw_gaps is None:
        raw_gaps = [gap] if gap is not None else []
    if (
        not isinstance(raw_gaps, list)
        or len(raw_gaps) > MAX_COVERAGE_GAPS
        or any(not isinstance(g, str) or _GAP_CODE_RE.fullmatch(g) is None for g in raw_gaps)
    ):
        return None
    versions = raw.get("bytecode_versions")
    members = raw.get("inspected_members")
    raw_member_results = raw.get("member_results")
    raw_skipped = raw.get("skipped_members")
    member_count = raw.get("member_count")
    hosts = raw.get("endpoint_candidates")
    raw_host_candidates = raw.get("host_candidates")
    urls = raw.get("url_candidates")
    features = raw.get("feature_candidates")
    if (
        not isinstance(versions, list)
        or any(type(v) is not int or not 84 <= v <= 99 for v in versions)
        or not isinstance(members, list)
        or len(members) > MAX_HBC_MEMBERS
        or any(not isinstance(m, str) or not _is_safe_member_name(m) for m in members)
        or not isinstance(raw_member_results, list)
        or len(raw_member_results) > MAX_HBC_MEMBERS
        or not isinstance(raw_skipped, list)
        or len(raw_skipped) > MAX_HBC_MEMBERS
        or any(not isinstance(m, str) or not _is_safe_member_name(m) for m in raw_skipped)
        or type(member_count) is not int
        or not 0 <= member_count <= MAX_APK_MEMBERS
        or not isinstance(hosts, list)
        or len(hosts) > MAX_HOST_CANDIDATES
        or any(not isinstance(h, str) or not _is_sanitized_host(h) for h in hosts)
        or not isinstance(raw_host_candidates, list)
        or len(raw_host_candidates) > MAX_HOST_CANDIDATES
        or not isinstance(urls, list)
        or len(urls) > MAX_URL_CANDIDATES
        or not isinstance(features, list)
        or len(features) > MAX_FEATURE_CANDIDATES
        or any(not _is_valid_feature_cue(f) for f in features)
    ):
        return None
    if status == "failed" and (
        versions or members or hosts or raw_host_candidates or urls or features
    ):
        return None
    clean_member_results: list[dict[str, Any]] = []
    seen_members: set[str] = set()
    for row in raw_member_results:
        if not isinstance(row, dict):
            return None
        m_name = row.get("member")
        m_status = row.get("status")
        m_ver = row.get("bytecode_version")
        m_gap = row.get("coverage_gap")
        u_cnt, h_cnt, f_cnt = row.get("url_count"), row.get("host_count"), row.get("feature_count")
        if (
            not isinstance(m_name, str)
            or not _is_safe_member_name(m_name)
            or m_name in seen_members
            or not isinstance(m_status, str)
            or m_status not in ("ok", "failed")
            or (m_ver is not None and (type(m_ver) is not int or not 84 <= m_ver <= 99))
            or (m_gap is not None and (not isinstance(m_gap, str) or _GAP_CODE_RE.fullmatch(m_gap) is None))
            or type(u_cnt) is not int
            or type(h_cnt) is not int
            or type(f_cnt) is not int
            or not 0 <= u_cnt <= MAX_URL_CANDIDATES
            or not 0 <= h_cnt <= MAX_HOST_CANDIDATES
            or not 0 <= f_cnt <= 1024
        ):
            return None
        if m_status == "failed" and (m_ver is not None or u_cnt or h_cnt or f_cnt):
            return None
        if m_status == "ok" and m_ver is None:
            return None
        if status == "failed" and m_status != "failed":
            return None
        seen_members.add(m_name)
        clean_member_results.append({
            "member": m_name,
            "status": m_status,
            "bytecode_version": m_ver,
            "coverage_gap": m_gap,
            "url_count": u_cnt,
            "host_count": h_cnt,
            "feature_count": f_cnt,
        })
    ok_members = {row["member"] for row in clean_member_results if row["status"] == "ok"}
    dedup_members = list(dict.fromkeys(members))
    dedup_skipped = list(dict.fromkeys(raw_skipped))
    if (
        len(dedup_members) != len(members)
        or set(dedup_members) != ok_members
        or len(dedup_skipped) != len(raw_skipped)
        or bool(set(dedup_skipped) & seen_members)
        or member_count < len(clean_member_results) + len(dedup_skipped)
    ):
        return None
    expected_versions = sorted({
        row["bytecode_version"]
        for row in clean_member_results
        if row["status"] == "ok" and row["bytecode_version"] is not None
    })
    if sorted(set(versions)) != expected_versions:
        return None
    dedup_hosts = list(dict.fromkeys(hosts))
    host_set = set(dedup_hosts)
    clean_host_candidates: list[dict[str, str]] = []
    seen_host_pairs: set[tuple[str, str]] = set()
    member_host_counts: dict[str, int] = {m: 0 for m in ok_members}
    for item in raw_host_candidates:
        if not isinstance(item, dict):
            return None
        h, m = item.get("host"), item.get("member")
        if (
            not isinstance(h, str)
            or not _is_sanitized_host(h)
            or not isinstance(m, str)
            or not _is_safe_member_name(m)
            or m not in ok_members
            or h not in host_set
        ):
            return None
        pair = (h, m)
        if pair in seen_host_pairs:
            return None
        seen_host_pairs.add(pair)
        clean_host_candidates.append({"host": h, "member": m})
        member_host_counts[m] += 1
    if {row["host"] for row in clean_host_candidates} != host_set:
        return None
    clean_urls: list[dict[str, str]] = []
    seen_url_pairs: set[tuple[str, str]] = set()
    member_url_counts: dict[str, int] = {m: 0 for m in ok_members}
    for item in urls:
        if not isinstance(item, dict):
            return None
        u, h, m = item.get("url"), item.get("host"), item.get("member")
        if (
            not isinstance(h, str)
            or not h
            or not _is_safe_rich_url(u, h)
            or not isinstance(m, str)
            or not _is_safe_member_name(m)
            or m not in ok_members
            or (h, m) not in seen_host_pairs
        ):
            return None
        assert isinstance(u, str)
        pair = (u, m)
        if pair in seen_url_pairs:
            return None
        seen_url_pairs.add(pair)
        clean_urls.append({"url": u, "host": h, "member": m})
        member_url_counts[m] += 1
    for row in clean_member_results:
        if row["status"] == "ok":
            m_name = row["member"]
            if row["url_count"] != member_url_counts[m_name] or row["host_count"] != member_host_counts[m_name]:
                return None
    dedup_gaps = list(dict.fromkeys(raw_gaps))
    if gap is not None and gap not in dedup_gaps:
        dedup_gaps = [gap, *dedup_gaps][:MAX_COVERAGE_GAPS]
    if status == "ok" and (
        dedup_gaps
        or dedup_skipped
        or member_count != len(clean_member_results)
        or any(row["status"] != "ok" or row["coverage_gap"] is not None for row in clean_member_results)
    ):
        return None
    return {
        "status": status,
        "coverage_gap": gap if gap is not None else (dedup_gaps[0] if dedup_gaps else None),
        "coverage_gaps": dedup_gaps,
        "bytecode_versions": expected_versions,
        "member_count": member_count,
        "inspected_members": dedup_members,
        "member_results": clean_member_results,
        "skipped_members": dedup_skipped,
        "endpoint_candidates": dedup_hosts,
        "host_candidates": clean_host_candidates,
        "url_candidates": clean_urls,
        "feature_candidates": list(dict.fromkeys(features)),
    }


def _verify_apk_identity(apk_path: Path, expected_sha256: str) -> str | None:
    try:
        if apk_path.is_symlink() or not apk_path.is_file():
            return "apk_not_regular_file"
        if apk_path.stat().st_size > MAX_APK_BYTES:
            return "apk_size_limit_exceeded"
        actual = sha256_file(str(apk_path))
    except OSError as exc:
        logger.warning("Hermes APK identity check failed (%s)", type(exc).__name__)
        return "apk_read_failed"
    if actual != expected_sha256:
        return "sample_sha256_mismatch"
    return None


def _split_hermes_members(ctx: Any) -> tuple[list[tuple[str, str]], int]:
    """List every split APK (container path, sha256) holding HBC / RN bundle members, in scan order.

    Only split *archives* qualify: their outer container hash is ``sample_sha256``.
    The member hash comes from the verified ``file_sources`` table, never from disk.
    The second value counts holders that cannot be matched to a verified ``members`` row.
    """
    report = getattr(ctx, "main_dex_report", None) or {}
    split = report.get("split_bundle")
    if not isinstance(split, dict) or split.get("input_kind") == "directory":
        return [], 0
    sources = split.get("file_sources")
    members = split.get("members")
    if not isinstance(sources, dict) or not isinstance(members, list):
        return [], 0
    holders: dict[str, str] = {}
    rank: dict[str, int] = {}
    for src in sources.values():
        if not isinstance(src, dict):
            continue
        name = src.get("split_member_path")
        if isinstance(name, str) and (name.lower().endswith(".hbc") or name == _RN_BUNDLE
                                      or (name.startswith("assets/") and name.lower().endswith(".bundle"))):
            sid = str(src.get("split_id", ""))
            holders.setdefault(sid, str(src.get("split_sha256", "")))
            # 显式 .hbc 与默认 RN bundle 优先于其它 .bundle（后者常是普通 JS）。
            rank[sid] = min(rank.get(sid, 2), 0 if name.lower().endswith(".hbc") else 1 if name == _RN_BUNDLE else 2)
    matched: list[tuple[str, str]] = []
    unmatched = 0
    for split_id in sorted(holders, key=lambda sid: (rank[sid], sid)):
        path = next((member["path"] for member in members
                     if isinstance(member, dict) and member.get("split_id") == split_id
                     and member.get("sha256") == holders[split_id] and isinstance(member.get("path"), str)), None)
        if path is None:
            unmatched += 1
        else:
            matched.append((path, holders[split_id]))
    return matched, unmatched


def _split_hermes_member(ctx: Any) -> tuple[str, str, int] | None:
    """Pick the first split APK (container path, sha256, other holder count) that holds HBC / RN bundle members."""
    members, unmatched = _split_hermes_members(ctx)
    if not members:
        return None
    return members[0][0], members[0][1], len(members) - 1 + unmatched


def split_receipt_member_hashes(receipt: Mapping[str, object]) -> list[str]:
    """Member hashes a Split Hermes receipt claims to have scanned (empty string for a missing or invalid one)."""
    def _hash(row: object) -> str:
        value = row.get("member_sha256") if isinstance(row, Mapping) else None
        return value if isinstance(value, str) else ""

    extra = receipt.get("additional_split_members")
    return [_hash(receipt), *(_hash(row) for row in (extra if isinstance(extra, list) else []))]


def _materialize_split_member(
    container: Path, container_sha256: str, member_path: str, member_sha256: str, scratch: Path,
) -> Path | str:
    """Re-read the container, bind it to ``sample_sha256`` and stage one verified split APK."""
    import fxapk.core.apk as apk_facade
    from fxapk.core.evidence_archive import BoundedApkZip, Limits, read_bounded_regular_file

    try:
        raw = read_bounded_regular_file(container, apk_facade._SPLIT_TOTAL_BYTES)
    except (OSError, ArchiveError, ValueError):
        return "apk_read_failed"
    if hashlib.sha256(raw).hexdigest() != container_sha256:
        return "sample_sha256_mismatch"
    try:
        archive = BoundedApkZip(raw, Limits(
            archive_bytes=apk_facade._SPLIT_TOTAL_BYTES, total_bytes=apk_facade._SPLIT_TOTAL_BYTES,
            member_bytes=apk_facade._SPLIT_APK_BYTES, members=512, metadata_bytes=1024**2,
        ), time.monotonic() + 30)
        data = archive.read(member_path, apk_facade._SPLIT_APK_BYTES)
    except (ArchiveError, zipfile.BadZipFile, KeyError, UnicodeError, zlib.error, EOFError, NotImplementedError):
        return "archive_decode_failed"
    if hashlib.sha256(data).hexdigest() != member_sha256:
        return "split_member_sha256_mismatch"
    staged = scratch / "split-member.apk"
    staged.write_bytes(data)
    return staged


def run_hermes_stage(state: Any) -> None:
    """Run offline isolated Hermes bytecode intake when HBC members exist or required.

    Split archives: up to ``MAX_SPLIT_HERMES_MEMBERS`` split APKs holding HBC members are each staged to a
    temp file and handed to the worker with ``expected_sha256`` = their ``file_sources`` member hash; the
    receipt and evidence carry ``container_sha256`` (== ``meta.sample_sha256``) and ``member_sha256``, and
    further scanned splits are listed under ``additional_split_members``. The top-level receipt is the
    first split that decoded (``ok`` / ``partial``), or the first one with a receipt when none did.
    """
    mode = getattr(state.config, "hermes", "auto")
    if mode not in {"auto", "off", "required"}:
        raise ValueError("invalid_hermes_mode")
    if state.platform != "android" or mode == "off":
        _run_hermes_stage(state)
        return
    members, unmatched = _split_hermes_members(state.ctx)
    container = getattr(state.ctx, "_split_container_path", "")
    container_sha256 = getattr(state.ctx, "sample_sha256", "")
    if not members or not isinstance(container, str) or not container or not _is_valid_sha256(container_sha256):
        _run_hermes_stage(state)
        return
    selected = members[:MAX_SPLIT_HERMES_MEMBERS]
    unscanned = unmatched + len(members) - len(selected)
    gap = "split_hermes_members_not_scanned"
    import tempfile
    import types

    runs: list[tuple[Any, dict[str, Any] | None]] = []
    with tempfile.TemporaryDirectory(prefix="fxapk-hermes-split-") as tmp:
        for index, (member_path, member_sha256) in enumerate(selected):
            scratch = types.SimpleNamespace(config=state.config, platform=state.platform, ctx=state.ctx,
                                            meta={}, endpoints=[], analyzer_status=[])
            member_dir = Path(tmp) / str(index)
            member_dir.mkdir()
            staged = _materialize_split_member(Path(container), container_sha256, member_path, member_sha256, member_dir)
            if isinstance(staged, str):
                receipt: dict[str, Any] | None = _base_metadata(status="failed", reason=staged, coverage_gaps=[staged])
            else:
                _run_hermes_stage(scratch, staged=(staged, member_sha256))
                receipt = scratch.meta.get("hermes_analysis")
            for endpoint in scratch.endpoints:
                for ev in endpoint.evidences:
                    if ev.source == "derived-hermes" and isinstance(ev.provenance, dict):
                        ev.provenance.update(apk_sha256=container_sha256, container_sha256=container_sha256,
                                             member_sha256=member_sha256)
            runs.append((scratch, receipt))
    with_receipt = [i for i, (_scratch, receipt) in enumerate(runs) if receipt is not None]
    top = next(
        (i for i in with_receipt if (runs[i][1] or {}).get("status") in ("ok", "partial")),
        with_receipt[0] if with_receipt else None,
    )
    if top is None:
        if not unscanned:
            return
        metadata = _base_metadata(status="skipped", reason=gap, coverage_gaps=[gap])
        metadata.update(container_sha256=container_sha256, member_sha256=selected[0][1])
        _record_stage_outcome(state, mode=mode, metadata=metadata)
        return
    metadata = dict(runs[top][1] or {})
    metadata.update(container_sha256=container_sha256, member_sha256=selected[top][1])
    extras: list[dict[str, Any]] = []
    for index, (_scratch, receipt) in enumerate(runs):
        if index == top:
            continue
        row = dict(receipt) if receipt is not None else {
            "status": "skipped", "reason": "no_hermes_candidates", "coverage_gaps": []}
        row.update(split_member_path=selected[index][0], container_sha256=container_sha256,
                   member_sha256=selected[index][1])
        extras.append(row)
    if extras:
        metadata["additional_split_members"] = extras
    if extras or unscanned:
        gaps = {*metadata.get("coverage_gaps", []), *(g for row in extras for g in row.get("coverage_gaps", []))}
        if unscanned:
            gaps.add(gap)
        metadata["coverage_gaps"] = sorted(gaps)[:MAX_COVERAGE_GAPS]
        incomplete = unscanned or any(
            row.get("status") != "ok" and row.get("reason") != "no_hermes_candidates" for row in extras)
        if metadata.get("status") == "ok" and incomplete:
            metadata["status"] = "partial"
    for scratch, _receipt in runs:
        state.endpoints.extend(scratch.endpoints)
    for key, value in runs[top][0].meta.items():
        if key not in ("hermes_analysis", "decode_provenance"):
            state.meta.setdefault(key, value)
    _record_stage_outcome(state, mode=mode, metadata=metadata)


def _run_hermes_stage(state: Any, *, staged: tuple[Path, str] | None = None) -> None:
    mode = getattr(state.config, "hermes", "auto")
    if state.platform not in {"android", "ios"} or mode == "off":
        return

    main_dex_rep = getattr(state.ctx, "main_dex_report", None) or {}
    split_receipt = main_dex_rep.get("split_bundle")
    dir_receipt = main_dex_rep.get("directory_bundle")
    split_input = staged is None and (split_receipt is not None or (
        isinstance(dir_receipt, dict) and dir_receipt.get("input_kind") == "directory"
    ))
    apk_path_raw = getattr(state.ctx, "apk_path", "")
    has_apk = isinstance(apk_path_raw, str) and bool(apk_path_raw.strip())
    apk_path = staged[0] if staged is not None else (Path(apk_path_raw) if has_apk else None)

    ios_allowed_members: frozenset[str] | None = None
    if state.platform == "ios":
        list_fn = getattr(state.ctx, "list_files", None)
        raw_ctx_files: Any = list_fn() if callable(list_fn) else ()
        ios_allowed_members = frozenset(p for p in raw_ctx_files if isinstance(p, str))

    inspector_kind = ""
    inspector: Callable[..., Any] | None = None
    plugin_err = ""
    detected_candidates: list[str] = []
    if mode == "auto":
        if split_input or apk_path is None or apk_path.is_dir():
            return
        if state.platform == "ios":
            # Raw Mach-O and .mobileconfig/.mobileprovision are not ZIP/IPA archives.
            from fxapk.core.bounded_io import has_unsafe_link_in_chain, is_symlink_or_reparse_stat
            from fxapk.core.sample_intake import _OPEN_FLAGS, _same_file

            try:
                if has_unsafe_link_in_chain(apk_path):
                    return
                lst = os.lstat(apk_path)
                if is_symlink_or_reparse_stat(lst) or not stat.S_ISREG(lst.st_mode):
                    return
                pfd = os.open(apk_path, _OPEN_FLAGS)
                try:
                    fst = os.fstat(pfd)
                    if (
                        not stat.S_ISREG(fst.st_mode)
                        or is_symlink_or_reparse_stat(fst)
                        or not _same_file(fst, lst)
                        or os.read(pfd, 2) != b"PK"
                    ):
                        return
                finally:
                    os.close(pfd)
            except OSError:
                logger.debug("Hermes iOS ZIP precheck open failed")
                return
        inspector_kind, inspector, plugin_err = _resolve_hermes_inspector()
        if inspector is None:
            return
        detected_candidates, precheck_err = probe_hermes_candidates(
            apk_path, limit=1, allowed_members=ios_allowed_members, platform=state.platform,
        )
        if precheck_err is not None:
            _record_stage_outcome(
                state,
                mode=mode,
                metadata=_base_metadata(
                    status="failed",
                    reason=precheck_err,
                    coverage_gaps=[precheck_err],
                ),
            )
            return
        if not detected_candidates:
            return

    if split_input or apk_path is None or apk_path.is_dir():
        _record_stage_outcome(
            state,
            mode=mode,
            metadata=_base_metadata(
                status="skipped",
                reason="single_apk_required",
                coverage_gaps=["single_apk_required"],
            ),
        )
        return

    expected_sha256 = staged[1] if staged is not None else getattr(state.ctx, "sample_sha256", "")
    if not _is_valid_sha256(expected_sha256):
        _record_stage_outcome(
            state,
            mode=mode,
            metadata=_base_metadata(
                status="failed",
                reason="sample_sha256_missing_or_invalid",
                coverage_gaps=["sample_sha256_missing_or_invalid"],
            ),
        )
        return

    identity_error = _verify_apk_identity(apk_path, expected_sha256)
    if identity_error is not None:
        _record_stage_outcome(
            state,
            mode=mode,
            metadata=_base_metadata(
                status="failed",
                reason=identity_error,
                coverage_gaps=[identity_error],
            ),
        )
        return

    if inspector is None:
        inspector_kind, inspector, plugin_err = _resolve_hermes_inspector()
    if inspector is None:
        _record_stage_outcome(
            state,
            mode=mode,
            metadata=_base_metadata(
                status="unavailable",
                reason=plugin_err,
                coverage_gaps=[plugin_err],
            ),
        )
        return

    timeout = int(getattr(state.config, "hermes_timeout", DEFAULT_HERMES_TIMEOUT))
    if inspector_kind == "legacy":
        if state.platform == "ios":
            _record_stage_outcome(
                state,
                mode=mode,
                metadata=_base_metadata(
                    status="unavailable",
                    reason="legacy_plugin_ios_unsupported",
                    coverage_gaps=["legacy_plugin_ios_unsupported"],
                ),
            )
            return
        from fxapk.commands.hermes_bridge import (
            _unsupported_rn_bytecode,
            run_offline_hermes_analysis,
        )

        receipt = run_offline_hermes_analysis(
            apk_path,
            expected_sha256=expected_sha256,
            timeout=timeout,
            split_input=False,
        )
        if (
            receipt.get("status") == "skipped"
            and receipt.get("reason") == "no_hbc_members"
            and detected_candidates
        ):
            verified_cands, scan_err = scan_hermes_candidates_verified(
                apk_path, expected_sha256=expected_sha256,
                allowed_members=ios_allowed_members, platform=state.platform,
            )
            if scan_err is not None:
                _record_stage_outcome(
                    state,
                    mode=mode,
                    metadata=_base_metadata(
                        status="failed",
                        reason=scan_err,
                        coverage_gaps=[scan_err],
                    ),
                )
                return
            cands = verified_cands or detected_candidates
            _record_stage_outcome(
                state,
                mode=mode,
                metadata={
                    **receipt,
                    "status": "unavailable",
                    "reason": "legacy_plugin_host_only",
                    "endpoint_projection": "host_only",
                    "rich_extraction_covered": False,
                    "member_count": len(cands),
                    "skipped_members": cands[:MAX_HBC_MEMBERS],
                    "coverage_gaps": ["legacy_plugin_host_only"],
                },
            )
            return
        if not _unsupported_rn_bytecode(receipt):
            legacy_gaps = [
                g for g in (receipt.get("coverage_gaps") or []) if isinstance(g, str) and g
            ]
            if "legacy_plugin_host_only" not in legacy_gaps and len(legacy_gaps) < MAX_COVERAGE_GAPS:
                legacy_gaps.append("legacy_plugin_host_only")
            receipt = {
                **receipt,
                "endpoint_projection": "host_only",
                "rich_extraction_covered": False,
                "coverage_gaps": legacy_gaps,
            }
        _record_stage_outcome(state, mode=mode, metadata=receipt)
        return
    try:
        raw_result = inspector(apk_path, timeout=timeout, expected_sha256=expected_sha256)
    except Exception as exc:  # noqa: BLE001 - optional plugin failure must preserve other analyzers
        logger.warning("Hermes plugin execution failed (%s)", type(exc).__name__)
        _record_stage_outcome(
            state,
            mode=mode,
            metadata=_base_metadata(
                status="failed",
                reason="inspector_invocation_failed",
                coverage_gaps=["inspector_invocation_failed"],
            ),
        )
        return

    parsed = _validate_rich_result(raw_result)
    if parsed is None:
        _record_stage_outcome(
            state,
            mode=mode,
            metadata=_base_metadata(
                status="failed",
                reason="inspector_unexpected_shape",
                coverage_gaps=["inspector_unexpected_shape"],
            ),
        )
        return

    status = parsed["status"]
    gap = parsed["coverage_gap"]
    coverage_gaps = list(parsed["coverage_gaps"])
    members = parsed["inspected_members"]
    member_results = parsed["member_results"]
    skipped_members = parsed["skipped_members"]
    member_count = parsed["member_count"]
    hosts = parsed["endpoint_candidates"]
    host_rows = parsed["host_candidates"]
    urls = parsed["url_candidates"]
    features = parsed["feature_candidates"]
    versions = parsed["bytecode_versions"]

    if ios_allowed_members is not None and status != "failed":
        orig_members = set(members)
        members = [m for m in members if m in ios_allowed_members]
        member_results = [row for row in member_results if row["member"] in ios_allowed_members]
        skipped_members = [m for m in skipped_members if m in ios_allowed_members]
        urls = [row for row in urls if row["member"] in ios_allowed_members]
        host_rows = [row for row in host_rows if row["member"] in ios_allowed_members]
        if set(members) != orig_members:
            hosts = sorted(
                {str(row["host"]) for row in host_rows if row.get("host")}
                | {str(row["host"]) for row in urls if row.get("host")}
            )
            features = []
            versions = sorted({
                int(row["bytecode_version"])
                for row in member_results
                if row.get("bytecode_version") is not None
            })
            member_count = len(members) + len(skipped_members)
            if "hermes_unbound_members_excluded" not in coverage_gaps and len(coverage_gaps) < MAX_COVERAGE_GAPS:
                coverage_gaps.append("hermes_unbound_members_excluded")
        if not members and not member_results:
            if mode == "auto":
                return
            _record_stage_outcome(
                state,
                mode=mode,
                metadata=_base_metadata(
                    status="skipped",
                    reason="no_hbc_members",
                    coverage_gaps=["no_hbc_members"],
                ),
            )
            return

    inspected_rows = [
        {
            "member": row["member"],
            "status": row["status"],
            "coverage_gap": row["coverage_gap"],
            "candidate_count": row["host_count"] if row["status"] == "ok" else 0,
            "url_count": row["url_count"],
            "feature_count": row["feature_count"],
            **(
                {"bytecode_version": row["bytecode_version"]}
                if row["bytecode_version"] is not None
                else {}
            ),
        }
        for row in member_results
    ]

    if status == "failed":
        reason = gap or (coverage_gaps[0] if coverage_gaps else "hermes_inspection_failed")
        final_gaps = coverage_gaps or [reason]
        _record_stage_outcome(
            state,
            mode=mode,
            metadata=_base_metadata(
                status="failed",
                reason=reason,
                member_count=member_count,
                bytecode_versions=versions,
                inspected_members=inspected_rows,
                skipped_members=skipped_members,
                coverage_gaps=final_gaps,
            ),
        )
        return

    if not members or not inspected_rows:
        _record_stage_outcome(
            state,
            mode=mode,
            metadata=_base_metadata(
                status="failed",
                reason="inspector_unexpected_shape",
                coverage_gaps=["inspector_unexpected_shape"],
            ),
        )
        return

    has_member_issue = any(
        row["status"] != "ok" or row["coverage_gap"] is not None for row in inspected_rows
    )
    if (gap is not None or coverage_gaps or skipped_members or has_member_issue) and status == "ok":
        status = "partial"

    emitted_endpoints: list[Endpoint] = []

    for row in urls:
        url_val = row["url"]
        host_val = row["host"]
        member_val = row["member"]
        emitted_endpoints.append(
            Endpoint(
                value=url_val,
                kind="url",
                is_cleartext=url_val.startswith(("http://", "ws://")),
                is_private=_is_private_host(host_val),
                evidences=[_make_evidence(member_val, expected_sha256)],
            )
        )

    for row in host_rows:
        host_val = row["host"]
        member_val = row["member"]
        emitted_endpoints.append(
            Endpoint(
                value=host_val,
                kind=_host_kind(host_val),
                is_private=_is_private_host(host_val),
                evidences=[_make_evidence(member_val, expected_sha256)],
            )
        )

    state.endpoints.extend(emitted_endpoints)

    reason = "" if status == "ok" else (gap or (coverage_gaps[0] if coverage_gaps else "partial_hermes_coverage"))
    metadata = _base_metadata(
        status=status,
        reason=reason,
        member_count=member_count,
        bytecode_versions=versions,
        inspected_members=inspected_rows,
        skipped_members=skipped_members,
        host_candidates=sorted(hosts),
        url_candidate_count=len(urls),
        feature_candidates=features,
        coverage_gaps=coverage_gaps,
        rich_extraction_covered=True,
    )
    _record_stage_outcome(state, mode=mode, metadata=metadata)

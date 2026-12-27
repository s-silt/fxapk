"""Bounded offline Hermes bytecode inspection bridge for ``fxapk analyze``.

Invokes only the allowlisted installed ``fxapk-hermes`` plugin's
``fxapk_hermes.plugin.inspect_local`` (which runs ``python -I`` via
``run_owned`` with bounded stdout/stderr) on regular ``.hbc`` members or a header-matched React Native bundle
validated through ``BoundedApkZip`` and extracted into an owned temporary
scratch directory.

Outputs are strictly host-only ``derived-hermes`` metadata receipts:
never runtime evidence, never closure evidence, never written into
``report.endpoints``, and never used for automatic network follow-up.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import sys
import tempfile
import time
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fxapk.core.appframework import STATIC_DERIVED_BASIS
from fxapk.core.bounded_io import read_limited
from fxapk.core.evidence_archive import ArchiveError, BoundedApkZip, Limits
from fxapk.plugins.registry import discover_plugins

HERMES_MODES = frozenset({"auto", "off", "required"})

MAX_APK_BYTES = 256 * 1024 * 1024
MAX_APK_MEMBERS = 100_000
MAX_APK_METADATA_BYTES = 16 * 1024 * 1024
MAX_HBC_MEMBERS = 4
MAX_HBC_MEMBER_BYTES = 16 * 1024 * 1024
MAX_HBC_TOTAL_BYTES = 32 * 1024 * 1024
MAX_HOST_CANDIDATES = 512
MAX_SKIPPED_MEMBERS = MAX_HBC_MEMBERS
MAX_COVERAGE_GAPS = 32
DIGEST_COVERAGE_GAP_CAP = 16
INSPECT_TIMEOUT_SECONDS = 30
ZIP_PARSE_DEADLINE_SECONDS = 30.0

_RN_BUNDLE = "assets/index.android.bundle"
_HBC_MAGIC = (0x1F1903C103BC1FC6).to_bytes(8, "little")

_GAP_CODE_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_VALID_STATUSES = frozenset({"ok", "partial", "failed", "skipped", "unavailable"})
_REDACTED_DIGEST_CODE = "hermes_redacted_code"
_ALLOWED_DIGEST_CODES = frozenset({
    "hermes_coverage_gap",
    "hermes_invalid_gap_shape",
    "hermes_plugin_unavailable",
    "hermes_plugin_module_untrusted",
    "hermes_inspector_missing",
    "apk_not_regular_file",
    "apk_size_limit_exceeded",
    "apk_read_failed",
    "single_apk_required",
    "sample_sha256_missing_or_invalid",
    "sample_sha256_mismatch",
    "no_hbc_members",
    "hbc_bundle_invalid_header",
    "hbc_member_limit_exceeded",
    "hbc_member_oversize",
    "hbc_total_budget_exceeded",
    "inspector_invocation_failed",
    "inspector_unexpected_shape",
    "invalid_host_candidate_dropped",
    "host_candidate_limit_exceeded",
    "partial_hermes_coverage",
    "hermes_inspection_failed",
    "apk_zip_duplicate_member",
    "archive_member_path_invalid",
    "apk_zip_unsupported_member_type",
    "legacy_plugin_host_only",
})


def _base_receipt(
    *,
    status: str,
    reason: str,
    member_count: int = 0,
    inspected_members: list[dict[str, Any]] | None = None,
    skipped_members: list[str] | None = None,
    host_candidates: list[str] | None = None,
    coverage_gaps: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "status": status,
        "reason": reason,
        "provenance": "derived-hermes",
        "host_only": True,
        "runtime_observed": False,
        "closure_evidence": False,
        "member_count": member_count,
        "inspected_members": (inspected_members or [])[:MAX_HBC_MEMBERS],
        "skipped_members": (skipped_members or [])[:MAX_SKIPPED_MEMBERS],
        "host_candidates": (host_candidates or [])[:MAX_HOST_CANDIDATES],
        "coverage_gaps": (coverage_gaps or [])[:MAX_COVERAGE_GAPS],
    }


def _is_valid_sha256(value: object) -> bool:
    return isinstance(value, str) and _SHA256_RE.fullmatch(value) is not None


def _is_sanitized_host(value: object) -> bool:
    if not isinstance(value, str) or not value or not value.isascii() or len(value) > 253:
        return False
    if any(ch.isspace() for ch in value):
        return False
    if any(ch in value for ch in ("://", "/", "\\", "?", "#", "@", "%")):
        return False
    try:
        addr = ipaddress.ip_address(value)
        canonical = (
            f"::ffff:{addr.ipv4_mapped}"
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None
            else str(addr)
        )
        return value == canonical or value == str(addr)
    except ValueError:
        if ":" in value or "." not in value or value != value.lower():
            return False
        return all(_HOST_LABEL_RE.fullmatch(label) is not None for label in value.split("."))


def _normalize_gap_codes(value: object) -> list[str]:
    if value is None or value is False:
        return []
    if value is True:
        return ["hermes_coverage_gap"]
    if isinstance(value, str) and _GAP_CODE_RE.fullmatch(value):
        return [value]
    if isinstance(value, list):
        return [
            item
            for item in value
            if isinstance(item, str) and _GAP_CODE_RE.fullmatch(item)
        ]
    return ["hermes_invalid_gap_shape"]


def _resolve_allowlisted_inspector() -> tuple[Callable[..., object] | None, str]:
    """Resolve ``fxapk_hermes.plugin.inspect_local`` via the allowlisted registry."""
    plugins, statuses = discover_plugins(("hermes",))
    if not plugins:
        reason = "hermes_plugin_unavailable"
        for item in statuses:
            if item.get("name") == "hermes" and item.get("reason"):
                reason = str(item["reason"])
                break
        return None, reason
    plugin = plugins[0]
    module_name = type(plugin).__module__
    if module_name != "fxapk_hermes.plugin":
        return None, "hermes_plugin_module_untrusted"
    module = sys.modules.get(module_name)
    inspector = getattr(module, "inspect_local", None) if module is not None else None
    if not callable(inspector):
        return None, "hermes_inspector_missing"
    return inspector, ""


def _read_apk_bytes(apk_path: Path) -> tuple[bytes | None, str]:
    try:
        if apk_path.is_symlink() or not apk_path.is_file():
            return None, "apk_not_regular_file"
        size = apk_path.stat().st_size
        if size > MAX_APK_BYTES:
            return None, "apk_size_limit_exceeded"
        with apk_path.open("rb") as handle:
            raw = read_limited(handle, MAX_APK_BYTES)
    except (OSError, ValueError):
        return None, "apk_read_failed"
    return raw, ""


def _read_rn_bundle(archive: BoundedApkZip) -> bytes | None:
    """RNGP moves hermesc output back to bundleFile, also used for plain JS."""
    payload = archive.read(_RN_BUNDLE, MAX_HBC_MEMBER_BYTES)
    if not payload.startswith(_HBC_MAGIC):
        return None
    # Fixed header + SHA-1 footer. Version, checksum and tables are plugin checks.
    if len(payload) < 128 + 20 or int.from_bytes(payload[32:36], "little") != len(payload):
        raise ArchiveError("hbc_bundle_invalid_header")
    return payload


def run_offline_hermes_analysis(
    apk_path: Path,
    *,
    expected_sha256: object = None,
    split_input: bool = False,
    timeout: int = INSPECT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Run bounded offline Hermes inspection on explicit bytecode and the default RN asset."""
    if split_input or apk_path.is_dir():
        return _base_receipt(
            status="skipped",
            reason="single_apk_required",
            coverage_gaps=["single_apk_required"],
        )

    if not _is_valid_sha256(expected_sha256):
        return _base_receipt(
            status="failed",
            reason="sample_sha256_missing_or_invalid",
            coverage_gaps=["sample_sha256_missing_or_invalid"],
        )

    raw, read_err = _read_apk_bytes(apk_path)
    if raw is None:
        return _base_receipt(
            status="failed",
            reason=read_err,
            coverage_gaps=[read_err],
        )

    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        return _base_receipt(
            status="failed",
            reason="sample_sha256_mismatch",
            coverage_gaps=["sample_sha256_mismatch"],
        )

    try:
        archive = BoundedApkZip(
            raw,
            Limits(
                archive_bytes=MAX_APK_BYTES,
                total_bytes=MAX_APK_BYTES,
                member_bytes=MAX_APK_BYTES,
                members=MAX_APK_MEMBERS,
                metadata_bytes=MAX_APK_METADATA_BYTES,
            ),
            deadline=time.monotonic() + ZIP_PARSE_DEADLINE_SECONDS,
        )
    except (ArchiveError, zipfile.BadZipFile, UnicodeError, zlib.error, EOFError, NotImplementedError) as exc:
        code = exc.code if isinstance(exc, ArchiveError) else "archive_decode_failed"
        return _base_receipt(status="failed", reason=code, coverage_gaps=[code])

    # BoundedApkZip already rejects duplicates, case aliases and path collisions.
    # Preserve the order and budgets of explicitly named .hbc members first.
    hbc_members = sorted(name for name in archive.files if name.lower().endswith(".hbc"))
    if _RN_BUNDLE in archive.files:
        hbc_members.append(_RN_BUNDLE)
    selected: list[str] = []
    skipped: list[str] = []
    gaps: list[str] = []
    total_selected_bytes = 0

    for name in hbc_members:
        if len(selected) >= MAX_HBC_MEMBERS:
            skipped.append(name)
            if "hbc_member_limit_exceeded" not in gaps:
                gaps.append("hbc_member_limit_exceeded")
            continue
        info = archive.files[name]
        if info.file_size > MAX_HBC_MEMBER_BYTES:
            skipped.append(name)
            if "hbc_member_oversize" not in gaps:
                gaps.append("hbc_member_oversize")
            continue
        if total_selected_bytes + info.file_size > MAX_HBC_TOTAL_BYTES:
            skipped.append(name)
            if "hbc_total_budget_exceeded" not in gaps:
                gaps.append("hbc_total_budget_exceeded")
            continue
        selected.append(name)
        total_selected_bytes += info.file_size

    bundle_payload = None
    if _RN_BUNDLE in selected:
        try:
            bundle_payload = _read_rn_bundle(archive)
        except (ArchiveError, zlib.error) as exc:
            selected.remove(_RN_BUNDLE)
            skipped.append(_RN_BUNDLE)
            gaps.append(exc.code if isinstance(exc, ArchiveError) else "archive_decode_failed")
        else:
            if bundle_payload is None:  # Plain JS is not an HBC inspection or a gap.
                selected.remove(_RN_BUNDLE)
                hbc_members.remove(_RN_BUNDLE)

    if not hbc_members:
        return _base_receipt(
            status="skipped",
            reason="no_hbc_members",
            member_count=0,
        )

    if not selected and _RN_BUNDLE in skipped:
        return _base_receipt(
            status="failed", reason=gaps[0], member_count=len(hbc_members),
            skipped_members=skipped, coverage_gaps=sorted(set(gaps)),
        )

    inspector, plugin_err = _resolve_allowlisted_inspector()
    if inspector is None:
        return _base_receipt(
            status="unavailable",
            reason=plugin_err,
            member_count=len(hbc_members),
            skipped_members=hbc_members[:MAX_HBC_MEMBERS],
            coverage_gaps=[plugin_err],
        )

    inspected: list[dict[str, Any]] = []
    hosts: set[str] = set()
    ok_count = 0
    failed_count = 0

    with tempfile.TemporaryDirectory(prefix="fxapk-hermes-") as tmpdir:
        scratch_root = Path(tmpdir)
        for idx, member_name in enumerate(selected):
            try:
                payload = (
                    bundle_payload if member_name == _RN_BUNDLE and bundle_payload is not None
                    else archive.read(member_name, MAX_HBC_MEMBER_BYTES)
                )
            except (ArchiveError, zlib.error) as exc:
                code = exc.code if isinstance(exc, ArchiveError) else "archive_decode_failed"
                failed_count += 1
                gaps.append(code)
                inspected.append({
                    "member": member_name,
                    "status": "failed",
                    "coverage_gap": code,
                    "candidate_count": 0,
                })
                continue

            target = scratch_root / f"member_{idx:02d}.hbc"
            target.write_bytes(payload)
            try:
                result = inspector(target, timeout=timeout)
            except Exception:
                failed_count += 1
                gaps.append("inspector_invocation_failed")
                inspected.append({
                    "member": member_name,
                    "status": "failed",
                    "coverage_gap": "inspector_invocation_failed",
                    "candidate_count": 0,
                })
                continue

            if not isinstance(result, dict):
                failed_count += 1
                gaps.append("inspector_unexpected_shape")
                inspected.append({
                    "member": member_name,
                    "status": "failed",
                    "coverage_gap": "inspector_unexpected_shape",
                    "candidate_count": 0,
                })
                continue

            member_status = result.get("status")
            member_gaps = _normalize_gap_codes(result.get("coverage_gap"))
            raw_candidates = result.get("endpoint_candidates")
            if (
                member_status not in ("ok", "failed")
                or not isinstance(raw_candidates, list)
                or len(raw_candidates) > MAX_HOST_CANDIDATES
            ):
                failed_count += 1
                gaps.append("inspector_unexpected_shape")
                inspected.append({
                    "member": member_name,
                    "status": "failed",
                    "coverage_gap": "inspector_unexpected_shape",
                    "candidate_count": 0,
                })
                continue

            valid_hosts: list[str] = []
            for item in raw_candidates:
                if _is_sanitized_host(item):
                    valid_hosts.append(item)
                else:
                    member_gaps.append("invalid_host_candidate_dropped")

            if member_status == "ok":
                ok_count += 1
                for host in valid_hosts:
                    if len(hosts) < MAX_HOST_CANDIDATES:
                        hosts.add(host)
                    elif "host_candidate_limit_exceeded" not in gaps:
                        gaps.append("host_candidate_limit_exceeded")
            else:
                failed_count += 1

            gaps.extend(member_gaps)
            inspected.append({
                "member": member_name,
                "status": member_status,
                "coverage_gap": member_gaps[0] if len(member_gaps) == 1 else (member_gaps or None),
                "candidate_count": len(valid_hosts) if member_status == "ok" else 0,
            })

    dedup_gaps = sorted(dict.fromkeys(gaps))
    sorted_hosts = sorted(hosts)
    if ok_count > 0 and failed_count == 0 and not skipped and not dedup_gaps:
        overall_status = "ok"
        overall_reason = ""
    elif ok_count > 0:
        overall_status = "partial"
        overall_reason = dedup_gaps[0] if dedup_gaps else "partial_hermes_coverage"
    else:
        overall_status = "failed"
        overall_reason = dedup_gaps[0] if dedup_gaps else "hermes_inspection_failed"

    return _base_receipt(
        status=overall_status,
        reason=overall_reason,
        member_count=len(hbc_members),
        inspected_members=inspected,
        skipped_members=skipped[:MAX_HBC_MEMBERS],
        host_candidates=sorted_hosts,
        coverage_gaps=dedup_gaps,
    )


def build_decode_provenance(meta: dict[str, Any]) -> list[dict[str, str]]:
    """Index successful static receipts with fixed report-relative JSON pointers.

    Never copy member paths, candidate values, digests, or arbitrary keys. This
    is a report navigation aid, not a new endpoint or verification assertion.
    """
    pointers: list[dict[str, str]] = []
    hermes = meta.get("hermes_analysis")

    def _static_receipt(row: dict[str, Any]) -> bool:
        return (
            row.get("provenance") == "derived-hermes"
            and row.get("host_only") is True
            and row.get("runtime_observed") is False
            and row.get("closure_evidence") is False
            and row.get("status") in ("ok", "partial")
        )

    def _member_pointers(row: dict[str, Any], prefix: str) -> None:
        members = row.get("inspected_members")
        if isinstance(members, list):
            for index, member in enumerate(members[:MAX_HBC_MEMBERS]):
                if isinstance(member, dict) and member.get("status") == "ok":
                    pointers.append({
                        "framework": "hermes",
                        "json_pointer": f"{prefix}/inspected_members/{index}/status",
                    })

    if isinstance(hermes, dict) and _static_receipt(hermes):
        _member_pointers(hermes, "/meta/hermes_analysis")
        extras = hermes.get("additional_split_members")
        for pos, extra in enumerate(extras[:MAX_HBC_MEMBERS] if isinstance(extras, list) else []):
            if isinstance(extra, dict) and _static_receipt(extra):
                _member_pointers(extra, f"/meta/hermes_analysis/additional_split_members/{pos}")
    unity = meta.get("unity_il2cpp")
    if (
        isinstance(unity, dict)
        and unity.get("basis") == STATIC_DERIVED_BASIS
        and unity.get("status") == "parsed"
    ):
        pointers.append({"framework": "unity_il2cpp", "json_pointer": "/meta/unity_il2cpp/status"})
    return pointers


def _sanitize_digest_code(value: object) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    if value in _ALLOWED_DIGEST_CODES:
        return value
    return _REDACTED_DIGEST_CODE


def _unsupported_rn_bytecode(raw: dict[str, Any]) -> bool:
    """Recognize exact closed-shape v1 or v2 RN unsupported-version receipts."""
    if raw.get("reason") != "unsupported_version":
        return False
    # Dict equality alone would conflate JSON booleans and numbers.
    members = raw.get("inspected_members")
    if not (
        raw.get("host_only") is True
        and raw.get("runtime_observed") is False
        and raw.get("closure_evidence") is False
        and type(raw.get("member_count")) is int
        and isinstance(members, list)
        and len(members) == 1
        and isinstance(members[0], dict)
        and type(members[0].get("candidate_count")) is int
    ):
        return False
    expected_v1 = _base_receipt(
        status="failed",
        reason="unsupported_version",
        member_count=1,
        inspected_members=[{
            "member": _RN_BUNDLE,
            "status": "failed",
            "coverage_gap": "unsupported_version",
            "candidate_count": 0,
        }],
        coverage_gaps=["unsupported_version"],
    )
    if raw == expected_v1:
        return True
    member0 = members[0]
    if not (
        raw.get("query_stripped") is True
        and type(raw.get("url_candidate_count")) is int
        and type(raw.get("endpoint_candidate_count")) is int
        and type(member0.get("url_count")) is int
        and type(member0.get("feature_count")) is int
    ):
        return False
    expected_v2 = {
        "schema_version": "fxapk-hermes/2",
        "status": "failed",
        "reason": "unsupported_version",
        "provenance": "derived-hermes",
        "host_only": True,
        "endpoint_projection": "host_only",
        "query_stripped": True,
        "runtime_observed": False,
        "closure_evidence": False,
        "member_count": 1,
        "bytecode_versions": [],
        "inspected_members": [{
            "member": _RN_BUNDLE,
            "status": "failed",
            "coverage_gap": "unsupported_version",
            "candidate_count": 0,
            "url_count": 0,
            "feature_count": 0,
        }],
        "skipped_members": [],
        "host_candidates": [],
        "url_candidate_count": 0,
        "endpoint_candidate_count": 0,
        "feature_candidates": [],
        "coverage_gaps": ["unsupported_version"],
    }
    return raw == expected_v2


def project_hermes_for_digest(raw: object) -> dict[str, Any] | None:
    """Project a bounded host-only Hermes metadata summary for default ``digest``."""
    if not isinstance(raw, dict):
        return None
    raw_status = raw.get("status")
    status = raw_status if isinstance(raw_status, str) and raw_status in _VALID_STATUSES else "unknown"
    reason = _sanitize_digest_code(raw.get("reason")) or ""
    raw_hosts = raw.get("host_candidates")
    bounded_hosts = raw_hosts[:MAX_HOST_CANDIDATES] if isinstance(raw_hosts, list) else []
    host_candidate_count = sum(1 for item in bounded_hosts if _is_sanitized_host(item))
    raw_gaps = raw.get("coverage_gaps")
    bounded_gaps = raw_gaps[:MAX_COVERAGE_GAPS] if isinstance(raw_gaps, list) else []
    gaps: list[str] = []
    for item in bounded_gaps:
        code = _sanitize_digest_code(item)
        if code is not None and code not in gaps:
            gaps.append(code)
            if len(gaps) >= DIGEST_COVERAGE_GAP_CAP:
                break
    if _unsupported_rn_bytecode(raw):
        reason = "hbc_unsupported_version"
        gaps = [reason]
    raw_inspected = raw.get("inspected_members")
    inspected_count = (
        min(len(raw_inspected), MAX_HBC_MEMBERS) if isinstance(raw_inspected, list) else 0
    )
    raw_skipped = raw.get("skipped_members")
    skipped_count = (
        min(len(raw_skipped), MAX_SKIPPED_MEMBERS) if isinstance(raw_skipped, list) else 0
    )
    member_count = raw.get("member_count")
    clamped_member_count = (
        min(member_count, MAX_APK_MEMBERS) if type(member_count) is int and member_count >= 0 else 0
    )
    return {
        "status": status,
        "reason": reason,
        "provenance": "derived-hermes",
        "host_only": True,
        "runtime_observed": False,
        "closure_evidence": False,
        "member_count": clamped_member_count,
        "inspected_count": inspected_count,
        "skipped_count": skipped_count,
        "host_candidate_count": host_candidate_count,
        "coverage_gaps": gaps,
    }

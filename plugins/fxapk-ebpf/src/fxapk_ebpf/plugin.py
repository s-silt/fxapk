"""Lazy-loaded CLI plugin for offline ELF/APK SSL uprobe static offset verification.

Cold-start & forensic invariants:
- Importing this module or calling :func:`load_plugin` / ``register_cli`` NEVER
  imports ``uprobe_offset_locator`` or loads ``ssl_uprobe_signatures.v1.json``.
- ``fxapk/plugins/registry.py`` enables this plugin by default via command-scoped
  lazy loading and disables it when ``FXAPK_DISABLE_EBPF=1``,
  ``FXAPK_ENABLE_EBPF=0``, or root CLI ``--disable-ebpf`` is set.
  Enabling the CLI never authorizes live device access, ``adb``, or BPF attachment.
- Read-only bounded local file / APK-member parsing only; rejects symlinks,
  Windows junctions/reparse points, path traversal, and ambiguous/unverified offsets.
- Whenever an offset cannot be 100% verified under the R&D-3 precision contract,
  strictly returns ``offset_unverified`` (zero false hooks) and never elevates
  ``closure.status``.
"""

from __future__ import annotations

import hashlib
import importlib.resources
import io
import json
import math
import os
import re
import stat
import struct
import zipfile
import zlib
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO, cast

import typer

from fxapk.core.atomic import atomic_create_bytes
from fxapk.core.bounded_io import read_limited
from fxapk.dynamic.capabilities import offline_ebpf_capability_summary
from fxapk.dynamic.ebpf_ingest import (
    EBPF_EVENTS_SCHEMA,
    EBPF_RUNTIME_SOURCE,
    ORIGINAL_APK_IDENTITY,
    REVIEW_ONLY_OWNERSHIP_REASON,
    UNMODIFIED_RUNTIME_VARIANT,
)
from fxapk.plugins.contracts import PLUGIN_API_VERSION

from . import __version__

if TYPE_CHECKING:
    from .uprobe_offset_locator import UprobeOffsetLocator

EBPF_OPT_IN_ENV = "FXAPK_ENABLE_EBPF"
EBPF_OPT_OUT_ENV = "FXAPK_DISABLE_EBPF"
CAPABILITIES_SCHEMA = "fxapk.ebpf_plugin_capabilities.v1"
RECEIPT_SCHEMA = "fxapk.ebpf_uprobe_receipt.v1"
SIGNATURES_RESOURCE_NAME = "ssl_uprobe_signatures.v1.json"

EXPECTED_SIGNATURES_FILE_SHA256 = (
    "6705589a0034b4532e2c75abc209c962d1dfb0a52ce4795ca4e1cd1d374cabe7"
)
EXPECTED_CANONICAL_PAYLOAD_SHA256 = (
    "dca0fdd2607da6f6f625c5988114d811695a58324a61f58773e20624cc6d06c3"
)
EXPECTED_FXAPK_STABLE_DIGEST = (
    "86ec8e8f0b9eea78d0bae2e913589ac45bc27b8e1454f20bdc8098ca69538400"
)

MAX_ELF_FILE_BYTES = 128 * 1024 * 1024
MAX_APK_BYTES = 256 * 1024 * 1024

_SUPPORTED_MEMBER_RE = re.compile(r"lib/(arm64-v8a|armeabi-v7a)/[A-Za-z0-9._-]{1,128}\.so\Z")
_ANY_LIB_MEMBER_RE = re.compile(r"lib/([A-Za-z0-9._-]{1,32})/[A-Za-z0-9._-]{1,128}\.so\Z")

_TARGET_BPF_SECTION: dict[str, str] = {
    "ssl_crypto_x509_session_verify_cert_chain": "uprobe/ssl_crypto_x509_session_verify_cert_chain",
    "SSL_read": "uprobe/SSL_read",
    "SSL_write": "uprobe/SSL_write",
    "ssl_log_secret": "uprobe/ssl_log_secret",
}
_TARGET_INGEST_EVENT: dict[str, tuple[str, str]] = {
    "ssl_crypto_x509_session_verify_cert_chain": ("tls_handshake", "handshake"),
    "SSL_read": ("tls_read", "read"),
    "SSL_write": ("tls_write", "write"),
    "ssl_log_secret": ("tls_handshake", "handshake"),
}

_CACHED_LOCATOR: UprobeOffsetLocator | None = None

ebpf_app = typer.Typer(
    add_completion=False,
    rich_markup_mode=None,
    help="Offline ELF/APK SSL uprobe static offset locator.",
)


class EbpfPluginError(ValueError):
    """Stable machine-readable error reason without leaking sample paths or bytes."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def is_ebpf_enabled() -> bool:
    """Return True unless eBPF is explicitly opted out via env or CLI."""
    from fxapk.plugins.registry import is_plugin_disabled

    return not is_plugin_disabled("ebpf")


def _forensic_boundary() -> dict[str, bool]:
    return {
        "offline_static_only": True,
        "adb_connected": False,
        "kernel_probe_attached": False,
        "bpf_program_loaded": False,
        "live_attach_authorized": False,
        "closure_status_elevated": False,
        "closure_evaluated": False,
    }


def _is_reparse(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(getattr(info, "st_mode", 0)):
        return True
    if getattr(info, "st_reparse_tag", 0):
        return True
    attributes = getattr(info, "st_file_attributes", 0) or 0
    if attributes & 0x400:
        return True
    probe = getattr(path, "is_junction", None)
    if not callable(probe):
        return False
    try:
        return bool(probe())
    except OSError:
        return False


def _reject_reparse_ancestors(path: Path) -> None:
    current = path
    for _ in range(64):
        if _is_reparse(current):
            raise EbpfPluginError("reparse_forbidden")
        if current.parent == current:
            return
        current = current.parent
    raise EbpfPluginError("reparse_forbidden")


def _read_regular_bounded(path: Path, limit: int) -> bytes:
    _reject_reparse_ancestors(path)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise EbpfPluginError("not_a_regular_file") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise EbpfPluginError("not_a_regular_file")
        if info.st_size <= 0:
            raise EbpfPluginError("empty_input")
        if info.st_size > limit:
            raise EbpfPluginError("oversize_input")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            data = read_limited(stream, limit)
    except EbpfPluginError:
        raise
    except (OSError, ValueError) as exc:
        raise EbpfPluginError("input_read_failed") from exc
    finally:
        if fd >= 0:
            os.close(fd)
    if not data:
        raise EbpfPluginError("empty_input")
    if len(data) > limit:
        raise EbpfPluginError("oversize_input")
    return data


def _write_receipt_atomic(out: Path, receipt: dict[str, Any]) -> None:
    _reject_reparse_ancestors(out)
    _reject_reparse_ancestors(out.parent)
    if out.exists() or _is_reparse(out):
        raise EbpfPluginError("output_exists")
    out.parent.mkdir(parents=True, exist_ok=True)
    _reject_reparse_ancestors(out.parent)
    encoded = (json.dumps(receipt, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    if not atomic_create_bytes(out, encoded):
        raise EbpfPluginError("output_exists")


def _elf_header_abi(data: bytes) -> str | None:
    if len(data) < 20 or data[:4] != b"\x7fELF" or data[5] != 1:
        return None
    elf_class = data[4]
    machine = struct.unpack_from("<H", data, 18)[0]
    if elf_class == 2 and machine == 183:
        return "arm64-v8a"
    if elf_class == 1 and machine == 40:
        return "armeabi-v7a"
    return "unsupported"


def _validate_member_path(member: str) -> str:
    if (
        not isinstance(member, str)
        or not member
        or "\x00" in member
        or "\\" in member
        or ":" in member
        or member.startswith("/")
        or ".." in member.split("/")
    ):
        raise EbpfPluginError("invalid_member")
    supported = _SUPPORTED_MEMBER_RE.fullmatch(member)
    if supported is not None:
        return supported.group(1)
    any_lib = _ANY_LIB_MEMBER_RE.fullmatch(member)
    if any_lib is not None:
        raise EbpfPluginError("unsupported_abi")
    raise EbpfPluginError("invalid_member")


def _extract_apk_member_bounded(apk: Path, member: str) -> tuple[bytes, dict[str, Any]]:
    expected_abi = _validate_member_path(member)
    apk_bytes = _read_regular_bounded(apk, MAX_APK_BYTES)
    apk_sha256 = hashlib.sha256(apk_bytes).hexdigest()
    try:
        archive = zipfile.ZipFile(io.BytesIO(apk_bytes))
    except (zipfile.BadZipFile, OSError) as exc:
        raise EbpfPluginError("invalid_apk_archive") from exc
    try:
        matches = [info for info in archive.infolist() if info.filename == member]
        if len(matches) != 1:
            raise EbpfPluginError("member_missing_or_duplicate")
        info = matches[0]
        if (
            info.is_dir()
            or info.orig_filename != member
            or (info.flag_bits & 0x1) != 0
            or stat.S_IFMT(info.external_attr >> 16) not in (0, stat.S_IFREG)
        ):
            raise EbpfPluginError("invalid_member")
        if info.file_size <= 0:
            raise EbpfPluginError("empty_member")
        if info.file_size > MAX_ELF_FILE_BYTES:
            raise EbpfPluginError("oversize_member")
        try:
            with archive.open(info, "r") as handle:
                blob = read_limited(cast(BinaryIO, handle), MAX_ELF_FILE_BYTES)
        except (zipfile.BadZipFile, zlib.error, RuntimeError, EOFError, ValueError) as exc:
            raise EbpfPluginError("invalid_apk_archive") from exc
    finally:
        archive.close()
    if len(blob) > MAX_ELF_FILE_BYTES:
        raise EbpfPluginError("oversize_member")
    if len(blob) != info.file_size:
        raise EbpfPluginError("member_size_mismatch")
    detected_abi = _elf_header_abi(blob)
    if detected_abi is None:
        raise EbpfPluginError("member_not_elf")
    if detected_abi == "unsupported":
        raise EbpfPluginError("unsupported_abi")
    if detected_abi != expected_abi:
        raise EbpfPluginError("abi_mismatch")
    source_meta: dict[str, Any] = {
        "kind": "apk_member",
        "apk_sha256": apk_sha256,
        "apk_size_bytes": len(apk_bytes),
        "member": member,
        "member_abi": expected_abi,
        "elf_size_bytes": len(blob),
    }
    return blob, source_meta


def load_verified_locator(
    *,
    signatures_path: Path | None = None,
    expected_file_sha256: str = EXPECTED_SIGNATURES_FILE_SHA256,
) -> UprobeOffsetLocator:
    """Load and self-verify ``ssl_uprobe_signatures.v1.json`` against pinned SHA-256 digests."""
    from .uprobe_offset_locator import UprobeOffsetLocator

    if signatures_path is not None:
        try:
            locator = UprobeOffsetLocator.from_json_file(
                signatures_path,
                expected_sha256=expected_file_sha256,
            )
        except ValueError as exc:
            raise EbpfPluginError(f"signatures_verification_failed:{exc}") from exc
    else:
        resource = importlib.resources.files("fxapk_ebpf").joinpath(SIGNATURES_RESOURCE_NAME)
        try:
            with importlib.resources.as_file(resource) as resolved_path:
                locator = UprobeOffsetLocator.from_json_file(
                    resolved_path,
                    expected_sha256=expected_file_sha256,
                )
        except ValueError as exc:
            raise EbpfPluginError(f"signatures_verification_failed:{exc}") from exc
        except OSError as exc:
            raise EbpfPluginError("signatures_resource_unavailable") from exc

    if signatures_path is None:
        if locator.digest != EXPECTED_CANONICAL_PAYLOAD_SHA256:
            raise EbpfPluginError("signatures_canonical_digest_mismatch")
        if locator.stable_digest != EXPECTED_FXAPK_STABLE_DIGEST:
            raise EbpfPluginError("signatures_stable_digest_mismatch")
    return locator


def get_verified_locator() -> UprobeOffsetLocator:
    """Lazily initialize and cache the self-verified packaged signature bank."""
    global _CACHED_LOCATOR
    if _CACHED_LOCATOR is None:
        _CACHED_LOCATOR = load_verified_locator()
    return _CACHED_LOCATOR


def capabilities_report() -> dict[str, Any]:
    """Return offline plugin capability & signature verification status (no device/adb IO)."""
    from .uprobe_offset_locator import SCHEMA_VERSION, SUPPORTED_ABIS, TARGETS

    try:
        locator = get_verified_locator()
    except EbpfPluginError as exc:
        return {
            "schema_version": CAPABILITIES_SCHEMA,
            "status": "unavailable",
            "reason": exc.code,
            "plugin": "fxapk-ebpf",
            "version": __version__,
            "opt_in_env": EBPF_OPT_IN_ENV,
            "opt_out_env": EBPF_OPT_OUT_ENV,
            "opt_in_enabled": is_ebpf_enabled(),
            "live_attach_authorized": False,
            "forensic_boundary": _forensic_boundary(),
            "ebpf_ingest_capability": offline_ebpf_capability_summary(
                provenance_verified=False,
                unmodified_runtime=False,
            ),
        }

    return {
        "schema_version": CAPABILITIES_SCHEMA,
        "status": "ok",
        "reason": "",
        "plugin": "fxapk-ebpf",
        "version": __version__,
        "opt_in_env": EBPF_OPT_IN_ENV,
        "opt_out_env": EBPF_OPT_OUT_ENV,
        "opt_in_enabled": is_ebpf_enabled(),
        "live_attach_authorized": False,
        "supported_abis": sorted(SUPPORTED_ABIS),
        "targets": list(TARGETS),
        "signatures_schema_version": SCHEMA_VERSION,
        "signatures_file_sha256": EXPECTED_SIGNATURES_FILE_SHA256,
        "signatures_digest": locator.digest,
        "signatures_stable_digest": locator.stable_digest,
        "forensic_boundary": _forensic_boundary(),
        "ebpf_ingest_capability": offline_ebpf_capability_summary(
            provenance_verified=False,
            unmodified_runtime=False,
        ),
    }


def _build_ingest_handoff(
    *,
    abi: str,
    elf_sha256: str,
    source_meta: dict[str, Any],
    results: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    verified_points: list[dict[str, Any]] = []
    unverified_targets: list[dict[str, str]] = []
    for target, row in results.items():
        if row.get("status") == "verified_candidate":
            ev_type, direction = _TARGET_INGEST_EVENT[target]
            point: dict[str, Any] = {
                "target": target,
                "bpf_section": _TARGET_BPF_SECTION[target],
                "ingest_event_type": ev_type,
                "ingest_direction": direction,
                "abi": abi,
                "isa_mode": row["isa_mode"],
                "elf_sha256": elf_sha256,
                "elf_va": row["elf_va"],
                "insn_file_offset": row["insn_file_offset"],
                "uprobe_register_offset": row["uprobe_register_offset"],
                "thumb_interwork_vaddr": row["thumb_interwork_vaddr"],
                "matched_signature_id": row["matched_signature_id"],
                "evidence_level": "heuristic_candidate",
            }
            if source_meta.get("kind") == "apk_member":
                point["apk_sha256"] = source_meta["apk_sha256"]
                point["apk_member"] = source_meta["member"]
            verified_points.append(point)
        else:
            unverified_targets.append({
                "target": target,
                "status": "offset_unverified",
                "reason": str(row.get("reason") or "offset_unverified"),
            })

    return {
        "target_schema": EBPF_EVENTS_SCHEMA,
        "runtime_source": EBPF_RUNTIME_SOURCE,
        "required_runtime_variant": UNMODIFIED_RUNTIME_VARIANT,
        "required_apk_identity": ORIGINAL_APK_IDENTITY,
        "default_ownership_posture": REVIEW_ONLY_OWNERSHIP_REASON,
        "closure_status_effect": "none",
        "capability_summary": offline_ebpf_capability_summary(
            provenance_verified=False,
            unmodified_runtime=False,
        ),
        "verified_uprobe_points": verified_points,
        "unverified_targets": unverified_targets,
    }


def _unverified_failure_receipt(
    reason: str,
    *,
    requested_targets: tuple[str, ...],
    source_meta: dict[str, Any] | None = None,
    signatures_digest: str = "",
) -> dict[str, Any]:
    elf_sha = str((source_meta or {}).get("elf_sha256") or "")
    results = {
        target: {
            "status": "offset_unverified",
            "reason": reason,
            "evidence_level": "heuristic_candidate",
            **({"elf_sha256": elf_sha} if elf_sha else {}),
        }
        for target in requested_targets
    }
    return {
        "schema_version": RECEIPT_SCHEMA,
        "status": "offset_unverified",
        "reason": reason,
        "abi": str((source_meta or {}).get("member_abi") or ""),
        "elf_sha256": elf_sha,
        "signatures_file_sha256": EXPECTED_SIGNATURES_FILE_SHA256,
        "signatures_digest": signatures_digest,
        "evidence_level": "heuristic_candidate",
        "verified_target_count": 0,
        "total_target_count": len(requested_targets),
        "source": source_meta or {"kind": "unverified_input"},
        "results": results,
        "forensic_boundary": _forensic_boundary(),
        "ebpf_ingest_handoff": _build_ingest_handoff(
            abi=str((source_meta or {}).get("member_abi") or ""),
            elf_sha256=elf_sha,
            source_meta=source_meta or {},
            results=results,
        ),
    }


def locate_offsets(
    target_path: Path,
    *,
    member: str | None = None,
    targets: tuple[str, ...] | list[str] | None = None,
    out: Path | None = None,
) -> dict[str, Any]:
    """Offline read-only ELF / APK ``.so`` uprobe offset verification."""
    from .uprobe_offset_locator import TARGETS

    if targets is None or len(targets) == 0:
        requested = TARGETS
    else:
        if len(targets) > len(TARGETS):
            raise EbpfPluginError("invalid_target_list")
        deduped: list[str] = []
        for item in targets:
            if not isinstance(item, str) or item not in TARGETS:
                raise EbpfPluginError("unknown_target")
            if item not in deduped:
                deduped.append(item)
        requested = tuple(deduped)

    locator = get_verified_locator()

    if member is not None:
        elf_bytes, source_meta = _extract_apk_member_bounded(target_path, member)
    else:
        raw_bytes = _read_regular_bounded(target_path, MAX_ELF_FILE_BYTES)
        if raw_bytes[:4] == b"PK\x03\x04":
            raise EbpfPluginError("apk_member_required")
        source_meta = {
            "kind": "elf_file",
            "elf_size_bytes": len(raw_bytes),
        }
        elf_bytes = raw_bytes

    raw_loc = locator.locate_in_elf_bytes(elf_bytes, targets=requested)
    elf_sha256 = str(raw_loc.get("elf_sha256") or "") or hashlib.sha256(elf_bytes).hexdigest()
    source_meta["elf_sha256"] = elf_sha256
    if raw_loc.get("status") != "ok":
        reason = str(raw_loc.get("reason") or raw_loc.get("status") or "elf_layout_unverified")
        receipt = _unverified_failure_receipt(
            reason,
            requested_targets=requested,
            source_meta=source_meta,
            signatures_digest=locator.digest,
        )
        if out is not None:
            _write_receipt_atomic(out, receipt)
        return receipt

    abi = str(raw_loc["abi"])
    results: dict[str, dict[str, Any]] = {}
    verified_count = 0
    for target in requested:
        t_res = raw_loc["results"][target]
        reg_off = t_res.get("uprobe_register_offset")
        score = t_res.get("score")
        top2 = t_res.get("top2_scores")
        cand_cnt = t_res.get("candidate_count")
        elig_cnt = t_res.get("eligible_count")
        runner_up = t_res.get("runner_up_score")
        min_thr = t_res.get("min_score_threshold")
        min_margin = t_res.get("min_ambiguity_margin")
        margin_ok = True
        if cand_cnt is not None and (type(cand_cnt) is not int or cand_cnt < 1):
            margin_ok = False
        if cand_cnt is not None and cand_cnt >= 2:
            if not (
                isinstance(runner_up, (int, float))
                and math.isfinite(float(runner_up))
                and isinstance(min_thr, (int, float))
                and math.isfinite(float(min_thr))
                and isinstance(min_margin, (int, float))
                and math.isfinite(float(min_margin))
                and isinstance(score, (int, float))
                and float(runner_up) < float(min_thr)
                and (float(score) - float(runner_up)) >= float(min_margin)
            ):
                margin_ok = False
        is_unambiguous_verified = (
            t_res.get("status") == "verified_candidate"
            and type(reg_off) is int
            and reg_off >= 0
            and type(t_res.get("insn_file_offset")) is int
            and t_res["insn_file_offset"] == reg_off
            and isinstance(score, (int, float))
            and math.isfinite(float(score))
            and (
                not isinstance(min_thr, (int, float))
                or (math.isfinite(float(min_thr)) and float(score) >= float(min_thr))
            )
            and top2 is None
            and (elig_cnt is None or elig_cnt == 1)
            and margin_ok
        )
        if is_unambiguous_verified:
            verified_count += 1
            results[target] = t_res
        else:
            downgraded = dict(t_res)
            downgraded["status"] = "offset_unverified"
            if not downgraded.get("reason"):
                downgraded["reason"] = "ambiguous_multiple_candidates"
            downgraded.pop("uprobe_register_offset", None)
            results[target] = downgraded

    overall_status = "ok" if verified_count > 0 else "offset_unverified"
    overall_reason = "" if verified_count > 0 else "no_verified_target_offsets"
    receipt = {
        "schema_version": RECEIPT_SCHEMA,
        "status": overall_status,
        "reason": overall_reason,
        "abi": abi,
        "elf_sha256": elf_sha256,
        "signatures_file_sha256": EXPECTED_SIGNATURES_FILE_SHA256,
        "signatures_digest": locator.digest,
        "signatures_stable_digest": locator.stable_digest,
        "evidence_level": "heuristic_candidate",
        "verified_target_count": verified_count,
        "total_target_count": len(requested),
        "source": source_meta,
        "results": results,
        "forensic_boundary": _forensic_boundary(),
        "ebpf_ingest_handoff": _build_ingest_handoff(
            abi=abi,
            elf_sha256=elf_sha256,
            source_meta=source_meta,
            results=results,
        ),
    }
    if out is not None:
        _write_receipt_atomic(out, receipt)
    return receipt


def _emit(payload: dict[str, Any]) -> None:
    typer.echo(json.dumps(payload, ensure_ascii=False))


@ebpf_app.command("capabilities")
def capabilities_command() -> None:
    """Report offline signature readiness and forensic boundaries. Never probes adb/devices."""
    report = capabilities_report()
    _emit(report)
    if report["status"] != "ok":
        raise typer.Exit(1)


@ebpf_app.command("locate-offsets")
def locate_offsets_command(
    elf_or_apk: Path = typer.Argument(..., help="Local ELF .so file, or APK archive with --member."),
    member: str | None = typer.Option(
        None,
        "--member",
        help="Exact APK shared library member path (lib/<abi>/<name>.so).",
    ),
    target: list[str] | None = typer.Option(
        None,
        "--target",
        help="Optional target symbol filter (repeatable; defaults to all 4 SSL targets).",
    ),
    out: Path | None = typer.Option(
        None,
        "--out",
        help="Optional new path to write the full JSON receipt atomically.",
    ),
) -> None:
    """Locate verified static uprobe offsets offline; returns offset_unverified when uncertain."""
    try:
        receipt = locate_offsets(elf_or_apk, member=member, targets=target, out=out)
    except EbpfPluginError as exc:
        from .uprobe_offset_locator import TARGETS

        valid_targets = tuple(t for t in (target or ()) if isinstance(t, str) and t in TARGETS) or TARGETS
        receipt = _unverified_failure_receipt(exc.code, requested_targets=valid_targets)
        _emit(receipt)
        raise typer.Exit(1) from None

    _emit(receipt)
    if receipt["status"] != "ok":
        raise typer.Exit(1)


@ebpf_app.command("collect")
def collect_command(
    serial: str = typer.Option(..., "--serial", help="Target rooted Android device ADB serial."),
    package: str = typer.Option(..., "--package", help="Target Android package name."),
    out: Path = typer.Option(..., "--out", help="New output path for plaintext-free fxapk.ebpf-events.v1 JSONL."),
    apk: Path | None = typer.Option(None, "--apk", help="Optional local APK for verified uprobe offset registration."),
    member: str | None = typer.Option(None, "--member", help="Optional APK shared library member path (lib/<abi>/<name>.so)."),
    duration: int = typer.Option(10, "--duration", min=1, max=600, help="Collection window duration in seconds."),
) -> None:
    """Explicit opt-in Root tracefs uprobe collector emitting plaintext-free fxapk.ebpf-events.v1 JSONL."""
    from .live_collector import LiveCollectorError, collect_uprobe_events

    try:
        receipt = collect_uprobe_events(
            serial=serial,
            package=package,
            out=out,
            apk=apk,
            member=member,
            duration=duration,
        )
    except (LiveCollectorError, EbpfPluginError) as exc:
        _emit({"schema": EBPF_EVENTS_SCHEMA, "status": "failed", "reason": exc.code})
        raise typer.Exit(1) from None
    _emit(receipt)


class EbpfPlugin:
    name = "ebpf"
    api_version = PLUGIN_API_VERSION

    def register_cli(self, parent: Any) -> None:
        parent.add_typer(ebpf_app, name="ebpf")

    def capabilities(self) -> dict[str, Any]:
        return {
            "locate_offsets": "offline_static_only",
            "opt_in_env": EBPF_OPT_IN_ENV,
            "live_attach_authorized": False,
            "closure_status_elevated": False,
        }


def load_plugin() -> EbpfPlugin:
    return EbpfPlugin()


plugin_factory = load_plugin

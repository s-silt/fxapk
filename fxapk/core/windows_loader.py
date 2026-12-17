"""Windows intake backend: PE32/PE32+ executables/DLLs and unpacked application directories.

Everything is static and bounded: files are read via single-descriptor checks with links and
reparse points refused, directory digests are computed over the exact captured bytes, and all
extracted values are preserved verbatim (no local redaction). Structured PE/bundle metadata
travels inside ``files`` under ``WINDOWS_BUNDLE_META_KEY`` (never in ``file_list``) so the
isolated worker IPC snapshot schema remains unchanged.
"""

from __future__ import annotations

import codecs
import hashlib
import json
import logging
import os
import stat
from pathlib import Path
from typing import Any, Iterator, cast

from fxapk.core import asar_pyinstaller, ios_loader, pe_static
from fxapk.core.apk import ApkParseError
from fxapk.core.bounded_io import has_unsafe_link_in_chain, is_symlink_or_reparse_stat
from fxapk.core.models import AnalysisConfig, CertInfo, ComponentSet
from fxapk.core.observations import DexStringRecord
from fxapk.core.sample_intake import (
    KIND_WINDOWS_DIR,
    KIND_WINDOWS_MSI,
    KIND_WINDOWS_PE,
    KIND_WINDOWS_ZIP,
)
from fxapk.core.sample_loader import SampleBackendUnavailableError, compute_directory_bundle_digest
from fxapk.core.snapshot import _TEXT_SUFFIXES, SnapshotContext

logger = logging.getLogger(__name__)

WINDOWS_BUNDLE_META_KEY = ios_loader.INTERNAL_PREFIX + "windows_pe.json"
MAX_PE_BYTES = pe_static.MAX_PE_BYTES
MAX_ASAR_BYTES = 128 * 1024 * 1024
MAX_TOTAL_DIR_BYTES = 256 * 1024 * 1024
MAX_FILES_SNAPSHOT_BYTES = 24 * 1024 * 1024
MAX_SINGLE_TEXT_FILE = 4 * 1024 * 1024
MAX_BUNDLE_JSON_BYTES = 2 * 1024 * 1024
MAX_TOTAL_RECORDS = 60_000
MAX_TOTAL_RECORD_BYTES = 8 * 1024 * 1024
MAX_LISTED = 256

_WIN_TEXT_SUFFIXES = tuple(sorted(set(_TEXT_SUFFIXES) | {
    ".ps1", ".bat", ".cmd", ".vbs", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".url", ".reg",
    ".inf", ".manifest", ".config", ".toml", ".env",
}))
_WIN_NATIVE_SUFFIXES = (".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".node", ".pyd", ".mui", ".drv")
_SECONDARY_EXE_NAMES = frozenset({
    "uninstall.exe", "uninst.exe", "unins000.exe", "unins001.exe", "update.exe",
    "updater.exe", "squirrel.exe", "elevate.exe", "crashpad_handler.exe", "notification_helper.exe",
})
_PACKER_SECTION_PREFIXES = (
    "upx", ".upx", ".aspack", ".adata", ".vmp", "vmp", ".themida", ".enigma",
    ".mpress", ".petite", ".nsp", ".packed", ".fsg", ".pecompact", "pec", ".wwpack", ".y0da",
)

INJECTION_IMPORTS_ALL: frozenset[str] = frozenset({
    "virtualallocex", "writeprocessmemory", "createremotethread", "createremotethreadex",
    "ntunmapviewofsection", "zwunmapviewofsection", "setthreadcontext", "wow64setthreadcontext",
    "queueuserapc", "ntqueueapcthread", "rtlcreateuserthread", "ntallocatevirtualmemory",
    "ntwritevirtualmemory", "ntmapviewofsection",
})
INJECTION_IMPORTS_PRIMARY: frozenset[str] = frozenset({
    "writeprocessmemory", "createremotethread", "createremotethreadex",
    "ntunmapviewofsection", "zwunmapviewofsection", "setthreadcontext", "wow64setthreadcontext",
    "queueuserapc", "ntqueueapcthread", "rtlcreateuserthread", "ntwritevirtualmemory",
})
CREDENTIAL_IMPORTS: frozenset[str] = frozenset({
    "minidumpwritedump", "openprocess", "lsaenumeratelogonsessions", "lsagetlogonsessiondata",
    "lsaretrieveprivatedata", "samiconnect", "credenumeratew", "credenumeratea",
    "cryptunprotectdata",
})
PERSISTENCE_IMPORTS: frozenset[str] = frozenset({
    "createservicew", "createservicea", "startservicew", "startservicea",
    "changeserviceconfigw", "changeserviceconfiga", "changeserviceconfig2w", "changeserviceconfig2a",
    "setwindowshookexw", "setwindowshookexa", "getasynckeystate",
})
_TRACKED_SUSPICIOUS_IMPORTS: frozenset[str] = (
    INJECTION_IMPORTS_ALL | CREDENTIAL_IMPORTS | PERSISTENCE_IMPORTS
)

_CONTROL_INDEX_KEYS = (
    "primary_member",
    "sample_filename",
    "pe_ok",
    "verified_original_filename",
    "verified_internal_name",
    "verified_export_dll_name",
    "pe_import_count",
    "pe_import_dll_count",
    "pe_suspicious_imports",
    "pe_mapped_section_count",
    "pe_is_packed",
    "pe_is_signed",
    "pe_authenticode_status",
    "packager",
    "has_unrecognized_overlay",
    "asar_ok",
    "asar_truncated",
    "asar_too_large",
    "asar_skipped_entries",
    "asar_missing_unpacked",
    "pyi_ok",
    "pyi_truncated",
    "pyi_skipped_entries",
    "files_omitted_budget",
    "file_collision_count",
    "archived_native_count",
    "secondary_pe_count",
    "in_root_excluded_count",
    "in_root_excluded_native_count",
    "directory_enumeration_gaps",
)
_ASAR_SKIP_WARN_PREFIXES = (
    "asar_unsafe_path:",
    "asar_path_collision:",
    "asar_bad_entry:",
    "asar_out_of_range:",
    "asar_read_short:",
    "asar_link_skipped:",
    "asar_file_too_large:",
    "asar_text_budget_reached",
    "asar_entry_cap_reached",
    "asar_path_too_long:",
    "asar_path_budget_reached",
    "asar_toc_depth_exceeded:",
)
_PYI_SKIP_WARN_PREFIXES = (
    "pyi_entry_out_of_range:",
    "pyi_zlib_error:",
    "pyi_zlib_incomplete:",
    "pyi_bad_cflag:",
    "pyi_unsafe_name:",
    "pyi_data_collision:",
    "pyi_toc_truncated",
    "pyi_toc_bad_entry",
    "pyi_entry_truncated:",
    "pyi_entry_size_mismatch:",
    "pyi_pyz_bad_magic:",
    "pyi_pyz_unreadable:",
    "pyi_pyz_unscanned_bytes:",
    "pyi_pyz_zlib_candidates_rejected=",
    "pyi_strings_skipped:overlong=",
    "pyi_strings_skipped:truncated_at_budget=",
)
_BUNDLE_HEAVY_KEYS = ("member_notes", "secondary_pe_files", "asar_unpacked_files", "pyi_entries", "pe")
_WALK_GAP_REASONS = frozenset({
    "list_failed", "directory_entry_cap_reached", "directory_depth_cap",
    "stat_failed", "symlink_or_reparse_point", "file_identity_changed", "not_regular_file",
})
_WALK_SKIP_MEMBER_REASONS = frozenset({
    "symlink_or_reparse_point", "file_identity_changed", "not_regular_file",
})


def _escape_key(raw_seg: str) -> str:
    escaped = raw_seg.replace("~", "~0").replace("/", "~1").replace("[", "~2").replace("]", "~3")
    raw_b = escaped.encode("utf-8", "replace")
    if len(raw_b) <= 256:
        return escaped
    digest = hashlib.sha256(raw_seg.encode("utf-8", "replace")).hexdigest()[:8]
    return raw_b[:120].decode("utf-8", "ignore").rstrip("~") + f"…#{digest}"


def _prepare_text_file(path: str, data: bytes) -> bytes | None:
    """Keep UTF-8 and BOM-prefixed UTF-16/UTF-32 text files without splitting surrogate pairs."""
    if not data:
        return data
    bom_spec: tuple[str, int] | None = None
    if data.startswith(b"\xff\xfe\x00\x00"):
        bom_spec = ("utf-32-le", 4)
    elif data.startswith(b"\x00\x00\xfe\xff"):
        bom_spec = ("utf-32-be", 4)
    elif data.startswith(b"\xff\xfe"):
        bom_spec = ("utf-16-le", 2)
    elif data.startswith(b"\xfe\xff"):
        bom_spec = ("utf-16-be", 2)
    if bom_spec is not None:
        enc, width = bom_spec
        body_len = len(data) - width
        if body_len % width != 0:
            return None
        sample_len = (min(body_len, 8192) // width) * width
        is_final = sample_len == body_len
        try:
            decoder = codecs.getincrementaldecoder(enc)(errors="strict")
            sample = decoder.decode(data[width : width + sample_len], final=is_final)
        except UnicodeDecodeError as exc:
            logger.debug("Windows text resource invalid %s BOM payload (%s): %s", enc, type(exc).__name__, path)
            return None
        return None if "\x00" in sample else data
    return None if b"\x00" in data[:8192] else data


def _is_pe_packed(res: pe_static.PeParseResult) -> bool:
    for sec in res.sections:
        name = str(sec.get("name") or "").strip().lower()
        if name and any(name.startswith(pref) for pref in _PACKER_SECTION_PREFIXES):
            return True
        entropy = float(sec.get("entropy") or 0.0)
        raw_size = int(sec.get("raw_size") or 0)
        executable = bool(sec.get("executable"))
        writable = bool(sec.get("writable"))
        if executable and writable and raw_size >= 4096 and entropy >= 7.0:
            return True
        if executable and raw_size >= 16_384 and entropy >= 7.2:
            return True
    return False


def _collect_suspicious_imports(res: pe_static.PeParseResult) -> list[str]:
    hits: list[str] = []
    seen: set[str] = set()
    for dll, syms in sorted(res.imports.items()):
        for sym in syms:
            low = sym.strip().lower()
            if low in _TRACKED_SUSPICIOUS_IMPORTS and low not in seen:
                seen.add(low)
                hits.append(f"{dll}!{sym}")
                if len(hits) >= 64:
                    return hits
    return hits


def _encode_bundle(summary: dict[str, Any]) -> bytes:
    body = dict(summary)
    control: dict[str, Any] = {}
    for ckey in _CONTROL_INDEX_KEYS:
        raw_val = body.pop(ckey, None)
        if isinstance(raw_val, list):
            control[ckey] = [s for s in cast("list[Any]", raw_val) if isinstance(s, str)]
        elif isinstance(raw_val, bool):
            control[ckey] = raw_val
        elif type(raw_val) is int and raw_val >= 0:
            control[ckey] = raw_val
        elif isinstance(raw_val, str) and raw_val:
            control[ckey] = raw_val
    safe = cast(
        "dict[str, Any]",
        ios_loader._json_safe(body, budget=[max(MAX_BUNDLE_JSON_BYTES * 8, 4 * 1024 * 1024)]),
    )
    safe.update(control)

    def dump(obj: dict[str, Any]) -> bytes:
        return json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")

    data = dump(safe)
    if len(data) > MAX_BUNDLE_JSON_BYTES:
        pe_obj = safe.get("pe")
        if isinstance(pe_obj, dict):
            pe_d = cast("dict[str, Any]", pe_obj)
            for sub_key in ("exports", "imports"):
                if len(data) <= MAX_BUNDLE_JSON_BYTES:
                    break
                if pe_d.get(sub_key):
                    pe_d[sub_key] = [] if sub_key == "exports" else {}
                    safe.setdefault("omitted_keys", []).append(f"pe.{sub_key}")
                    data = dump(safe)
    for key in _BUNDLE_HEAVY_KEYS:
        if len(data) <= MAX_BUNDLE_JSON_BYTES:
            break
        if key in safe:
            safe[key] = {"omitted": "bundle_json_cap"}
            safe.setdefault("omitted_keys", []).append(key)
            data = dump(safe)
    if len(data) > MAX_BUNDLE_JSON_BYTES:
        minimal: dict[str, Any] = {
            "platform": "windows",
            "input_kind": safe.get("input_kind"),
            "omitted": "bundle_json_cap",
            "omitted_keys": ["*"],
            **control,
        }
        data = dump(minimal)
        if len(data) > MAX_BUNDLE_JSON_BYTES:
            slim_control = {k: v for k, v in control.items() if not isinstance(v, list)}
            minimal = {
                "platform": "windows",
                "input_kind": safe.get("input_kind"),
                "omitted": "bundle_json_cap",
                "omitted_keys": ["*"],
                **slim_control,
            }
            data = dump(minimal)
        if len(data) > MAX_BUNDLE_JSON_BYTES:
            data = dump({
                "platform": "windows",
                "input_kind": safe.get("input_kind"),
                "omitted": "bundle_json_cap",
                "omitted_keys": ["*"],
            })
    return data


class _WinOut:
    def __init__(self, kind: str) -> None:
        self.files: dict[str, bytes] = {}
        self.files_bytes = 0
        self.certs: list[CertInfo] = []
        self.cert_seen: set[str] = set()
        self.records: list[DexStringRecord] = []
        self.record_bytes = 0
        self.records_truncated = False
        self.native_libs: list[str] = []
        self.read_failures: dict[str, str] = {}
        self.package_name = ""
        self._unpacked_asar: list[str] = []
        self.summary: dict[str, Any] = {"platform": "windows", "input_kind": kind, "warnings": []}

    def add_file(self, path: str, data: bytes, *, count_budget_omission: bool = True) -> bool:
        if path.lower().startswith(ios_loader.INTERNAL_PREFIX):
            return False
        if len(data) > MAX_SINGLE_TEXT_FILE or self.files_bytes + len(data) > MAX_FILES_SNAPSHOT_BYTES:
            if count_budget_omission:
                self.summary["files_omitted_budget"] = int(self.summary.get("files_omitted_budget", 0)) + 1
            return False
        if path in self.files:
            self.summary["files_omitted_budget"] = int(self.summary.get("files_omitted_budget", 0)) + 1
            self.summary["file_collision_count"] = int(self.summary.get("file_collision_count", 0)) + 1
            self.summary["warnings"].append(f"file_path_collision:{path}")
            return False
        self.files[path] = data
        self.files_bytes += len(data)
        return True

    def add_record(self, value: str, *, provenance: dict[str, Any], locator: dict[str, Any]) -> bool:
        if not value or not value.strip():
            return True
        if len(value) > pe_static.MAX_STRING_LEN:
            self.records_truncated = True
            return True
        loc_cost = sum(
            len(str(k).encode("utf-8", "replace")) + len(str(v).encode("utf-8", "replace"))
            for k, v in locator.items()
        )
        cost = len(value.encode("utf-8", "replace")) + loc_cost
        if len(self.records) >= MAX_TOTAL_RECORDS or self.record_bytes + cost > MAX_TOTAL_RECORD_BYTES:
            self.records_truncated = True
            return False
        self.records.append(DexStringRecord(value=value, provenance=provenance, locator=locator))
        self.record_bytes += cost
        return True

    def attach_pe(self, res: pe_static.PeParseResult, member: str, sample_filename: str) -> None:
        pe_sum = res.summary()
        self.summary["pe"] = pe_sum
        self.summary["primary_member"] = member
        self.summary["sample_filename"] = sample_filename
        self.summary["pe_ok"] = res.ok
        self.summary["pe_import_count"] = res.import_count
        self.summary["pe_import_dll_count"] = len(res.imports)
        self.summary["pe_suspicious_imports"] = _collect_suspicious_imports(res)
        self.summary["pe_mapped_section_count"] = int(pe_sum.get("mapped_section_count", 0))
        self.summary["pe_is_packed"] = _is_pe_packed(res)
        if res.ok:
            if res.authenticode_status != "cms_unexamined":
                self.summary["pe_is_signed"] = res.is_signed
            self.summary["pe_authenticode_status"] = res.authenticode_status
        else:
            self.summary["pe_authenticode_status"] = "unknown"
        orig = res.version_info.get("OriginalFilename", "").strip()
        internal = res.version_info.get("InternalName", "").strip()
        exp_dll = res.export_dll_name.strip()
        if orig:
            self.summary["verified_original_filename"] = orig
        if internal:
            self.summary["verified_internal_name"] = internal
        if exp_dll:
            self.summary["verified_export_dll_name"] = exp_dll
        self.package_name = orig or internal or exp_dll
        for dll in sorted(res.imports):
            if dll not in self.native_libs:
                self.native_libs.append(dll)
        # Mirror ios_loader.py: populate ctx.certificates() for structurally signed CMS envelopes
        # (excluding cms_invalid) so CertificateAnalyzer and cross-sample linkage stay active.
        if res.is_signed:
            for cert in res.certificates:
                if cert.sha256 not in self.cert_seen:
                    self.cert_seen.add(cert.sha256)
                    self.certs.append(cert)
        for vkey, vval in sorted(res.version_info.items()):
            if not self.add_record(
                vval,
                provenance={"source": "pe", "kind": "pe_version", "member": member, "version_key": vkey},
                locator={"member": member, "plist_path": f"$/VersionInfo/{_escape_key(vkey)}"},
            ):
                break
        for s in res.strings:
            src = "dotnet" if s.section.startswith(".NET:") else "pe"
            if not self.add_record(
                s.value,
                provenance={
                    "source": src,
                    "kind": "pe_static",
                    "binary": member,
                    "section": s.section,
                    "encoding": s.encoding,
                },
                locator={"member": member, "section": s.section, "file_offset": s.file_offset},
            ):
                break

    def attach_asar(self, res: asar_pyinstaller.AsarExtractResult) -> None:
        if res.ok and not self.summary.get("packager"):
            self.summary["packager"] = "electron"
        self.summary["asar_ok"] = res.ok
        self.summary["asar_file_count"] = res.file_count
        self.summary["asar_truncated"] = res.truncated
        skipped = sum(1 for w in res.warnings if w.startswith(_ASAR_SKIP_WARN_PREFIXES))
        for w in res.warnings:
            if w.startswith("asar_binary_text_skipped="):
                tail_num = w.split("=", 1)[1].strip()
                if tail_num.isdigit():
                    skipped += int(tail_num)
        if skipped:
            self.summary["asar_skipped_entries"] = int(self.summary.get("asar_skipped_entries", 0)) + skipped
        if res.native_file_count > 0:
            self.summary["archived_native_count"] = int(self.summary.get("archived_native_count", 0)) + res.native_file_count
        self.summary["asar_unpacked_files"] = res.unpacked_files[:MAX_LISTED]
        if res.ok and res.unpacked_files:
            self._unpacked_asar.extend(res.unpacked_files)
        if res.warnings:
            self.summary["warnings"].extend(f"asar:{w}" for w in res.warnings[:32])
        if res.errors:
            self.summary["warnings"].extend(f"asar_error:{e}" for e in res.errors[:16])
        for rel, blob in sorted(res.files.items()):
            prepared = _prepare_text_file(rel, blob)
            if prepared is not None:
                self.add_file(rel, prepared)
            else:
                self.summary["asar_skipped_entries"] = int(self.summary.get("asar_skipped_entries", 0)) + 1
                self.summary["warnings"].append(f"asar_text_rejected:{rel}")

    def attach_pyinstaller(self, res: asar_pyinstaller.PyInstallerResult, member: str) -> None:
        if res.ok:
            self.summary["packager"] = "pyinstaller"
        self.summary["pyi_ok"] = res.ok
        self.summary["pyi_python_version"] = res.python_version
        self.summary["pyi_python_libname"] = res.python_libname
        self.summary["pyi_entry_count"] = res.entry_count
        self.summary["pyi_entries"] = res.entries[:MAX_LISTED]
        self.summary["pyi_truncated"] = res.truncated
        skipped = sum(1 for w in res.warnings if w.startswith(_PYI_SKIP_WARN_PREFIXES))
        if skipped:
            self.summary["pyi_skipped_entries"] = int(self.summary.get("pyi_skipped_entries", 0)) + skipped
        if res.native_entry_count > 0:
            self.summary["archived_native_count"] = int(self.summary.get("archived_native_count", 0)) + res.native_entry_count
        if res.warnings:
            self.summary["warnings"].extend(f"pyi:{w}" for w in res.warnings[:32])
        if res.errors:
            self.summary["warnings"].extend(f"pyi_error:{e}" for e in res.errors[:16])
        for rel, blob in sorted(res.data_files.items()):
            prepared = _prepare_text_file(rel, blob)
            if prepared is not None:
                self.add_file(rel, prepared)
            else:
                self.summary["pyi_skipped_entries"] = int(self.summary.get("pyi_skipped_entries", 0)) + 1
                self.summary["warnings"].append(f"pyi_text_rejected:{rel}")
        for s in res.strings:
            if not self.add_record(
                s.value,
                provenance={
                    "source": "pyinstaller",
                    "kind": "pyinstaller_static",
                    "binary": member,
                    "entry": s.entry,
                    "encoding": s.encoding,
                },
                locator={
                    "member": member,
                    "section": f"PYI:{s.entry}",
                    "stream_offset": s.stream_offset,
                    "offset": s.offset,
                },
            ):
                break


def _inspect_overlay(data: bytes, pe_res: pe_static.PeParseResult, member: str, out: _WinOut) -> None:
    spans = pe_res.overlay_spans
    if not spans and pe_res.overlay_size > 0:
        spans = [(pe_res.overlay_offset, pe_res.overlay_offset + pe_res.overlay_size)]
    if not spans:
        return
    unrecognized = False
    attached_pyi = False
    attached_asar = False
    for lo, hi in reversed(spans):
        if hi <= lo:
            continue
        if not attached_asar:
            slice_view = memoryview(data)[lo:hi]
            asar_off = asar_pyinstaller.find_embedded_asar(slice_view, 0)
            if asar_off is not None:
                asar_res = asar_pyinstaller.parse_asar(slice_view)
                if asar_res.ok or asar_res.file_count > 0:
                    out.attach_asar(asar_res)
                    attached_asar = True
                    if not asar_res.ok or (asar_off > 0 and any(slice_view[:asar_off])) or (
                        0 < asar_res.archive_end < len(slice_view) and any(slice_view[asar_res.archive_end:])
                    ):
                        unrecognized = True
                    continue
        if not attached_pyi:
            pyi_res = asar_pyinstaller.parse_pyinstaller_overlay(data, lo, end_offset=hi)
            if pyi_res.detected:
                out.attach_pyinstaller(pyi_res, member)
                attached_pyi = True
                if not pyi_res.ok or (
                    pyi_res.archive_start > lo and any(data[lo:pyi_res.archive_start])
                ) or (
                    pyi_res.archive_end < hi and any(data[pyi_res.archive_end:hi])
                ):
                    unrecognized = True
                continue
        unrecognized = True
    if unrecognized:
        out.summary["has_unrecognized_overlay"] = True


def _build_context(
    out: _WinOut,
    config: AnalysisConfig,
    *,
    apk_path: str,
    sha256: str,
    file_list: list[str],
    declared: dict[str, int],
    fallback_name: str,
    main_report: dict[str, Any] | None = None,
    valid: bool = True,
) -> SnapshotContext:
    if out.records_truncated and "record_budget_reached" not in out.summary["warnings"]:
        out.summary["warnings"].append("record_budget_reached")
    files = dict(out.files)
    files[WINDOWS_BUNDLE_META_KEY] = _encode_bundle(out.summary)
    return SnapshotContext(
        package_name=out.package_name or fallback_name,
        manifest_xml="",
        platform="windows",
        config=config,
        apk_path=apk_path,
        extra_dex_paths=[],
        jadx_cache_root=None,
        jadx_baseline_index=None,
        permissions=[],
        components=ComponentSet(),
        dex_strings=(),
        records=tuple(out.records),
        file_list=file_list,
        native_libs=out.native_libs,
        certificates=out.certs,
        files=files,
        dex_available=bool(out.records),
        apk_validation_ok=valid,
        main_dex_report=main_report,
        sample_sha256=sha256,
        read_failures=out.read_failures or None,
        declared_sizes=declared,
    )


def _load_pe(path: Path, config: AnalysisConfig) -> SnapshotContext:
    try:
        fd, fst = ios_loader._open_regular(path)
    except ApkParseError as exc:
        msg = str(exc)
        if msg.startswith("iOS "):
            raise ApkParseError("Windows " + msg[4:]) from exc
        raise
    try:
        if fst.st_size > MAX_PE_BYTES:
            raise ApkParseError("windows_input_too_large")
        data, sha256, total = ios_loader._read_fd(fd, MAX_PE_BYTES)
    finally:
        os.close(fd)
    if total > MAX_PE_BYTES or total != fst.st_size:
        raise ApkParseError("file_identity_changed" if total != fst.st_size else "windows_input_too_large")
    out = _WinOut(KIND_WINDOWS_PE)
    pe_res = pe_static.parse_pe(data, extract_strings=True)
    out.attach_pe(pe_res, path.name, path.name)
    if pe_res.ok:
        _inspect_overlay(data, pe_res, path.name, out)
    _reconcile_asar_unpacked(out, None, {k.lower() for k in out.files}, set())
    file_list = sorted(out.files)
    declared = {k: len(v) for k, v in out.files.items()}
    return _build_context(
        out,
        config,
        apk_path=str(path),
        sha256=sha256,
        file_list=file_list,
        declared=declared,
        fallback_name=path.stem,
        valid=True,
    )


def _is_native_win(rel: str) -> bool:
    return rel.lower().endswith(_WIN_NATIVE_SUFFIXES)


def _is_text_win(rel: str) -> bool:
    low = rel.replace("\\", "/").lower()
    base = low.rsplit("/", 1)[-1]
    return base == ".env" or base.startswith(".env.") or low.endswith(_WIN_TEXT_SUFFIXES)


def _reconcile_asar_unpacked(
    out: _WinOut, asar_rel: str | None, captured_files: set[str], captured_sizes: set[str]
) -> None:
    """Count declared ASAR ``unpacked`` text and native members absent from ``.unpacked`` sidecars."""
    if not out._unpacked_asar:
        return
    prefix = f"{asar_rel.lower()}.unpacked/" if asar_rel else ""
    missing_text: list[str] = []
    missing_native: list[str] = []
    for raw in out._unpacked_asar:
        rel_u = raw[5:] if raw.startswith("asar/") else raw
        expected = f"{prefix}{rel_u.lower()}" if prefix else ""
        if _is_text_win(rel_u):
            if not expected or expected not in captured_files:
                missing_text.append(rel_u)
        elif _is_native_win(rel_u):
            if not expected or expected not in captured_sizes:
                missing_native.append(rel_u)
    if missing_text:
        out.summary["asar_missing_unpacked"] = len(missing_text)
        out.summary["warnings"].extend(f"asar_unpacked_missing:{m}" for m in missing_text[:32])
    if missing_native:
        out.summary["archived_native_count"] = int(out.summary.get("archived_native_count", 0)) + len(missing_native)
        out.summary["warnings"].extend(f"asar_unpacked_native_missing:{m}" for m in missing_native[:32])


def _load_dir(path: Path, config: AnalysisConfig) -> SnapshotContext:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ApkParseError(f"Windows 目录不可读：{path.name}（{type(exc).__name__}）") from exc
    if is_symlink_or_reparse_stat(st) or has_unsafe_link_in_chain(path):
        raise ApkParseError("symlink_or_reparse_point_rejected")
    if not stat.S_ISDIR(st.st_mode):
        raise ApkParseError("not_a_directory")
    bundle = ios_loader._DirBundle()
    entries = ios_loader._walk_dir(path, bundle)

    primary_exe_rel = min(
        (rel for rel, _, _ in entries if rel.lower().endswith(".exe")),
        key=lambda r: (1 if r.lower().rsplit("/", 1)[-1] in _SECONDARY_EXE_NAMES else 0, r.count("/"), r),
        default=None,
    )
    primary_dir = primary_exe_rel.rsplit("/", 1)[0].lower() if (primary_exe_rel and "/" in primary_exe_rel) else ""
    adjacent_asars = (
        {f"{primary_dir}/resources/app.asar", f"{primary_dir}/app.asar"}
        if primary_dir
        else {"resources/app.asar", "app.asar"}
    )

    def _priority(item: tuple[str, Path, os.stat_result]) -> tuple[int, int, str]:
        rel, _, st_e = item
        low = rel.lower()
        base = low.rsplit("/", 1)[-1]
        depth = rel.count("/")
        if rel == primary_exe_rel:
            return (0, depth, rel)
        if base == "app.asar":
            if st_e.st_size > MAX_ASAR_BYTES:
                return (9, depth, rel)
            rank = 0 if low in adjacent_asars else (1 if low in {"resources/app.asar", "app.asar"} else depth + 2)
            return (1, rank, rel)
        if base == "package.json" or ((low.startswith("resources/app/") or "/resources/app/" in low) and _is_text_win(rel)):
            return (2, depth, rel)
        if st_e.st_size <= MAX_SINGLE_TEXT_FILE and _is_text_win(rel):
            return (3, depth, rel)
        if low.endswith(".exe"):
            return (4, 1 if base in _SECONDARY_EXE_NAMES else 0, rel)
        if low.endswith(".dll"):
            return (5, depth, rel)
        return (6, depth, rel)

    entries.sort(key=_priority)
    intended_primary_pe = next(
        (rel for rel, _, _ in entries if rel.lower().endswith((".exe", ".dll"))),
        None,
    )
    state: dict[str, Any] = {"used": 0, "kept_bytes": 0, "primary_pe": None, "asar": None, "asar_too_large": False}
    max_kept = MAX_TOTAL_DIR_BYTES
    hashed: list[str] = []
    excluded: list[str] = []
    pe_candidates: list[str] = []

    def captured() -> Iterator[tuple[str, bytes]]:
        for rel, member, st_entry in entries:
            low_pre = rel.lower()
            if low_pre == "app.asar" or low_pre.endswith("/app.asar"):
                if state["asar"] is not None:
                    bundle.notes[rel] = "duplicate_asar"
                    excluded.append(rel)
                    continue
                if st_entry.st_size > MAX_ASAR_BYTES:
                    bundle.notes[rel] = "asar_too_large"
                    excluded.append(rel)
                    state["asar_too_large"] = True
                    continue
            rem = MAX_TOTAL_DIR_BYTES - int(state["used"])
            if rem <= 0:
                bundle.notes[rel] = "total_budget"
                excluded.append(rel)
                continue
            cap = min(MAX_PE_BYTES, rem)
            data, reason = ios_loader._read_entry(member, st_entry, cap)
            if data is None:
                over_total = reason == "member_too_large" and st_entry.st_size <= MAX_PE_BYTES
                bundle.notes[rel] = "total_budget" if over_total else reason
                excluded.append(rel)
                continue
            state["used"] = int(state["used"]) + len(data)
            bundle.record_member(rel, len(data))
            low = rel.lower()
            if low == "app.asar" or low.endswith("/app.asar"):
                if state["asar"] is not None:
                    bundle.notes[rel] = "duplicate_asar"
                    excluded.append(rel)
                elif len(data) > MAX_ASAR_BYTES:
                    bundle.notes[rel] = "asar_too_large"
                    excluded.append(rel)
                    state["asar_too_large"] = True
                elif int(state["kept_bytes"]) + len(data) <= max_kept:
                    bundle.kept[rel] = data
                    state["kept_bytes"] = int(state["kept_bytes"]) + len(data)
                    state["asar"] = rel
                else:
                    bundle.notes[rel] = "kept_budget"
                    excluded.append(rel)
            elif low.endswith(_WIN_NATIVE_SUFFIXES):
                pe_candidates.append(rel)
                if (
                    rel == intended_primary_pe
                    and state["primary_pe"] is None
                    and len(data) <= MAX_PE_BYTES
                    and int(state["kept_bytes"]) + len(data) <= max_kept
                ):
                    bundle.kept[rel] = data
                    state["kept_bytes"] = int(state["kept_bytes"]) + len(data)
                    state["primary_pe"] = rel
            elif _is_text_win(rel) and len(data) <= MAX_SINGLE_TEXT_FILE:
                if int(state["kept_bytes"]) + len(data) <= max_kept:
                    bundle.kept[rel] = data
                    state["kept_bytes"] = int(state["kept_bytes"]) + len(data)
            hashed.append(rel)
            yield rel, data

    try:
        digest = compute_directory_bundle_digest(captured())
    except ValueError as exc:
        raise ApkParseError(f"Windows 目录快照无效（{exc}）") from exc
    if not hashed:
        raise ApkParseError("windows_dir_empty")

    out = _WinOut(KIND_WINDOWS_DIR)
    if state["asar_too_large"]:
        out.summary["asar_too_large"] = True
    primary_rel = cast("str | None", state["primary_pe"])
    if primary_rel is not None and primary_rel in bundle.kept:
        pbytes = bundle.kept[primary_rel]
        pe_res = pe_static.parse_pe(pbytes, extract_strings=True)
        out.attach_pe(pe_res, primary_rel, primary_rel.rsplit("/", 1)[-1])
        if pe_res.ok:
            _inspect_overlay(pbytes, pe_res, primary_rel, out)
    elif intended_primary_pe is not None:
        out.summary["primary_member"] = intended_primary_pe
        out.summary["sample_filename"] = intended_primary_pe.rsplit("/", 1)[-1]
        out.summary["pe_ok"] = False
        out.summary["pe_authenticode_status"] = "unknown"
        out.summary["warnings"].append(f"primary_pe_unreadable:{intended_primary_pe}")
    asar_rel = cast("str | None", state["asar"])
    if asar_rel is not None and asar_rel in bundle.kept:
        out.attach_asar(asar_pyinstaller.parse_asar(bundle.kept[asar_rel]))
    for rel, blob in sorted(bundle.kept.items()):
        if rel in {primary_rel, asar_rel}:
            continue
        prepared = _prepare_text_file(rel, blob)
        if prepared is not None:
            out.add_file(rel, prepared, count_budget_omission=(rel not in bundle.sizes))
    _reconcile_asar_unpacked(out, asar_rel, {k.lower() for k in out.files}, {k.lower() for k in bundle.sizes})

    secondary = [p for p in pe_candidates if p != primary_rel]
    out.summary["secondary_pe_files"] = secondary[:MAX_LISTED]
    out.summary["secondary_pe_count"] = len(secondary)

    for note_rel, note_reason in bundle.notes.items():
        if note_rel not in {".", ""} and note_reason in _WALK_SKIP_MEMBER_REASONS:
            excluded.append(note_rel)
    excluded_set = set(excluded)
    excluded_sorted = sorted(excluded_set)
    in_root_native = [rel for rel in excluded_sorted if _is_native_win(rel) or rel.rstrip("/").lower() in {"resources", "bin", "lib"}]
    out.summary["member_notes"] = dict(list(sorted(bundle.notes.items()))[:MAX_LISTED])
    out.summary["digest_excluded_count"] = len(excluded_sorted)
    out.summary["in_root_excluded_count"] = len(excluded_sorted)
    out.summary["in_root_excluded_native_count"] = len(in_root_native)
    if excluded_sorted:
        out.summary["warnings"].append("directory_members_excluded")
    if in_root_native:
        out.summary["warnings"].append("directory_native_members_excluded")
    enum_gaps = sorted(k for k, v in bundle.notes.items() if v in _WALK_GAP_REASONS)
    if enum_gaps:
        out.summary["directory_enumeration_gaps"] = enum_gaps[:MAX_LISTED]
        out.summary["directory_enum_only_gap_count"] = sum(1 for k in enum_gaps if k not in excluded_set)
        out.summary["warnings"].append("directory_enumeration_incomplete")

    declared = dict(bundle.sizes)
    for k, v in out.files.items():
        declared[k] = len(v)
    file_list = sorted(declared)
    report = {"directory_bundle": {"input_kind": "directory", "platform": "windows", "member_count": len(hashed)}}
    return _build_context(
        out,
        config,
        apk_path="",
        sha256=digest,
        file_list=file_list,
        declared=declared,
        fallback_name=path.name,
        main_report=report,
    )


def load_windows_sample(path: Path, config: AnalysisConfig, kind: str) -> SnapshotContext:
    """Dispatch a detected Windows sample kind to its bounded static loader."""
    if kind in {KIND_WINDOWS_MSI, KIND_WINDOWS_ZIP}:
        raise SampleBackendUnavailableError(kind, f"当前版本尚未启用 {kind} 解析后端。")
    if kind == KIND_WINDOWS_PE:
        return _load_pe(path, config)
    if kind == KIND_WINDOWS_DIR:
        return _load_dir(path, config)
    raise ApkParseError(f"unsupported_windows_kind:{kind}")

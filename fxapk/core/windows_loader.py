"""Windows intake backend: PE32/PE32+ executables/DLLs and unpacked application directories.

Everything is static and bounded: files are read via single-descriptor checks with links and
reparse points refused, directory digests are computed over the exact captured bytes, and all
extracted values are preserved verbatim (no local redaction). Structured PE/bundle metadata
travels inside ``files`` under ``WINDOWS_BUNDLE_META_KEY`` (never in ``file_list``) so the
isolated worker IPC snapshot schema remains unchanged.
"""

from __future__ import annotations

import codecs
import fnmatch
import hashlib
import json
import logging
import os
import stat
import zipfile
from pathlib import Path
from typing import Any, Callable, Iterator, cast

from fxapk.core import asar_pyinstaller, ios_loader, msi_ole_loader, pe_static
from fxapk.core.apk import ApkParseError
from fxapk.core.bounded_io import has_unsafe_link_in_chain, is_symlink_or_reparse_stat
from fxapk.core.models import AnalysisConfig, CertInfo, ComponentSet
from fxapk.core.observations import DexStringRecord
from fxapk.core.sample_intake import (
    KIND_WINDOWS_DIR,
    KIND_WINDOWS_MSI,
    KIND_WINDOWS_PE,
    KIND_WINDOWS_ZIP,
    _zip_entries_with_eocd,
)
from fxapk.core.sample_loader import compute_directory_bundle_digest
from fxapk.core.snapshot import _TEXT_SUFFIXES, SnapshotContext

logger = logging.getLogger(__name__)

WINDOWS_BUNDLE_META_KEY = ios_loader.INTERNAL_PREFIX + "windows_pe.json"
MAX_PE_BYTES = pe_static.MAX_PE_BYTES
MAX_MSI_BYTES = msi_ole_loader.MAX_MSI_BYTES
MAX_ZIP_BYTES = ios_loader.MAX_IPA_BYTES
MAX_ZIP_MEMBERS = ios_loader.MAX_ZIP_MEMBERS
MAX_LNK_BYTES = msi_ole_loader.MAX_LNK_BYTES
MAX_ASAR_BYTES = 128 * 1024 * 1024
MAX_TOTAL_DIR_BYTES = 256 * 1024 * 1024
MAX_FILES_SNAPSHOT_BYTES = 24 * 1024 * 1024
MAX_SINGLE_TEXT_FILE = 4 * 1024 * 1024
MAX_BUNDLE_JSON_BYTES = 2 * 1024 * 1024
MAX_TOTAL_RECORDS = 60_000
MAX_TOTAL_RECORD_BYTES = 8 * 1024 * 1024
MAX_LISTED = 256
MAX_SIDELOAD_DLLS = 8
MAX_SHORTCUTS = 128

_WIN_TEXT_SUFFIXES = tuple(sorted(set(_TEXT_SUFFIXES) | {
    ".ps1", ".bat", ".cmd", ".vbs", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".url", ".reg",
    ".inf", ".manifest", ".config", ".toml", ".env",
}))
_WIN_NATIVE_SUFFIXES = (".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".node", ".pyd", ".mui", ".drv")
_SECONDARY_EXE_NAMES = frozenset({
    "uninstall.exe", "uninst.exe", "unins000.exe", "unins001.exe", "update.exe",
    "updater.exe", "squirrel.exe", "elevate.exe", "crashpad_handler.exe", "notification_helper.exe",
})
_SYSTEM_DLL_EXACT = frozenset({
    "kernel32.dll", "ntdll.dll", "user32.dll", "advapi32.dll", "ws2_32.dll",
    "msvcrt.dll", "ucrtbase.dll", "ole32.dll", "shell32.dll", "gdi32.dll",
    "crypt32.dll", "winhttp.dll", "wininet.dll", "comctl32.dll", "rpcrt4.dll",
    "secur32.dll", "bcrypt.dll", "mscoree.dll",
})
_SYSTEM_DLL_GLOBS = ("vcruntime*.dll", "msvcp*.dll", "api-ms-win-*.dll", "ext-ms-*.dll")
_ZIP_UNSAFE_REASONS = frozenset({
    "name_mismatch", "path_traversal", "internal_prefix", "symlink",
    "unsupported_member_type", "duplicate_member",
})
#: 仅因体积/总量预算被排除的 ZIP 成员原因。read_failed / member_size_mismatch 等完整性
#: 异常绝不在此列，隔离回读后也不得冲销其缺口计数。
_ZIP_BUDGET_NOTE_REASONS = frozenset({
    "total_budget", "member_too_large", "kept_budget", "lnk_omitted",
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
    "container_filename",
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
    "msi_ok",
    "msi_tables_missing",
    "msi_truncated",
    "msi_is_signed",
    "msi_authenticode_status",
    "msi_external_cab_count",
    "msi_unsupported_cab_count",
    "msi_cab_file_count",
    "msi_custom_action_count",
    "zip_encrypted_count",
    "zip_unsupported_compression_count",
    "zip_unsafe_member_count",
    "zip_excluded_count",
    "zip_excluded_declared",
    "sideload_candidate_count",
    "shortcut_parse_failed",
)
#: 隔离回读用的 ZIP 排除成员摘要索引键。它们在基线索引编码完成之后按“装得下才写”追加，
#: 绝不挤占基线索引原有内容（PE 元数据、成员清单等的取舍与没有这些键时完全一致）。
_ZIP_READBACK_INDEX_KEYS = (
    "zip_budget_excluded_count",
    "zip_budget_excluded_tokens",
    "zip_other_excluded_tokens",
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
_BUNDLE_HEAVY_KEYS = (
    "member_notes", "secondary_pe_files", "asar_unpacked_files", "pyi_entries",
    "url_shortcuts", "lnk_files", "msi", "pe",
)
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
    readback: dict[str, Any] = {}
    for rkey in _ZIP_READBACK_INDEX_KEYS:
        raw_extra = body.pop(rkey, None)
        if isinstance(raw_extra, list):
            readback[rkey] = [s for s in cast("list[Any]", raw_extra) if isinstance(s, str)]
        elif type(raw_extra) is int and raw_extra > 0:
            readback[rkey] = raw_extra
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
    if readback:
        base = cast("dict[str, Any]", json.loads(data.decode("utf-8")))
        base_excluded = base.get("zip_excluded_count")
        # 摘要索引只在基线索引仍带排除计数时追加（冲销以该计数为前提）：先连同成员名清单一起写；
        # 装不下时用摘要取代清单（摘要覆盖全部已声明的排除成员，清单只是其截断子集）；再装不下就不写。
        if type(base_excluded) is int and base_excluded > 0:
            for drop_names in (False, True):
                candidate = dict(base)
                if drop_names:
                    candidate.pop("zip_excluded_declared", None)
                candidate.update(readback)
                encoded = dump(candidate)
                if len(encoded) <= MAX_BUNDLE_JSON_BYTES:
                    return encoded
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
        self.records_budget_exhausted = False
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
            self.records_budget_exhausted = True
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
        installer = _installer_overlay_kind(data, lo, hi)
        if installer is not None:
            # 已识别的安装器载荷：内部文件未展开，可见性记 partial（另有覆盖缺口），不再当未知附加数据。
            out.summary["installer_overlay"] = installer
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


def _open_win_regular(path: Path) -> tuple[int, os.stat_result]:
    try:
        return ios_loader._open_regular(path)
    except ApkParseError as exc:
        msg = str(exc)
        if msg.startswith("iOS "):
            raise ApkParseError("Windows " + msg[4:]) from exc
        raise


def _is_system_dll(name: str) -> bool:
    base = name.strip().replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base in _SYSTEM_DLL_EXACT:
        return True
    return any(fnmatch.fnmatchcase(base, pat) for pat in _SYSTEM_DLL_GLOBS)


def _wanted_sideload_dlls(pe_res: pe_static.PeParseResult) -> set[str]:
    if not pe_res.ok or not pe_res.imports:
        return set()
    wanted: set[str] = set()
    for dll in pe_res.imports:
        raw = dll.strip()
        if not raw or "/" in raw or "\\" in raw:
            continue
        base = raw.lower()
        if base.endswith(".dll") and not _is_system_dll(base):
            wanted.add(base)
    return wanted


def _inspect_sideload_dlls(
    primary_rel: str,
    pe_res: pe_static.PeParseResult,
    members: list[str],
    read_fn: Callable[[str, int], bytes | None],
    *,
    unreadable: list[str] | None = None,
    is_ambiguous: Callable[[str], bool] | None = None,
    warnings_out: list[str] | None = None,
) -> list[dict[str, Any]]:
    wanted = _wanted_sideload_dlls(pe_res)
    if not wanted:
        return []
    primary_dir = primary_rel.rsplit("/", 1)[0].lower() if "/" in primary_rel else ""
    hits: list[dict[str, Any]] = []
    seen_dlls: set[str] = set()
    ambig_warned: set[str] = set()
    cap_warned = False
    for rel in sorted(members):
        if rel == primary_rel:
            continue
        low = rel.lower()
        if not low.endswith(".dll"):
            continue
        rel_dir = low.rsplit("/", 1)[0] if "/" in low else ""
        if rel_dir != primary_dir:
            continue
        base = low.rsplit("/", 1)[-1]
        if base not in wanted:
            continue
        ambig = bool(is_ambiguous is not None and is_ambiguous(rel))
        if ambig:
            if base not in ambig_warned and warnings_out is not None:
                ambig_warned.add(base)
                warnings_out.append(f"sideload_dll_ambiguous:{base}")
        elif base in seen_dlls:
            continue
        if len(hits) >= MAX_SIDELOAD_DLLS:
            if not cap_warned and warnings_out is not None:
                cap_warned = True
                warnings_out.append("sideload_dll_cap_reached")
            break
        seen_dlls.add(base)
        blob = read_fn(rel, MAX_PE_BYTES)
        if blob is None or not blob:
            if unreadable is not None:
                unreadable.append(rel)
            continue
        dll_pe = pe_static.parse_pe(blob, extract_strings=False)
        dll_signed: bool | None = (
            None
            if (not dll_pe.ok or dll_pe.authenticode_status == "cms_unexamined")
            else dll_pe.is_signed
        )
        entry: dict[str, Any] = {
            "member": rel,
            "dll": base,
            "pe_ok": dll_pe.ok,
            "is_signed": dll_signed,
            "authenticode_status": dll_pe.authenticode_status if dll_pe.ok else "unknown",
            "signer_subjects": [d.subject for d in dll_pe.cert_details[:4] if d.subject],
            "signer_sha256s": [d.sha256 for d in dll_pe.cert_details[:4] if d.sha256],
            "sha256": hashlib.sha256(blob).hexdigest(),
        }
        if ambig:
            entry["ambiguous_case_collision"] = True
        hits.append(entry)
    return hits


#: 伴生 DLL 字符串最多提取几个（未签名 / 签名方与主程序不同者优先）。
MAX_SIDELOAD_STRING_DLLS = 2


def _attach_sideload_strings(
    out: _WinOut,
    primary: pe_static.PeParseResult,
    sideload: list[dict[str, Any]],
    read_fn: Callable[[str, int], bytes | None],
) -> None:
    """把可疑伴生 DLL（未签名，或签名方与主程序不同）的字符串并入取证语料，最多前两个。

    侧载场景里白文件主程序本身可信，恶意逻辑与外联地址在伴生 DLL 里；不提取它们的字符串，
    端点与凭据分析器就看不到这部分。签名状态未知（未解析出 CMS）的不算可疑。
    """
    primary_signers = {d.sha256 for d in primary.cert_details if d.sha256}
    picked: list[str] = []
    for entry in sideload:
        if len(picked) >= MAX_SIDELOAD_STRING_DLLS:
            break
        # 明确未签名：没有任何 Authenticode 数据；签名证书缺失 / CMS 损坏不算「未签名」。
        unsigned = entry.get("is_signed") is False and entry.get("authenticode_status") == "unsigned"
        dll_signers = set(entry.get("signer_sha256s") or [])
        # 异签：双方签名证书都已解析出来且没有交集；任一方证书缺失都不判异签。
        foreign = entry.get("is_signed") is True and bool(primary_signers) and bool(dll_signers) and not (
            dll_signers & primary_signers
        )
        if not (unsigned or foreign):
            continue
        blob = read_fn(str(entry["member"]), MAX_PE_BYTES)
        if not blob:
            continue
        dll_pe = pe_static.parse_pe(blob, extract_strings=True)
        if not dll_pe.ok:
            continue
        member = str(entry["member"])
        picked.append(member)
        for s in dll_pe.strings:
            if not out.add_record(
                s.value,
                provenance={"source": "pe", "kind": "pe_sideload", "binary": member,
                            "section": s.section, "encoding": s.encoding},
                locator={"member": member, "section": s.section, "file_offset": s.file_offset},
            ):
                break
    if picked:
        out.summary["sideload_strings_extracted"] = picked


#: 安装器自解压载荷的识别特征（只识别、不展开）：NSIS 首部签名、Inno Setup 数据块、7z 归档头。
_INSTALLER_OVERLAY_MAGICS: tuple[tuple[str, bytes], ...] = (
    ("nsis", b"\xef\xbe\xad\xdeNullsoftInst"),
    ("inno_setup", b"Inno Setup Setup Data"),
    ("7z_sfx", b"7z\xbc\xaf\x27\x1c"),
)
#: 只在附加数据开头这一段里找特征（NSIS 首部可能前置 4 字节标志与对齐填充）。
_INSTALLER_MAGIC_WINDOW = 4096


def _inspect_msi_sideload(
    out: _WinOut, pe_res: pe_static.PeParseResult, primary_logical: str, cab_files: dict[str, bytes],
    logical_name: Callable[[str], str],
) -> None:
    """MSI 内嵌 CAB 里与主程序同装的伴生 DLL：按部署文件名（逻辑名）比对主程序导入表。

    CAB 成员是扁平的文件键，同一安装包的文件按逻辑名部署到同一目录；同一逻辑名出现多次
    （不同组件）时按大小写冲突同样标注歧义。
    """
    # 部署文件名按大小写不敏感分组（Windows 文件系统不区分大小写）；同名多份逐份核验。
    by_logical: dict[str, list[str]] = {}
    for cab_key in sorted(cab_files):
        by_logical.setdefault(logical_name(cab_key).rsplit("/", 1)[-1].lower(), []).append(cab_key)
    members = [name for name in sorted(by_logical) for _ in by_logical[name]]
    pending = {name: list(keys) for name, keys in by_logical.items()}
    read_keys: list[str] = []

    def read(name: str, limit: int) -> bytes | None:
        # 按顺序取同名的下一份 CAB 成员：同名多份时逐份核验。
        keys = pending.get(name.lower()) or []
        key = keys.pop(0) if keys else None
        if key is not None:
            read_keys.append(key)
        blob = cab_files.get(key) if key else None
        return blob if blob is not None and len(blob) <= limit else None

    unreadable: list[str] = []
    primary_name = primary_logical.rsplit("/", 1)[-1].lower()
    sideload = _inspect_sideload_dlls(
        primary_name, pe_res, members, read,
        unreadable=unreadable,
        is_ambiguous=lambda name: len(by_logical.get(name) or []) > 1,
        warnings_out=out.summary["warnings"],
    )
    if unreadable:
        out.summary["warnings"].extend(f"sideload_dll_unreadable:{u}" for u in unreadable[:8])
    by_sha = {hashlib.sha256(cab_files[k]).hexdigest(): k for k in read_keys if k in cab_files}
    for entry in sideload:
        # 成员身份用 CAB 键（同名多份可区分）；部署目录未经 Directory 表核实，不断言同目录。
        cab_key = by_sha.get(str(entry.get("sha256")))
        entry["deployed_name"] = entry["dll"]
        if cab_key is not None:
            entry["member"] = cab_key
        entry["same_directory"] = "unverified"
    if sideload:
        out.summary["sideload_candidates"] = sideload
        out.summary["sideload_candidate_count"] = len(sideload)
        _attach_sideload_strings(
            out, pe_res, sideload,
            lambda key, limit: blob if (blob := cab_files.get(key)) is not None and len(blob) <= limit else None,
        )


def _installer_overlay_kind(data: bytes, lo: int, hi: int) -> str | None:
    window = bytes(data[lo:min(hi, lo + _INSTALLER_MAGIC_WINDOW)])
    for kind, magic in _INSTALLER_OVERLAY_MAGICS:
        if magic in window:
            return kind
    return None


def _attach_shortcut(out: _WinOut, rel: str, data: bytes) -> None:
    low = rel.lower()
    if low.endswith(".lnk"):
        lnk = msi_ole_loader.parse_lnk(data)
        if not lnk.ok:
            out.summary["shortcut_parse_failed"] = int(out.summary.get("shortcut_parse_failed", 0)) + 1
            out.summary["warnings"].extend(f"lnk_error:{rel}:{e}" for e in lnk.errors[:4])
            return
        if lnk.warnings:
            out.summary["shortcut_parse_failed"] = int(out.summary.get("shortcut_parse_failed", 0)) + 1
            out.summary["warnings"].extend(f"lnk:{rel}:{w}" for w in lnk.warnings[:4])
        lnk_list = cast("list[dict[str, Any]]", out.summary.setdefault("lnk_files", []))
        if len(lnk_list) < MAX_SHORTCUTS:
            lnk_list.append({
                "member": rel,
                "target_path": lnk.target_path,
                "relative_path": lnk.relative_path,
                "working_dir": lnk.working_dir,
                "arguments": lnk.arguments,
                "icon_location": lnk.icon_location,
                "description": lnk.description,
                "network_share": lnk.network_share,
            })
        else:
            out.summary["files_omitted_budget"] = int(out.summary.get("files_omitted_budget", 0)) + 1
            if "shortcut_cap_reached" not in out.summary["warnings"]:
                out.summary["warnings"].append("shortcut_cap_reached")
            return
        for fname in ("target_path", "arguments", "icon_location", "network_share", "relative_path", "working_dir"):
            val = getattr(lnk, fname, "")
            if val:
                out.add_record(
                    val,
                    provenance={"source": "lnk", "kind": "lnk_shortcut", "member": rel, "field": fname},
                    locator={"member": rel, "plist_path": f"$/Lnk/{fname}"},
                )
    elif low.endswith(".url"):
        url_map = msi_ole_loader.parse_url_shortcut(data)
        if not url_map:
            return
        url_list = cast("list[dict[str, str]]", out.summary.setdefault("url_shortcuts", []))
        if len(url_list) < MAX_SHORTCUTS:
            url_list.append({"member": rel, **url_map})
        for key in ("URL", "IconFile", "WorkingDirectory"):
            val = url_map.get(key, "")
            if val:
                out.add_record(
                    val,
                    provenance={"source": "url", "kind": "url_shortcut", "member": rel, "field": key},
                    locator={"member": rel, "plist_path": f"$/InternetShortcut/{key}"},
                )


def _priority_key(
    rel: str, size: int, primary_exe_rel: str | None, adjacent_asars: set[str], primary_dir: str = ""
) -> tuple[int, int, str]:
    low = rel.lower()
    base = low.rsplit("/", 1)[-1]
    depth = rel.count("/")
    if rel == primary_exe_rel:
        return (0, depth, rel)
    if base == "app.asar":
        if size > MAX_ASAR_BYTES:
            return (9, depth, rel)
        rank = 0 if low in adjacent_asars else (1 if low in {"resources/app.asar", "app.asar"} else depth + 2)
        return (1, rank, rel)
    if base == "package.json" or ((low.startswith("resources/app/") or "/resources/app/" in low) and _is_text_win(rel)):
        return (2, depth, rel)
    if (low.endswith(".lnk") and size <= MAX_LNK_BYTES) or (size <= MAX_SINGLE_TEXT_FILE and _is_text_win(rel)):
        return (3, depth, rel)
    if low.endswith(".dll"):
        rel_dir = low.rsplit("/", 1)[0] if "/" in low else ""
        if primary_exe_rel is not None and rel_dir == primary_dir:
            return (4, 0, rel)
        return (5, depth, rel)
    if low.endswith(".exe"):
        return (4, 2 if base in _SECONDARY_EXE_NAMES else 1, rel)
    return (6, depth, rel)


def _load_pe(path: Path, config: AnalysisConfig) -> SnapshotContext:
    fd, fst = _open_win_regular(path)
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


def zip_member_token(rel: str) -> str:
    """ZIP 成员名的定长摘要，供排除成员摘要索引使用（索引不存成员名，条数受 MAX_ZIP_MEMBERS 约束）。"""
    return hashlib.sha256(rel.encode("utf-8", "replace")).hexdigest()[:32]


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
        return _priority_key(item[0], item[2].st_size, primary_exe_rel, adjacent_asars, primary_dir)

    entries.sort(key=_priority)
    intended_primary_pe = next(
        (rel for rel, _, _ in entries if rel.lower().endswith((".exe", ".dll"))),
        None,
    )
    intended_primary_dir = (
        intended_primary_pe.rsplit("/", 1)[0].lower()
        if (intended_primary_pe and "/" in intended_primary_pe)
        else ""
    )
    state: dict[str, Any] = {
        "used": 0, "kept_bytes": 0, "primary_pe": None, "primary_pe_res": None,
        "wanted_dlls": set(), "asar": None, "asar_too_large": False, "lnk_count": 0, "lnk_omitted": 0,
    }
    sideload_kept: set[str] = set()
    lnk_kept: set[str] = set()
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
                rel_dir = low.rsplit("/", 1)[0] if "/" in low else ""
                rel_base = low.rsplit("/", 1)[-1]
                if (
                    rel == intended_primary_pe
                    and state["primary_pe"] is None
                    and len(data) <= MAX_PE_BYTES
                    and int(state["kept_bytes"]) + len(data) <= max_kept
                ):
                    bundle.kept[rel] = data
                    state["kept_bytes"] = int(state["kept_bytes"]) + len(data)
                    state["primary_pe"] = rel
                    pe_parsed = pe_static.parse_pe(data, extract_strings=True)
                    state["primary_pe_res"] = pe_parsed
                    state["wanted_dlls"] = _wanted_sideload_dlls(pe_parsed)
                elif (
                    low.endswith(".dll")
                    and rel_dir == intended_primary_dir
                    and rel_base in cast("set[str]", state["wanted_dlls"])
                    and len(sideload_kept) < MAX_SIDELOAD_DLLS
                    and len(data) <= MAX_PE_BYTES
                    and int(state["kept_bytes"]) + len(data) <= max_kept
                ):
                    bundle.kept[rel] = data
                    state["kept_bytes"] = int(state["kept_bytes"]) + len(data)
                    sideload_kept.add(rel)
            elif low.endswith(".lnk"):
                if (
                    len(data) <= MAX_LNK_BYTES
                    and int(state["lnk_count"]) < MAX_SHORTCUTS
                    and int(state["kept_bytes"]) + len(data) <= max_kept
                ):
                    bundle.kept[rel] = data
                    state["kept_bytes"] = int(state["kept_bytes"]) + len(data)
                    state["lnk_count"] = int(state["lnk_count"]) + 1
                    lnk_kept.add(rel)
                else:
                    state["lnk_omitted"] = int(state["lnk_omitted"]) + 1
                    bundle.notes.setdefault(rel, "lnk_omitted")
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
    if int(state["lnk_omitted"]) > 0:
        out.summary["files_omitted_budget"] = int(out.summary.get("files_omitted_budget", 0)) + int(state["lnk_omitted"])
    if state["asar_too_large"]:
        out.summary["asar_too_large"] = True
    primary_rel = cast("str | None", state["primary_pe"])
    if primary_rel is not None and primary_rel in bundle.kept:
        pbytes = bundle.kept[primary_rel]
        cached_res = state["primary_pe_res"]
        pe_res = (
            cached_res
            if isinstance(cached_res, pe_static.PeParseResult)
            else pe_static.parse_pe(pbytes, extract_strings=True)
        )
        out.attach_pe(pe_res, primary_rel, primary_rel.rsplit("/", 1)[-1])
        if pe_res.ok:
            _inspect_overlay(pbytes, pe_res, primary_rel, out)
            dir_sl_unreadable: list[str] = []
            sideload = _inspect_sideload_dlls(
                primary_rel,
                pe_res,
                sorted({r for r, _, _ in entries}),
                lambda r, lim: bundle.kept.get(r) if len(bundle.kept.get(r, b"")) <= lim else None,
                unreadable=dir_sl_unreadable,
                is_ambiguous=bundle.ambiguous,
                warnings_out=out.summary["warnings"],
            )
            if dir_sl_unreadable:
                out.summary["warnings"].extend(f"sideload_dll_unreadable:{u}" for u in dir_sl_unreadable[:8])
                out.summary["archived_native_count"] = int(out.summary.get("archived_native_count", 0)) + len(dir_sl_unreadable)
            if sideload:
                out.summary["sideload_candidates"] = sideload
                out.summary["sideload_candidate_count"] = len(sideload)
                _attach_sideload_strings(
                    out, pe_res, sideload,
                    lambda r, lim: bundle.kept.get(r) if len(bundle.kept.get(r, b"")) <= lim else None,
                )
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
        if rel in {primary_rel, asar_rel} or rel in sideload_kept:
            continue
        if rel in lnk_kept:
            _attach_shortcut(out, rel, blob)
            continue
        if rel.lower().endswith(".url"):
            _attach_shortcut(out, rel, blob)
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


def _load_msi(path: Path, config: AnalysisConfig) -> SnapshotContext:
    fd, fst = _open_win_regular(path)
    try:
        if fst.st_size > MAX_MSI_BYTES:
            raise ApkParseError("windows_input_too_large")
        data, sha256, total = ios_loader._read_fd(fd, MAX_MSI_BYTES)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    if total > MAX_MSI_BYTES:
        raise ApkParseError("windows_input_too_large")
    if total != fst.st_size or (after.st_size, after.st_mtime_ns) != (fst.st_size, fst.st_mtime_ns):
        raise ApkParseError("file_identity_changed")

    msi_res = msi_ole_loader.parse_msi(data)
    out = _WinOut(KIND_WINDOWS_MSI)
    out.summary["container_filename"] = path.name
    tables_missing = msi_res.tables_missing
    out.summary["msi"] = msi_res.summary()
    out.summary["msi_ok"] = msi_res.ok
    if tables_missing:
        out.summary["msi_tables_missing"] = True
    out.summary["msi_truncated"] = msi_res.truncated
    if not msi_res.ok:
        out.summary["msi_authenticode_status"] = "unknown"
    else:
        if msi_res.authenticode_status != "cms_unexamined":
            out.summary["msi_is_signed"] = msi_res.is_signed
        out.summary["msi_authenticode_status"] = msi_res.authenticode_status
    out.summary["msi_external_cab_count"] = len(msi_res.external_cabinets)
    out.summary["msi_unsupported_cab_count"] = sum(
        1 for c in msi_res.cab_compression_types if c not in {"NONE", "MSZIP"}
    )
    out.summary["msi_cab_file_count"] = len(msi_res.cab_file_names)
    out.summary["msi_custom_action_count"] = len(msi_res.custom_actions)
    if msi_res.warnings:
        out.summary["warnings"].extend(f"msi:{w}" for w in msi_res.warnings[:64])
    if msi_res.errors:
        out.summary["warnings"].extend(f"msi_error:{e}" for e in msi_res.errors[:16])

    if msi_res.is_signed:
        for cert in msi_res.certificates:
            if cert.sha256 not in out.cert_seen:
                out.cert_seen.add(cert.sha256)
                out.certs.append(cert)

    def _logical_name(cab_key: str) -> str:
        base = cab_key.rsplit("/", 1)[-1]
        mapped = msi_res.file_table.get(base)
        return mapped if mapped else base

    pe_candidates: list[tuple[int, int, int, int, str, str, bytes]] = []
    all_native: list[str] = []
    for cab_key, blob in sorted(msi_res.cab_files.items()):
        logical = _logical_name(cab_key)
        l_low = logical.lower()
        k_low = cab_key.lower()
        is_mz = len(blob) >= 64 and blob[:2] == b"MZ"
        if l_low.endswith((".exe", ".dll")) or k_low.endswith((".exe", ".dll")) or is_mz:
            all_native.append(cab_key)
            is_dll_hint = 1 if (l_low.endswith(".dll") or k_low.endswith(".dll")) else 0
            is_sec = 1 if l_low in _SECONDARY_EXE_NAMES else 0
            pe_candidates.append((is_dll_hint, is_sec, 0, cab_key.count("/"), cab_key, logical, blob))
        elif _is_native_win(logical) or _is_native_win(cab_key):
            all_native.append(cab_key)
    for bname, blob in sorted(msi_res.binary_streams.items()):
        b_low = bname.lower()
        is_mz = len(blob) >= 64 and blob[:2] == b"MZ"
        if b_low.endswith((".exe", ".dll")) or is_mz:
            all_native.append(bname)
            is_dll_hint = 1 if b_low.endswith(".dll") else 0
            pe_candidates.append((is_dll_hint, 0, 1, 0, bname, bname, blob))

    pe_candidates.sort(key=lambda item: item[:5])
    primary_member: str | None = None
    if pe_candidates:
        _, _, source_rank, _, primary_member, logical, pblob = pe_candidates[0]
        # Binary.* stream names are database identifiers, not deployed filenames.
        pe_filename = "" if source_rank == 1 else logical
        if len(pblob) <= MAX_PE_BYTES:
            pe_res = pe_static.parse_pe(pblob, extract_strings=True)
            out.attach_pe(pe_res, primary_member, pe_filename)
            if pe_res.ok:
                _inspect_overlay(pblob, pe_res, primary_member, out)
                if source_rank == 0:
                    _inspect_msi_sideload(out, pe_res, logical, msi_res.cab_files, _logical_name)
        else:
            out.summary["primary_member"] = primary_member
            if pe_filename:
                out.summary["sample_filename"] = pe_filename
            out.summary["pe_ok"] = False
            out.summary["pe_authenticode_status"] = "unknown"
            out.summary["warnings"].append(f"primary_pe_too_large:{primary_member}")

    secondary = [m for m in all_native if m != primary_member]
    if secondary:
        out.summary["secondary_pe_files"] = secondary[:MAX_LISTED]
        out.summary["secondary_pe_count"] = len(secondary)
    unextracted_native = sum(
        1 for fn in msi_res.cab_file_names
        if fn not in msi_res.cab_files and (_is_native_win(fn) or _is_native_win(_logical_name(fn)))
    )
    if unextracted_native:
        out.summary["archived_native_count"] = int(out.summary.get("archived_native_count", 0)) + unextracted_native

    prod_name = msi_res.properties.get("ProductName", "").strip()
    if not out.package_name and prod_name:
        out.package_name = prod_name

    records_open = not out.records_budget_exhausted
    if records_open:
        for pkey, pval in sorted(msi_res.properties.items()):
            if not out.add_record(
                pval,
                provenance={"source": "msi", "kind": "msi_property", "member": path.name, "property_key": pkey},
                locator={"member": path.name, "plist_path": f"$/MSI/Property/{_escape_key(pkey)}"},
            ):
                records_open = False
                break
    if records_open:
        for skey, sval in sorted(msi_res.summary_info.items()):
            if not out.add_record(
                sval,
                provenance={"source": "msi", "kind": "msi_summary", "member": path.name, "summary_key": skey},
                locator={"member": path.name, "plist_path": f"$/MSI/SummaryInformation/{_escape_key(skey)}"},
            ):
                records_open = False
                break
    script_binary_ext: dict[str, str] = {}
    escaped_actions: dict[str, str] = {}
    for ca in msi_res.custom_actions:
        base_t = ca.action_type & 0x3F
        if base_t in {5, 6} and ca.source:
            script_binary_ext[f"Binary.{ca.source}".casefold()] = ".js" if base_t == 5 else ".vbs"
        if not records_open:
            continue
        esc_act = escaped_actions.get(ca.action)
        if esc_act is None:
            esc_act = _escape_key(ca.action)
            escaped_actions[ca.action] = esc_act
        for field_name, val in (("source", ca.source), ("target", ca.target)):
            if val:
                if not out.add_record(
                    val,
                    provenance={
                        "source": "msi", "kind": "msi_custom_action", "member": path.name,
                        "action": ca.action, "action_type": ca.action_type,
                    },
                    locator={"member": path.name, "plist_path": f"$/MSI/CustomAction/{esc_act}/{field_name}"},
                ):
                    records_open = False
                    break

    def _add_msi_text(raw_exposed: str, label: str, blob: bytes) -> None:
        safe_rel, bad_reason = msi_ole_loader._safe_rel_path(raw_exposed)
        if bad_reason:
            out.summary["files_omitted_budget"] = int(out.summary.get("files_omitted_budget", 0)) + 1
            out.summary["warnings"].append(f"msi_unsafe_path:{bad_reason}:{safe_rel}")
            return
        if len(blob) > MAX_SINGLE_TEXT_FILE:
            out.summary["files_omitted_budget"] = int(out.summary.get("files_omitted_budget", 0)) + 1
            return
        prepared = _prepare_text_file(label, blob)
        if prepared is None:
            out.summary["files_omitted_budget"] = int(out.summary.get("files_omitted_budget", 0)) + 1
            out.summary["warnings"].append(f"msi_text_rejected:{label}")
            return
        out.add_file(f"msi/{safe_rel}", prepared)

    for cab_key, blob in sorted(msi_res.cab_files.items()):
        logical = _logical_name(cab_key)
        l_low = logical.lower()
        l_base = l_low.rsplit("/", 1)[-1]
        k_low = cab_key.lower()
        if l_low.endswith(".lnk") or k_low.endswith(".lnk"):
            exposed_lnk = cab_key if k_low.endswith(".lnk") else f"{cab_key}.lnk"
            _attach_shortcut(out, f"msi/{exposed_lnk}", blob)
            continue
        is_url_file = l_low.endswith(".url") or k_low.endswith(".url")
        if is_url_file:
            exposed_url = cab_key if k_low.endswith(".url") else f"{cab_key}.url"
            safe_u, bad_u = msi_ole_loader._safe_rel_path(exposed_url)
            if not bad_u:
                _attach_shortcut(out, f"msi/{safe_u}", blob)
        if _is_text_win(logical) or _is_text_win(cab_key):
            if _is_text_win(cab_key):
                exposed = cab_key
            elif l_base == ".env" or l_base.startswith(".env."):
                exposed = f"{cab_key}.env"
            else:
                ext_part = logical.rsplit(".", 1)[-1]
                exposed = f"{cab_key}.{ext_part}"
            _add_msi_text(exposed, cab_key, blob)
    for bname, blob in sorted(msi_res.binary_streams.items()):
        if bname == primary_member or blob.startswith((b"MZ", b"MSCF")):
            continue
        ext = script_binary_ext.get(bname.casefold(), "")
        if _is_text_win(bname) or ext:
            exposed = bname if _is_text_win(bname) else (bname + ext)
            _add_msi_text(exposed, bname, blob)

    _reconcile_asar_unpacked(out, None, {k.lower() for k in out.files}, {k.lower() for k in msi_res.cab_files})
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
        valid=msi_res.ok and not tables_missing,
    )


def _load_zip(path: Path, config: AnalysisConfig) -> SnapshotContext:
    fd, fst = _open_win_regular(path)
    fh: Any = None
    try:
        if fst.st_size > MAX_ZIP_BYTES:
            raise ApkParseError("windows_input_too_large")
        _empty, sha256, total = ios_loader._read_fd(fd, MAX_ZIP_BYTES, keep=False)
        if total != fst.st_size:
            raise ApkParseError("file_identity_changed")
        try:
            preflight = _zip_entries_with_eocd(fd, fst.st_size)
        except ValueError as exc:
            raise ApkParseError(str(exc)) from exc
        if preflight is None:
            raise ApkParseError("windows_zip_invalid_directory")
        preflight_entries, eocd_offset = preflight
        if len(preflight_entries) > MAX_ZIP_MEMBERS:
            raise ApkParseError("windows_zip_too_many_members")
        os.lseek(fd, 0, os.SEEK_SET)
        fh = os.fdopen(fd, "rb")
        zip_stream: Any = ios_loader._TrimmedEocdStream(fh, eocd_offset) if eocd_offset + 22 < fst.st_size else fh
        out = _WinOut(KIND_WINDOWS_ZIP)
        out.summary["container_filename"] = path.name
        try:
            with zipfile.ZipFile(zip_stream) as zf:
                if len(zf.infolist()) != len(preflight_entries):
                    raise ApkParseError("windows_zip_directory_mismatch")
                bundle = ios_loader._ZipBundle(zf)
                if not bundle.sizes and not bundle.notes:
                    raise ApkParseError("windows_zip_empty")
                # Enforce stricter Windows-safe relative path rules (ADS colons, trailing dots/spaces,
                # nested .fxapk-internal, control chars, empty segments, >256 len).
                for rel in list(bundle.sizes):
                    _safe_disp, bad_reason = msi_ole_loader._safe_rel_path(rel)
                    if bad_reason:
                        bundle.sizes.pop(rel, None)
                        bundle.infos.pop(rel, None)
                        fold_set = bundle.folds.get(rel.casefold())
                        if fold_set is not None:
                            fold_set.discard(rel)
                            if not fold_set:
                                bundle.folds.pop(rel.casefold(), None)
                        bundle.notes[rel] = "internal_prefix" if bad_reason == "internal" else "path_traversal"
                members = list(bundle.sizes)
                primary_exe_rel = min(
                    (rel for rel in members if rel.lower().endswith(".exe")),
                    key=lambda r: (1 if r.lower().rsplit("/", 1)[-1] in _SECONDARY_EXE_NAMES else 0, r.count("/"), r),
                    default=None,
                )
                primary_dir = (
                    primary_exe_rel.rsplit("/", 1)[0].lower()
                    if (primary_exe_rel and "/" in primary_exe_rel)
                    else ""
                )
                adjacent_asars = (
                    {f"{primary_dir}/resources/app.asar", f"{primary_dir}/app.asar"}
                    if primary_dir
                    else {"resources/app.asar", "app.asar"}
                )
                members.sort(key=lambda r: _priority_key(r, bundle.sizes[r], primary_exe_rel, adjacent_asars, primary_dir))
                intended_primary_pe = next(
                    (rel for rel in members if rel.lower().endswith((".exe", ".dll"))),
                    None,
                )
                primary_rel: str | None = None
                pe_res: pe_static.PeParseResult | None = None
                zip_sl_unreadable: list[str] = []
                if intended_primary_pe is not None:
                    pbytes = bundle.read(intended_primary_pe, min(MAX_PE_BYTES, MAX_TOTAL_DIR_BYTES))
                    if pbytes is not None:
                        primary_rel = intended_primary_pe
                        pe_res = pe_static.parse_pe(pbytes, extract_strings=True)
                        out.attach_pe(pe_res, primary_rel, primary_rel.rsplit("/", 1)[-1])
                        if pe_res.ok:
                            _inspect_overlay(pbytes, pe_res, primary_rel, out)
                            sideload = _inspect_sideload_dlls(
                                primary_rel,
                                pe_res,
                                members,
                                lambda r, lim: bundle.read(r, min(lim, MAX_TOTAL_DIR_BYTES)),
                                unreadable=zip_sl_unreadable,
                                is_ambiguous=bundle.ambiguous,
                                warnings_out=out.summary["warnings"],
                            )
                            if zip_sl_unreadable:
                                out.summary["warnings"].extend(f"sideload_dll_unreadable:{u}" for u in zip_sl_unreadable[:8])
                            if sideload:
                                out.summary["sideload_candidates"] = sideload
                                out.summary["sideload_candidate_count"] = len(sideload)
                                _attach_sideload_strings(
                                    out, pe_res, sideload,
                                    lambda r, lim: bundle.read(r, min(lim, MAX_TOTAL_DIR_BYTES)),
                                )
                    else:
                        out.summary["primary_member"] = intended_primary_pe
                        out.summary["sample_filename"] = intended_primary_pe.rsplit("/", 1)[-1]
                        out.summary["pe_ok"] = False
                        out.summary["pe_authenticode_status"] = "unknown"
                        out.summary["warnings"].append(f"primary_pe_unreadable:{intended_primary_pe}")

                asar_rel: str | None = None
                lnk_count = 0
                native_members: list[str] = []
                for rel in members:
                    low = rel.lower()
                    size = bundle.sizes[rel]
                    if low == "app.asar" or low.endswith("/app.asar"):
                        if asar_rel is not None:
                            bundle.notes.setdefault(rel, "duplicate_asar")
                        elif size > MAX_ASAR_BYTES:
                            bundle.notes.setdefault(rel, "asar_too_large")
                            out.summary["asar_too_large"] = True
                        else:
                            ablob = bundle.read(rel, min(MAX_ASAR_BYTES, MAX_TOTAL_DIR_BYTES))
                            if ablob is not None:
                                asar_rel = rel
                                out.attach_asar(asar_pyinstaller.parse_asar(ablob))
                    elif low.endswith(_WIN_NATIVE_SUFFIXES):
                        native_members.append(rel)
                    elif low.endswith(".lnk"):
                        if size > MAX_LNK_BYTES or lnk_count >= MAX_SHORTCUTS:
                            bundle.notes.setdefault(rel, "lnk_omitted")
                        else:
                            lblob = bundle.read(rel, MAX_LNK_BYTES)
                            if lblob is not None:
                                lnk_count += 1
                                _attach_shortcut(out, rel, lblob)
                    elif _is_text_win(rel):
                        if size > MAX_SINGLE_TEXT_FILE or out.files_bytes + size > MAX_FILES_SNAPSHOT_BYTES:
                            bundle.notes.setdefault(rel, "total_budget")
                            continue
                        tblob = bundle.read(rel, MAX_SINGLE_TEXT_FILE)
                        if tblob is not None:
                            if low.endswith(".url"):
                                _attach_shortcut(out, rel, tblob)
                            prepared = _prepare_text_file(rel, tblob)
                            if prepared is not None:
                                if not out.add_file(rel, prepared, count_budget_omission=False):
                                    bundle.notes.setdefault(rel, "total_budget")
                            else:
                                bundle.notes.setdefault(rel, "binary_text_skipped")

                _reconcile_asar_unpacked(
                    out, asar_rel, {k.lower() for k in out.files}, {k.lower() for k in bundle.sizes}
                )
                secondary = [p for p in native_members if p != primary_rel]
                out.summary["secondary_pe_files"] = secondary[:MAX_LISTED]
                out.summary["secondary_pe_count"] = len(secondary)

                enc_cnt = sum(1 for v in bundle.notes.values() if v == "encrypted_member")
                unsup_cnt = sum(1 for v in bundle.notes.values() if v == "unsupported_compression")
                unsafe_cnt = sum(1 for v in bundle.notes.values() if v in _ZIP_UNSAFE_REASONS)
                if enc_cnt:
                    out.summary["zip_encrypted_count"] = enc_cnt
                if unsup_cnt:
                    out.summary["zip_unsupported_compression_count"] = unsup_cnt
                if unsafe_cnt:
                    out.summary["zip_unsafe_member_count"] = unsafe_cnt
                if bundle.notes:
                    out.summary["zip_excluded_count"] = len(bundle.notes)
                    out.summary["member_notes"] = {
                        (
                            k if len(k) <= 256
                            else f"{k[:240]}...#{hashlib.sha256(k.encode('utf-8', 'replace')).hexdigest()[:12]}"
                        ): v
                        for k, v in sorted(bundle.notes.items())[:MAX_LISTED]
                    }
                    out.summary["warnings"].append("zip_members_excluded")
                extra_native = {k for k in bundle.notes if _is_native_win(k)} | set(zip_sl_unreadable)
                if extra_native:
                    out.summary["archived_native_count"] = int(out.summary.get("archived_native_count", 0)) + len(extra_native)
                declared = dict(bundle.sizes)
                zip_excl_decl = sorted(
                    k for k in bundle.notes
                    if k in declared and k not in out.files
                )
                if zip_excl_decl:
                    out.summary["zip_excluded_declared"] = zip_excl_decl[:4096]
                    # 完整摘要索引（不截断，每成员一个定长摘要，条数受 MAX_ZIP_MEMBERS 约束）：预算排除成员
                    # 可在隔离回读后冲销缺口；其余（完整性异常等）成员只用于去重，绝不冲销。
                    zip_budget_tokens = sorted(
                        zip_member_token(k) for k in zip_excl_decl
                        if bundle.notes.get(k) in _ZIP_BUDGET_NOTE_REASONS
                    )
                    if zip_budget_tokens:
                        out.summary["zip_budget_excluded_count"] = len(zip_budget_tokens)
                        out.summary["zip_budget_excluded_tokens"] = zip_budget_tokens
                        zip_other_tokens = sorted(
                            zip_member_token(k) for k in zip_excl_decl
                            if bundle.notes.get(k) not in _ZIP_BUDGET_NOTE_REASONS
                        )
                        if zip_other_tokens:
                            out.summary["zip_other_excluded_tokens"] = zip_other_tokens
        except ApkParseError:
            raise
        except ios_loader._ZIP_ERRORS as exc:
            raise ApkParseError(f"Windows ZIP 无法解析（{type(exc).__name__}）") from exc
        after = os.fstat(fh.fileno())
        if (after.st_size, after.st_mtime_ns) != (fst.st_size, fst.st_mtime_ns):
            raise ApkParseError("file_identity_changed")
        for k, v in out.files.items():
            declared[k] = len(v)
        return _build_context(
            out,
            config,
            apk_path=str(path),
            sha256=sha256,
            file_list=sorted(declared),
            declared=declared,
            fallback_name=path.stem,
        )
    finally:
        if fh is not None:
            fh.close()
        else:
            os.close(fd)


def load_windows_sample(path: Path, config: AnalysisConfig, kind: str) -> SnapshotContext:
    """Dispatch a detected Windows sample kind to its bounded static loader."""
    if kind == KIND_WINDOWS_MSI:
        return _load_msi(path, config)
    if kind == KIND_WINDOWS_ZIP:
        return _load_zip(path, config)
    if kind == KIND_WINDOWS_PE:
        return _load_pe(path, config)
    if kind == KIND_WINDOWS_DIR:
        return _load_dir(path, config)
    raise ApkParseError(f"unsupported_windows_kind:{kind}")

"""iOS intake backend: IPA, ``.app`` directory, bare Mach-O and configuration/provisioning profiles.

Everything is static and bounded: ZIP members, directory files, plists, CMS envelopes and the
main Mach-O are read with fixed byte budgets, links are refused, and the sample digest is
computed on the same opened descriptor (or, for directories, over the exact captured bytes).
Values are preserved verbatim. Structured bundle facts travel inside ``files`` under
``IOS_BUNDLE_META_KEY`` (never in ``file_list``) so the IPC snapshot schema is unchanged.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import logging
import math
import os
import plistlib
import re
import stat
import zipfile
import zlib
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable, Iterator, cast

from fxapk.core import cms_pkcs7, macho_static
from fxapk.core.asar_pyinstaller import is_extensionless, looks_like_text
from fxapk.core.apk import ApkParseError
from fxapk.core.bounded_io import has_unsafe_link_in_chain, is_symlink_or_reparse_stat, read_limited
from fxapk.core.models import AnalysisConfig, CertInfo, ComponentSet
from fxapk.core.observations import DexStringRecord
from fxapk.core.sample_intake import (
    _OPEN_FLAGS,
    _PKCS7_SIGNED_OID,
    _same_file as _intake_same_file,
    _zip_entries_with_eocd,
)
from fxapk.core.sample_loader import compute_directory_bundle_digest
from fxapk.core.snapshot import _TEXT_SUFFIXES, SnapshotContext

logger = logging.getLogger(__name__)

INTERNAL_PREFIX = ".fxapk-internal/"
IOS_BUNDLE_META_KEY = INTERNAL_PREFIX + "ios_bundle.json"
MAX_IPA_BYTES = 512 * 1024 * 1024
MAX_MACHO_BYTES = macho_static.MAX_MACHO_BYTES
MAX_PROFILE_BYTES = 16 * 1024 * 1024
MAX_PLIST_BYTES = 4 * 1024 * 1024
MAX_ZIP_MEMBERS = 50_000
MAX_TOTAL_DECOMPRESSED = 192 * 1024 * 1024
MAX_FILES_SNAPSHOT_BYTES = 24 * 1024 * 1024
MAX_SINGLE_TEXT_FILE = 2 * 1024 * 1024
MAX_JSBUNDLE_TEXT_FILE = 8 * 1024 * 1024
MAX_DIR_ENTRIES = 8192
MAX_DIR_DEPTH = 16
MAX_BUNDLE_JSON_BYTES = 2 * 1024 * 1024
MAX_DEVICES_IN_JSON = 2000
MAX_MOBILECONFIGS = 8
MAX_PAYLOADS = 256
MAX_PAYLOAD_DEPTH = 8
MAX_LISTED = 256
MAX_PLIST_STRINGS = 10_000
MAX_PLIST_STRING_BYTES = 2 * 1024 * 1024
MAX_TOTAL_PLIST_STRINGS = 40_000
MAX_TOTAL_PLIST_BYTES = 4 * 1024 * 1024
MAX_DECODED_PLISTS = 4096
MAX_PARSED_PLIST_INDEX_BYTES = 512 * 1024
_DEFLATE_HEAD_CHARGE = 4096
_DIR_OPEN_FLAGS = _OPEN_FLAGS | getattr(os, "O_DIRECTORY", 0)
_SUPPORTS_DIR_FD = (
    hasattr(os, "O_DIRECTORY")
    and os.open in os.supports_dir_fd
    and os.stat in os.supports_dir_fd
    and os.scandir in os.supports_fd
)

_HBC_MAGICS = (
    (0x1F1903C103BC1FC6).to_bytes(8, "little"),
    (0x1F1903C103BC1FC6 ^ 0xFFFF_FFFF_FFFF_FFFF).to_bytes(8, "little"),
)
_TEXT_ELIGIBLE = tuple(_TEXT_SUFFIXES) + (".mobileconfig", ".entitlements", ".strings", ".url",
                                          ".jsbundle")
_PLIST_SUFFIXES = (".plist", ".mobileconfig", ".entitlements", ".strings")
_UNIAPP_RE = re.compile(
    r"(?:^|/)Pandora/apps/__UNI__[A-Za-z0-9_-]+/www/"
    r"(?:manifest\.json|app-service\.js|__uniappservice\.html)$"
)
_IPA_APP_RE = re.compile(r"^Payload/[^/]+\.app/")
_DIR_APP_RE = re.compile(r"^(?:Payload/)?[^/]+\.app/")
_ZIP_ERRORS = (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, EOFError, ValueError,
               NotImplementedError, RuntimeError, zlib.error)
_PROVISION_FIELDS = (
    "UUID", "Name", "AppIDName", "TeamIdentifier", "TeamName", "CreationDate", "ExpirationDate",
    "TimeToLive", "ProvisionsAllDevices", "Platform", "ApplicationIdentifierPrefix",
    "IsXcodeManaged", "Entitlements",
)
_TOP_FIELDS = (
    "PayloadDisplayName", "PayloadIdentifier", "PayloadUUID", "PayloadOrganization",
    "PayloadDescription", "PayloadRemovalDisallowed", "ConsentText", "PayloadScope",
    "PayloadType", "PayloadVersion",
)
_PAYLOAD_FIELDS = (
    "PayloadType", "PayloadIdentifier", "PayloadDisplayName", "PayloadUUID", "PayloadDescription",
    "PayloadOrganization", "URL", "Label", "FullScreen", "IsRemovable", "Precomposed",
    "ServerURL", "CheckInURL", "Topic", "AccessRights", "DNSSettings", "VPNType",
    "RemoteAddress", "PayloadCertificateFileName", "VPN", "IKEv2", "IPSec", "PPP", "Proxies",
    "UserDefinedName", "SSID_STR", "DeviceAttributes",
)
_BUNDLE_HEAVY_KEYS = ("info_plist", "member_notes", "frameworks", "plugins",
                      "macho", "mobileconfigs", "mobileprovision", "mobileconfig")


def _json_safe(obj: object, depth: int = 0, budget: list[int] | None = None) -> Any:
    if depth > 64:
        return None
    if budget is not None:
        if budget[0] <= 0:
            return {"omitted": "bundle_json_cap"}
        budget[0] -= 8
    if isinstance(obj, dict):
        return {str(k): _json_safe(v, depth + 1, budget) for k, v in cast("dict[Any, Any]", obj).items()}
    if isinstance(obj, (list, tuple)):
        return [_json_safe(v, depth + 1, budget) for v in cast("list[Any]", obj)]
    if obj is None or isinstance(obj, (bool, int)):
        return obj
    if isinstance(obj, str):
        if budget is not None:
            budget[0] -= len(obj)
            if budget[0] < 0:
                keep = max(0, len(obj) + budget[0])
                return obj[:keep]
        return obj
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, (bytes, bytearray, memoryview)):
        raw = bytes(obj)
        if budget is not None:
            budget[0] -= 96
        return {"bytes_len": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    if isinstance(obj, _dt.datetime):
        aware = obj.replace(tzinfo=_dt.timezone.utc) if obj.tzinfo is None else obj
        return aware.astimezone(_dt.timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(obj, plistlib.UID):
        return {"plist_uid": obj.data}
    return str(obj)


SUSPICIOUS_DYLIB_TOKENS: tuple[str, ...] = (
    "fridagadget",
    "frida-gadget",
    "cydiasubstrate",
    "libsubstrate",
    "substrateloader",
    "ellekit",
    "libhooker",
    "substitute",
    "libcycript",
    "revealserver",
    "sslkillswitch",
    "shadow.dylib",
    "flyjb",
)

_CONTROL_INDEX_KEYS = (
    "bundle_id", "executable_identifier", "macho_dylib_count", "macho_suspicious_dylibs",
    "parsed_plist_members", "truncated_plist_members",
    "failed_plist_members", "hermes_members", "in_root_excluded_count",
    "in_root_excluded_native_count", "directory_enumeration_gaps",
)


def _encode_bundle(summary: dict[str, Any]) -> bytes:
    body = dict(summary)
    control: dict[str, Any] = {}
    for ckey in _CONTROL_INDEX_KEYS:
        raw_val = body.pop(ckey, None)
        if isinstance(raw_val, list):
            control[ckey] = [s for s in cast("list[Any]", raw_val) if isinstance(s, str)]
        elif type(raw_val) is int and raw_val >= 0:
            control[ckey] = raw_val
        elif isinstance(raw_val, str) and raw_val:
            control[ckey] = raw_val
    safe = cast("dict[str, Any]", _json_safe(body, budget=[max(MAX_BUNDLE_JSON_BYTES * 8, 4 * 1024 * 1024)]))
    safe.update(control)

    def dump(value: dict[str, Any]) -> bytes:
        return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True,
                          separators=(",", ":")).encode("utf-8")

    data = dump(safe)
    pre_macho_keys = ("info_plist", "member_notes")
    for key in pre_macho_keys:
        if len(data) <= MAX_BUNDLE_JSON_BYTES:
            break
        if key in safe:
            safe[key] = {"omitted": "bundle_json_cap"}
            safe.setdefault("omitted_keys", []).append(key)
            data = dump(safe)
    if len(data) > MAX_BUNDLE_JSON_BYTES:
        macho = safe.get("macho")
        if isinstance(macho, dict):
            macho_d = cast("dict[str, Any]", macho)
            for sub_key in ("segments", "dylibs"):
                if len(data) <= MAX_BUNDLE_JSON_BYTES:
                    break
                if sub_key in macho_d and macho_d[sub_key]:
                    macho_d[sub_key] = []
                    safe.setdefault("omitted_keys", []).append(f"macho.{sub_key}")
                    data = dump(safe)
    for key in _BUNDLE_HEAVY_KEYS:
        if len(data) <= MAX_BUNDLE_JSON_BYTES:
            break
        if key in safe and key not in pre_macho_keys:
            safe[key] = {"omitted": "bundle_json_cap"}
            safe.setdefault("omitted_keys", []).append(key)
            data = dump(safe)
    if len(data) > MAX_BUNDLE_JSON_BYTES:
        minimal: dict[str, Any] = {
            "platform": "ios", "input_kind": safe.get("input_kind"),
            "omitted": "bundle_json_cap", "omitted_keys": ["*"],
            **control,
        }
        data = dump(minimal)
        if len(data) > MAX_BUNDLE_JSON_BYTES:
            data = dump({"platform": "ios", "input_kind": safe.get("input_kind"),
                         "omitted": "bundle_json_cap", "omitted_keys": ["*"]})
    return data


def _cert_dict(detail: cms_pkcs7.ParsedCertDetail) -> dict[str, Any]:
    return asdict(detail)


def _same_file(opened: os.stat_result, expected: os.stat_result) -> bool:
    if expected.st_ino == 0:
        return (opened.st_size, opened.st_mtime_ns) == (expected.st_size, expected.st_mtime_ns)
    return _intake_same_file(opened, expected)


def _open_regular(path: Path) -> tuple[int, os.stat_result]:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ApkParseError(f"iOS 样本不可读：{path.name}（{type(exc).__name__}）") from exc
    if is_symlink_or_reparse_stat(st) or has_unsafe_link_in_chain(path):
        raise ApkParseError("symlink_or_reparse_point_rejected")
    if not stat.S_ISREG(st.st_mode):
        raise ApkParseError("not_a_regular_file")
    try:
        fd = os.open(path, _OPEN_FLAGS)
    except OSError as exc:
        raise ApkParseError(f"iOS 样本无法打开：{path.name}（{type(exc).__name__}）") from exc
    try:
        fst = os.fstat(fd)
    except OSError as exc:
        os.close(fd)
        raise ApkParseError("file_identity_changed") from exc
    if not stat.S_ISREG(fst.st_mode) or is_symlink_or_reparse_stat(fst) or not _same_file(fst, st):
        os.close(fd)
        raise ApkParseError("file_identity_changed")
    return fd, fst


def _read_fd(fd: int, limit: int, *, keep: bool = True) -> tuple[bytes, str, int]:
    """Read up to ``limit + 1`` bytes; returns ``(data_or_empty, sha256, total_bytes)``."""
    digest = hashlib.sha256()
    chunks: list[bytes] = []
    total = 0
    while total <= limit:
        chunk = os.read(fd, min(1024 * 1024, limit + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        digest.update(chunk)
        if keep:
            chunks.append(chunk)
    return b"".join(chunks), digest.hexdigest(), total


class _Bundle:
    def __init__(self) -> None:
        self.sizes: dict[str, int] = {}
        self.notes: dict[str, str] = {}

    def read(self, name: str, limit: int) -> bytes | None:
        raise NotImplementedError

    def head(self, name: str, n: int) -> bytes | None:
        raise NotImplementedError

    def ambiguous(self, name: str) -> bool:
        return False


class _ZipBundle(_Bundle):
    def __init__(self, zf: zipfile.ZipFile) -> None:
        super().__init__()
        self.zf = zf
        self.infos: dict[str, zipfile.ZipInfo] = {}
        self.folds: dict[str, set[str]] = {}
        self.dupes: set[str] = set()
        self.used = 0
        members = zf.infolist()
        if len(members) > MAX_ZIP_MEMBERS:
            raise ApkParseError("ios_ipa_too_many_members")
        for info in members:
            name = info.filename
            reason = _unsafe_zip_name(info)
            if reason is not None:
                self.notes[(info.orig_filename or "?")[:256]] = reason
                continue
            if name.endswith("/"):
                continue
            if name in self.infos:
                self.dupes.add(name)
                self.notes[name] = "duplicate_member"
                continue
            self.folds.setdefault(name.casefold(), set()).add(name)
            if info.flag_bits & 0x1:
                self.notes[name] = "encrypted_member"
            elif info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                self.notes[name] = "unsupported_compression"
            self.infos[name] = info
            self.sizes[name] = info.file_size

    def ambiguous(self, name: str) -> bool:
        return name in self.dupes or len(self.folds.get(name.casefold(), ())) > 1

    def _open_ok(self, name: str) -> zipfile.ZipInfo | None:
        info = self.infos.get(name)
        return None if info is None or name in self.notes else info

    def read(self, name: str, limit: int) -> bytes | None:
        info = self._open_ok(name)
        if info is None:
            return None
        rem = MAX_TOTAL_DECOMPRESSED - self.used
        if rem <= 0:
            self.notes[name] = "total_budget"
            return None
        if info.file_size > limit:
            self.notes[name] = "member_too_large"
            return None
        if info.file_size > rem:
            self.notes[name] = "total_budget"
            return None
        cap = min(limit, rem, info.file_size)
        self.used += cap
        try:
            with self.zf.open(info) as fh:
                data = read_limited(cast("Any", fh), cap)
        except _ZIP_ERRORS as exc:
            logger.debug("IPA member %s unreadable (%s)", name, type(exc).__name__)
            self.notes[name] = "read_failed"
            return None
        self.used += len(data) - cap
        if len(data) > cap or len(data) != info.file_size:
            self.notes[name] = "member_size_mismatch"
            return None
        return data

    def head(self, name: str, n: int) -> bytes | None:
        info = self._open_ok(name)
        if info is None:
            return None
        charge = max(n, _DEFLATE_HEAD_CHARGE) if info.compress_type == zipfile.ZIP_DEFLATED else n
        if self.used + charge > MAX_TOTAL_DECOMPRESSED:
            self.notes[name] = "total_budget"
            return None
        self.used += charge
        try:
            with self.zf.open(info) as fh:
                data = fh.read(n)
        except _ZIP_ERRORS as exc:
            logger.debug("IPA member %s head unreadable (%s)", name, type(exc).__name__)
            self.notes[name] = "read_failed"
            return None
        actual = max(len(data), _DEFLATE_HEAD_CHARGE) if info.compress_type == zipfile.ZIP_DEFLATED else len(data)
        if actual < charge:
            self.used -= charge - actual
        return data


class _DirBundle(_Bundle):
    def __init__(self) -> None:
        super().__init__()
        self.kept: dict[str, bytes] = {}
        self.heads: dict[str, bytes] = {}
        self.folds: dict[str, set[str]] = {}

    def record_member(self, name: str, size: int) -> None:
        self.sizes[name] = size
        self.folds.setdefault(name.casefold(), set()).add(name)

    def ambiguous(self, name: str) -> bool:
        return len(self.folds.get(name.casefold(), ())) > 1

    def read(self, name: str, limit: int) -> bytes | None:
        data = self.kept.get(name)
        return data if data is not None and len(data) <= limit else None

    def head(self, name: str, n: int) -> bytes | None:
        return self.heads.get(name)


def _unsafe_zip_name(info: zipfile.ZipInfo) -> str | None:
    name = info.filename
    if info.orig_filename != name or "\x00" in name or "\\" in name:
        return "name_mismatch"
    parts = name.split("/")
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or ".." in parts or "." in parts:
        return "path_traversal"
    if name.lower().startswith(INTERNAL_PREFIX):
        return "internal_prefix"
    mode = stat.S_IFMT(info.external_attr >> 16)
    if mode == stat.S_IFLNK:
        return "symlink"
    if mode not in (0, stat.S_IFREG, stat.S_IFDIR) or (info.external_attr & 0x400):
        return "unsupported_member_type"
    return None


class _Out:
    def __init__(self, kind: str) -> None:
        self.files: dict[str, bytes] = {}
        self.files_bytes = 0
        self.certs: list[CertInfo] = []
        self.cert_seen: set[str] = set()
        self.records: list[DexStringRecord] = []
        self.plist_records_emitted = 0
        self.plist_record_bytes = 0
        self.parsed_plists: set[str] = set()
        self.parsed_plist_index_bytes = 0
        self.truncated_plists: set[str] = set()
        self.failed_plists: set[str] = set()
        self.native_libs: list[str] = []
        self.read_failures: dict[str, str] = {}
        self.package_name = ""
        self.summary: dict[str, Any] = {"platform": "ios", "input_kind": kind, "warnings": []}

    def add_certs(self, certs: list[CertInfo]) -> None:
        for cert in certs:
            if cert.sha256 not in self.cert_seen:
                self.cert_seen.add(cert.sha256)
                self.certs.append(cert)

    def add_file(self, path: str, data: bytes) -> bool:
        if self.files_bytes + len(data) > MAX_FILES_SNAPSHOT_BYTES:
            self.summary["files_omitted_budget"] = self.summary.get("files_omitted_budget", 0) + 1
            return False
        self.files[path] = data
        self.files_bytes += len(data)
        return True

    def add_lib(self, name: str) -> None:
        if name and name not in self.native_libs:
            self.native_libs.append(name)

    def can_track_plist(self, path: str) -> bool:
        if path in self.parsed_plists or path in self.failed_plists:
            return True
        cost = len(path.encode("utf-8", "replace")) + 4
        return (
            len(self.parsed_plists) + len(self.failed_plists) < MAX_DECODED_PLISTS
            and self.parsed_plist_index_bytes + cost <= MAX_PARSED_PLIST_INDEX_BYTES
        )

    def mark_parsed_plist(self, path: str, *, truncated: bool = False) -> None:
        if path not in self.parsed_plists and path not in self.failed_plists:
            self.parsed_plist_index_bytes += len(path.encode("utf-8", "replace")) + 4
        self.parsed_plists.add(path)
        if truncated:
            self.truncated_plists.add(path)

    def mark_failed_plist(self, path: str) -> None:
        if path not in self.failed_plists and path not in self.parsed_plists:
            self.parsed_plist_index_bytes += len(path.encode("utf-8", "replace")) + 4
        self.failed_plists.add(path)

    def add_plist_strings(
        self, obj: object, member: str, raw_sha256: str, *, kind: str,
        is_profile_payload: bool = False,
    ) -> bool:
        """Emit decoded plist string leaves verbatim with bounded UTF-8 value and locator budgets.

        Uses a lazy path-segment iterator stack so oversized keys with high fan-out never
        duplicate expanded locator paths in memory before checking the budget.
        """
        emitted = 0
        total_bytes = 0
        truncated = False
        path_parts: list[str] = ["$"]
        path_bytes = 1
        payload_types: list[str] = []
        dns_protocols: list[str] = []

        def _fmt_seg(raw_seg: str) -> str:
            escaped = (
                raw_seg.replace("~", "~0")
                .replace("/", "~1")
                .replace("[", "~2")
                .replace("]", "~3")
            )
            raw_b = escaped.encode("utf-8", "replace")
            if len(raw_b) <= 256:
                return escaped
            digest = hashlib.sha256(raw_seg.encode("utf-8", "replace")).hexdigest()[:8]
            return raw_b[:120].decode("utf-8", "ignore").rstrip("~") + f"…#{digest}"

        def _emit_leaf(cur: str) -> bool:
            nonlocal emitted, total_bytes, truncated
            if not cur.strip():
                return True
            if len(cur) > macho_static.MAX_STRING_LEN:
                truncated = True
                return True
            enc_len = len(cur.encode("utf-8", "replace"))
            entry_bytes = enc_len + path_bytes
            if (
                emitted >= MAX_PLIST_STRINGS
                or total_bytes + entry_bytes > MAX_PLIST_STRING_BYTES
                or self.plist_records_emitted >= MAX_TOTAL_PLIST_STRINGS
                or self.plist_record_bytes + entry_bytes > MAX_TOTAL_PLIST_BYTES
            ):
                truncated = True
                return False
            ppath = "".join(path_parts)
            prov: dict[str, Any] = {
                "source": "plist",
                "kind": kind,
                "member": member,
                "member_sha256": raw_sha256,
            }
            if is_profile_payload:
                prov["is_profile_payload"] = True
                if payload_types:
                    prov["profile_payload_type"] = payload_types[-1]
                if dns_protocols:
                    prov["profile_dns_protocol"] = dns_protocols[-1]
            self.records.append(
                DexStringRecord(
                    value=cur,
                    provenance=prov,
                    locator={
                        "member": member,
                        "plist_path": ppath,
                        "member_sha256": raw_sha256,
                    },
                )
            )
            emitted += 1
            total_bytes += entry_bytes
            self.plist_records_emitted += 1
            self.plist_record_bytes += entry_bytes
            return True

        def _enter_node(node: object) -> tuple[Iterator[tuple[str, object]], bool, bool] | None:
            if isinstance(node, dict):
                mapping = cast("dict[Any, Any]", node)
                raw_pt = mapping.get("PayloadType") if is_profile_payload else None
                pushed_pt = isinstance(raw_pt, str) and bool(raw_pt.strip())
                if pushed_pt:
                    payload_types.append(str(raw_pt).strip().lower())
                raw_dp = mapping.get("DNSProtocol") if is_profile_payload else None
                pushed_dp = isinstance(raw_dp, str) and bool(raw_dp.strip())
                if pushed_dp:
                    dns_protocols.append(str(raw_dp).strip().lower())
                return (((f"/{_fmt_seg(str(k))}", v) for k, v in mapping.items()), pushed_pt, pushed_dp)
            if isinstance(node, list):
                seq = cast("list[Any]", node)
                return (((f"[{idx}]", item) for idx, item in enumerate(seq)), False, False)
            return None

        if isinstance(obj, str):
            _emit_leaf(obj)
        else:
            root_entered = _enter_node(obj)
            frames: list[tuple[Iterator[tuple[str, object]], bool, bool]] = [root_entered] if root_entered is not None else []
            seg_lens: list[int] = []
            while frames:
                cur_iter, cur_pushed_pt, cur_pushed_dp = frames[-1]
                nxt = next(cur_iter, None)
                if nxt is None:
                    frames.pop()
                    if cur_pushed_pt and payload_types:
                        payload_types.pop()
                    if cur_pushed_dp and dns_protocols:
                        dns_protocols.pop()
                    if seg_lens:
                        path_parts.pop()
                        path_bytes -= seg_lens.pop()
                    continue
                seg, child = nxt
                seg_b = len(seg.encode("utf-8", "replace"))
                path_parts.append(seg)
                path_bytes += seg_b
                if isinstance(child, str):
                    keep = _emit_leaf(child)
                    path_parts.pop()
                    path_bytes -= seg_b
                    if not keep:
                        break
                else:
                    child_entered = _enter_node(child)
                    if child_entered is not None:
                        frames.append(child_entered)
                        seg_lens.append(seg_b)
                    else:
                        path_parts.pop()
                        path_bytes -= seg_b
        if truncated:
            self.summary["warnings"].append(f"plist_strings_truncated:{member}")
        return truncated
    def add_macho(self, res: macho_static.MachoParseResult, binary: str) -> None:
        self.summary["macho"] = res.summary()
        self.summary["macho_dylib_count"] = len(res.dylibs)
        self.summary["macho_suspicious_dylibs"] = [
            d for d in res.dylibs if any(tok in d.lower() for tok in SUSPICIOUS_DYLIB_TOKENS)
        ][:32]
        if isinstance(res.code_directory, dict):
            ident = res.code_directory.get("identifier")
            if isinstance(ident, str) and ident.strip():
                self.summary["executable_identifier"] = ident.strip()
        self.add_certs(res.certificates)
        for lib in res.dylibs:
            self.add_lib(lib)
        self.records.extend(
            DexStringRecord(
                value=s.value,
                provenance={"source": "macho", "kind": "macho_static", "binary": binary,
                            "section": s.section, "encoding": s.encoding},
                locator={"member": binary, "section": s.section, "file_offset": s.file_offset},
            )
            for s in res.strings
        )


def _unwrap_cms(raw: bytes, scheme: str) -> tuple[bytes, dict[str, Any], list[CertInfo]]:
    if raw[:1] == b"\x30" and _PKCS7_SIGNED_OID in raw[:64]:
        cms = cms_pkcs7.parse_cms_signed_data(raw, scheme=scheme, allow_ber=True)
        signer_shas = {d.sha256 for d in cms.signer_cert_details}
        info = {
            "signed": True,
            "signer_count": cms.signer_count,
            "has_signer_info": cms.signer_count > 0,
            "cms_errors": list(cms.errors),
            "cms_warnings": list(cms.warnings),
            "signer_certs": [_cert_dict(d) for d in cms.signer_cert_details],
            "chain_certs": [_cert_dict(d) for d in cms.cert_details if d.sha256 not in signer_shas],
        }
        certs = list(cms.signer_certificates) if not cms.errors else []
        return cms.encap_content or b"", info, certs
    return raw, {"signed": False, "signer_count": 0, "has_signer_info": False}, []


def _provision_summary(obj: dict[str, Any]) -> tuple[dict[str, Any], list[CertInfo]]:
    summary = {k: obj[k] for k in _PROVISION_FIELDS if k in obj}
    devices = obj.get("ProvisionedDevices")
    if isinstance(devices, list):
        listed = [str(d) for d in cast("list[Any]", devices)]
        summary["provisioned_device_count"] = len(listed)
        summary["ProvisionedDevices"] = listed[:MAX_DEVICES_IN_JSON]
        summary["provisioned_devices_truncated"] = len(listed) > MAX_DEVICES_IN_JSON
    certs: list[CertInfo] = []
    details: list[dict[str, Any]] = []
    raw_certs = obj.get("DeveloperCertificates")
    bad = 0
    for der in cast("list[Any]", raw_certs)[:64] if isinstance(raw_certs, list) else []:
        parsed = cms_pkcs7.parse_x509_der(der, scheme="mobileprovision-dev-cert") if isinstance(
            der, bytes) else None
        if parsed is None:
            bad += 1
        elif parsed[1].sha256 not in {d["sha256"] for d in details}:
            certs.append(parsed[0])
            details.append(_cert_dict(parsed[1]))
    summary["DeveloperCertificates"] = details
    if bad:
        summary["developer_certificate_errors"] = bad
    ent = obj.get("Entitlements")
    task_allow = isinstance(ent, dict) and cast("dict[str, Any]", ent).get("get-task-allow") is True
    if obj.get("ProvisionsAllDevices") is True:
        summary["provision_type"] = "enterprise"
    elif isinstance(devices, list) and not task_allow:
        summary["provision_type"] = "adhoc"
    elif isinstance(devices, list):
        summary["provision_type"] = "development"
    else:
        summary["provision_type"] = "appstore_or_unknown"
    return summary, certs


def _mobileconfig_summary(obj: dict[str, Any]) -> dict[str, Any]:
    summary: dict[str, Any] = {k: obj[k] for k in _TOP_FIELDS if k in obj}
    payloads: list[dict[str, Any]] = []
    enc_top = obj.get("EncryptedPayloadContent")
    has_encrypted = isinstance(enc_top, (bytes, bytearray)) and len(enc_top) > 0
    if has_encrypted:
        summary["encrypted_payload_size"] = len(cast("bytes | bytearray", enc_top))
    top_content = obj.get("PayloadContent")
    if isinstance(top_content, dict) and obj.get("PayloadType") == "Profile Service":
        ota_raw = cast("dict[Any, Any]", top_content)
        ota_entry: dict[str, Any] = {"PayloadType": "Profile Service"}
        for k in ("URL", "Challenge", "DeviceAttributes"):
            if k in ota_raw:
                ota_entry[k] = ota_raw[k]
        payloads.append(ota_entry)
        queue: list[tuple[object, int, str]] = []
    else:
        queue = [(top_content, 1, "")]
    truncated = False
    for content, depth, parent in queue:  # queue grows while iterating (bounded BFS)
        for item in cast("list[Any]", content) if isinstance(content, list) else []:
            if len(payloads) >= MAX_PAYLOADS:
                truncated = True
                break
            if not isinstance(item, dict):
                continue
            entry = cast("dict[str, Any]", item)
            enc_inner = entry.get("EncryptedPayloadContent")
            if isinstance(enc_inner, (bytes, bytearray)) and len(enc_inner) > 0:
                has_encrypted = True
            payload: dict[str, Any] = {k: entry[k] for k in _PAYLOAD_FIELDS if k in entry}
            if parent:
                payload["parent"] = parent
            inner = entry.get("PayloadContent")
            if isinstance(inner, bytes):
                payload["PayloadContent"] = {"size": len(inner),
                                             "sha256": hashlib.sha256(inner).hexdigest()}
                if entry.get("PayloadType") in ("com.apple.security.root",
                                                "com.apple.security.pkcs1"):
                    parsed = cms_pkcs7.parse_x509_der(inner, scheme="mobileconfig-payload-cert")
                    if parsed is not None:
                        payload["embedded_cert"] = _cert_dict(parsed[1])
            elif isinstance(inner, dict) and str(entry.get("PayloadType") or "").strip().lower() == "profile service":
                inner_d = cast("dict[Any, Any]", inner)
                for k in ("URL", "DeviceAttributes"):
                    if k in inner_d and k not in payload:
                        payload[k] = inner_d[k]
            elif isinstance(inner, list):
                if depth < MAX_PAYLOAD_DEPTH:
                    queue.append((inner, depth + 1, str(entry.get("PayloadIdentifier", ""))))
                else:
                    truncated = True
            elif isinstance(inner, dict):
                payload["PayloadContent"] = inner
            payloads.append(payload)
    summary.update(payloads=payloads, payload_count=len(payloads), payloads_truncated=truncated,
                   has_encrypted_payload_content=has_encrypted,
                   payload_types=sorted({str(p.get("PayloadType", "")) for p in payloads} - {""}))
    return summary


def _parse_profile(
    raw: bytes, scheme: str
) -> tuple[dict[str, Any], list[CertInfo], list[CertInfo], dict[str, Any] | None]:
    """``(summary, cms_signer_certs, developer_certs, plist)`` for a profile body."""
    payload, cms_info, cms_certs = _unwrap_cms(raw, scheme)
    obj, reason = macho_static.load_plist_safely(payload, max_bytes=MAX_PROFILE_BYTES)
    summary: dict[str, Any] = {"cms": cms_info, "signed": cms_info["signed"]}
    if not isinstance(obj, dict):
        summary["error"] = reason or "plist_not_dict"
        return summary, cms_certs, [], None
    plist = cast("dict[str, Any]", obj)
    dev_certs: list[CertInfo] = []
    if "PayloadContent" in plist or "EncryptedPayloadContent" in plist or "PayloadType" in plist:
        summary["mobileconfig"] = _mobileconfig_summary(plist)
    if any(k in plist for k in ("TeamIdentifier", "AppIDName", "Entitlements")):
        summary["mobileprovision"], dev_certs = _provision_summary(plist)
    return summary, cms_certs, dev_certs, plist


def _is_viable_app_info(raw: bytes | None) -> bool:
    if raw is None:
        return False
    obj, reason = macho_static.load_plist_safely(raw, max_bytes=MAX_PLIST_BYTES)
    if reason is not None or not isinstance(obj, dict):
        return False
    info = cast("dict[str, Any]", obj)
    return bool(info.get("CFBundleIdentifier") or info.get("CFBundleExecutable"))


def _find_app_root(
    names: list[str],
    *,
    directory: bool,
    read_info: Callable[[str], bytes | None] | None = None,
) -> str | None:
    name_set = set(names)
    pattern = _DIR_APP_RE if directory else _IPA_APP_RE
    roots = sorted({m.group(0) for n in names if (m := pattern.match(n)) is not None})
    if len(roots) > 1:
        raise ApkParseError("ios_bundle_ambiguous_app_roots")
    if directory and "Info.plist" in name_set:
        top_viable = True if read_info is None else _is_viable_app_info(read_info("Info.plist"))
        nested_viable = [
            r for r in roots
            if (r + "embedded.mobileprovision" in name_set)
            or (
                r + "Info.plist" in name_set
                and (read_info is None or _is_viable_app_info(read_info(r + "Info.plist")))
            )
        ]
        if top_viable and nested_viable:
            raise ApkParseError("ios_bundle_ambiguous_app_roots")
        if top_viable:
            return ""
        if nested_viable:
            return nested_viable[0]
        if roots:
            raise ApkParseError("ios_bundle_ambiguous_app_roots")
        return ""
    with_info = [r for r in roots if r + "Info.plist" in name_set]
    return (with_info or roots or [None])[0]


class _TrimmedEocdStream:
    """Non-copying read-only view trimming a ZIP stream right after a validated EOCD record.

    Zeroes the 2-byte ``comment_len`` at ``eocd_offset + 20..22`` so ``zipfile.ZipFile`` on
    Python 3.11–3.14 always parses the exact central directory chosen by ``sample_intake``,
    even when the trailing archive comment embeds a fake ``PK\\x05\\x06`` signature.
    """

    def __init__(self, fh: Any, eocd_offset: int) -> None:
        self._fh = fh
        self._comment_len_off = eocd_offset + 20
        self._end = eocd_offset + 22
        self._pos = 0
        self._fh.seek(0)

    def seekable(self) -> bool:
        return True

    def readable(self) -> bool:
        return True

    def writable(self) -> bool:
        return False

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        if whence == os.SEEK_SET:
            target = offset
        elif whence == os.SEEK_CUR:
            target = self._pos + offset
        elif whence == os.SEEK_END:
            target = self._end + offset
        else:
            raise ValueError("invalid_whence")
        if target < 0:
            raise ValueError("negative_seek")
        self._pos = target
        return self._pos

    def read(self, size: int | None = -1) -> bytes:
        if self._pos >= self._end:
            return b""
        rem = self._end - self._pos
        want = rem if size is None or size < 0 else min(size, rem)
        if want <= 0:
            return b""
        self._fh.seek(self._pos)
        data = bytes(self._fh.read(want))
        start = self._pos
        self._pos += len(data)
        if start < self._end and start + len(data) > self._comment_len_off:
            buf = bytearray(data)
            for idx in range(max(start, self._comment_len_off), min(start + len(data), self._end)):
                buf[idx - start] = 0
            return bytes(buf)
        return data


def _looks_like_xml_plist(data: bytes) -> bool:
    head = data.lstrip(b"\xef\xbb\xbf \t\r\n")[:128]
    return head.startswith((b"<?xml", b"<!DOCTYPE plist", b"<plist"))


def _text_payload(path: str, data: bytes, out: _Out) -> bytes | None:
    low = path.lower()
    if data[:8] in _HBC_MAGICS:
        return None
    if low.endswith(_PLIST_SUFFIXES) and (
        not low.endswith(".strings") or data.startswith(b"bplist00") or _looks_like_xml_plist(data)
    ):
        if not out.can_track_plist(path):
            out.read_failures[path] = "decompression_budget"
            if "plist_count_cap_reached" not in out.summary["warnings"]:
                out.summary["warnings"].append("plist_count_cap_reached")
            return None
        obj, reason = macho_static.load_plist_safely(data, max_bytes=MAX_PLIST_BYTES)
        if reason is not None:
            out.read_failures[path] = "read_failure"
            out.mark_failed_plist(path)
            out.summary["warnings"].append(f"plist_decode_failed:{path}")
        else:
            truncated = out.add_plist_strings(
                obj, path, hashlib.sha256(data).hexdigest(),
                kind="bplist_decoded" if data.startswith(b"bplist00") else "xml_plist_decoded",
                is_profile_payload=low.endswith(".mobileconfig"),
            )
            out.mark_parsed_plist(path, truncated=truncated)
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
        try:
            sample = data[width : width + sample_len].decode(enc, errors="strict")
        except UnicodeDecodeError as exc:
            logger.debug("iOS text resource invalid %s BOM payload (%s): %s", enc, type(exc).__name__, path)
            return None
        return None if "\x00" in sample else data
    return None if b"\x00" in data[:8192] else data


def _extensionless_text_member(member: str, root: str, executable: str | None) -> bool:
    """``.app`` 内可按内容准入的无扩展名成员：排除主程序、框架/扩展内部与签名目录。"""
    inner = member[len(root):] if member.startswith(root) else ""
    return (
        bool(inner) and member != executable and is_extensionless(inner)
        and not any(seg in inner for seg in (".framework/", ".appex/", "_CodeSignature/", "SC_Info/"))
    )


def _analyze_app(bundle: _Bundle, out: _Out, *, directory: bool) -> None:
    names = sorted(bundle.sizes)
    summary = out.summary
    root_pat = _DIR_APP_RE if directory else _IPA_APP_RE
    top_apps = sorted({m.group(0) for n in names if (m := root_pat.match(n)) is not None})
    if len(top_apps) > 1:
        raise ApkParseError("ios_bundle_ambiguous_app_roots")
    info_reader = (lambda p: bundle.read(p, MAX_PLIST_BYTES)) if directory else None
    root = _find_app_root(names, directory=directory, read_info=info_reader)
    if root is None:
        raise ApkParseError("ios_ipa_missing_app_bundle" if not directory else "ios_bundle_missing_app_root")
    app_names = [n for n in names if n.startswith(root)]
    outside_names = [n for n in names if not n.startswith(root)]
    if outside_names:
        for om in outside_names:
            bundle.notes.setdefault(om, "outside_app_root")
        summary["unbound_members"] = outside_names[:MAX_LISTED]
        summary["unbound_member_count"] = len(outside_names)
        summary["warnings"].append("unbound_members_outside_app_root")
    summary["app_bundles"] = top_apps[:32]
    summary["app_root"] = root
    info: dict[str, Any] = {}
    handled_info: str | None = None
    info_path = root + "Info.plist"
    if bundle.ambiguous(info_path) or bundle.ambiguous(root + "embedded.mobileprovision"):
        raise ApkParseError("ios_bundle_ambiguous_metadata_member")
    raw = bundle.read(info_path, MAX_PLIST_BYTES)
    if raw is not None:
        handled_info = info_path
        if not out.add_file(info_path, raw):
            out.read_failures[info_path] = "decompression_budget"
    obj, reason = (macho_static.load_plist_safely(raw, max_bytes=MAX_PLIST_BYTES)
                   if raw is not None else (None, "missing"))
    if isinstance(obj, dict) and raw is not None:
        info = cast("dict[str, Any]", obj)
        raw_sha = hashlib.sha256(raw).hexdigest()
        info_trunc = out.add_plist_strings(
            info, info_path, raw_sha,
            kind="bplist_decoded" if raw.startswith(b"bplist00") else "xml_plist_decoded",
        )
        out.mark_parsed_plist(info_path, truncated=info_trunc)
    elif raw is not None:
        out.read_failures[info_path] = "read_failure"
        out.mark_failed_plist(info_path)
        summary["warnings"].append(f"info_plist_{reason or 'unserialisable'}")
    else:
        if info_path in bundle.sizes or info_path in bundle.notes:
            summary["warnings"].append("info_plist_unreadable")
        else:
            summary["warnings"].append("info_plist_missing")
    for key, field_name in (("CFBundleIdentifier", "bundle_id"), ("CFBundleShortVersionString",
                            "version_name"), ("CFBundleVersion", "version_code"),
                            ("MinimumOSVersion", "min_os_version"),
                            ("CFBundleExecutable", "executable")):
        if isinstance(info.get(key), str):
            summary[field_name] = info[key]
    name = info.get("CFBundleDisplayName") or info.get("CFBundleName")
    summary["app_name"] = name if isinstance(name, str) else ""
    out.package_name = summary.get("bundle_id", "")
    summary["info_plist"] = info
    summary["privacy_usage_descriptions"] = {
        k: v for k, v in info.items() if k.startswith("NS") and k.endswith("UsageDescription")
    }
    prov_path = root + "embedded.mobileprovision"
    if prov_path in bundle.sizes or prov_path in bundle.notes:
        raw = bundle.read(prov_path, MAX_PROFILE_BYTES)
        if raw is not None:
            prov_summary, _signer, _dev_certs, _obj = _parse_profile(raw, "mobileprovision-cms")
            summary["mobileprovision"] = prov_summary.get("mobileprovision", prov_summary)
            summary["mobileprovision_cms"] = prov_summary["cms"]
            # Keep permitted DeveloperCertificates & Apple's profile-signing chain separate from
            # the executable signer (out.certs) so sign_sha256 always reflects the Mach-O signer.
        else:
            prov_reason = bundle.notes.get(prov_path, "read_failed")
            summary["warnings"].append(f"mobileprovision_unreadable:{prov_reason}")
            summary["mobileprovision"] = {"error": f"unreadable:{prov_reason}"}
    executable = summary.get("executable", "")
    exec_path = root + executable
    if executable:
        if "/" in executable or exec_path not in bundle.sizes:
            summary["warnings"].append("main_executable_missing")
        elif bundle.ambiguous(exec_path):
            raise ApkParseError("ios_bundle_ambiguous_executable")
        else:
            data = bundle.read(exec_path, MAX_MACHO_BYTES)
            if data is None:
                summary["warnings"].append("main_executable_unreadable")
            else:
                res = macho_static.parse_macho(data)
                out.add_macho(res, exec_path)
                summary["main_executable"] = exec_path
                summary["main_executable_sha256"] = hashlib.sha256(data).hexdigest()
                summary["main_executable_size"] = len(data)
                if not out.package_name and res.code_directory:
                    out.package_name = str(res.code_directory.get("identifier", ""))
    else:
        summary["warnings"].append("main_executable_undeclared")
    frameworks: list[str] = []
    plugins: list[str] = []
    for member in app_names:
        rest = member[len(root):]
        parts = rest.split("/")
        if len(parts) >= 2 and parts[0] == "Frameworks" and len(frameworks) < MAX_LISTED:
            fw = parts[1]
            binary = f"{root}Frameworks/{fw}/{fw[:-len('.framework')]}"
            lib = binary if fw.endswith(".framework") and binary in bundle.sizes else (
                member if fw.endswith(".dylib") else "")
            if lib and lib not in frameworks:
                frameworks.append(lib)
                out.add_lib(lib)
        elif (
            len(parts) >= 2
            and (
                (parts[0] in {"PlugIns", "Extensions", "XPCServices"} and parts[1].endswith((".appex", ".xpc")))
                or (parts[0] in {"AppClips", "Watch"} and parts[1].endswith(".app"))
            )
        ):
            tag = f"{parts[0]}/{parts[1]}" if parts[0] in {"AppClips", "Watch", "XPCServices"} else parts[1]
            if tag not in plugins and len(plugins) < MAX_LISTED:
                plugins.append(tag)
        elif member.lower().endswith(".dylib") and member != summary.get("main_executable"):
            if member not in frameworks and len(frameworks) < MAX_LISTED:
                frameworks.append(member)
                out.add_lib(member)
    summary["frameworks"], summary["plugins"] = frameworks, plugins
    for key, rel in (("flutter_app_member", "Frameworks/App.framework/App"),
                     ("flutter_engine_member", "Frameworks/Flutter.framework/Flutter")):
        if root + rel in bundle.sizes:
            summary[key] = root + rel
    hermes: list[str] = []
    for member in app_names:
        low = member.lower()
        if low.endswith(".hbc") or (low.endswith((".jsbundle", ".bundle"))
                                    and (bundle.head(member, 8) or b"")[:8] in _HBC_MAGICS):
            if len(hermes) < MAX_LISTED:
                hermes.append(member)
    summary["hermes_members"] = hermes
    configs: list[dict[str, Any]] = []
    omitted_configs = 0
    for member in sorted(app_names, key=lambda n: (not n.lower().endswith(".mobileconfig"), _UNIAPP_RE.search(n) is None, n)):
        low = member.lower()
        if member in out.files or member in hermes or member == handled_info:
            continue
        if bundle.ambiguous(member):
            bundle.notes.setdefault(member, "ambiguous_member")
            summary["warnings"].append(f"ambiguous_member:{member}")
            continue
        if low.endswith(".mobileconfig"):
            if len(configs) >= MAX_MOBILECONFIGS:
                omitted_configs += 1
                continue
            raw = bundle.read(member, MAX_PROFILE_BYTES)
            if raw is not None:
                cfg, _signer, _dev, obj = _parse_profile(raw, "mobileconfig-cms")
                configs.append({"member": member, **cfg})
                if obj is not None:
                    mc_trunc = out.add_plist_strings(
                        obj, member, hashlib.sha256(raw).hexdigest(),
                        kind="cms_plist_decoded" if cfg.get("signed") else ("bplist_decoded" if raw.startswith(b"bplist00") else "xml_plist_decoded"),
                        is_profile_payload=True,
                    )
                    mc_dict = cfg.get("mobileconfig")
                    if isinstance(mc_dict, dict):
                        mc_d = cast("dict[str, Any]", mc_dict)
                        if mc_d.get("has_encrypted_payload_content"):
                            mc_trunc = True
                            summary["warnings"].append(f"mobileconfig_encrypted_payload:{member}")
                        if mc_d.get("payloads_truncated"):
                            mc_trunc = True
                            summary["warnings"].append(f"mobileconfig_payloads_truncated:{member}")
                    if out.can_track_plist(member):
                        out.mark_parsed_plist(member, truncated=mc_trunc)
                elif cfg.get("error"):
                    out.read_failures[member] = "read_failure"
                    if out.can_track_plist(member):
                        out.mark_failed_plist(member)
                if len(raw) <= MAX_PROFILE_BYTES and not out.add_file(member, raw):
                    out.read_failures[member] = "decompression_budget"
            continue
        size = bundle.sizes.get(member, 0)
        size_cap = (
            MAX_JSBUNDLE_TEXT_FILE
            if low.endswith(".jsbundle")
            else (MAX_PLIST_BYTES if low.endswith((".plist", ".entitlements")) else MAX_SINGLE_TEXT_FILE)
        )
        extless = not low.endswith(_TEXT_ELIGIBLE)
        if (extless and not _extensionless_text_member(member, root, root + str(summary.get("executable") or ""))) or size > size_cap:
            continue
        if extless and not directory:
            head = bundle.head(member, 4096)
            if head is None or not looks_like_text(head):
                continue
        if out.files_bytes >= MAX_FILES_SNAPSHOT_BYTES:
            out.summary["files_omitted_budget"] = out.summary.get("files_omitted_budget", 0) + 1
            out.read_failures[member] = "decompression_budget"
            continue
        raw = bundle.read(member, size_cap)
        payload = _text_payload(member, raw, out) if raw is not None else None
        if payload is not None and not out.add_file(member, payload):
            out.read_failures[member] = "decompression_budget"
    summary["parsed_plist_members"] = sorted(out.parsed_plists)
    if out.truncated_plists:
        summary["truncated_plist_members"] = sorted(out.truncated_plists)
    if out.failed_plists:
        summary["failed_plist_members"] = sorted(out.failed_plists)
    summary["mobileconfigs"] = configs
    if omitted_configs:
        summary["mobileconfigs_omitted_count"] = omitted_configs
        summary["warnings"].append("mobileconfig_cap_reached")
    summary["member_notes"] = dict(sorted(bundle.notes.items())[:MAX_LISTED])
    summary["member_note_count"] = len(bundle.notes)


def _context(out: _Out, config: AnalysisConfig, *, apk_path: str, sha256: str,
             file_list: list[str], declared: dict[str, int], fallback_name: str,
             main_report: dict[str, Any] | None = None, valid: bool = True) -> SnapshotContext:
    files = dict(out.files)
    files[IOS_BUNDLE_META_KEY] = _encode_bundle(out.summary)
    return SnapshotContext(
        package_name=out.package_name or fallback_name, manifest_xml="", platform="ios",
        config=config, apk_path=apk_path, extra_dex_paths=[], jadx_cache_root=None,
        jadx_baseline_index=None, permissions=[], components=ComponentSet(), dex_strings=(),
        records=tuple(out.records), file_list=file_list, native_libs=out.native_libs,
        certificates=out.certs, files=files, dex_available=bool(out.records),
        apk_validation_ok=valid, main_dex_report=main_report, sample_sha256=sha256,
        read_failures=out.read_failures or None, declared_sizes=declared,
    )


def _load_ipa(path: Path, config: AnalysisConfig) -> SnapshotContext:
    fd, fst = _open_regular(path)
    fh = None
    try:
        if fst.st_size > MAX_IPA_BYTES:
            raise ApkParseError("ios_ipa_too_large")
        _empty, sha256, total = _read_fd(fd, MAX_IPA_BYTES, keep=False)
        if total != fst.st_size:
            raise ApkParseError("ios_input_changed")
        try:
            preflight = _zip_entries_with_eocd(fd, fst.st_size)
        except ValueError as exc:
            raise ApkParseError(str(exc)) from exc
        if preflight is None:
            raise ApkParseError("ios_ipa_invalid_directory")
        preflight_entries, eocd_offset = preflight
        if len(preflight_entries) > MAX_ZIP_MEMBERS:
            raise ApkParseError("ios_ipa_too_many_members")
        os.lseek(fd, 0, os.SEEK_SET)
        fh = os.fdopen(fd, "rb")
        zip_stream: Any = _TrimmedEocdStream(fh, eocd_offset) if eocd_offset + 22 < fst.st_size else fh
        out = _Out("ios_ipa")
        try:
            with zipfile.ZipFile(zip_stream) as zf:
                if len(zf.infolist()) != len(preflight_entries):
                    raise ApkParseError("ios_ipa_directory_mismatch")
                bundle = _ZipBundle(zf)
                _analyze_app(bundle, out, directory=False)
        except ApkParseError:
            raise
        except _ZIP_ERRORS as exc:
            raise ApkParseError(f"IPA 无法解析（{type(exc).__name__}）") from exc
        after = os.fstat(fh.fileno())
        if (after.st_size, after.st_mtime_ns) != (fst.st_size, fst.st_mtime_ns):
            raise ApkParseError("ios_input_changed")
        app_root = str(out.summary.get("app_root") or "")
        scoped_files = [n for n in sorted(bundle.sizes) if n.startswith(app_root)]
        scoped_declared = {n: bundle.sizes[n] for n in scoped_files}
        return _context(out, config, apk_path=str(path), sha256=sha256,
                        file_list=scoped_files, declared=scoped_declared,
                        fallback_name=path.stem)
    finally:
        if fh is not None:
            fh.close()
        else:
            os.close(fd)


def _walk_dir(root: Path, bundle: _DirBundle) -> list[tuple[str, Path, os.stat_result]]:
    entries: list[tuple[str, Path, os.stat_result]] = []
    seen = 0
    if _SUPPORTS_DIR_FD:
        try:
            root_fd = os.open(root, _DIR_OPEN_FLAGS)
        except OSError as exc:
            logger.debug("iOS root dir open failed (%s)", type(exc).__name__)
            bundle.notes["."] = "list_failed"
            return entries
        fd_stack: list[tuple[int, Path, str, int]] = [(root_fd, root, "", 0)]
        try:
            while fd_stack and seen <= MAX_DIR_ENTRIES:
                cur_fd, cur_path, prefix, depth = fd_stack.pop()
                try:
                    with os.scandir(cur_fd) as it:
                        names: list[str] = []
                        for item in it:
                            names.append(item.name)
                            if seen + len(names) > MAX_DIR_ENTRIES:
                                break
                except OSError as exc:
                    logger.debug("iOS directory listing failed (%s)", type(exc).__name__)
                    bundle.notes[prefix or "."] = "list_failed"
                    os.close(cur_fd)
                    continue
                for name in sorted(names):
                    seen += 1
                    rel = prefix + name
                    if seen > MAX_DIR_ENTRIES:
                        bundle.notes["."] = "directory_entry_cap_reached"
                        break
                    if (rel + "/").lower().startswith(INTERNAL_PREFIX):
                        bundle.notes[rel] = "internal_prefix"
                        continue
                    try:
                        st = os.stat(name, dir_fd=cur_fd, follow_symlinks=False)
                    except OSError as exc:
                        logger.debug("iOS directory entry vanished (%s)", type(exc).__name__)
                        bundle.notes[rel] = "stat_failed"
                        continue
                    if is_symlink_or_reparse_stat(st):
                        bundle.notes[rel] = "symlink_or_reparse_point"
                    elif stat.S_ISDIR(st.st_mode):
                        if depth + 1 > MAX_DIR_DEPTH:
                            bundle.notes[rel] = "directory_depth_cap"
                        else:
                            try:
                                sub_fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
                                sub_st = os.fstat(sub_fd)
                                if not stat.S_ISDIR(sub_st.st_mode) or not _same_file(sub_st, st):
                                    os.close(sub_fd)
                                    bundle.notes[rel] = "file_identity_changed"
                                else:
                                    fd_stack.append((sub_fd, cur_path / name, rel + "/", depth + 1))
                            except OSError as exc:
                                logger.debug("iOS subdir open failed (%s)", type(exc).__name__)
                                bundle.notes[rel] = "list_failed"
                    elif stat.S_ISREG(st.st_mode):
                        entries.append((rel, cur_path / name, st))
                    else:
                        bundle.notes[rel] = "not_regular_file"
                os.close(cur_fd)
        finally:
            for leftover_fd, _p, _pr, _d in fd_stack:
                os.close(leftover_fd)
        return entries
    stack: list[tuple[Path, str, int]] = [(root, "", 0)]
    while stack and seen <= MAX_DIR_ENTRIES:
        cur, prefix, depth = stack.pop()
        if has_unsafe_link_in_chain(cur):
            bundle.notes[prefix or "."] = "symlink_or_reparse_point"
            continue
        try:
            with os.scandir(cur) as it:
                items: list[os.DirEntry[str]] = []
                for item in it:
                    items.append(item)
                    if seen + len(items) > MAX_DIR_ENTRIES:
                        break
        except OSError as exc:
            logger.debug("iOS directory listing failed (%s)", type(exc).__name__)
            bundle.notes[prefix or "."] = "list_failed"
            continue
        for item in sorted(items, key=lambda en: en.name):
            seen += 1
            rel = prefix + item.name
            if seen > MAX_DIR_ENTRIES:
                bundle.notes["."] = "directory_entry_cap_reached"
                break
            if (rel + "/").lower().startswith(INTERNAL_PREFIX):
                bundle.notes[rel] = "internal_prefix"
                continue
            try:
                st = item.stat(follow_symlinks=False)
            except OSError as exc:
                logger.debug("iOS directory entry vanished (%s)", type(exc).__name__)
                bundle.notes[rel] = "stat_failed"
                continue
            if is_symlink_or_reparse_stat(st):
                bundle.notes[rel] = "symlink_or_reparse_point"
            elif stat.S_ISDIR(st.st_mode):
                if depth + 1 > MAX_DIR_DEPTH:
                    bundle.notes[rel] = "directory_depth_cap"
                else:
                    stack.append((Path(item.path), rel + "/", depth + 1))
            elif stat.S_ISREG(st.st_mode):
                entries.append((rel, Path(item.path), st))
            else:
                bundle.notes[rel] = "not_regular_file"
    return entries


def _read_entry(path: Path, expected: os.stat_result, cap: int) -> tuple[bytes | None, str]:
    if has_unsafe_link_in_chain(path):
        return None, "symlink_or_reparse_point"
    try:
        lst = os.lstat(path)
    except OSError as exc:
        logger.debug("iOS directory member stat failed (%s)", type(exc).__name__)
        return None, "open_failed"
    if is_symlink_or_reparse_stat(lst) or not stat.S_ISREG(lst.st_mode) or not _same_file(lst, expected):
        return None, "file_identity_changed"
    try:
        fd = os.open(path, _OPEN_FLAGS)
    except OSError as exc:
        logger.debug("iOS directory member open failed (%s)", type(exc).__name__)
        return None, "open_failed"
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or is_symlink_or_reparse_stat(fst) or not _same_file(
                fst, expected):
            return None, "file_identity_changed"
        if fst.st_size > cap:
            return None, "member_too_large"
        data, _sha, total = _read_fd(fd, cap)
        return (data, "") if total <= cap else (None, "member_too_large")
    finally:
        os.close(fd)


def _load_dir(path: Path, config: AnalysisConfig) -> SnapshotContext:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ApkParseError(f"iOS 目录不可读（{type(exc).__name__}）") from exc
    if is_symlink_or_reparse_stat(st) or has_unsafe_link_in_chain(path):
        raise ApkParseError("symlink_or_reparse_point_rejected")
    if not stat.S_ISDIR(st.st_mode):
        raise ApkParseError("not_a_directory")
    bundle = _DirBundle()
    entries = _walk_dir(path, bundle)
    rels = [rel for rel, _p, _s in entries]
    entry_map = {rel: (member_path, st_e) for rel, member_path, st_e in entries}

    def _read_dir_info(rel: str) -> bytes | None:
        hit = entry_map.get(rel)
        if hit is None:
            return None
        return _read_entry(hit[0], hit[1], MAX_PLIST_BYTES)[0]

    root = _find_app_root(rels, directory=True, read_info=_read_dir_info)
    if root is None:
        raise ApkParseError("ios_bundle_missing_app_root")
    info_rel = root + "Info.plist"
    prov_rel = root + "embedded.mobileprovision"

    def _entry_priority(item: tuple[str, Path, os.stat_result]) -> tuple[int, str]:
        rel, _p, st_e = item
        low = rel.lower()
        if rel == info_rel:
            return (0, rel)
        if root is not None and rel.startswith(root):
            inner = rel[len(root):]
            if "/" not in inner and "." not in inner:
                return (1, rel)
        if rel == prov_rel:
            return (1, rel)
        if low.endswith(".mobileconfig"):
            return (2, rel)
        if _UNIAPP_RE.search(rel) is not None:
            return (3, rel)
        if st_e.st_size <= MAX_SINGLE_TEXT_FILE and low.endswith(_TEXT_ELIGIBLE):
            return (4, rel)
        return (5, rel)

    entries.sort(key=_entry_priority)
    state: dict[str, Any] = {"exec": None, "used": 0, "kept_bytes": 0, "configs": 0}
    max_kept = MAX_FILES_SNAPSHOT_BYTES + MAX_MACHO_BYTES
    hashed: list[str] = []
    excluded: list[str] = []

    def wanted(rel: str, data: bytes) -> bool:
        size = len(data)
        low = rel.lower()
        if rel == state["exec"]:
            return size <= MAX_MACHO_BYTES
        if rel == info_rel:
            return size <= MAX_PLIST_BYTES
        if rel == prov_rel:
            return size <= MAX_PROFILE_BYTES
        if low.endswith(".mobileconfig") and state["configs"] < MAX_MOBILECONFIGS and size <= MAX_PROFILE_BYTES:
            state["configs"] += 1
            return True
        if low.endswith(".jsbundle"):
            return size <= MAX_JSBUNDLE_TEXT_FILE and bundle.heads.get(rel, b"")[:8] not in _HBC_MAGICS
        if low.endswith((".plist", ".entitlements")):
            return size <= MAX_PLIST_BYTES
        if size > MAX_SINGLE_TEXT_FILE:
            return False
        if low.endswith(_TEXT_ELIGIBLE):
            return True
        return root is not None and _extensionless_text_member(rel, root, state["exec"]) and looks_like_text(data)

    def captured() -> Iterator[tuple[str, bytes]]:
        for rel, member, st_entry in entries:
            if root and not rel.startswith(root):
                bundle.notes[rel] = "outside_app_root"
                excluded.append(rel)
                continue
            rem = MAX_TOTAL_DECOMPRESSED - state["used"]
            if rem <= 0:
                bundle.notes[rel] = "total_budget"
                excluded.append(rel)
                continue
            cap = min(MAX_MACHO_BYTES, rem)
            data, reason = _read_entry(member, st_entry, cap)
            if data is None:
                over_total = reason == "member_too_large" and st_entry.st_size <= MAX_MACHO_BYTES
                bundle.notes[rel] = "total_budget" if over_total else reason
                excluded.append(rel)
                continue
            state["used"] += len(data)
            bundle.record_member(rel, len(data))
            if rel == info_rel:
                obj, _reason = macho_static.load_plist_safely(data, max_bytes=MAX_PLIST_BYTES)
                exe = cast("dict[str, Any]", obj).get("CFBundleExecutable") if isinstance(
                    obj, dict) else None
                if isinstance(exe, str) and exe and "/" not in exe:
                    state["exec"] = f"{root}{exe}"
            if rel.lower().endswith((".jsbundle", ".bundle", ".hbc")):
                bundle.heads[rel] = data[:8]
            if wanted(rel, data) and state["kept_bytes"] + len(data) <= max_kept:
                bundle.kept[rel] = data
                state["kept_bytes"] += len(data)
            hashed.append(rel)
            yield rel, data

    try:
        digest = compute_directory_bundle_digest(captured())
    except ValueError as exc:
        raise ApkParseError(f"iOS 目录快照无效（{exc}）") from exc
    out = _Out("ios_dir")
    _analyze_app(bundle, out, directory=True)
    walk_gap_reasons = {
        "list_failed", "directory_entry_cap_reached", "directory_depth_cap",
        "stat_failed", "symlink_or_reparse_point", "file_identity_changed",
        "not_regular_file",
    }
    walk_skip_member_reasons = {"symlink_or_reparse_point", "file_identity_changed", "not_regular_file"}

    def _is_in_root_note(rel: str) -> bool:
        if not root or rel in {".", ""}:
            return True
        return rel.startswith(root) or rel.rstrip("/") == root.rstrip("/")

    for note_rel, note_reason in bundle.notes.items():
        if note_rel not in {".", ""} and note_reason in walk_skip_member_reasons and _is_in_root_note(note_rel):
            excluded.append(note_rel)
    excluded_sorted = sorted(set(excluded))
    in_root_excluded = [rel for rel in excluded_sorted if bundle.notes.get(rel) != "outside_app_root"]

    def _is_native_excluded(rel: str) -> bool:
        exec_rel = state.get("exec")
        if isinstance(exec_rel, str) and rel == exec_rel:
            return True
        rest = rel[len(root):] if (root and rel.startswith(root)) else rel
        parts = [p for p in rest.split("/") if p]
        if parts and parts[0] in {"Frameworks", "PlugIns", "Extensions", "XPCServices", "AppClips", "Watch"}:
            return True
        return rest.lower().endswith(".dylib")

    in_root_excluded_native = [rel for rel in in_root_excluded if _is_native_excluded(rel)]
    out.summary["digest_excluded"] = excluded_sorted[:MAX_LISTED]
    out.summary["digest_excluded_count"] = len(excluded_sorted)
    out.summary["in_root_excluded_count"] = len(in_root_excluded)
    out.summary["in_root_excluded_native_count"] = len(in_root_excluded_native)
    if in_root_excluded:
        out.summary["warnings"].append("directory_members_excluded")
    if in_root_excluded_native:
        out.summary["warnings"].append("directory_native_members_excluded")
    if any(bundle.notes.get(rel) == "outside_app_root" for rel in excluded_sorted):
        if "unbound_members_outside_app_root" not in out.summary["warnings"]:
            out.summary["warnings"].append("unbound_members_outside_app_root")
    enum_gaps = sorted(
        k for k, v in bundle.notes.items()
        if v in walk_gap_reasons and _is_in_root_note(k)
    )
    if enum_gaps:
        out.summary["directory_enumeration_gaps"] = enum_gaps[:MAX_LISTED]
        out.summary["warnings"].append("directory_enumeration_incomplete")
    report = {"directory_bundle": {"input_kind": "directory", "platform": "ios",
                                   "member_count": len(hashed)}}
    return _context(out, config, apk_path="", sha256=digest, file_list=sorted(bundle.sizes),
                    declared=dict(bundle.sizes), fallback_name=path.name.removesuffix(".app"),
                    main_report=report)


def _read_single(path: Path, limit: int) -> tuple[bytes, str]:
    fd, fst = _open_regular(path)
    try:
        if fst.st_size > limit:
            raise ApkParseError("ios_input_too_large")
        data, sha256, total = _read_fd(fd, limit)
    finally:
        os.close(fd)
    if total > limit or total != fst.st_size:
        raise ApkParseError("ios_input_changed")
    return data, sha256


def _load_macho(path: Path, config: AnalysisConfig) -> SnapshotContext:
    data, sha256 = _read_single(path, MAX_MACHO_BYTES)
    out = _Out("ios_macho")
    res = macho_static.parse_macho(data)
    out.add_macho(res, path.name)
    if res.code_directory:
        out.package_name = str(res.code_directory.get("identifier", ""))
    return _context(out, config, apk_path=str(path), sha256=sha256, file_list=[], declared={},
                    fallback_name=path.stem, valid=True)


def _load_profile(path: Path, config: AnalysisConfig) -> SnapshotContext:
    raw, sha256 = _read_single(path, MAX_PROFILE_BYTES)
    out = _Out("ios_profile")
    out.summary["source_member"] = path.name
    scheme = "mobileprovision-cms" if path.suffix.lower() == ".mobileprovision" else "mobileconfig-cms"
    profile, signer_certs, _dev_certs, plist = _parse_profile(raw, scheme)
    if plist is None:
        cms_errs = profile.get("cms", {}).get("cms_errors") if isinstance(profile.get("cms"), dict) else None
        detail = f"{profile.get('error')}, cms={cms_errs}" if cms_errs else str(profile.get("error"))
        raise ApkParseError(f"ios_profile 无法解析（{detail}）")
    out.summary.update(profile)
    is_prov_only = "mobileprovision" in profile and "mobileconfig" not in profile
    if not is_prov_only:
        out.add_certs(signer_certs)
    else:
        out.summary["mobileprovision_cms"] = profile.get("cms", {"signed": False})
    for key in ("PayloadIdentifier", "AppIDName"):
        if isinstance(plist.get(key), str) and plist[key]:
            out.package_name = plist[key]
            break
    prof_trunc = out.add_plist_strings(
        plist, path.name, sha256,
        kind="cms_plist_decoded" if profile.get("signed") else ("bplist_decoded" if raw.startswith(b"bplist00") else "xml_plist_decoded"),
        is_profile_payload=True,
    )
    prof_mc = profile.get("mobileconfig")
    if isinstance(prof_mc, dict):
        prof_mc_d = cast("dict[str, Any]", prof_mc)
        if prof_mc_d.get("has_encrypted_payload_content"):
            prof_trunc = True
            out.summary["warnings"].append(f"mobileconfig_encrypted_payload:{path.name}")
        if prof_mc_d.get("payloads_truncated"):
            prof_trunc = True
            out.summary["warnings"].append(f"mobileconfig_payloads_truncated:{path.name}")
    out.mark_parsed_plist(path.name, truncated=prof_trunc)
    out.summary["parsed_plist_members"] = sorted(out.parsed_plists)
    if out.truncated_plists:
        out.summary["truncated_plist_members"] = sorted(out.truncated_plists)
    if not out.add_file(path.name, raw):
        out.read_failures[path.name] = "decompression_budget"
        out.summary["warnings"].append(f"snapshot_budget:{path.name}")
    return _context(out, config, apk_path=str(path), sha256=sha256, file_list=[path.name],
                    declared={path.name: len(raw)}, fallback_name=path.stem)


def load_ios_sample(path: Path, config: AnalysisConfig, kind: str) -> SnapshotContext:
    """Entry point registered in ``sample_loader._PLATFORM_LOADER_TARGETS["ios"]``."""
    path = Path(path)
    if kind == "ios_ipa":
        return _load_ipa(path, config)
    if kind == "ios_dir":
        return _load_dir(path, config)
    if kind == "ios_macho":
        return _load_macho(path, config)
    if kind == "ios_profile":
        return _load_profile(path, config)
    raise ApkParseError(f"unsupported_ios_kind:{kind}")

"""分析器共享工具 —— 标量规整、文本资源判定、snippet 截取、端点收集器、数据采集。

把多个分析器逐字重复的私有实现收敛到这里，作为单一权威版本。全部保持与原各分析器
私有实现逐字一致的行为（测试是契约），只是消除重复。

约束：
- 只依赖 AnalysisContext 公开接口与 core.models / core.textutil，禁止 import androguard。
- 全程 type hints。
"""

from __future__ import annotations

import logging
import posixpath
import re
import zipfile
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, TypeGuard

from fxapk.core.models import Confidence, Endpoint, Evidence, Severity
from fxapk.core.observations import evidence_identity

# 标量工具：转发 textutil 的权威实现，供分析器以共享版引用。
from fxapk.core.textutil import as_str_list as as_str_list
from fxapk.core.textutil import truncate as truncate

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

logger = logging.getLogger(__name__)

__all__ = [
    "as_str_list",
    "truncate",
    "str_or_empty",
    "nonempty_str",
    "parse_confidence",
    "parse_severity",
    "parse_manifest_bool",
    "url_path_of",
    "compile_rule_regex",
    "TEXT_RESOURCE_SUFFIXES",
    "TEXT_RESOURCE_PREFIXES",
    "ios_extensionless_text",
    "BINARY_RESOURCE_SUFFIXES",
    "is_text_resource",
    "decode_text_resource_bytes",
    "snippet_around",
    "read_member_bounded",
    "scan_text_resources",
    "collect_text_resource_corpus",
    "PREFIX_READ_HARD_CAP_BYTES",
    "iter_bounded_so_bytes",
    "match_signature_features",
    "EndpointCollector",
    "collect_so_basenames",
    "collect_file_paths",
    "collect_dex_strings",
    "present_tokens",
    "NATIVE_LIB_BENIGN_SUBSTR",
    "app_so_paths",
    "sample_so_bytes",
    "collect_app_so_string_blobs",
    "HBC_MAGICS",
    "ios_bundle_member_sets",
    "ios_truncated_plist_members",
    "ios_incomplete_plist_members",
    "ios_directory_resource_gap_count",
    "ios_known_bundle_identifiers",
    "windows_zip_excluded_members",
    "windows_zip_member_token",
    "windows_zip_budget_excluded_index",
    "windows_zip_other_excluded_tokens",
    "windows_resource_gap_count",
    "windows_known_binary_identifiers",
    "mask_windows_version_text",
    "mask_windows_version_bytes",
    "decode_windows_text_strict",
    "is_ios_profile_non_url_record",
    "unescape_plist_path_segments",
    "parse_ip_any",
    "is_valid_domain_hostname",
    "is_valid_network_url",
    "is_single_structured_url_candidate",
    "record_evidence_source",
]

#: 前缀扫描型文本读取的单成员解压硬顶：声明或实际解压超过此值的成员整件跳过（记 oversize_skipped）；
#: 不超过时有界读入后只扫描调用方要求的前缀字节（恢复 v2.8.0 的大文件前缀可见）。
#: 调用方自己的 max_bytes 大于该值时，以调用方上限为准（不会比调用方要求的读得更少）。
PREFIX_READ_HARD_CAP_BYTES = 64 * 1024 * 1024

HBC_MAGICS: tuple[bytes, bytes] = (
    (0x1F1903C103BC1FC6).to_bytes(8, "little"),
    (0x1F1903C103BC1FC6 ^ 0xFFFF_FFFF_FFFF_FFFF).to_bytes(8, "little"),
)
_NATIVE_RECORD_SOURCES = frozenset({"macho", "pe", "dotnet", "pyinstaller", "native"})
_RESOURCE_RECORD_SOURCES = frozenset({"plist", "msi", "asar", "resource", "lnk", "url"})


def record_evidence_source(
    record: Any,
    *,
    default_source: str = "dex",
    default_location: str = "dex_strings",
    fallback_platform: str = "android",
) -> tuple[str, str]:
    """Derive ``(evidence_source, location)`` from a ``DexStringRecord``'s provenance."""
    prov = getattr(record, "provenance", None)
    loc = getattr(record, "locator", None)
    prov_d = prov if isinstance(prov, dict) else {}
    loc_d = loc if isinstance(loc, dict) else {}
    src = prov_d.get("source")
    if isinstance(src, str):
        if src == "pe" and prov_d.get("kind") == "pe_version":
            member = str(loc_d.get("member") or prov_d.get("member") or "pe")
            ppath = str(loc_d.get("plist_path") or loc_d.get("path") or "")
            return "resource", (f"{member}#{ppath}" if ppath else member)
        if src in _NATIVE_RECORD_SOURCES:
            member = str(loc_d.get("member") or prov_d.get("binary") or prov_d.get("member") or src)
            section = str(loc_d.get("section") or prov_d.get("section") or "")
            return "native", (f"{member}#{section}" if section else member)
        if src in _RESOURCE_RECORD_SOURCES:
            member = str(loc_d.get("member") or prov_d.get("member") or src)
            ppath = str(loc_d.get("plist_path") or loc_d.get("path") or "")
            return "resource", (f"{member}#{ppath}" if ppath else member)
    if default_source == "dex" and fallback_platform not in {"android", "web", ""}:
        return "native", "binary_strings" if default_location == "dex_strings" else default_location
    return default_source, default_location


def _read_ios_bundle_index(ctx: Any) -> dict[str, Any]:
    if str(getattr(ctx, "platform", "android") or "android").strip().lower() != "ios":
        return {}
    raw_files = getattr(ctx, "_files", None)
    if not isinstance(raw_files, dict):
        return {}
    blob = raw_files.get(".fxapk-internal/ios_bundle.json")
    if not isinstance(blob, (bytes, bytearray)) or not blob:
        return {}
    import json as _json

    try:
        parsed = _json.loads(bytes(blob).decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError) as exc:
        logger.debug("Failed to decode internal iOS bundle index (%s)", type(exc).__name__)
        return {}
    return parsed if isinstance(parsed, dict) else {}


def ios_bundle_member_sets(ctx: Any) -> tuple[frozenset[str], frozenset[str]]:
    """Return ``(hermes_members, parsed_plist_members)`` for iOS snapshots without touching ledger."""
    parsed = _read_ios_bundle_index(ctx)
    if not parsed:
        return frozenset(), frozenset()
    hermes_raw = parsed.get("hermes_members")
    plists_raw = parsed.get("parsed_plist_members")
    hermes = frozenset(m for m in hermes_raw if isinstance(m, str)) if isinstance(hermes_raw, list) else frozenset()
    plists = frozenset(m for m in plists_raw if isinstance(m, str)) if isinstance(plists_raw, list) else frozenset()
    return hermes, plists


def ios_truncated_plist_members(ctx: Any) -> frozenset[str]:
    """Return iOS plist member paths whose decoded string extraction hit a budget cap."""
    parsed = _read_ios_bundle_index(ctx)
    raw = parsed.get("truncated_plist_members")
    return frozenset(m for m in raw if isinstance(m, str)) if isinstance(raw, list) else frozenset()


def ios_incomplete_plist_members(ctx: Any) -> frozenset[str]:
    """Return iOS plist member paths that were truncated, encrypted, or failed structured decoding."""
    parsed = _read_ios_bundle_index(ctx)
    trunc = parsed.get("truncated_plist_members")
    failed = parsed.get("failed_plist_members")
    items: set[str] = set()
    if isinstance(trunc, list):
        items.update(m for m in trunc if isinstance(m, str))
    if isinstance(failed, list):
        items.update(m for m in failed if isinstance(m, str))
    return frozenset(items)


def ios_directory_resource_gap_count(ctx: Any) -> int:
    """Return count of excluded in-root directory members and enumeration gaps for iOS snapshots."""
    parsed = _read_ios_bundle_index(ctx)
    if not parsed:
        return 0
    total = 0
    in_root = parsed.get("in_root_excluded_count")
    if type(in_root) is int and in_root > 0:
        total += in_root
    enum_gaps = parsed.get("directory_enumeration_gaps")
    if isinstance(enum_gaps, list):
        total += sum(1 for item in enum_gaps if isinstance(item, str) and item)
    omitted_keys = parsed.get("omitted_keys")
    if isinstance(omitted_keys, list):
        total += sum(
            1 for item in omitted_keys
            if item in {"info_plist", "mobileconfigs", "mobileprovision", "mobileconfig", "*"}
        )
    if parsed.get("omitted"):
        total += 1
    return total


def _read_windows_bundle_index(ctx: Any) -> dict[str, Any]:
    if str(getattr(ctx, "platform", "android") or "android").strip().lower() != "windows":
        return {}
    raw_files = getattr(ctx, "_files", None)
    if not isinstance(raw_files, dict):
        return {}
    blob = raw_files.get(".fxapk-internal/windows_pe.json")
    if not isinstance(blob, (bytes, bytearray)) or not blob:
        return {}
    import json as _json

    try:
        parsed = _json.loads(bytes(blob).decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError) as exc:
        logger.debug("Failed to decode internal Windows bundle index (%s)", type(exc).__name__)
        return {}
    return parsed if isinstance(parsed, dict) else {}


def windows_zip_excluded_members(ctx: Any) -> frozenset[str]:
    """Return declared Windows ZIP member paths already counted in ``zip_excluded_count``."""
    parsed = _read_windows_bundle_index(ctx)
    raw = parsed.get("zip_excluded_declared")
    return frozenset(m for m in raw if isinstance(m, str)) if isinstance(raw, list) else frozenset()


def windows_zip_member_token(path: str) -> str:
    """Return the fixed-length name digest used by the Windows ZIP budget-exclusion index."""
    from fxapk.core import windows_loader

    return windows_loader.zip_member_token(path)


def windows_zip_budget_excluded_index(ctx: Any) -> tuple[frozenset[str], int]:
    """Return ``(tokens, count)`` for declared Windows ZIP members excluded ONLY by size/count budget.

    The token set is complete (one name digest per member). Integrity failures
    (``read_failed``/``member_size_mismatch`` and the like) are never part of it, so an isolated
    readback can only reclaim budget gaps. Snapshots without the index yield ``(frozenset(), 0)``.
    """
    parsed = _read_windows_bundle_index(ctx)
    raw = parsed.get("zip_budget_excluded_tokens")
    tokens = frozenset(t for t in raw if isinstance(t, str)) if isinstance(raw, list) else frozenset()
    count = parsed.get("zip_budget_excluded_count")
    return tokens, (count if type(count) is int and count > 0 else 0)


def windows_zip_other_excluded_tokens(ctx: Any) -> frozenset[str]:
    """Return name digests of declared Windows ZIP members excluded for non-budget reasons.

    Used only to de-duplicate read failures already counted in ``zip_excluded_count``; these
    members are never reclaimed by an isolated readback.
    """
    parsed = _read_windows_bundle_index(ctx)
    raw = parsed.get("zip_other_excluded_tokens")
    return frozenset(t for t in raw if isinstance(t, str)) if isinstance(raw, list) else frozenset()


def windows_resource_gap_count(ctx: Any) -> int:
    """Return count of excluded/truncated resource gaps for Windows snapshots."""
    parsed = _read_windows_bundle_index(ctx)
    if not parsed:
        return 0
    total = 0
    excl_raw = parsed.get("in_root_excluded_count")
    excl_cnt = excl_raw if type(excl_raw) is int and excl_raw > 0 else 0
    enum_gaps = parsed.get("directory_enumeration_gaps")
    enum_cnt = sum(1 for item in enum_gaps if isinstance(item, str) and item) if isinstance(enum_gaps, list) else 0
    enum_only = parsed.get("directory_enum_only_gap_count")
    if type(enum_only) is int and enum_only >= 0:
        total += excl_cnt + enum_only
    else:
        total += max(excl_cnt, enum_cnt)
    for key in ("files_omitted_budget", "asar_missing_unpacked", "msi_external_cab_count",
                "msi_unsupported_cab_count", "shortcut_parse_failed"):
        val = parsed.get(key)
        if type(val) is int and val > 0:
            total += val
    msi_sub = 0
    for key in ("msi_external_cab_count", "msi_unsupported_cab_count"):
        mv = parsed.get(key)
        if type(mv) is int and mv > 0:
            msi_sub += mv
    if (
        parsed.get("msi_ok") is False
        or parsed.get("msi_tables_missing") is True
        or (parsed.get("msi_truncated") is True and msi_sub == 0)
    ):
        total += 1
    msi_obj = parsed.get("msi")
    msi_ca_cnt = parsed.get("msi_custom_action_count")
    if isinstance(msi_obj, dict) and (
        msi_obj.get("custom_actions_preview_truncated") is True
        or (type(msi_ca_cnt) is int and isinstance(msi_obj.get("custom_actions"), list)
            and msi_ca_cnt > len(msi_obj["custom_actions"]))
    ):
        total += 1
    zip_excl_raw = parsed.get("zip_excluded_count")
    zip_excl = zip_excl_raw if type(zip_excl_raw) is int and zip_excl_raw > 0 else 0
    zip_sub = 0
    for key in ("zip_encrypted_count", "zip_unsupported_compression_count", "zip_unsafe_member_count"):
        zv = parsed.get(key)
        if type(zv) is int and zv > 0:
            zip_sub += zv
    total += max(zip_excl, zip_sub)
    asar_skip = parsed.get("asar_skipped_entries")
    asar_skip_cnt = asar_skip if type(asar_skip) is int and asar_skip > 0 else 0
    if asar_skip_cnt > 0:
        total += asar_skip_cnt
    elif parsed.get("asar_truncated") is True:
        total += 1
    pyi_skip = parsed.get("pyi_skipped_entries")
    pyi_skip_cnt = pyi_skip if type(pyi_skip) is int and pyi_skip > 0 else 0
    if pyi_skip_cnt > 0:
        total += pyi_skip_cnt
    elif parsed.get("pyi_truncated") is True:
        total += 1
    if parsed.get("asar_too_large") is True and (
        parsed.get("input_kind") not in {"windows_dir", "windows_zip"} or (excl_cnt == 0 and enum_cnt == 0 and zip_excl == 0)
    ):
        total += 1
    if parsed.get("omitted"):
        total += 1
    for fail_key in ("asar_ok", "pyi_ok"):
        if parsed.get(fail_key) is False:
            total += 1
    omitted_keys = parsed.get("omitted_keys")
    if isinstance(omitted_keys, list):
        total += sum(1 for item in omitted_keys if item in {"pe", "msi", "lnk_files", "url_shortcuts", "*"})
    return total


_WIN_BINARY_ID_EXTS = (".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".drv", ".mui", ".node", ".pyd")
_WIN_XML_VER_STR_RE = re.compile(
    r"""(?<=\s)[A-Za-z0-9_:-]*version\s*=\s*(?:"(\d{1,5}(?:\.\d{1,5}){3}(?:\s*-\s*\d{1,5}(?:\.\d{1,5}){3})?)"|'(\d{1,5}(?:\.\d{1,5}){3}(?:\s*-\s*\d{1,5}(?:\.\d{1,5}){3})?)')""",
    re.I,
)
_WIN_XML_KV_VER_STR_RE = re.compile(
    r"""(?<=\s)key\s*=\s*(?:"[^"'<>]{0,48}version"|'[^"'<>]{0,48}version')[^>]{0,120}\svalue\s*=\s*(?:"(\d{1,5}(?:\.\d{1,5}){3})"|'(\d{1,5}(?:\.\d{1,5}){3})')""",
    re.I,
)
_WIN_INF_DRV_STR_RE = re.compile(
    r"""(?:^|(?<=[\r\n]))[ \t]*DriverVer\s*=\s*[^,\r\n]{1,64},\s*(\d{1,5}(?:\.\d{1,5}){3})""",
    re.I,
)
_WIN_XML_TAG_STR_RE = re.compile(
    r"""(</?)([A-Za-z_][A-Za-z0-9_.-]*\.[A-Za-z]{2,})(?=[\s/>])""",
)
_WIN_INF_VER_STR_RE = re.compile(
    r"""(?:^|(?<=[\r\n]))[ \t]*[A-Za-z0-9_]*Version\s*=\s*["']?(\d{1,5}(?:\.\d{1,5}){3})["']?""",
    re.I,
)
_WIN_JSON_VER_STR_RE = re.compile(
    r""""[^"\\]{0,48}version"\s*:\s*"(\d{1,5}(?:\.\d{1,5}){3})(?:[-+][^"\\]{0,32})?\"""",
    re.I,
)
_WIN_JS_VER_STR_RE = re.compile(
    r"""(?:^|(?<=[\s{,;.\]]))(?:(?:[A-Za-z_$][A-Za-z0-9_$]{0,48})?version|["'][^"'\\]{0,48}version["'])\s*[:=]\s*(?:"(\d{1,5}(?:\.\d{1,5}){3})(?:[-+][^"\\]{0,32})?"|'(\d{1,5}(?:\.\d{1,5}){3})(?:[-+][^'\\]{0,32})?'|`(\d{1,5}(?:\.\d{1,5}){3})(?:[-+][^`\\]{0,32})?`)""",
    re.I,
)
_WIN_XML_VER_BYTES_RE = re.compile(
    rb"""(?<=\s)[A-Za-z0-9_:-]*version\s*=\s*(?:"(\d{1,5}(?:\.\d{1,5}){3}(?:\s*-\s*\d{1,5}(?:\.\d{1,5}){3})?)"|'(\d{1,5}(?:\.\d{1,5}){3}(?:\s*-\s*\d{1,5}(?:\.\d{1,5}){3})?)')""",
    re.I,
)
_WIN_XML_KV_VER_BYTES_RE = re.compile(
    rb"""(?<=\s)key\s*=\s*(?:"[^"'<>]{0,48}version"|'[^"'<>]{0,48}version')[^>]{0,120}\svalue\s*=\s*(?:"(\d{1,5}(?:\.\d{1,5}){3})"|'(\d{1,5}(?:\.\d{1,5}){3})')""",
    re.I,
)
_WIN_XML_TAG_BYTES_RE = re.compile(
    rb"""(</?)([A-Za-z_][A-Za-z0-9_.-]*\.[A-Za-z]{2,})(?=[\s/>])""",
)
_WIN_INF_DRV_BYTES_RE = re.compile(
    rb"""(?:^|(?<=[\r\n]))[ \t]*DriverVer\s*=\s*[^,\r\n]{1,64},\s*(\d{1,5}(?:\.\d{1,5}){3})""",
    re.I,
)
_WIN_INF_VER_BYTES_RE = re.compile(
    rb"""(?:^|(?<=[\r\n]))[ \t]*[A-Za-z0-9_]*Version\s*=\s*(\d{1,5}(?:\.\d{1,5}){3})""",
    re.I,
)
_WIN_JSON_VER_BYTES_RE = re.compile(
    rb""""[^"\\]{0,48}version"\s*:\s*"(\d{1,5}(?:\.\d{1,5}){3})(?:[-+][^"\\]{0,32})?\"""",
    re.I,
)


def _blank_groups_str(pattern: re.Pattern[str], text: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        raw = match.group(0)
        base = match.start(0)
        chars = list(raw)
        for idx in range(1, (match.lastindex or 0) + 1):
            gs, ge = match.span(idx)
            if gs >= 0 and ge > gs:
                chars[gs - base : ge - base] = [" "] * (ge - gs)
        return "".join(chars)

    return pattern.sub(_repl, text)


def _blank_groups_bytes(pattern: re.Pattern[bytes], data: bytes) -> bytes:
    def _repl(match: re.Match[bytes]) -> bytes:
        buf = bytearray(match.group(0))
        base = match.start(0)
        for idx in range(1, (match.lastindex or 0) + 1):
            gs, ge = match.span(idx)
            if gs >= 0 and ge > gs:
                buf[gs - base : ge - base] = b" " * (ge - gs)
        return bytes(buf)

    return pattern.sub(_repl, data)


def mask_windows_version_text(text: str, *, kind: str) -> str:
    """Replace 4-part version digits with equal-length spaces without touching URL queries."""
    if kind == "json":
        return _blank_groups_str(_WIN_JSON_VER_STR_RE, text)
    if kind == "js":
        return _blank_groups_str(_WIN_JS_VER_STR_RE, text)
    if kind == "inf":
        return _blank_groups_str(_WIN_INF_VER_STR_RE, _blank_groups_str(_WIN_INF_DRV_STR_RE, text))
    masked_xml = _blank_groups_str(_WIN_XML_KV_VER_STR_RE, _blank_groups_str(_WIN_XML_VER_STR_RE, text))
    return _blank_groups_str(_WIN_XML_TAG_STR_RE, masked_xml)


def mask_windows_version_bytes(data: bytes, *, kind: str) -> bytes:
    """Byte-oriented twin of :func:`mask_windows_version_text` preserving exact byte offsets."""
    if kind == "json":
        return _blank_groups_bytes(_WIN_JSON_VER_BYTES_RE, data)
    if kind == "inf":
        return _blank_groups_bytes(_WIN_INF_VER_BYTES_RE, _blank_groups_bytes(_WIN_INF_DRV_BYTES_RE, data))
    masked_b = _blank_groups_bytes(_WIN_XML_KV_VER_BYTES_RE, _blank_groups_bytes(_WIN_XML_VER_BYTES_RE, data))
    return _blank_groups_bytes(_WIN_XML_TAG_BYTES_RE, masked_b)


def decode_windows_text_strict(raw: bytes) -> str | None:
    """Strictly decode BOM-marked UTF-32/16/8 or plain UTF-8 bytes; return ``None`` on failure."""
    if not raw:
        return None
    for bom, enc, width in (
        (b"\xff\xfe\x00\x00", "utf-32-le", 4),
        (b"\x00\x00\xfe\xff", "utf-32-be", 4),
        (b"\xff\xfe", "utf-16-le", 2),
        (b"\xfe\xff", "utf-16-be", 2),
        (b"\xef\xbb\xbf", "utf-8", 3),
    ):
        if raw.startswith(bom):
            body = raw[len(bom):]
            if width in (2, 4) and len(body) % width != 0:
                logger.debug("Windows BOM text misaligned for %s (%d bytes)", enc, len(body))
                return None
            try:
                return body.decode(enc, errors="strict")
            except UnicodeDecodeError as exc:
                logger.debug("Windows BOM text %s decode failed (%s)", enc, type(exc).__name__)
                return None
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        logger.debug("Windows text is not strict UTF-8, trying GB18030 (%s)", type(exc).__name__)
    if b"\x00" not in raw:
        try:
            return raw.decode("gb18030", errors="strict")
        except UnicodeDecodeError as gbk_exc:
            logger.debug("Windows text is not strict GB18030 (%s)", type(gbk_exc).__name__)
    return None


def windows_known_binary_identifiers(ctx: Any) -> frozenset[str]:
    """Return lowercased verified PE binary filenames (restricted to Windows module extensions)."""
    parsed = _read_windows_bundle_index(ctx)
    if not parsed:
        return frozenset()
    ids: set[str] = set()
    for key in ("verified_original_filename", "verified_internal_name", "verified_export_dll_name"):
        val = parsed.get(key)
        if isinstance(val, str) and val.strip():
            low = val.strip().lower().rstrip(".")
            if not low.endswith(_WIN_BINARY_ID_EXTS):
                continue
            ids.add(low)
            if low.endswith(".mui") and len(low) > 4:
                ids.add(low[:-4])
    return frozenset(ids)


def ios_known_bundle_identifiers(ctx: Any) -> frozenset[str]:
    """Return lowercased verified bundle/executable identifiers for an iOS snapshot.

    Excludes ``ctx.package_name`` because it falls back to the input filename stem when
    a Mach-O or IPA declares no bundle identifier.
    """
    if str(getattr(ctx, "platform", "android") or "android").strip().lower() != "ios":
        return frozenset()
    ids: set[str] = set()
    parsed = _read_ios_bundle_index(ctx)
    for key in ("bundle_id", "executable_identifier"):
        val = parsed.get(key)
        if isinstance(val, str) and val.strip():
            ids.add(val.strip().lower().rstrip("."))
    macho = parsed.get("macho")
    if isinstance(macho, dict):
        cd = macho.get("code_directory")
        if isinstance(cd, dict):
            cid = cd.get("identifier")
            if isinstance(cid, str) and cid.strip():
                ids.add(cid.strip().lower().rstrip("."))
    return frozenset(ids)


_IOS_PROFILE_NON_URL_KEYS: frozenset[str] = frozenset({
    "serveraddresses", "serveraddress", "servername", "remoteaddress",
    "commremoteaddress", "dnsprotocol", "supplementalmatchdomains",
    "dnsserveraddressmatch", "dnssearchdomainmatch", "requireddnsservers",
    "domains", "ssidmatch", "interfacetypematch", "action", "domainaction",
    "payloadidentifier", "payloaduuid", "payloadtype",
    "payloadscope", "topic", "payloadcertificatefilename", "ssid_str",
    "vpntype", "applicationidentifierprefix", "teamidentifier",
    "appidname", "uuid",
})


_LIST_SUBSCRIPT_TAIL_RE = re.compile(r"(?:\[\d+\])+$")


def unescape_plist_path_segments(ppath: str) -> list[str]:
    """Decode an escaped ``plist_path`` into lowercased dictionary key segments.

    Strips genuine trailing list indices (``[0]``) first, then unescapes ``~3``..``~1``
    before ``~0`` (RFC 6901 order) so literal ``/``, ``~``, ``[``, and ``]`` round-trip.
    """
    segs: list[str] = []
    for raw_part in ppath.split("/"):
        if not raw_part or raw_part == "$":
            continue
        base = _LIST_SUBSCRIPT_TAIL_RE.sub("", raw_part)
        if not base:
            continue
        decoded = (
            base.replace("~3", "]")
            .replace("~2", "[")
            .replace("~1", "/")
            .replace("~0", "~")
            .strip()
            .lower()
        )
        if decoded:
            segs.append(decoded)
    return segs


def is_ios_profile_non_url_record(record: Any) -> bool:
    """Return True when ``record`` is a typed non-URL field or violates its payload URL scheme."""
    prov = getattr(record, "provenance", None)
    if not isinstance(prov, dict) or prov.get("source") != "plist" or prov.get("is_profile_payload") is not True:
        return False
    loc = getattr(record, "locator", None)
    ppath = str((loc or {}).get("plist_path") or "") if isinstance(loc, dict) else ""
    segs = unescape_plist_path_segments(ppath)
    if any(seg in _IOS_PROFILE_NON_URL_KEYS for seg in segs):
        return True
    leaf = segs[-1] if segs else ""
    ptype = str(prov.get("profile_payload_type") or "").strip().lower()
    dns_proto = str(prov.get("profile_dns_protocol") or "").strip().lower()
    if leaf == "serverurl" and dns_proto == "tls" and (ptype == "com.apple.dnssettings.managed" or "dnssettings" in segs):
        return True
    required_schemes: tuple[str, ...] | None = None
    if leaf in {"serverurl", "checkinurl"} and (
        ptype in {"com.apple.mdm", "com.apple.dnssettings.managed"}
        or leaf == "checkinurl"
        or "dnssettings" in segs
    ):
        required_schemes = ("https",)
    elif leaf == "url" and ptype in {"com.apple.webclip.managed", "profile service"}:
        required_schemes = ("http", "https")
    elif leaf in {"urlstringprobe", "requiredurlstringprobe", "proxyautoconfigurlstring"}:
        required_schemes = ("http", "https")
    if required_schemes is not None:
        val = getattr(record, "value", None)
        if not isinstance(val, str):
            return True
        cleaned = val.strip()
        if not is_valid_network_url(cleaned):
            return True
        if cleaned.split("://", 1)[0].lower() not in required_schemes:
            return True
    return False


_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def parse_ip_any(raw_host: str) -> tuple[Any, bool] | None:
    """Parse IPv4 or IPv6 literal (stripping optional ``[]``) into ``(ip_obj, is_private)``."""
    import ipaddress

    from fxapk.core.textutil import ip_is_private, parse_ipv4

    host = raw_host.strip().strip("[]")
    if not host or "%" in host:
        return None
    ip4 = parse_ipv4(host)
    if ip4 is not None:
        return ip4, ip_is_private(ip4)
    if ":" not in host:
        return None
    try:
        ip6 = ipaddress.ip_address(host)
    except ValueError as exc:
        logger.debug("Invalid IPv6 host literal (%s)", type(exc).__name__)
        return None
    is_priv = bool(
        ip6.is_private
        or ip6.is_loopback
        or ip6.is_link_local
        or ip6.is_unspecified
        or ip6.is_reserved
        or ip6.is_multicast
    )
    return ip6, is_priv


def is_valid_domain_hostname(raw_host: str) -> bool:
    """Return True when ``raw_host`` is a syntactically valid non-IP, non-wildcard domain hostname."""
    from fxapk.core.models import endpoint_value_matches_kind
    from fxapk.core.textutil import parse_ipv4

    host = raw_host.strip()
    if host.endswith(".") and not host.endswith(".."):
        host = host[:-1]
    if not host or "*" in host or ":" in host or any(ch.isspace() for ch in host):
        return False
    if parse_ipv4(host) is not None or "." not in host:
        return False
    if not endpoint_value_matches_kind(host, "domain"):
        return False
    try:
        ascii_host = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        logger.debug("Invalid IDNA host in URL candidate (%s)", type(exc).__name__)
        return False
    if not ascii_host or "." not in ascii_host or len(ascii_host) > 253:
        return False
    labels = ascii_host.split(".")
    if not all(_HOSTNAME_LABEL_RE.fullmatch(lbl) is not None for lbl in labels):
        return False
    last = labels[-1]
    if last.isdigit():
        return False
    return (last.isalpha() and 2 <= len(last) <= 24) or (last.startswith("xn--") and len(last) >= 5)


def is_valid_network_url(url: str) -> bool:
    """Return True when ``url`` is a single whitespace-free http(s)/ws(s) URL with valid host and port."""
    from urllib.parse import urlsplit

    cleaned = url.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        return False
    try:
        parts = urlsplit(cleaned)
        port = parts.port
    except ValueError:
        return False
    if port is not None and not (1 <= port <= 65535):
        return False
    if parts.scheme.lower() not in {"http", "https", "ws", "wss"}:
        return False
    host = parts.hostname or ""
    if not host:
        return False
    return parse_ip_any(host) is not None or is_valid_domain_hostname(host)


def is_single_structured_url_candidate(text: str) -> bool:
    """Return True when ``text`` looks like a single structured URL leaf (allowing redirect URLs in query/fragment)."""
    cleaned = text.strip()
    low = cleaned.lower()
    if not low.startswith(("http://", "https://", "ws://", "wss://")):
        return False
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F or ch in '<>"`' for ch in cleaned):
        return False
    q_idx = cleaned.find("?")
    h_idx = cleaned.find("#")
    stops = [i for i in (q_idx, h_idx) if i != -1]
    q_pos = min(stops) if stops else len(cleaned)
    prefix = low[:q_pos]
    return not any(
        sep in prefix[8:]
        for sep in (",http://", ",https://", ",ws://", ",wss://", ";http://", ";https://", ";ws://", ";wss://")
    )


# DEX 字符串扫描上限：样本字符串池可能很大，避免极端情况下扫描过久。
_MAX_DEX_STRINGS = 1_000_000

# 视为文本、值得做关键字扫描的资源后缀 / 路径前缀（payment / contacts 共用）。
TEXT_RESOURCE_SUFFIXES: tuple[str, ...] = (
    ".json", ".xml", ".txt", ".properties", ".js", ".mjs", ".cjs", ".html", ".htm",
    ".cfg", ".conf", ".config", ".ini", ".csv", ".kv", ".plist",
    ".strings", ".url",
    ".ps1", ".bat", ".cmd", ".vbs",
    ".yaml", ".yml", ".toml", ".env",
)
#: ``asar/``：Electron app.asar 解出的成员（windows_loader 已按文本准入过滤，如 ``.env.production``）。
TEXT_RESOURCE_PREFIXES: tuple[str, ...] = ("assets/", "res/raw/", "res/xml/", "asar/")

# 已知二进制资源后缀：即使落在文本前缀目录（assets/ 等）下也**绝不**按文本扫描。
# 把字体/图片/音视频/原生库/压缩包解码成 utf-8 去跑正则既错（在字体里"找邮箱"）又危险——
# 曾因 "assets/" 前缀把 512KB 的 MaterialIcons-Regular.otf 当文本喂给 contacts，触发
# email 正则灾难性回溯卡死 4.6 分钟。优先级高于前缀/后缀命中。
BINARY_RESOURCE_SUFFIXES: tuple[str, ...] = (
    # 字体
    ".otf", ".ttf", ".ttc", ".woff", ".woff2", ".eot",
    # 图片
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".svgz", ".tif", ".tiff",
    # 音视频
    ".mp3", ".mp4", ".wav", ".ogg", ".webm", ".aac", ".m4a", ".flac", ".mov", ".avi", ".mkv",
    # 原生库 / 可执行 / 字节码
    ".so", ".dex", ".jar", ".class", ".arsc", ".node", ".dll", ".exe", ".dylib",
    # 压缩 / 二进制数据
    ".zip", ".gz", ".tar", ".7z", ".bin", ".dat", ".pak", ".lottie", ".pdf",
)


# ---------------------------------------------------------------------------
# 标量规整
# ---------------------------------------------------------------------------


def str_or_empty(value: object) -> str:
    """规则字段取 str（去空白），非 str / None → 空串。"""
    return value.strip() if isinstance(value, str) else ""


def nonempty_str(value: object) -> TypeGuard[str]:
    """value 是非空（strip 后非空）字符串。"""
    return isinstance(value, str) and bool(value.strip())


def parse_confidence(value: object) -> Confidence | None:
    """把规则的 confidence 字段解析为 Confidence；无法判定返回 None。"""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return Confidence[value.strip().upper()]
    except KeyError:
        return None


_SEVERITY_BY_NAME: dict[str, Severity] = {s.name: s for s in Severity}


def parse_severity(value: object, fallback: Severity) -> Severity:
    """把规则里的 severity 字符串解析为 Severity，无法判定回退。"""
    return _SEVERITY_BY_NAME.get(str(value).strip().upper(), fallback)


def parse_manifest_bool(value: str | None) -> bool | None:
    """把 Android manifest 的布尔属性字符串解析为 bool；无法判定返回 None。"""
    if value is None:
        return None
    v = value.strip().lower()
    if v in ("true", "1"):
        return True
    if v in ("false", "0"):
        return False
    return None


def url_path_of(url: str) -> str:
    """取 URL 中 host 之后的 path（含起始 ``/``）；无 path → 空串。"""
    after = url.split("://", 1)[-1]
    slash = after.find("/")
    return after[slash:] if slash >= 0 else ""


def compile_rule_regex(
    pattern: object,
    analyzer_name: str,
    label: str,
    *,
    flags: int = re.IGNORECASE,
) -> re.Pattern[str] | None:
    """安全编译规则正则（空/非 str → None；语法错记录告警并返回 None）。"""
    if not isinstance(pattern, str) or not pattern.strip():
        return None
    try:
        return re.compile(pattern, flags)
    except re.error:
        logger.warning("[%s] 规则正则编译失败，跳过：%s", analyzer_name, label)
        return None


# ---------------------------------------------------------------------------
# 文本资源判定 / snippet
# ---------------------------------------------------------------------------


def is_text_resource(
    path: str,
    *,
    suffixes: tuple[str, ...],
    prefixes: tuple[str, ...],
) -> bool:
    """路径是否为值得做文本扫描的资源（后缀或路径前缀命中）。

    二进制资源（字体/图片/音视频/.so/压缩包等）优先排除：即使落在 assets/ 等文本前缀下
    也不按文本扫描——把二进制解码成 utf-8 跑正则既错又可能触发灾难性回溯。
    """
    low = path.lower()
    if low.endswith(BINARY_RESOURCE_SUFFIXES):
        return False
    if low.endswith(suffixes):
        return True
    return low.startswith(prefixes)


def ios_extensionless_text(ctx: object, path: str) -> bool:
    """iOS 预读快照里的无扩展名成员：ios_loader 已按内容准入（排除 Mach-O 等二进制）。

    只认预读命中：惰性回读（A42 隔离会话）可能取到同名二进制，不能凭文件名当文本。
    """
    from fxapk.core.asar_pyinstaller import is_extensionless

    if str(getattr(ctx, "platform", "") or "").strip().lower() != "ios" or not is_extensionless(path):
        return False
    is_prefetched = getattr(ctx, "is_prefetched", None)
    return bool(is_prefetched(path)) if callable(is_prefetched) else False


def decode_text_resource_bytes(
    raw: bytes | bytearray | memoryview,
    *,
    max_bytes: int | None = None,
) -> str | None:
    """BOM-aware decode for text resources; returns ``None`` on malformed UTF-16/UTF-32 BOM data."""
    view = memoryview(raw)
    mv: memoryview | None = None
    try:
        truncated = max_bytes is not None and len(view) > max_bytes
        mv = view[:max_bytes] if truncated else view
        n = len(mv)
        head4 = bytes(mv[:4])
        if head4 == b"\xff\xfe\x00\x00":
            encoding, width, byteorder = "utf-32-le", 4, "little"
        elif head4 == b"\x00\x00\xfe\xff":
            encoding, width, byteorder = "utf-32-be", 4, "big"
        elif head4[:2] == b"\xff\xfe":
            encoding, width, byteorder = "utf-16-le", 2, "little"
        elif head4[:2] == b"\xfe\xff":
            encoding, width, byteorder = "utf-16-be", 2, "big"
        elif head4[:3] == b"\xef\xbb\xbf":
            return bytes(mv[3:]).decode("utf-8", errors="replace")
        else:
            return bytes(mv).decode("utf-8", errors="replace")

        body_len = n - width
        if truncated:
            body_len = (body_len // width) * width
            if width == 2 and body_len >= 2:
                tail_unit = int.from_bytes(
                    mv[width + body_len - 2 : width + body_len],
                    "little" if byteorder == "little" else "big",
                )
                if 0xD800 <= tail_unit <= 0xDBFF:
                    body_len -= 2
        elif body_len % width != 0:
            return None
        try:
            return bytes(mv[width : width + body_len]).decode(encoding, errors="strict")
        except UnicodeDecodeError:
            return None
    finally:
        if mv is not None and mv is not view:
            mv.release()
        view.release()


def snippet_around(text: str, m: object, radius: int = 60) -> str:
    """截取命中位置周边片段，便于人工复核。

    m 需提供 start()/end()（re.Match 或等价替身）。取片段失败时回退为整段截断。
    """
    try:
        start = max(0, m.start() - radius)  # type: ignore[attr-defined]
        end = min(len(text), m.end() + radius)  # type: ignore[attr-defined]
    except Exception:
        return truncate(text, 160)
    seg = text[start:end].replace("\n", " ").strip()
    prefix = "…" if start > 0 else ""
    suffix = "…" if end < len(text) else ""
    return f"{prefix}{seg}{suffix}"


_GLOBAL_LIMIT_REASONS: frozenset[str] = frozenset({
    "declared_limit",
    "extract_limit",
    "oversize",
})
_CAP_OVER_REASONS: frozenset[str] = frozenset({
    "declared_over_cap",
    "actual_over_cap",
})


def read_member_bounded(
    ctx: "AnalysisContext",
    analyzer_name: str,
    path: str,
    *,
    max_bytes: int,
    remaining_budget: int | None = None,
) -> tuple[bytes | None, str | None, int]:
    """读前查声明大小并优先经 ``read_file_bounded`` 有界解压读取。绝不抛。

    返回 ``(data, gap_kind, consumed_bytes)``，其中 ``gap_kind`` 为 ``None``、
    ``"oversize_skipped"``、``"budget_exhausted"`` 或 ``"read_failed"``。
    """
    if remaining_budget is not None and remaining_budget <= 0:
        return None, "budget_exhausted", 0
    if max_bytes <= 0:
        return None, "oversize_skipped", 0
    cap = max_bytes if remaining_budget is None else min(max_bytes, remaining_budget)

    declared: Any = None
    for getter_name in ("original_declared_size", "declared_size"):
        decl_fn = getattr(ctx, getter_name, None)
        if callable(decl_fn):
            try:
                cand = decl_fn(path)
            except Exception:
                logger.debug("[%s] 查 %s 失败：%s", analyzer_name, getter_name, path, exc_info=True)
                cand = None
            if cand is not None:
                declared = cand
                break
    if declared is not None:
        if isinstance(declared, bool) or not isinstance(declared, int) or declared < 0:
            return None, "read_failed", 0
        if declared > max_bytes:
            return None, "oversize_skipped", 0
        if remaining_budget is not None and declared > remaining_budget:
            return None, "budget_exhausted", 0

    bounded_fn = getattr(ctx, "read_file_bounded", None)
    if callable(bounded_fn):
        try:
            res = bounded_fn(path, cap)
        except Exception:
            logger.exception("[%s] 有界读取成员失败：%s", analyzer_name, path)
            return None, "read_failed", 0
        if isinstance(res, tuple) and len(res) == 2:
            raw, reason = res
            reason_s = str(reason or "").strip().lower()
            if isinstance(raw, (bytes, bytearray)):
                b = bytes(raw)
                if len(b) > max_bytes:
                    return None, "oversize_skipped", len(b)
                if remaining_budget is not None and len(b) > remaining_budget:
                    return None, "budget_exhausted", len(b)
                return b, None, len(b)
            if reason_s == "missing_declaration":
                prefetched = getattr(ctx, "_files", None)
                if isinstance(prefetched, dict) and path in prefetched:
                    pre_val = prefetched.get(path)
                    if isinstance(pre_val, str):
                        b = pre_val.encode("utf-8", errors="replace")
                    elif isinstance(pre_val, (bytes, bytearray)):
                        b = bytes(pre_val)
                    else:
                        return None, None, 0
                    if len(b) > max_bytes:
                        return None, "oversize_skipped", 0
                    if remaining_budget is not None and len(b) > remaining_budget:
                        return None, "budget_exhausted", 0
                    return b, None, len(b)
                try:
                    known_files = ctx.list_files()
                    if isinstance(known_files, Iterable) and path not in set(known_files):
                        return None, None, 0
                except Exception:
                    logger.debug("[%s] missing_declaration 核验路径存在性失败：%s", analyzer_name, path, exc_info=True)
                # 查不到声明大小不等于读不到（如 Windows 上成员名含反斜杠时，声明大小表按规范化后的名字建键）：
                # 与 read_file 的既有口径一致按“无法判断”放行。解压产出以调用方的单成员上限为界；
                # 判定与计费同上面的预读字节出口，串行与并行得到相同结果。
                from fxapk.core.apk import _MEMBER_READ_CAP, _MemberReadCap

                cell = _MemberReadCap(max_bytes)
                token = _MEMBER_READ_CAP.set(cell)
                try:
                    unknown_raw = ctx.read_file(path)
                except Exception:
                    logger.exception("[%s] 读取成员失败：%s", analyzer_name, path)
                    return None, "read_failed", 0
                finally:
                    _MEMBER_READ_CAP.reset(token)
                if isinstance(unknown_raw, str):
                    unknown_raw = unknown_raw.encode("utf-8", errors="replace")
                if cell.hit or (isinstance(unknown_raw, (bytes, bytearray)) and len(unknown_raw) > max_bytes):
                    return None, "oversize_skipped", 0
                if isinstance(unknown_raw, (bytes, bytearray)):
                    b = bytes(unknown_raw)
                    if remaining_budget is not None and len(b) > remaining_budget:
                        return None, "budget_exhausted", 0
                    return b, None, len(b)
                failure_for = getattr(getattr(ctx, "file_read_ledger", None), "failure_for", None)
                reason_s = str((failure_for(path) if callable(failure_for) else None) or "unavailable_context").strip().lower()
            if reason_s in _GLOBAL_LIMIT_REASONS:
                return None, "oversize_skipped", 0
            if reason_s in _CAP_OVER_REASONS:
                gap = "budget_exhausted" if (remaining_budget is not None and cap < max_bytes) else "oversize_skipped"
                cost = cap if reason_s == "actual_over_cap" else 0
                return None, gap, cost
            if "budget" in reason_s:
                return None, "budget_exhausted", 0
            if reason_s in {"missing", ""}:
                return None, None, 0
            return None, "read_failed", 0
        return None, "read_failed", 0

    try:
        raw_fallback = ctx.read_file(path)
    except Exception:
        logger.exception("[%s] 读取成员失败：%s", analyzer_name, path)
        return None, "read_failed", 0
    if raw_fallback is None:
        ledger = getattr(ctx, "file_read_ledger", None)
        failure_for = getattr(ledger, "failure_for", None)
        if callable(failure_for) and failure_for(path):
            return None, "read_failed", 0
        return None, None, 0
    if isinstance(raw_fallback, str):
        b = raw_fallback.encode("utf-8", errors="replace")
    elif isinstance(raw_fallback, (bytes, bytearray)):
        b = bytes(raw_fallback)
    else:
        return None, None, 0
    if len(b) > max_bytes:
        return None, "oversize_skipped", 0
    if remaining_budget is not None and len(b) > remaining_budget:
        return None, "budget_exhausted", 0
    return b, None, len(b)


def scan_text_resources(
    ctx: "AnalysisContext",
    analyzer_name: str,
    on_text: Callable[[str, str], None],
    *,
    max_bytes: int,
    max_total_bytes: int,
    suffixes: tuple[str, ...] = TEXT_RESOURCE_SUFFIXES,
    prefixes: tuple[str, ...] = TEXT_RESOURCE_PREFIXES,
) -> dict[str, int]:
    """有界扫描 APK 内文本资源并逐文件回调 ``on_text(text, path)``。绝不抛。

    返回本次扫描的覆盖缺口计数（仅含非零项，缺失=无事件），不写 ``result.meta``。
    """
    try:
        files = [p for p in ctx.list_files() if isinstance(p, str)]
    except Exception:
        logger.exception("[%s] 读取 list_files 失败", analyzer_name)
        return {"list_failed": 1}

    ios_hermes, ios_parsed_plists = ios_bundle_member_sets(ctx)
    ios_incomplete_plists = ios_incomplete_plist_members(ctx)
    is_ios_platform = str(getattr(ctx, "platform", "android") or "android").strip().lower() == "ios"
    total = 0
    read_failed = 0
    oversize = 0
    budget_hit = False
    for path in files:
        if path in ios_hermes or path in ios_parsed_plists:
            continue
        if path in ios_incomplete_plists:
            read_failed += 1
            continue
        if total >= max_total_bytes:
            budget_hit = True
            logger.warning("[%s] 文本资源扫描达总预算，停止", analyzer_name)
            break
        is_ios_jsbundle = is_ios_platform and path.lower().endswith(".jsbundle")
        if (
            not is_ios_jsbundle and not ios_extensionless_text(ctx, path)
            and not is_text_resource(path, suffixes=suffixes, prefixes=prefixes)
        ):
            continue
        data, gap, consumed = read_member_bounded(
            ctx, analyzer_name, path, max_bytes=max_bytes
        )
        if gap == "oversize_skipped":
            oversize += 1
            total += consumed
            continue
        if gap == "budget_exhausted":
            budget_hit = True
            break
        if gap == "read_failed":
            read_failed += 1
            total += consumed
            continue
        if not data or bytes(data[:8]) in HBC_MAGICS:
            continue
        total += len(data)
        decoded = decode_text_resource_bytes(data)
        if decoded is None:
            read_failed += 1
            logger.debug("[%s] BOM 文本资源解码失败：%s", analyzer_name, path)
            continue
        on_text(decoded, path)

    return {
        key: value
        for key, value in {
            "read_failed": read_failed,
            "oversize_skipped": oversize,
            "budget_exhausted": int(budget_hit),
        }.items()
        if value
    }


def collect_text_resource_corpus(
    ctx: "AnalysisContext",
    analyzer_name: str,
    file_paths: Iterable[str],
    *,
    max_files: int,
    max_bytes: int,
    is_text: Callable[[str], bool],
    max_total_bytes: int = 64 * 1024 * 1024,
    stats: dict[str, int] | None = None,
) -> list[tuple[str, str, str]]:
    """有界读取文本资源并构造 ``[("resource", path, text), ...]`` 语料。绝不抛。

    声明或实际解压超过 ``PREFIX_READ_HARD_CAP_BYTES`` 的成员整件跳过；其余成员有界读入后
    只解码前 ``max_bytes`` 字节（前缀），被截断的文件计入 ``content_truncated``。
    调用方 ``max_bytes`` 大于硬顶时，以调用方上限为准（不会比调用方要求的读得更少）。
    累计预算剩余不足 ``max_bytes`` 时，本成员只解码剩余预算以内的前缀，并记 ``budget_exhausted``。
    """
    corpus: list[tuple[str, str, str]] = []
    ios_hermes, ios_parsed_plists = ios_bundle_member_sets(ctx)
    ios_incomplete_plists = ios_incomplete_plist_members(ctx)
    scanned = 0
    total_bytes = 0
    files_truncated = 0
    read_failed = 0
    oversize = 0
    content_truncated = 0
    budget_hit = False
    for path in file_paths:
        if path in ios_hermes or path in ios_parsed_plists:
            continue
        if path in ios_incomplete_plists:
            read_failed += 1
            continue
        if not is_text(path):
            continue
        if scanned >= max_files:
            files_truncated += 1
            continue
        if total_bytes >= max_total_bytes:
            budget_hit = True
            logger.warning("[%s] 文本资源语料扫描达总预算 %d，停止", analyzer_name, max_total_bytes)
            break
        # 本成员可解码与计费的上限：单成员前缀上限与剩余累计预算取小。
        effective_max = min(max_bytes, max_total_bytes - total_bytes)
        raw, gap, consumed = read_member_bounded(
            ctx,
            analyzer_name,
            path,
            max_bytes=max_bytes if max_bytes <= 0 else max(max_bytes, PREFIX_READ_HARD_CAP_BYTES),
        )
        if gap == "oversize_skipped":
            oversize += 1
            total_bytes += max(0, min(consumed, effective_max))
            continue
        if gap == "budget_exhausted":
            budget_hit = True
            break
        if gap == "read_failed":
            read_failed += 1
            total_bytes += max(0, min(consumed, effective_max))
            continue
        if not raw or bytes(raw[:8]) in HBC_MAGICS:
            continue
        scanned += 1
        if len(raw) > effective_max:
            content_truncated += 1
            if effective_max < max_bytes:
                budget_hit = True
        total_bytes += min(len(raw), effective_max)
        try:
            decoded = decode_text_resource_bytes(raw, max_bytes=effective_max)
        except Exception:
            read_failed += 1
            logger.exception("[%s] 解码资源失败，跳过：%s", analyzer_name, path)
            continue
        if decoded is None:
            read_failed += 1
            logger.debug("[%s] BOM 文本资源解码失败，跳过：%s", analyzer_name, path)
            continue
        corpus.append(("resource", path, decoded))
    if files_truncated:
        logger.warning("[%s] 文本资源数超过上限 %d，截断 %d 个文件", analyzer_name, max_files, files_truncated)
    if content_truncated or oversize:
        logger.warning(
            "[%s] 文本资源仅扫描前 %d 字节的文件 %d 个，超单成员解压硬顶 %d 整件跳过 %d 个",
            analyzer_name,
            max_bytes,
            content_truncated,
            PREFIX_READ_HARD_CAP_BYTES,
            oversize,
        )
    if stats is not None:
        if files_truncated:
            stats["files_truncated"] = files_truncated
        if read_failed:
            stats["read_failed"] = read_failed
        if oversize:
            stats["oversize_skipped"] = oversize
        if content_truncated:
            stats["content_truncated"] = content_truncated
        if budget_hit:
            stats["budget_exhausted"] = 1
    return corpus


def iter_bounded_so_bytes(
    ctx: "AnalysisContext",
    analyzer_name: str,
    paths: Iterable[str],
    *,
    max_bytes: int,
    max_total_bytes: int,
    stats: dict[str, int] | None = None,
    budget_log_msg: str = "[%s] .so 累计读入达上限，剩余库未扫",
) -> Iterator[tuple[str, bytes]]:
    """逐库有界整读 ``.so``（读前查声明大小、有界解压防伪造小头膨胀、单库上限与累计预算）。绝不抛。

    ``stats`` 非 None 时写入非零覆盖缺口计数（``oversize_skipped`` / ``read_failed`` /
    ``budget_exhausted``），由调用方决定是否落入自身字面量 meta 键。
    """
    budget = max_total_bytes
    oversize = 0
    read_failed = 0
    budget_hit = False
    try:
        for path in paths:
            if budget <= 0:
                budget_hit = True
                logger.info(budget_log_msg, analyzer_name)
                break
            data, gap, consumed = read_member_bounded(
                ctx,
                analyzer_name,
                path,
                max_bytes=max_bytes,
                remaining_budget=budget,
            )
            if gap == "oversize_skipped":
                oversize += 1
                budget -= consumed
                continue
            if gap == "budget_exhausted":
                budget_hit = True
                logger.info(budget_log_msg, analyzer_name)
                break
            if gap == "read_failed":
                read_failed += 1
                budget -= consumed
                continue
            if not data:
                continue
            budget -= len(data)
            yield path, data
    finally:
        if stats is not None:
            if oversize:
                stats["oversize_skipped"] = oversize
            if read_failed:
                stats["read_failed"] = read_failed
            if budget_hit:
                stats["budget_exhausted"] = 1


def match_signature_features(
    *,
    so_names: Iterable[str],
    files: Iterable[str],
    dex_prefixes: Iterable[str],
    so_basenames: dict[str, str],
    file_paths: list[str],
    dex_strings: list[str],
    snippet_max: int = 200,
) -> list[tuple[str, str, Evidence]]:
    """三路（.so / 特征文件 / DEX 前缀）规则特征匹配。

    返回 ``[(kind, feature_tag, Evidence), ...]``，其中 ``kind`` 为 ``"so"``/``"file"``/``"dex"``，
    顺序与各分析器原实现一致（so → file → dex）。
    """
    matches: list[tuple[str, str, Evidence]] = []

    for so in so_names:
        key = so.lower()
        if key in so_basenames:
            matches.append((
                "so",
                f"so:{so}",
                Evidence(source="native", location=so_basenames[key], snippet=f"so={so}"),
            ))
            continue
        if not key.endswith(".so"):
            for base, path in so_basenames.items():
                if base.startswith(key):
                    matches.append((
                        "so",
                        f"so:{so}",
                        Evidence(source="native", location=path, snippet=f"so~={so}"),
                    ))
                    break

    files_list = list(files)
    if files_list:
        lowered_files = [(p, p.lower()) for p in file_paths]
        for feat in files_list:
            needle = feat.lower()
            for orig, low in lowered_files:
                if needle in low:
                    matches.append((
                        "file",
                        f"file:{feat}",
                        Evidence(source="resource", location=orig, snippet=f"file~={feat}"),
                    ))
                    break

    for prefix in dex_prefixes:
        for s in dex_strings:
            if prefix in s:
                matches.append((
                    "dex",
                    f"dex:{prefix}",
                    Evidence(source="dex", location=prefix, snippet=truncate(s, snippet_max)),
                ))
                break

    return matches


# ---------------------------------------------------------------------------
# 端点收集器（endpoints / js_bundle 共用）
# ---------------------------------------------------------------------------


@dataclass
class EndpointCollector:
    """累积去重的端点表：value -> Endpoint，evidences 合并。"""

    by_value: dict[str, Endpoint] = field(default_factory=dict)
    _ev_keys: dict[str, set[tuple[object, ...]]] = field(default_factory=dict)

    def add(
        self,
        value: str,
        kind: str,
        evidence: Evidence,
        *,
        is_cleartext: bool = False,
        is_private: bool = False,
    ) -> None:
        ep = self.by_value.get(value)
        if ep is None:
            ep = Endpoint(
                value=value,
                kind=kind,
                evidences=[],
                is_cleartext=is_cleartext,
                is_private=is_private,
            )
            self.by_value[value] = ep
            self._ev_keys[value] = set()
        else:
            # 标志位取并集（任一来源标明文/私网即视为明文/私网）。
            ep.is_cleartext = ep.is_cleartext or is_cleartext
            ep.is_private = ep.is_private or is_private

        ev_key = evidence_identity(evidence)
        if ev_key not in self._ev_keys[value]:
            self._ev_keys[value].add(ev_key)
            ep.evidences.append(evidence)

    def mark_tier(self, value: str, tier: str) -> None:
        """给已收集的端点写来源可信度档（C1，域名与 IP 通用）。多来源取最可信档（app 优先）。

        延迟导入 infra 的合并器，避免 _common 顶层依赖 infra。tier 写入
        Endpoint.enrichment["tier"]，leads 据此把非 infra 的域名/IP 降可信到"待核"。
        """
        ep = self.by_value.get(value)
        if ep is None:
            return
        from fxapk.core.infra import best_tier

        current = ep.enrichment.get("tier")
        ep.enrichment["tier"] = best_tier(current, tier) if current else tier

    def endpoints(self, order: dict[str, int]) -> list[Endpoint]:
        """稳定排序：按 order 给出的 kind 权重，再按 value。"""
        return sorted(
            self.by_value.values(),
            key=lambda e: (order.get(e.kind, 9), e.value),
        )


# ---------------------------------------------------------------------------
# 数据源采集（sdk_fingerprint / packing / payment 共用）
# ---------------------------------------------------------------------------


def collect_so_basenames(
    ctx: "AnalysisContext", analyzer_name: str
) -> dict[str, str]:
    """返回 {小写 basename: 原始路径}。包含 native_libs 与 list_files 中的 .so。"""
    result: dict[str, str] = {}
    try:
        libs = list(ctx.native_libs())
    except Exception:
        logger.exception("[%s] 读取 native_libs 失败", analyzer_name)
        libs = []
    try:
        files = list(ctx.list_files())
    except Exception:
        logger.exception("[%s] 读取 list_files 失败（用于 .so 采集）", analyzer_name)
        files = []

    for path in libs + files:
        if not isinstance(path, str):
            continue
        base = posixpath.basename(path.replace("\\", "/"))
        if base.lower().endswith(".so"):
            result.setdefault(base.lower(), path)
    return result


def collect_so_paths(ctx: "AnalysisContext", analyzer_name: str) -> list[str]:
    """所有 .so **完整路径**（native_libs + list_files 合并，去重、稳定排序）。

    与 :func:`collect_so_basenames` 的关键区别：**不按 basename 塌缩**。同名多 ABI 变体
    （``lib/arm64-v8a/libfoo.so`` 与 ``lib/armeabi-v7a/libfoo.so``）字节不同、sha256 不同，
    须各自保留；basename 塌缩会把它们并成一个、令家族反查漏掉部分构建（native_fingerprint 用本函数）。
    """
    seen: set[str] = set()
    out: list[str] = []
    for getter_name in ("native_libs", "list_files"):
        try:
            items = list(getattr(ctx, getter_name)())
        except Exception:
            logger.exception("[%s] 读取 %s 失败（.so 路径采集）", analyzer_name, getter_name)
            items = []
        for path in items:
            if not isinstance(path, str):
                continue
            if path.replace("\\", "/").lower().endswith(".so") and path not in seen:
                seen.add(path)
                out.append(path)
    return sorted(out)


def collect_file_paths(ctx: "AnalysisContext", analyzer_name: str) -> list[str]:
    """APK 内全部文件路径（仅保留 str 条目）。"""
    try:
        return [p for p in ctx.list_files() if isinstance(p, str)]
    except Exception:
        logger.exception("[%s] 读取 list_files 失败", analyzer_name)
        return []


#: 分析器 meta 里标记"本分析器的 DEX 字符串扫描被截断"的键。
#:
#: ★为什么必须进 meta 而不是只打日志：截断是最隐蔽的可见性缺口——分析器"跑成功了"、状态全绿，
#: 只是没扫完，于是"未发现某接口"完全可能只是它排在截断线之后。实测一个 100MB 样本上
#: **11 个分析器同时截断**，而此前只有 endpoints 把这个事实写进 meta；可见性层碰巧靠它感知到，
#: 一旦 endpoints 没截断而别的截断了就彻底沉默。日志不是数据面——digest / closure / AI 读不到日志。
#:
#: ★为什么不用模块级集合收集：分析器可能跑在**子进程**里（见 core/parallel.py），worker 只回传
#: (name, result, error)，模块级状态留在子进程随之丢弃。截断事实必须搭 AnalyzerResult 回来。
DEX_TRUNCATED_META_KEY = "dex_strings_truncated"


def collect_dex_strings(
    ctx: "AnalysisContext",
    analyzer_name: str,
    *,
    max_strings: int = _MAX_DEX_STRINGS,
    result: Any = None,
) -> tuple[bool, list[str]]:
    """收集 DEX 字符串（带上限）。返回 ``(是否成功遍历, 字符串列表)``。

    传入 ``result``（AnalyzerResult）时，截断会写 ``result.meta[DEX_TRUNCATED_META_KEY]=True``，
    让"没扫全"成为**数据**而非只是一行日志——见该常量处关于为何不能只打日志、也不能用模块级
    集合收集的说明。不传则行为不变（只告警），便于逐个分析器渐进接入。
    """
    from fxapk.core.dex_scan_index import resolve_dex_scan_index

    # 共享视图仅在上限为 int 时等价（流式 idx >= max_strings 对非整数上限按 ceil 生效）。
    # 原生源物化异常即本次"遍历失败"：按流式口径记录并返回，不再二次调用 dex_strings()。
    try:
        index = resolve_dex_scan_index(ctx) if isinstance(max_strings, int) else None
    except Exception:
        logger.exception("[%s] 遍历 dex_strings 失败", analyzer_name)
        return False, []
    if index is not None:
        truncated, view = index.view(max_strings)
        if truncated:
            logger.warning(
                "[%s] DEX 字符串超过上限 %d，截断扫描", analyzer_name, max_strings
            )
            meta = getattr(result, "meta", None)
            if isinstance(meta, dict):
                meta[DEX_TRUNCATED_META_KEY] = True
        return True, list(view)

    strings: list[str] = []
    try:
        for idx, s in enumerate(ctx.dex_strings()):
            if idx >= max_strings:
                logger.warning(
                    "[%s] DEX 字符串超过上限 %d，截断扫描", analyzer_name, max_strings
                )
                meta = getattr(result, "meta", None)
                if isinstance(meta, dict):
                    meta[DEX_TRUNCATED_META_KEY] = True
                break
            if isinstance(s, str) and s:
                strings.append(s)
    except Exception:
        logger.exception("[%s] 遍历 dex_strings 失败", analyzer_name)
        return False, strings
    return True, strings


# ---------------------------------------------------------------------------
# App 自有 .so 内容采样 / 字符串提取（re_toolkit 的 native 符号·串扫描等复用）
# ---------------------------------------------------------------------------

# 系统 / 引擎 / 常见三方库白名单（子串小写匹配）——扫描 .so 内容前排除，降 IO 与 FP。
# 注：native_obfuscation 有一份等价私有副本 `_BENIGN_SUBSTR`（历史原因），后续可统一到本处。
NATIVE_LIB_BENIGN_SUBSTR: frozenset[str] = frozenset(
    {
        "libc++_shared", "libc++.", "libc.so", "libm.so", "libz.so", "libdl.",
        "liblog.so", "libjsc", "libhermes", "libv8", "libflutter", "libmonosgen",
        "libmono", "libunity", "libil2cpp", "libreactnativejni", "libfbjni",
        "libfolly", "libskia", "libavcodec", "libavformat", "libavutil",
        "libcrypto", "libssl", "libopus", "libwebp", "libjpeg", "libpng",
        "libtensorflow", "libpytorch", "libtorch", "libglog", "libmarsxlog",
        "libwcdb", "libsqlite", "libcronet", "libmmkv",
    }
)

# .so 内容采样：≥4 连续可打印 ASCII 视为一条串；head/mid/tail 各一窗（超大 .so 不全量扫）。
_SO_STRING_RE = re.compile(rb"[\x20-\x7e]{4,}")
_SO_SCAN_WINDOW = 256 * 1024
_SO_SCAN_MAX_LIBS = 60
_SO_STREAM_MAX_LIB_BYTES = 64 * 1024 * 1024
_SO_STREAM_MAX_TOTAL_BYTES = 256 * 1024 * 1024


def app_so_paths(
    ctx: "AnalysisContext",
    analyzer_name: str,
    *,
    max_libs: int = _SO_SCAN_MAX_LIBS,
    stats: dict[str, int] | None = None,
) -> list[str]:
    """枚举 App 自有（非白名单）``.so`` 路径，保序去重，上限 ``max_libs``。绝不抛。"""
    seen: dict[str, None] = {}
    list_failed = False
    try:
        libs = list(ctx.native_libs() or [])
    except Exception:
        list_failed = True
        logger.exception("[%s] 读取 native_libs 失败（app .so 枚举）", analyzer_name)
        libs = []
    try:
        files = list(ctx.list_files() or [])
    except Exception:
        list_failed = True
        logger.exception("[%s] 读取 list_files 失败（app .so 枚举）", analyzer_name)
        files = []
    if stats is not None and list_failed and not libs and not files:
        stats["list_failed"] = 1
    for p in libs + files:
        if isinstance(p, str) and p.lower().endswith(".so"):
            seen.setdefault(p, None)
    from fxapk.core.appframework import is_app_own_code

    eligible: list[str] = []
    for p in seen:
        base = posixpath.basename(p.replace("\\", "/")).lower()
        if not is_app_own_code(base) and any(b in base for b in NATIVE_LIB_BENIGN_SUBSTR):
            continue
        eligible.append(p)
    if stats is not None and len(eligible) > max_libs:
        stats["files_truncated"] = len(eligible) - max_libs
    return eligible[:max_libs]


def _sample_so(data: bytes, window: int) -> bytes:
    """取 head/mid/tail 三窗（超大 .so 不全量扫；覆盖 .dynstr/.rodata/.comment/.symtab 常见落点）。"""
    n = len(data)
    if n <= 3 * window:
        return data
    mid = n // 2
    return data[:window] + data[mid : mid + window] + data[-window:]


sample_so_bytes = _sample_so


def _discard(fp: "object", n: int, tally: list[int] | None = None) -> int:
    """从 forward-only 流丢弃至多 n 字节，返回实际读穿的解压字节数。

    传入 ``tally`` 时逐块累计到 ``tally[0]``：中途抛异常，已读穿的字节也不会从调用方的计量里丢失。
    """
    remaining = max(0, n)
    consumed = 0
    while remaining > 0:
        chunk = fp.read(min(remaining, 1 << 16))  # type: ignore[attr-defined]
        if not chunk:
            break
        consumed += len(chunk)
        if tally is not None:
            tally[0] += len(chunk)
        remaining -= len(chunk)
    return consumed


def _read_so_windows_bounded(
    zip_path: str,
    entry: str,
    window: int,
    *,
    max_lib_bytes: int,
    remaining_budget: int,
) -> tuple[bytes | None, str | None, int]:
    """有界流式读取 zip 内 .so 的 head/mid/tail 三窗，严格计量实际解压字节并受单库与总预算双重约束。

    返回 ``(sample_bytes, terminal_gap, consumed_bytes)``：
    - ``terminal_gap == "fallback"`` 表示非 zip 或压缩算法需回退至 ``read_member_bounded``；
    - ``terminal_gap in {"oversize_skipped", "budget_exhausted"}`` 表示已确证超限，严禁再回退整读！
    """
    from fxapk.core.apk import _MAX_DECOMPRESSED_FILE_BYTES

    hard_cap = min(max_lib_bytes, _MAX_DECOMPRESSED_FILE_BYTES)
    if remaining_budget <= 0:
        return None, "budget_exhausted", 0
    consumed = 0
    try:
        with zipfile.ZipFile(zip_path) as zf:
            info = zf.getinfo(entry)
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                return None, "fallback", 0
            size = info.file_size
            if size < 0:
                return None, "read_failed", 0
            if size > hard_cap:
                return None, "oversize_skipped", 0
            if size > remaining_budget:
                return None, "budget_exhausted", 0
            with zf.open(entry) as fp:
                if size <= 3 * window:
                    probe_cap = min(hard_cap, remaining_budget, 3 * window) + 1
                    buf = fp.read(probe_cap)
                    consumed = len(buf)
                    if consumed > hard_cap:
                        return None, "oversize_skipped", consumed
                    if consumed > remaining_budget:
                        return None, "budget_exhausted", consumed
                    if consumed > size:
                        # 伪造小 file_size 膨胀条目：继续验证是否超单库或总预算，否则按实读三窗采样。
                        extra_cap = min(hard_cap, remaining_budget) - consumed + 1
                        more = fp.read(max(1, extra_cap))
                        consumed += len(more)
                        full = buf + more
                        if consumed > hard_cap:
                            return None, "oversize_skipped", consumed
                        if consumed > remaining_budget:
                            return None, "budget_exhausted", consumed
                        return _sample_so(full, window), None, consumed
                    return buf, None, consumed

                head = fp.read(window)
                consumed += len(head)
                mid_start = size // 2
                skipped = [0]
                try:
                    _discard(fp, mid_start - len(head), skipped)
                finally:
                    # 丢弃途中抛异常时，已读穿的字节同样计入（逐块累计，不随异常丢失）。
                    consumed += skipped[0]
                mid = fp.read(window)
                consumed += len(mid)
                skipped = [0]
                try:
                    _discard(fp, (size - window) - (mid_start + len(mid)), skipped)
                finally:
                    # 丢弃途中抛异常时，已读穿的字节同样计入（逐块累计，不随异常丢失）。
                    consumed += skipped[0]
                tail = fp.read(window)
                consumed += len(tail)
                probe = fp.read(1)
                if probe:
                    consumed += len(probe)
                    if consumed > hard_cap:
                        return None, "oversize_skipped", consumed
                    if consumed > remaining_budget:
                        return None, "budget_exhausted", consumed
                    return None, "fallback", consumed
                if consumed < size:
                    return None, "fallback", consumed
                return head + mid + tail, None, consumed
    except KeyError:
        return None, "fallback", 0
    except Exception:
        logger.debug("[so] 流式三窗读失败，回退有界读：%s!%s", zip_path, entry, exc_info=True)
        return None, "fallback", consumed


def _read_so_windows(zip_path: str, entry: str, window: int) -> bytes | None:
    """兼容包装：按默认单库上限流式读取三窗，失败或超限返回 None。"""
    sample, gap, _consumed = _read_so_windows_bounded(
        zip_path,
        entry,
        window,
        max_lib_bytes=_SO_STREAM_MAX_LIB_BYTES,
        remaining_budget=_SO_STREAM_MAX_TOTAL_BYTES,
    )
    return sample if gap is None else None


def collect_app_so_string_blobs(
    ctx: "AnalysisContext",
    analyzer_name: str,
    *,
    max_libs: int = _SO_SCAN_MAX_LIBS,
    window: int = _SO_SCAN_WINDOW,
    max_lib_bytes: int = _SO_STREAM_MAX_LIB_BYTES,
    max_total_bytes: int = _SO_STREAM_MAX_TOTAL_BYTES,
    stats: dict[str, int] | None = None,
) -> list[tuple[str, str]]:
    """读 App 自有 ``.so``（采样），受单库与流式总解压预算双重约束，返回 ``[(so路径, 串坨)]``。"""
    blobs: list[tuple[str, str]] = []
    zip_path = getattr(ctx, "apk_path", "") or ""
    budget = max_total_bytes
    oversize = 0
    read_failed = 0
    budget_hit = False
    paths = app_so_paths(ctx, analyzer_name, max_libs=max_libs, stats=stats)
    for path in paths:
        if budget <= 0:
            budget_hit = True
            logger.info("[%s] .so 流式采样累计解压达预算上限 %d，跳过剩余库", analyzer_name, max_total_bytes)
            break
        sample: bytes | None = None
        if zip_path:
            sample, gap, consumed = _read_so_windows_bounded(
                zip_path,
                path,
                window,
                max_lib_bytes=max_lib_bytes,
                remaining_budget=budget,
            )
            budget -= consumed
            if gap == "oversize_skipped":
                oversize += 1
                continue
            if gap == "budget_exhausted":
                budget_hit = True
                logger.info("[%s] .so 流式采样达总预算 %d，停止", analyzer_name, max_total_bytes)
                break
            if gap == "read_failed":
                read_failed += 1
                continue
        if sample is None:
            data, gap, consumed = read_member_bounded(
                ctx,
                analyzer_name,
                path,
                max_bytes=max_lib_bytes,
                remaining_budget=budget,
            )
            budget -= consumed
            if gap == "oversize_skipped":
                oversize += 1
                continue
            if gap == "budget_exhausted":
                budget_hit = True
                logger.info("[%s] .so 有界采样达总预算 %d，停止", analyzer_name, max_total_bytes)
                break
            if gap == "read_failed":
                read_failed += 1
                continue
            if not data:
                continue
            try:
                sample = _sample_so(data, window)
            except Exception:
                read_failed += 1
                logger.exception("[%s] 采样 .so 失败：%s", analyzer_name, path)
                continue
        try:
            blob = b"\n".join(_SO_STRING_RE.findall(sample)).decode("ascii", "replace").lower()
        except Exception:
            read_failed += 1
            logger.exception("[%s] 提取 .so 字符串失败：%s", analyzer_name, path)
            continue
        if blob:
            blobs.append((path, blob))
    if stats is not None:
        if oversize:
            stats["oversize_skipped"] = oversize
        if read_failed:
            stats["read_failed"] = read_failed
        if budget_hit:
            stats["budget_exhausted"] = 1
    return blobs


def present_tokens(tokens: set[str], strings: Iterable[str]) -> set[str]:
    """一次扫描收集 ``strings`` 中按**标识符边界**出现的 token 集合。

    性能：替代「每 token 各自全量扫」（O(串×token)）为「合并正则单遍扫」（O(串)）。用标识符边界
    lookaround ``(?<![A-Za-z0-9_])…(?![A-Za-z0-9_])`` 精确复刻逐 token 的词边界匹配语义（含 token
    自带非标识符字符的情形——其边界判定天然成立）；命中即从待找集合移除、全部找到即早停。
    sms_forwarding / self_hosted_im 等的 dex token 存在性判定共用本实现。
    """
    toks = [t for t in tokens if t]
    if not toks:
        return set()
    pat = re.compile(
        r"(?<![A-Za-z0-9_])(?:"
        + "|".join(re.escape(t) for t in sorted(toks, key=len, reverse=True))
        + r")(?![A-Za-z0-9_])"
    )
    present: set[str] = set()
    remaining = set(toks)
    for s in strings:
        if not remaining:
            break
        for m in pat.finditer(s):
            tok = m.group(0)
            if tok in remaining:
                present.add(tok)
                remaining.discard(tok)
    return present

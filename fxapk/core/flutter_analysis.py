"""Optional static Flutter stage. Core does not import the implementation package."""

from __future__ import annotations

import ipaddress
import logging
import re
from typing import Any
from urllib.parse import urlsplit

from fxapk.core.models import Endpoint, Evidence, endpoint_value_matches_kind, evidence_source_is_direct
from fxapk.core.textutil import host_is_private
from fxapk.plugins.registry import discover_plugins

logger = logging.getLogger(__name__)

META_WRITE_OWNER = "core.flutter_analysis"
META_WRITE_CATEGORIES = {"flutter_analysis": "coverage"}
META_WRITE_KEYS = frozenset(META_WRITE_CATEGORIES)
_MAX_BUSINESS_TERMS = 128
_ADMITTED_PARTIAL_MODES = frozenset({"aot_static_only"})
_ADMITTED_PARTIAL_OUTER_REASON = "toolchain_not_configured_aot_static_fallback"
_LIBAPP_ARM64 = "lib/arm64-v8a/libapp.so"
_IOS_APP_FRAMEWORK_RE = re.compile(r"^Payload/[^/]+\.app/Frameworks/App\.framework/App\Z")
_IOS_FLUTTER_ENGINE_RE = re.compile(r"^Payload/[^/]+\.app/Frameworks/Flutter\.framework/Flutter\Z")
#: Windows 桌面 Flutter：Dart AOT ``<root>/data/app.so`` 与引擎 ``<root>/flutter_windows.dll`` 同级。
_WINDOWS_APP_SO_RE = re.compile(r"^(?:[^/]+/)*data/app\.so\Z")
_WINDOWS_ENGINE = "flutter_windows.dll"
_HEURISTIC_PARTIAL_REASONS = {"ios": "ios_isolate_heuristic_scan", "windows": "windows_isolate_heuristic_scan"}


def _select_windows_flutter_app_member(ctx: Any) -> str | None:
    """唯一一对 ``<root>/data/app.so`` + ``<root>/flutter_windows.dll``；不唯一不猜。仅 Windows ZIP 输入。"""
    apk_path = getattr(ctx, "apk_path", "")
    if not isinstance(apk_path, str) or not apk_path.lower().endswith(".zip"):
        return None
    files = {p for p in ctx.list_files() if isinstance(p, str)}
    paired = [m for m in files if _WINDOWS_APP_SO_RE.fullmatch(m) and m[: -len("data/app.so")] + _WINDOWS_ENGINE in files]
    return paired[0] if len(paired) == 1 else None


def _select_ios_flutter_app_member(ctx: Any) -> str | None:
    """Select the single paired ``Payload/<App>.app/Frameworks/App.framework/App`` from ``ctx``."""
    files_list = [p for p in ctx.list_files() if isinstance(p, str)]
    files_set = set(files_list)
    suffix = "Frameworks/App.framework/App"
    engine_suffix = "Frameworks/Flutter.framework/Flutter"
    read_fn = getattr(ctx, "read_file", None)
    if callable(read_fn):
        import json as _json

        blob = read_fn(".fxapk-internal/ios_bundle.json")
        if isinstance(blob, (bytes, bytearray)) and blob:
            try:
                parsed = _json.loads(bytes(blob).decode("utf-8"))
            except (UnicodeDecodeError, ValueError, TypeError) as exc:
                logger.debug("Failed to read iOS bundle index for Flutter member binding (%s)", type(exc).__name__)
                parsed = None
            if isinstance(parsed, dict):
                app_root = parsed.get("app_root")
                if isinstance(app_root, str) and app_root:
                    cand_app = app_root + suffix
                    cand_eng = app_root + engine_suffix
                    if (
                        _IOS_APP_FRAMEWORK_RE.fullmatch(cand_app) is not None
                        and cand_app in files_set
                        and cand_eng in files_set
                    ):
                        return cand_app
    for app_m in sorted(p for p in files_set if _IOS_APP_FRAMEWORK_RE.fullmatch(p) is not None):
        if (app_m[: -len(suffix)] + engine_suffix) in files_set:
            return app_m
    return None


def _is_allowed_flutter_member(member: object, platform: str) -> bool:
    if not isinstance(member, str):
        return False
    if platform == "ios":
        return _IOS_APP_FRAMEWORK_RE.fullmatch(member) is not None
    if platform == "windows":
        return _WINDOWS_APP_SO_RE.fullmatch(member) is not None
    return member == _LIBAPP_ARM64
_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z")
_ASCII_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_VALID_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9]{1,59})$")
_PRIVATE_HOST_EXACT = frozenset({"localhost", "localhost.localdomain", "home.arpa"})
_PRIVATE_HOST_SUFFIXES = (".localhost", ".local", ".localdomain", ".lan", ".internal", ".home.arpa")
_SYNTHETIC_TEST_IP_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)
_SDK_EXCLUDED_HOSTS = frozenset({
    "dart.dev",
    "flutter.dev",
    "pub.dev",
    "dartlang.org",  # leak-scan: allow Flutter 伴生主机过滤 Dart SDK 样板域
    "w3.org",
    "schemas.android.com",
    "ns.adobe.com",  # leak-scan: allow Flutter 伴生主机过滤 Adobe XMP 命名空间域
    "xml.org",  # leak-scan: allow Flutter 伴生主机过滤 XML 标准命名空间域
    "unicode.org",  # leak-scan: allow Flutter 伴生主机过滤 Unicode ICU 样板域
    "iana.org",
    "skia.org",  # leak-scan: allow Flutter 伴生主机过滤 Skia 渲染引擎样板域
    "chromium.org",  # leak-scan: allow Flutter 伴生主机过滤 Chromium 引擎样板域
})
_SDK_GITHUB_PREFIXES = ("/flutter", "/dart-lang")


def _is_private_domain(host: str) -> bool:
    if host in _PRIVATE_HOST_EXACT or host.endswith(_PRIVATE_HOST_SUFFIXES):
        return True
    return host_is_private(host)


def _is_excluded_sdk_url(host: str, path: str) -> bool:
    for sdk_host in _SDK_EXCLUDED_HOSTS:
        if host == sdk_host or host.endswith("." + sdk_host):
            return True
    if host == "github.com":
        low_path = path.lower()
        for prefix in _SDK_GITHUB_PREFIXES:
            if low_path == prefix or low_path.startswith(prefix + "/"):
                return True
    return False


def _is_synthetic_test_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(addr in net for net in _SYNTHETIC_TEST_IP_NETS)


def _extract_url_host_spec(url: str) -> tuple[str, str, bool] | None:
    """Extract canonical ``(host, kind, is_private)`` for public/synthetic companion endpoints."""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    if parsed.scheme.lower() not in {"http", "https", "ws", "wss"} or not parsed.netloc:
        return None
    if not parsed.netloc.isascii():
        return None
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        return None
    try:
        _ = parsed.port
    except ValueError:
        return None
    raw_host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not raw_host or not raw_host.isascii():
        return None
    try:
        addr = ipaddress.ip_address(raw_host)
    except ValueError:
        if "." not in raw_host or not endpoint_value_matches_kind(raw_host, "domain"):
            return None
        labels = raw_host.split(".")
        if any(_ASCII_HOST_LABEL_RE.fullmatch(label) is None for label in labels):
            return None
        if _VALID_TLD_RE.fullmatch(labels[-1]) is None:
            return None
        if _is_private_domain(raw_host):
            return None
        if _is_excluded_sdk_url(raw_host, parsed.path):
            return None
        return raw_host, "domain", False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        host = f"::ffff:{addr.ipv4_mapped}"
        check_addr: ipaddress.IPv4Address | ipaddress.IPv6Address = addr.ipv4_mapped
    else:
        host = str(addr)
        check_addr = addr
    if not endpoint_value_matches_kind(host, "ip"):
        return None
    if check_addr.is_multicast:
        return None
    if not _is_synthetic_test_ip(check_addr) and (
        not check_addr.is_global
        or check_addr.is_private
        or check_addr.is_loopback
        or check_addr.is_link_local
        or check_addr.is_unspecified
        or check_addr.is_reserved
    ):
        return None
    return host, "ip", False


def _derive_companion_host_endpoints(
    endpoints: list[Endpoint],
    existing_endpoints: list[Endpoint],
) -> list[Endpoint]:
    """Derive deduplicated companion domain/ip Endpoints from Flutter static URL endpoints."""
    existing_keys: set[tuple[str, str]] = set()
    for ep in existing_endpoints:
        if ep.kind in {"domain", "ip"} and ep.value:
            existing_keys.add((ep.value.strip().lower().rstrip("."), ep.kind))
    for ep in endpoints:
        if ep.kind in {"domain", "ip"} and ep.value:
            existing_keys.add((ep.value.strip().lower().rstrip("."), ep.kind))
    companions: dict[tuple[str, str], Endpoint] = {}
    for ep in endpoints:
        if ep.kind != "url" or not ep.value or not ep.evidences:
            continue
        spec = _extract_url_host_spec(ep.value)
        if spec is None:
            continue
        host, kind, is_private = spec
        key = (host, kind)
        if key in existing_keys:
            continue
        companion = companions.get(key)
        if companion is None:
            companions[key] = Endpoint(
                value=host,
                kind=kind,
                is_private=is_private,
                evidences=list(ep.evidences),
            )
        else:
            for ev in ep.evidences:
                if ev not in companion.evidences and len(companion.evidences) < 20:
                    companion.evidences.append(ev)
    return list(companions.values())


def _nonneg_int(value: object, default: int) -> int:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return default


def _strip_rejected_metadata(
    metadata: dict[str, Any],
    *,
    reason: str | None = None,
    force_failed_status: bool = False,
) -> dict[str, Any]:
    cleaned = {key: value for key, value in metadata.items() if key != "business_terms"}
    if force_failed_status or cleaned.get("status") == "ok":
        original_status = cleaned.get("status")
        if isinstance(original_status, str) and original_status != "failed":
            cleaned["rejected_status"] = original_status
        cleaned["status"] = "failed"
    if reason is not None:
        cleaned["reason"] = reason
    cleaned["runtime_observed"] = False
    cleaned["admitted"] = False
    return cleaned


def _validate_static_endpoints(
    endpoints: list[Endpoint],
    *,
    expected_apk_sha256: str,
    expected_libapp_sha256: str | None,
    require_partial_fallback_provenance: bool,
    platform: str = "android",
    expected_member: str | None = None,
) -> bool:
    """Validate Flutter stage endpoints remain non-direct static evidence with unique coordinates."""
    seen_locations: set[tuple[str, str]] = set()
    seen_locators: set[tuple[str, str, int, int, str, int]] = set()
    for ep in endpoints:
        if not ep.evidences:
            return False
        for ev in ep.evidences:
            if not isinstance(ev, Evidence):
                return False
            if evidence_source_is_direct(ev.source):
                return False
            if ev.observed_at is not None:
                return False
            prov = ev.provenance
            if not isinstance(prov, dict):
                return False
            if prov.get("runtime_observed") is True:
                return False
            if expected_member is not None and not require_partial_fallback_provenance:
                raw_loc = ev.locator
                if isinstance(raw_loc, dict) and "member" in raw_loc and raw_loc.get("member") != expected_member:
                    return False
            if require_partial_fallback_provenance:
                src_norm = ev.source.strip().casefold()
                if src_norm != "derived-native":
                    return False
                if ev.reachability != "unknown":
                    return False
                if not isinstance(ev.location, str) or not ev.location.strip():
                    return False
                if prov.get("runtime_observed") is not False:
                    return False
                expected_basis = "heuristic_static" if platform in _HEURISTIC_PARTIAL_REASONS else "derived_static"
                if prov.get("mode") != "aot_static_only" or prov.get("basis") != expected_basis:
                    return False
                if prov.get("apk_sha256") != expected_apk_sha256:
                    return False
                if not expected_libapp_sha256 or prov.get("binary_sha256") != expected_libapp_sha256:
                    return False
                loc = ev.locator
                if not isinstance(loc, dict) or not loc:
                    return False
                if not _is_allowed_flutter_member(loc.get("member"), platform):
                    return False
                if expected_member is not None:
                    if loc.get("member") != expected_member:
                        return False
                    if not (
                        ev.location == expected_member
                        or ev.location.startswith((f"{expected_member}@", f"{expected_member}:", f"{expected_member}#"))
                    ):
                        return False
                if type(loc.get("string_index")) is not int or loc["string_index"] < 0:
                    return False
                if type(loc.get("elf_offset")) is not int or loc["elf_offset"] < 0:
                    return False
                if not isinstance(loc.get("encoding"), str) or not loc["encoding"].strip():
                    return False
                if type(loc.get("char_offset")) is not int or loc["char_offset"] < 0:
                    return False
                key = (src_norm, ev.location)
                if key in seen_locations:
                    return False
                seen_locations.add(key)
                loc_key = (
                    src_norm,
                    str(loc["member"]),
                    int(loc["string_index"]),
                    int(loc["elf_offset"]),
                    str(loc["encoding"]).strip(),
                    int(loc["char_offset"]),
                )
                if loc_key in seen_locators:
                    return False
                seen_locators.add(loc_key)
    return True


def _is_contradictory_ok_metadata(metadata: dict[str, Any]) -> bool:
    """Reject static-fallback or partial receipts masquerading with outer status='ok'."""
    if metadata.get("mode") in _ADMITTED_PARTIAL_MODES:
        return True
    if metadata.get("reason") == _ADMITTED_PARTIAL_OUTER_REASON:
        return True
    aot_static = metadata.get("aot_static")
    if isinstance(aot_static, dict) and aot_static.get("status") != "ok":
        return True
    return False


def _validated_partial_libapp_sha256(
    metadata: dict[str, Any], *, platform: str = "android", expected_member: str | None = None
) -> str | None:
    """Restrict auto-mode partial admission strictly to consistent outer+nested fallback contracts."""
    if metadata.get("schema_version") != "fxapk-flutter/1":
        return None
    if metadata.get("admitted") is False or metadata.get("runtime_observed") is not False:
        return None
    if metadata.get("mode") not in _ADMITTED_PARTIAL_MODES:
        return None
    if metadata.get("reason") != _ADMITTED_PARTIAL_OUTER_REASON:
        return None
    aot_static = metadata.get("aot_static")
    expected_reason = _HEURISTIC_PARTIAL_REASONS.get(platform, "canonical_isolate_only")
    if (
        not isinstance(aot_static, dict)
        or aot_static.get("available") is not True
        or aot_static.get("status") != "partial"
        or aot_static.get("reason") != expected_reason
    ):
        return None
    source = metadata.get("source")
    libapp = source.get("libapp") if isinstance(source, dict) else None
    if not isinstance(libapp, dict) or not _is_allowed_flutter_member(libapp.get("member"), platform):
        return None
    if expected_member is not None and libapp.get("member") != expected_member:
        return None
    libapp_sha = libapp.get("sha256")
    if not isinstance(libapp_sha, str) or not _HEX64_RE.fullmatch(libapp_sha):
        return None
    return libapp_sha


def run_flutter_stage(state: Any) -> None:
    mode = state.config.flutter
    if mode not in {"auto", "off", "required"}:
        raise ValueError("invalid_flutter_mode")
    if state.platform not in {"android", "ios", "windows"}:
        return
    ios_dir_unsupported = False
    selected_ios_member: str | None = None
    if state.platform == "ios":
        apk_path_raw = getattr(state.ctx, "apk_path", "")
        if not isinstance(apk_path_raw, str) or not apk_path_raw.strip():
            if mode != "required":
                return
            identified = False
            ios_dir_unsupported = True
        else:
            selected_ios_member = _select_ios_flutter_app_member(state.ctx)
            identified = selected_ios_member is not None
    elif state.platform == "windows":
        # 变量名沿用：下游对“钉死成员”的核验对 iOS 与 Windows 相同。
        selected_ios_member = _select_windows_flutter_app_member(state.ctx)
        identified = selected_ios_member is not None
    else:
        framework = state.meta.get("app_framework", {})
        own = framework.get("own_code_libs", []) if isinstance(framework, dict) else []
        identified = isinstance(framework, dict) and framework.get("identified") and (framework.get("name") == "flutter" or "libapp.so" in own)
    if not identified and mode != "required":
        return
    admitted_statuses = {"ok"} if mode == "required" else {"ok", "partial"}
    admitted = False
    skip_reason = "disabled" if mode == "off" else ("ios_directory_unsupported" if ios_dir_unsupported else "not_flutter")
    metadata: dict[str, Any] = {"schema_version": "fxapk-flutter/1", "status": "skipped",
                                "reason": skip_reason, "runtime_observed": False}
    if identified and mode != "off":
        plugins, statuses = discover_plugins(("flutter",))
        plugin = next((p for p in plugins if p.name == "flutter"), None)
        if plugin is None:
            status = next((s for s in statuses if s["name"] == "flutter"), {})
            metadata.update(status="unavailable", reason=status.get("reason") or "plugin_not_installed")
        else:
            expected = getattr(state.ctx, "sample_sha256", "")
            if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
                metadata.update(status="unavailable", reason="snapshot_identity_missing")
            else:
                try:
                    req_payload: dict[str, Any] = {
                        "apk": state.ctx.apk_path, "out_dir": state.config.out_dir,
                        "toolchain": state.config.flutter_toolchain, "timeout": state.config.flutter_timeout,
                        "expected_apk_sha256": expected,
                    }
                    if state.platform != "android":
                        req_payload["platform"] = state.platform
                    if selected_ios_member is not None:
                        req_payload["expected_app_member"] = selected_ios_member
                    result = plugin.run_static(req_payload)
                    metadata = result["metadata"]
                    endpoints = result["endpoints"]
                    if not isinstance(metadata, dict) or metadata.get("status") not in {"ok", "failed", "partial", "unavailable"}:
                        raise ValueError("invalid_flutter_result")
                    if not isinstance(endpoints, list) or not all(isinstance(e, Endpoint) for e in endpoints):
                        raise ValueError("invalid_flutter_endpoints")
                    if metadata["status"] in admitted_statuses:
                        source = metadata.get("source")
                        is_partial = metadata["status"] == "partial"
                        partial_libapp_sha = (
                            _validated_partial_libapp_sha256(
                                metadata, platform=state.platform, expected_member=selected_ios_member
                            )
                            if is_partial
                            else None
                        )
                        if not isinstance(source, dict) or source.get("apk_sha256") != expected:
                            metadata = {"schema_version": "fxapk-flutter/1", "status": "failed",
                                        "reason": "apk_identity_mismatch", "runtime_observed": False}
                        elif (
                            state.platform in ("ios", "windows")
                            and selected_ios_member is not None
                            and isinstance(source.get("libapp"), dict)
                            and source["libapp"].get("member") != selected_ios_member
                        ):
                            metadata = _strip_rejected_metadata(
                                metadata,
                                reason="flutter_member_mismatch",
                                force_failed_status=True,
                            )
                        elif metadata.get("admitted") is False or metadata.get("runtime_observed") is True:
                            metadata = _strip_rejected_metadata(
                                metadata,
                                reason="flutter_result_not_admitted",
                                force_failed_status=True,
                            )
                        elif not is_partial and _is_contradictory_ok_metadata(metadata):
                            metadata = _strip_rejected_metadata(
                                metadata,
                                reason="contradictory_flutter_receipt",
                                force_failed_status=True,
                            )
                        elif is_partial and partial_libapp_sha is None:
                            metadata = _strip_rejected_metadata(
                                metadata,
                                reason="unsupported_partial_result",
                                force_failed_status=True,
                            )
                        elif not _validate_static_endpoints(
                            endpoints,
                            expected_apk_sha256=expected,
                            expected_libapp_sha256=partial_libapp_sha,
                            require_partial_fallback_provenance=is_partial,
                            platform=state.platform,
                            expected_member=selected_ios_member,
                        ):
                            metadata = _strip_rejected_metadata(
                                metadata,
                                reason="invalid_endpoint_provenance",
                                force_failed_status=True,
                            )
                        else:
                            metadata = dict(metadata)
                            metadata["runtime_observed"] = False
                            if (
                                is_partial
                                or "business_terms" in metadata
                                or "aot_unicode" in metadata
                            ):
                                raw_terms = metadata.get("business_terms")
                                all_clean_terms = (
                                    [
                                        term.strip()
                                        for term in raw_terms
                                        if isinstance(term, str) and term.strip()
                                    ]
                                    if isinstance(raw_terms, list)
                                    else []
                                )
                                clean_terms = all_clean_terms[:_MAX_BUSINESS_TERMS]
                                raw_aot_static = metadata.get("aot_static")
                                aot_static = dict(raw_aot_static) if isinstance(raw_aot_static, dict) else None
                                url_total_matched = max(
                                    len(endpoints),
                                    _nonneg_int(metadata.get("url_total_matched"), len(endpoints)),
                                    _nonneg_int(
                                        aot_static.get("url_total_matched") if aot_static is not None else None,
                                        len(endpoints),
                                    ),
                                )
                                url_budget_truncated = (
                                    bool(metadata.get("url_budget_truncated"))
                                    or bool(aot_static.get("url_budget_truncated") if aot_static is not None else False)
                                    or url_total_matched > len(endpoints)
                                )
                                term_total_matched = max(
                                    len(all_clean_terms),
                                    _nonneg_int(metadata.get("business_term_total_matched"), len(all_clean_terms)),
                                    _nonneg_int(
                                        aot_static.get("business_term_total_matched") if aot_static is not None else None,
                                        len(all_clean_terms),
                                    ),
                                )
                                term_budget_truncated = (
                                    bool(metadata.get("business_term_budget_truncated"))
                                    or bool(
                                        aot_static.get("business_term_budget_truncated")
                                        if aot_static is not None
                                        else False
                                    )
                                    or len(all_clean_terms) > len(clean_terms)
                                    or term_total_matched > len(clean_terms)
                                )
                                metadata["business_terms"] = clean_terms
                                metadata["extracted_url_count"] = len(endpoints)
                                metadata["url_total_matched"] = url_total_matched
                                metadata["url_budget_truncated"] = url_budget_truncated
                                metadata["business_term_count"] = len(clean_terms)
                                metadata["business_term_total_matched"] = term_total_matched
                                metadata["business_term_budget_truncated"] = term_budget_truncated
                                if aot_static is not None:
                                    aot_static["url_count"] = len(endpoints)
                                    aot_static["url_total_matched"] = url_total_matched
                                    aot_static["url_budget_truncated"] = url_budget_truncated
                                    aot_static["business_term_count"] = len(clean_terms)
                                    aot_static["business_term_total_matched"] = term_total_matched
                                    aot_static["business_term_budget_truncated"] = term_budget_truncated
                                    metadata["aot_static"] = aot_static
                                raw_gaps = metadata.get("coverage_gaps")
                                gaps = (
                                    [g for g in raw_gaps if isinstance(g, str) and g]
                                    if isinstance(raw_gaps, list)
                                    else []
                                )
                                partial_gap = _HEURISTIC_PARTIAL_REASONS.get(
                                    state.platform, "canonical_isolate_only"
                                )
                                if is_partial and partial_gap not in gaps:
                                    gaps.append(partial_gap)
                                trunc_gap = (
                                    "windows_scan_budget_truncated" if state.platform == "windows"
                                    else "ios_scan_budget_truncated"
                                )
                                if (
                                    aot_static is not None
                                    and aot_static.get("scan_truncated")
                                    and trunc_gap not in gaps
                                ):
                                    gaps.append(trunc_gap)
                                if url_budget_truncated and "url_budget_truncated" not in gaps:
                                    gaps.append("url_budget_truncated")
                                if term_budget_truncated and "business_term_budget_truncated" not in gaps:
                                    gaps.append("business_term_budget_truncated")
                                if gaps:
                                    metadata["coverage_gaps"] = gaps
                                if not isinstance(metadata.get("aot_unicode"), dict):
                                    metadata["aot_unicode"] = {
                                        "status": "unavailable",
                                        "reason": "not_reported",
                                    }
                            companion_endpoints = _derive_companion_host_endpoints(endpoints, state.endpoints)
                            state.endpoints.extend(endpoints)
                            state.endpoints.extend(companion_endpoints)
                            admitted = True
                    else:
                        metadata = _strip_rejected_metadata(metadata)
                except Exception as exc:  # noqa: BLE001 - optional plugin failure must preserve other analyzers
                    logger.warning("Flutter plugin execution failed (%s)", type(exc).__name__)
                    metadata = {"schema_version": "fxapk-flutter/1", "status": "failed", "reason": "plugin_execution_failed", "runtime_observed": False}
    state.meta["flutter_analysis"] = metadata
    if mode != "off":
        state.analyzer_status.append({
            "name": "flutter",
            "status": "ran" if admitted else "error",
            "reason": metadata.get("reason", ""),
        })

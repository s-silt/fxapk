"""Dual-plane sideload correlation engine (M3).

Pure zero-IO assessment kernel shared by ``fetch_intake.run()`` and
``fxapk recognize sideload``. Combines:
1. M1 dual-layer trust & cryptographic APK v2/v3 exemption gate;
2. Three-level attribution binding (L1_DELIVERY_HASH_VERIFIED,
   L2_EMBEDDED_ORIGIN_VERIFIED, L3_DECLARED_UNVERIFIED, NONE);
3. Schema 2.0 ``int64`` dual-head (``primary`` / ``review``) fixed-point
   evaluation via ``fxapk.calibration.artifact``.
"""

from __future__ import annotations

import functools
import hmac
import importlib.resources
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fxapk.calibration.artifact import (
    UnifiedArtifact,
    load_calibrated_weights,
    score as score_unified,
)
from fxapk.core import tld_policy
from fxapk.core._sideload_web_rules import extract_handoff_sideload_signals
from fxapk.core.apk_sig_verify import ApkSignatureVerification
from fxapk.core.sideload_trust import (
    InstallSourceReceipt,
    SideloadTrustDecision,
    TrustedSignerBaseline,
    evaluate_sideload_trust,
)

SIDELOAD_ASSESSMENT_ITEM_SCHEMA: str = "fxapk.sideload-assessment-item.v1"
DEFAULT_WEIGHTS_FILENAME: str = "sideload_dual_plane_weights.v1.json"
_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z")

MAX_CORRELATOR_ENDPOINTS: int = 4096
MAX_UNIQUE_ORIGIN_EVALS: int = 512
MAX_CORRELATOR_FINDINGS: int = 4096
MAX_CORRELATOR_LEADS: int = 4096
MAX_CORRELATOR_PERMS: int = 512
MAX_HANDOFF_ITEMS: int = 512
MAX_MATCHED_ORIGINS: int = 64

# Canonical feature index mapping locked to sideload_dual_plane_weights.v1.json.
FEATURE_INDEX: dict[str, int] = {
    "apk.cap_hardened_webview_container": 0,
    "apk.cap_minimal_installer_dropper": 1,
    "apk.cap_vpn_or_accessibility_takeover": 2,
    "apk.cap_sms_capture_or_forwarding": 3,
    "apk.dex_opaque_or_cert_anomaly": 4,
    "shared.brand_impersonation_cert_mismatch": 5,
    "web.dropper_anti_intercept_guide": 6,
    "web.dropper_clipboard_invite_bridge": 7,
    "web.dropper_dual_platform_trampoline": 8,
    "web.dropper_direct_apk_trigger": 9,
    "shared.ui_invite_only_auth_topology": 10,
    "shared.pay_cashier_or_usdt_topology": 11,
    "shared.ui_live_support_or_im_channel": 12,
    "shared.ui_trading_or_task_widget": 13,
    "shared.net_binding_l1_delivery_hash": 14,
    "shared.net_binding_l2_embedded_origin": 15,
    "shared.net_binding_l3_declared_context": 16,
    "shared.ui_enterprise_portal_clean_context": 17,
}

RECEIPT_FEATURE_IDS: tuple[int, ...] = (14, 15)
BINDING_MUTEX_GROUP: tuple[int, ...] = (14, 15, 16)
WEB_RISK_FEATURE_IDS: frozenset[int] = frozenset({6, 7, 8, 10, 11, 12, 13})
HIGH_SPEC_RISK_FEATURE_IDS: frozenset[int] = frozenset({2, 3, 5, 6, 7, 10, 11, 13})
WEB_HIGH_SPEC_FEATURE_IDS: frozenset[int] = frozenset({6, 7, 10, 11, 13})


class AttributionLevel(StrEnum):
    L1_DELIVERY_HASH_VERIFIED = "L1_DELIVERY_HASH_VERIFIED"
    L2_EMBEDDED_ORIGIN_VERIFIED = "L2_EMBEDDED_ORIGIN_VERIFIED"
    L3_DECLARED_UNVERIFIED = "L3_DECLARED_UNVERIFIED"
    NONE = "NONE"


@dataclass(frozen=True, slots=True)
class AttributionBinding:
    level: AttributionLevel
    reason: str
    matched_origins: tuple[str, ...] = ()
    matched_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level.value,
            "reason": self.reason,
            "matched_origins": list(self.matched_origins),
            "matched_sha256": self.matched_sha256,
        }


@functools.lru_cache(maxsize=1)
def load_default_sideload_model() -> UnifiedArtifact:
    """Load and verify the default sealed Schema 2.0 sideload dual-plane model."""
    resource = importlib.resources.files("fxapk") / "rules" / DEFAULT_WEIGHTS_FILENAME
    with resource.open("rb") as stream:
        raw = stream.read()
    return load_calibrated_weights(raw)


def _normalize_sha64(value: object) -> str | None:
    if isinstance(value, str):
        low = value.strip().lower()
        if _HEX64_RE.fullmatch(low):
            return low
    return None


def _host_from_candidate(raw: object, *, require_scheme: bool = True) -> str | None:
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text or len(text) > 4096:
        return None
    if "://" in text:
        try:
            parsed = urlsplit(text)
            if parsed.scheme.lower() not in ("http", "https", "ws", "wss"):
                return None
            if parsed.username is not None or parsed.password is not None:
                return None
            _ = parsed.port
            return (parsed.hostname or "").strip().lower() or None
        except ValueError:
            return None
    if require_scheme:
        return None
    if "@" in text or "/" in text or ":" in text:
        return None
    if text.endswith(".."):
        return None
    return text[:-1].lower() if text.endswith(".") else text.lower() or None


def _endpoint_is_low_specificity_library(ep: Mapping[str, Any]) -> bool:
    enrichment = ep.get("enrichment")
    if isinstance(enrichment, Mapping):
        if enrichment.get("tier") in ("library-file", "bulk-string"):
            return True
        if enrichment.get("advice") == "skip":
            return True
    return False


def _sanitize_package_name(value: object) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = "".join(
        ch
        for ch in value.strip()
        if not (ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F or 0xD800 <= ord(ch) <= 0xDFFF)
    )
    return cleaned.strip()[:256]


def _collect_exclusive_origins_from_report(
    report: Mapping[str, Any], *, include_web_meta: bool = False
) -> set[str]:
    origins: set[str] = set()
    checked_hosts: set[str] = set()

    def _add_raw(value: object) -> None:
        if (
            len(checked_hosts) >= MAX_CORRELATOR_ENDPOINTS
            or len(origins) >= MAX_UNIQUE_ORIGIN_EVALS
        ):
            return
        host = _host_from_candidate(value, require_scheme=True)
        if not host or host in checked_hosts:
            return
        checked_hosts.add(host)
        if origins:
            parts = host.split(".")
            if any(".".join(parts[idx:]) in origins for idx in range(len(parts) - 1)):
                return
        origin = tld_policy.exclusive_registrable_origin(host)
        if origin is not None:
            origins.add(origin)

    if include_web_meta:
        meta = report.get("meta")
        if isinstance(meta, Mapping):
            surface = meta.get("web_sideload_surface")
            if isinstance(surface, Mapping):
                trampoline = surface.get("dual_platform_trampoline")
                if isinstance(trampoline, Mapping):
                    for key in ("apk_urls", "ios_urls"):
                        urls = trampoline.get(key)
                        if isinstance(urls, list):
                            for u in urls[:64]:
                                _add_raw(u)

    endpoints = report.get("endpoints")
    if isinstance(endpoints, list):
        for ep in endpoints[:MAX_CORRELATOR_ENDPOINTS]:
            if (
                len(checked_hosts) >= MAX_CORRELATOR_ENDPOINTS
                or len(origins) >= MAX_UNIQUE_ORIGIN_EVALS
            ):
                break
            if not isinstance(ep, Mapping):
                continue
            if _endpoint_is_low_specificity_library(ep):
                continue
            if ep.get("kind") == "url":
                _add_raw(ep.get("value"))

    return origins


def _handoff_integrity_ok(handoff: Mapping[str, Any] | None) -> bool:
    """Verify handoff envelope integrity & non-failed status before trusting L1/L2 fields."""
    if not isinstance(handoff, Mapping):
        return False
    schema = handoff.get("schema_version")
    if schema is not None and schema != "fxfetch.analysis-handoff.v1":
        return False
    top_state = handoff.get("state")
    if top_state is not None and top_state != "completed":
        return False
    analysis = handoff.get("analysis")
    if analysis is not None:
        if not isinstance(analysis, Mapping):
            return False
        a_state = analysis.get("state")
        if a_state is not None and a_state != "completed":
            return False
    src_archive = handoff.get("source_archive")
    if not isinstance(src_archive, Mapping) or src_archive.get("integrity_verified") is not True:
        return False
    return True


def _collect_handoff_web_origins(handoff: Mapping[str, Any] | None) -> set[str]:
    if not _handoff_integrity_ok(handoff):
        return set()
    assert isinstance(handoff, Mapping)
    origins: set[str] = set()
    checked_hosts: set[str] = set()
    manifest = handoff.get("source_manifest")
    if not isinstance(manifest, Mapping):
        return origins

    def _add_raw(value: object) -> None:
        if (
            len(checked_hosts) >= MAX_CORRELATOR_ENDPOINTS
            or len(origins) >= MAX_HANDOFF_ITEMS
        ):
            return
        host = _host_from_candidate(value, require_scheme=True)
        if not host or host in checked_hosts:
            return
        checked_hosts.add(host)
        if origins:
            parts = host.split(".")
            if any(".".join(parts[idx:]) in origins for idx in range(len(parts) - 1)):
                return
        origin = tld_policy.exclusive_registrable_origin(host)
        if origin is not None:
            origins.add(origin)

    _add_raw(manifest.get("entry_url"))
    rvt = handoff.get("rendered_visible_text")
    if isinstance(rvt, Mapping) and rvt.get("status") == "captured":
        _add_raw(rvt.get("source_url"))
    dl_triggers = handoff.get("download_triggers")
    trigger_items = dl_triggers.get("events") if isinstance(dl_triggers, Mapping) else dl_triggers
    if isinstance(trigger_items, list):
        for item in trigger_items[:MAX_HANDOFF_ITEMS]:
            if isinstance(item, Mapping):
                _add_raw(item.get("document_url"))
                # Only ingest target_url into L2 origins from verified/transport channels
                # (never unverified in-page <a download> or blob:/data: anchors).
                if item.get("delivery_verified") is True or item.get("channel") in {
                    "browser_attachment_stream",
                    "http_attachment_response",
                    "http_redirect_target",
                }:
                    _add_raw(item.get("target_url"))
    attachments = manifest.get("attachments")
    if isinstance(attachments, list):
        for item in attachments[:MAX_HANDOFF_ITEMS]:
            if isinstance(item, Mapping):
                _add_raw(item.get("source_url"))
    return origins


def _handoff_verified_apk_hashes(handoff: Mapping[str, Any] | None) -> set[str]:
    if not _handoff_integrity_ok(handoff):
        return set()
    assert isinstance(handoff, Mapping)
    manifest = handoff.get("source_manifest")
    if not isinstance(manifest, Mapping):
        return set()
    verified_hashes: set[str] = set()
    attachments = manifest.get("attachments")
    if isinstance(attachments, list):
        for item in attachments[:MAX_HANDOFF_ITEMS]:
            if not isinstance(item, Mapping):
                continue
            validation = item.get("validation")
            if (
                item.get("kind") == "package"
                and item.get("package_kind") == "apk"
                and item.get("complete") is True
                and isinstance(validation, Mapping)
                and validation.get("status") == "passed"
            ):
                sha = _normalize_sha64(item.get("sha256"))
                if sha is not None:
                    verified_hashes.add(sha)
    return verified_hashes


def verify_attribution_binding(
    *,
    web_report: Mapping[str, Any],
    apk_report: Mapping[str, Any],
    verified_apk_sha256: str | None = None,
    handoff: Mapping[str, Any] | None = None,
    declared_pair: bool = False,
    trusted_stage_binding: bool = False,
) -> AttributionBinding:
    """Compute strict L1 / L2 / L3 / NONE attribution binding between H5 and APK."""
    apk_meta = apk_report.get("meta")
    report_sha = (
        _normalize_sha64(apk_meta.get("sample_sha256"))
        if isinstance(apk_meta, Mapping)
        else None
    )
    verified_sha = _normalize_sha64(verified_apk_sha256)

    # Require non-empty report_sha, and exact match whenever verified_sha is also provided.
    target_sha: str | None = None
    if report_sha is not None:
        if verified_sha is None:
            target_sha = report_sha
        elif hmac.compare_digest(verified_sha, report_sha):
            target_sha = verified_sha

    # L1a: Integrity-verified same-archive delivery hash strictly from embedded fxfetch attachments,
    # gated by independently verified APK bytes or explicit trusted_stage_binding.
    if target_sha is not None and (verified_sha is not None or trusted_stage_binding):
        handoff_hashes = _handoff_verified_apk_hashes(handoff)
        if target_sha in handoff_hashes:
            return AttributionBinding(
                level=AttributionLevel.L1_DELIVERY_HASH_VERIFIED,
                reason="handoff_package_sha256_exact_match",
                matched_sha256=target_sha,
            )

    # L1b: Web-declared APK SHA-256 matching BOTH verified APK bytes AND report sample_sha256,
    # accompanied by an actual Android APK delivery trigger on the landing page.
    web_meta = web_report.get("meta")
    web_surface = (
        web_meta.get("web_sideload_surface")
        if isinstance(web_meta, Mapping)
        else None
    )
    if (
        target_sha is not None
        and verified_sha is not None
        and isinstance(web_surface, Mapping)
    ):
        trampoline = web_surface.get("dual_platform_trampoline")
        if isinstance(trampoline, Mapping) and trampoline.get("android_apk_trigger") is True:
            declared_hashes = trampoline.get("declared_apk_sha256s")
            if isinstance(declared_hashes, list) and target_sha in {
                h for raw in declared_hashes if (h := _normalize_sha64(raw)) is not None
            }:
                return AttributionBinding(
                    level=AttributionLevel.L1_DELIVERY_HASH_VERIFIED,
                    reason="web_declared_sha256_matches_verified_apk",
                    matched_sha256=target_sha,
                )

    # L2: Exact exclusive registrable origin match (shared hosting / storage / virtual / library excluded).
    web_origins = _collect_exclusive_origins_from_report(
        web_report, include_web_meta=True
    ) | _collect_handoff_web_origins(handoff)
    apk_origins = _collect_exclusive_origins_from_report(apk_report, include_web_meta=False)
    shared_origins = sorted(web_origins & apk_origins)[:MAX_MATCHED_ORIGINS]
    if shared_origins:
        return AttributionBinding(
            level=AttributionLevel.L2_EMBEDDED_ORIGIN_VERIFIED,
            reason="exclusive_registrable_origin_match",
            matched_origins=tuple(shared_origins),
        )

    if declared_pair:
        return AttributionBinding(
            level=AttributionLevel.L3_DECLARED_UNVERIFIED,
            reason="caller_declared_pair_without_hash_or_origin_proof",
        )
    return AttributionBinding(
        level=AttributionLevel.NONE,
        reason="no_verified_hash_or_exclusive_origin_binding",
    )


def _extract_apk_plane0_and_plane2(
    apk_report: Mapping[str, Any], trust: SideloadTrustDecision
) -> tuple[set[int], bool, bool]:
    """Extract Plane 0 APK capability feature IDs and APK-side Plane 2 fund/IM hints."""
    active: set[int] = set()
    apk_meta = apk_report.get("meta")
    meta_map = apk_meta if isinstance(apk_meta, Mapping) else {}
    findings = apk_report.get("findings")
    finding_ids: set[str] = set()
    if isinstance(findings, list):
        for f in findings[:MAX_CORRELATOR_FINDINGS]:
            if isinstance(f, Mapping):
                fid = f.get("id")
                if isinstance(fid, str):
                    finding_ids.add(fid)
    leads = apk_report.get("leads")
    lead_categories: set[str] = set()
    if isinstance(leads, list):
        for item in leads[:MAX_CORRELATOR_LEADS]:
            if isinstance(item, Mapping):
                cat = item.get("category")
                if isinstance(cat, str):
                    lead_categories.add(cat)

    is_hardened = bool(meta_map.get("is_hardened")) or "PACK-UNIDENTIFIED-STUB-DEX" in finding_ids
    dex_pool = meta_map.get("dex_string_pool")
    dex_opaque = (
        isinstance(dex_pool, Mapping) and dex_pool.get("suspicious") is True
    ) or "DEX-STRING-POOL-OPAQUE" in finding_ids
    webview_count = meta_map.get("webview_signal_count")
    has_webview = (
        (isinstance(webview_count, int) and not isinstance(webview_count, bool) and webview_count > 0)
        or bool(meta_map.get("webview_signals"))
        or bool(meta_map.get("hybrid_container"))
        or meta_map.get("js_framework") in ("uni-app", "Cordova", "H5")
    )
    if (is_hardened or dex_opaque) and has_webview:
        active.add(FEATURE_INDEX["apk.cap_hardened_webview_container"])

    perms_raw = meta_map.get("permissions")
    short_perms: set[str] = set()
    if isinstance(perms_raw, list):
        for p in perms_raw[:MAX_CORRELATOR_PERMS]:
            if isinstance(p, str) and p.strip():
                short_perms.add(p.strip().rsplit(".", 1)[-1].upper())
    dangerous_raw = meta_map.get("dangerous_matched")
    if isinstance(dangerous_raw, list):
        for p in dangerous_raw[:MAX_CORRELATOR_PERMS]:
            if isinstance(p, str) and p.strip():
                short_perms.add(p.strip().upper())

    # Plane 0.1: Minimal two-stage package-installer dropper profile.
    # Coverage gaps (missing component_totals) must NEVER fire as a positive dropper signal.
    has_req_install = (
        "REQUEST_INSTALL_PACKAGES" in short_perms
        or "PERM-REQUEST-INSTALL-PACKAGES" in finding_ids
    )
    comp_totals = meta_map.get("component_totals")
    activity_count: int | None = None
    if isinstance(comp_totals, Mapping):
        act_raw = comp_totals.get("activity")
        if type(act_raw) is int and act_raw >= 0:
            activity_count = act_raw
    minimal_surface = (
        (activity_count is not None and activity_count <= 5)
        or "PACK-UNIDENTIFIED-STUB-DEX" in finding_ids
    )
    raw_app_fw = meta_map.get("app_framework")
    app_fw_name = (
        str(raw_app_fw.get("name") or "")
        if isinstance(raw_app_fw, Mapping)
        else str(raw_app_fw or "")
    ).strip().lower()
    is_full_framework_app = (
        meta_map.get("js_framework")
        in {"Flutter", "React Native", "ReactNative", "uni-app", "Cordova", "Capacitor"}
        or meta_map.get("flutter_detected") is True
        or app_fw_name
        in {"flutter", "react_native", "react-native", "uni-app", "uniapp", "cordova", "capacitor"}
        or (
            isinstance(dex_pool, Mapping)
            and type(dex_pool.get("total_strings")) is int
            and dex_pool["total_strings"] > 4000
        )
    )
    suppress_f1_for_framework = (
        not is_hardened
        and "PACK-UNIDENTIFIED-STUB-DEX" not in finding_ids
        and is_full_framework_app
    )
    if has_req_install and minimal_surface and not suppress_f1_for_framework:
        active.add(FEATURE_INDEX["apk.cap_minimal_installer_dropper"])

    # Plane 0.2: VpnService / AccessibilityService / MediaProjection takeover shell.
    svc_caps_raw = meta_map.get("service_capabilities")
    svc_caps = (
        {c for c in svc_caps_raw[:128] if isinstance(c, str)}
        if isinstance(svc_caps_raw, list)
        else set()
    )
    has_takeover = (
        "vpn_service" in svc_caps
        or "accessibility_service" in svc_caps
        or "media_projection_service" in svc_caps
        or "BIND_VPN_SERVICE" in short_perms
        or "BIND_ACCESSIBILITY_SERVICE" in short_perms
        or "FOREGROUND_SERVICE_MEDIA_PROJECTION" in short_perms
        or "MEDIA_PROJECTION" in short_perms
        or "PERM-BIND-ACCESSIBILITY-SERVICE" in finding_ids
    )
    if has_takeover:
        active.add(FEATURE_INDEX["apk.cap_vpn_or_accessibility_takeover"])

    # Plane 0.3: SMS capture or forwarding.
    sensitive_apis = meta_map.get("sensitive_apis")
    sapi_set = (
        {s for s in sensitive_apis[:512] if isinstance(s, str)}
        if isinstance(sensitive_apis, list)
        else set()
    )
    sms_fwd_count = meta_map.get("sms_forwarding_count")
    has_sms = (
        bool({"RECEIVE_SMS", "READ_SMS"} & short_perms)
        or "PERM-COMBO-SMS-INTERCEPT" in finding_ids
        or "SAPI-SMS-INTERCEPT" in sapi_set
        or "SMS_FORWARDING" in lead_categories
        or (isinstance(sms_fwd_count, int) and not isinstance(sms_fwd_count, bool) and sms_fwd_count > 0)
    )
    if has_sms:
        active.add(FEATURE_INDEX["apk.cap_sms_capture_or_forwarding"])

    # Plane 0.4: Opaque DEX or debug/suspicious certificate anomaly.
    has_cert_anomaly = any(
        fid.startswith(("CERT-DEBUG", "CERT-SUSPICIOUS")) for fid in finding_ids
    )
    if dex_opaque or has_cert_anomaly:
        active.add(FEATURE_INDEX["apk.dex_opaque_or_cert_anomaly"])

    # Plane 0.5: M1 impersonation certificate mismatch.
    if trust.impersonation_cert_mismatch:
        active.add(FEATURE_INDEX["shared.brand_impersonation_cert_mismatch"])

    # APK-side Plane 2 payment / IM channels.
    fourth_pay_count = meta_map.get("fourth_party_payment_count")
    apk_has_cashier_or_crypto = (
        "FOURTH_PARTY_PAYMENT" in lead_categories
        or bool(meta_map.get("crypto_addresses"))
        or (
            isinstance(fourth_pay_count, int)
            and not isinstance(fourth_pay_count, bool)
            and fourth_pay_count > 0
        )
    )
    im_count = meta_map.get("self_hosted_im_channel_count")
    apk_has_im = (
        "SELF_HOSTED_IM" in lead_categories
        or bool(meta_map.get("telegram_bot_tokens"))
        or (isinstance(im_count, int) and not isinstance(im_count, bool) and im_count > 0)
    )
    return active, apk_has_cashier_or_crypto, apk_has_im


def extract_dual_plane_features(
    *,
    web_report: Mapping[str, Any],
    apk_report: Mapping[str, Any],
    trust: SideloadTrustDecision,
    binding: AttributionBinding,
    handoff: Mapping[str, Any] | None = None,
    target_apk_sha256: str | None = None,
) -> tuple[int, ...]:
    """Map APK report, H5 web_sideload_surface, verified handoff open keys, M1 trust, and binding."""
    apk_active, apk_has_cashier_or_crypto, apk_has_im = _extract_apk_plane0_and_plane2(
        apk_report, trust
    )

    apk_meta = apk_report.get("meta")
    apk_meta_map = apk_meta if isinstance(apk_meta, Mapping) else {}
    target_sha = _normalize_sha64(target_apk_sha256) or _normalize_sha64(
        apk_meta_map.get("sample_sha256")
    )

    web_meta = web_report.get("meta")
    surface_map: Mapping[str, Any] = {}
    if isinstance(web_meta, Mapping):
        # Direct static read on web_meta (tracked cleanly by tests/contracts/meta_scan.py).
        raw_surface = web_meta.get("web_sideload_surface")
        if isinstance(raw_surface, Mapping):
            surface_map = raw_surface

    # Compute web-sourced features FIRST so APK-side Plane 2 hints cannot unlock the web-risk gate.
    web_active: set[int] = set()
    anti = surface_map.get("anti_intercept")
    if isinstance(anti, Mapping) and anti.get("detected") is True:
        web_active.add(FEATURE_INDEX["web.dropper_anti_intercept_guide"])

    clip = surface_map.get("clipboard_bridge")
    if isinstance(clip, Mapping) and clip.get("coupled_attribution") is True:
        web_active.add(FEATURE_INDEX["web.dropper_clipboard_invite_bridge"])

    trampoline = surface_map.get("dual_platform_trampoline")
    has_direct_apk = False
    has_ios_side = False
    if isinstance(trampoline, Mapping):
        if trampoline.get("dual_platform_cooccurrence") is True:
            web_active.add(FEATURE_INDEX["web.dropper_dual_platform_trampoline"])
            has_ios_side = True
        if trampoline.get("ios_ota_or_mobileconfig") is True or trampoline.get("ios_enterprise_trust_guide") is True:
            has_ios_side = True
        if trampoline.get("android_apk_trigger") is True:
            has_direct_apk = True
            web_active.add(FEATURE_INDEX["web.dropper_direct_apk_trigger"])

    biz = surface_map.get("business_dom_topology")
    biz_map = biz if isinstance(biz, Mapping) else {}
    if biz_map.get("invite_only_auth_form") is True:
        web_active.add(FEATURE_INDEX["shared.ui_invite_only_auth_topology"])
    if biz_map.get("fund_cashier_topology") is True:
        web_active.add(FEATURE_INDEX["shared.pay_cashier_or_usdt_topology"])
    if biz_map.get("live_support_widget") is True:
        web_active.add(FEATURE_INDEX["shared.ui_live_support_or_im_channel"])
    if biz_map.get("trading_task_widget") is True:
        web_active.add(FEATURE_INDEX["shared.ui_trading_or_task_widget"])

    # Integrity-gated consumption of fxfetch.analysis-handoff.v1 open keys
    # (rendered_visible_text, clipboard_writes, download_triggers).
    if _handoff_integrity_ok(handoff):
        assert isinstance(handoff, Mapping)
        hsig = extract_handoff_sideload_signals(
            handoff,
            has_static_apk_trigger=has_direct_apk,
            target_apk_sha256=target_sha,
        )
        if hsig.anti_intercept:
            web_active.add(FEATURE_INDEX["web.dropper_anti_intercept_guide"])
        if hsig.clipboard_invite_bridge:
            web_active.add(FEATURE_INDEX["web.dropper_clipboard_invite_bridge"])
        if hsig.android_apk_trigger:
            has_direct_apk = True
            web_active.add(FEATURE_INDEX["web.dropper_direct_apk_trigger"])
        if hsig.ios_ota_or_mobileconfig or hsig.ios_trust_guide:
            has_ios_side = True
        if has_direct_apk and has_ios_side:
            web_active.add(FEATURE_INDEX["web.dropper_dual_platform_trampoline"])
        if hsig.invite_only_auth_form:
            web_active.add(FEATURE_INDEX["shared.ui_invite_only_auth_topology"])
        if hsig.fund_cashier_topology:
            web_active.add(FEATURE_INDEX["shared.pay_cashier_or_usdt_topology"])
        if hsig.live_support_widget:
            web_active.add(FEATURE_INDEX["shared.ui_live_support_or_im_channel"])
        if hsig.trading_task_widget:
            web_active.add(FEATURE_INDEX["shared.ui_trading_or_task_widget"])

    has_web_high_spec = bool(web_active & WEB_HIGH_SPEC_FEATURE_IDS)
    active = apk_active | web_active
    if has_web_high_spec:
        if apk_has_cashier_or_crypto:
            active.add(FEATURE_INDEX["shared.pay_cashier_or_usdt_topology"])
        if apk_has_im:
            active.add(FEATURE_INDEX["shared.ui_live_support_or_im_channel"])

    # Plane 3 attribution receipts / L3 context.
    if binding.level is AttributionLevel.L1_DELIVERY_HASH_VERIFIED:
        active.add(FEATURE_INDEX["shared.net_binding_l1_delivery_hash"])
    elif binding.level is AttributionLevel.L2_EMBEDDED_ORIGIN_VERIFIED:
        active.add(FEATURE_INDEX["shared.net_binding_l2_embedded_origin"])
    elif binding.level is AttributionLevel.L3_DECLARED_UNVERIFIED:
        active.add(FEATURE_INDEX["shared.net_binding_l3_declared_context"])

    # Protective context: complete dual-plane coverage + hard binding (L1/L2) + zero high-spec risks.
    complete_coverage = (
        web_report.get("analysis_status") == "complete"
        and apk_report.get("analysis_status") == "complete"
    )
    has_hard_binding = binding.level in (
        AttributionLevel.L1_DELIVERY_HASH_VERIFIED,
        AttributionLevel.L2_EMBEDDED_ORIGIN_VERIFIED,
    )
    if complete_coverage and has_hard_binding and not (active & HIGH_SPEC_RISK_FEATURE_IDS):
        active.add(FEATURE_INDEX["shared.ui_enterprise_portal_clean_context"])

    return tuple(sorted(active))


def assess_sideload(
    *,
    web_report: Mapping[str, Any],
    apk_report: Mapping[str, Any],
    apk_path: Path | None = None,
    sig_verification: ApkSignatureVerification | None = None,
    handoff: Mapping[str, Any] | None = None,
    declared_pair: bool = False,
    trusted_stage_binding: bool = False,
    baseline: TrustedSignerBaseline | None = None,
    install_source_receipt: InstallSourceReceipt | None = None,
    allow_install_source_exemption: bool = False,
    model: UnifiedArtifact | None = None,
) -> dict[str, Any]:
    """Run full dual-plane sideload assessment (M1 trust -> L1/L2/L3 -> Schema 2.0 int64 dual heads)."""
    artifact = model if model is not None else load_default_sideload_model()

    sig = sig_verification
    if sig is None and apk_path is not None:
        from fxapk.core.apk_sig_verify import verify_apk_v2_v3_signature

        sig = verify_apk_v2_v3_signature(apk_path)

    trust = evaluate_sideload_trust(
        apk_report=apk_report,
        apk_path=None,
        sig_verification=sig,
        baseline=baseline,
        install_source_receipt=install_source_receipt,
        allow_install_source_exemption=allow_install_source_exemption,
    )

    verified_apk_sha = sig.sample_sha256 if sig is not None else None
    binding = verify_attribution_binding(
        web_report=web_report,
        apk_report=apk_report,
        verified_apk_sha256=verified_apk_sha,
        handoff=handoff,
        declared_pair=declared_pair,
        trusted_stage_binding=trusted_stage_binding,
    )

    apk_meta = apk_report.get("meta")
    apk_meta_map = apk_meta if isinstance(apk_meta, Mapping) else {}
    if trust.signature_verified and sig is not None and sig.verified and sig.signed_package_name:
        pkg_name = _sanitize_package_name(sig.signed_package_name)
    else:
        pkg_name = _sanitize_package_name(apk_meta_map.get("package_name")) or _sanitize_package_name(
            apk_report.get("package_name")
        )
    sample_sha = verified_apk_sha or _normalize_sha64(apk_meta_map.get("sample_sha256"))

    active_ids = extract_dual_plane_features(
        web_report=web_report,
        apk_report=apk_report,
        trust=trust,
        binding=binding,
        handoff=handoff,
        target_apk_sha256=sample_sha,
    )
    active_names = [artifact.feature_specs[i].name for i in active_ids]
    plane_mask = 0
    for idx in active_ids:
        plane_mask |= artifact.feature_specs[idx].plane_bit
    active_planes = [bit for bit in (1, 2, 4, 8) if plane_mask & bit]

    # Theorem 1 host gate: M1 exemption short-circuits BOTH primary and review heads outside scoring.
    if trust.exempt:
        exempt_head = {
            "triggered": False,
            "type": artifact.undetermined_class,
            "score_bp": 0,
            "margin_bp": 0,
            "first_gate": "m1_scope_exempt",
            "plane_mask": 0,
            "advisory_only": True,
            "produce_investigation_lead": False,
        }
        return {
            "schema_version": SIDELOAD_ASSESSMENT_ITEM_SCHEMA,
            "model_version": artifact.model_version,
            "model_artifact_sha256": artifact.artifact_sha256,
            "package_name": pkg_name,
            "sample_sha256": sample_sha,
            "exemption": trust.to_dict(),
            "attribution": binding.to_dict(),
            "active_feature_ids": list(active_ids),
            "active_feature_names": active_names,
            "active_planes": active_planes,
            "primary": dict(exempt_head),
            "review": dict(exempt_head),
        }

    # Theorem 2 dual-plane host gate: zero web-side risk features short-circuits BOTH heads outside scoring.
    if not (set(active_ids) & WEB_RISK_FEATURE_IDS):
        no_web_risk_head = {
            "triggered": False,
            "type": artifact.undetermined_class,
            "score_bp": 0,
            "margin_bp": 0,
            "first_gate": "web_risk_plane_absent",
            "plane_mask": 0,
            "advisory_only": True,
            "produce_investigation_lead": False,
        }
        return {
            "schema_version": SIDELOAD_ASSESSMENT_ITEM_SCHEMA,
            "model_version": artifact.model_version,
            "model_artifact_sha256": artifact.artifact_sha256,
            "package_name": pkg_name,
            "sample_sha256": sample_sha,
            "exemption": trust.to_dict(),
            "attribution": binding.to_dict(),
            "active_feature_ids": list(active_ids),
            "active_feature_names": active_names,
            "active_planes": active_planes,
            "primary": dict(no_web_risk_head),
            "review": dict(no_web_risk_head),
        }

    p_res, r_res = score_unified(artifact, active_ids)
    return {
        "schema_version": SIDELOAD_ASSESSMENT_ITEM_SCHEMA,
        "model_version": artifact.model_version,
        "model_artifact_sha256": artifact.artifact_sha256,
        "package_name": pkg_name,
        "sample_sha256": sample_sha,
        "exemption": trust.to_dict(),
        "attribution": binding.to_dict(),
        "active_feature_ids": list(active_ids),
        "active_feature_names": active_names,
        "active_planes": active_planes,
        "primary": {
            "triggered": p_res.type != artifact.undetermined_class,
            "type": p_res.type,
            "score_bp": p_res.score_bp,
            "margin_bp": p_res.margin_bp,
            "first_gate": p_res.first_gate.value,
            "plane_mask": p_res.plane_mask,
            "advisory_only": p_res.advisory_only,
            "produce_investigation_lead": p_res.produce_investigation_lead,
        },
        "review": {
            "triggered": r_res.type != artifact.undetermined_class,
            "type": r_res.type,
            "score_bp": r_res.score_bp,
            "margin_bp": r_res.margin_bp,
            "first_gate": r_res.first_gate.value,
            "plane_mask": r_res.plane_mask,
            "advisory_only": r_res.advisory_only,
            "produce_investigation_lead": r_res.produce_investigation_lead,
        },
    }

"""Dual-layer sideload scope & cryptographic trust-root exemption gate (M1).

Layer 1 (Offline cryptographic layer):
    Grants exemption ONLY when APK Signature Scheme v2/v3 cryptographic
    verification passes, the APK file SHA-256 and signed manifest package name
    both bind to the evaluated report, AND the verified leaf certificate
    SHA-256 hits a SHA-256-integrity-protected trusted signer baseline entry.
    Never trusts META-INF channel files, app_name, or unverified report cert
    digests. Flags ``impersonation_cert_mismatch`` on cryptographic tamper or
    signer mismatch against a protected vendor claim (never on I/O or tool gaps).

Layer 2 (Caller / on-device InstallSourceInfo receipt layer):
    Disabled by default. Accepts only a strict closed-key receipt schema
    matching the evaluated APK's SHA-256 and package name from a trusted
    on-device collector, validating installing, initiating, and originating
    packages together.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib.resources
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

from fxapk.core.apk_sig_verify import ApkSignatureVerification, verify_apk_v2_v3_signature
from fxapk.core.recognition_codec import canonical_json_v1, parse_json_v1

TRUSTED_BASELINE_SCHEMA: str = "fxapk.trusted-signer-baseline.v1"
INSTALL_SOURCE_RECEIPT_SCHEMA: str = "fxapk.install-source-receipt.v1"
MODEL_SCOPE_POLICY: str = "official_store_or_trusted_signer"
DEFAULT_BASELINE_FILENAME: str = "trusted_signer_baseline.v1.json"

MAX_BASELINE_BYTES: int = 2 * 1024 * 1024
MAX_CAPTURE_SESSION_WINDOW_MS: int = 300_000
_MAX_EPOCH_MS: int = 9_999_999_999_999
_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z")
_PKG_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\Z")
# Require at least two segments before trailing dot (forbids overly broad "com.").
_PKG_PREFIX_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\.\Z")
_SESSION_ID_RE = re.compile(r"[A-Za-z0-9._:-]{8,128}\Z")

_BASELINE_TOP_KEYS = frozenset({"schema_version", "model_scope", "entries"})
_ENTRY_KEYS = frozenset(
    {
        "vendor_id",
        "display_name",
        "package_names",
        "package_prefixes",
        "trusted_cert_sha256s",
        "verification_status",
    }
)
_RECEIPT_KEYS = frozenset(
    {
        "schema_version",
        "sample_sha256",
        "package_name",
        "initiating_package_name",
        "installing_package_name",
        "originating_package_name",
        "package_source",
        "collector_attestation",
        "capture_session_id",
        "install_update_time_ms",
        "captured_at_ms",
    }
)
_CAPTURE_CONTEXT_KEYS = frozenset(
    {"capture_session_id", "install_update_time_ms", "captured_at_ms"}
)

_ALLOWED_PACKAGE_SOURCES = frozenset(
    {
        "PACKAGE_SOURCE_STORE",
        "PACKAGE_SOURCE_LOCAL_FILE",
        "PACKAGE_SOURCE_DOWNLOADED_FILE",
        "PACKAGE_SOURCE_OTHER",
        "PACKAGE_SOURCE_UNSPECIFIED",
    }
)

# Cryptographic tampering / downgrade / structural forgery reasons (may flag impersonation).
_CRYPTO_TAMPER_REASONS: frozenset[str] = frozenset(
    {
        "signature_invalid",
        "content_digest_mismatch",
        "public_key_mismatch",
        "scheme_signer_mismatch",
        "stripped_v3_detected",
        "stripped_v31_detected",
        "stripped_higher_scheme_detected",
        "digest_algorithm_mismatch",
        "invalid_signing_block",
        "invalid_zip_eocd",
        "invalid_zip_structure",
        "ambiguous_manifest_entries",
    }
)

# Missing v2/v3 signatures (e.g. v1-only or unsigned): mismatch only for pinned vendors.
_MISSING_MODERN_SIG_REASONS: frozenset[str] = frozenset(
    {
        "missing_signing_block",
        "missing_v2_v3_block",
    }
)

OFFICIAL_STORE_INSTALLERS: frozenset[str] = frozenset(
    {
        "com.huawei.appmarket",
        "com.xiaomi.market",
        "com.heytap.market",
        "com.oppo.market",
        "com.bbk.appstore",
        "com.honor.appmarket",
        "com.sec.android.app.samsungapps",
        "com.android.vending",
        "com.tencent.android.qqdownloader",
    }
)

BROWSER_OR_SOCIAL_INSTALLERS: frozenset[str] = frozenset(
    {
        "com.android.chrome",
        "org.mozilla.firefox",
        "com.UCMobile",
        "com.tencent.mtt",
        "com.quark.browser",
        "com.heytap.browser",
        "com.vivo.browser",
        "com.huawei.browser",
        "com.mi.globalbrowser",
        "com.android.browser",
        "com.tencent.mm",
        "com.tencent.mobileqq",
        "org.telegram.messenger",
        "org.thunderdog.challegram",
        "com.whatsapp",
        "jp.naver.line.android",
    }
)


class TrustedSignerBaselineError(ValueError):
    """Fixed short error code; never includes file paths or untrusted payload excerpts."""


class InstallSourceReceiptError(ValueError):
    """Fixed short error code for malformed caller/on-device install-source receipts."""


def _raise_baseline_error(reason: str) -> NoReturn:
    try:
        raise TrustedSignerBaselineError(reason) from None
    except TrustedSignerBaselineError as exc:
        exc.__context__ = None
        exc.__cause__ = None
        raise


def _raise_receipt_error(reason: str) -> NoReturn:
    try:
        raise InstallSourceReceiptError(reason) from None
    except InstallSourceReceiptError as exc:
        exc.__context__ = None
        exc.__cause__ = None
        raise


def _check_baseline(cond: bool, reason: str) -> None:
    if not cond:
        _raise_baseline_error(reason)


def _check_receipt(cond: bool, reason: str) -> None:
    if not cond:
        _raise_receipt_error(reason)


@dataclass(frozen=True, slots=True)
class TrustedSignerEntry:
    vendor_id: str
    display_name: str
    package_names: tuple[str, ...]
    package_prefixes: tuple[str, ...]
    trusted_cert_sha256s: frozenset[str]
    verification_status: str

    def matches_package(self, package_name: str, *, exact_case: bool = True) -> bool:
        if not package_name:
            return False
        if exact_case:
            if package_name in self.package_names:
                return True
            return any(package_name.startswith(prefix) for prefix in self.package_prefixes)
        pkg_low = package_name.lower()
        if any(pkg_low == exact.lower() for exact in self.package_names):
            return True
        return any(pkg_low.startswith(prefix.lower()) for prefix in self.package_prefixes)


@dataclass(frozen=True, slots=True)
class TrustedSignerBaseline:
    schema_version: str
    model_scope: str
    entries: tuple[TrustedSignerEntry, ...]
    baseline_sha256: str

    def match_package(
        self, package_name: str, *, exact_case: bool = True
    ) -> TrustedSignerEntry | None:
        for entry in self.entries:
            if entry.matches_package(package_name, exact_case=exact_case):
                return entry
        return None


@dataclass(frozen=True, slots=True)
class InstallSourceReceipt:
    schema_version: str
    sample_sha256: str
    package_name: str
    initiating_package_name: str | None
    installing_package_name: str
    originating_package_name: str | None
    package_source: str
    collector_attestation: str
    capture_session_id: str
    install_update_time_ms: int
    captured_at_ms: int

    def __post_init__(self) -> None:
        _check_receipt(
            self.collector_attestation == "trusted_ondevice_agent",
            "untrusted_collector_attestation",
        )
        _check_receipt(
            isinstance(self.sample_sha256, str)
            and _HEX64_RE.fullmatch(self.sample_sha256) is not None,
            "invalid_sample_sha256",
        )
        _check_receipt(
            isinstance(self.package_name, str)
            and bool(self.package_name.strip())
            and self.package_name == self.package_name.strip(),
            "invalid_package_name",
        )
        _check_receipt(
            type(self.install_update_time_ms) is int
            and 1 <= self.install_update_time_ms <= _MAX_EPOCH_MS,
            "invalid_install_update_time_ms",
        )
        _check_receipt(
            type(self.captured_at_ms) is int
            and self.install_update_time_ms <= self.captured_at_ms <= _MAX_EPOCH_MS,
            "invalid_captured_at_ms",
        )


@dataclass(frozen=True, slots=True)
class SideloadTrustDecision:
    exempt: bool
    exemption_basis: str | None
    channel_class: str
    signature_verified: bool
    verified_schemes: tuple[str, ...]
    verified_signer_sha256: str | None
    verification_reason: str
    impersonation_cert_mismatch: bool
    mismatch_reason: str | None
    matched_vendor_id: str | None
    baseline_sha256: str
    matched_baseline_cert_sha256s: tuple[str, ...] = ()
    static_cert_review_needed: bool = False
    static_cert_review_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "exempt": self.exempt,
            "exemption_basis": self.exemption_basis,
            "channel_class": self.channel_class,
            "signature_verified": self.signature_verified,
            "verified_schemes": list(self.verified_schemes),
            "verified_signer_sha256": self.verified_signer_sha256,
            "matched_baseline_cert_sha256s": list(self.matched_baseline_cert_sha256s),
            "verification_reason": self.verification_reason,
            "impersonation_cert_mismatch": self.impersonation_cert_mismatch,
            "mismatch_reason": self.mismatch_reason,
            "static_cert_review_needed": self.static_cert_review_needed,
            "static_cert_review_reason": self.static_cert_review_reason,
            "matched_vendor_id": self.matched_vendor_id,
            "baseline_sha256": self.baseline_sha256,
        }


def _canonical_bytes(payload: object) -> bytes:
    try:
        return canonical_json_v1(payload)
    except (ValueError, TypeError, RecursionError):
        _raise_baseline_error("invalid_canonical_json")


def _compile_entry(raw: Any) -> TrustedSignerEntry:
    _check_baseline(isinstance(raw, dict) and set(raw) == _ENTRY_KEYS, "invalid_entry_fields")
    vendor_id = raw["vendor_id"]
    display_name = raw["display_name"]
    _check_baseline(
        isinstance(vendor_id, str) and 1 <= len(vendor_id) <= 128 and vendor_id == vendor_id.strip(),
        "invalid_vendor_id",
    )
    _check_baseline(
        isinstance(display_name, str)
        and 1 <= len(display_name) <= 128
        and display_name == display_name.strip(),
        "invalid_display_name",
    )

    pkg_names_raw = raw["package_names"]
    pkg_prefixes_raw = raw["package_prefixes"]
    certs_raw = raw["trusted_cert_sha256s"]
    status = raw["verification_status"]

    _check_baseline(isinstance(pkg_names_raw, list) and len(pkg_names_raw) <= 64, "invalid_packages")
    _check_baseline(
        isinstance(pkg_prefixes_raw, list) and len(pkg_prefixes_raw) <= 64, "invalid_packages"
    )
    _check_baseline(isinstance(certs_raw, list) and len(certs_raw) <= 32, "invalid_certs")
    _check_baseline(bool(pkg_names_raw) or bool(pkg_prefixes_raw), "empty_package_matchers")

    pkg_names = tuple(pkg_names_raw)
    pkg_prefixes = tuple(pkg_prefixes_raw)
    _check_baseline(
        all(isinstance(p, str) and _PKG_RE.fullmatch(p) is not None for p in pkg_names),
        "invalid_package_name",
    )
    _check_baseline(
        all(isinstance(p, str) and _PKG_PREFIX_RE.fullmatch(p) is not None for p in pkg_prefixes),
        "invalid_package_prefix",
    )
    _check_baseline(
        len({p.lower() for p in pkg_names}) == len(pkg_names), "duplicate_package_matcher"
    )
    _check_baseline(
        len({p.lower() for p in pkg_prefixes}) == len(pkg_prefixes), "duplicate_package_matcher"
    )
    _check_baseline(
        all(isinstance(c, str) and _HEX64_RE.fullmatch(c) is not None for c in certs_raw),
        "invalid_cert_sha256",
    )
    _check_baseline(len(set(certs_raw)) == len(certs_raw), "duplicate_cert_sha256")
    _check_baseline(
        status in {"verified_signer_pin", "package_claim_watch_only"},
        "invalid_verification_status",
    )
    if status == "verified_signer_pin":
        _check_baseline(len(certs_raw) >= 1, "missing_pinned_certs")
    else:
        _check_baseline(len(certs_raw) == 0, "watch_only_forbids_certs")

    return TrustedSignerEntry(
        vendor_id=vendor_id,
        display_name=display_name,
        package_names=pkg_names,
        package_prefixes=pkg_prefixes,
        trusted_cert_sha256s=frozenset(certs_raw),
        verification_status=status,
    )


def _check_no_overlapping_matchers(entries: tuple[TrustedSignerEntry, ...]) -> None:
    """Reject cross-entry overlapping exact or prefix package matchers."""
    seen_exact: dict[str, str] = {}
    seen_prefixes: list[tuple[str, str]] = []
    for entry in entries:
        for exact in entry.package_names:
            low = exact.lower()
            _check_baseline(low not in seen_exact, "overlapping_package_matchers")
            seen_exact[low] = entry.vendor_id
        for prefix in entry.package_prefixes:
            seen_prefixes.append((prefix.lower(), entry.vendor_id))

    for i, (p1, v1) in enumerate(seen_prefixes):
        for p2, v2 in seen_prefixes[i + 1 :]:
            if v1 != v2 and (p1 == p2 or p1.startswith(p2) or p2.startswith(p1)):
                _raise_baseline_error("overlapping_package_matchers")
        for exact_low, v_exact in seen_exact.items():
            if v1 != v_exact and exact_low.startswith(p1):
                _raise_baseline_error("overlapping_package_matchers")


def seal_trusted_signer_baseline(unsigned: Mapping[str, Any]) -> bytes:
    """Canonicalize and SHA-256-seal an unsigned trusted signer baseline dict."""
    _check_baseline(isinstance(unsigned, Mapping), "invalid_baseline")
    _check_baseline("baseline_sha256" not in unsigned, "already_sealed")
    payload = dict(unsigned)
    digest = hashlib.sha256(_canonical_bytes(payload)).hexdigest()
    sealed = _canonical_bytes({**payload, "baseline_sha256": digest})
    load_trusted_signer_baseline(sealed)
    return sealed


def _read_default_baseline_bytes() -> bytes:
    try:
        resource = importlib.resources.files("fxapk") / "rules" / DEFAULT_BASELINE_FILENAME
        with resource.open("rb") as stream:
            return stream.read(MAX_BASELINE_BYTES + 1)
    except (OSError, ModuleNotFoundError):
        _raise_baseline_error("baseline_file_unreadable")


def _read_baseline_path(path: Path) -> bytes:
    try:
        with path.open("rb") as stream:
            return stream.read(MAX_BASELINE_BYTES + 1)
    except (OSError, ValueError):
        _raise_baseline_error("baseline_file_unreadable")


def load_trusted_signer_baseline(
    source: bytes | Path | None = None,
) -> TrustedSignerBaseline:
    """Load and SHA-256-verify a canonical trusted signer baseline."""
    if source is None:
        raw = _read_default_baseline_bytes()
    elif isinstance(source, Path):
        raw = _read_baseline_path(source)
    else:
        raw = source

    _check_baseline(type(raw) is bytes and 0 < len(raw) <= MAX_BASELINE_BYTES, "baseline_size")
    try:
        parsed = parse_json_v1(raw.decode("utf-8", "strict"))
    except (ValueError, TypeError, RecursionError):
        _raise_baseline_error("invalid_canonical_json")
    _check_baseline(_canonical_bytes(parsed) == raw, "noncanonical_bytes")
    _check_baseline(
        isinstance(parsed, dict) and set(parsed) == (_BASELINE_TOP_KEYS | {"baseline_sha256"}),
        "invalid_fields",
    )
    assert isinstance(parsed, dict)
    data = dict(parsed)
    digest = data.pop("baseline_sha256")
    _check_baseline(
        isinstance(digest, str)
        and _HEX64_RE.fullmatch(digest) is not None
        and hmac.compare_digest(digest, hashlib.sha256(_canonical_bytes(data)).hexdigest()),
        "baseline_hash_mismatch",
    )
    _check_baseline(data["schema_version"] == TRUSTED_BASELINE_SCHEMA, "invalid_schema_version")
    _check_baseline(data["model_scope"] == MODEL_SCOPE_POLICY, "invalid_model_scope")
    raw_entries = data["entries"]
    _check_baseline(isinstance(raw_entries, list) and len(raw_entries) <= 512, "invalid_entries")
    entries = tuple(_compile_entry(item) for item in raw_entries)
    vendor_ids = [entry.vendor_id for entry in entries]
    _check_baseline(len(set(vendor_ids)) == len(vendor_ids), "duplicate_vendor_id")
    _check_no_overlapping_matchers(entries)
    return TrustedSignerBaseline(
        schema_version=TRUSTED_BASELINE_SCHEMA,
        model_scope=MODEL_SCOPE_POLICY,
        entries=entries,
        baseline_sha256=digest,
    )


def parse_install_source_receipt(raw: Mapping[str, Any]) -> InstallSourceReceipt:
    """Validate strict closed-key Layer-2 caller/on-device InstallSourceInfo receipt."""
    _check_receipt(isinstance(raw, Mapping) and set(raw) == _RECEIPT_KEYS, "invalid_receipt_fields")
    _check_receipt(raw["schema_version"] == INSTALL_SOURCE_RECEIPT_SCHEMA, "invalid_receipt_schema")

    sample_sha256 = raw["sample_sha256"]
    _check_receipt(
        isinstance(sample_sha256, str) and _HEX64_RE.fullmatch(sample_sha256) is not None,
        "invalid_sample_sha256",
    )
    package_name = raw["package_name"]
    _check_receipt(
        isinstance(package_name, str) and _PKG_RE.fullmatch(package_name) is not None,
        "invalid_package_name",
    )
    installing = raw["installing_package_name"]
    _check_receipt(
        isinstance(installing, str) and _PKG_RE.fullmatch(installing) is not None,
        "invalid_installing_package",
    )
    for opt_field in ("initiating_package_name", "originating_package_name"):
        val = raw[opt_field]
        _check_receipt(
            val is None or (isinstance(val, str) and _PKG_RE.fullmatch(val) is not None),
            f"invalid_{opt_field}",
        )
    package_source = raw["package_source"]
    _check_receipt(
        isinstance(package_source, str) and package_source in _ALLOWED_PACKAGE_SOURCES,
        "invalid_package_source",
    )
    attestation = raw["collector_attestation"]
    _check_receipt(attestation == "trusted_ondevice_agent", "untrusted_collector_attestation")

    capture_session_id = raw["capture_session_id"]
    _check_receipt(
        isinstance(capture_session_id, str)
        and _SESSION_ID_RE.fullmatch(capture_session_id) is not None,
        "invalid_capture_session_id",
    )
    install_update_time_ms = raw["install_update_time_ms"]
    _check_receipt(
        type(install_update_time_ms) is int and 1 <= install_update_time_ms <= _MAX_EPOCH_MS,
        "invalid_install_update_time_ms",
    )
    captured_at_ms = raw["captured_at_ms"]
    _check_receipt(
        type(captured_at_ms) is int
        and install_update_time_ms <= captured_at_ms <= _MAX_EPOCH_MS,
        "invalid_captured_at_ms",
    )

    return InstallSourceReceipt(
        schema_version=INSTALL_SOURCE_RECEIPT_SCHEMA,
        sample_sha256=sample_sha256,
        package_name=package_name,
        initiating_package_name=raw["initiating_package_name"],
        installing_package_name=installing,
        originating_package_name=raw["originating_package_name"],
        package_source=package_source,
        collector_attestation=attestation,
        capture_session_id=capture_session_id,
        install_update_time_ms=install_update_time_ms,
        captured_at_ms=captured_at_ms,
    )


def _extract_install_capture_context(
    apk_report: Mapping[str, Any],
) -> tuple[str, int, int] | None:
    """Read optional top-level open-extension install_capture_context binding from apk_report."""
    ctx = apk_report.get("install_capture_context")
    if not isinstance(ctx, Mapping) or set(ctx) != _CAPTURE_CONTEXT_KEYS:
        return None
    sess_id = ctx.get("capture_session_id")
    install_ms = ctx.get("install_update_time_ms")
    captured_ms = ctx.get("captured_at_ms")
    if (
        not isinstance(sess_id, str)
        or _SESSION_ID_RE.fullmatch(sess_id) is None
        or type(install_ms) is not int
        or type(captured_ms) is not int
        or not (1 <= install_ms <= captured_ms <= _MAX_EPOCH_MS)
    ):
        return None
    return sess_id, install_ms, captured_ms


def _extract_report_pkg_and_sha(
    apk_report: Mapping[str, Any],
) -> tuple[str, str, bool, str | None]:
    meta = apk_report.get("meta")
    meta_map = meta if isinstance(meta, Mapping) else {}
    meta_pkg = meta_map.get("package_name")
    top_pkg = apk_report.get("package_name")
    pkg_meta_clean = meta_pkg.strip() if isinstance(meta_pkg, str) else ""
    pkg_top_clean = top_pkg.strip() if isinstance(top_pkg, str) else ""
    pkg_conflict = bool(pkg_meta_clean and pkg_top_clean and pkg_meta_clean != pkg_top_clean)
    sha_raw = meta_map.get("sample_sha256")
    sha_clean = sha_raw.strip().lower() if isinstance(sha_raw, str) else ""
    sample_sha = sha_clean if _HEX64_RE.fullmatch(sha_clean) else None
    return pkg_meta_clean, pkg_top_clean, pkg_conflict, sample_sha


def _report_cert_anomalies(apk_report: Mapping[str, Any]) -> tuple[bool, bool, bool, str | None]:
    """Extract (is_debug, has_suspicious_or_repack, cert_missing, unverified_sign_sha256)."""
    meta = apk_report.get("meta")
    meta_map = meta if isinstance(meta, Mapping) else {}
    findings = apk_report.get("findings")
    finding_ids: set[str] = set()
    if isinstance(findings, list):
        for f in findings[:4096]:
            if isinstance(f, Mapping):
                fid = f.get("id")
                if isinstance(fid, str):
                    finding_ids.add(fid)

    certs = meta_map.get("certificates")
    certs_list = certs[:128] if isinstance(certs, list) else []
    is_debug = any(fid.startswith("CERT-DEBUG") for fid in finding_ids) or any(
        isinstance(c, Mapping) and c.get("is_debug") is True for c in certs_list
    )
    repack = meta_map.get("repack_identity")
    repack_suspected = isinstance(repack, Mapping) and repack.get("verdict") == "repack_suspected"
    has_suspicious_or_repack = repack_suspected or any(
        fid.startswith("CERT-SUSPICIOUS") for fid in finding_ids
    )
    cert_count = meta_map.get("cert_count")
    cert_missing = type(cert_count) is int and cert_count == 0
    raw_sign = meta_map.get("sign_sha256")
    sign_clean = raw_sign.strip().lower() if isinstance(raw_sign, str) else ""
    unverified_sign = sign_clean if _HEX64_RE.fullmatch(sign_clean) else None
    return is_debug, has_suspicious_or_repack, cert_missing, unverified_sign


def evaluate_sideload_trust(
    *,
    apk_report: Mapping[str, Any],
    apk_path: Path | None = None,
    sig_verification: ApkSignatureVerification | None = None,
    baseline: TrustedSignerBaseline | None = None,
    install_source_receipt: InstallSourceReceipt | None = None,
    allow_install_source_exemption: bool = False,
) -> SideloadTrustDecision:
    """Evaluate Layer-1 cryptographic exemption, brand cert mismatch, and Layer-2 receipt."""
    loaded_baseline = baseline if baseline is not None else load_trusted_signer_baseline()
    pkg_meta_clean, pkg_top_clean, report_pkg_conflict, report_sample_sha = (
        _extract_report_pkg_and_sha(apk_report)
    )
    report_pkg = pkg_meta_clean or pkg_top_clean
    report_is_debug, has_suspicious_or_repack, cert_missing, unverified_sign_sha = (
        _report_cert_anomalies(apk_report)
    )

    sig = sig_verification
    if sig is None and apk_path is not None:
        sig = verify_apk_v2_v3_signature(apk_path)

    sig_verified = False
    verified_schemes: tuple[str, ...] = ()
    verified_signer_sha: str | None = None
    verified_signer_set: frozenset[str] = frozenset()
    verification_reason = "apk_bytes_unavailable"
    effective_pkg = "" if report_pkg_conflict else report_pkg
    apk_sha_mismatch = False
    sig_sha_bound = False
    report_apk_mismatch = report_pkg_conflict
    layer1_binding_complete = False
    if report_pkg_conflict:
        verification_reason = "report_package_conflict"

    if sig is not None:
        if not report_pkg_conflict:
            verification_reason = sig.reason_code
        if (
            report_sample_sha is not None
            and sig.sample_sha256 is not None
            and not hmac.compare_digest(report_sample_sha, sig.sample_sha256)
        ):
            apk_sha_mismatch = True
            report_apk_mismatch = True
            verification_reason = "apk_report_sha256_mismatch"
        elif report_sample_sha is not None and sig.sample_sha256 is not None:
            sig_sha_bound = True
            if sig.verified and sig.signer_cert_sha256 is not None:
                if (
                    report_pkg_conflict
                    or (
                        sig.signed_package_name
                        and report_pkg
                        and sig.signed_package_name != report_pkg
                    )
                ):
                    report_apk_mismatch = True
                    if not report_pkg_conflict:
                        verification_reason = "signed_package_mismatch"
                else:
                    sig_verified = True
                    verified_schemes = sig.verified_schemes
                    verified_signer_sha = sig.signer_cert_sha256
                    verified_signer_set = frozenset(
                        s
                        for s in (*sig.all_verified_signer_sha256s, sig.signer_cert_sha256)
                        if isinstance(s, str) and s
                    )
                    if not sig.signed_package_name:
                        verification_reason = "signed_package_unavailable"
                    elif not report_pkg:
                        verification_reason = "report_package_missing"
                    else:
                        effective_pkg = sig.signed_package_name
                        layer1_binding_complete = True
        else:
            # Either report_sample_sha or sig.sample_sha256 is absent: cannot prove sig
            # belongs to apk_report, so keep verification gap without attributing sig to report.
            if not report_pkg_conflict and report_sample_sha is None:
                verification_reason = "report_sample_sha256_missing"

    verified_debug_cert = bool(
        sig is not None and sig_sha_bound and sig.verified and sig.is_debug_cert
    )

    matched_entry = loaded_baseline.match_package(effective_pkg, exact_case=True)
    exact_case_matched = matched_entry is not None and not report_pkg_conflict
    matched_via_exact_case = matched_entry is not None

    # Inspect all package-name claims (meta, top-level, SHA-bound verified manifest) for
    # impersonation detection, never using an unbound APK's manifest package claim.
    if matched_entry is None:
        bound_signed_pkg = (
            sig.signed_package_name
            if (sig is not None and sig_sha_bound and sig.verified and sig.signed_package_name)
            else ""
        )
        candidate_pkgs = (
            pkg_meta_clean,
            pkg_top_clean,
            bound_signed_pkg,
        )
        for cand in candidate_pkgs:
            if cand:
                matched_entry = loaded_baseline.match_package(cand, exact_case=True)
                if matched_entry is not None:
                    matched_via_exact_case = True
                    break
        if matched_entry is None:
            for cand in candidate_pkgs:
                if cand:
                    matched_entry = loaded_baseline.match_package(cand, exact_case=False)
                    if matched_entry is not None:
                        matched_via_exact_case = False
                        break

    matched_vendor_id = matched_entry.vendor_id if matched_entry is not None else None

    exempt = False
    exemption_basis: str | None = None
    impersonation_mismatch = False
    mismatch_reason: str | None = None
    static_cert_review_needed = False
    static_cert_review_reason: str | None = None
    matched_baseline_certs: tuple[str, ...] = ()

    # Layer 1: Cryptographic baseline match & impersonation mismatch detection.
    # Only attribute APK signature verification results when BOTH sample_sha256 values exist and match.
    # Static unverified report-only cues are kept separate under static_cert_review_needed.
    if matched_entry is not None and not apk_sha_mismatch:
        sig_bound = sig is not None and sig_sha_bound
        sig_affirmatively_unsigned = (
            sig_bound
            and sig is not None
            and not sig.verified
            and sig.reason_code in _MISSING_MODERN_SIG_REASONS
        )
        sig_operational_gap = (
            sig is not None
            and (
                not sig_sha_bound
                or (
                    not sig.verified
                    and sig.reason_code not in (_CRYPTO_TAMPER_REASONS | _MISSING_MODERN_SIG_REASONS)
                )
            )
        )
        any_sig_signers = (
            frozenset(
                s
                for s in (*sig.all_verified_signer_sha256s, sig.signer_cert_sha256)
                if isinstance(s, str) and s
            )
            if sig_bound and sig is not None and sig.verified
            else frozenset()
        )
        is_multi_v2 = (
            sig_bound
            and sig is not None
            and sig.verified
            and sig.verified_schemes == ("v2",)
            and len(any_sig_signers) > 1
        )
        partial_multi_v2_mismatch = (
            is_multi_v2
            and bool(any_sig_signers & matched_entry.trusted_cert_sha256s)
            and not (any_sig_signers <= matched_entry.trusted_cert_sha256s)
        )
        if sig_verified and not report_apk_mismatch:
            matched_baseline_certs = tuple(
                sorted(verified_signer_set & matched_entry.trusted_cert_sha256s)
            )
        sig_signer_hits_pin = bool(matched_baseline_certs) and not partial_multi_v2_mismatch

        if not matched_via_exact_case:
            if (
                sig_bound
                and sig is not None
                and not sig.verified
                and sig.reason_code in _CRYPTO_TAMPER_REASONS
            ):
                impersonation_mismatch = True
                mismatch_reason = (
                    "pinned_package_signature_invalid"
                    if matched_entry.verification_status == "verified_signer_pin"
                    else "protected_package_signature_invalid"
                )
            elif (
                sig_bound
                and sig is not None
                and (sig.verified or sig_affirmatively_unsigned)
            ):
                impersonation_mismatch = True
                mismatch_reason = "protected_package_case_squatting"
            else:
                static_cert_review_needed = True
                static_cert_review_reason = "protected_package_case_squatting"
        elif matched_entry.verification_status == "verified_signer_pin":
            if (
                exact_case_matched
                and not report_apk_mismatch
                and sig_verified
                and layer1_binding_complete
                and sig_signer_hits_pin
                and not verified_debug_cert
            ):
                exempt = True
                exemption_basis = "verified_apk_signer_baseline"
            elif sig_bound and sig is not None and sig.verified and verified_debug_cert:
                impersonation_mismatch = True
                mismatch_reason = "pinned_package_cert_anomaly"
            elif (
                sig_bound
                and sig is not None
                and sig.verified
                and any_sig_signers
                and not (any_sig_signers & matched_entry.trusted_cert_sha256s)
            ):
                impersonation_mismatch = True
                mismatch_reason = "pinned_signer_mismatch"
            elif sig_bound and sig is not None and sig.verified and partial_multi_v2_mismatch:
                static_cert_review_needed = True
                static_cert_review_reason = "partial_multi_signer_pin_mismatch"
            elif (
                sig_bound
                and sig is not None
                and not sig.verified
                and sig.reason_code in (_CRYPTO_TAMPER_REASONS | _MISSING_MODERN_SIG_REASONS)
            ):
                if sig.reason_code in _CRYPTO_TAMPER_REASONS:
                    impersonation_mismatch = True
                    mismatch_reason = "pinned_package_signature_invalid"
                elif sig.reason_code in _MISSING_MODERN_SIG_REASONS:
                    impersonation_mismatch = True
                    mismatch_reason = "pinned_package_missing_v2_v3_signature"
            elif not (sig_bound and sig is not None and sig.verified):
                if (
                    unverified_sign_sha is not None
                    and unverified_sign_sha not in matched_entry.trusted_cert_sha256s
                ):
                    static_cert_review_needed = True
                    static_cert_review_reason = "unverified_report_signer_mismatch"
                elif report_is_debug:
                    static_cert_review_needed = True
                    static_cert_review_reason = "unverified_report_debug_certificate"
                elif has_suspicious_or_repack:
                    static_cert_review_needed = True
                    static_cert_review_reason = "unverified_report_repack_or_suspicious_cert"
                elif cert_missing:
                    static_cert_review_needed = True
                    static_cert_review_reason = "unverified_report_cert_missing"
        else:
            # package_claim_watch_only (0 cert pins): never grants Layer-1 exemption.
            # Cryptographic impersonation fires only from SHA-bound APK verification;
            # unverified report-only debug markers surface separately for review.
            if (
                sig_bound
                and sig is not None
                and not sig.verified
                and sig.reason_code in _CRYPTO_TAMPER_REASONS
            ):
                impersonation_mismatch = True
                mismatch_reason = "protected_package_signature_invalid"
            elif sig_affirmatively_unsigned:
                impersonation_mismatch = True
                mismatch_reason = "protected_package_missing_v2_v3_signature"
            elif sig_bound and sig is not None and sig.verified and verified_debug_cert:
                impersonation_mismatch = True
                mismatch_reason = "protected_package_cert_anomaly"
            elif (
                not (sig_bound and sig is not None and sig.verified)
                and report_is_debug
            ):
                static_cert_review_needed = True
                static_cert_review_reason = "unverified_report_debug_certificate"

        if (
            sig_operational_gap
            and sig is not None
            and not exempt
            and not impersonation_mismatch
            and not static_cert_review_needed
        ):
            static_cert_review_needed = True
            static_cert_review_reason = f"signature_verifier_gap:{sig.reason_code}"

    # Layer 2: Explicit caller/on-device InstallSourceInfo receipt (default disabled).
    channel_class = "sideload_in_scope"
    if install_source_receipt is not None:
        sig_sha_consistent = (
            sig is None
            or (
                report_sample_sha is not None
                and sig.sample_sha256 is not None
                and hmac.compare_digest(sig.sample_sha256, report_sample_sha)
            )
        )
        sha_matches = (
            not report_apk_mismatch
            and report_sample_sha is not None
            and sig_sha_consistent
            and hmac.compare_digest(report_sample_sha, install_source_receipt.sample_sha256)
        )
        pkg_matches = (
            not report_pkg_conflict
            and bool(report_pkg)
            and bool(effective_pkg)
            and effective_pkg == install_source_receipt.package_name
        )
        capture_ctx = _extract_install_capture_context(apk_report)
        session_and_window_matches = (
            capture_ctx is not None
            and hmac.compare_digest(capture_ctx[0], install_source_receipt.capture_session_id)
            and capture_ctx[1] == install_source_receipt.install_update_time_ms
            and abs(capture_ctx[2] - install_source_receipt.captured_at_ms)
            <= MAX_CAPTURE_SESSION_WINDOW_MS
        )
        installer_chain = (
            install_source_receipt.installing_package_name,
            install_source_receipt.initiating_package_name,
            install_source_receipt.originating_package_name,
        )
        has_browser_or_social = any(
            pkg is not None and pkg in BROWSER_OR_SOCIAL_INSTALLERS for pkg in installer_chain
        )
        store_chain_verified = (
            install_source_receipt.package_source == "PACKAGE_SOURCE_STORE"
            and install_source_receipt.installing_package_name in OFFICIAL_STORE_INSTALLERS
            and install_source_receipt.initiating_package_name in OFFICIAL_STORE_INSTALLERS
            and (
                install_source_receipt.originating_package_name is None
                or install_source_receipt.originating_package_name in OFFICIAL_STORE_INSTALLERS
            )
        )
        if not (sha_matches and pkg_matches):
            channel_class = "receipt_identity_mismatch"
        elif not session_and_window_matches:
            channel_class = "receipt_session_mismatch"
        elif has_browser_or_social or install_source_receipt.package_source in {
            "PACKAGE_SOURCE_DOWNLOADED_FILE",
            "PACKAGE_SOURCE_LOCAL_FILE",
        }:
            channel_class = "browser_or_social_sideload"
        elif store_chain_verified:
            channel_class = "official_store_receipt"
            pinned_vendor_ok = (
                matched_entry is None
                or matched_entry.verification_status != "verified_signer_pin"
                or sig_verified
                or (
                    unverified_sign_sha is not None
                    and unverified_sign_sha in matched_entry.trusted_cert_sha256s
                )
            )
            if (
                allow_install_source_exemption
                and not impersonation_mismatch
                and not static_cert_review_needed
                and not exempt
                and not report_is_debug
                and not verified_debug_cert
                and not has_suspicious_or_repack
                and not cert_missing
                and not report_apk_mismatch
                and (sig is None or sig_verified)
                and pinned_vendor_ok
            ):
                exempt = True
                exemption_basis = "trusted_install_source_receipt"
        else:
            channel_class = "other_install_source"

    return SideloadTrustDecision(
        exempt=exempt,
        exemption_basis=exemption_basis,
        channel_class=channel_class,
        signature_verified=sig_verified,
        verified_schemes=verified_schemes,
        verified_signer_sha256=verified_signer_sha,
        verification_reason=verification_reason,
        impersonation_cert_mismatch=impersonation_mismatch,
        mismatch_reason=mismatch_reason,
        matched_vendor_id=matched_vendor_id,
        baseline_sha256=loaded_baseline.baseline_sha256,
        matched_baseline_cert_sha256s=matched_baseline_certs,
        static_cert_review_needed=static_cert_review_needed,
        static_cert_review_reason=static_cert_review_reason,
    )
